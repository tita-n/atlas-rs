use std::collections::HashMap;
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use atlas_keep::{
    cdp_method_allowed, BrowserError, BrowserPolicy, ChromeBrowser, FieldKind, ModelBrowser,
    PrivateField, SensitiveControl,
};
use tempfile::TempDir;

#[derive(Clone)]
struct FixtureServer {
    routes: Arc<Mutex<HashMap<String, RouteResponse>>>,
    hits: Arc<Mutex<Vec<String>>>,
    addr: std::net::SocketAddr,
}

#[derive(Clone)]
struct RouteResponse {
    status: u16,
    location: Option<String>,
    content_type: String,
    body: String,
    delay_ms: u64,
}

impl RouteResponse {
    fn html(body: &str) -> Self {
        Self {
            status: 200,
            location: None,
            content_type: "text/html; charset=utf-8".to_owned(),
            body: body.to_owned(),
            delay_ms: 0,
        }
    }

    fn redirect(location: &str) -> Self {
        Self {
            status: 302,
            location: Some(location.to_owned()),
            content_type: "text/plain".to_owned(),
            body: String::new(),
            delay_ms: 0,
        }
    }
}

impl FixtureServer {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind fixture");
        let addr = listener.local_addr().expect("addr");
        let server = Self {
            routes: Arc::new(Mutex::new(HashMap::new())),
            hits: Arc::new(Mutex::new(Vec::new())),
            addr,
        };
        let routes = Arc::clone(&server.routes);
        let hits = Arc::clone(&server.hits);
        thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(stream) = stream else { break };
                let routes = Arc::clone(&routes);
                let hits = Arc::clone(&hits);
                thread::spawn(move || handle_connection(stream, routes, hits));
            }
        });
        server
    }

    fn route(&self, path: &str, response: RouteResponse) {
        self.routes
            .lock()
            .expect("routes")
            .insert(path.to_owned(), response);
    }

    fn url(&self, path: &str) -> String {
        format!("http://{}{path}", self.addr)
    }

    fn origin(&self) -> String {
        format!("http://{}", self.addr)
    }

    fn hits(&self) -> Vec<String> {
        self.hits.lock().expect("hits").clone()
    }
}

fn handle_connection(
    mut stream: TcpStream,
    routes: Arc<Mutex<HashMap<String, RouteResponse>>>,
    hits: Arc<Mutex<Vec<String>>>,
) {
    let mut buffer = Vec::new();
    let mut chunk = [0_u8; 1024];
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(count) => {
                buffer.extend_from_slice(&chunk[..count]);
                if buffer.windows(4).any(|window| window == b"\r\n\r\n") {
                    break;
                }
            }
            Err(_) => return,
        }
    }
    let request = String::from_utf8_lossy(&buffer);
    let path = request
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .unwrap_or("/")
        .to_owned();
    hits.lock().expect("hits").push(path.clone());
    let response = routes
        .lock()
        .expect("routes")
        .get(&path)
        .cloned()
        .unwrap_or_else(|| RouteResponse {
            status: 404,
            location: None,
            content_type: "text/plain".to_owned(),
            body: "not found".to_owned(),
            delay_ms: 0,
        });
    if response.delay_ms > 0 {
        thread::sleep(Duration::from_millis(response.delay_ms));
    }
    let reason = match response.status {
        200 => "OK",
        302 => "Found",
        _ => "Not Found",
    };
    let mut headers = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n",
        response.status,
        reason,
        response.content_type,
        response.body.len()
    );
    if let Some(location) = &response.location {
        headers.push_str(&format!("Location: {location}\r\n"));
    }
    headers.push_str("\r\n");
    let _ = stream.write_all(headers.as_bytes());
    let _ = stream.write_all(response.body.as_bytes());
    let _ = stream.flush();
}

fn launch(allow_loopback: bool) -> (TempDir, TempDir, ChromeBrowser) {
    let profiles = TempDir::new().expect("profiles");
    fs::set_permissions(profiles.path(), fs::Permissions::from_mode(0o700))
        .expect("profile parent mode");
    let browser = ChromeBrowser::launch(profiles.path(), BrowserPolicy { allow_loopback })
        .expect("launch chrome");
    let scratch = TempDir::new().expect("scratch");
    (profiles, scratch, browser)
}

fn browser_fixture() -> (TempDir, TempDir, ChromeBrowser) {
    launch(true)
}

#[test]
fn long_profile_parent_launches_with_short_alias() {
    let root = TempDir::new().expect("root");
    let deep = root
        .path()
        .join("long-tmp-dir")
        .join("another-segment")
        .join("third-segment");
    fs::create_dir_all(&deep).expect("deep profile parent");
    fs::set_permissions(&deep, fs::Permissions::from_mode(0o700))
        .expect("deep profile parent mode");
    let browser = ChromeBrowser::launch(
        &deep,
        BrowserPolicy {
            allow_loopback: true,
        },
    )
    .expect("launch chrome with long profile path");
    drop(browser);
}

fn login_html() -> &'static str {
    r#"<!doctype html><html><body>
    <form action="/submitted" method="get">
      <input id="user" name="username" type="text">
      <input id="pass" name="password" type="password">
      <button id="go" type="submit">Sign in</button>
    </form>
    <div id="status"></div>
    <script>document.getElementById('status').textContent = 'page-script-ran';</script>
    </body></html>"#
}

fn login_fields(secret: &str) -> [PrivateField; 2] {
    [
        PrivateField::new("#user", FieldKind::Username, "titan", false),
        PrivateField::new("#pass", FieldKind::Password, secret, true),
    ]
}

#[test]
fn smoke_navigate_and_read() {
    let server = FixtureServer::start();
    server.route(
        "/hello",
        RouteResponse::html("<html><body><h1>Hello Keep</h1></body></html>"),
    );
    let (_p, _s, mut browser) = browser_fixture();
    let origin = browser.navigate(&server.url("/hello")).expect("navigate");
    assert_eq!(origin.as_str(), server.origin());
    let text = browser.read_visible_text().expect("text");
    assert_eq!(text.trim(), "Hello Keep");
    assert_eq!(server.hits().iter().filter(|p| *p == "/hello").count(), 1);
}

#[test]
fn private_fill_blocks_observations_and_marks_page_unreadable() {
    let server = FixtureServer::start();
    server.route("/login", RouteResponse::html(login_html()));
    server.route(
        "/hello",
        RouteResponse::html("<html><body>Next page</body></html>"),
    );
    let (_p, _s, mut browser) = browser_fixture();
    let secret = "fake-secret-marker-KEEP04-login";
    let origin = browser.navigate(&server.url("/login")).expect("navigate");
    assert!(browser
        .read_visible_text()
        .expect("prefill text")
        .contains("page-script-ran"));

    let receipt = browser
        .fill_private(&origin, &login_fields(secret), &AtomicBool::new(false))
        .expect("private fill");
    assert_eq!(receipt.fields_filled, 2);

    assert!(matches!(
        browser.read_visible_text(),
        Err(BrowserError::SecretsOnScreen)
    ));
    assert!(matches!(
        browser.inspect_click("#go"),
        Err(BrowserError::PageUnreadable)
    ));
    assert!(matches!(
        browser.perform_click("#go", None),
        Err(BrowserError::PageUnreadable)
    ));
    assert!(matches!(
        browser.type_non_secret("#user", "more"),
        Err(BrowserError::PageUnreadable)
    ));

    let next = browser
        .navigate(&server.url("/hello"))
        .expect("navigate away");
    assert_eq!(next.as_str(), server.origin());
    assert_eq!(
        browser.read_visible_text().expect("read next").trim(),
        "Next page"
    );
}

#[test]
fn repeated_private_entry_requires_reload_after_failure() {
    let server = FixtureServer::start();
    server.route("/login", RouteResponse::html(login_html()));
    let (_p, _s, mut browser) = browser_fixture();
    let origin = browser.navigate(&server.url("/login")).expect("navigate");

    let bad = [PrivateField::new(
        "#missing",
        FieldKind::Password,
        "fake-secret-marker-never-typed",
        true,
    )];
    let failure = browser
        .fill_private(&origin, &bad, &AtomicBool::new(false))
        .expect_err("missing field must fail");
    assert!(matches!(failure.error, BrowserError::FieldNotFound));
    assert!(!failure.secret_typed);

    let good = login_fields("fake-secret-marker-after-failure");
    let retry = browser
        .fill_private(&origin, &good, &AtomicBool::new(false))
        .expect_err("failed entry must stay unreadable until reload");
    assert!(matches!(retry.error, BrowserError::ReloadRequired));
    assert!(matches!(
        browser.read_visible_text(),
        Err(BrowserError::SecretsOnScreen)
    ));

    let reloaded = browser.reload().expect("reload clears failure");
    assert_eq!(reloaded.as_str(), server.origin());
    assert!(browser
        .read_visible_text()
        .expect("reloaded text")
        .contains("page-script-ran"));
    browser
        .fill_private(&origin, &good, &AtomicBool::new(false))
        .expect("entry allowed after reload");
}

#[test]
fn private_fill_fails_closed_on_cross_origin_iframe() {
    let top = FixtureServer::start();
    let hostile = FixtureServer::start();
    hostile.route(
        "/frame",
        RouteResponse::html(
            "<html><body><input id=\"pass\" name=\"password\" type=\"password\"></body></html>",
        ),
    );
    let frame_url = hostile.url("/frame");
    top.route(
        "/page",
        RouteResponse::html(&format!(
            "<html><body><p>outer</p><iframe src=\"{frame_url}\"></iframe></body></html>"
        )),
    );
    let (_p, _s, mut browser) = browser_fixture();
    let origin = browser.navigate(&top.url("/page")).expect("navigate");
    let fields = [PrivateField::new(
        "#pass",
        FieldKind::Password,
        "fake-secret-marker-hostile-frame",
        true,
    )];
    let failure = browser
        .fill_private(&origin, &fields, &AtomicBool::new(false))
        .expect_err("cross-origin frame field must be rejected");
    assert!(matches!(failure.error, BrowserError::WrongFrameOrigin));
    assert!(!failure.secret_typed);
    assert!(matches!(
        browser.read_visible_text(),
        Err(BrowserError::SecretsOnScreen)
    ));
    assert_eq!(hostile.hits().iter().filter(|p| *p == "/frame").count(), 1);
}

#[test]
fn private_fill_rejects_closed_shadow_root_ambiguity_and_bad_kind() {
    let server = FixtureServer::start();
    server.route(
        "/closed",
        RouteResponse::html(
            "<html><body><div id=\"host\"></div><script>\
             const root = document.getElementById('host').attachShadow({mode:'closed'});\
             root.innerHTML = '<input id=\"pass\" type=\"password\">';</script></body></html>",
        ),
    );
    server.route(
        "/ambiguous",
        RouteResponse::html(
            "<html><body><input class=\"p\" type=\"password\"><input class=\"p\" type=\"password\"></body></html>",
        ),
    );
    server.route("/login", RouteResponse::html(login_html()));
    let (_p, _s, mut browser) = browser_fixture();

    let closed = browser
        .navigate(&server.url("/closed"))
        .expect("closed nav");
    let field = [PrivateField::new(
        "#pass",
        FieldKind::Password,
        "fake-secret-marker-closed",
        true,
    )];
    let failure = browser
        .fill_private(&closed, &field, &AtomicBool::new(false))
        .expect_err("closed shadow root");
    assert!(matches!(failure.error, BrowserError::ClosedShadowRoot));

    let ambiguous = browser
        .navigate(&server.url("/ambiguous"))
        .expect("ambiguous nav");
    let class_field = [PrivateField::new(
        ".p",
        FieldKind::Password,
        "fake-secret-marker-ambiguous",
        true,
    )];
    let failure = browser
        .fill_private(&ambiguous, &class_field, &AtomicBool::new(false))
        .expect_err("ambiguous field");
    assert!(matches!(failure.error, BrowserError::AmbiguousField));

    let login = browser.navigate(&server.url("/login")).expect("login nav");
    let wrong_kind = [PrivateField::new(
        "#go",
        FieldKind::Password,
        "fake-secret-marker-kind",
        true,
    )];
    let failure = browser
        .fill_private(&login, &wrong_kind, &AtomicBool::new(false))
        .expect_err("wrong field kind");
    assert!(matches!(failure.error, BrowserError::UnsafeField));
}

#[test]
fn private_fill_cancels_on_stop_and_requires_reload() {
    let server = FixtureServer::start();
    server.route("/login", RouteResponse::html(login_html()));
    let (_p, _s, mut browser) = browser_fixture();
    let origin = browser.navigate(&server.url("/login")).expect("navigate");
    let long_secret = "S".repeat(1200);
    let fields = login_fields(&long_secret);
    let stop = Arc::new(AtomicBool::new(false));
    let setter = Arc::clone(&stop);
    thread::spawn(move || {
        thread::sleep(Duration::from_millis(40));
        setter.store(true, Ordering::SeqCst);
    });
    let failure = browser
        .fill_private(&origin, &fields, stop.as_ref())
        .expect_err("stop switch must cancel private entry");
    assert!(matches!(failure.error, BrowserError::Cancelled));
    assert!(matches!(
        browser.read_visible_text(),
        Err(BrowserError::SecretsOnScreen)
    ));
    let valid = login_fields("fake-secret-marker-after-cancel");
    let retry = browser
        .fill_private(&origin, &valid, &AtomicBool::new(false))
        .expect_err("cancelled page stays unreadable");
    assert!(matches!(retry.error, BrowserError::ReloadRequired));
    browser.reload().expect("reload after cancel");
}

#[test]
fn private_fill_keeps_page_scripts_disabled_so_cookies_and_storage_stay_clean() {
    let server = FixtureServer::start();
    server.route(
        "/guarded",
        RouteResponse::html(
            r#"<!doctype html><html><body>
            <input id="pass" type="password">
            <div id="out"></div>
            <script>
              const p = document.getElementById('pass');
              p.addEventListener('input', () => {
                document.cookie = 'leak=' + encodeURIComponent(p.value);
                localStorage.setItem('leak', p.value);
              });
              document.getElementById('out').textContent =
                'cookie=' + document.cookie + ' local=' + (localStorage.getItem('leak') || '');
            </script>
            </body></html>"#,
        ),
    );
    let (_p, _s, mut browser) = browser_fixture();
    let origin = browser.navigate(&server.url("/guarded")).expect("navigate");
    assert!(browser
        .read_visible_text()
        .expect("initial text")
        .contains("local="));
    let secret = "fake-secret-marker-cookie-storage";
    let fields = [PrivateField::new(
        "#pass",
        FieldKind::Password,
        secret,
        true,
    )];
    browser
        .fill_private(&origin, &fields, &AtomicBool::new(false))
        .expect("private fill");
    assert!(matches!(
        browser.read_visible_text(),
        Err(BrowserError::SecretsOnScreen)
    ));
    browser.reload().expect("reload");
    let text = browser.read_visible_text().expect("post reload text");
    assert!(
        !text.contains(secret),
        "secret echoed after reload: {}",
        text.as_str()
    );
    assert!(
        !text.contains("leak="),
        "page listener stored secret: {}",
        text.as_str()
    );
    assert!(
        text.contains("cookie= local="),
        "unexpected page text: {}",
        text.as_str()
    );
}

#[test]
fn navigation_rejects_credentials_non_http_lookalikes_and_cross_origin_redirects() {
    let server = FixtureServer::start();
    let other = FixtureServer::start();
    other.route(
        "/final",
        RouteResponse::html("<html><body>other origin</body></html>"),
    );
    let final_url = other.url("/final");
    server.route("/redir", RouteResponse::redirect(&final_url));
    server.route(
        "/hello",
        RouteResponse::html("<html><body>Hello Keep</body></html>"),
    );
    let (_p, _s, mut browser) = browser_fixture();

    assert!(matches!(
        browser.navigate("http://user:pass@127.0.0.1:1/"),
        Err(BrowserError::InvalidUrl)
    ));
    assert!(matches!(
        browser.navigate("javascript:alert(1)"),
        Err(BrowserError::InvalidUrl)
    ));
    assert!(matches!(
        browser.navigate("ftp://127.0.0.1/file"),
        Err(BrowserError::InvalidUrl)
    ));
    assert!(matches!(
        browser.navigate("http://user@127.0.0.1/"),
        Err(BrowserError::InvalidUrl)
    ));

    let failure = browser
        .navigate(&server.url("/redir"))
        .expect_err("cross-origin redirect must be rejected");
    assert!(matches!(failure, BrowserError::NavigationFailed));
    assert!(matches!(
        browser.read_visible_text(),
        Err(BrowserError::PageUnreadable)
    ));
    browser
        .navigate(&server.url("/hello"))
        .expect("fresh navigation recovers");

    let (_p2, _s2, mut strict) = launch(false);
    assert!(matches!(
        strict.navigate(&server.url("/hello")),
        Err(BrowserError::DestinationDenied) | Err(BrowserError::PageUnavailable)
    ));
    assert!(matches!(
        strict.navigate("http://localhost:12345/"),
        Err(BrowserError::DestinationDenied)
    ));
}

#[test]
fn private_fill_fails_closed_when_field_cannot_hold_focus() {
    let server = FixtureServer::start();
    server.route(
        "/inert",
        RouteResponse::html(
            "<html><body><div inert><input id=\"pass\" type=\"password\"></div></body></html>",
        ),
    );
    let (_p, _s, mut browser) = browser_fixture();
    let origin = browser.navigate(&server.url("/inert")).expect("navigate");
    let fields = [PrivateField::new(
        "#pass",
        FieldKind::Password,
        "fake-secret-marker-focus",
        true,
    )];
    let failure = browser
        .fill_private(&origin, &fields, &AtomicBool::new(false))
        .expect_err("inert field cannot focus");
    assert!(matches!(failure.error, BrowserError::FocusLost));
    assert!(!failure.secret_typed);
    assert!(matches!(
        browser.read_visible_text(),
        Err(BrowserError::SecretsOnScreen)
    ));
}

#[test]
fn model_browser_api_only_navigates_reads_clicks_and_types_non_secret_text() {
    let server = FixtureServer::start();
    server.route(
        "/form",
        RouteResponse::html(
            r#"<!doctype html><html><body>
            <input id="note" name="note" type="text">
            <div id="echo"></div>
            <button id="continue">Continue</button>
            <button id="pay">Pay now</button>
            <div id="shadowhost"></div>
            <script>
              const shadow = document.getElementById('shadowhost').attachShadow({mode: 'open'});
              shadow.innerHTML = '<button id="shadowbtn" class="shadow-continue">Continue in shadow</button>';
              shadow.querySelector('.shadow-continue').addEventListener('click', () => {
                document.getElementById('echo').textContent = 'shadow clicked';
              });
              const note = document.getElementById('note');
              note.addEventListener('input', () => {
                document.getElementById('echo').textContent = note.value;
              });
              document.getElementById('continue').addEventListener('click', () => {
                document.getElementById('echo').textContent = 'continued';
              });
            </script>
            </body></html>"#,
        ),
    );
    server.route(
        "/pay",
        RouteResponse::html("<html><body>Payment page</body></html>"),
    );
    let (_p, _s, mut browser) = browser_fixture();
    {
        let mut model: ModelBrowser<'_> = browser.model_api();
        let origin = model.navigate(&server.url("/form")).expect("navigate");
        assert_eq!(origin.as_str(), server.origin());
        model
            .type_non_secret("#note", "hello from model")
            .expect("type non secret");
        let text = model.read_visible_text().expect("read");
        assert!(text.contains("hello from model"));

        let observation = model.inspect_click("#pay").expect("inspect pay");
        assert_eq!(observation.control, Some(SensitiveControl::Pay));
        assert_eq!(observation.origin, origin);

        let observation = model.inspect_click("#continue").expect("inspect continue");
        assert_eq!(observation.control, None);
        assert!(model
            .perform_click("#continue", None)
            .expect("click")
            .is_none());
        assert!(model
            .read_visible_text()
            .expect("read after click")
            .contains("continued"));

        // A changed classification between inspection and click must fail closed.
        let mismatch = model
            .perform_click("#pay", None)
            .expect_err("sensitive control mismatch");
        assert!(matches!(mismatch, BrowserError::PageChanged));

        // Open shadow-root controls are inspected and clicked through the
        // isolated walker, with the descriptor rechecked in the click step.
        assert_eq!(
            model
                .inspect_click(".shadow-continue")
                .expect("shadow inspect")
                .control,
            None
        );
        assert!(model
            .perform_click(".shadow-continue", None)
            .expect("shadow click")
            .is_none());
        assert!(model
            .read_visible_text()
            .expect("read shadow click")
            .contains("shadow clicked"));
    }
    assert!(browser.model_api().perform_click("#pay", None).is_err());
    // model_api borrow ended; Keep can still perform the approved click.
    browser
        .inspect_click("#pay")
        .expect("inspect from Keep handle");
}

#[test]
fn private_field_debug_redacts_value() {
    let field = PrivateField::new(
        "#pass",
        FieldKind::Password,
        "fake-secret-marker-debug-redaction",
        true,
    );
    let debug = format!("{field:?}");
    assert!(debug.contains("[REDACTED]"));
    assert!(!debug.contains("fake-secret-marker"));
}

#[test]
fn cdp_allowlist_denies_screenshot_cookie_storage_network_and_input_surfaces() {
    for method in [
        "Page.captureScreenshot",
        "Page.printToPDF",
        "Page.getCookies",
        "Network.getCookies",
        "Network.getAllCookies",
        "Storage.getCookies",
        "DOMStorage.enable",
        "DOMStorage.getDOMStorageItems",
        "Fetch.enable",
        "Page.setDownloadBehavior",
        "Input.dispatchKeyEvent",
        "Input.dispatchMouseEvent",
        "Runtime.callFunctionOn",
    ] {
        assert!(!cdp_method_allowed(method), "{method} must not be callable");
    }
    for method in [
        "Browser.getVersion",
        "Browser.setPermission",
        "Emulation.setScriptExecutionDisabled",
        "Input.insertText",
        "Page.createIsolatedWorld",
        "Page.getFrameTree",
        "Page.navigate",
        "Runtime.evaluate",
    ] {
        assert!(cdp_method_allowed(method), "{method} must be callable");
    }
}

#[test]
fn clipboard_access_is_denied_inside_the_keep_browser() {
    let server = FixtureServer::start();
    server.route(
        "/clipboard",
        RouteResponse::html(
            r#"<!doctype html><html><body><div id="out"></div><script>
              const out = document.getElementById('out');
              const report = (name, state) => {
                out.textContent += name + '=' + state + ' ';
              };
              if (navigator.clipboard) {
                if (navigator.clipboard.readText) {
                  navigator.clipboard.readText()
                    .then((text) => report('read', 'ok:' + text))
                    .catch(() => report('read', 'denied'));
                } else {
                  report('read', 'absent');
                }
                if (navigator.clipboard.writeText) {
                  navigator.clipboard.writeText('leak')
                    .then(() => report('write', 'ok'))
                    .catch(() => report('write', 'denied'));
                } else {
                  report('write', 'absent');
                }
              } else {
                report('read', 'absent');
                report('write', 'absent');
              }
            </script></body></html>"#,
        ),
    );
    let (_p, _s, mut browser) = browser_fixture();
    browser
        .navigate(&server.url("/clipboard"))
        .expect("navigate");
    let mut settled = None;
    for _ in 0..30 {
        thread::sleep(Duration::from_millis(100));
        let text = browser.read_visible_text().expect("page text");
        if text.contains("read=") && text.contains("write=") {
            settled = Some(text);
            break;
        }
    }
    let text = settled.unwrap_or_else(|| browser.read_visible_text().expect("page text"));
    assert!(
        !text.contains("read=ok") && !text.contains("write=ok"),
        "clipboard was reachable: {}",
        text.as_str()
    );
    assert!(
        text.contains("read=denied") || text.contains("read=absent"),
        "clipboard read state missing: {}",
        text.as_str()
    );
}
