use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::ToSocketAddrs;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use ring::rand::SecureRandom;
use serde_json::{json, Value};
use thiserror::Error;
use url::Url;
use zeroize::{Zeroize, Zeroizing};

use crate::{
    AuditLog, AuditOutcome, AuditRecord, AuditRoute, KnownSecrets, Origin, SensitiveControl,
};

const CHROME_BINARY: &str = "/usr/bin/google-chrome";
const COMMAND_TIMEOUT: Duration = Duration::from_secs(10);
const POLL_INTERVAL: Duration = Duration::from_millis(20);
const LOAD_TIMEOUT: Duration = Duration::from_secs(8);
const MAX_SELECTOR_BYTES: usize = 1024;
const MAX_NON_SECRET_BYTES: usize = 4096;

#[derive(Debug, Error)]
pub enum BrowserError {
    #[error("browser process could not be started")]
    LaunchFailed,
    #[error("browser protocol pipe failed")]
    PipeFailed,
    #[error("browser protocol timed out")]
    Timeout,
    #[error("browser rejected protocol command {code}")]
    Protocol { code: i64 },
    #[error("navigation URL is not allowed")]
    InvalidUrl,
    #[error("navigation destination is not allowed by policy")]
    DestinationDenied,
    #[error("navigation failed")]
    NavigationFailed,
    #[error("browser page is not available")]
    PageUnavailable,
    #[error("browser page is not readable until navigation")]
    PageUnreadable,
    #[error("secret values are present on the current page")]
    SecretsOnScreen,
    #[error("page output would disclose a secret value")]
    SecretDisclosureBlocked,
    #[error("page must be reloaded before private entry")]
    ReloadRequired,
    #[error("selector is invalid")]
    InvalidSelector,
    #[error("field was not found")]
    FieldNotFound,
    #[error("field selector matched more than one element")]
    AmbiguousField,
    #[error("field is in a frame with a different origin")]
    WrongFrameOrigin,
    #[error("field type or state is unsafe for this action")]
    UnsafeField,
    #[error("page contains a closed shadow root that cannot be verified")]
    ClosedShadowRoot,
    #[error("focus did not stay on the intended field")]
    FocusLost,
    #[error("page document changed during private entry")]
    DocumentChanged,
    #[error("private entry was cancelled by the stop switch")]
    Cancelled,
    #[error("page element changed between inspection and action")]
    PageChanged,
    #[error("non-secret input was rejected")]
    UnsafeInput,
    #[error("browser refused page script state change")]
    ScriptControlFailed,
    #[error("page context did not finish loading")]
    PageNotReady,
    #[error("browser profile directory is unsafe")]
    UnsafeProfile,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BrowserPolicy {
    /// Test fixtures bind local loopback servers. Production keeps this false.
    pub allow_loopback: bool,
}

impl Default for BrowserPolicy {
    fn default() -> Self {
        Self {
            allow_loopback: false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FieldKind {
    Username,
    Password,
    Otp,
    CardNumber,
    CardExpiry,
    CardHolder,
    Cvv,
    NonSecretText,
}

impl FieldKind {
    fn expects_input_type(self, input_type: &str, tag: &str) -> bool {
        if tag != "input" {
            return false;
        }
        match self {
            Self::Password => input_type == "password",
            Self::Username => matches!(input_type, "text" | "email" | "tel" | ""),
            Self::Otp => matches!(input_type, "text" | "tel" | "number" | "password"),
            Self::CardNumber | Self::CardExpiry | Self::CardHolder | Self::Cvv => {
                matches!(input_type, "text" | "tel" | "number" | "password" | "email" | "")
            }
            Self::NonSecretText => matches!(input_type, "text" | "email" | "tel" | "search" | ""),
        }
    }

    fn is_secret_field(self) -> bool {
        !matches!(self, Self::Username | Self::CardHolder | Self::NonSecretText)
    }
}

/// One value to type during a non-interruptible private entry. `Debug` omits
/// the value.
pub struct PrivateField {
    pub selector: String,
    pub kind: FieldKind,
    pub value: Zeroizing<String>,
    pub sensitive: bool,
}

impl PrivateField {
    pub fn new(
        selector: impl Into<String>,
        kind: FieldKind,
        value: impl Into<String>,
        sensitive: bool,
    ) -> Self {
        Self {
            selector: selector.into(),
            kind,
            value: Zeroizing::new(value.into()),
            sensitive,
        }
    }
}

impl std::fmt::Debug for PrivateField {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PrivateField")
            .field("selector", &self.selector)
            .field("kind", &self.kind)
            .field("value", &"[REDACTED]")
            .field("sensitive", &self.sensitive)
            .finish()
    }
}

#[derive(Debug)]
pub struct PrivateFillFailure {
    pub error: BrowserError,
    pub secret_typed: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PrivateFillReceipt {
    pub fields_filled: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClickObservation {
    pub control: Option<SensitiveControl>,
    pub origin: Origin,
}

#[derive(Debug)]
struct FrameInfo {
    id: String,
    parent_id: Option<String>,
    loader_id: String,
    url: String,
    security_origin: String,
}

struct ProfileDir {
    path: PathBuf,
}

impl ProfileDir {
    fn create(parent: &Path) -> Result<Self, BrowserError> {
        let metadata = fs::symlink_metadata(parent).map_err(|_| BrowserError::UnsafeProfile)?;
        if !metadata.file_type().is_dir() || metadata.permissions().mode() & 0o077 != 0 {
            return Err(BrowserError::UnsafeProfile);
        }
        let mut random = [0_u8; 12];
        ring::rand::SystemRandom::new()
            .fill(&mut random)
            .map_err(|_| BrowserError::UnsafeProfile)?;
        let suffix = random
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        let path = parent.join(format!("browser-profile-{suffix}"));
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .map_err(|_| BrowserError::UnsafeProfile)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700))
            .map_err(|_| BrowserError::UnsafeProfile)?;
        Ok(Self { path })
    }
}

impl Drop for ProfileDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

struct CdpClient {
    child: Child,
    stdin: ChildStdin,
    receiver: Receiver<Value>,
    reader: Option<JoinHandle<()>>,
    next_id: u64,
    session_id: String,
}

impl CdpClient {
    fn launch(profile: &Path) -> Result<Self, BrowserError> {
        let script = "exec 3<&0 4>&1; exec \"$@\"";
        let mut command = Command::new("/bin/bash");
        command
            .arg("-c")
            .arg(script)
            .arg("atlas-keep-chrome")
            .arg(CHROME_BINARY)
            .args([
                "--headless=new",
                "--disable-gpu",
                "--disable-dev-shm-usage",
                "--no-first-run",
                "--no-default-browser-check",
                "--disable-background-networking",
                "--disable-component-update",
                "--disable-extensions",
                "--disable-sync",
                "--metrics-recording-only",
                "--mute-audio",
                "--remote-debugging-pipe",
            ])
            .arg(format!(
                "--user-data-dir={}",
                profile.to_str().ok_or(BrowserError::UnsafeProfile)?
            ))
            .arg("about:blank")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        let mut child = command.spawn().map_err(|_| BrowserError::LaunchFailed)?;
        let stdin = child.stdin.take().ok_or(BrowserError::PipeFailed)?;
        let stdout = child.stdout.take().ok_or(BrowserError::PipeFailed)?;
        let (sender, receiver) = mpsc::channel();
        let reader = thread::spawn(move || {
            let mut reader = BufReader::new(stdout);
            loop {
                let mut message = Vec::new();
                match reader.read_until(0, &mut message) {
                    Ok(0) => break,
                    Ok(_) => {
                        if message.len() > 64 * 1024 * 1024 {
                            break;
                        }
                        if message.last() == Some(&0) {
                            message.pop();
                        }
                        if let Ok(value) = serde_json::from_slice::<Value>(&message) {
                            if sender.send(value).is_err() {
                                break;
                            }
                        }
                    }
                    Err(_) => break,
                }
            }
        });
        let mut client = Self {
            child,
            stdin,
            receiver,
            reader: Some(reader),
            next_id: 0,
            session_id: String::new(),
        };
        client.call_browser("Browser.getVersion", json!({}))?;
        let targets = client.call_browser("Target.getTargets", json!({}))?;
        let target_id = targets
            .get("targetInfos")
            .and_then(Value::as_array)
            .and_then(|targets| {
                targets.iter().find_map(|target| {
                    (target.get("type").and_then(Value::as_str) == Some("page"))
                        .then(|| {
                            target
                                .get("targetId")
                                .and_then(Value::as_str)
                                .map(ToOwned::to_owned)
                        })
                        .flatten()
                })
            })
            .ok_or(BrowserError::PageUnavailable)?;
        let attached = client.call_browser(
            "Target.attachToTarget",
            json!({"targetId": target_id, "flatten": true}),
        )?;
        let session_id = attached
            .get("sessionId")
            .and_then(Value::as_str)
            .ok_or(BrowserError::PageUnavailable)?
            .to_owned();
        client.session_id = session_id;
        client.call("Page.enable", json!({}))?;
        client.call("Runtime.enable", json!({}))?;
        client.call("DOM.enable", json!({}))?;
        Ok(client)
    }

    fn call(&mut self, method: &str, params: Value) -> Result<Value, BrowserError> {
        let session_id = self.session_id.clone();
        self.call_inner(method, params, Some(&session_id))
    }

    fn call_browser(&mut self, method: &str, params: Value) -> Result<Value, BrowserError> {
        self.call_inner(method, params, None)
    }

    fn call_inner(
        &mut self,
        method: &str,
        params: Value,
        session_id: Option<&str>,
    ) -> Result<Value, BrowserError> {
        self.next_id = self.next_id.wrapping_add(1);
        let id = self.next_id;
        let mut request = serde_json::Map::new();
        request.insert("id".to_owned(), json!(id));
        request.insert("method".to_owned(), json!(method));
        request.insert("params".to_owned(), params);
        if let Some(session_id) = session_id {
            request.insert("sessionId".to_owned(), json!(session_id));
        }
        let mut encoded = serde_json::to_vec(&Value::Object(request))
            .map_err(|_| BrowserError::PipeFailed)?;
        encoded.push(0);
        self.stdin
            .write_all(&encoded)
            .and_then(|()| self.stdin.flush())
            .map_err(|_| BrowserError::PipeFailed)?;

        let deadline = Instant::now() + COMMAND_TIMEOUT;
        loop {
            let remaining = deadline
                .checked_duration_since(Instant::now())
                .unwrap_or_default();
            if remaining.is_zero() {
                return Err(BrowserError::Timeout);
            }
            let message = match self.receiver.recv_timeout(remaining.min(COMMAND_TIMEOUT)) {
                Ok(message) => message,
                Err(RecvTimeoutError::Timeout) => return Err(BrowserError::Timeout),
                Err(RecvTimeoutError::Disconnected) => return Err(BrowserError::PipeFailed),
            };
            if message.get("id").and_then(Value::as_u64) != Some(id) {
                continue;
            }
            if let Some(error) = message.get("error") {
                let code = error.get("code").and_then(Value::as_i64).unwrap_or(-1);
                return Err(BrowserError::Protocol { code });
            }
            return Ok(message.get("result").cloned().unwrap_or(Value::Null));
        }
    }

    fn close(mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        if let Some(reader) = self.reader.take() {
            let _ = reader.join();
        }
    }
}

impl Drop for CdpClient {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        if let Some(reader) = self.reader.take() {
            let _ = reader.join();
        }
    }
}

/// Keep-owned Chromium instance controlled exclusively over a debugging pipe.
/// The model-facing API exposes navigation, visible text (masked and blocked
/// around secrets), click and non-secret typing only.
pub struct ChromeBrowser {
    cdp: CdpClient,
    _profile: ProfileDir,
    policy: BrowserPolicy,
    current_origin: Option<Origin>,
    secret_present: bool,
    page_unreadable: bool,
    scripts_disabled: bool,
    model_touched: bool,
    known: KnownSecrets,
    frame_contexts: BTreeMap<String, u32>,
}

impl ChromeBrowser {
    pub fn launch(profile_parent: &Path, policy: BrowserPolicy) -> Result<Self, BrowserError> {
        let profile = ProfileDir::create(profile_parent)?;
        let cdp = CdpClient::launch(&profile.path)?;
        Ok(Self {
            cdp,
            _profile: profile,
            policy,
            current_origin: None,
            secret_present: false,
            page_unreadable: false,
            scripts_disabled: false,
            model_touched: false,
            known: KnownSecrets::new(),
            frame_contexts: BTreeMap::new(),
        })
    }

    pub fn known_secrets(&self) -> &KnownSecrets {
        &self.known
    }

    pub fn current_origin(&self) -> Option<&Origin> {
        self.current_origin.as_ref()
    }

    pub fn navigate(&mut self, input: &str) -> Result<Origin, BrowserError> {
        let url = validate_navigation_url(input, self.policy)?;
        let before = self.frame_fingerprint().ok();
        let result = self.cdp.call("Page.navigate", json!({"url": url.as_str()}))?;
        if let Some(error) = result.get("errorText").and_then(Value::as_str) {
            if !error.is_empty() {
                self.page_unreadable = true;
                return Err(BrowserError::NavigationFailed);
            }
        }
        let _ = before;
        let frames = self.wait_for_load()?;
        let top = frames
            .first()
            .ok_or(BrowserError::PageUnavailable)?;
        let origin = Origin::parse(&top.security_origin)
            .or_else(|_| Origin::parse(&top.url))
            .map_err(|_| BrowserError::NavigationFailed)?;
        if !url_origin_matches_approved(&url, &origin) {
            self.page_unreadable = true;
            return Err(BrowserError::NavigationFailed);
        }
        self.reset_document_state(origin.clone())?;
        Ok(origin)
    }

    pub fn reload(&mut self) -> Result<Origin, BrowserError> {
        let current = self
            .current_origin
            .clone()
            .ok_or(BrowserError::PageUnavailable)?;
        let frames = self.frame_tree()?;
        let top = frames.first().ok_or(BrowserError::PageUnavailable)?;
        let target_url = if top.url.starts_with("http://") || top.url.starts_with("https://") {
            top.url.clone()
        } else {
            current.as_str().to_owned()
        };
        let url = validate_navigation_url(&target_url, self.policy)?;
        let result = self.cdp.call("Page.navigate", json!({"url": url.as_str()}))?;
        if result
            .get("errorText")
            .and_then(Value::as_str)
            .is_some_and(|error| !error.is_empty())
        {
            self.page_unreadable = true;
            return Err(BrowserError::NavigationFailed);
        }
        let frames = self.wait_for_load()?;
        let top = frames.first().ok_or(BrowserError::PageUnavailable)?;
        let origin = Origin::parse(&top.security_origin)
            .or_else(|_| Origin::parse(&top.url))
            .map_err(|_| BrowserError::NavigationFailed)?;
        self.reset_document_state(origin.clone())?;
        Ok(origin)
    }

    /// Returns only visible page text, never screenshots, DOM, scripts,
    /// cookies or storage. While secrets are present the page is unreadable;
    /// afterwards any known secret echo (plain or encoded/split) fails closed.
    pub fn read_visible_text(&mut self) -> Result<Zeroizing<String>, BrowserError> {
        if self.secret_present {
            return Err(BrowserError::SecretsOnScreen);
        }
        if self.page_unreadable {
            return Err(BrowserError::PageUnreadable);
        }
        self.ensure_frames()?;
        let frames = self.frame_tree()?;
        let mut texts = Vec::new();
        for frame in &frames {
            let context = match self.context_for_frame(&frame.id) {
                Ok(context) => context,
                Err(_) => continue,
            };
            let value = self.eval_value(
                context,
                "(document.body ? document.body.innerText : '')",
            )?;
            if let Some(text) = value.as_str() {
                texts.push(text.to_owned());
            }
        }
        let joined = Zeroizing::new(texts.join("\n"));
        if self.known.contains(&joined) {
            return Err(BrowserError::SecretDisclosureBlocked);
        }
        Ok(self.known.mask(&joined))
    }

    pub fn inspect_click(&mut self, selector: &str) -> Result<ClickObservation, BrowserError> {
        let current = self
            .current_origin
            .clone()
            .ok_or(BrowserError::PageUnavailable)?;
        if self.page_unreadable && !self.secret_present {
            return Err(BrowserError::PageUnreadable);
        }
        let (tag, input_type, text, name, _) =
            self.inspect_element(selector, &current)?;
        let control = SensitiveControl::classify_click(&tag, &input_type, &text, &name);
        Ok(ClickObservation {
            control,
            origin: current,
        })
    }

    /// Performs a click only if the re-read control classification still
    /// matches the policy decision made by the caller.
    pub fn perform_click(
        &mut self,
        selector: &str,
        expected: Option<SensitiveControl>,
    ) -> Result<Option<Origin>, BrowserError> {
        let current = self
            .current_origin
            .clone()
            .ok_or(BrowserError::PageUnavailable)?;
        if self.page_unreadable && !self.secret_present {
            return Err(BrowserError::PageUnreadable);
        }
        let (tag, input_type, text, name, context) =
            self.inspect_element(selector, &current)?;
        let control = SensitiveControl::classify_click(&tag, &input_type, &text, &name);
        if control != expected {
            return Err(BrowserError::PageChanged);
        }
        let selector_json =
            serde_json::to_string(selector).map_err(|_| BrowserError::InvalidSelector)?;
        let slot = "click-target";
        self.eval_value(
            context,
            &format!(
                "(() => {{
                    const state = globalThis.__atlasKeepState;
                    if (!state || state.doc !== document) return 'document';
                    const el = document.querySelector({selector_json});
                    if (!el || !el.isConnected) return 'missing';
                    state.clickTarget = el;
                    return 'ok';
                }})()"
            ),
        )?;
        let before_loader = self.top_loader_id()?;
        self.eval_value(
            context,
            format!(
                "(() => {{
                    const state = globalThis.__atlasKeepState;
                    const el = state && state.clickTarget;
                    if (!el || !el.isConnected) return 'missing';
                    el.click();
                    return 'ok';
                }})()"
            )
            .as_str(),
        )?;
        self.model_touched = true;
        if self.wait_for_navigation_change(&before_loader)? {
            let frames = self.wait_for_load()?;
            let top = frames.first().ok_or(BrowserError::PageUnavailable)?;
            let origin = Origin::parse(&top.security_origin)
                .or_else(|_| Origin::parse(&top.url))
                .unwrap_or(current);
            self.reset_document_state(origin.clone())?;
            return Ok(Some(origin));
        }
        Ok(None)
    }

    pub fn type_non_secret(&mut self, selector: &str, text: &str) -> Result<(), BrowserError> {
        if self.secret_present || self.page_unreadable {
            return Err(BrowserError::PageUnreadable);
        }
        if text.len() > MAX_NON_SECRET_BYTES
            || text.chars().any(|character| character.is_control())
            || self.known.contains(text)
        {
            return Err(BrowserError::UnsafeInput);
        }
        let current = self
            .current_origin
            .clone()
            .ok_or(BrowserError::PageUnavailable)?;
        let (tag, input_type, _text, name, context) = self.inspect_element(selector, &current)?;
        let descriptor = self.field_descriptor(selector, &current)?;
        if !FieldKind::NonSecretText.expects_input_type(&input_type, &tag)
            || descriptor.sensitive_attributes
        {
            return Err(BrowserError::UnsafeField);
        }
        let _ = name;
        let slot = "type-target";
        self.stage_field(context, selector, slot)?;
        for character in text.chars() {
            self.focus_and_verify(context, slot)?;
            let mut buffer = [0_u8; 4];
            let encoded = character.encode_utf8(&mut buffer);
            self.cdp.call("Input.insertText", json!({"text": encoded}))?;
            self.verify_focus(context, slot)?;
        }
        self.model_touched = true;
        Ok(())
    }

    pub fn fill_private(
        &mut self,
        approved_origin: &Origin,
        fields: &[PrivateField],
        stop: &AtomicBool,
    ) -> Result<PrivateFillReceipt, PrivateFillFailure> {
        if fields.is_empty() {
            return Err(PrivateFillFailure {
                error: BrowserError::UnsafeField,
                secret_typed: false,
            });
        }
        if stop.load(Ordering::SeqCst) {
            return Err(PrivateFillFailure {
                error: BrowserError::Cancelled,
                secret_typed: false,
            });
        }
        if self.page_unreadable && !self.secret_present {
            return Err(PrivateFillFailure {
                error: BrowserError::PageUnreadable,
                secret_typed: false,
            });
        }
        for field in fields {
            if validate_selector(&field.selector).is_err() || field.value.len() > 4096 {
                return Err(PrivateFillFailure {
                    error: BrowserError::InvalidSelector,
                    secret_typed: false,
                });
            }
        }
        if self.model_touched {
            if let Err(error) = self.reload() {
                return Err(PrivateFillFailure {
                    error,
                    secret_typed: false,
                });
            }
        }

        let preflight = (|| -> Result<_, BrowserError> {
            let current = self
                .current_origin
                .clone()
                .ok_or(BrowserError::PageUnavailable)?;
            if !current.matches(approved_origin) {
                return Err(BrowserError::WrongFrameOrigin);
            }
            if self.has_closed_shadow_root()? {
                return Err(BrowserError::ClosedShadowRoot);
            }
            self.ensure_frames()?;
            let fingerprint = self.frame_fingerprint()?;
            let frames = self.frame_tree()?;
            if frames.is_empty() {
                return Err(BrowserError::PageUnavailable);
            }
            let mut staged = Vec::with_capacity(fields.len());
            for (index, field) in fields.iter().enumerate() {
                let mut matched: Option<(u32, usize)> = None;
                let mut total = 0_usize;
                for frame in &frames {
                    let frame_origin = Origin::parse(&frame.security_origin);
                    let frame_matches = frame_origin
                        .as_ref()
                        .map(|origin| origin.matches(approved_origin))
                        .unwrap_or(false);
                    let context = self.context_for_frame(&frame.id)?;
                    let slot = format!("field-{index}");
                    let observation = self.query_and_stage_field(context, &field.selector, &slot)?;
                    if observation.count > 0 {
                        if !frame_matches {
                            return Err(BrowserError::WrongFrameOrigin);
                        }
                        total += observation.count;
                        if total > 1 {
                            return Err(BrowserError::AmbiguousField);
                        }
                        matched = Some((context, index));
                    }
                }
                let Some((context, _)) = matched else {
                    return Err(BrowserError::FieldNotFound);
                };
                let target = self.stage_field(context, &field.selector, &format!("field-{index}"))?;
                validate_field_descriptor(field.kind, &target)?;
                staged.push((context, format!("field-{index}")));
            }
            if self.frame_fingerprint()? != fingerprint {
                return Err(BrowserError::DocumentChanged);
            }
            Ok((staged, fingerprint))
        })();
        let (staged, fingerprint) = match preflight {
            Ok(value) => value,
            Err(error) => {
                return Err(PrivateFillFailure {
                    error,
                    secret_typed: false,
                });
            }
        };

        if self
            .cdp
            .call(
                "Emulation.setScriptExecutionDisabled",
                json!({"value": true}),
            )
            .is_err()
        {
            return Err(PrivateFillFailure {
                error: BrowserError::ScriptControlFailed,
                secret_typed: false,
            });
        }
        self.scripts_disabled = true;
        self.secret_present = true;
        self.page_unreadable = true;
        for field in fields {
            if field.sensitive {
                self.known.add(field.value.as_str());
            }
        }

        let mut secret_typed = false;
        for (field, (context, slot)) in fields.iter().zip(staged.iter()) {
            if stop.load(Ordering::SeqCst) {
                return Err(PrivateFillFailure {
                    error: BrowserError::Cancelled,
                    secret_typed,
                });
            }
            if self.frame_fingerprint().map_err(|error| {
                PrivateFillFailure {
                    error,
                    secret_typed,
                }
            })? != fingerprint
            {
                return Err(PrivateFillFailure {
                    error: BrowserError::DocumentChanged,
                    secret_typed,
                });
            }
            self.focus_and_verify(*context, slot).map_err(|error| {
                PrivateFillFailure {
                    error,
                    secret_typed,
                }
            })?;
            for character in field.value.chars() {
                if stop.load(Ordering::SeqCst) {
                    return Err(PrivateFillFailure {
                        error: BrowserError::Cancelled,
                        secret_typed,
                    });
                }
                if self
                    .frame_fingerprint()
                    .map_err(|error| PrivateFillFailure {
                        error,
                        secret_typed,
                    })?
                    != fingerprint
                {
                    return Err(PrivateFillFailure {
                        error: BrowserError::DocumentChanged,
                        secret_typed,
                    });
                }
                self.verify_focus(*context, slot)
                    .map_err(|error| PrivateFillFailure {
                        error,
                        secret_typed,
                    })?;
                let mut buffer = [0_u8; 4];
                let encoded = character.encode_utf8(&mut buffer);
                self.cdp
                    .call("Input.insertText", json!({"text": encoded}))
                    .map_err(|error| PrivateFillFailure {
                        error,
                        secret_typed,
                    })?;
                if field.sensitive || field.kind.is_secret_field() {
                    secret_typed = true;
                }
                self.verify_focus(*context, slot)
                    .map_err(|error| PrivateFillFailure {
                        error,
                        secret_typed,
                    })?;
            }
        }
        if stop.load(Ordering::SeqCst) {
            return Err(PrivateFillFailure {
                error: BrowserError::Cancelled,
                secret_typed,
            });
        }
        Ok(PrivateFillReceipt {
            fields_filled: fields.len(),
        })
    }

    fn reset_document_state(&mut self, origin: Origin) -> Result<(), BrowserError> {
        self.cdp
            .call(
                "Emulation.setScriptExecutionDisabled",
                json!({"value": false}),
            )
            .map_err(|_| BrowserError::ScriptControlFailed)?;
        self.scripts_disabled = false;
        self.secret_present = false;
        self.page_unreadable = false;
        self.model_touched = false;
        self.current_origin = Some(origin);
        self.frame_contexts.clear();
        Ok(())
    }

    fn wait_for_load(&mut self) -> Result<Vec<FrameInfo>, BrowserError> {
        let deadline = Instant::now() + LOAD_TIMEOUT;
        loop {
            if let Ok(frames) = self.frame_tree() {
                if let Some(top) = frames.first() {
                    if let Ok(context) = self.context_for_frame(&top.id) {
                        if let Ok(value) = self.eval_value(context, "document.readyState") {
                            if value.as_str() == Some("complete") {
                                return Ok(frames);
                            }
                        }
                    }
                }
            }
            if Instant::now() >= deadline {
                return Err(BrowserError::PageNotReady);
            }
            thread::sleep(POLL_INTERVAL);
        }
    }

    fn wait_for_navigation_change(&mut self, before_loader: &str) -> Result<bool, BrowserError> {
        let deadline = Instant::now() + Duration::from_millis(1500);
        loop {
            let loader = self.top_loader_id()?;
            if loader != before_loader {
                return Ok(true);
            }
            if Instant::now() >= deadline {
                return Ok(false);
            }
            thread::sleep(POLL_INTERVAL);
        }
    }

    fn top_loader_id(&mut self) -> Result<String, BrowserError> {
        self.frame_tree()?
            .into_iter()
            .next()
            .map(|frame| frame.loader_id)
            .ok_or(BrowserError::PageUnavailable)
    }

    fn frame_tree(&mut self) -> Result<Vec<FrameInfo>, BrowserError> {
        let tree = self.cdp.call("Page.getFrameTree", json!({}))?;
        let root = tree
            .get("frameTree")
            .ok_or(BrowserError::PageUnavailable)?;
        let mut frames = Vec::new();
        collect_frames(root, &mut frames)?;
        Ok(frames)
    }

    fn frame_fingerprint(&mut self) -> Result<Vec<(String, String)>, BrowserError> {
        let mut frames = self
            .frame_tree()?
            .into_iter()
            .map(|frame| (frame.id, frame.loader_id))
            .collect::<Vec<_>>();
        frames.sort();
        Ok(frames)
    }

    fn ensure_frames(&mut self) -> Result<(), BrowserError> {
        let frames = self.frame_tree()?;
        self.frame_contexts
            .retain(|frame_id, _| frames.iter().any(|frame| &frame.id == frame_id));
        for frame in &frames {
            if !self.frame_contexts.contains_key(&frame.id) {
                let context = self.create_isolated_world(&frame.id)?;
                self.frame_contexts.insert(frame.id.clone(), context);
            }
        }
        Ok(())
    }

    fn context_for_frame(&mut self, frame_id: &str) -> Result<u32, BrowserError> {
        if let Some(context) = self.frame_contexts.get(frame_id) {
            return Ok(*context);
        }
        let context = self.create_isolated_world(frame_id)?;
        self.frame_contexts.insert(frame_id.to_owned(), context);
        Ok(context)
    }

    fn create_isolated_world(&mut self, frame_id: &str) -> Result<u32, BrowserError> {
        let result = self.cdp.call(
            "Page.createIsolatedWorld",
            json!({
                "frameId": frame_id,
                "worldName": "atlas-keep-isolated",
                "grantUniveralAccess": false
            }),
        )?;
        result
            .get("executionContextId")
            .and_then(Value::as_u64)
            .and_then(|value| u32::try_from(value).ok())
            .ok_or(BrowserError::PageUnavailable)
    }

    fn eval_value(&mut self, context_id: u32, expression: &str) -> Result<Value, BrowserError> {
        let result = self.cdp.call(
            "Runtime.evaluate",
            json!({
                "contextId": context_id,
                "expression": expression,
                "returnByValue": true,
                "awaitPromise": false,
                "silent": true
            }),
        )?;
        if result.get("exceptionDetails").is_some() {
            return Err(BrowserError::PageUnavailable);
        }
        let remote = result
            .get("result")
            .ok_or(BrowserError::PageUnavailable)?;
        if remote.get("subtype").and_then(Value::as_str) == Some("error") {
            return Err(BrowserError::PageUnavailable);
        }
        Ok(remote.get("value").cloned().unwrap_or(Value::Null))
    }

    fn query_and_stage_field(
        &mut self,
        context_id: u32,
        selector: &str,
        slot: &str,
    ) -> Result<FieldObservation, BrowserError> {
        let selector_json =
            serde_json::to_string(selector).map_err(|_| BrowserError::InvalidSelector)?;
        let slot_json =
            serde_json::to_string(slot).map_err(|_| BrowserError::InvalidSelector)?;
        let script = format!(
            "(() => {{
                const state = globalThis.__atlasKeepState || (globalThis.__atlasKeepState = {{ doc: document, slots: new Map() }});
                if (state.doc !== document) return {{ error: 'document' }};
                const selector = {selector_json};
                const matches = [];
                const walk = (root) => {{
                    const all = root.querySelectorAll('*');
                    for (const el of all) {{
                        if (el.matches(selector)) matches.push(el);
                        if (el.shadowRoot) walk(el.shadowRoot);
                    }}
                }};
                walk(document);
                const first = matches[0] || null;
                if (first) state.slots.set({slot_json}, first);
                return {{
                    count: matches.length,
                    tag: first ? first.tagName.toLowerCase() : '',
                    type: first ? (first.getAttribute('type') || '').toLowerCase() : '',
                    disabled: first ? !!first.disabled : false,
                    readOnly: first ? !!first.readOnly : false,
                    editable: first ? (first.isContentEditable === true) : false,
                    visible: first ? (() => {{
                        const rect = first.getBoundingClientRect();
                        const style = getComputedStyle(first);
                        return rect.width > 0 && rect.height > 0 && style.visibility !== 'hidden' && style.display !== 'none';
                    }})() : false
                }};
            }})()"
        );
        let value = self.eval_value(context_id, &script)?;
        if value.get("error").and_then(Value::as_str) == Some("document") {
            return Err(BrowserError::DocumentChanged);
        }
        let count = value
            .get("count")
            .and_then(Value::as_u64)
            .ok_or(BrowserError::PageUnavailable)? as usize;
        Ok(FieldObservation {
            count,
            tag: value
                .get("tag")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned(),
            input_type: value
                .get("type")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned(),
            disabled: value.get("disabled").and_then(Value::as_bool).unwrap_or(true),
            read_only: value.get("readOnly").and_then(Value::as_bool).unwrap_or(true),
            editable: value.get("editable").and_then(Value::as_bool).unwrap_or(false),
            visible: value.get("visible").and_then(Value::as_bool).unwrap_or(false),
        })
    }

    fn field_descriptor(
        &mut self,
        selector: &str,
        approved_origin: &Origin,
    ) -> Result<FieldMetadata, BrowserError> {
        let (_, _, _, _, context) = self.inspect_element(selector, approved_origin)?;
        let selector_json =
            serde_json::to_string(selector).map_err(|_| BrowserError::InvalidSelector)?;
        let value = self.eval_value(
            context,
            &format!(
                "(() => {{
                    const el = document.querySelector({selector_json});
                    if (!el) return null;
                    return {{
                        tag: el.tagName.toLowerCase(),
                        type: (el.getAttribute('type') || '').toLowerCase(),
                        autocomplete: (el.getAttribute('autocomplete') || '').toLowerCase(),
                        name: (el.getAttribute('name') || '').toLowerCase(),
                        id: (el.getAttribute('id') || '').toLowerCase()
                    }};
                }})()"
            ),
        )?;
        if value.is_null() {
            return Err(BrowserError::FieldNotFound);
        }
        let autocomplete = value
            .get("autocomplete")
            .and_then(Value::as_str)
            .unwrap_or("");
        let name = value.get("name").and_then(Value::as_str).unwrap_or("");
        let id = value.get("id").and_then(Value::as_str).unwrap_or("");
        let sensitive_attributes = [
            autocomplete,
            name,
            id,
        ]
        .iter()
        .any(|value| {
            let value = value.to_ascii_lowercase();
            [
                "password",
                "passwd",
                "pwd",
                "cvv",
                "cvc",
                "cc-number",
                "card",
                "otp",
                "one-time",
                "2fa",
            ]
            .iter()
            .any(|needle| value.contains(needle))
        });
        Ok(FieldMetadata {
            sensitive_attributes,
        })
    }

    fn stage_field(
        &mut self,
        context_id: u32,
        selector: &str,
        slot: &str,
    ) -> Result<FieldObservation, BrowserError> {
        self.query_and_stage_field(context_id, selector, slot)?;
        let slot_json = serde_json::to_string(slot).map_err(|_| BrowserError::InvalidSelector)?;
        let value = self.eval_value(
            context_id,
            &format!(
                "(() => {{
                    const state = globalThis.__atlasKeepState;
                    if (!state || state.doc !== document) return {{ error: 'document' }};
                    const el = state.slots.get({slot_json});
                    if (!el || !el.isConnected) return {{ error: 'missing' }};
                    const rect = el.getBoundingClientRect();
                    const style = getComputedStyle(el);
                    return {{
                        count: 1,
                        tag: el.tagName.toLowerCase(),
                        type: (el.getAttribute('type') || '').toLowerCase(),
                        disabled: !!el.disabled,
                        readOnly: !!el.readOnly,
                        editable: el.isContentEditable === true,
                        visible: rect.width > 0 && rect.height > 0 && style.visibility !== 'hidden' && style.display !== 'none'
                    }};
                }})()"
            ),
        )?;
        if value.get("error").and_then(Value::as_str) == Some("missing") {
            return Err(BrowserError::FieldNotFound);
        }
        if value.get("error").and_then(Value::as_str) == Some("document") {
            return Err(BrowserError::DocumentChanged);
        }
        Ok(FieldObservation {
            count: 1,
            tag: value
                .get("tag")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned(),
            input_type: value
                .get("type")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned(),
            disabled: value.get("disabled").and_then(Value::as_bool).unwrap_or(true),
            read_only: value.get("readOnly").and_then(Value::as_bool).unwrap_or(true),
            editable: value.get("editable").and_then(Value::as_bool).unwrap_or(false),
            visible: value.get("visible").and_then(Value::as_bool).unwrap_or(false),
        })
    }

    fn focus_and_verify(&mut self, context_id: u32, slot: &str) -> Result<(), BrowserError> {
        let slot_json = serde_json::to_string(slot).map_err(|_| BrowserError::InvalidSelector)?;
        let value = self.eval_value(
            context_id,
            &format!(
                "(() => {{
                    const state = globalThis.__atlasKeepState;
                    if (!state || state.doc !== document) return 'document';
                    const el = state.slots.get({slot_json});
                    if (!el || !el.isConnected) return 'missing';
                    el.focus();
                    const active = (() => {{
                        let node = document.activeElement;
                        while (node && node.shadowRoot && node.shadowRoot.activeElement) {{
                            node = node.shadowRoot.activeElement;
                        }}
                        return node;
                    }})();
                    return active === el ? 'ok' : 'focus';
                }})()"
            ),
        )?;
        match value.as_str() {
            Some("ok") => Ok(()),
            Some("document") => Err(BrowserError::DocumentChanged),
            Some("focus") => Err(BrowserError::FocusLost),
            _ => Err(BrowserError::FieldNotFound),
        }
    }

    fn verify_focus(&mut self, context_id: u32, slot: &str) -> Result<(), BrowserError> {
        let slot_json = serde_json::to_string(slot).map_err(|_| BrowserError::InvalidSelector)?;
        let value = self.eval_value(
            context_id,
            &format!(
                "(() => {{
                    const state = globalThis.__atlasKeepState;
                    if (!state || state.doc !== document) return 'document';
                    const el = state.slots.get({slot_json});
                    if (!el || !el.isConnected) return 'missing';
                    const active = (() => {{
                        let node = document.activeElement;
                        while (node && node.shadowRoot && node.shadowRoot.activeElement) {{
                            node = node.shadowRoot.activeElement;
                        }}
                        return node;
                    }})();
                    return active === el ? 'ok' : 'focus';
                }})()"
            ),
        )?;
        match value.as_str() {
            Some("ok") => Ok(()),
            Some("document") => Err(BrowserError::DocumentChanged),
            Some("focus") => Err(BrowserError::FocusLost),
            _ => Err(BrowserError::FieldNotFound),
        }
    }

    fn inspect_element(
        &mut self,
        selector: &str,
        expected_origin: &Origin,
    ) -> Result<(String, String, String, String, u32), BrowserError> {
        validate_selector(selector)?;
        self.ensure_frames()?;
        let frames = self.frame_tree()?;
        let mut found: Option<(String, String, String, String, u32)> = None;
        let mut total = 0_usize;
        for frame in &frames {
            let frame_origin = Origin::parse(&frame.security_origin);
            let matches_origin = frame_origin
                .as_ref()
                .map(|origin| origin.matches(expected_origin))
                .unwrap_or(false);
            let context = self.context_for_frame(&frame.id)?;
            let selector_json =
                serde_json::to_string(selector).map_err(|_| BrowserError::InvalidSelector)?;
            let value = self.eval_value(
                context,
                &format!(
                    "(() => {{
                        const matches = [];
                        const walk = (root) => {{
                            const all = root.querySelectorAll('*');
                            for (const el of all) {{
                                if (el.matches({selector_json})) matches.push(el);
                                if (el.shadowRoot) walk(el.shadowRoot);
                            }}
                        }};
                        walk(document);
                        const first = matches[0] || null;
                        return {{
                            count: matches.length,
                            tag: first ? first.tagName.toLowerCase() : '',
                            type: first ? (first.getAttribute('type') || '').toLowerCase() : '',
                            text: first ? (first.innerText || first.value || '') : '',
                            name: first ? (first.getAttribute('name') || first.getAttribute('id') || '') : ''
                        }};
                    }})()"
                ),
            )?;
            let count = value
                .get("count")
                .and_then(Value::as_u64)
                .ok_or(BrowserError::PageUnavailable)? as usize;
            if count == 0 {
                continue;
            }
            if !matches_origin {
                return Err(BrowserError::WrongFrameOrigin);
            }
            total += count;
            if total > 1 {
                return Err(BrowserError::AmbiguousField);
            }
            found = Some((
                value
                    .get("tag")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned(),
                value
                    .get("type")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned(),
                value
                    .get("text")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned(),
                value
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned(),
                context,
            ));
        }
        found.ok_or(BrowserError::FieldNotFound)
    }

    fn has_closed_shadow_root(&mut self) -> Result<bool, BrowserError> {
        let document = self.cdp.call(
            "DOM.getDocument",
            json!({"depth": -1, "pierce": true}),
        )?;
        Ok(json_contains_closed_shadow(&document))
    }
}

struct FieldObservation {
    count: usize,
    tag: String,
    input_type: String,
    disabled: bool,
    read_only: bool,
    editable: bool,
    visible: bool,
}

struct FieldMetadata {
    sensitive_attributes: bool,
}

fn validate_field_descriptor(kind: FieldKind, field: &FieldObservation) -> Result<(), BrowserError> {
    if field.disabled || field.read_only || !field.visible {
        return Err(BrowserError::UnsafeField);
    }
    if kind == FieldKind::NonSecretText {
        return Ok(());
    }
    if field.editable && field.tag != "input" {
        return Err(BrowserError::UnsafeField);
    }
    if !kind.expects_input_type(&field.input_type, &field.tag) {
        return Err(BrowserError::UnsafeField);
    }
    Ok(())
}

fn validate_selector(selector: &str) -> Result<(), BrowserError> {
    if selector.is_empty()
        || selector.len() > MAX_SELECTOR_BYTES
        || selector.chars().any(|character| character.is_control())
    {
        return Err(BrowserError::InvalidSelector);
    }
    Ok(())
}

fn validate_navigation_url(input: &str, policy: BrowserPolicy) -> Result<Url, BrowserError> {
    if input.is_empty() || input.len() > 4096 || input.chars().any(char::is_control) {
        return Err(BrowserError::InvalidUrl);
    }
    let url = Url::parse(input).map_err(|_| BrowserError::InvalidUrl)?;
    if !matches!(url.scheme(), "http" | "https")
        || !url.username().is_empty()
        || url.password().is_some()
        || url.host().is_none()
    {
        return Err(BrowserError::InvalidUrl);
    }
    let host = url.host_str().ok_or(BrowserError::InvalidUrl)?;
    if !policy.allow_loopback && !destination_is_public(host, url.port_or_known_default()) {
        return Err(BrowserError::DestinationDenied);
    }
    Ok(url)
}

fn destination_is_public(host: &str, port: Option<u16>) -> bool {
    let lower = host.to_ascii_lowercase();
    if lower == "localhost" || lower.ends_with(".localhost") || lower.ends_with(".local") {
        return false;
    }
    if let Ok(address) = lower.parse::<std::net::IpAddr>() {
        return is_public_ip(address);
    }
    let Some(port) = port else {
        return false;
    };
    let Ok(addresses) = (lower.as_str(), port).to_socket_addrs() else {
        return false;
    };
    let mut saw_any = false;
    for address in addresses {
        saw_any = true;
        if !is_public_ip(address.ip()) {
            return false;
        }
    }
    saw_any
}

fn is_public_ip(address: std::net::IpAddr) -> bool {
    match address {
        std::net::IpAddr::V4(address) => {
            let octets = address.octets();
            !(address.is_private()
                || address.is_loopback()
                || address.is_link_local()
                || address.is_broadcast()
                || address.is_documentation()
                || address.is_unspecified()
                || address.is_multicast()
                || octets[0] == 0
                || (octets[0] == 100 && (64..=127).contains(&octets[1])))
        }
        std::net::IpAddr::V6(address) => {
            !(address.is_loopback()
                || address.is_unspecified()
                || address.is_multicast()
                || address.is_unique_local()
                || address.is_unicast_link_local())
        }
    }
}

fn url_origin_matches_approved(url: &Url, origin: &Origin) -> bool {
    let Ok(parsed) = Origin::parse(url.as_str()) else {
        return false;
    };
    parsed.matches(origin)
}

fn collect_frames(node: &Value, output: &mut Vec<FrameInfo>) -> Result<(), BrowserError> {
    let frame = node.get("frame").ok_or(BrowserError::PageUnavailable)?;
    let id = frame
        .get("id")
        .and_then(Value::as_str)
        .ok_or(BrowserError::PageUnavailable)?
        .to_owned();
    let loader_id = frame
        .get("loaderId")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let url = frame
        .get("url")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let security_origin = frame
        .get("securityOrigin")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let parent_id = frame
        .get("parentId")
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);
    output.push(FrameInfo {
        id,
        parent_id,
        loader_id,
        url,
        security_origin,
    });
    if let Some(children) = node.get("childFrames").and_then(Value::as_array) {
        for child in children {
            collect_frames(child, output)?;
        }
    }
    Ok(())
}

fn json_contains_closed_shadow(value: &Value) -> bool {
    match value {
        Value::Object(map) => {
            if map.get("shadowRootType").and_then(Value::as_str) == Some("closed") {
                return true;
            }
            map.values().any(json_contains_closed_shadow)
        }
        Value::Array(values) => values.iter().any(json_contains_closed_shadow),
        _ => false,
    }
}

/// Emits only value-free lifecycle metadata for browser checks; page content
/// and field values are never parameters to this helper.
pub fn audit_browser_event(
    audit: &mut AuditLog,
    operation_id: &str,
    action: &str,
    task: &str,
    item: &str,
    origin: Option<Origin>,
    outcome: AuditOutcome,
) {
    if let Ok(record) = AuditRecord::new(
        operation_id,
        action,
        task,
        item,
        origin,
        AuditRoute::ModelRequest,
        outcome,
    ) {
        let _ = audit.append(&record);
    }
}

impl Drop for ChromeBrowser {
    fn drop(&mut self) {
        let _ = &mut self.cdp;
    }
}

#[allow(dead_code)]
fn _zeroize_all(mut value: String) {
    value.zeroize();
}
