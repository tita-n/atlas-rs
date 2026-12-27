use atlas_core::config::{Config, ProviderConfig, ProviderKind};
use atlas_core::paths::{AtlasPaths, XdgEnv};
use atlas_daemon::Daemon;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn temp_paths(root: &Path) -> AtlasPaths {
    AtlasPaths::resolve(&XdgEnv {
        home: Some(root.join("home")),
        xdg_config_home: Some(root.join("config")),
        xdg_data_home: Some(root.join("data")),
        xdg_cache_home: Some(root.join("cache")),
        xdg_state_home: Some(root.join("state")),
        xdg_runtime_dir: Some(root.join("runtime")),
    })
    .expect("paths")
}

fn atlas_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_atlas"))
}

fn run_atlas(root: &Path, args: &[&str]) -> Output {
    Command::new(atlas_bin())
        .args(args)
        .env("HOME", root.join("home"))
        .env("XDG_CONFIG_HOME", root.join("config"))
        .env("XDG_DATA_HOME", root.join("data"))
        .env("XDG_STATE_HOME", root.join("state"))
        .env("XDG_CACHE_HOME", root.join("cache"))
        .env("XDG_RUNTIME_DIR", root.join("runtime"))
        .env("ATLAS_NO_BROWSER", "1")
        .output()
        .expect("run atlas binary")
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn respond(content: &str) -> String {
    let body = json!({
        "id": "mock",
        "object": "chat.completion",
        "created": 1,
        "model": "mock",
        "choices": [{
            "index": 0,
            "message": {"role": "assistant", "content": content},
            "finish_reason": "stop"
        }],
        "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2}
    })
    .to_string();
    format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    )
}

fn assistant_content(request: &Value) -> String {
    let messages = request["messages"]
        .as_array()
        .expect("messages array in mock request");
    let system = messages
        .iter()
        .filter(|message| message["role"] == "system")
        .filter_map(|message| message["content"].as_str())
        .collect::<Vec<_>>()
        .join("\n");
    let last_user = messages
        .iter()
        .rev()
        .find(|message| message["role"] == "user")
        .and_then(|message| message["content"].as_str())
        .unwrap_or_default();

    if system.contains("Extract durable facts about the user") {
        if last_user.contains("Say OK.") {
            return json!({
                "facts": [
                    {"content": "User owns a dog", "quote": "I have a dog"},
                    {"content": "User said OK", "quote": "OK"},
                    {"content": "User has a parrot", "category": "misc"}
                ]
            })
            .to_string();
        }
        if last_user.contains("My name is Sam") {
            return json!({
                "facts": [
                    {
                        "content": "User is named Sam",
                        "category": "identity",
                        "quote": "My name is Sam"
                    },
                    {
                        "content": "User lives in Berlin",
                        "category": "location",
                        "quote": "I live in Berlin"
                    }
                ]
            })
            .to_string();
        }
        return json!({"facts": []}).to_string();
    }

    if system.contains("You spot standing corrections") {
        if last_user
            .to_lowercase()
            .contains("never abbreviate the project name agora")
        {
            return json!({
                "corrections": [{
                    "instruction": "Never abbreviate the project name agora",
                    "triggerTerms": ["agora", "project"]
                }]
            })
            .to_string();
        }
        return json!({"corrections": []}).to_string();
    }

    if system
        .to_lowercase()
        .contains("never abbreviate the project name agora")
    {
        return "The agora project is fine.".to_owned();
    }
    if last_user.contains("Say OK.") {
        return "OK.".to_owned();
    }
    if last_user.contains("Where do I live?") {
        if system.contains("User lives in Berlin") {
            return "You live in Berlin.".to_owned();
        }
        return "I do not know where you live.".to_owned();
    }
    "Noted.".to_owned()
}

async fn serve_mock(listener: TcpListener, captured: Arc<Mutex<Vec<Value>>>) {
    loop {
        let (mut stream, _) = match listener.accept().await {
            Ok(pair) => pair,
            Err(_) => break,
        };
        let captured = Arc::clone(&captured);
        tokio::spawn(async move {
            let mut raw = Vec::new();
            let mut buffer = [0_u8; 4096];
            let header_end = loop {
                let read = match stream.read(&mut buffer).await {
                    Ok(0) | Err(_) => return,
                    Ok(read) => read,
                };
                raw.extend_from_slice(&buffer[..read]);
                if let Some(position) = raw.windows(4).position(|window| window == b"\r\n\r\n") {
                    break position + 4;
                }
            };
            let headers = String::from_utf8_lossy(&raw[..header_end]).to_string();
            let content_length = headers
                .lines()
                .find_map(|line| {
                    let (name, value) = line.split_once(':')?;
                    if name.eq_ignore_ascii_case("content-length") {
                        value.trim().parse::<usize>().ok()
                    } else {
                        None
                    }
                })
                .unwrap_or(0);
            while raw.len() < header_end + content_length {
                let read = match stream.read(&mut buffer).await {
                    Ok(0) | Err(_) => return,
                    Ok(read) => read,
                };
                raw.extend_from_slice(&buffer[..read]);
            }
            let body = &raw[header_end..header_end + content_length];
            let request: Value = match serde_json::from_slice(body) {
                Ok(request) => request,
                Err(_) => return,
            };
            let content = assistant_content(&request);
            captured.lock().expect("captured lock").push(request);
            let response = respond(&content);
            let _ = stream.write_all(response.as_bytes()).await;
            let _ = stream.shutdown().await;
        });
    }
}

fn start_daemon_task(
    paths: &AtlasPaths,
    config: Config,
) -> tokio::task::JoinHandle<Result<(), atlas_daemon::DaemonError>> {
    let daemon = Daemon::bind(paths, config).expect("bind daemon");
    tokio::spawn(daemon.serve())
}

async fn await_daemon(handle: tokio::task::JoinHandle<Result<(), atlas_daemon::DaemonError>>) {
    let result = tokio::time::timeout(Duration::from_secs(5), handle)
        .await
        .expect("daemon should stop promptly")
        .expect("daemon task should not panic");
    result.expect("daemon should serve without error");
}

fn stop_daemon(root: &Path) {
    let stop = run_atlas(root, &["daemon", "stop"]);
    assert!(
        stop.status.success(),
        "daemon stop failed: {}",
        stderr(&stop)
    );
}

fn ask(root: &Path, message: &str) -> String {
    let output = run_atlas(root, &["ask", message]);
    assert!(
        output.status.success(),
        "atlas ask failed: stdout={} stderr={}",
        stdout(&output),
        stderr(&output)
    );
    stdout(&output)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn live_daemon_uses_memory_across_restarts() {
    let root = tempfile::tempdir().expect("tempdir");
    let paths = temp_paths(root.path());
    paths.ensure_private_dirs().expect("private dirs");

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock provider");
    let address = listener.local_addr().expect("mock address");
    let captured = Arc::new(Mutex::new(Vec::new()));
    let mock = tokio::spawn(serve_mock(listener, Arc::clone(&captured)));

    let config = Config {
        provider: Some(ProviderConfig {
            kind: ProviderKind::Openai,
            api_key: "sk-test".to_owned(),
            base_url: Some(format!("http://{address}/v1")),
            model: None,
            fallback: None,
        }),
        ..Config::default()
    };
    config.save(&paths.config_file()).expect("save config");

    let daemon = start_daemon_task(&paths, config.clone());

    // Turn 1: state facts; mocked extraction returns two quote-supported facts.
    let first = ask(root.path(), "My name is Sam and I live in Berlin.");
    assert!(first.contains("Noted."), "first turn output: {first}");
    assert!(
        first.contains("stored: facts=2 corrections=0"),
        "first turn should store two facts: {first}"
    );
    let list = run_atlas(root.path(), &["memory", "list"]);
    assert!(list.status.success(), "list failed: {}", stderr(&list));
    let listed = stdout(&list);
    assert!(listed.contains("facts: 2"), "listed: {listed}");
    assert!(listed.contains("User is named Sam"), "listed: {listed}");
    assert!(listed.contains("User lives in Berlin"), "listed: {listed}");

    // Restart daemon, then ask a question that only the persisted fact answers.
    stop_daemon(root.path());
    await_daemon(daemon).await;
    let daemon = start_daemon_task(&paths, config.clone());
    let after_restart = ask(root.path(), "Where do I live?");
    assert!(
        after_restart.contains("You live in Berlin."),
        "answer after restart: {after_restart}"
    );
    assert!(
        after_restart.contains("stored: facts=0 corrections=0"),
        "question should store no facts: {after_restart}"
    );

    // Verify the live main request after restart injected the fact and continuous history.
    {
        let requests = captured.lock().expect("captured lock");
        let main_request = requests
            .iter()
            .rev()
            .find(|request| {
                let messages = request["messages"].as_array().expect("messages");
                messages.iter().any(|message| {
                    message["role"] == "user"
                        && message["content"]
                            .as_str()
                            .is_some_and(|content| content.contains("Where do I live?"))
                }) && !messages.iter().any(|message| {
                    message["role"] == "system"
                        && message["content"].as_str().is_some_and(|content| {
                            content.contains("Extract durable facts about the user")
                                || content.contains("You spot standing corrections")
                        })
                })
            })
            .expect("main request captured");
        let messages = main_request["messages"].as_array().expect("messages");
        let joined_system = messages
            .iter()
            .filter(|message| message["role"] == "system")
            .filter_map(|message| message["content"].as_str())
            .collect::<Vec<_>>()
            .join("\n");
        assert!(
            joined_system.contains("User lives in Berlin"),
            "fact not injected into system prompt: {joined_system}"
        );
        assert!(
            messages.iter().any(|message| {
                message["role"] == "user"
                    && message["content"]
                        .as_str()
                        .is_some_and(|content| content.contains("My name is Sam"))
            }),
            "prior user message missing from continuous history: {messages:?}"
        );
        assert!(
            messages.iter().any(|message| {
                message["role"] == "assistant" && message["content"].as_str() == Some("Noted.")
            }),
            "prior assistant message missing from continuous history: {messages:?}"
        );
    }

    // "Say OK." must store zero facts even when the extractor invents quote-less facts.
    let ok = ask(root.path(), "Say OK.");
    assert!(ok.contains("OK."), "say OK output: {ok}");
    assert!(
        ok.contains("stored: facts=0 corrections=0"),
        "Say OK must store no facts: {ok}"
    );
    let list_after_ok = run_atlas(root.path(), &["memory", "list"]);
    assert!(stdout(&list_after_ok).contains("facts: 2"));

    // Correction extraction stores the correction.
    let correction_turn = ask(
        root.path(),
        "No, never abbreviate the project name agora. Write it out.",
    );
    assert!(
        correction_turn.contains("stored: facts=0 corrections=1"),
        "correction turn output: {correction_turn}"
    );
    let list_corrections = run_atlas(root.path(), &["memory", "list"]);
    let listed_corrections = stdout(&list_corrections);
    assert!(
        listed_corrections.contains("corrections: 1"),
        "listed corrections: {listed_corrections}"
    );

    // Restart again: the correction must still be injected and change the answer.
    stop_daemon(root.path());
    await_daemon(daemon).await;
    let daemon = start_daemon_task(&paths, config.clone());
    let corrected = ask(root.path(), "What is the agora project status?");
    assert!(
        corrected.contains("The agora project is fine."),
        "corrected answer: {corrected}"
    );
    {
        let requests = captured.lock().expect("captured lock");
        let main_request = requests
            .iter()
            .rev()
            .find(|request| {
                let messages = request["messages"].as_array().expect("messages");
                messages.iter().any(|message| {
                    message["role"] == "user"
                        && message["content"].as_str().is_some_and(|content| {
                            content.contains("What is the agora project status?")
                        })
                }) && !messages.iter().any(|message| {
                    message["role"] == "system"
                        && message["content"].as_str().is_some_and(|content| {
                            content.contains("Extract durable facts about the user")
                                || content.contains("You spot standing corrections")
                        })
                })
            })
            .expect("corrected main request captured");
        let joined_system = main_request["messages"]
            .as_array()
            .expect("messages")
            .iter()
            .filter(|message| message["role"] == "system")
            .filter_map(|message| message["content"].as_str())
            .collect::<Vec<_>>()
            .join("\n");
        assert!(
            joined_system.contains("Never abbreviate the project name agora"),
            "correction not injected after restart: {joined_system}"
        );
    }

    stop_daemon(root.path());
    await_daemon(daemon).await;
    mock.abort();
}
