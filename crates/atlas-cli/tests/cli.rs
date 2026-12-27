use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::Duration;

use atlas_cli::Client;
use atlas_core::config::Config;
use atlas_core::paths::{AtlasPaths, XdgEnv};
use atlas_core::protocol::{ErrorCode, Method, Request};
use atlas_daemon::Daemon;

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

fn run_atlas(root: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_atlas"))
        .args(args)
        .env("HOME", root.join("home"))
        .env("XDG_CONFIG_HOME", root.join("config"))
        .env("XDG_DATA_HOME", root.join("data"))
        .env("XDG_STATE_HOME", root.join("state"))
        .env("XDG_RUNTIME_DIR", root.join("runtime"))
        .output()
        .expect("run atlas binary")
}

async fn start_daemon(
    root: &Path,
) -> (
    tokio::task::JoinHandle<Result<(), atlas_daemon::DaemonError>>,
    PathBuf,
) {
    let paths = temp_paths(root);
    paths.ensure_private_dirs().expect("private dirs");
    let socket = paths.socket_file();
    let daemon = Daemon::bind(&paths, Config::default()).expect("bind daemon");
    let handle = tokio::spawn(daemon.serve());
    (handle, socket)
}

async fn await_daemon(handle: tokio::task::JoinHandle<Result<(), atlas_daemon::DaemonError>>) {
    let result = tokio::time::timeout(Duration::from_secs(5), handle)
        .await
        .expect("daemon should stop promptly")
        .expect("daemon task should not panic");
    assert!(result.is_ok(), "daemon returned error: {result:?}");
}

#[tokio::test]
async fn client_ping_status_and_shutdown_round_trip() {
    let root = tempfile::tempdir().expect("tempdir");
    let (handle, socket) = start_daemon(root.path()).await;

    let mut client = Client::connect(&socket, Config::default().protocol.max_message_bytes)
        .await
        .expect("connect client");
    client.ping().await.expect("ping");
    let status = client.status().await.expect("status");
    assert_eq!(status.daemon_version, env!("CARGO_PKG_VERSION"));
    assert_eq!(status.protocol_version, atlas_core::PROTOCOL_VERSION);
    assert_eq!(status.pid, std::process::id());
    assert_eq!(status.schema_version, atlas_memory::SCHEMA_VERSION);
    assert_eq!(status.state, atlas_core::state::AssistantState::Idle);

    let request = Request {
        version: 2,
        id: 77,
        method: Method::Ping,
        message: None,
        memory: None,
        task_scope: None,
    };
    let error = client
        .send_request(&request)
        .await
        .expect_err("future version must be rejected");
    assert!(matches!(
        error,
        atlas_cli::ClientError::Daemon {
            code: ErrorCode::UnsupportedVersion,
            ..
        }
    ));

    client.shutdown().await.expect("shutdown request");
    drop(client);
    await_daemon(handle).await;
    assert!(!socket.exists(), "socket removed after shutdown");

    let error = Client::connect(&socket, Config::default().protocol.max_message_bytes)
        .await
        .err()
        .expect("connection must fail after shutdown");
    assert!(matches!(error, atlas_cli::ClientError::Connect { .. }));
    assert!(error.to_string().contains("failed to connect"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn binary_connects_reports_status_and_stops_daemon() {
    let root = tempfile::tempdir().expect("tempdir");
    let (handle, socket) = start_daemon(root.path()).await;
    let root_path = root.path().to_path_buf();

    let ping = {
        let root = root_path.clone();
        tokio::task::spawn_blocking(move || run_atlas(&root, &["ping"]))
            .await
            .expect("join ping")
    };
    assert!(
        ping.status.success(),
        "ping failed: {}",
        String::from_utf8_lossy(&ping.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&ping.stdout).trim(), "pong");

    for args in [&["status"][..], &["daemon", "status"][..]] {
        let root = root_path.clone();
        let output = tokio::task::spawn_blocking(move || run_atlas(&root, args))
            .await
            .expect("join status");
        assert!(
            output.status.success(),
            "status failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(stdout.contains("state: idle"), "stdout: {stdout}");
        assert!(
            stdout.contains(&format!("daemon_version: {}", env!("CARGO_PKG_VERSION"))),
            "stdout: {stdout}"
        );
        assert!(
            stdout.contains(&format!("schema_version: {}", atlas_memory::SCHEMA_VERSION)),
            "stdout: {stdout}"
        );
    }

    let stop = {
        let root = root_path.clone();
        tokio::task::spawn_blocking(move || run_atlas(&root, &["daemon", "stop"]))
            .await
            .expect("join stop")
    };
    assert!(
        stop.status.success(),
        "stop failed: {}",
        String::from_utf8_lossy(&stop.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&stop.stdout).trim(),
        "shutdown requested"
    );
    await_daemon(handle).await;
    assert!(!socket.exists());

    let offline = {
        let root = root_path.clone();
        tokio::task::spawn_blocking(move || run_atlas(&root, &["status"]))
            .await
            .expect("join offline status")
    };
    assert!(!offline.status.success());
    let stderr = String::from_utf8_lossy(&offline.stderr);
    assert!(stderr.contains("failed to connect"), "stderr: {stderr}");
    assert!(
        stderr.contains(&socket.display().to_string()),
        "stderr should name socket: {stderr}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn binary_rejects_invalid_config_before_connecting() {
    let root = tempfile::tempdir().expect("tempdir");
    let paths = temp_paths(root.path());
    paths.ensure_private_dirs().expect("private dirs");
    std::fs::write(paths.config_file(), "[protocol]\nmax_message_bytes = 1\n").expect("bad config");

    let root_path = root.path().to_path_buf();
    let output = tokio::task::spawn_blocking(move || run_atlas(&root_path, &["status"]))
        .await
        .expect("join");
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("max_message_bytes must be between"),
        "stderr: {stderr}"
    );
    assert!(!paths.socket_file().exists());
}
