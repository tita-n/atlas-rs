use std::fs;
use std::os::unix::fs::{symlink, FileTypeExt, PermissionsExt};
use std::path::Path;
use std::time::Duration;

use atlas_core::config::Config;
use atlas_core::paths::{AtlasPaths, XdgEnv};
use atlas_core::protocol::{ErrorCode, Method, Request, Response, ResponseResult};
use atlas_daemon::{Daemon, DaemonError};
use futures_util::{SinkExt, StreamExt};
use tokio::net::UnixStream;
use tokio_util::codec::{Framed, LinesCodec};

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

type Client = Framed<UnixStream, LinesCodec>;

async fn connect(path: &Path) -> Client {
    let stream = UnixStream::connect(path).await.expect("connect to daemon");
    Framed::new(stream, LinesCodec::new_with_max_length(1024 * 1024))
}

async fn request(client: &mut Client, request: &Request) -> Response {
    let line = serde_json::to_string(request).expect("encode request");
    client.send(line).await.expect("send request");
    let line = client
        .next()
        .await
        .expect("response frame")
        .expect("response line");
    Response::parse(&line).expect("valid response")
}

async fn send_raw(client: &mut Client, line: &str) -> Response {
    client.send(line.to_owned()).await.expect("send raw line");
    let line = client
        .next()
        .await
        .expect("response frame")
        .expect("response line");
    Response::parse(&line).expect("valid response")
}

async fn await_daemon(handle: tokio::task::JoinHandle<Result<(), DaemonError>>) {
    let result = tokio::time::timeout(Duration::from_secs(5), handle)
        .await
        .expect("daemon should stop promptly")
        .expect("daemon task should not panic");
    result.expect("daemon should serve without error");
}

#[tokio::test]
async fn serves_protocol_status_and_clean_shutdown() {
    let root = tempfile::tempdir().expect("tempdir");
    let paths = temp_paths(root.path());
    paths.ensure_private_dirs().expect("private dirs");
    let socket = paths.socket_file();

    let daemon = Daemon::bind(&paths, Config::default()).expect("bind daemon");
    let metadata = fs::symlink_metadata(&socket).expect("socket exists");
    assert!(metadata.file_type().is_socket());
    assert_eq!(metadata.permissions().mode() & 0o777, 0o600);

    let handle = tokio::spawn(daemon.serve());
    let mut client = connect(&socket).await;

    let pong = request(&mut client, &Request::new(1, Method::Ping)).await;
    assert_eq!(pong.id, 1);
    assert_eq!(pong.result, Some(ResponseResult::Pong));
    assert!(pong.error.is_none());

    let status = request(&mut client, &Request::new(2, Method::Status)).await;
    assert_eq!(status.id, 2);
    match status.result {
        Some(ResponseResult::Status(info)) => {
            assert_eq!(info.daemon_version, env!("CARGO_PKG_VERSION"));
            assert_eq!(info.protocol_version, atlas_core::PROTOCOL_VERSION);
            assert_eq!(info.pid, std::process::id());
            assert_eq!(info.schema_version, atlas_memory::SCHEMA_VERSION);
            assert_eq!(info.state, atlas_core::state::AssistantState::Idle);
            assert!(info.started_at > 0);
        }
        other => panic!("unexpected status result: {other:?}"),
    }

    let malformed = send_raw(&mut client, "{not valid json").await;
    assert_eq!(malformed.id, 0);
    assert_eq!(
        malformed.error.map(|error| error.code),
        Some(ErrorCode::InvalidJson)
    );
    let after_malformed = request(&mut client, &Request::new(3, Method::Ping)).await;
    assert_eq!(after_malformed.result, Some(ResponseResult::Pong));

    let future_version = Request {
        version: 2,
        id: 4,
        method: Method::Ping,
        message: None,
        memory: None,
        task_scope: None,
    };
    let error = request(&mut client, &future_version).await;
    assert_eq!(error.id, 4);
    assert_eq!(
        error.error.map(|error| error.code),
        Some(ErrorCode::UnsupportedVersion)
    );

    let unknown_method = send_raw(&mut client, r#"{"version":1,"id":5,"method":"reboot"}"#).await;
    assert_eq!(unknown_method.id, 5);
    assert_eq!(
        unknown_method.error.map(|error| error.code),
        Some(ErrorCode::UnknownMethod)
    );

    let shutdown = request(&mut client, &Request::new(6, Method::Shutdown)).await;
    assert_eq!(shutdown.id, 6);
    assert_eq!(shutdown.result, Some(ResponseResult::Shutdown));
    drop(client);

    await_daemon(handle).await;
    assert!(!socket.exists(), "socket must be removed on shutdown");
    assert!(paths.database_file().exists());
    assert_eq!(
        fs::metadata(paths.database_file())
            .expect("db metadata")
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
}

#[tokio::test]
async fn rejects_oversized_messages_without_killing_the_daemon() {
    let root = tempfile::tempdir().expect("tempdir");
    let paths = temp_paths(root.path());
    paths.ensure_private_dirs().expect("private dirs");
    let socket = paths.socket_file();
    let config =
        Config::from_toml_str("[protocol]\nmax_message_bytes = 256\n").expect("small limit config");

    let daemon = Daemon::bind(&paths, config).expect("bind daemon");
    let handle = tokio::spawn(daemon.serve());

    let mut client = connect(&socket).await;
    let response = send_raw(&mut client, &"x".repeat(300)).await;
    assert_eq!(response.id, 0);
    assert_eq!(
        response.error.map(|error| error.code),
        Some(ErrorCode::OversizedMessage)
    );
    drop(client);

    let mut client = connect(&socket).await;
    let pong = request(&mut client, &Request::new(1, Method::Ping)).await;
    assert_eq!(pong.result, Some(ResponseResult::Pong));
    let shutdown = request(&mut client, &Request::new(2, Method::Shutdown)).await;
    assert_eq!(shutdown.result, Some(ResponseResult::Shutdown));

    await_daemon(handle).await;
    assert!(!socket.exists());
}

#[tokio::test]
async fn replaces_stale_socket_but_refuses_live_daemon_and_unsafe_paths() {
    let root = tempfile::tempdir().expect("tempdir");
    let paths = temp_paths(root.path());
    paths.ensure_private_dirs().expect("private dirs");
    let socket = paths.socket_file();

    {
        let stale = std::os::unix::net::UnixListener::bind(&socket).expect("stale socket");
        drop(stale);
    }
    assert!(socket.exists());

    let daemon = Daemon::bind(&paths, Config::default()).expect("stale socket replaced");
    let handle = tokio::spawn(daemon.serve());

    let error = Daemon::bind(&paths, Config::default()).expect_err("live daemon must be refused");
    assert!(matches!(error, DaemonError::AlreadyRunning(ref path) if path == &socket));

    let mut client = connect(&socket).await;
    let pong = request(&mut client, &Request::new(1, Method::Ping)).await;
    assert_eq!(pong.result, Some(ResponseResult::Pong));
    let shutdown = request(&mut client, &Request::new(2, Method::Shutdown)).await;
    assert_eq!(shutdown.result, Some(ResponseResult::Shutdown));
    drop(client);
    await_daemon(handle).await;
    assert!(!socket.exists());

    fs::write(&socket, b"not a socket").expect("regular file");
    let error = Daemon::bind(&paths, Config::default()).expect_err("regular file refused");
    assert!(matches!(error, DaemonError::UnsafeSocket { .. }));
    assert_eq!(fs::read(&socket).expect("file preserved"), b"not a socket");
    fs::remove_file(&socket).expect("remove test file");

    let target = root.path().join("target");
    fs::write(&target, b"target").expect("target file");
    symlink(&target, &socket).expect("socket symlink");
    let error = Daemon::bind(&paths, Config::default()).expect_err("symlink refused");
    assert!(matches!(error, DaemonError::UnsafeSocket { .. }));
    assert_eq!(fs::read(&target).expect("target preserved"), b"target");
}
