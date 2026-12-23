//! Atlas daemon: owns state, SQLite, and the client Unix socket.

use std::fs;
use std::io;
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use atlas_core::config::{Config, ConfigError};
use atlas_core::paths::{AtlasPaths, PathError};
use atlas_core::protocol::{
    ErrorCode, Method, Request, RequestParseError, Response, ResponseResult, StatusInfo,
};
use atlas_core::state::{AssistantState, AssistantStateMachine, InvalidTransition};
use atlas_core::PROTOCOL_VERSION;
use atlas_memory::{Database, MemoryError};
use futures_util::{SinkExt, StreamExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::signal::unix::{signal, SignalKind};
use tokio::sync::watch;
use tokio::task::JoinSet;
use tokio_util::codec::{Framed, LinesCodec, LinesCodecError};

const CONNECTION_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Debug)]
pub struct Daemon {
    listener: UnixListener,
    state: Arc<DaemonState>,
    socket_guard: SocketGuard,
    shutdown_tx: watch::Sender<bool>,
    shutdown_rx: watch::Receiver<bool>,
}

impl Daemon {
    /// Validate config, open private state, and bind the daemon socket.
    pub fn bind(paths: &AtlasPaths, config: Config) -> Result<Self, DaemonError> {
        config.validate()?;
        paths.ensure_private_dirs()?;

        let database = Database::open(&paths.database_file())?;
        let schema_version = database.schema_version()?;

        let socket_path = paths.socket_file();
        let listener = bind_listener(&socket_path)?;
        let socket_guard = SocketGuard { path: socket_path };

        let started_at_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_secs())
            .unwrap_or(0);
        let state = Arc::new(DaemonState {
            max_message_bytes: config.protocol.max_message_bytes,
            schema_version,
            pid: std::process::id(),
            started_at_unix,
            started_instant: Instant::now(),
            assistant: Mutex::new(AssistantStateMachine::new(AssistantState::Offline)),
            _database: Mutex::new(database),
        });
        state.set_state(AssistantState::Idle)?;

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        Ok(Self {
            listener,
            state,
            socket_guard,
            shutdown_tx,
            shutdown_rx,
        })
    }

    /// Serve clients until a shutdown request or SIGINT/SIGTERM, then clean up.
    pub async fn serve(self) -> Result<(), DaemonError> {
        let Daemon {
            listener,
            state,
            socket_guard,
            shutdown_tx,
            mut shutdown_rx,
        } = self;

        let mut sigterm = signal(SignalKind::terminate()).map_err(DaemonError::Signal)?;
        let mut sigint = signal(SignalKind::interrupt()).map_err(DaemonError::Signal)?;
        let mut tasks: JoinSet<()> = JoinSet::new();

        loop {
            tokio::select! {
                biased;
                _ = wait_for_shutdown(&mut shutdown_rx) => break,
                _ = sigterm.recv() => {
                    tracing::info!(signal = "SIGTERM", "shutdown requested");
                    request_shutdown(&shutdown_tx);
                }
                _ = sigint.recv() => {
                    tracing::info!(signal = "SIGINT", "shutdown requested");
                    request_shutdown(&shutdown_tx);
                }
                Some(joined) = tasks.join_next(), if !tasks.is_empty() => {
                    if let Err(error) = joined {
                        if error.is_panic() {
                            tracing::error!("connection handler panicked");
                        }
                    }
                }
                accepted = listener.accept() => {
                    match accepted {
                        Ok((stream, _address)) => {
                            let state = Arc::clone(&state);
                            let shutdown_tx = shutdown_tx.clone();
                            tasks.spawn(async move {
                                if let Err(error) = handle_connection(stream, state, shutdown_tx).await {
                                    tracing::warn!(%error, "socket connection failed");
                                }
                            });
                        }
                        Err(error) => {
                            tracing::warn!(%error, "failed to accept socket connection");
                            tokio::time::sleep(Duration::from_millis(50)).await;
                        }
                    }
                }
            }
        }

        drop(listener);
        if let Err(error) = state.set_state(AssistantState::Offline) {
            tracing::warn!(%error, "could not mark assistant offline");
        } else {
            tracing::info!("daemon offline");
        }

        let drained = tokio::time::timeout(CONNECTION_SHUTDOWN_TIMEOUT, async {
            while tasks.join_next().await.is_some() {}
        })
        .await;
        if drained.is_err() {
            tracing::warn!("connection shutdown timed out; aborting remaining handlers");
            tasks.abort_all();
            while tasks.join_next().await.is_some() {}
        }

        drop(socket_guard);
        Ok(())
    }
}

#[derive(Debug)]
struct DaemonState {
    max_message_bytes: usize,
    schema_version: u32,
    pid: u32,
    started_at_unix: u64,
    started_instant: Instant,
    assistant: Mutex<AssistantStateMachine>,
    _database: Mutex<Database>,
}

impl DaemonState {
    fn set_state(&self, next: AssistantState) -> Result<AssistantState, InvalidTransition> {
        let mut machine = self
            .assistant
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        machine.transition(next)
    }

    fn current_state(&self) -> AssistantState {
        self.assistant
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .current()
    }
}

struct SocketGuard {
    path: PathBuf,
}

impl std::fmt::Debug for SocketGuard {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SocketGuard")
            .field("path", &self.path)
            .finish()
    }
}

impl Drop for SocketGuard {
    fn drop(&mut self) {
        match fs::remove_file(&self.path) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => {
                eprintln!(
                    "atlas-daemon: failed to remove socket {}: {error}",
                    self.path.display()
                );
            }
        }
    }
}

fn bind_listener(path: &Path) -> Result<UnixListener, DaemonError> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() {
                return Err(DaemonError::UnsafeSocket {
                    path: path.to_path_buf(),
                    reason: "refusing symlinked socket path",
                });
            }
            if !metadata.file_type().is_socket() {
                return Err(DaemonError::UnsafeSocket {
                    path: path.to_path_buf(),
                    reason: "existing path is not a socket",
                });
            }
            match std::os::unix::net::UnixStream::connect(path) {
                Ok(_) => return Err(DaemonError::AlreadyRunning(path.to_path_buf())),
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::ConnectionRefused | io::ErrorKind::NotFound
                    ) =>
                {
                    fs::remove_file(path).map_err(|source| DaemonError::RemoveStale {
                        path: path.to_path_buf(),
                        source,
                    })?;
                }
                Err(source) => {
                    return Err(DaemonError::CheckStale {
                        path: path.to_path_buf(),
                        source,
                    });
                }
            }
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(source) => {
            return Err(DaemonError::SocketMetadata {
                path: path.to_path_buf(),
                source,
            });
        }
    }

    let listener = UnixListener::bind(path).map_err(|source| DaemonError::Bind {
        path: path.to_path_buf(),
        source,
    })?;
    if let Err(source) = fs::set_permissions(path, fs::Permissions::from_mode(0o600)) {
        if let Err(cleanup) = fs::remove_file(path) {
            tracing::warn!(%cleanup, "could not remove socket after chmod failure");
        }
        return Err(DaemonError::SetSocketPermissions {
            path: path.to_path_buf(),
            source,
        });
    }
    Ok(listener)
}

fn is_peer_allowed(peer_uid: u32, daemon_uid: u32) -> bool {
    peer_uid == daemon_uid
}

fn handle_line(line: &str, state: &DaemonState) -> (Response, bool) {
    match Request::parse(line) {
        Ok(request) => {
            let id = request.id;
            match request.method {
                Method::Ping => (Response::ok(id, ResponseResult::Pong), false),
                Method::Status => {
                    let status = StatusInfo {
                        daemon_version: env!("CARGO_PKG_VERSION").to_owned(),
                        protocol_version: PROTOCOL_VERSION,
                        pid: state.pid,
                        state: state.current_state(),
                        schema_version: state.schema_version,
                        started_at: state.started_at_unix,
                        uptime_seconds: state.started_instant.elapsed().as_secs(),
                    };
                    (Response::ok(id, ResponseResult::Status(status)), false)
                }
                Method::Shutdown => (Response::ok(id, ResponseResult::Shutdown), true),
            }
        }
        Err(error) => {
            let id = error.id().unwrap_or(0);
            let (code, message) = match error {
                RequestParseError::Json(_) => {
                    (ErrorCode::InvalidJson, "invalid request JSON".to_owned())
                }
                RequestParseError::UnsupportedVersion { version, .. } => (
                    ErrorCode::UnsupportedVersion,
                    format!(
                        "unsupported protocol version {version}; supported is {PROTOCOL_VERSION}"
                    ),
                ),
                RequestParseError::UnknownMethod { .. } => {
                    (ErrorCode::UnknownMethod, "unknown method".to_owned())
                }
            };
            (Response::error(id, code, message), false)
        }
    }
}

async fn handle_connection(
    stream: UnixStream,
    state: Arc<DaemonState>,
    shutdown_tx: watch::Sender<bool>,
) -> Result<(), ConnectionError> {
    let peer_uid = stream.peek_peer_uid()?;
    let daemon_uid = nix::unistd::geteuid().as_raw();
    if !is_peer_allowed(peer_uid, daemon_uid) {
        tracing::warn!(
            peer_uid,
            daemon_uid,
            "rejected socket peer from another user"
        );
        return Ok(());
    }

    let codec = LinesCodec::new_with_max_length(state.max_message_bytes);
    let mut framed = Framed::new(stream, codec);
    let mut shutdown_rx = shutdown_tx.subscribe();

    loop {
        tokio::select! {
            biased;
            _ = wait_for_shutdown(&mut shutdown_rx) => break,
            frame = framed.next() => {
                match frame {
                    None => break,
                    Some(Ok(line)) => {
                        let (response, should_shutdown) = handle_line(&line, &state);
                        let encoded = serde_json::to_string(&response)?;
                        framed.send(encoded).await?;
                        if should_shutdown {
                            request_shutdown(&shutdown_tx);
                            break;
                        }
                    }
                    Some(Err(LinesCodecError::MaxLineLengthExceeded)) => {
                        let response = Response::error(
                            0,
                            ErrorCode::OversizedMessage,
                            format!("message exceeds {} bytes", state.max_message_bytes),
                        );
                        let encoded = serde_json::to_string(&response)?;
                        if let Err(error) = framed.send(encoded).await {
                            tracing::debug!(%error, "could not send oversized-message error");
                        }
                        break;
                    }
                    Some(Err(error)) => return Err(ConnectionError::Codec(error)),
                }
            }
        }
    }
    Ok(())
}

trait PeerUid {
    fn peek_peer_uid(&self) -> Result<u32, ConnectionError>;
}

impl PeerUid for UnixStream {
    fn peek_peer_uid(&self) -> Result<u32, ConnectionError> {
        let credentials = self.peer_cred().map_err(ConnectionError::PeerCredentials)?;
        Ok(credentials.uid())
    }
}

async fn wait_for_shutdown(receiver: &mut watch::Receiver<bool>) {
    loop {
        if *receiver.borrow_and_update() {
            return;
        }
        if receiver.changed().await.is_err() {
            return;
        }
    }
}

fn request_shutdown(sender: &watch::Sender<bool>) {
    if sender.send(true).is_err() {
        tracing::debug!("no active shutdown receivers");
    }
}

#[derive(Debug, thiserror::Error)]
pub enum DaemonError {
    #[error(transparent)]
    Config(#[from] ConfigError),
    #[error(transparent)]
    Path(#[from] PathError),
    #[error(transparent)]
    Memory(#[from] MemoryError),
    #[error("daemon is already running at {0}")]
    AlreadyRunning(PathBuf),
    #[error("unsafe socket path {path}: {reason}")]
    UnsafeSocket { path: PathBuf, reason: &'static str },
    #[error("failed to inspect socket path {path}: {source}")]
    SocketMetadata {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("failed to check existing socket {path}: {source}")]
    CheckStale {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("failed to remove stale socket {path}: {source}")]
    RemoveStale {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("failed to bind socket {path}: {source}")]
    Bind {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("failed to set permissions on socket {path}: {source}")]
    SetSocketPermissions {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("failed to install a signal handler: {0}")]
    Signal(#[source] io::Error),
    #[error(transparent)]
    State(#[from] InvalidTransition),
}

#[derive(Debug, thiserror::Error)]
enum ConnectionError {
    #[error("failed to read peer credentials: {0}")]
    PeerCredentials(#[source] io::Error),
    #[error("line codec error: {0}")]
    Codec(#[from] LinesCodecError),
    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),
}

#[cfg(test)]
mod tests {
    use super::is_peer_allowed;

    #[test]
    fn rejects_peer_credentials_from_other_uids() {
        assert!(is_peer_allowed(1000, 1000));
        assert!(!is_peer_allowed(1001, 1000));
        assert!(!is_peer_allowed(0, 1000));
    }

    #[tokio::test]
    async fn kernel_peer_credentials_report_the_connecting_uid() {
        let (server, client) = tokio::net::UnixStream::pair().expect("socket pair");
        let server_uid = server.peer_cred().expect("server peer cred").uid();
        let client_uid = client.peer_cred().expect("client peer cred").uid();
        let daemon_uid = nix::unistd::geteuid().as_raw();

        assert_eq!(server_uid, daemon_uid);
        assert_eq!(client_uid, daemon_uid);
        assert!(is_peer_allowed(server_uid, daemon_uid));
        assert!(is_peer_allowed(client_uid, daemon_uid));
        assert!(!is_peer_allowed(daemon_uid.wrapping_add(1), daemon_uid));
    }
}
