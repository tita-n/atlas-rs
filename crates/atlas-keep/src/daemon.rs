use std::ffi::OsString;
use std::fs;
use std::future::Future;
use std::io;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use futures_util::{SinkExt, StreamExt};
use nix::unistd::geteuid;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::net::{UnixListener, UnixStream};
use tokio::signal::unix::{signal, SignalKind};
use tokio::time::MissedTickBehavior;
use tokio_util::codec::{Framed, LinesCodec, LinesCodecError};

use crate::{
    harden_process, open_vault_with_failover, HardenError, KeepPaths, KeyLoadError, LockPolicy,
    LockReason, MasterKey, PathsError, SecretPrompt, StoreError, Vault, VaultAccessError,
    VaultEvent, VaultSessionError, VaultStore,
};

pub const KEEP_PROTOCOL_VERSION: u32 = 1;
pub const MAX_REQUEST_BYTES: usize = 1024 * 1024;
pub const SOCKET_FILE_NAME: &str = "agent.sock";
pub const DEFAULT_MASTER_KEY_ID: &str = "master-v1";

#[derive(Debug, Error)]
pub enum DaemonError {
    #[error(transparent)]
    Paths(#[from] PathsError),
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error(transparent)]
    Session(#[from] VaultSessionError),
    #[error(transparent)]
    Access(#[from] VaultAccessError),
    #[error(transparent)]
    KeyLoad(#[from] KeyLoadError),
    #[error(transparent)]
    Harden(#[from] HardenError),
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error("vault is not initialized")]
    NotInitialized,
    #[error("Keep state directory must be absolute")]
    RelativeStateDirectory,
    #[error("Keep runtime directory must be a real UID-owned directory without group/other write access")]
    UnsafeRuntimeDirectory,
    #[error("Keep socket path must be a Unix socket or absent")]
    UnsafeSocketPath,
    #[error("Keep socket parent is unavailable")]
    MissingSocketParent,
    #[error("Keep socket is already served by a live process")]
    AlreadyRunning,
    #[error("invalid Keep configuration: {0}")]
    InvalidConfig(String),
}

#[derive(Debug, Clone)]
pub struct DaemonConfig {
    pub paths: KeepPaths,
    pub runtime_dir: PathBuf,
    pub owner: String,
    pub allowed_agent_uid: u32,
    pub idle_timeout: Duration,
    pub credential_directory: Option<OsString>,
    pub initialize_if_missing: bool,
}

impl DaemonConfig {
    pub fn socket_path(&self) -> PathBuf {
        self.runtime_dir.join(SOCKET_FILE_NAME)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
pub enum KeepRequest {
    Status,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeepResponse {
    pub ok: bool,
    pub result: Option<serde_json::Value>,
    pub error: Option<String>,
}

impl KeepResponse {
    pub fn success(result: impl Serialize) -> Self {
        Self {
            ok: true,
            result: serde_json::to_value(result).ok(),
            error: None,
        }
    }

    pub fn failure(error: impl Into<String>) -> Self {
        Self {
            ok: false,
            result: None,
            error: Some(error.into()),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusSnapshot {
    pub protocol_version: u32,
    pub locked: bool,
    pub lock_reason: Option<LockReason>,
    pub key_id: String,
}

/// A synchronous one-request client for the typed Keep socket.
pub struct KeepClient {
    socket: PathBuf,
}

impl KeepClient {
    pub fn new(socket: impl Into<PathBuf>) -> Self {
        Self {
            socket: socket.into(),
        }
    }

    pub fn request(&self, request: &KeepRequest) -> Result<KeepResponse, KeepClientError> {
        use std::io::{BufRead, BufReader, Read, Write};
        use std::os::unix::net::UnixStream as StdUnixStream;

        let mut stream = StdUnixStream::connect(&self.socket)?;
        stream.set_read_timeout(Some(Duration::from_secs(10)))?;
        stream.set_write_timeout(Some(Duration::from_secs(10)))?;
        serde_json::to_writer(&mut stream, request)?;
        stream.write_all(b"\n")?;
        let mut response = Vec::new();
        Read::take(BufReader::new(stream), (MAX_REQUEST_BYTES + 1) as u64)
            .read_until(b'\n', &mut response)?;
        if response.len() > MAX_REQUEST_BYTES {
            return Err(KeepClientError::ResponseTooLarge);
        }
        Ok(serde_json::from_slice(&response)?)
    }
}

#[derive(Debug, Error)]
pub enum KeepClientError {
    #[error("Keep socket I/O failed: {0}")]
    Io(#[from] io::Error),
    #[error("Keep response is invalid: {0}")]
    Json(#[from] serde_json::Error),
    #[error("Keep response exceeds the protocol limit")]
    ResponseTooLarge,
}

struct DaemonState {
    vault: Vault,
    policy: LockPolicy,
}

/// Authenticated Keep daemon state. Locking transitions happen through typed
/// lifecycle events; the model-facing socket never exposes a get-secret or
/// unlock operation.
pub struct KeepDaemon {
    config: DaemonConfig,
    state: Mutex<DaemonState>,
}

impl KeepDaemon {
    pub fn open(
        config: DaemonConfig,
        prompt: &impl SecretPrompt,
        now: Instant,
    ) -> Result<Self, DaemonError> {
        validate_config(&config)?;
        config.paths.ensure_state_dir()?;
        ensure_runtime_dir(&config.runtime_dir)?;
        let policy = LockPolicy::new(config.idle_timeout).map_err(|_| {
            DaemonError::InvalidConfig("idle lock timeout must be greater than zero".to_owned())
        })?;

        let vault_root = config.paths.vault_root();
        let store = VaultStore::open(&vault_root)?;
        let initialized = match store.load_key_check() {
            Ok(_) => true,
            Err(StoreError::Io(error)) if error.kind() == io::ErrorKind::NotFound => false,
            Err(error) => return Err(error.into()),
        };
        let vault = if initialized {
            open_vault_with_failover(
                &vault_root,
                &config.owner,
                config.credential_directory.as_deref(),
                prompt,
                now,
            )?
            .vault
        } else {
            if !config.initialize_if_missing {
                return Err(DaemonError::NotInitialized);
            }
            let key = MasterKey::load_systemd_credential(config.credential_directory.as_deref())
                .map_err(|error| match error {
                    KeyLoadError::MissingCredentialDirectory => DaemonError::NotInitialized,
                    other => DaemonError::KeyLoad(other),
                })?;
            Vault::initialize(store, &config.owner, key, DEFAULT_MASTER_KEY_ID, now)?
        };

        Ok(Self {
            config,
            state: Mutex::new(DaemonState { vault, policy }),
        })
    }

    pub fn config(&self) -> &DaemonConfig {
        &self.config
    }

    pub fn status(&self) -> StatusSnapshot {
        let state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        StatusSnapshot {
            protocol_version: KEEP_PROTOCOL_VERSION,
            locked: state.vault.is_locked(),
            lock_reason: state.vault.lock_reason(),
            key_id: state.vault.key_id().to_owned(),
        }
    }

    pub fn apply_event(&self, event: VaultEvent, now: Instant) -> bool {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let policy = state.policy;
        state.vault.apply_event(event, &policy, now)
    }

    pub fn tick(&self, now: Instant) -> bool {
        self.apply_event(VaultEvent::Timer, now)
    }

    pub fn handle_request(&self, request: KeepRequest, now: Instant) -> KeepResponse {
        match request {
            KeepRequest::Status => KeepResponse::success(self.status_at(now)),
        }
    }

    fn status_at(&self, now: Instant) -> StatusSnapshot {
        self.tick(now);
        self.status()
    }

    pub fn bind_socket(&self) -> Result<UnixListener, DaemonError> {
        bind_listener(&self.config.socket_path())
    }
}

/// Runs the daemon event loop until SIGINT/SIGTERM or a shutdown future
/// resolves. The asynchronous signal handler is the sole production wiring
/// for timer, suspend, screen-lock, resume and stop lock events.
pub async fn run_daemon<F>(
    daemon: Arc<KeepDaemon>,
    listener: UnixListener,
    shutdown: F,
) -> Result<(), DaemonError>
where
    F: Future<Output = ()> + Send,
{
    let mut sigterm = signal(SignalKind::terminate())?;
    let mut sigint = signal(SignalKind::interrupt())?;
    let mut sigusr1 = signal(SignalKind::user_defined1())?;
    let mut sigusr2 = signal(SignalKind::user_defined2())?;
    let mut sighup = signal(SignalKind::hangup())?;
    let mut interval = tokio::time::interval(Duration::from_secs(1));
    interval.set_missed_tick_behavior(MissedTickBehavior::Skip);
    tokio::pin!(shutdown);

    loop {
        tokio::select! {
            biased;
            _ = sigterm.recv() => {
                daemon.apply_event(VaultEvent::Stop, Instant::now());
                break;
            }
            _ = sigint.recv() => {
                daemon.apply_event(VaultEvent::Stop, Instant::now());
                break;
            }
            _ = &mut shutdown => {
                daemon.apply_event(VaultEvent::Stop, Instant::now());
                break;
            }
            _ = sigusr1.recv() => {
                daemon.apply_event(VaultEvent::Suspend, Instant::now());
            }
            _ = sigusr2.recv() => {
                daemon.apply_event(VaultEvent::ScreenLock, Instant::now());
            }
            _ = sighup.recv() => {
                daemon.apply_event(VaultEvent::Resume, Instant::now());
            }
            _ = interval.tick() => {
                daemon.tick(Instant::now());
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, _)) => {
                        let daemon = Arc::clone(&daemon);
                        tokio::spawn(async move {
                            let _ = handle_connection(stream, daemon).await;
                        });
                    }
                    Err(_) => {
                        tokio::time::sleep(Duration::from_millis(25)).await;
                    }
                }
            }
        }
    }
    Ok(())
}

async fn handle_connection(stream: UnixStream, daemon: Arc<KeepDaemon>) -> Result<(), DaemonError> {
    let credentials = stream.peer_cred().map_err(DaemonError::Io)?;
    if credentials.uid() != daemon.config.allowed_agent_uid {
        return Ok(());
    }
    let codec = LinesCodec::new_with_max_length(MAX_REQUEST_BYTES);
    let mut framed = Framed::new(stream, codec);
    loop {
        match framed.next().await {
            None => break,
            Some(Ok(line)) => {
                let now = Instant::now();
                let response = match serde_json::from_str::<KeepRequest>(&line) {
                    Ok(request) => daemon.handle_request(request, now),
                    Err(_) => KeepResponse::failure("invalid_request"),
                };
                let encoded = serde_json::to_string(&response)
                    .map_err(|error| DaemonError::Io(io::Error::other(error.to_string())))?;
                framed
                    .send(encoded)
                    .await
                    .map_err(|error| DaemonError::Io(io::Error::other(error.to_string())))?;
            }
            Some(Err(LinesCodecError::MaxLineLengthExceeded)) => {
                let response = KeepResponse::failure("request_too_large");
                if let Ok(encoded) = serde_json::to_string(&response) {
                    let _ = framed.send(encoded).await;
                }
                break;
            }
            Some(Err(_)) => break,
        }
    }
    Ok(())
}

/// Startup helper used by the daemon binary: hardens the process before any
/// vault key is read.
pub fn harden_before_start() -> Result<(), DaemonError> {
    harden_process()?;
    Ok(())
}

fn validate_config(config: &DaemonConfig) -> Result<(), DaemonError> {
    if config.owner.is_empty() || config.owner.as_bytes().contains(&0) {
        return Err(DaemonError::InvalidConfig(
            "owner must be non-empty without NUL bytes".to_owned(),
        ));
    }
    if !config.paths.state_dir().is_absolute() {
        return Err(DaemonError::RelativeStateDirectory);
    }
    Ok(())
}

fn ensure_runtime_dir(runtime_dir: &Path) -> Result<(), DaemonError> {
    match fs::symlink_metadata(runtime_dir) {
        Ok(metadata) => validate_runtime_directory(&metadata)?,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            fs::DirBuilder::new()
                .mode(0o700)
                .create(runtime_dir)
                .map_err(DaemonError::Io)?;
            let metadata = fs::symlink_metadata(runtime_dir)?;
            validate_runtime_directory(&metadata)?;
        }
        Err(error) => return Err(DaemonError::Io(error)),
    }
    Ok(())
}

fn validate_runtime_directory(metadata: &fs::Metadata) -> Result<(), DaemonError> {
    if !metadata.file_type().is_dir()
        || metadata.uid() != geteuid().as_raw()
        || metadata.permissions().mode() & 0o066 != 0
        || metadata.permissions().mode() & 0o700 != 0o700
    {
        return Err(DaemonError::UnsafeRuntimeDirectory);
    }
    Ok(())
}

fn bind_listener(path: &Path) -> Result<UnixListener, DaemonError> {
    let parent = path.parent().ok_or(DaemonError::MissingSocketParent)?;
    let parent_metadata = fs::symlink_metadata(parent)?;
    if !parent_metadata.file_type().is_dir() {
        return Err(DaemonError::UnsafeSocketPath);
    }
    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            if !metadata.file_type().is_socket() {
                return Err(DaemonError::UnsafeSocketPath);
            }
            match std::os::unix::net::UnixStream::connect(path) {
                Ok(_) => return Err(DaemonError::AlreadyRunning),
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::ConnectionRefused | io::ErrorKind::NotFound
                    ) =>
                {
                    fs::remove_file(path)?;
                }
                Err(error) => return Err(DaemonError::Io(error)),
            }
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(DaemonError::Io(error)),
    }
    let listener = UnixListener::bind(path).map_err(DaemonError::Io)?;
    // The socket is protected by SO_PEERCRED authorization in
    // `handle_connection`: only the configured agent UID receives responses.
    fs::set_permissions(path, fs::Permissions::from_mode(0o666))?;
    Ok(listener)
}
