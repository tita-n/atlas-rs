//! Atlas daemon: owns state, SQLite, and the client Unix socket.

use std::fs;
use std::io;
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use atlas_agent::{Agent, AgentConfig};
use atlas_core::config::{Config, ConfigError, ProviderConfig, ProviderKind, VoiceServiceConfig};
use atlas_core::paths::{AtlasPaths, PathError};
use atlas_core::protocol::{
    AnswerResult, ErrorCode, MemoryCorrection, MemoryFact, MemoryRequest, MemoryResult, Method,
    Request, RequestParseError, Response, ResponseResult, StatusInfo,
};
use atlas_core::state::{AssistantState, AssistantStateMachine, InvalidTransition};
use atlas_core::PROTOCOL_VERSION;
use atlas_guard::autonomy::{ActionCategory, TaskScope};
use atlas_keep::{filter_message_for_model, sanitize_model_output, FilteredMessage, KnownSecrets};
use atlas_llm::{
    AnthropicProvider, FallbackProvider, FallbackTarget, Message as LlmMessage, ModelCatalogClient,
    OpenAiProvider, Provider, ProviderError, RetryPolicy, RetryingProvider, Role as LlmRole,
};
use atlas_memory::{
    load_or_create_personality, CorrectionExtractor, Database, FactExtractor, MemoryError,
    MessageRole,
};
use atlas_tools::{ToolGuard, ToolGuardConfig, ToolGuardError};
use atlas_voice::{
    AgentChunk, CloudStt, CloudTts, CommandAudioOutput, EnrolledSpeaker, KokoroTts,
    MicrophoneSource, NoopDucker, VoiceAgent, VoiceConfig, VoiceEngines, VoiceEvent,
    VoiceEventKind, VoiceModelPaths, VoicePipeline, VoiceProfile, WakeDetector, WakeModel,
    WeSpeakerEmbedder, WhisperStt,
};
use futures_util::{SinkExt, StreamExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::signal::unix::{signal, SignalKind};
use tokio::sync::watch;
use tokio::task::JoinSet;
use tokio_util::codec::{Framed, LinesCodec, LinesCodecError};

const CONNECTION_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(2);

pub struct Daemon {
    listener: UnixListener,
    state: Arc<DaemonState>,
    socket_guard: SocketGuard,
    shutdown_tx: watch::Sender<bool>,
    shutdown_rx: watch::Receiver<bool>,
}

impl std::fmt::Debug for Daemon {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Daemon")
            .field("socket", &self.socket_guard.path)
            .finish()
    }
}

impl Daemon {
    /// Validate config, open private state, and bind the daemon socket.
    pub fn bind(paths: &AtlasPaths, config: Config) -> Result<Self, DaemonError> {
        config.validate()?;
        paths.ensure_private_dirs()?;

        let database = Database::open(&paths.database_file())?;
        let schema_version = database.schema_version()?;
        let provider = match &config.provider {
            Some(provider) => Some(build_provider(provider)?),
            None => None,
        };
        let configured_model = config
            .provider
            .as_ref()
            .and_then(|provider| provider.model.clone());
        let catalog_provider = config
            .provider
            .as_ref()
            .map(|provider| match provider.kind {
                ProviderKind::Openai => "openai",
                ProviderKind::Anthropic => "anthropic",
            });
        let catalog_client = match ModelCatalogClient::new(paths.model_catalog_file()) {
            Ok(client) => match std::env::var("ATLAS_MODELS_DEV_URL") {
                Ok(url) if !url.trim().is_empty() => match client.with_source_url(url) {
                    Ok(client) => Some(client),
                    Err(error) => {
                        tracing::warn!(%error, "ignoring invalid models.dev mirror URL");
                        None
                    }
                },
                _ => Some(client),
            },
            Err(error) => {
                tracing::warn!(%error, "could not initialize model catalog client");
                None
            }
        };
        let workspace = resolve_workspace(paths);

        let socket_path = paths.socket_file();
        let listener = bind_listener(&socket_path)?;
        let socket_guard = SocketGuard { path: socket_path };

        let home = std::env::var_os("HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| paths.config_dir.clone());
        let guard = ToolGuard::new(ToolGuardConfig {
            workspace: workspace.clone(),
            home,
            paths: paths.clone(),
            task_scope: None,
        })?;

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
            paths: paths.clone(),
            provider,
            configured_model,
            catalog_provider,
            catalog_client,
            guard: Arc::new(Mutex::new(guard)),
            ask_lock: tokio::sync::Mutex::new(()),
            database: tokio::sync::Mutex::new(database),
            voice: config.voice.clone(),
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

        if state.voice.enabled {
            let worker_state = Arc::clone(&state);
            let voice_runtime = tokio::runtime::Handle::current();
            match std::thread::Builder::new()
                .name("atlas-voice".to_owned())
                .spawn(move || {
                    if let Err(error) = run_voice_worker(worker_state, voice_runtime.clone()) {
                        tracing::error!(%error, "live voice worker stopped");
                    }
                }) {
                Ok(_handle) => tracing::info!("live voice worker started"),
                Err(error) => tracing::error!(%error, "could not start live voice worker"),
            }
        }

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

struct DaemonState {
    max_message_bytes: usize,
    schema_version: u32,
    pid: u32,
    started_at_unix: u64,
    started_instant: Instant,
    assistant: Mutex<AssistantStateMachine>,
    paths: AtlasPaths,
    provider: Option<Arc<dyn Provider>>,
    configured_model: Option<String>,
    catalog_provider: Option<&'static str>,
    catalog_client: Option<ModelCatalogClient>,
    guard: Arc<Mutex<ToolGuard>>,
    ask_lock: tokio::sync::Mutex<()>,
    database: tokio::sync::Mutex<Database>,
    voice: VoiceServiceConfig,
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

/// Pick the directory exposed to agent tools. A resident systemd user
/// service starts in the home directory (or `/`), which the tool sandbox
/// intentionally refuses; fall back to a private per-user workspace there.
fn resolve_workspace(paths: &AtlasPaths) -> PathBuf {
    if let Ok(candidate) = std::env::current_dir() {
        if workspace_candidate_is_usable(&candidate) {
            return candidate;
        }
    }
    let fallback = paths.data_dir.join("workspace");
    if let Err(error) = fs::create_dir_all(&fallback) {
        tracing::warn!(
            %error,
            path = %fallback.display(),
            "could not create fallback workspace"
        );
    }
    if let Err(error) = fs::set_permissions(&fallback, fs::Permissions::from_mode(0o700)) {
        tracing::warn!(
            %error,
            path = %fallback.display(),
            "could not make fallback workspace private"
        );
    }
    tracing::info!(
        path = %fallback.display(),
        "launch directory is not a usable workspace; using private Atlas workspace"
    );
    fallback
}

fn workspace_candidate_is_usable(path: &Path) -> bool {
    let Ok(canonical) = path.canonicalize() else {
        return false;
    };
    if !canonical.is_dir() || canonical == Path::new("/") {
        return false;
    }
    if let Some(home) = std::env::var_os("HOME") {
        if let Ok(home) = PathBuf::from(home).canonicalize() {
            if home.starts_with(&canonical) {
                return false;
            }
        }
    }
    true
}

fn build_endpoint(
    kind: ProviderKind,
    api_key: &str,
    base_url: Option<&str>,
) -> Result<Arc<dyn Provider>, DaemonError> {
    let built: Arc<dyn Provider> = match kind {
        ProviderKind::Openai => {
            let inner = match base_url {
                Some(url) => OpenAiProvider::new(url, api_key)?,
                None => OpenAiProvider::with_default_url(api_key)?,
            };
            Arc::new(RetryingProvider::new(inner, RetryPolicy::new(3)))
        }
        ProviderKind::Anthropic => {
            let inner = match base_url {
                Some(url) => AnthropicProvider::new(url, api_key)?,
                None => AnthropicProvider::with_default_url(api_key)?,
            };
            Arc::new(RetryingProvider::new(inner, RetryPolicy::new(3)))
        }
    };
    Ok(built)
}

fn build_provider(provider: &ProviderConfig) -> Result<Arc<dyn Provider>, DaemonError> {
    let primary = build_endpoint(
        provider.kind,
        &provider.api_key,
        provider.base_url.as_deref(),
    )?;
    if let Some(fallback) = &provider.fallback {
        let fallback_endpoint = build_endpoint(
            fallback.kind,
            &fallback.api_key,
            fallback.base_url.as_deref(),
        )?;
        let mut fallback_target = FallbackTarget::new(fallback_endpoint);
        if let Some(model) = &fallback.model {
            fallback_target = fallback_target.with_model(model.clone());
        }
        let chained = FallbackProvider::new([FallbackTarget::new(primary), fallback_target])?;
        return Ok(Arc::new(chained));
    }
    Ok(primary)
}

fn has_unexpected_params(request: &Request) -> bool {
    request.message.is_some() || request.memory.is_some() || request.task_scope.is_some()
}

fn parse_task_scope(values: Option<Vec<String>>) -> Result<Option<TaskScope>, String> {
    let Some(values) = values else {
        return Ok(None);
    };
    let mut categories = Vec::with_capacity(values.len());
    for value in values {
        let category = value
            .parse::<ActionCategory>()
            .map_err(|_| format!("unknown task scope category: {value}"))?;
        categories.push(category);
    }
    let scope =
        TaskScope::new(categories).map_err(|_| "task scope must not be empty".to_owned())?;
    Ok(Some(scope))
}

async fn handle_line(line: &str, state: &DaemonState) -> (Response, bool) {
    match Request::parse(line) {
        Ok(request) => {
            let id = request.id;
            let shutdown = request.method == Method::Shutdown;
            let response = match request.method {
                Method::Ping => {
                    if has_unexpected_params(&request) {
                        invalid_request(id, "ping does not take parameters")
                    } else {
                        Response::ok(id, ResponseResult::Pong)
                    }
                }
                Method::Status => {
                    if has_unexpected_params(&request) {
                        invalid_request(id, "status does not take parameters")
                    } else {
                        let status = StatusInfo {
                            daemon_version: env!("CARGO_PKG_VERSION").to_owned(),
                            protocol_version: PROTOCOL_VERSION,
                            pid: state.pid,
                            state: state.current_state(),
                            schema_version: state.schema_version,
                            started_at: state.started_at_unix,
                            uptime_seconds: state.started_instant.elapsed().as_secs(),
                        };
                        Response::ok(id, ResponseResult::Status(status))
                    }
                }
                Method::Shutdown => {
                    if has_unexpected_params(&request) {
                        invalid_request(id, "shutdown does not take parameters")
                    } else {
                        Response::ok(id, ResponseResult::Shutdown)
                    }
                }
                Method::Ask => {
                    if request.memory.is_some() {
                        invalid_request(id, "ask does not take memory parameters")
                    } else {
                        match parse_task_scope(request.task_scope) {
                            Ok(task_scope) => {
                                handle_ask(id, request.message, task_scope, state).await
                            }
                            Err(error) => invalid_request(id, error),
                        }
                    }
                }
                Method::Memory => {
                    if request.message.is_some() || request.task_scope.is_some() {
                        invalid_request(id, "memory does not take message or task scope")
                    } else {
                        match request.memory {
                            Some(memory) => handle_memory(id, memory, state).await,
                            None => invalid_request(id, "memory requires memory parameters"),
                        }
                    }
                }
            };
            (response, shutdown)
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

fn invalid_request(id: u64, message: impl Into<String>) -> Response {
    Response::error(id, ErrorCode::InvalidRequest, message)
}

fn internal_error(id: u64, message: impl Into<String>) -> Response {
    Response::error(id, ErrorCode::InternalError, message)
}

async fn handle_ask(
    id: u64,
    message: Option<String>,
    task_scope: Option<TaskScope>,
    state: &DaemonState,
) -> Response {
    let Some(message) = message else {
        return invalid_request(id, "ask requires a non-empty message");
    };
    let message = message.trim();
    if message.is_empty() {
        return invalid_request(id, "ask requires a non-empty message");
    }
    let Some(provider) = &state.provider else {
        return invalid_request(id, "model provider is not configured; run atlas setup");
    };
    let _turn = state.ask_lock.lock().await;

    // KEEP-05: agent message surfaces pass through Keep's non-disclosure filter
    // before they reach the model or persistent memory.
    let known = KnownSecrets::new();
    let visible = match filter_message_for_model(message, &known) {
        FilteredMessage::Visible(text) => text.to_string(),
        FilteredMessage::Hidden(_) => {
            return invalid_request(
                id,
                "message hidden from the model because it appears to contain sensitive content",
            );
        }
    };
    let personality = match load_or_create_personality(&state.paths.personality_file()) {
        Ok(personality) => personality,
        Err(error) => return internal_error(id, format!("personality error: {error}")),
    };

    let mut messages = Vec::new();
    let user_id;
    {
        let database = state.database.lock().await;
        let history = match database.conversation_messages(Some(40)) {
            Ok(history) => history,
            Err(error) => return internal_error(id, format!("memory error: {error}")),
        };
        let prompt = match database.prepare_turn_prompt(&personality, &visible) {
            Ok(prompt) => prompt,
            Err(error) => return internal_error(id, format!("memory error: {error}")),
        };
        let stored_user = match database.append_message(MessageRole::User, &visible, None) {
            Ok(stored) => stored,
            Err(error) => return internal_error(id, format!("memory error: {error}")),
        };
        user_id = stored_user.id;
        messages.push(LlmMessage::text(LlmRole::System, prompt));
        for stored in history {
            match stored.role {
                MessageRole::User => messages.push(LlmMessage::text(LlmRole::User, stored.content)),
                MessageRole::Assistant => {
                    messages.push(LlmMessage::text(LlmRole::Assistant, stored.content))
                }
                MessageRole::System | MessageRole::Tool => {}
            }
        }
        messages.push(LlmMessage::text(LlmRole::User, visible.clone()));
    }

    let mut agent_config = AgentConfig::default();
    if let Some(model) = &state.configured_model {
        agent_config.model = model.clone();
    }
    if let (Some(model), Some(client), Some(provider_id)) = (
        state.configured_model.as_deref(),
        state.catalog_client.as_ref(),
        state.catalog_provider,
    ) {
        match client.load(SystemTime::now()).await {
            Ok(catalog) => {
                if let Some(entry) = catalog.model(provider_id, model) {
                    if let Some(context_window) = entry.context_window {
                        if let Ok(tokens) = usize::try_from(context_window) {
                            if tokens > 0 {
                                agent_config.max_context_tokens = tokens;
                            }
                        }
                    }
                    tracing::debug!(
                        provider = provider_id,
                        model,
                        context_window = entry.context_window,
                        "applied models.dev catalog metadata"
                    );
                }
            }
            Err(error) => {
                tracing::warn!(%error, "model catalog unavailable; keeping default context budget");
            }
        }
    }
    let model = agent_config.model.clone();
    let agent = match Agent::new(Arc::clone(provider), Arc::clone(&state.guard), agent_config) {
        Ok(agent) => agent,
        Err(error) => return internal_error(id, format!("agent error: {error}")),
    };
    {
        let mut guard = match state.guard.lock() {
            Ok(guard) => guard,
            Err(_) => return internal_error(id, "tool guard is unavailable"),
        };
        guard.set_task_scope(task_scope);
    }
    let result = agent.run_with_context(messages).await;
    {
        if let Ok(mut guard) = state.guard.lock() {
            guard.set_task_scope(None);
        }
    }
    let result = match result {
        Ok(result) => result,
        Err(error) => return internal_error(id, format!("turn failed: {error}")),
    };
    let answer = match sanitize_model_output(&result.answer, &known) {
        Ok(answer) => answer.to_string(),
        Err(_) => {
            return internal_error(
                id,
                "model answer hidden because it appears to contain sensitive content",
            );
        }
    };

    let fact_candidates = match FactExtractor::new(Arc::clone(provider), model.clone())
        .extract_candidates(&visible, &answer)
        .await
    {
        Ok(candidates) => candidates,
        Err(error) => {
            tracing::warn!(%error, "fact extraction failed");
            Vec::new()
        }
    };
    let correction_candidates = match CorrectionExtractor::new(Arc::clone(provider), model)
        .extract_candidates(&visible, &answer)
        .await
    {
        Ok(candidates) => candidates,
        Err(error) => {
            tracing::warn!(%error, "correction extraction failed");
            Vec::new()
        }
    };
    let database = state.database.lock().await;
    if let Err(error) = database.append_message(MessageRole::Assistant, &answer, None) {
        return internal_error(id, format!("memory error: {error}"));
    }
    let facts_stored = match database.store_fact_candidates(user_id, &fact_candidates) {
        Ok(facts) => facts.len(),
        Err(error) => {
            tracing::warn!(%error, "fact storage failed");
            0
        }
    };
    let corrections_stored =
        match database.store_correction_candidates(user_id, &answer, &correction_candidates) {
            Ok(corrections) => corrections.len(),
            Err(error) => {
                tracing::warn!(%error, "correction storage failed");
                0
            }
        };

    Response::ok(
        id,
        ResponseResult::Answer(AnswerResult {
            answer,
            facts_stored,
            corrections_stored,
        }),
    )
}

async fn handle_memory(id: u64, request: MemoryRequest, state: &DaemonState) -> Response {
    let database = state.database.lock().await;
    let outcome: Result<MemoryResult, String> = match request {
        MemoryRequest::List => {
            let facts = database.list_facts().map_err(|error| error.to_string());
            let corrections = database
                .list_corrections()
                .map_err(|error| error.to_string());
            match (facts, corrections) {
                (Ok(facts), Ok(corrections)) => Ok(MemoryResult::List {
                    facts: facts
                        .into_iter()
                        .map(|fact| MemoryFact {
                            id: fact.id,
                            key: fact.key,
                            value: fact.value,
                        })
                        .collect(),
                    corrections: corrections
                        .into_iter()
                        .map(|correction| MemoryCorrection {
                            id: correction.id,
                            correction: correction.correction,
                        })
                        .collect(),
                }),
                (Err(error), _) | (_, Err(error)) => Err(error),
            }
        }
        MemoryRequest::EditFact {
            id: fact_id,
            key,
            value,
        } => match database.update_fact(fact_id, &key, &value) {
            Ok(Some(fact)) => Ok(MemoryResult::FactUpdated(MemoryFact {
                id: fact.id,
                key: fact.key,
                value: fact.value,
            })),
            Ok(None) => Err(format!("fact #{fact_id} not found")),
            Err(error) => Err(error.to_string()),
        },
        MemoryRequest::DeleteFact { id: fact_id } => match database.delete_fact(fact_id) {
            Ok(true) => Ok(MemoryResult::FactDeleted { id: fact_id }),
            Ok(false) => Err(format!("fact #{fact_id} not found")),
            Err(error) => Err(error.to_string()),
        },
        MemoryRequest::EditCorrection {
            id: correction_id,
            correction,
        } => match database.update_correction(correction_id, &correction) {
            Ok(Some(updated)) => Ok(MemoryResult::CorrectionUpdated(MemoryCorrection {
                id: updated.id,
                correction: updated.correction,
            })),
            Ok(None) => Err(format!("correction #{correction_id} not found")),
            Err(error) => Err(error.to_string()),
        },
        MemoryRequest::DeleteCorrection { id: correction_id } => {
            match database.delete_correction(correction_id) {
                Ok(true) => Ok(MemoryResult::CorrectionDeleted { id: correction_id }),
                Ok(false) => Err(format!("correction #{correction_id} not found")),
                Err(error) => Err(error.to_string()),
            }
        }
        MemoryRequest::Import { path } => match database.import_old_atlas(Path::new(&path)) {
            Ok(report) => Ok(MemoryResult::Imported {
                messages: report.messages_imported,
                facts: report.facts_imported,
                corrections: report.corrections_imported,
                skipped: report.skipped,
            }),
            Err(error) => Err(error.to_string()),
        },
    };
    match outcome {
        Ok(result) => Response::ok(id, ResponseResult::Memory(result)),
        Err(message) => invalid_request(id, message),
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
                        let (response, should_shutdown) = handle_line(&line, &state).await;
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

fn resolve_live_target(config: &Option<String>, env_name: &str, default: &str) -> Option<String> {
    if let Some(value) = config {
        let trimmed = value.trim();
        if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("default") {
            return None;
        }
        return Some(trimmed.to_owned());
    }
    match std::env::var(env_name) {
        Ok(value) => {
            let trimmed = value.trim();
            if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("default") {
                None
            } else {
                Some(trimmed.to_owned())
            }
        }
        Err(_) => Some(default.to_owned()),
    }
}

fn run_voice_worker(
    state: Arc<DaemonState>,
    runtime: tokio::runtime::Handle,
) -> Result<(), String> {
    let models = match &state.voice.models_dir {
        Some(directory) => VoiceModelPaths::new(directory.clone()),
        None => VoiceModelPaths::resolve(),
    };
    let profile_path = state
        .voice
        .profile_path
        .clone()
        .unwrap_or_else(|| state.paths.data_dir.join("voice").join("profile.json"));
    let profile = VoiceProfile::load(&profile_path).map_err(|error| {
        format!(
            "could not load voice profile {}: {error}",
            profile_path.display()
        )
    })?;
    let embedder = std::sync::Arc::new(
        WeSpeakerEmbedder::from_model(
            &models
                .speaker()
                .map_err(|error| format!("speaker model: {error}"))?,
        )
        .map_err(|error| format!("speaker model: {error}"))?,
    );
    let speaker = EnrolledSpeaker::new(embedder, profile)
        .map_err(|error| format!("speaker profile: {error}"))?;
    let wake_model = WakeModel::load(
        &models
            .wake_model()
            .map_err(|error| format!("wake model: {error}"))?,
    )
    .map_err(|error| format!("wake model: {error}"))?;
    let wake =
        WakeDetector::new(wake_model, None).map_err(|error| format!("wake detector: {error}"))?;
    let local_stt = WhisperStt::new(&models).map_err(|error| format!("Whisper: {error}"))?;
    let local_tts = KokoroTts::new(&models).map_err(|error| format!("Kokoro: {error}"))?;
    let cloud_stt = CloudStt::new("http://127.0.0.1:9/stt", "not-configured", "whisper-1")
        .map_err(|error| format!("cloud STT: {error}"))?;
    let cloud_tts = CloudTts::new("http://127.0.0.1:9/tts", "not-configured", "tts-1", "alloy")
        .map_err(|error| format!("cloud TTS: {error}"))?;
    let engines = VoiceEngines {
        local_stt: Box::new(local_stt),
        cloud_stt: Box::new(cloud_stt),
        local_tts: Box::new(local_tts),
        cloud_tts: Box::new(cloud_tts),
    };
    let mic_target = resolve_live_target(
        &state.voice.mic_target,
        "ATLAS_VOICE_MIC_TARGET",
        "atlas_voice.mic",
    );
    let speaker_target = resolve_live_target(
        &state.voice.speaker_target,
        "ATLAS_VOICE_SPK_TARGET",
        "atlas_voice.speaker",
    );
    tracing::info!(
        target: "atlas_voice",
        mic = ?mic_target,
        speaker = ?speaker_target,
        profile = %profile_path.display(),
        models = %models.root().display(),
        "VOICE_WORKER_STARTED"
    );
    let raw_audio_dir = state.voice.raw_audio_dir.clone();
    let config = VoiceConfig {
        models_dir: models.root().to_path_buf(),
        retain_raw_audio: raw_audio_dir.is_some(),
        raw_audio_dir,
        max_session_ms: 86_400_000,
        duck_audio: false,
        confirm_wake_with_stt: false,
        ..VoiceConfig::default()
    };
    let output = CommandAudioOutput::with_target(speaker_target);
    let mut pipeline = VoicePipeline::new(
        config,
        wake,
        speaker,
        engines,
        Box::new(output),
        Box::new(NoopDucker),
        KnownSecrets::new(),
    )
    .map_err(|error| format!("voice pipeline: {error}"))?;
    let mut source = MicrophoneSource::open_target(mic_target)
        .map_err(|error| format!("live microphone: {error}"))?;
    let mut agent = DaemonVoiceAgent::new(&state, runtime);
    let log_text = std::env::var_os("ATLAS_VOICE_LOG_TRANSCRIPTS").is_some();
    let mut observer = |event: &VoiceEvent| log_voice_event(event, log_text);
    pipeline
        .run_session_observed(&mut source, &mut agent, &mut observer)
        .map_err(|error| format!("live voice session: {error}"))?;
    Ok(())
}

fn log_voice_event(event: &VoiceEvent, log_text: bool) {
    match &event.kind {
        VoiceEventKind::Wake { score } => {
            tracing::info!(target: "atlas_voice", kind = "wake", score, ms = event.at_ms, "VOICE_EVENT");
        }
        VoiceEventKind::WakeRejected => {
            tracing::info!(target: "atlas_voice", kind = "wake_rejected", ms = event.at_ms, "VOICE_EVENT");
        }
        VoiceEventKind::SpeakerRejected => {
            tracing::info!(target: "atlas_voice", kind = "speaker_rejected", ms = event.at_ms, "VOICE_EVENT");
        }
        VoiceEventKind::Transcript { text } => {
            if log_text {
                tracing::info!(target: "atlas_voice", kind = "transcript", text = %text, ms = event.at_ms, "VOICE_EVENT");
            } else {
                tracing::info!(target: "atlas_voice", kind = "transcript", chars = text.chars().count(), ms = event.at_ms, "VOICE_EVENT");
            }
        }
        VoiceEventKind::BargeIn => {
            tracing::info!(target: "atlas_voice", kind = "barge_in", ms = event.at_ms, "VOICE_EVENT");
        }
        VoiceEventKind::AgentCancelled => {
            tracing::info!(target: "atlas_voice", kind = "agent_cancelled", ms = event.at_ms, "VOICE_EVENT");
        }
        VoiceEventKind::Stop => {
            tracing::info!(target: "atlas_voice", kind = "stop", ms = event.at_ms, "VOICE_EVENT");
        }
        VoiceEventKind::SentenceSpoken { text } => {
            if log_text {
                tracing::info!(target: "atlas_voice", kind = "sentence_spoken", text = %text, ms = event.at_ms, "VOICE_EVENT");
            } else {
                tracing::info!(target: "atlas_voice", kind = "sentence_spoken", chars = text.chars().count(), ms = event.at_ms, "VOICE_EVENT");
            }
        }
        VoiceEventKind::SpeechFinished { sentence_count } => {
            tracing::info!(target: "atlas_voice", kind = "speech_finished", sentence_count, ms = event.at_ms, "VOICE_EVENT");
        }
        VoiceEventKind::StateChanged { state } => {
            tracing::info!(target: "atlas_voice", kind = "state", state = ?state, ms = event.at_ms, "VOICE_EVENT");
        }
        VoiceEventKind::Muted { indicator } => {
            tracing::info!(target: "atlas_voice", kind = "muted", indicator = %indicator, ms = event.at_ms, "VOICE_EVENT");
        }
        VoiceEventKind::UnrecognizedSpeech => {
            tracing::info!(target: "atlas_voice", kind = "unrecognized_speech", ms = event.at_ms, "VOICE_EVENT");
        }
        VoiceEventKind::RawAudioRetained { path } => {
            tracing::info!(target: "atlas_voice", kind = "raw_audio_retained", path = %path.display(), ms = event.at_ms, "VOICE_EVENT");
        }
    }
}

struct DaemonVoiceAgent {
    provider: Option<Arc<dyn Provider>>,
    guard: Arc<Mutex<ToolGuard>>,
    runtime: tokio::runtime::Handle,
    model: String,
    chunks: std::collections::VecDeque<AgentChunk>,
    receiver: Option<std::sync::mpsc::Receiver<Result<String, String>>>,
    cancelled: bool,
}

impl DaemonVoiceAgent {
    fn new(state: &DaemonState, runtime: tokio::runtime::Handle) -> Self {
        Self {
            provider: state.provider.clone(),
            guard: Arc::clone(&state.guard),
            runtime,
            model: state
                .configured_model
                .clone()
                .unwrap_or_else(|| "default".to_owned()),
            chunks: std::collections::VecDeque::new(),
            receiver: None,
            cancelled: false,
        }
    }
}

fn local_voice_answer(prompt: &str) -> String {
    let lower = prompt.to_ascii_lowercase();
    if lower.contains("hello") || lower == "hi" || lower.contains("hey atlas") {
        "Hello. I am Atlas, and I heard you on the live microphone.".to_owned()
    } else if lower.contains("what can you do") {
        "I can listen on the microphone, understand your speech, and answer through the speakers. Configure a model provider for full conversations.".to_owned()
    } else {
        format!("I heard you say: {prompt}.")
    }
}

impl VoiceAgent for DaemonVoiceAgent {
    fn start(&mut self, prompt: &str) -> Result<(), atlas_voice::VoiceError> {
        self.chunks.clear();
        self.receiver = None;
        self.cancelled = false;
        let known = KnownSecrets::new();
        let visible = match filter_message_for_model(prompt, &known) {
            FilteredMessage::Visible(text) => text,
            FilteredMessage::Hidden(_) => {
                self.chunks.push_back(AgentChunk::Text(
                    "I cannot process that request.".to_owned(),
                ));
                self.chunks.push_back(AgentChunk::Done);
                return Ok(());
            }
        };
        if let Some(provider) = self.provider.clone() {
            let guard = Arc::clone(&self.guard);
            let model = self.model.clone();
            let (sender, receiver) = std::sync::mpsc::channel();
            self.receiver = Some(receiver);
            let runtime = self.runtime.clone();
            runtime.spawn(async move {
                let config = AgentConfig {
                    model,
                    ..AgentConfig::default()
                };
                let result = match Agent::new(provider, guard, config) {
                    Ok(agent) => match agent.run(&visible).await {
                        Ok(result) => sanitize_model_output(&result.answer, &known)
                            .map(|answer| answer.to_string())
                            .map_err(|_| "The answer was hidden for safety.".to_owned()),
                        Err(error) => {
                            tracing::warn!(%error, "voice agent turn failed");
                            Err("I could not complete that request.".to_owned())
                        }
                    },
                    Err(error) => {
                        tracing::warn!(%error, "voice agent setup failed");
                        Err("I could not start the agent.".to_owned())
                    }
                };
                let _ = sender.send(result);
            });
        } else {
            self.chunks
                .push_back(AgentChunk::Text(local_voice_answer(&visible)));
            self.chunks.push_back(AgentChunk::Done);
        }
        Ok(())
    }

    fn poll(&mut self) -> Result<Option<AgentChunk>, atlas_voice::VoiceError> {
        if self.cancelled {
            return Ok(None);
        }
        if let Some(chunk) = self.chunks.pop_front() {
            return Ok(Some(chunk));
        }
        if let Some(receiver) = &self.receiver {
            match receiver.try_recv() {
                Ok(Ok(answer)) => {
                    self.receiver = None;
                    self.chunks.push_back(AgentChunk::Text(answer));
                    self.chunks.push_back(AgentChunk::Done);
                    return Ok(self.chunks.pop_front());
                }
                Ok(Err(message)) => {
                    self.receiver = None;
                    self.chunks.push_back(AgentChunk::Text(message));
                    self.chunks.push_back(AgentChunk::Done);
                    return Ok(self.chunks.pop_front());
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => return Ok(None),
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    self.receiver = None;
                    self.chunks.push_back(AgentChunk::Done);
                    return Ok(self.chunks.pop_front());
                }
            }
        }
        Ok(None)
    }

    fn cancel(&mut self) {
        self.cancelled = true;
        self.receiver = None;
        self.chunks.clear();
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
    #[error(transparent)]
    Provider(#[from] ProviderError),
    #[error(transparent)]
    Guard(#[from] ToolGuardError),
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
    use super::{is_peer_allowed, workspace_candidate_is_usable};

    #[test]
    fn rejects_root_and_home_as_tool_workspace() {
        assert!(!workspace_candidate_is_usable(std::path::Path::new("/")));
        if let Some(home) = std::env::var_os("HOME") {
            assert!(!workspace_candidate_is_usable(std::path::Path::new(&home)));
        }
    }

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
