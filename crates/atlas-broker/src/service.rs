//! Local, permission-restricted broker process protocol and execution gate.

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};

use atlas_guard::audit::{AuditRunMode, AuditStore};
use atlas_guard::sudo_password::SudoPasswordStore;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

use crate::{Broker, BrokerAction, BrokerError, BrokerStore, GrantScope};

const MAX_REQUEST_BYTES: usize = 1024 * 1024;
const MAX_OUTPUT_BYTES: usize = 64 * 1024;

/// Synchronous one-request client for the broker Unix socket.
pub struct BrokerClient {
    socket: PathBuf,
}

impl BrokerClient {
    pub fn new(socket: impl Into<PathBuf>) -> Self {
        Self {
            socket: socket.into(),
        }
    }

    pub fn request(&self, request: &BrokerRequest) -> Result<BrokerResponse, BrokerServerError> {
        let mut stream = UnixStream::connect(&self.socket)?;
        stream.set_read_timeout(Some(std::time::Duration::from_secs(60)))?;
        stream.set_write_timeout(Some(std::time::Duration::from_secs(10)))?;
        serde_json::to_writer(&mut stream, request)?;
        stream.write_all(b"\n")?;
        let mut response = Vec::new();
        BufReader::new(stream)
            .take((MAX_REQUEST_BYTES + 1) as u64)
            .read_until(b'\n', &mut response)?;
        if response.len() > MAX_REQUEST_BYTES {
            return Err(BrokerServerError::RequestTooLarge);
        }
        Ok(serde_json::from_slice(&response)?)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
pub enum BrokerRequest {
    Prepare {
        action: BrokerAction,
    },
    DetectExternalAgents,
    RequestRootApproval {
        action: BrokerAction,
    },
    ApproveRootApproval {
        id: i64,
        shown_command: String,
    },
    DenyRootApproval {
        id: i64,
    },
    Grant {
        scope: GrantScope,
        action: BrokerAction,
    },
    ListGrants {
        scope: Option<GrantScope>,
    },
    RevokeGrant {
        id: i64,
        reason: String,
    },
    Execute {
        scope: GrantScope,
        action: BrokerAction,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrokerResponse {
    pub ok: bool,
    pub result: Option<Value>,
    pub error: Option<String>,
}

impl BrokerResponse {
    fn success(value: impl Serialize) -> Self {
        Self {
            ok: true,
            result: serde_json::to_value(value).ok(),
            error: None,
        }
    }

    fn failure(error: impl ToString) -> Self {
        Self {
            ok: false,
            result: None,
            error: Some(error.to_string()),
        }
    }
}

#[derive(Debug, Error)]
pub enum BrokerServerError {
    #[error("broker socket parent must already exist and be private")]
    UnsafeSocketParent,
    #[error("broker socket path is already occupied: {0}")]
    SocketOccupied(PathBuf),
    #[error("broker socket I/O failed: {0}")]
    Io(#[from] std::io::Error),
    #[error("broker request exceeds the {MAX_REQUEST_BYTES}-byte limit")]
    RequestTooLarge,
    #[error("broker request is invalid: {0}")]
    InvalidRequest(#[from] serde_json::Error),
    #[error("broker state lock is poisoned")]
    StatePoisoned,
}

/// Execution boundary. Production uses the sudo-backed implementation; tests
/// can inject an observable local effect without granting machine privileges.
pub trait HostActionRunner: Send + Sync {
    fn run(&self, program: &str, args: &[String]) -> Result<String, String>;
    fn run_user(
        &self,
        program: &str,
        args: &[String],
        working_directory: &Path,
    ) -> Result<String, String>;
}

#[derive(Debug, Default)]
pub struct SudoHostActionRunner;

impl HostActionRunner for SudoHostActionRunner {
    fn run(&self, program: &str, args: &[String]) -> Result<String, String> {
        let password = SudoPasswordStore::new()
            .load()
            .map_err(|error| format!("sudo password is unavailable: {error}"))?;
        let mut child = Command::new("/usr/bin/sudo")
            .args(["-S", "-p", "", "--", program])
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|error| format!("could not start sudo: {error}"))?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(password.as_bytes())
                .and_then(|_| stdin.write_all(b"\n"))
                .map_err(|error| format!("could not provide sudo credential: {error}"))?;
        }
        let output = child
            .wait_with_output()
            .map_err(|error| format!("could not collect sudo result: {error}"))?;
        if !output.status.success() {
            let detail = String::from_utf8_lossy(&output.stderr);
            return Err(format!(
                "approved host command failed (status {:?}): {}",
                output.status.code(),
                cap(&detail)
            ));
        }
        Ok(cap(&String::from_utf8_lossy(&output.stdout)))
    }

    fn run_user(
        &self,
        program: &str,
        args: &[String],
        working_directory: &Path,
    ) -> Result<String, String> {
        let output = Command::new(program)
            .args(args)
            .current_dir(working_directory)
            .env_clear()
            .env("HOME", std::env::var_os("HOME").unwrap_or_default())
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env(
                "XDG_RUNTIME_DIR",
                std::env::var_os("XDG_RUNTIME_DIR").unwrap_or_default(),
            )
            .output()
            .map_err(|error| format!("could not start approved external agent: {error}"))?;
        if !output.status.success() {
            return Err(format!(
                "external agent failed (status {:?}): {}",
                output.status.code(),
                cap(&String::from_utf8_lossy(&output.stderr))
            ));
        }
        Ok(cap(&String::from_utf8_lossy(&output.stdout)))
    }
}

/// A broker server owns the only code path that can turn typed host requests
/// into process execution. Its socket is restricted to the current user.
pub struct BrokerServer {
    socket: PathBuf,
    store: Mutex<BrokerStore>,
    audit: AuditStore,
    runner: Arc<dyn HostActionRunner>,
}

impl BrokerServer {
    pub fn open(
        socket: &Path,
        database: &Path,
        workspace: &Path,
    ) -> Result<Self, BrokerServerError> {
        Self::with_runner(socket, database, workspace, Arc::new(SudoHostActionRunner))
    }

    pub fn with_runner(
        socket: &Path,
        database: &Path,
        workspace: &Path,
        runner: Arc<dyn HostActionRunner>,
    ) -> Result<Self, BrokerServerError> {
        let parent = socket
            .parent()
            .ok_or(BrokerServerError::UnsafeSocketParent)?;
        let metadata = fs::symlink_metadata(parent)?;
        if metadata.file_type().is_symlink()
            || !metadata.is_dir()
            || metadata.permissions().mode() & 0o077 != 0
        {
            return Err(BrokerServerError::UnsafeSocketParent);
        }
        if fs::symlink_metadata(socket).is_ok() {
            return Err(BrokerServerError::SocketOccupied(socket.to_path_buf()));
        }
        Ok(Self {
            socket: socket.to_path_buf(),
            store: Mutex::new(
                BrokerStore::open(database)
                    .map_err(|e| BrokerServerError::Io(std::io::Error::other(e.to_string())))?,
            ),
            audit: AuditStore::open(database, workspace)
                .map_err(|e| BrokerServerError::Io(std::io::Error::other(e.to_string())))?,
            runner,
        })
    }

    /// Serve one request per connection until the listener errors or the
    /// process is terminated by systemd.
    pub fn serve(self) -> Result<(), BrokerServerError> {
        let listener = UnixListener::bind(&self.socket)?;
        fs::set_permissions(&self.socket, fs::Permissions::from_mode(0o600))?;
        for stream in listener.incoming() {
            let stream = stream?;
            if let Err(error) = self.serve_connection(stream) {
                tracing::warn!(%error, "broker request failed");
            }
        }
        Ok(())
    }

    fn serve_connection(&self, mut stream: UnixStream) -> Result<(), BrokerServerError> {
        let mut bytes = Vec::new();
        BufReader::new(stream.try_clone()?)
            .take((MAX_REQUEST_BYTES + 1) as u64)
            .read_until(b'\n', &mut bytes)?;
        if bytes.len() > MAX_REQUEST_BYTES {
            return Err(BrokerServerError::RequestTooLarge);
        }
        let request: BrokerRequest = serde_json::from_slice(&bytes)?;
        let response = self.handle(request)?;
        serde_json::to_writer(&mut stream, &response)?;
        stream.write_all(b"\n")?;
        Ok(())
    }

    pub fn handle(&self, request: BrokerRequest) -> Result<BrokerResponse, BrokerServerError> {
        let mut store = self
            .store
            .lock()
            .map_err(|_| BrokerServerError::StatePoisoned)?;
        let response = match request {
            BrokerRequest::DetectExternalAgents => {
                let paths = ["claude", "opencode", "codex"]
                    .into_iter()
                    .filter_map(|name| find_agent(name).map(|path| (name, path)))
                    .collect::<std::collections::BTreeMap<_, _>>();
                BrokerResponse::success(paths)
            }
            BrokerRequest::Prepare { action } => match Broker::prepare(&action) {
                Ok(prepared) => BrokerResponse::success(serde_json::json!({
                    "kind": prepared.kind().wire_name(),
                    "explanation": prepared.explanation(),
                    "command": prepared.command_display(),
                })),
                Err(error) => BrokerResponse::failure(error),
            },
            BrokerRequest::RequestRootApproval { action } => {
                match store.request_root_approval(&action) {
                    Ok(approval) => BrokerResponse::success(approval),
                    Err(error) => BrokerResponse::failure(error),
                }
            }
            BrokerRequest::ApproveRootApproval { id, shown_command } => {
                match store.approve_root_approval(id, &shown_command) {
                    Ok(approval) => BrokerResponse::success(approval),
                    Err(error) => BrokerResponse::failure(error),
                }
            }
            BrokerRequest::DenyRootApproval { id } => match store.deny_root_approval(id) {
                Ok(approval) => BrokerResponse::success(approval),
                Err(error) => BrokerResponse::failure(error),
            },
            BrokerRequest::Grant { scope, action } => match store.grant(&scope, &action) {
                Ok(grant) => {
                    if let Err(error) = self.audit.record_broker_action(
                        action.kind().wire_name(),
                        "explicit_grant_command",
                        "approved:grant_created",
                        AuditRunMode::Record,
                    ) {
                        BrokerResponse::failure(format!(
                            "grant {} was stored but its audit append failed: {error}",
                            grant.id
                        ))
                    } else {
                        BrokerResponse::success(grant)
                    }
                }
                Err(error) => BrokerResponse::failure(error),
            },
            BrokerRequest::ListGrants { scope } => match store.list_grants(scope.as_ref()) {
                Ok(grants) => BrokerResponse::success(grants),
                Err(error) => BrokerResponse::failure(error),
            },
            BrokerRequest::RevokeGrant { id, reason } => match store.revoke_grant(id, &reason) {
                Ok(grant) => {
                    if let Err(error) = self.audit.record_broker_action(
                        grant.action.kind().wire_name(),
                        "explicit_revoke_command",
                        "approved:grant_revoked",
                        AuditRunMode::Record,
                    ) {
                        BrokerResponse::failure(format!(
                            "grant {} was revoked but its audit append failed: {error}",
                            grant.id
                        ))
                    } else {
                        BrokerResponse::success(grant)
                    }
                }
                Err(error) => BrokerResponse::failure(error),
            },
            BrokerRequest::Execute { scope, action } => self.execute(&mut store, &scope, &action),
        };
        Ok(response)
    }

    fn execute(
        &self,
        store: &mut BrokerStore,
        scope: &GrantScope,
        action: &BrokerAction,
    ) -> BrokerResponse {
        let prepared = match Broker::prepare(action) {
            Ok(prepared) => prepared,
            Err(error) => return BrokerResponse::failure(error),
        };
        let route = if matches!(
            action.kind(),
            crate::BrokerActionKind::RunAsRoot | crate::BrokerActionKind::ApplySelfUpdate
        ) {
            match store.authorize_root_once(action) {
                Ok(_) => "exact_command_approval",
                Err(error) => {
                    let _ = self.audit.record_broker_action(
                        action.kind().wire_name(),
                        "exact_command_approval",
                        "denied:approval_required_or_invalid",
                        AuditRunMode::Record,
                    );
                    return BrokerResponse::failure(error);
                }
            }
        } else {
            match store.is_granted(scope, action) {
                Ok(true) => "scoped_grant",
                Ok(false) => {
                    let _ = self.audit.record_broker_action(
                        action.kind().wire_name(),
                        "scoped_grant",
                        "denied:grant_missing_or_revoked",
                        AuditRunMode::Record,
                    );
                    return BrokerResponse::failure(BrokerError::ApprovalRequired {
                        command_display: prepared
                            .command_display()
                            .unwrap_or_else(|| prepared.explanation().to_owned()),
                    });
                }
                Err(error) => return BrokerResponse::failure(error),
            }
        };
        let execution = match prepared.effect() {
            crate::BrokerEffect::PrivilegedCommand { program, args } => {
                self.runner.run(program, args)
            }
            crate::BrokerEffect::UserCommand {
                program,
                args,
                working_directory,
            } => self.runner.run_user(program, args, working_directory),
            crate::BrokerEffect::SelfUpdate { candidate_root } => {
                deploy_self_update(candidate_root)
            }
            crate::BrokerEffect::SandboxNetworkGrant { .. }
            | crate::BrokerEffect::SandboxFolderGrant { .. } => {
                return BrokerResponse::failure("sandbox grants are policy data, not host commands")
            }
        };
        let outcome = match &execution {
            Ok(_) => "approved:completed".to_owned(),
            Err(error) => format!("approved:failed:{}", safe_detail(error)),
        };
        if let Err(error) = self.audit.record_broker_action(
            action.kind().wire_name(),
            route,
            &outcome,
            AuditRunMode::Record,
        ) {
            return BrokerResponse::failure(format!(
                "host action finished but audit append failed: {error}"
            ));
        }
        match execution {
            Ok(output) => BrokerResponse::success(serde_json::json!({
                "status": "completed",
                "output": cap(&output),
                "approval_route": route,
            })),
            Err(error) => BrokerResponse::failure(error),
        }
    }
}

fn deploy_self_update(candidate_root: &Path) -> Result<String, String> {
    let home =
        PathBuf::from(std::env::var_os("HOME").ok_or_else(|| "broker HOME is unset".to_owned())?);
    let bin_dir = home.join(".local/bin");
    let unit_dir = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| home.join(".config"))
        .join("systemd/user");
    let runtime_dir = PathBuf::from(
        std::env::var_os("XDG_RUNTIME_DIR")
            .ok_or_else(|| "broker XDG_RUNTIME_DIR is unset".to_owned())?,
    );
    fs::create_dir_all(&bin_dir).map_err(|error| error.to_string())?;
    fs::create_dir_all(&unit_dir).map_err(|error| error.to_string())?;
    let stage = tempfile::Builder::new()
        .prefix("atlas-broker-update-")
        .tempdir()
        .map_err(|error| format!("cannot create rollback snapshot: {error}"))?;
    let names = [
        "atlas",
        "atlas-daemon",
        "atlas-broker",
        "atlas-sandbox-helper",
        "atlas-sandbox-probe",
    ];
    let unit_names = ["atlas-daemon.service", "atlas-broker.service"];
    let mut existed = Vec::new();
    for name in names {
        let installed = bin_dir.join(name);
        let backup = stage.path().join(name);
        let mode = match fs::symlink_metadata(&installed) {
            Ok(metadata) => {
                if metadata.file_type().is_symlink() || !metadata.is_file() {
                    return Err(format!(
                        "refusing to replace non-regular installed binary {}",
                        installed.display()
                    ));
                }
                #[cfg(unix)]
                use std::os::unix::fs::PermissionsExt;
                Some(metadata.permissions().mode() & 0o777)
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => return Err(error.to_string()),
        };
        if let Some(mode) = mode {
            fs::copy(&installed, &backup).map_err(|error| error.to_string())?;
            set_mode(&backup, mode)?;
        }
        existed.push((installed, backup, mode));
    }
    for name in unit_names {
        let installed = unit_dir.join(name);
        let backup = stage.path().join(name);
        let mode = match fs::symlink_metadata(&installed) {
            Ok(metadata) => {
                if metadata.file_type().is_symlink() || !metadata.is_file() {
                    return Err(format!(
                        "refusing to replace non-regular service unit {}",
                        installed.display()
                    ));
                }
                #[cfg(unix)]
                use std::os::unix::fs::PermissionsExt;
                Some(metadata.permissions().mode() & 0o777)
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => return Err(error.to_string()),
        };
        if let Some(mode) = mode {
            fs::copy(&installed, &backup).map_err(|error| error.to_string())?;
            set_mode(&backup, mode)?;
        }
        existed.push((installed, backup, mode));
    }
    let broker_enabled = service_enabled("atlas-broker.service");
    let daemon_enabled = service_enabled("atlas-daemon.service");
    let broker_was_active = service_active("atlas-broker.service");
    let apply = || -> Result<(), String> {
        for name in names {
            let source = candidate_root.join("target/release").join(name);
            let destination = bin_dir.join(name);
            copy_atomic(&source, &destination, 0o755)?;
        }
        for name in unit_names {
            let source = candidate_root.join("packaging/systemd").join(name);
            let destination = unit_dir.join(name);
            let contents = fs::read_to_string(source).map_err(|error| error.to_string())?;
            let contents = contents.replace("%h/.local/bin", &bin_dir.to_string_lossy());
            write_atomic(&destination, contents.as_bytes(), 0o644)?;
        }
        systemctl(&["daemon-reload"])?;
        systemctl(&["enable", "atlas-broker.service"])?;
        systemctl(&["enable", "atlas-daemon.service"])?;
        if !broker_was_active {
            systemctl(&["start", "atlas-broker.service"])?;
        }
        systemctl(&["restart", "atlas-daemon.service"])?;
        let atlas = bin_dir.join("atlas");
        let ready = (0..50).any(|_| {
            let ready = Command::new(&atlas)
                .arg("ping")
                .env("XDG_RUNTIME_DIR", &runtime_dir)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .is_ok_and(|status| status.success());
            if !ready {
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            ready
        });
        if !ready {
            return Err("new daemon did not pass atlas ping health check".to_owned());
        }
        Ok(())
    };
    if let Err(error) = apply() {
        let mut rollback_errors = Vec::new();
        for (installed, backup, mode) in existed {
            let restore = if let Some(mode) = mode {
                copy_atomic(&backup, &installed, mode)
            } else {
                match fs::remove_file(&installed) {
                    Ok(()) => Ok(()),
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
                    Err(error) => Err(error.to_string()),
                }
            };
            if let Err(restore_error) = restore {
                rollback_errors.push(restore_error.to_string());
            }
        }
        if let Err(restore_error) = systemctl(&["daemon-reload"]) {
            rollback_errors.push(restore_error);
        }
        if !broker_enabled {
            let _ = systemctl(&["disable", "atlas-broker.service"]);
        }
        if !broker_was_active {
            let _ = systemctl(&["stop", "atlas-broker.service"]);
        }
        if !daemon_enabled {
            let _ = systemctl(&["disable", "atlas-daemon.service"]);
        }
        let old_daemon_restarted = systemctl(&["restart", "atlas-daemon.service"]).is_ok();
        if !rollback_errors.is_empty() || !old_daemon_restarted {
            return Err(format!(
                "{error}; rollback had errors: {}; old daemon restart success={old_daemon_restarted}",
                rollback_errors.join("; ")
            ));
        }
        return Err(format!(
            "{error}; previous binaries and units restored; old daemon restarted"
        ));
    }
    Ok("Atlas update installed; atlas-daemon passed its ping health check.".to_owned())
}

fn copy_atomic(source: &Path, destination: &Path, mode: u32) -> Result<(), String> {
    let parent = destination
        .parent()
        .ok_or_else(|| "destination has no parent directory".to_owned())?;
    let staged = tempfile::NamedTempFile::new_in(parent)
        .map_err(|error| format!("could not stage {}: {error}", destination.display()))?;
    fs::copy(source, staged.path()).map_err(|error| error.to_string())?;
    set_mode(staged.path(), mode)?;
    staged.persist(destination).map_err(|error| {
        format!(
            "could not atomically install {}: {error}",
            destination.display()
        )
    })?;
    Ok(())
}

fn write_atomic(destination: &Path, contents: &[u8], mode: u32) -> Result<(), String> {
    let parent = destination
        .parent()
        .ok_or_else(|| "destination has no parent directory".to_owned())?;
    let mut staged = tempfile::NamedTempFile::new_in(parent)
        .map_err(|error| format!("could not stage {}: {error}", destination.display()))?;
    staged
        .write_all(contents)
        .map_err(|error| error.to_string())?;
    set_mode(staged.path(), mode)?;
    staged.persist(destination).map_err(|error| {
        format!(
            "could not atomically install {}: {error}",
            destination.display()
        )
    })?;
    Ok(())
}

fn service_enabled(service: &str) -> bool {
    Command::new("systemctl")
        .args(["--user", "is-enabled", "--quiet", service])
        .status()
        .is_ok_and(|status| status.success())
}

fn service_active(service: &str) -> bool {
    Command::new("systemctl")
        .args(["--user", "is-active", "--quiet", service])
        .status()
        .is_ok_and(|status| status.success())
}

fn systemctl(arguments: &[&str]) -> Result<(), String> {
    let status = Command::new("systemctl")
        .arg("--user")
        .args(arguments)
        .status()
        .map_err(|error| format!("could not run systemctl: {error}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!(
            "systemctl {} failed with status {:?}",
            arguments.join(" "),
            status.code()
        ))
    }
}

fn set_mode(path: &Path, mode: u32) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(mode))
            .map_err(|error| error.to_string())
    }
    #[cfg(not(unix))]
    {
        let _ = (path, mode);
        Ok(())
    }
}

fn find_agent(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .map(|directory| directory.join(name))
        .find(|candidate| {
            candidate.is_absolute()
                && candidate.is_file()
                && crate::BrokerAction::launch_external_agent(
                    &candidate.to_string_lossy(),
                    &[],
                    "/tmp",
                )
                .is_ok()
        })
}

fn cap(value: &str) -> String {
    if value.len() <= MAX_OUTPUT_BYTES {
        value.to_owned()
    } else {
        let mut end = MAX_OUTPUT_BYTES;
        while !value.is_char_boundary(end) {
            end -= 1;
        }
        format!("{}…[truncated]", &value[..end])
    }
}

fn safe_detail(value: &str) -> String {
    value
        .chars()
        .filter(|character| !character.is_control())
        .take(512)
        .collect()
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::net::UnixListener;
    use std::path::Path;
    use std::process::{Command, Stdio};
    use std::sync::{Arc, Mutex};

    use tempfile::TempDir;

    use super::{deploy_self_update, BrokerClient, BrokerRequest, BrokerServer, HostActionRunner};
    use crate::{BrokerAction, GrantScope};

    struct FileRunner {
        calls: Arc<Mutex<Vec<String>>>,
        output: std::path::PathBuf,
    }

    impl HostActionRunner for FileRunner {
        fn run(&self, program: &str, args: &[String]) -> Result<String, String> {
            self.calls
                .lock()
                .expect("runner call log")
                .push(format!("{program} {}", args.join(" ")));
            fs::write(&self.output, "approved effect").map_err(|error| error.to_string())?;
            Ok("host effect applied".to_owned())
        }

        fn run_user(
            &self,
            program: &str,
            args: &[String],
            working_directory: &Path,
        ) -> Result<String, String> {
            self.run(
                program,
                &[args.to_vec(), vec![working_directory.display().to_string()]].concat(),
            )
        }
    }

    fn server(root: &TempDir, calls: Arc<Mutex<Vec<String>>>) -> BrokerServer {
        let socket_dir = root.path().join("runtime");
        fs::create_dir(&socket_dir).expect("private runtime directory");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&socket_dir, fs::Permissions::from_mode(0o700))
                .expect("private socket directory");
        }
        let workspace = root.path().join("workspace");
        fs::create_dir(&workspace).expect("workspace");
        BrokerServer::with_runner(
            &socket_dir.join("broker.sock"),
            &root.path().join("atlas.db"),
            &workspace,
            Arc::new(FileRunner {
                calls,
                output: root.path().join("effect"),
            }),
        )
        .expect("broker server")
    }

    fn user_command(path: &Path) -> BrokerAction {
        BrokerAction::run_as_root(
            path.to_str().expect("fixture executable path"),
            &["fixture-arg"],
        )
        .expect("valid broker command")
    }

    #[test]
    fn failed_self_update_restores_binaries_units_and_old_daemon_health() {
        static ENV_LOCK: Mutex<()> = Mutex::new(());
        let _guard = ENV_LOCK.lock().expect("environment lock");
        let root = TempDir::new().expect("proof root");
        let home = root.path().join("home");
        let config = home.join(".config");
        let runtime = root.path().join("runtime");
        let bin = home.join(".local/bin");
        let units = config.join("systemd/user");
        let fakebin = root.path().join("fakebin");
        let candidate = root.path().join("candidate");
        let candidate_bin = candidate.join("target/release");
        let candidate_units = candidate.join("packaging/systemd");
        for directory in [
            &bin,
            &units,
            &fakebin,
            &candidate_bin,
            &candidate_units,
            &runtime,
        ] {
            fs::create_dir_all(directory).expect("fixture directory");
        }

        let names = [
            "atlas",
            "atlas-daemon",
            "atlas-broker",
            "atlas-sandbox-helper",
            "atlas-sandbox-probe",
        ];
        let unit_names = ["atlas-daemon.service", "atlas-broker.service"];
        let mut old_binaries = Vec::new();
        for name in names {
            let old = if name == "atlas" {
                "#!/bin/sh\n[ \"$1\" = ping ] && exit 0\nexit 1\n"
            } else if name == "atlas-daemon" {
                "#!/bin/sh\nexec /bin/sleep 60\n"
            } else {
                "old-binary"
            };
            fs::write(bin.join(name), old).expect("old binary");
            old_binaries.push((
                name,
                ring::digest::digest(&ring::digest::SHA256, old.as_bytes())
                    .as_ref()
                    .to_vec(),
            ));
            let new = if name == "atlas" {
                "#!/bin/sh\nexit 19\n"
            } else {
                "new-binary"
            };
            fs::write(candidate_bin.join(name), new).expect("candidate binary");
        }
        for name in unit_names {
            fs::write(units.join(name), format!("old unit: {name}\n")).expect("old unit");
            fs::write(
                candidate_units.join(name),
                format!("new unit: {name}\nExecStart=%h/.local/bin/atlas-daemon\n"),
            )
            .expect("candidate unit");
        }
        let fake_systemctl = fakebin.join("systemctl");
        fs::write(&fake_systemctl, "#!/bin/sh\nexit 0\n").expect("mock systemctl");
        for path in [
            &fake_systemctl,
            &bin.join("atlas"),
            &bin.join("atlas-daemon"),
            &candidate_bin.join("atlas"),
        ] {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(path, fs::Permissions::from_mode(0o700))
                .expect("fixture executable mode");
        }

        let old_environment = [
            ("HOME", std::env::var_os("HOME")),
            ("XDG_CONFIG_HOME", std::env::var_os("XDG_CONFIG_HOME")),
            ("XDG_RUNTIME_DIR", std::env::var_os("XDG_RUNTIME_DIR")),
            ("PATH", std::env::var_os("PATH")),
        ];
        std::env::set_var("HOME", &home);
        std::env::set_var("XDG_CONFIG_HOME", &config);
        std::env::set_var("XDG_RUNTIME_DIR", &runtime);
        std::env::set_var("PATH", format!("{}:/usr/bin:/bin", fakebin.display()));

        let mut old_daemon = Command::new(bin.join("atlas-daemon"))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("start old daemon fixture");
        let result = deploy_self_update(&candidate);
        let restored = old_binaries.iter().all(|(name, expected)| {
            fs::read(bin.join(name)).ok().is_some_and(|bytes| {
                ring::digest::digest(&ring::digest::SHA256, &bytes).as_ref() == expected
            })
        });
        let units_restored = unit_names.iter().all(|name| {
            fs::read(units.join(name)).ok() == Some(format!("old unit: {name}\n").into_bytes())
        });
        let daemon_alive = old_daemon.try_wait().expect("daemon status").is_none();
        let ping = Command::new(bin.join("atlas"))
            .arg("ping")
            .status()
            .expect("restored atlas ping")
            .code()
            .unwrap_or(255);
        let status = if result.is_err() { 1 } else { 0 };
        println!(
            "rollback: exit_status={status} restored_binary_hashes={restored} restored_units={units_restored} old_daemon_alive={daemon_alive} atlas_ping_exit={ping}"
        );
        assert_eq!(status, 1, "candidate must fail health check");
        assert!(result
            .expect_err("failed update must roll back")
            .contains("previous binaries and units restored; old daemon restarted"));
        assert!(restored);
        assert!(units_restored);
        assert!(daemon_alive);
        assert_eq!(ping, 0);

        let _ = old_daemon.kill();
        let _ = old_daemon.wait();
        for (name, value) in old_environment {
            if let Some(value) = value {
                std::env::set_var(name, value);
            } else {
                std::env::remove_var(name);
            }
        }
        println!("rollback_cleanup: child_processes=0");
    }

    #[test]
    fn approved_and_denied_host_actions_cross_one_broker_gate_and_are_audited() {
        let root = TempDir::new().expect("temp dir");
        let calls = Arc::new(Mutex::new(Vec::new()));
        let broker = server(&root, calls.clone());
        let fixture = root.path().join("host-action");
        fs::write(&fixture, "#!/bin/sh\nexit 0\n").expect("fixture");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&fixture, fs::Permissions::from_mode(0o700))
                .expect("executable fixture");
        }
        let action = user_command(&fixture);
        let scope = GrantScope::new("workspace").expect("scope");
        let listener = UnixListener::bind(&broker.socket).expect("broker IPC socket");
        let server_thread = std::thread::spawn(move || {
            for _ in 0..4 {
                let (stream, _) = listener.accept().expect("client connects");
                broker
                    .serve_connection(stream)
                    .expect("broker serves request");
            }
        });
        let client = BrokerClient::new(root.path().join("runtime/broker.sock"));

        let denied = client
            .request(&BrokerRequest::Execute {
                scope: scope.clone(),
                action: action.clone(),
            })
            .expect("broker handles denied request");
        assert!(!denied.ok);
        assert!(!root.path().join("effect").exists());
        assert!(calls.lock().expect("call log").is_empty());

        let request = client
            .request(&BrokerRequest::RequestRootApproval {
                action: action.clone(),
            })
            .expect("approval request");
        let approval: crate::RootApproval =
            serde_json::from_value(request.result.expect("approval response"))
                .expect("approval record");
        let approved = client
            .request(&BrokerRequest::ApproveRootApproval {
                id: approval.id,
                shown_command: approval.command_display.clone(),
            })
            .expect("approval decision");
        assert!(approved.ok);

        let executed = client
            .request(&BrokerRequest::Execute { scope, action })
            .expect("broker executes approved request");
        server_thread.join().expect("broker server thread");
        assert!(executed.ok);
        assert_eq!(
            fs::read_to_string(root.path().join("effect")).expect("host effect"),
            "approved effect"
        );
        assert_eq!(calls.lock().expect("call log").len(), 1);

        let audit = atlas_guard::audit::AuditStore::open(
            &root.path().join("atlas.db"),
            &root.path().join("workspace"),
        )
        .expect("audit store")
        .events()
        .expect("audit events");
        assert_eq!(audit.len(), 2);
        assert!(audit[0]
            .payload
            .contains("denied:approval_required_or_invalid"));
        assert!(audit[1].payload.contains("approved:completed"));
        println!(
            "denied: ok={} host_effect=false runner_calls=0 audit={}",
            denied.ok, audit[0].payload
        );
        println!(
            "approved: ok={} host_effect=true runner_calls=1 audit={}",
            executed.ok, audit[1].payload
        );
    }
}
