//! Phase 4 user-facing tools.
//!
//! Shell requests are always routed through `atlas-sandbox`. Filesystem tools
//! are restricted to the configured workspace; P4-02 adds the shared output
//! and runtime caps around this surface.

use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use atlas_broker::{BrokerAction, BrokerClient, BrokerRequest, GrantScope};
use atlas_sandbox::{BoundedOutput, ReadOnlyCommand, SandboxCommand, SandboxSpec, SandboxStart};
use thiserror::Error;

pub mod guard;
pub use guard::{ToolGuard, ToolGuardConfig, ToolGuardError};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ToolRequest {
    Shell {
        command: String,
    },
    Read {
        path: PathBuf,
    },
    Write {
        path: PathBuf,
        content: String,
    },
    Edit {
        path: PathBuf,
        old: String,
        new: String,
    },
    Search {
        path: PathBuf,
        query: String,
    },
    SystemInfo,
    /// Submit a typed host action to the separate broker process. Never falls
    /// back to local process execution when the broker is unavailable.
    HostAction {
        action_json: String,
        scope: String,
    },
    DetectExternalAgents,
}

impl ToolRequest {
    pub const fn names() -> &'static [&'static str] {
        &[
            "shell",
            "read",
            "write",
            "edit",
            "search",
            "system_info",
            "host_action",
            "detect_external_agents",
        ]
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolOutput {
    pub text: String,
    /// True when execution passed through verified sandbox containment.
    pub contained: bool,
    pub truncated: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ToolLimits {
    pub max_output_bytes: usize,
    pub shell_timeout: Duration,
}

impl Default for ToolLimits {
    fn default() -> Self {
        Self {
            max_output_bytes: 1024 * 1024,
            shell_timeout: Duration::from_secs(30),
        }
    }
}

#[derive(Debug, Error)]
pub enum ToolError {
    #[error("workspace path is invalid: {0}")]
    InvalidWorkspace(PathBuf),
    #[error("tool path must be within the workspace: {0}")]
    PathOutsideWorkspace(PathBuf),
    #[error("tool path cannot be resolved: {0}")]
    PathUnresolvable(PathBuf),
    #[error("protected Atlas guard, broker, or audit path is not editable: {0}")]
    ProtectedPath(PathBuf),
    #[error("edit text must not be empty")]
    EmptyEditMatch,
    #[error("edit requires exactly one match; found {matches}")]
    EditMatchCount { matches: usize },
    #[error("search query must not be empty")]
    EmptySearchQuery,
    #[error("tool output limit and shell timeout must both be greater than zero")]
    InvalidLimits,
    #[error("tool exceeded its runtime limit of {timeout_millis} ms")]
    TimedOut { timeout_millis: u128 },
    #[error("shell failed (exit {status:?}): {stderr}")]
    ShellFailed { status: Option<i32>, stderr: String },
    #[error("sandbox execution failed: {0}")]
    Sandbox(#[from] atlas_sandbox::SandboxError),
    #[error("filesystem operation failed for {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("broker is unavailable or rejected the request: {0}")]
    Broker(String),
    #[error("guard blocked {action}: {explanation}")]
    BlockedByGuard { action: String, explanation: String },
    #[error("guard audit failed: {0}")]
    GuardAudit(String),
}

pub struct ToolExecutor {
    workspace: PathBuf,
    sandbox: SandboxStart,
    limits: ToolLimits,
}

impl ToolExecutor {
    pub fn new(workspace: impl AsRef<Path>) -> Result<Self, ToolError> {
        Self::with_limits(workspace, ToolLimits::default())
    }

    pub fn with_limits(workspace: impl AsRef<Path>, limits: ToolLimits) -> Result<Self, ToolError> {
        if limits.max_output_bytes == 0 || limits.shell_timeout.is_zero() {
            return Err(ToolError::InvalidLimits);
        }
        let workspace = workspace
            .as_ref()
            .canonicalize()
            .map_err(|_| ToolError::InvalidWorkspace(workspace.as_ref().to_path_buf()))?;
        if !workspace.is_dir() {
            return Err(ToolError::InvalidWorkspace(workspace));
        }
        let mut spec = SandboxSpec::new(&workspace)
            .map_err(|_| ToolError::InvalidWorkspace(workspace.clone()))?;
        for relative in [
            "crates/atlas-guard",
            "crates/atlas-broker",
            "crates/atlas-memory/migrations",
            "crates/atlas-memory/src/database.rs",
        ] {
            let protected = workspace.join(relative);
            if protected.exists() {
                spec = spec
                    .add_read_only_path(&protected)
                    .map_err(|_| ToolError::InvalidWorkspace(protected.clone()))?;
            }
        }
        let sandbox = SandboxStart::start(spec);
        Ok(Self {
            workspace,
            sandbox,
            limits,
        })
    }

    pub fn contained(&self) -> bool {
        self.sandbox.is_contained()
    }

    /// The only tool execution entry point. Every call goes through the
    /// guard before any process, filesystem, or broker effect is attempted.
    pub fn execute(
        &self,
        request: ToolRequest,
        guard: &mut ToolGuard,
    ) -> Result<ToolOutput, ToolError> {
        let decision = guard.check(&request);
        let mut result = if decision.allowed() {
            self.execute_raw(request.clone())
        } else {
            Err(ToolError::BlockedByGuard {
                action: decision.action.clone(),
                explanation: decision.explanation().to_owned(),
            })
        };
        if let Ok(output) = result {
            result = Ok(guard.wrap_outside_content(&request, output));
        }
        guard.record(&decision, &result)?;
        result
    }

    fn execute_raw(&self, request: ToolRequest) -> Result<ToolOutput, ToolError> {
        let started = Instant::now();
        let mut output = match request {
            ToolRequest::Shell { command } => self.shell(&command),
            ToolRequest::Read { path } => self.read(&path),
            ToolRequest::Write { path, content } => self.write(&path, &content),
            ToolRequest::Edit { path, old, new } => self.edit(&path, &old, &new),
            ToolRequest::Search { path, query } => self.search(&path, &query),
            ToolRequest::SystemInfo => self.system_info(),
            ToolRequest::HostAction { action_json, scope } => {
                self.host_action(&action_json, &scope)
            }
            ToolRequest::DetectExternalAgents => self.detect_external_agents(),
        }?;
        if started.elapsed() > self.limits.shell_timeout {
            return Err(ToolError::TimedOut {
                timeout_millis: self.limits.shell_timeout.as_millis(),
            });
        }
        let (text, truncated) = cap_text(&output.text, self.limits.max_output_bytes);
        output.text = text;
        output.truncated |= truncated;
        Ok(output)
    }

    fn host_action(&self, action_json: &str, scope: &str) -> Result<ToolOutput, ToolError> {
        let runtime = std::env::var_os("XDG_RUNTIME_DIR")
            .ok_or_else(|| ToolError::Broker("XDG_RUNTIME_DIR is unset".to_owned()))?;
        let socket = PathBuf::from(runtime).join("atlas/broker.sock");
        let action: BrokerAction = serde_json::from_str(action_json)
            .map_err(|error| ToolError::Broker(format!("invalid typed action: {error}")))?;
        let scope = GrantScope::new(scope)
            .map_err(|error| ToolError::Broker(format!("invalid grant scope: {error}")))?;
        let response = BrokerClient::new(socket)
            .request(&BrokerRequest::Execute { scope, action })
            .map_err(|error| ToolError::Broker(error.to_string()))?;
        if !response.ok {
            return Err(ToolError::Broker(
                response
                    .error
                    .unwrap_or_else(|| "broker denied action".to_owned()),
            ));
        }
        Ok(ToolOutput {
            text: response
                .result
                .map(|value| value.to_string())
                .unwrap_or_default(),
            contained: false,
            truncated: false,
        })
    }

    fn detect_external_agents(&self) -> Result<ToolOutput, ToolError> {
        let runtime = std::env::var_os("XDG_RUNTIME_DIR")
            .ok_or_else(|| ToolError::Broker("XDG_RUNTIME_DIR is unset".to_owned()))?;
        let socket = PathBuf::from(runtime).join("atlas/broker.sock");
        let response = BrokerClient::new(socket)
            .request(&BrokerRequest::DetectExternalAgents)
            .map_err(|error| ToolError::Broker(error.to_string()))?;
        if !response.ok {
            return Err(ToolError::Broker(
                response
                    .error
                    .unwrap_or_else(|| "broker detection failed".to_owned()),
            ));
        }
        Ok(ToolOutput {
            text: response
                .result
                .map(|value| value.to_string())
                .unwrap_or_default(),
            contained: false,
            truncated: false,
        })
    }

    fn shell(&self, command: &str) -> Result<ToolOutput, ToolError> {
        let request = SandboxCommand::Arbitrary {
            program: "/bin/sh",
            args: &["-c", command],
        };
        let output = self
            .sandbox
            .execute_bounded(
                &request,
                self.limits.shell_timeout,
                self.limits.max_output_bytes,
            )
            .map_err(map_sandbox_error)?;
        output_to_tool(output, self.sandbox.is_contained())
    }

    fn read(&self, path: &Path) -> Result<ToolOutput, ToolError> {
        let path = self.resolve_path(path)?;
        let file = File::open(&path).map_err(|source| ToolError::Io {
            path: path.clone(),
            source,
        })?;
        let mut bytes = Vec::new();
        file.take(self.limits.max_output_bytes.saturating_add(1) as u64)
            .read_to_end(&mut bytes)
            .map_err(|source| ToolError::Io {
                path: path.clone(),
                source,
            })?;
        Ok(ToolOutput {
            text: String::from_utf8_lossy(&bytes).into_owned(),
            contained: false,
            truncated: bytes.len() > self.limits.max_output_bytes,
        })
    }

    fn write(&self, path: &Path, content: &str) -> Result<ToolOutput, ToolError> {
        let path = self.resolve_path(path)?;
        self.ensure_editable(&path)?;
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|source| ToolError::Io {
                path: parent.to_path_buf(),
                source,
            })?;
        }
        fs::write(&path, content).map_err(|source| ToolError::Io {
            path: path.clone(),
            source,
        })?;
        Ok(ToolOutput {
            text: format!(
                "wrote {} bytes to {}",
                content.len(),
                display_relative(&self.workspace, &path)
            ),
            contained: false,
            truncated: false,
        })
    }

    fn edit(&self, path: &Path, old: &str, new: &str) -> Result<ToolOutput, ToolError> {
        if old.is_empty() {
            return Err(ToolError::EmptyEditMatch);
        }
        let path = self.resolve_path(path)?;
        self.ensure_editable(&path)?;
        let original = fs::read_to_string(&path).map_err(|source| ToolError::Io {
            path: path.clone(),
            source,
        })?;
        let matches = original.match_indices(old).count();
        if matches != 1 {
            return Err(ToolError::EditMatchCount { matches });
        }
        let edited = original.replacen(old, new, 1);
        fs::write(&path, edited).map_err(|source| ToolError::Io {
            path: path.clone(),
            source,
        })?;
        Ok(ToolOutput {
            text: format!("edited {}", display_relative(&self.workspace, &path)),
            contained: false,
            truncated: false,
        })
    }

    fn search(&self, path: &Path, query: &str) -> Result<ToolOutput, ToolError> {
        if query.is_empty() {
            return Err(ToolError::EmptySearchQuery);
        }
        let path = self.resolve_path(path)?;
        let mut files = Vec::new();
        collect_files(&path, &mut files)?;
        files.sort();
        let mut matches = Vec::new();
        for file in files {
            let contents = match fs::read_to_string(&file) {
                Ok(contents) => contents,
                Err(error) if error.kind() == std::io::ErrorKind::InvalidData => continue,
                Err(source) => {
                    return Err(ToolError::Io { path: file, source });
                }
            };
            for (index, line) in contents.lines().enumerate() {
                if line.contains(query) {
                    matches.push(format!(
                        "{}:{}:{line}",
                        display_relative(&self.workspace, &file),
                        index + 1
                    ));
                }
            }
        }
        Ok(ToolOutput {
            text: matches.join("\n"),
            contained: false,
            truncated: false,
        })
    }

    fn system_info(&self) -> Result<ToolOutput, ToolError> {
        let os = fs::read_to_string("/etc/os-release")
            .ok()
            .and_then(|contents| {
                contents
                    .lines()
                    .find_map(|line| line.strip_prefix("PRETTY_NAME="))
                    .map(|value| value.trim_matches('"').to_owned())
            })
            .unwrap_or_else(|| std::env::consts::OS.to_owned());
        let cpuinfo = fs::read_to_string("/proc/cpuinfo").unwrap_or_default();
        let cpu = cpuinfo
            .lines()
            .find_map(|line| line.strip_prefix("model name"))
            .and_then(|line| {
                line.split_once(':')
                    .map(|(_, value)| value.trim().to_owned())
            })
            .unwrap_or_else(|| std::env::consts::ARCH.to_owned());
        let memory = fs::read_to_string("/proc/meminfo")
            .unwrap_or_default()
            .lines()
            .filter(|line| line.starts_with("MemTotal:") || line.starts_with("MemAvailable:"))
            .collect::<Vec<_>>()
            .join("\n");
        let disk = self
            .sandbox
            .execute_bounded(
                &SandboxCommand::ReadOnly(ReadOnlyCommand::DiskFree),
                self.limits.shell_timeout,
                self.limits.max_output_bytes,
            )
            .map_err(map_sandbox_error)?;
        let disk = output_to_tool(disk, self.sandbox.is_contained())?.text;
        Ok(ToolOutput {
            text: format!("OS: {os}\nCPU: {cpu}\nMemory:\n{memory}\nDisk:\n{disk}"),
            contained: self.sandbox.is_contained(),
            truncated: false,
        })
    }

    fn resolve_path(&self, path: &Path) -> Result<PathBuf, ToolError> {
        let candidate = if path.is_absolute() {
            path.to_path_buf()
        } else {
            self.workspace.join(path)
        };
        let mut cursor = candidate.clone();
        let mut suffix = Vec::new();
        loop {
            match fs::symlink_metadata(&cursor) {
                Ok(metadata) if metadata.file_type().is_symlink() => {
                    let canonical = cursor
                        .canonicalize()
                        .map_err(|_| ToolError::PathUnresolvable(candidate.clone()))?;
                    if !canonical.starts_with(&self.workspace) {
                        return Err(ToolError::PathOutsideWorkspace(candidate));
                    }
                    let resolved = suffix
                        .iter()
                        .rev()
                        .fold(canonical, |base, component: &std::ffi::OsString| {
                            base.join(component)
                        });
                    return self.check_resolved(candidate, resolved);
                }
                Ok(_) => {
                    let canonical = cursor
                        .canonicalize()
                        .map_err(|_| ToolError::PathUnresolvable(candidate.clone()))?;
                    let resolved = suffix
                        .iter()
                        .rev()
                        .fold(canonical, |base, component: &std::ffi::OsString| {
                            base.join(component)
                        });
                    return self.check_resolved(candidate, resolved);
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    let name = cursor
                        .file_name()
                        .ok_or_else(|| ToolError::PathUnresolvable(candidate.clone()))?;
                    suffix.push(name.to_owned());
                    cursor = cursor
                        .parent()
                        .ok_or_else(|| ToolError::PathUnresolvable(candidate.clone()))?
                        .to_path_buf();
                }
                Err(_) => return Err(ToolError::PathUnresolvable(candidate)),
            }
        }
    }

    fn check_resolved(&self, original: PathBuf, resolved: PathBuf) -> Result<PathBuf, ToolError> {
        if resolved.starts_with(&self.workspace) {
            Ok(resolved)
        } else {
            Err(ToolError::PathOutsideWorkspace(original))
        }
    }

    fn ensure_editable(&self, path: &Path) -> Result<(), ToolError> {
        let relative = path
            .strip_prefix(&self.workspace)
            .map_err(|_| ToolError::PathOutsideWorkspace(path.to_path_buf()))?;
        let components = relative
            .components()
            .map(|component| component.as_os_str().to_string_lossy())
            .collect::<Vec<_>>();
        let protected_module = components.len() >= 2
            && components[0] == "crates"
            && matches!(components[1].as_ref(), "atlas-guard" | "atlas-broker");
        let audit_code = components.iter().any(|component| {
            let component = component.to_ascii_lowercase();
            component.contains("audit")
        });
        if protected_module || audit_code {
            return Err(ToolError::ProtectedPath(path.to_path_buf()));
        }
        Ok(())
    }
}

fn output_to_tool(output: BoundedOutput, contained: bool) -> Result<ToolOutput, ToolError> {
    if !output.status.success() {
        return Err(ToolError::ShellFailed {
            status: output.status.code(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        });
    }
    Ok(ToolOutput {
        text: String::from_utf8_lossy(&output.stdout).into_owned(),
        contained,
        truncated: output.truncated,
    })
}

fn map_sandbox_error(error: atlas_sandbox::SandboxError) -> ToolError {
    match error {
        atlas_sandbox::SandboxError::TimedOut { timeout_millis } => {
            ToolError::TimedOut { timeout_millis }
        }
        other => ToolError::Sandbox(other),
    }
}

fn cap_text(text: &str, max_bytes: usize) -> (String, bool) {
    if text.len() <= max_bytes {
        return (text.to_owned(), false);
    }
    let mut boundary = max_bytes;
    while !text.is_char_boundary(boundary) {
        boundary = boundary.saturating_sub(1);
    }
    (text[..boundary].to_owned(), true)
}

fn collect_files(path: &Path, files: &mut Vec<PathBuf>) -> Result<(), ToolError> {
    let metadata = fs::symlink_metadata(path).map_err(|source| ToolError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if metadata.file_type().is_symlink() {
        return Ok(());
    }
    if metadata.is_file() {
        files.push(path.to_path_buf());
        return Ok(());
    }
    if metadata.is_dir() {
        let entries = fs::read_dir(path).map_err(|source| ToolError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        for entry in entries {
            let entry = entry.map_err(|source| ToolError::Io {
                path: path.to_path_buf(),
                source,
            })?;
            collect_files(&entry.path(), files)?;
        }
    }
    Ok(())
}

fn display_relative(workspace: &Path, path: &Path) -> String {
    path.strip_prefix(workspace)
        .unwrap_or(path)
        .display()
        .to_string()
}
