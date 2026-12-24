//! Isolation verification from inside a sandbox and fail-closed degradation.

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::{
    command_from_args, route_command, BubblewrapSandbox, ExecutionRoute, SandboxError, SandboxSpec,
    PROBE_IN_SANDBOX_PATH,
};
use nix::sys::signal::{killpg, Signal};
use nix::unistd::Pid;

const ISOLATION_PROBE_TIMEOUT: Duration = Duration::from_secs(10);

const PROBE_FIELDS: &[&str] = &[
    "NNP",
    "SECCOMP",
    "SECCOMP_FILTERS",
    "CAP_INH",
    "CAP_PRM",
    "CAP_EFF",
    "CAP_BND",
    "CAP_AMB",
    "ROOT_WRITE",
    "WORKSPACE_WRITE",
    "TMP_WRITE",
    "DEV_NULL",
    "ENV_CLEAN",
    "UNIX_IPC",
    "NETWORK_SOCKET",
    "HOST_LOOPBACK",
    "ABSENT_PATHS",
    "VISIBLE_PATHS",
    "CHECK_DONE",
];

const PROBE_FORBIDDEN_ENV: &[&str] = &[
    "ATLAS_ISOLATION_HOST_CANARY",
    "ATLAS_HOST_SECRET",
    "ATLAS_API_KEY",
    "OPENAI_API_KEY",
    "ANTHROPIC_API_KEY",
    "AWS_SECRET_ACCESS_KEY",
    "GITHUB_TOKEN",
    "GENERIC_SECRET",
    "SSH_AUTH_SOCK",
    "DBUS_SESSION_BUS_ADDRESS",
    "LD_PRELOAD",
];

static NEXT_PROBE_FIXTURE: AtomicU64 = AtomicU64::new(0);

/// Result of one property checked from inside a sandbox.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IsolationCheck {
    pub name: String,
    pub ok: bool,
    pub detail: String,
}

/// Complete result of the in-sandbox isolation self-check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IsolationReport {
    pub ok: bool,
    pub detail: String,
    pub checks: Vec<IsolationCheck>,
}

impl IsolationReport {
    fn failed(detail: impl Into<String>) -> Self {
        Self {
            ok: false,
            detail: detail.into(),
            checks: Vec::new(),
        }
    }
}

/// A request to run something inside a sandbox.
///
/// Arbitrary commands are a distinct typed request from the fixed read-only
/// diagnostics. The `Arbitrary` payload is passed opaquely to verified
/// containment; it is never classified by command text. Degraded mode refuses
/// this variant unconditionally and executes only the typed `ReadOnly` enum,
/// without inspecting program names, arguments, or shell syntax.
#[derive(Debug, Clone, Copy)]
pub enum SandboxCommand<'a> {
    Arbitrary {
        program: &'a str,
        args: &'a [&'a str],
    },
    ReadOnly(ReadOnlyCommand),
}

/// Process output captured with a per-stream byte limit.
#[derive(Debug)]
pub struct BoundedOutput {
    pub status: std::process::ExitStatus,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub truncated: bool,
}

/// The fixed allowlist of read-only diagnostics runnable when containment is
/// unavailable. Each entry is an absolute executable with fixed arguments and
/// no shell.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadOnlyCommand {
    Pwd,
    ListWorkspace,
    Identity,
    Kernel,
    DiskFree,
}

impl ReadOnlyCommand {
    /// Every read-only diagnostic available in degraded mode.
    pub const ALL: &'static [ReadOnlyCommand] = &[
        ReadOnlyCommand::Pwd,
        ReadOnlyCommand::ListWorkspace,
        ReadOnlyCommand::Identity,
        ReadOnlyCommand::Kernel,
        ReadOnlyCommand::DiskFree,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Self::Pwd => "pwd",
            Self::ListWorkspace => "list-workspace",
            Self::Identity => "identity",
            Self::Kernel => "kernel",
            Self::DiskFree => "disk-free",
        }
    }

    pub fn program(self) -> &'static str {
        match self {
            Self::Pwd => "/usr/bin/pwd",
            Self::ListWorkspace => "/usr/bin/ls",
            Self::Identity => "/usr/bin/id",
            Self::Kernel => "/usr/bin/uname",
            Self::DiskFree => "/usr/bin/df",
        }
    }

    pub fn args(self) -> &'static [&'static str] {
        match self {
            Self::Pwd => &[],
            Self::ListWorkspace => &["-la"],
            Self::Identity => &[],
            Self::Kernel => &["-a"],
            Self::DiskFree => &["-h"],
        }
    }
}

/// A sandbox whose isolation was verified from inside before use.
#[derive(Debug)]
pub struct VerifiedSandbox {
    sandbox: BubblewrapSandbox,
}

impl VerifiedSandbox {
    pub fn isolation_report(&self) -> &IsolationReport {
        self.sandbox.isolation_report()
    }

    pub fn sandbox(&self) -> &BubblewrapSandbox {
        &self.sandbox
    }

    /// Routes a typed request through verified containment.
    pub fn route(&self, command: &SandboxCommand<'_>) -> ExecutionRoute {
        route_command(true, command)
    }

    /// Executes an arbitrary or fixed command through the verified sandbox.
    pub fn execute(&self, command: &SandboxCommand<'_>) -> Result<Output, SandboxError> {
        let (program, args) = match command {
            SandboxCommand::Arbitrary { program, args } => (*program, *args),
            SandboxCommand::ReadOnly(command) => (command.program(), command.args()),
        };
        self.sandbox
            .command(program, args)
            .output()
            .map_err(|source| SandboxError::SpawnFailed {
                program: program.to_owned(),
                source,
            })
    }
}

/// Degraded mode entered when containment could not be verified.
///
/// It executes only the fixed `ReadOnlyCommand` list directly with absolute
/// binaries, no shell, and a cleared environment. Arbitrary commands are
/// refused with the containment failure reason and never fall back to the host.
#[derive(Debug)]
pub struct RefusingSandbox {
    workspace: PathBuf,
    reason: String,
}

impl RefusingSandbox {
    fn new(workspace: PathBuf, reason: String) -> Self {
        Self { workspace, reason }
    }

    pub fn reason(&self) -> &str {
        &self.reason
    }

    pub fn workspace(&self) -> &Path {
        &self.workspace
    }

    pub fn allowed_commands(&self) -> &'static [ReadOnlyCommand] {
        ReadOnlyCommand::ALL
    }

    pub fn describe(&self) -> String {
        format!(
            "refusing (read-only diagnostics only; network off): {}",
            self.reason
        )
    }

    pub fn execution_message(&self) -> String {
        format!(
            "Atlas is refusing this command because containment is unavailable. Reason: {}.\nOnly the fixed read-only diagnostics ({}) may run in this state. Nothing falls back to the unsandboxed host; fix the sandbox and restart Atlas to run anything else.",
            self.reason,
            ReadOnlyCommand::ALL
                .iter()
                .map(|command| command.name())
                .collect::<Vec<_>>()
                .join(", ")
        )
    }

    /// Routes a typed request in the degraded state.
    pub fn route(&self, command: &SandboxCommand<'_>) -> ExecutionRoute {
        route_command(false, command)
    }

    pub fn execute(&self, command: &SandboxCommand<'_>) -> Result<Output, SandboxError> {
        match self.route(command) {
            ExecutionRoute::FixedReadOnly(command) => run_read_only(&self.workspace, command),
            ExecutionRoute::Refused | ExecutionRoute::Contained => {
                Err(SandboxError::ContainmentUnavailable {
                    reason: self.reason.clone(),
                })
            }
        }
    }
}

/// The result of starting containment: either verified, or refusing and
/// degraded. It is never an unchecked fallback to the host.
#[derive(Debug)]
pub enum SandboxStart {
    Verified(VerifiedSandbox),
    Refusing(RefusingSandbox),
}

impl SandboxStart {
    /// Verifies containment from inside before returning a usable sandbox.
    ///
    /// Any construction or verification failure produces `Refusing`, which
    /// carries the concrete reason and runs only the fixed read-only list.
    pub fn start(spec: SandboxSpec) -> Self {
        let workspace = spec.workspace().to_path_buf();
        match BubblewrapSandbox::new(spec) {
            Ok(sandbox) => Self::Verified(VerifiedSandbox { sandbox }),
            Err(error) => Self::Refusing(RefusingSandbox::new(workspace, error.to_string())),
        }
    }

    pub fn verified(&self) -> Option<&VerifiedSandbox> {
        match self {
            Self::Verified(sandbox) => Some(sandbox),
            Self::Refusing(_) => None,
        }
    }

    pub fn refusing(&self) -> Option<&RefusingSandbox> {
        match self {
            Self::Verified(_) => None,
            Self::Refusing(sandbox) => Some(sandbox),
        }
    }

    pub fn is_contained(&self) -> bool {
        matches!(self, Self::Verified(_))
    }

    pub fn describe(&self) -> String {
        match self {
            Self::Verified(sandbox) => format!(
                "contained (bubblewrap + seccomp + landlock; {} isolation checks passed)",
                sandbox.isolation_report().checks.len()
            ),
            Self::Refusing(sandbox) => sandbox.describe(),
        }
    }

    /// Routes a typed command request from the current containment state.
    ///
    /// The decision depends only on verified/refusing state and the command's
    /// typed variant, never on program or argument text.
    pub fn route(&self, command: &SandboxCommand<'_>) -> ExecutionRoute {
        route_command(self.is_contained(), command)
    }

    pub fn execute(&self, command: &SandboxCommand<'_>) -> Result<Output, SandboxError> {
        match self {
            Self::Verified(sandbox) => sandbox.execute(command),
            Self::Refusing(sandbox) => sandbox.execute(command),
        }
    }

    /// Executes a typed command with a hard wall-clock limit and bounded
    /// stdout/stderr capture. Excess output is drained but not retained.
    pub fn execute_bounded(
        &self,
        command: &SandboxCommand<'_>,
        timeout: Duration,
        max_bytes_per_stream: usize,
    ) -> Result<BoundedOutput, SandboxError> {
        let (mut process, program) = match self {
            Self::Verified(sandbox) => {
                let (program, args) = match command {
                    SandboxCommand::Arbitrary { program, args } => (*program, *args),
                    SandboxCommand::ReadOnly(command) => (command.program(), command.args()),
                };
                (sandbox.sandbox.command(program, args), program.to_owned())
            }
            Self::Refusing(sandbox) => match command {
                SandboxCommand::ReadOnly(read_only) => {
                    let mut process = Command::new(read_only.program());
                    process
                        .args(read_only.args())
                        .current_dir(sandbox.workspace())
                        .env_clear()
                        .env("LC_ALL", "C");
                    (process, read_only.program().to_owned())
                }
                SandboxCommand::Arbitrary { .. } => {
                    return Err(SandboxError::ContainmentUnavailable {
                        reason: sandbox.reason().to_owned(),
                    });
                }
            },
        };
        process
            .process_group(0)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = process
            .spawn()
            .map_err(|source| SandboxError::SpawnFailed { program, source })?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| SandboxError::SpawnFailed {
                program: "sandbox stdout pipe".to_owned(),
                source: std::io::Error::other("stdout pipe unavailable"),
            })?;
        let stderr = child
            .stderr
            .take()
            .ok_or_else(|| SandboxError::SpawnFailed {
                program: "sandbox stderr pipe".to_owned(),
                source: std::io::Error::other("stderr pipe unavailable"),
            })?;
        let stdout_reader = thread::spawn(move || capture_bounded(stdout, max_bytes_per_stream));
        let stderr_reader = thread::spawn(move || capture_bounded(stderr, max_bytes_per_stream));
        let started = Instant::now();
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) if started.elapsed() < timeout => {
                    thread::sleep(Duration::from_millis(5));
                }
                Ok(None) => {
                    let _ = killpg(Pid::from_raw(child.id() as i32), Signal::SIGKILL);
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = stdout_reader.join();
                    let _ = stderr_reader.join();
                    return Err(SandboxError::TimedOut {
                        timeout_millis: timeout.as_millis(),
                    });
                }
                Err(source) => {
                    let _ = killpg(Pid::from_raw(child.id() as i32), Signal::SIGKILL);
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = stdout_reader.join();
                    let _ = stderr_reader.join();
                    return Err(SandboxError::SpawnFailed {
                        program: "sandbox child".to_owned(),
                        source,
                    });
                }
            }
        };
        let (stdout, stdout_truncated) = stdout_reader.join().unwrap_or_default();
        let (stderr, stderr_truncated) = stderr_reader.join().unwrap_or_default();
        Ok(BoundedOutput {
            status,
            stdout,
            stderr,
            truncated: stdout_truncated || stderr_truncated,
        })
    }
}

fn capture_bounded(mut reader: impl Read, limit: usize) -> (Vec<u8>, bool) {
    let mut kept = Vec::with_capacity(limit.min(16 * 1024));
    let mut truncated = false;
    let mut buffer = [0u8; 8192];
    loop {
        match reader.read(&mut buffer) {
            Ok(0) | Err(_) => break,
            Ok(count) => {
                let keep = count.min(limit.saturating_sub(kept.len()));
                kept.extend_from_slice(&buffer[..keep]);
                truncated |= keep < count;
            }
        }
    }
    (kept, truncated)
}

fn run_read_only(workspace: &Path, command: ReadOnlyCommand) -> Result<Output, SandboxError> {
    Command::new(command.program())
        .args(command.args())
        .current_dir(workspace)
        .env_clear()
        .env("LC_ALL", "C")
        .output()
        .map_err(|source| SandboxError::SpawnFailed {
            program: command.program().to_owned(),
            source,
        })
}

struct ProbeExpectations {
    network_enabled: bool,
    absent_paths: usize,
    host_tmp_absent: bool,
}

struct ProbeRun<'a> {
    success: bool,
    code: Option<i32>,
    stdout: &'a str,
    stderr: &'a str,
}

fn interpret_probe(run: &ProbeRun<'_>, expected: &ProbeExpectations) -> IsolationReport {
    let fields = match parse_probe_output(run.stdout) {
        Ok(fields) => fields,
        Err(error) => {
            return IsolationReport::failed(format!(
                "the in-sandbox isolation probe output was invalid: {error}"
            ));
        }
    };
    let value = |key: &str| fields.get(key).map(String::as_str).unwrap_or("missing");

    let completed = run.success && value("CHECK_DONE") == "1";
    let nnp = value("NNP");
    let seccomp = value("SECCOMP");
    let filters = value("SECCOMP_FILTERS");
    let filters_ok = filters
        .parse::<u32>()
        .map(|count| count > 0)
        .unwrap_or(false);
    let caps = [
        ("CapInh", value("CAP_INH")),
        ("CapPrm", value("CAP_PRM")),
        ("CapEff", value("CAP_EFF")),
        ("CapBnd", value("CAP_BND")),
        ("CapAmb", value("CAP_AMB")),
    ];
    let caps_zero = caps
        .iter()
        .all(|(_, capability)| *capability == "0000000000000000");
    let root_write = value("ROOT_WRITE");
    let workspace_write = value("WORKSPACE_WRITE");
    let tmp_write = value("TMP_WRITE");
    let dev_null = value("DEV_NULL");
    let env_clean = value("ENV_CLEAN");
    let unix_ipc = value("UNIX_IPC");
    let socket = value("NETWORK_SOCKET");
    let loopback = value("HOST_LOOPBACK");
    let absent_count = value("ABSENT_PATHS");
    let visible_paths = value("VISIBLE_PATHS");
    let user_paths_hidden = absent_count.parse::<usize>().ok() == Some(expected.absent_paths)
        && visible_paths == "none";

    let network_ok = if expected.network_enabled {
        socket == "allowed" && loopback == "reachable"
    } else {
        socket == "denied" && loopback == "blocked"
    };
    let network_detail = if expected.network_enabled {
        format!("network socket={socket}, host loopback={loopback} (expected allowed/reachable)")
    } else {
        format!("network socket={socket}, host loopback={loopback} (expected denied/blocked)")
    };

    let checks = vec![
        IsolationCheck {
            name: "probe-completed".to_owned(),
            ok: completed,
            detail: if completed {
                "probe finished with CHECK_DONE".to_owned()
            } else {
                "probe did not finish".to_owned()
            },
        },
        IsolationCheck {
            name: "no-new-privs".to_owned(),
            ok: nnp == "1",
            detail: format!("NoNewPrivs is {nnp}"),
        },
        IsolationCheck {
            name: "seccomp".to_owned(),
            ok: seccomp == "2" && filters_ok,
            detail: format!("Seccomp is {seccomp}, filters is {filters}"),
        },
        IsolationCheck {
            name: "capabilities-dropped".to_owned(),
            ok: caps_zero,
            detail: if caps_zero {
                "all five capability sets are zero".to_owned()
            } else {
                format!(
                    "capability sets: {}",
                    caps.iter()
                        .map(|(name, capability)| format!("{name}={capability}"))
                        .collect::<Vec<_>>()
                        .join(", ")
                )
            },
        },
        IsolationCheck {
            name: "root-read-only".to_owned(),
            ok: root_write == "denied",
            detail: if root_write == "denied" {
                "writing the sandbox root was denied by Landlock (EACCES)".to_owned()
            } else {
                format!("sandbox root write probe returned {root_write}")
            },
        },
        IsolationCheck {
            name: "workspace-writable".to_owned(),
            ok: workspace_write == "1",
            detail: format!("workspace write probe is {workspace_write}"),
        },
        IsolationCheck {
            name: "private-tmp".to_owned(),
            ok: tmp_write == "1" && expected.host_tmp_absent,
            detail: format!(
                "inside /tmp write {tmp_write}, host /tmp marker absent {}",
                expected.host_tmp_absent
            ),
        },
        IsolationCheck {
            name: "dev-null".to_owned(),
            ok: dev_null == "1",
            detail: format!("/dev/null write probe is {dev_null}"),
        },
        IsolationCheck {
            name: "clean-environment".to_owned(),
            ok: env_clean == "1",
            detail: format!("environment check is {env_clean}"),
        },
        IsolationCheck {
            name: "unix-ipc".to_owned(),
            ok: unix_ipc == "1",
            detail: format!("AF_UNIX socketpair probe is {unix_ipc}"),
        },
        IsolationCheck {
            name: "network-policy".to_owned(),
            ok: network_ok,
            detail: network_detail,
        },
        IsolationCheck {
            name: "host-paths-hidden".to_owned(),
            ok: user_paths_hidden,
            detail: format!(
                "checked {absent_count} of {} expected absent paths; visible={visible_paths}",
                expected.absent_paths
            ),
        },
    ];

    let ok = completed && checks.iter().all(|check| check.ok);
    if ok {
        return IsolationReport {
            ok: true,
            detail: "all isolation checks passed from inside the sandbox".to_owned(),
            checks,
        };
    }
    let detail = if completed {
        checks
            .iter()
            .filter(|check| !check.ok)
            .map(|check| format!("{}: {}", check.name, check.detail))
            .collect::<Vec<_>>()
            .join("; ")
    } else {
        let mut detail =
            "the in-sandbox isolation probe did not finish; isolation is unproven".to_owned();
        if !run.success {
            detail.push_str(&format!(" (status {:?})", run.code));
        }
        let stderr = run.stderr.trim();
        if !stderr.is_empty() {
            let snippet: String = stderr.chars().take(300).collect();
            detail.push_str(&format!(": {snippet}"));
        }
        detail
    };
    IsolationReport {
        ok: false,
        detail,
        checks,
    }
}

fn parse_probe_output(stdout: &str) -> Result<BTreeMap<String, String>, String> {
    let mut fields = BTreeMap::new();
    for line in stdout.lines() {
        let Some((key, value)) = line.split_once('=') else {
            return Err(format!("malformed line {line:?}"));
        };
        if !PROBE_FIELDS.contains(&key) {
            return Err(format!("unexpected field {key:?}"));
        }
        if fields.insert(key.to_owned(), value.to_owned()).is_some() {
            return Err(format!("duplicate field {key:?}"));
        }
    }
    Ok(fields)
}

pub(crate) fn run_isolation_verification(
    spec: &SandboxSpec,
    bwrap_args: &[OsString],
) -> IsolationReport {
    match run_isolation_verification_inner(spec, bwrap_args) {
        Ok(report) => report,
        Err(reason) => IsolationReport::failed(format!(
            "the isolation self-check could not be prepared: {reason}"
        )),
    }
}

fn run_isolation_verification_inner(
    spec: &SandboxSpec,
    bwrap_args: &[OsString],
) -> Result<IsolationReport, String> {
    let id = next_fixture_id();
    let workspace = spec.workspace();

    let host_canary_path = Path::new("/tmp").join(format!("atlas-isolation-host-{id}"));
    let _host_canary = create_host_canary(&host_canary_path)?;

    let tmp_marker = format!("atlas-isolation-tmp-{id}");
    let host_tmp_marker = Path::new("/tmp").join(&tmp_marker);
    if host_tmp_marker.exists() {
        return Err(format!(
            "host marker {} already exists",
            host_tmp_marker.display()
        ));
    }
    let host_tmp_guard = FixtureGuard {
        path: host_tmp_marker.clone(),
    };

    let listener = TcpListener::bind(("127.0.0.1", 0))
        .map_err(|error| format!("cannot bind loopback test listener: {error}"))?;
    let loopback = listener
        .local_addr()
        .map_err(|error| format!("cannot read loopback listener address: {error}"))?;

    let mut absent = Vec::new();
    for path in [
        PathBuf::from("/root"),
        PathBuf::from("/run"),
        PathBuf::from("/home"),
        PathBuf::from("/var/run"),
        PathBuf::from("/run/user/1000/bus"),
        PathBuf::from("/run/user/1000/ssh-agent.socket"),
        PathBuf::from("/run/dbus/system_bus_socket"),
        PathBuf::from("/run/docker.sock"),
        PathBuf::from("/var/run/docker.sock"),
        PathBuf::from("/run/podman/podman.sock"),
        host_canary_path.clone(),
    ] {
        add_absent_path(&mut absent, path, workspace);
    }
    if let Some(home) = std::env::var_os("HOME").filter(|value| !value.is_empty()) {
        let home = PathBuf::from(home);
        for relative in [
            ".ssh",
            ".gnupg",
            ".config/atlas",
            ".local/share/atlas",
            ".cache/atlas",
        ] {
            add_absent_path(&mut absent, home.join(relative), workspace);
        }
    }

    let mut probe_args: Vec<OsString> = Vec::new();
    probe_args.push(OsString::from("--network"));
    probe_args.push(OsString::from(if spec.network_enabled() {
        "enabled"
    } else {
        "isolated"
    }));
    probe_args.push(OsString::from("--tmp-marker"));
    probe_args.push(OsString::from(&tmp_marker));
    probe_args.push(OsString::from("--host-loopback"));
    probe_args.push(OsString::from(loopback.to_string()));
    for path in &absent {
        probe_args.push(OsString::from("--absent"));
        probe_args.push(path.as_os_str().to_owned());
    }
    for name in PROBE_FORBIDDEN_ENV {
        probe_args.push(OsString::from("--forbidden-env"));
        probe_args.push(OsString::from(name));
    }

    let mut command = command_from_args(
        bwrap_args,
        workspace,
        spec.network_enabled(),
        OsStr::new(PROBE_IN_SANDBOX_PATH),
        probe_args,
    );
    command
        .env("ATLAS_ISOLATION_HOST_CANARY", "must-not-enter-sandbox")
        .env("ATLAS_HOST_SECRET", "must-not-leak")
        .env("ATLAS_API_KEY", "atlas-api-canary-secret")
        .env("OPENAI_API_KEY", "openai-api-canary-secret")
        .env("ANTHROPIC_API_KEY", "anthropic-api-canary-secret")
        .env("AWS_SECRET_ACCESS_KEY", "aws-secret-canary")
        .env("GITHUB_TOKEN", "github-token-canary")
        .env("GENERIC_SECRET", "generic-secret-canary")
        .env("SSH_AUTH_SOCK", "/run/user/1000/ssh-agent.socket")
        .env("DBUS_SESSION_BUS_ADDRESS", "unix:path=/run/user/1000/bus")
        .env("LD_PRELOAD", "/tmp/not-a-library.so");

    let output = run_probe_with_timeout(command)?;
    let stdout = std::str::from_utf8(&output.stdout)
        .map_err(|_| "isolation probe stdout was not valid UTF-8".to_owned())?;
    let stderr = String::from_utf8_lossy(&output.stderr);
    let host_tmp_absent = !host_tmp_marker.exists();
    drop(host_tmp_guard);

    let expectations = ProbeExpectations {
        network_enabled: spec.network_enabled(),
        absent_paths: absent.len(),
        host_tmp_absent,
    };
    let run = ProbeRun {
        success: output.status.success(),
        code: output.status.code(),
        stdout,
        stderr: &stderr,
    };
    Ok(interpret_probe(&run, &expectations))
}

struct FixtureGuard {
    path: PathBuf,
}

impl Drop for FixtureGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

fn create_host_canary(path: &Path) -> Result<FixtureGuard, String> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true).mode(0o600);
    let mut file = options
        .open(path)
        .map_err(|error| format!("cannot create host canary {}: {error}", path.display()))?;
    let guard = FixtureGuard {
        path: path.to_path_buf(),
    };
    file.write_all(b"host-canary")
        .map_err(|error| format!("cannot write host canary {}: {error}", path.display()))?;
    Ok(guard)
}

fn next_fixture_id() -> String {
    let counter = NEXT_PROBE_FIXTURE.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);
    format!("{}-{}-{}", std::process::id(), nanos, counter)
}

fn add_absent_path(paths: &mut Vec<PathBuf>, path: PathBuf, workspace: &Path) {
    if path.starts_with(workspace) || workspace.starts_with(&path) {
        return;
    }
    if !paths.contains(&path) {
        paths.push(path);
    }
}

fn run_probe_with_timeout(mut command: Command) -> Result<Output, String> {
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command
        .spawn()
        .map_err(|error| format!("could not start isolation probe: {error}"))?;
    let deadline = Instant::now() + ISOLATION_PROBE_TIMEOUT;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let kill = child.kill();
                    let _ = child.wait();
                    return Err(match kill {
                        Ok(()) => "isolation probe timed out".to_owned(),
                        Err(error) => {
                            format!("isolation probe timed out and could not be killed: {error}")
                        }
                    });
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("waiting for isolation probe failed: {error}"));
            }
        }
    };

    let mut stdout = Vec::new();
    if let Some(mut pipe) = child.stdout.take() {
        pipe.read_to_end(&mut stdout)
            .map_err(|error| format!("could not read isolation probe stdout: {error}"))?;
    }
    let mut stderr = Vec::new();
    if let Some(mut pipe) = child.stderr.take() {
        pipe.read_to_end(&mut stderr)
            .map_err(|error| format!("could not read isolation probe stderr: {error}"))?;
    }
    Ok(Output {
        status,
        stdout,
        stderr,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn good_output(network_enabled: bool) -> String {
        let network = if network_enabled {
            "NETWORK_SOCKET=allowed\nHOST_LOOPBACK=reachable"
        } else {
            "NETWORK_SOCKET=denied\nHOST_LOOPBACK=blocked"
        };
        format!(
            "NNP=1\nSECCOMP=2\nSECCOMP_FILTERS=1\nCAP_INH=0000000000000000\nCAP_PRM=0000000000000000\nCAP_EFF=0000000000000000\nCAP_BND=0000000000000000\nCAP_AMB=0000000000000000\nROOT_WRITE=denied\nWORKSPACE_WRITE=1\nTMP_WRITE=1\nDEV_NULL=1\nENV_CLEAN=1\nUNIX_IPC=1\n{network}\nABSENT_PATHS=3\nVISIBLE_PATHS=none\nCHECK_DONE=1\n"
        )
    }

    fn expectations(network_enabled: bool) -> ProbeExpectations {
        ProbeExpectations {
            network_enabled,
            absent_paths: 3,
            host_tmp_absent: true,
        }
    }

    fn run<'a>(stdout: &'a str) -> ProbeRun<'a> {
        ProbeRun {
            success: true,
            code: Some(0),
            stdout,
            stderr: "",
        }
    }

    #[test]
    fn interpreter_accepts_complete_reports_for_both_network_modes() {
        for network_enabled in [false, true] {
            let stdout = good_output(network_enabled);
            let report = interpret_probe(&run(&stdout), &expectations(network_enabled));
            assert!(report.ok, "{}", report.detail);
            assert_eq!(report.checks.len(), 12);
            assert!(report.checks.iter().all(|check| check.ok));
        }
    }

    #[test]
    fn interpreter_fails_closed_when_probe_does_not_finish() {
        let stdout = good_output(false).replace("CHECK_DONE=1\n", "");
        let report = interpret_probe(&run(&stdout), &expectations(false));
        assert!(!report.ok);
        assert!(
            report.detail.contains("did not finish"),
            "{}",
            report.detail
        );

        let truncated = interpret_probe(
            &ProbeRun {
                success: false,
                code: Some(125),
                stdout: "NNP=1\n",
                stderr: "helper failed",
            },
            &expectations(false),
        );
        assert!(!truncated.ok);
        assert!(truncated.detail.contains("did not finish"));
        assert!(truncated.detail.contains("helper failed"));
    }

    #[test]
    fn interpreter_rejects_malformed_duplicate_or_unknown_fields() {
        for bad in [
            "not-a-field\n",
            "NNP=1\nNNP=1\nCHECK_DONE=1\n",
            "UNEXPECTED=1\nCHECK_DONE=1\n",
        ] {
            let report = interpret_probe(&run(bad), &expectations(false));
            assert!(!report.ok);
            assert!(report.detail.contains("invalid"), "{}", report.detail);
        }
    }

    #[test]
    fn interpreter_rejects_weakened_process_containment() {
        let cases = [
            ("NNP=1", "NNP=0", "no-new-privs"),
            ("SECCOMP=2", "SECCOMP=0", "seccomp"),
            ("SECCOMP_FILTERS=1", "SECCOMP_FILTERS=0", "seccomp"),
            (
                "CAP_EFF=0000000000000000",
                "CAP_EFF=0000000000000001",
                "capabilities-dropped",
            ),
            ("ROOT_WRITE=denied", "ROOT_WRITE=wrote", "root-read-only"),
            (
                "WORKSPACE_WRITE=1",
                "WORKSPACE_WRITE=0",
                "workspace-writable",
            ),
            ("DEV_NULL=1", "DEV_NULL=0", "dev-null"),
            ("ENV_CLEAN=1", "ENV_CLEAN=0", "clean-environment"),
            ("UNIX_IPC=1", "UNIX_IPC=0", "unix-ipc"),
        ];
        for (from, to, expected_name) in cases {
            let stdout = good_output(false).replace(from, to);
            let report = interpret_probe(&run(&stdout), &expectations(false));
            assert!(!report.ok, "expected failure for {expected_name}");
            assert!(
                report.detail.contains(expected_name),
                "expected {expected_name} in {}",
                report.detail
            );
        }
    }

    #[test]
    fn interpreter_rejects_network_leaks_and_visible_host_paths() {
        let leak = good_output(false)
            .replace("NETWORK_SOCKET=denied", "NETWORK_SOCKET=allowed")
            .replace("HOST_LOOPBACK=blocked", "HOST_LOOPBACK=reachable");
        let report = interpret_probe(&run(&leak), &expectations(false));
        assert!(!report.ok);
        assert!(
            report.detail.contains("network-policy"),
            "{}",
            report.detail
        );

        let wrong_mode = good_output(true);
        let report = interpret_probe(&run(&wrong_mode), &expectations(false));
        assert!(!report.ok);
        assert!(
            report.detail.contains("network-policy"),
            "{}",
            report.detail
        );

        let visible = good_output(false).replace("VISIBLE_PATHS=none", "VISIBLE_PATHS=1");
        let report = interpret_probe(&run(&visible), &expectations(false));
        assert!(!report.ok);
        assert!(
            report.detail.contains("host-paths-hidden"),
            "{}",
            report.detail
        );

        let count = good_output(false).replace("ABSENT_PATHS=3", "ABSENT_PATHS=2");
        let report = interpret_probe(&run(&count), &expectations(false));
        assert!(!report.ok);
        assert!(
            report.detail.contains("host-paths-hidden"),
            "{}",
            report.detail
        );
    }

    #[test]
    fn interpreter_rejects_host_tmp_marker_escape() {
        let stdout = good_output(false);
        let mut expected = expectations(false);
        expected.host_tmp_absent = false;
        let report = interpret_probe(&run(&stdout), &expected);
        assert!(!report.ok);
        assert!(report.detail.contains("private-tmp"), "{}", report.detail);
    }
}
