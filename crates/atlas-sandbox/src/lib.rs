//! Bubblewrap containment for command execution, with seccomp and Landlock
//! layers applied by a dedicated helper before `exec`.

mod isolation;
mod landlock_policy;
mod routing;
pub mod seccomp;

pub use isolation::{
    BoundedOutput, IsolationCheck, IsolationReport, ReadOnlyCommand, RefusingSandbox,
    SandboxCommand, SandboxStart, VerifiedSandbox,
};
pub use landlock_policy::LandlockPolicy;
pub use routing::{route_command, ExecutionRoute};

use std::collections::BTreeSet;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Fixed path to bubblewrap; never resolved through `PATH`.
pub const BWRAP_PATH: &str = "/usr/bin/bwrap";
/// Fixed `PATH` visible inside the sandbox.
pub const SANDBOX_PATH: &str = "/usr/bin:/bin";
/// Private in-sandbox home directory.
pub const SANDBOX_HOME: &str = "/tmp/atlas-home";
/// Private in-sandbox temporary directory.
pub const SANDBOX_TMPDIR: &str = "/tmp";
/// Executable name of the seccomp/Landlock helper.
pub const HELPER_BINARY: &str = "atlas-sandbox-helper";
/// Fixed in-sandbox path where the helper is mounted read-only.
pub const HELPER_IN_SANDBOX_PATH: &str = "/opt/atlas/atlas-sandbox-helper";
/// Executable name of the in-sandbox isolation probe.
pub const PROBE_BINARY: &str = "atlas-sandbox-probe";
/// Fixed in-sandbox path where the isolation probe is mounted read-only.
pub const PROBE_IN_SANDBOX_PATH: &str = "/opt/atlas/atlas-sandbox-probe";
/// Exit code used by the helper for any validation, enforcement, or exec failure.
pub const HELPER_EXIT_CODE: i32 = 125;

/// Every bwrap flag this crate emits, checked against the installed binary's
/// `--help` before a sandbox is created.
pub const VERIFIED_BWRAP_FLAGS: &[&str] = &[
    "--unshare-user",
    "--unshare-ipc",
    "--unshare-pid",
    "--unshare-uts",
    "--unshare-cgroup-try",
    "--unshare-net",
    "--disable-userns",
    "--die-with-parent",
    "--new-session",
    "--clearenv",
    "--setenv",
    "--ro-bind",
    "--bind",
    "--symlink",
    "--proc",
    "--dev",
    "--perms",
    "--tmpfs",
    "--dir",
    "--chdir",
    "--cap-drop",
];

const FORBIDDEN_WORKSPACE_PREFIXES: &[&str] = &[
    "/proc", "/sys", "/dev", "/usr", "/etc", "/run", "/boot", "/bin", "/sbin", "/lib", "/lib64",
];
const FORBIDDEN_WORKSPACE_EXACT: &[&str] = &[
    "/",
    "/tmp",
    "/var",
    "/var/tmp",
    "/home",
    "/root",
    "/opt",
    "/opt/atlas",
];
const FORBIDDEN_TOOLCHAIN_PREFIXES: &[&str] = &["/proc", "/sys", "/dev", "/run", "/etc"];

const SYSTEM_READ_ALIASES: &[&str] = &["/bin", "/sbin", "/lib", "/lib64"];
const SYSTEM_READ_PATHS: &[&str] = &[
    "/etc/ld.so.cache",
    "/etc/ld.so.conf",
    "/etc/ld.so.conf.d",
    "/etc/alternatives",
    "/etc/ssl",
    "/etc/pki",
    "/etc/ca-certificates",
    "/etc/passwd",
    "/etc/group",
    "/etc/nsswitch.conf",
    "/etc/localtime",
    "/etc/timezone",
    "/etc/termcap",
];
const SYSTEM_NETWORK_PATHS: &[&str] = &[
    "/etc/resolv.conf",
    "/etc/hosts",
    "/etc/services",
    "/etc/protocols",
];

#[derive(Debug, thiserror::Error)]
pub enum SandboxError {
    #[error("HOME is unavailable; cannot validate sandbox paths")]
    HomeUnavailable,
    #[error("invalid sandbox workspace {path}: {reason}")]
    InvalidWorkspace { path: PathBuf, reason: String },
    #[error("invalid sandbox toolchain path {path}: {reason}")]
    InvalidToolchainPath { path: PathBuf, reason: String },
    #[error("bubblewrap unavailable: {reason}")]
    BwrapUnavailable { reason: String },
    #[error("installed bubblewrap does not support required flag {flag}")]
    UnsupportedBwrapFlag { flag: &'static str },
    #[error("invalid Landlock writable path {path}: {reason}")]
    InvalidLandlockPath { path: PathBuf, reason: String },
    #[error("Landlock could not be enforced: {reason}")]
    LandlockUnavailable { reason: String },
    #[error("seccomp filter could not be installed: {reason}")]
    SeccompUnavailable { reason: String },
    #[error("sandbox helper unavailable: {reason}")]
    HelperUnavailable { reason: String },
    #[error("sandbox isolation probe unavailable: {reason}")]
    ProbeUnavailable { reason: String },
    #[error("sandbox isolation could not be verified: {detail}")]
    IsolationUnverified { detail: String },
    #[error("containment is unavailable; refusing command (only fixed read-only diagnostics are allowed): {reason}")]
    ContainmentUnavailable { reason: String },
    #[error("failed to start {program}: {source}")]
    SpawnFailed {
        program: String,
        #[source]
        source: std::io::Error,
    },
    #[error("sandbox command exceeded its runtime limit of {timeout_millis} ms")]
    TimedOut { timeout_millis: u128 },
}

/// Validated description of one sandbox launch.
#[derive(Debug, Clone)]
pub struct SandboxSpec {
    workspace: PathBuf,
    toolchain_paths: Vec<PathBuf>,
    read_only_paths: Vec<PathBuf>,
    network: bool,
}

impl SandboxSpec {
    /// Creates a spec for an existing workspace directory.
    pub fn new(workspace: impl AsRef<Path>) -> Result<Self, SandboxError> {
        let workspace = validate_workspace(workspace.as_ref())?;
        Ok(Self {
            workspace,
            toolchain_paths: Vec::new(),
            read_only_paths: Vec::new(),
            network: false,
        })
    }

    /// Enables a shared network namespace; disabled by default.
    pub fn with_network(mut self, enabled: bool) -> Self {
        self.network = enabled;
        self
    }

    /// Adds a read-only toolchain path, rejecting the whole home or ancestors.
    pub fn add_toolchain_path(mut self, path: impl AsRef<Path>) -> Result<Self, SandboxError> {
        let path = validate_toolchain_path(path.as_ref())?;
        if !self
            .toolchain_paths
            .iter()
            .any(|existing| existing == &path)
        {
            self.toolchain_paths.push(path);
        }
        Ok(self)
    }

    /// Adds an existing workspace descendant as a read-only nested mount.
    /// Canonicalization prevents symlink aliases from escaping the workspace.
    pub fn add_read_only_path(mut self, path: impl AsRef<Path>) -> Result<Self, SandboxError> {
        let requested = path.as_ref();
        let canonical = requested.canonicalize().map_err(|error| {
            invalid_workspace(requested, format!("cannot resolve read-only path: {error}"))
        })?;
        if !canonical.starts_with(&self.workspace) {
            return Err(invalid_workspace(
                requested,
                "read-only path must remain inside the workspace",
            ));
        }
        if !self.read_only_paths.contains(&canonical) {
            self.read_only_paths.push(canonical);
        }
        Ok(self)
    }

    pub fn workspace(&self) -> &Path {
        &self.workspace
    }

    pub fn toolchain_paths(&self) -> &[PathBuf] {
        &self.toolchain_paths
    }

    pub fn read_only_paths(&self) -> &[PathBuf] {
        &self.read_only_paths
    }

    pub fn network_enabled(&self) -> bool {
        self.network
    }
}

/// A verified bubblewrap launcher with fixed containment flags.
#[derive(Debug)]
pub struct BubblewrapSandbox {
    spec: SandboxSpec,
    args: Vec<OsString>,
    isolation: IsolationReport,
}

impl BubblewrapSandbox {
    /// Verifies bubblewrap, the helper, the probe, and isolation from inside
    /// before returning a usable sandbox.
    pub fn new(spec: SandboxSpec) -> Result<Self, SandboxError> {
        verify_bwrap_installation()?;
        let helper = resolve_helper_binary()?;
        let probe = resolve_probe_binary()?;
        let args = build_base_args(&spec, &helper, &probe)?;
        let isolation = isolation::run_isolation_verification(&spec, &args);
        if !isolation.ok {
            return Err(SandboxError::IsolationUnverified {
                detail: isolation.detail,
            });
        }
        Ok(Self {
            spec,
            args,
            isolation,
        })
    }

    pub fn spec(&self) -> &SandboxSpec {
        &self.spec
    }

    /// The isolation report observed before this sandbox became usable.
    pub fn isolation_report(&self) -> &IsolationReport {
        &self.isolation
    }

    /// Re-runs the full in-sandbox isolation self-check.
    pub fn verify_isolation(&self) -> IsolationReport {
        isolation::run_isolation_verification(&self.spec, &self.args)
    }

    /// The full bwrap argument list after the executable, ending in `--`.
    pub fn bwrap_args(&self) -> &[OsString] {
        &self.args
    }

    /// Builds a command that runs `program` with `args` inside the sandbox.
    ///
    /// Bubblewrap establishes the namespace and mount view, then the mounted
    /// helper applies Landlock and seccomp before `exec`ing `program`.
    pub fn command(&self, program: &str, args: &[&str]) -> Command {
        command_from_args(
            &self.args,
            &self.spec.workspace,
            self.spec.network,
            OsStr::new(program),
            args.iter().map(OsString::from),
        )
    }
}

pub(crate) fn command_from_args(
    bwrap_args: &[OsString],
    workspace: &Path,
    network_enabled: bool,
    program: &OsStr,
    program_args: impl IntoIterator<Item = OsString>,
) -> Command {
    let mut command = Command::new(BWRAP_PATH);
    command.args(bwrap_args);
    command.arg(HELPER_IN_SANDBOX_PATH);
    command.arg("--workspace");
    command.arg(workspace);
    command.arg("--network");
    command.arg(if network_enabled {
        "enabled"
    } else {
        "isolated"
    });
    command.arg("--");
    command.arg(program);
    command.args(program_args);
    command
}

fn home_dir() -> Result<PathBuf, SandboxError> {
    let home = std::env::var_os("HOME")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .ok_or(SandboxError::HomeUnavailable)?;
    if !home.is_absolute() {
        return Err(SandboxError::HomeUnavailable);
    }
    match fs::canonicalize(&home) {
        Ok(resolved) => Ok(resolved),
        Err(_) => Ok(home),
    }
}

fn validate_workspace(path: &Path) -> Result<PathBuf, SandboxError> {
    if !path.is_absolute() {
        return Err(invalid_workspace(
            path,
            "workspace must be an absolute path",
        ));
    }
    let canonical = fs::canonicalize(path)
        .map_err(|error| invalid_workspace(path, format!("cannot resolve: {error}")))?;
    let metadata = fs::metadata(&canonical)
        .map_err(|error| invalid_workspace(path, format!("cannot inspect: {error}")))?;
    if !metadata.is_dir() {
        return Err(invalid_workspace(path, "workspace must be a directory"));
    }
    let home = home_dir()?;
    if canonical == Path::new("/") || home.starts_with(&canonical) {
        return Err(invalid_workspace(
            path,
            "workspace must not be the home directory or an ancestor of it",
        ));
    }
    if FORBIDDEN_WORKSPACE_EXACT
        .iter()
        .any(|blocked| canonical == Path::new(blocked))
        || FORBIDDEN_WORKSPACE_PREFIXES
            .iter()
            .any(|blocked| canonical.starts_with(blocked))
    {
        return Err(invalid_workspace(
            path,
            "workspace must not be a system or whole-directory root",
        ));
    }
    Ok(canonical)
}

fn invalid_workspace(path: &Path, reason: impl Into<String>) -> SandboxError {
    SandboxError::InvalidWorkspace {
        path: path.to_path_buf(),
        reason: reason.into(),
    }
}

fn validate_toolchain_path(path: &Path) -> Result<PathBuf, SandboxError> {
    if !path.is_absolute() {
        return Err(invalid_toolchain(path, "toolchain path must be absolute"));
    }
    let canonical = fs::canonicalize(path)
        .map_err(|error| invalid_toolchain(path, format!("cannot resolve: {error}")))?;
    let metadata = fs::metadata(&canonical)
        .map_err(|error| invalid_toolchain(path, format!("cannot inspect: {error}")))?;
    if !metadata.is_dir() && !metadata.is_file() {
        return Err(invalid_toolchain(
            path,
            "toolchain path must be a regular file or directory",
        ));
    }
    let home = home_dir()?;
    if canonical == Path::new("/") || home.starts_with(&canonical) {
        return Err(invalid_toolchain(
            path,
            "toolchain path must not be the home directory or an ancestor of it",
        ));
    }
    if FORBIDDEN_TOOLCHAIN_PREFIXES
        .iter()
        .any(|blocked| canonical.starts_with(blocked))
    {
        return Err(invalid_toolchain(
            path,
            "toolchain path must not be under a protected system root",
        ));
    }
    Ok(canonical)
}

fn invalid_toolchain(path: &Path, reason: impl Into<String>) -> SandboxError {
    SandboxError::InvalidToolchainPath {
        path: path.to_path_buf(),
        reason: reason.into(),
    }
}

fn resolve_helper_binary() -> Result<PathBuf, SandboxError> {
    resolve_sandbox_binary(HELPER_BINARY)
        .map_err(|reason| SandboxError::HelperUnavailable { reason })
}

fn resolve_probe_binary() -> Result<PathBuf, SandboxError> {
    resolve_sandbox_binary(PROBE_BINARY).map_err(|reason| SandboxError::ProbeUnavailable { reason })
}

fn resolve_sandbox_binary(name: &str) -> Result<PathBuf, String> {
    let current = std::env::current_exe()
        .map_err(|error| format!("cannot locate current executable: {error}"))?;
    let Some(directory) = current.parent() else {
        return Err(format!("{} has no parent directory", current.display()));
    };

    // Test executables may live a few levels below the target directory
    // (`deps/` or Cargo's build artifact directories); installed binaries and
    // the helper/probe share one directory. Search ancestors only, stopping
    // well before the filesystem root.
    for ancestor in directory.ancestors().take(6) {
        let candidate = ancestor.join(name);
        let Ok(metadata) = fs::symlink_metadata(&candidate) else {
            continue;
        };
        if !metadata.file_type().is_symlink()
            && metadata.is_file()
            && metadata.permissions().mode() & 0o111 != 0
        {
            return Ok(candidate);
        }
    }

    Err(format!(
        "{name} not found as a regular executable in an ancestor of {}",
        directory.display()
    ))
}

fn verify_bwrap_installation() -> Result<(), SandboxError> {
    let metadata = fs::symlink_metadata(BWRAP_PATH).map_err(bwrap_error)?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(SandboxError::BwrapUnavailable {
            reason: format!("{BWRAP_PATH} is not a regular file"),
        });
    }
    if metadata.permissions().mode() & 0o111 == 0 {
        return Err(SandboxError::BwrapUnavailable {
            reason: format!("{BWRAP_PATH} is not executable"),
        });
    }
    let output = Command::new(BWRAP_PATH)
        .arg("--help")
        .output()
        .map_err(bwrap_error)?;
    if !output.status.success() {
        return Err(SandboxError::BwrapUnavailable {
            reason: format!("{BWRAP_PATH} --help exited with {}", output.status),
        });
    }
    let mut help = String::from_utf8_lossy(&output.stdout).into_owned();
    help.push('\n');
    help.push_str(&String::from_utf8_lossy(&output.stderr));
    verify_bwrap_help(&help)
}

fn bwrap_error(error: std::io::Error) -> SandboxError {
    SandboxError::BwrapUnavailable {
        reason: format!("{BWRAP_PATH}: {error}"),
    }
}

fn verify_bwrap_help(help: &str) -> Result<(), SandboxError> {
    let supported: BTreeSet<&str> = help
        .lines()
        .filter_map(|line| line.split_whitespace().next())
        .filter(|token| token.starts_with("--"))
        .collect();
    for flag in VERIFIED_BWRAP_FLAGS {
        if !supported.contains(flag) {
            return Err(SandboxError::UnsupportedBwrapFlag { flag });
        }
    }
    Ok(())
}

fn build_base_args(
    spec: &SandboxSpec,
    helper: &Path,
    probe: &Path,
) -> Result<Vec<OsString>, SandboxError> {
    let mut args = Vec::new();
    push_args(
        &mut args,
        &[
            "--unshare-user",
            "--unshare-ipc",
            "--unshare-pid",
            "--unshare-uts",
            "--unshare-cgroup-try",
        ],
    );
    if !spec.network {
        push_args(&mut args, &["--unshare-net"]);
    }
    push_args(
        &mut args,
        &["--disable-userns", "--die-with-parent", "--new-session"],
    );

    push_args(
        &mut args,
        &[
            "--clearenv",
            "--setenv",
            "PATH",
            SANDBOX_PATH,
            "--setenv",
            "HOME",
            SANDBOX_HOME,
            "--setenv",
            "TMPDIR",
            SANDBOX_TMPDIR,
        ],
    );

    push_args(&mut args, &["--proc", "/proc", "--dev", "/dev"]);
    push_args(
        &mut args,
        &[
            "--perms",
            "1777",
            "--tmpfs",
            "/tmp",
            "--perms",
            "0700",
            "--dir",
            SANDBOX_HOME,
        ],
    );

    if !Path::new("/usr").is_dir() {
        return Err(SandboxError::BwrapUnavailable {
            reason: "/usr is required to run commands in the sandbox".to_owned(),
        });
    }
    push_args(&mut args, &["--ro-bind", "/usr", "/usr"]);

    for path in SYSTEM_READ_ALIASES {
        append_root_alias(&mut args, path)?;
    }
    for path in SYSTEM_READ_PATHS {
        append_readonly_path(&mut args, path)?;
    }
    if spec.network {
        for path in SYSTEM_NETWORK_PATHS {
            append_readonly_path(&mut args, path)?;
        }
    }

    push_args(&mut args, &["--dir", "/opt/atlas"]);
    push_bind(
        &mut args,
        "--ro-bind",
        helper,
        Path::new(HELPER_IN_SANDBOX_PATH),
    );
    push_bind(
        &mut args,
        "--ro-bind",
        probe,
        Path::new(PROBE_IN_SANDBOX_PATH),
    );

    push_bind(&mut args, "--bind", &spec.workspace, &spec.workspace);
    for path in &spec.read_only_paths {
        push_bind(&mut args, "--ro-bind", path, path);
    }
    for path in &spec.toolchain_paths {
        push_bind(&mut args, "--ro-bind", path, path);
    }

    args.push(OsString::from("--chdir"));
    args.push(spec.workspace.as_os_str().to_owned());
    push_args(&mut args, &["--cap-drop", "ALL", "--"]);
    Ok(args)
}

fn push_args(args: &mut Vec<OsString>, values: &[&str]) {
    args.extend(values.iter().map(OsString::from));
}

fn push_bind(args: &mut Vec<OsString>, flag: &str, source: &Path, destination: &Path) {
    args.push(OsString::from(flag));
    args.push(source.as_os_str().to_owned());
    args.push(destination.as_os_str().to_owned());
}

fn append_root_alias(args: &mut Vec<OsString>, path: &str) -> Result<(), SandboxError> {
    let source = Path::new(path);
    let metadata = match fs::symlink_metadata(source) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(bwrap_error(error)),
    };
    if metadata.file_type().is_symlink() {
        let resolved = fs::canonicalize(source).map_err(bwrap_error)?;
        if !resolved.starts_with("/usr") {
            push_bind(args, "--ro-bind", &resolved, &resolved);
        }
        args.push(OsString::from("--symlink"));
        args.push(resolved.into_os_string());
        args.push(OsString::from(path));
    } else {
        push_bind(args, "--ro-bind", source, source);
    }
    Ok(())
}

fn append_readonly_path(args: &mut Vec<OsString>, path: &str) -> Result<(), SandboxError> {
    let source = Path::new(path);
    let metadata = match fs::symlink_metadata(source) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(bwrap_error(error)),
    };
    let resolved = if metadata.file_type().is_symlink() {
        fs::canonicalize(source).map_err(bwrap_error)?
    } else {
        source.to_path_buf()
    };
    push_bind(args, "--ro-bind", &resolved, source);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn help_verification_accepts_every_used_flag() {
        let help: String = VERIFIED_BWRAP_FLAGS
            .iter()
            .map(|flag| format!("    {flag} ARG\n"))
            .collect();
        verify_bwrap_help(&help).expect("all flags present");
    }

    #[test]
    fn help_verification_rejects_a_missing_flag() {
        let help = VERIFIED_BWRAP_FLAGS
            .iter()
            .filter(|flag| **flag != "--disable-userns")
            .map(|flag| format!("    {flag} ARG\n"))
            .collect::<String>();
        let error = verify_bwrap_help(&help).expect_err("missing flag must be rejected");
        assert!(matches!(
            error,
            SandboxError::UnsupportedBwrapFlag {
                flag: "--disable-userns"
            }
        ));
    }
}
