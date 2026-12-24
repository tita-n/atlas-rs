//! Typed broker actions for privileged and host-level operations.
//!
//! Callers describe intent using the closed [`BrokerAction`] set rather than
//! handing the broker a shell string. Package and service actions are mapped to
//! fixed absolute programs and argument vectors; network and folder actions are
//! typed sandbox grants; running as root takes an explicit executable plus argv
//! and is displayed in full. Every plan revalidates its inputs, so directly
//! constructed or deserialized requests cannot bypass validation.

use std::fmt;
use std::fs;
use std::net::IpAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use thiserror::Error;

mod store;

pub use store::{ApprovalStatus, BrokerStore, Grant, GrantScope, RootApproval, RootAuthorization};

/// Fixed executable used for package installation.
pub const DNF_PROGRAM: &str = "/usr/bin/dnf";
/// Fixed executable used for enabling services.
pub const SYSTEMCTL_PROGRAM: &str = "/usr/bin/systemctl";

const MAX_PACKAGE_LEN: usize = 255;
const MAX_SERVICE_LEN: usize = 255;
const MAX_HOST_LEN: usize = 253;
const MAX_PATH_LEN: usize = 4096;
const MAX_ROOT_ARGS: usize = 128;
const MAX_ROOT_ARG_LEN: usize = 4096;
const MAX_ROOT_TOTAL_ARG_BYTES: usize = 65_536;

const ALL_ACTIONS: &[BrokerActionKind] = &[
    BrokerActionKind::InstallPackage,
    BrokerActionKind::EnableService,
    BrokerActionKind::AllowNetworkToHost,
    BrokerActionKind::AddFolder,
    BrokerActionKind::RunAsRoot,
];

const NON_SERVICE_SUFFIXES: &[&str] = &[
    ".socket",
    ".timer",
    ".target",
    ".mount",
    ".automount",
    ".path",
    ".slice",
    ".scope",
    ".swap",
    ".device",
];

const FORBIDDEN_SYSTEM_ROOT: &str = "/";
const FORBIDDEN_FOLDER_PREFIXES: &[&str] = &[
    "/proc", "/sys", "/dev", "/run", "/boot", "/etc", "/usr", "/bin", "/sbin", "/lib", "/lib64",
    "/var", "/root",
];
const FORBIDDEN_EXACT_FOLDERS: &[&str] = &["/tmp", "/home"];

/// The closed set of actions the broker exposes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BrokerActionKind {
    InstallPackage,
    EnableService,
    AllowNetworkToHost,
    AddFolder,
    RunAsRoot,
}

impl BrokerActionKind {
    pub fn wire_name(self) -> &'static str {
        match self {
            Self::InstallPackage => "install_package",
            Self::EnableService => "enable_service",
            Self::AllowNetworkToHost => "allow_network_to_host",
            Self::AddFolder => "add_folder",
            Self::RunAsRoot => "run_as_root",
        }
    }
}

/// A typed broker request.
///
/// Structural deserialization uses `action` as the tag and rejects unknown
/// fields. [`Broker::prepare`] revalidates every payload before producing a
/// plan, so fields are never interpreted as shell syntax.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum BrokerAction {
    InstallPackage { package: String },
    EnableService { service: String },
    AllowNetworkToHost { host: String, port: u16 },
    AddFolder { path: String },
    RunAsRoot { program: String, args: Vec<String> },
}

impl BrokerAction {
    pub fn install_package(package: &str) -> Result<Self, BrokerError> {
        validate_package(package)?;
        Ok(Self::InstallPackage {
            package: package.to_owned(),
        })
    }

    pub fn enable_service(service: &str) -> Result<Self, BrokerError> {
        let unit = normalize_service(service)?;
        Ok(Self::EnableService { service: unit })
    }

    pub fn allow_network_to_host(host: &str, port: u16) -> Result<Self, BrokerError> {
        let host = normalize_host(host)?;
        validate_port(port)?;
        Ok(Self::AllowNetworkToHost { host, port })
    }

    pub fn add_folder(path: &str) -> Result<Self, BrokerError> {
        resolve_folder(path)?;
        Ok(Self::AddFolder {
            path: path.to_owned(),
        })
    }

    pub fn run_as_root(program: &str, args: &[&str]) -> Result<Self, BrokerError> {
        let args = args.iter().map(|arg| (*arg).to_owned()).collect::<Vec<_>>();
        validate_root_program(program)?;
        validate_root_args(&args)?;
        Ok(Self::RunAsRoot {
            program: program.to_owned(),
            args,
        })
    }

    pub fn kind(&self) -> BrokerActionKind {
        match self {
            Self::InstallPackage { .. } => BrokerActionKind::InstallPackage,
            Self::EnableService { .. } => BrokerActionKind::EnableService,
            Self::AllowNetworkToHost { .. } => BrokerActionKind::AllowNetworkToHost,
            Self::AddFolder { .. } => BrokerActionKind::AddFolder,
            Self::RunAsRoot { .. } => BrokerActionKind::RunAsRoot,
        }
    }

    pub fn service(&self) -> Option<&str> {
        match self {
            Self::EnableService { service } => Some(service),
            _ => None,
        }
    }

    /// Validates the action payload without producing an execution plan.
    pub fn validate(&self) -> Result<(), BrokerError> {
        match self {
            Self::InstallPackage { package } => validate_package(package).map(|_| ()),
            Self::EnableService { service } => normalize_service(service).map(|_| ()),
            Self::AllowNetworkToHost { host, port } => {
                normalize_host(host)?;
                validate_port(*port)
            }
            Self::AddFolder { path } => resolve_folder(path).map(|_| ()),
            Self::RunAsRoot { program, args } => {
                validate_root_program(program)?;
                validate_root_args(args)
            }
        }
    }
}

impl FromStr for BrokerAction {
    type Err = BrokerError;

    fn from_str(input: &str) -> Result<Self, Self::Err> {
        Broker::parse_action_json(input)
    }
}

/// The concrete effect of a validated action.
///
/// No variant contains a shell command string. `PrivilegedCommand` is an
/// exact program plus argument vector, and grant variants are typed sandbox
/// policy data.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "effect", rename_all = "snake_case")]
pub enum BrokerEffect {
    PrivilegedCommand { program: String, args: Vec<String> },
    SandboxNetworkGrant { host: String, port: u16 },
    SandboxFolderGrant { path: PathBuf },
}

impl BrokerEffect {
    pub fn program(&self) -> Option<&str> {
        match self {
            Self::PrivilegedCommand { program, .. } => Some(program),
            Self::SandboxNetworkGrant { .. } | Self::SandboxFolderGrant { .. } => None,
        }
    }

    pub fn args(&self) -> Option<&[String]> {
        match self {
            Self::PrivilegedCommand { args, .. } => Some(args),
            Self::SandboxNetworkGrant { .. } | Self::SandboxFolderGrant { .. } => None,
        }
    }

    fn requires_root(&self) -> bool {
        matches!(self, Self::PrivilegedCommand { .. })
    }
}

/// A validated, displayable action plan. Producing a plan does not execute it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedAction {
    kind: BrokerActionKind,
    explanation: String,
    effect: BrokerEffect,
}

impl PreparedAction {
    pub fn kind(&self) -> BrokerActionKind {
        self.kind
    }

    pub fn explanation(&self) -> &str {
        &self.explanation
    }

    pub fn effect(&self) -> &BrokerEffect {
        &self.effect
    }

    pub fn requires_root(&self) -> bool {
        self.effect.requires_root()
    }

    /// Full POSIX-quoted rendering of the exact argv, or `None` for policy
    /// grants that never spawn a process.
    pub fn command_display(&self) -> Option<String> {
        match &self.effect {
            BrokerEffect::PrivilegedCommand { program, args } => {
                let mut rendered = shell_quote(program);
                for arg in args {
                    rendered.push(' ');
                    rendered.push_str(&shell_quote(arg));
                }
                Some(rendered)
            }
            BrokerEffect::SandboxNetworkGrant { .. } | BrokerEffect::SandboxFolderGrant { .. } => {
                None
            }
        }
    }
}

/// Broker request parsing and planning entry points.
pub struct Broker;

impl Broker {
    /// The complete, closed list of exposed action kinds.
    pub fn action_kinds() -> &'static [BrokerActionKind] {
        ALL_ACTIONS
    }

    /// Parses a strict JSON request and validates its typed payload.
    pub fn parse_action_json(input: &str) -> Result<BrokerAction, BrokerError> {
        let action: BrokerAction =
            serde_json::from_str(input).map_err(|error| BrokerError::MalformedRequest {
                detail: error.to_string(),
            })?;
        action.validate()?;
        Ok(action)
    }

    /// Parses, validates, and plans a strict JSON request.
    pub fn prepare_json(input: &str) -> Result<PreparedAction, BrokerError> {
        let action = Self::parse_action_json(input)?;
        Self::prepare(&action)
    }

    /// Validates a typed action and maps it to a closed effect.
    pub fn prepare(action: &BrokerAction) -> Result<PreparedAction, BrokerError> {
        match action {
            BrokerAction::InstallPackage { package } => {
                validate_package(package)?;
                Ok(PreparedAction {
                    kind: BrokerActionKind::InstallPackage,
                    explanation: format!(
                        "Install package '{package}' as root using the fixed dnf executable."
                    ),
                    effect: BrokerEffect::PrivilegedCommand {
                        program: DNF_PROGRAM.to_owned(),
                        args: vec![
                            "install".to_owned(),
                            "--assumeyes".to_owned(),
                            package.clone(),
                        ],
                    },
                })
            }
            BrokerAction::EnableService { service } => {
                let unit = normalize_service(service)?;
                let explanation = format!(
                    "Enable and start systemd service '{unit}' as root using the fixed systemctl executable."
                );
                Ok(PreparedAction {
                    kind: BrokerActionKind::EnableService,
                    explanation,
                    effect: BrokerEffect::PrivilegedCommand {
                        program: SYSTEMCTL_PROGRAM.to_owned(),
                        args: vec!["enable".to_owned(), "--now".to_owned(), unit],
                    },
                })
            }
            BrokerAction::AllowNetworkToHost { host, port } => {
                let host = normalize_host(host)?;
                validate_port(*port)?;
                Ok(PreparedAction {
                    kind: BrokerActionKind::AllowNetworkToHost,
                    explanation: format!(
                        "Plan a sandbox network grant to host '{host}' on port {port}; no host shell runs."
                    ),
                    effect: BrokerEffect::SandboxNetworkGrant { host, port: *port },
                })
            }
            BrokerAction::AddFolder { path } => {
                let canonical = resolve_folder(path)?;
                Ok(PreparedAction {
                    kind: BrokerActionKind::AddFolder,
                    explanation: format!(
                        "Plan a sandbox folder grant for '{}'; no host shell runs.",
                        canonical.display()
                    ),
                    effect: BrokerEffect::SandboxFolderGrant { path: canonical },
                })
            }
            BrokerAction::RunAsRoot { program, args } => {
                validate_root_program(program)?;
                validate_root_args(args)?;
                let display = render_command(program, args);
                Ok(PreparedAction {
                    kind: BrokerActionKind::RunAsRoot,
                    explanation: format!(
                        "Run as root with exact argv and no broker shell: {display}"
                    ),
                    effect: BrokerEffect::PrivilegedCommand {
                        program: program.clone(),
                        args: args.clone(),
                    },
                })
            }
        }
    }
}

/// Errors from parsing, validating, or planning a broker action.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum BrokerError {
    #[error("malformed broker request: {detail}")]
    MalformedRequest { detail: String },
    #[error("invalid package name: {reason}")]
    InvalidPackage { reason: String },
    #[error("invalid service unit: {reason}")]
    InvalidService { reason: String },
    #[error("invalid network host: {reason}")]
    InvalidHost { reason: String },
    #[error("invalid network port: 0 is not allowed")]
    InvalidPort,
    #[error("invalid folder path: {reason}")]
    InvalidFolder { reason: String },
    #[error("invalid root command: {reason}")]
    InvalidRootCommand { reason: String },
    #[error("invalid grant scope: {reason}")]
    InvalidScope { reason: String },
    #[error("invalid grant revocation reason: {reason}")]
    InvalidRevokeReason { reason: String },
    #[error("action kind {kind} cannot be stored as a grant; root commands need per-use approval")]
    GrantNotAllowed { kind: BrokerActionKind },
    #[error("grant {id} was not found")]
    GrantNotFound { id: i64 },
    #[error("grant {id} is already revoked")]
    AlreadyRevoked { id: i64 },
    #[error("approval {id} was not found")]
    ApprovalNotFound { id: i64 },
    #[error("approval {id} is {status:?}, not pending")]
    ApprovalNotPending { id: i64, status: ApprovalStatus },
    #[error("approval command mismatch: shown command was {expected:?}, provided {provided:?}")]
    ApprovalCommandMismatch { expected: String, provided: String },
    #[error("approval is required for this invocation: {command_display}")]
    ApprovalRequired { command_display: String },
    #[error("action kind {kind} is not a free-form root command")]
    NotRootAction { kind: BrokerActionKind },
    #[error("stored broker state is corrupt: {reason}")]
    CorruptStoredAction { reason: String },
    #[error("broker storage error: {detail}")]
    Storage { detail: String },
}

fn invalid_package(reason: impl Into<String>) -> BrokerError {
    BrokerError::InvalidPackage {
        reason: reason.into(),
    }
}

fn validate_package(package: &str) -> Result<(), BrokerError> {
    if package.is_empty() {
        return Err(invalid_package("package name is empty"));
    }
    if package.len() > MAX_PACKAGE_LEN {
        return Err(invalid_package("package name is too long"));
    }
    let mut chars = package.chars();
    let first = chars
        .next()
        .ok_or_else(|| invalid_package("package name is empty"))?;
    if !first.is_ascii_alphanumeric() {
        return Err(invalid_package(
            "package name must start with an ASCII letter or digit",
        ));
    }
    if !chars
        .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '+' | '-' | ':' | '~'))
    {
        return Err(invalid_package(
            "package name contains characters outside the safe package allowlist",
        ));
    }
    Ok(())
}

fn invalid_service(reason: impl Into<String>) -> BrokerError {
    BrokerError::InvalidService {
        reason: reason.into(),
    }
}

fn normalize_service(raw: &str) -> Result<String, BrokerError> {
    if raw.is_empty() {
        return Err(invalid_service("service name is empty"));
    }
    if raw.len() > MAX_SERVICE_LEN {
        return Err(invalid_service("service name is too long"));
    }
    if raw.chars().any(char::is_control) {
        return Err(invalid_service("service name contains control characters"));
    }
    if raw.chars().any(char::is_whitespace) {
        return Err(invalid_service("service name contains whitespace"));
    }
    if raw.contains('/') || raw.contains('\\') {
        return Err(invalid_service(
            "service name must not contain path separators",
        ));
    }
    if NON_SERVICE_SUFFIXES
        .iter()
        .any(|suffix| raw.ends_with(suffix))
    {
        return Err(invalid_service("enable_service only accepts service units"));
    }
    let unit = if raw.ends_with(".service") {
        raw.to_owned()
    } else {
        format!("{raw}.service")
    };
    if unit.len() > MAX_SERVICE_LEN {
        return Err(invalid_service("service unit name is too long"));
    }
    let stem = unit
        .strip_suffix(".service")
        .ok_or_else(|| invalid_service("service unit must end with .service"))?;
    if stem.is_empty() {
        return Err(invalid_service("service unit name is empty"));
    }
    if stem.starts_with('-') || stem.starts_with('.') || stem.ends_with('.') {
        return Err(invalid_service(
            "service unit must not start with '-' or '.', or end with '.'",
        ));
    }
    if stem.contains("..") || stem.ends_with(".service") {
        return Err(invalid_service("service unit name is malformed"));
    }
    if !stem
        .chars()
        .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '.' | ':' | '-' | '@'))
    {
        return Err(invalid_service(
            "service unit contains characters outside the safe allowlist",
        ));
    }
    if let Some((prefix, instance)) = stem.split_once('@') {
        if prefix.is_empty() || instance.is_empty() || instance.contains('@') {
            return Err(invalid_service(
                "template service units need a non-empty instance after '@'",
            ));
        }
    }
    Ok(unit)
}

fn invalid_host(reason: impl Into<String>) -> BrokerError {
    BrokerError::InvalidHost {
        reason: reason.into(),
    }
}

fn normalize_host(raw: &str) -> Result<String, BrokerError> {
    if raw.is_empty() {
        return Err(invalid_host("host is empty"));
    }
    if raw.len() > MAX_HOST_LEN {
        return Err(invalid_host("host is too long"));
    }
    if raw.chars().any(char::is_control) || raw.chars().any(char::is_whitespace) {
        return Err(invalid_host(
            "host contains whitespace or control characters",
        ));
    }
    if let Ok(ip) = raw.parse::<IpAddr>() {
        return Ok(ip.to_string());
    }
    if !raw.is_ascii() {
        return Err(invalid_host("host must be an ASCII IP address or DNS name"));
    }
    let lowered = raw.to_ascii_lowercase();
    if lowered.ends_with('.') {
        return Err(invalid_host("DNS name must not end with a dot"));
    }
    if lowered.chars().all(|ch| ch.is_ascii_digit() || ch == '.') {
        return Err(invalid_host(
            "numeric host is not a valid IP address or DNS name",
        ));
    }
    for label in lowered.split('.') {
        if label.is_empty() {
            return Err(invalid_host("DNS name contains an empty label"));
        }
        if label.len() > 63 {
            return Err(invalid_host("DNS label exceeds 63 characters"));
        }
        let bytes = label.as_bytes();
        if !bytes[0].is_ascii_alphanumeric() || !bytes[bytes.len() - 1].is_ascii_alphanumeric() {
            return Err(invalid_host(
                "DNS labels must start and end with an ASCII letter or digit",
            ));
        }
        if !bytes
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'-')
        {
            return Err(invalid_host(
                "DNS label contains characters outside letters, digits, and '-'",
            ));
        }
    }
    Ok(lowered)
}

fn validate_port(port: u16) -> Result<(), BrokerError> {
    if port == 0 {
        return Err(BrokerError::InvalidPort);
    }
    Ok(())
}

fn invalid_folder(reason: impl Into<String>) -> BrokerError {
    BrokerError::InvalidFolder {
        reason: reason.into(),
    }
}

fn resolve_folder(raw: &str) -> Result<PathBuf, BrokerError> {
    if raw.is_empty() {
        return Err(invalid_folder("folder path is empty"));
    }
    if raw.len() > MAX_PATH_LEN {
        return Err(invalid_folder("folder path is too long"));
    }
    if raw.contains('\0') {
        return Err(invalid_folder("folder path contains NUL"));
    }
    let input = Path::new(raw);
    if !input.is_absolute() {
        return Err(invalid_folder("folder path must be absolute"));
    }
    if has_dot_component(raw) {
        return Err(invalid_folder(
            "folder path must not contain '.' or '..' components",
        ));
    }
    let canonical = fs::canonicalize(input)
        .map_err(|error| invalid_folder(format!("cannot resolve folder: {error}")))?;
    let metadata = fs::metadata(&canonical)
        .map_err(|error| invalid_folder(format!("cannot inspect folder: {error}")))?;
    if !metadata.is_dir() {
        return Err(invalid_folder("path is not a directory"));
    }
    validate_folder_policy(&canonical)?;
    Ok(canonical)
}

fn validate_folder_policy(canonical: &Path) -> Result<(), BrokerError> {
    if canonical == Path::new(FORBIDDEN_SYSTEM_ROOT) {
        return Err(invalid_folder("the filesystem root cannot be added"));
    }
    if FORBIDDEN_EXACT_FOLDERS
        .iter()
        .any(|forbidden| canonical == Path::new(forbidden))
    {
        return Err(invalid_folder(
            "shared top-level directories cannot be added as a whole",
        ));
    }
    if FORBIDDEN_FOLDER_PREFIXES
        .iter()
        .any(|prefix| canonical == Path::new(prefix) || canonical.starts_with(prefix))
    {
        return Err(invalid_folder(
            "system directories cannot be added as a sandbox folder",
        ));
    }
    if let Some(home) = std::env::var_os("HOME") {
        let home = PathBuf::from(home);
        if let Ok(home) = fs::canonicalize(home) {
            if canonical == home || home.starts_with(canonical) {
                return Err(invalid_folder(
                    "the home directory and its ancestors cannot be added as a whole",
                ));
            }
        }
    }
    Ok(())
}

fn invalid_root(reason: impl Into<String>) -> BrokerError {
    BrokerError::InvalidRootCommand {
        reason: reason.into(),
    }
}

fn validate_root_program(program: &str) -> Result<(), BrokerError> {
    if program.is_empty() {
        return Err(invalid_root("program is empty"));
    }
    if program.len() > MAX_PATH_LEN {
        return Err(invalid_root("program path is too long"));
    }
    if program.contains('\0') || program.chars().any(char::is_control) {
        return Err(invalid_root(
            "program path contains NUL or control characters",
        ));
    }
    let path = Path::new(program);
    if !path.is_absolute() {
        return Err(invalid_root("program must be an absolute path"));
    }
    if has_dot_component(program) {
        return Err(invalid_root(
            "program path must not contain '.' or '..' components",
        ));
    }
    let metadata = fs::metadata(path)
        .map_err(|error| invalid_root(format!("program cannot be inspected: {error}")))?;
    if !metadata.is_file() {
        return Err(invalid_root("program is not a regular file"));
    }
    if metadata.permissions().mode() & 0o111 == 0 {
        return Err(invalid_root("program is not executable"));
    }
    Ok(())
}

fn validate_root_args(args: &[String]) -> Result<(), BrokerError> {
    if args.len() > MAX_ROOT_ARGS {
        return Err(invalid_root(format!(
            "too many arguments (maximum {MAX_ROOT_ARGS})"
        )));
    }
    let mut total = 0usize;
    for arg in args {
        if arg.len() > MAX_ROOT_ARG_LEN {
            return Err(invalid_root(format!(
                "argument exceeds {MAX_ROOT_ARG_LEN} bytes"
            )));
        }
        if arg.contains('\0') {
            return Err(invalid_root("arguments must not contain NUL"));
        }
        total = total
            .checked_add(arg.len())
            .ok_or_else(|| invalid_root("argument size overflow"))?;
        if total > MAX_ROOT_TOTAL_ARG_BYTES {
            return Err(invalid_root(format!(
                "arguments exceed {MAX_ROOT_TOTAL_ARG_BYTES} total bytes"
            )));
        }
    }
    Ok(())
}

fn has_dot_component(path: &str) -> bool {
    path.split('/')
        .any(|segment| segment == "." || segment == "..")
}

fn shell_quote(value: &str) -> String {
    let mut quoted = String::with_capacity(value.len() + 2);
    quoted.push('\'');
    for ch in value.chars() {
        if ch == '\'' {
            quoted.push_str("'\\''");
        } else {
            quoted.push(ch);
        }
    }
    quoted.push('\'');
    quoted
}

fn render_command(program: &str, args: &[String]) -> String {
    let mut rendered = shell_quote(program);
    for arg in args {
        rendered.push(' ');
        rendered.push_str(&shell_quote(arg));
    }
    rendered
}

impl fmt::Display for BrokerActionKind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.wire_name())
    }
}
