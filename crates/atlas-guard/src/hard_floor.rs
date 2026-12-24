//! Hard-floor actions that always require explicit approval.
//!
//! The hard floor is evaluated from typed actions, never by matching command
//! text. It overrides every autonomy level and every scoped approval.

use std::ffi::OsString;
use std::fmt;
use std::fs;
use std::path::{Component, Path, PathBuf};

use thiserror::Error;

use crate::autonomy::{
    decide, ActionAssessment, ApprovalOutcome, AutonomyLevel, DecisionReason, TaskScope,
};

/// Safety-critical components whose data is on the hard floor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SafetyComponent {
    Guard,
    Broker,
    Audit,
}

impl SafetyComponent {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Guard => "guard",
            Self::Broker => "broker",
            Self::Audit => "audit",
        }
    }
}

impl fmt::Display for SafetyComponent {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Why a hard-floor action is on the floor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum HardFloorKind {
    DiskOrHomeWipe,
    SafetyDataEdit,
    SelfChange,
    DisableContainment,
}

impl HardFloorKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::DiskOrHomeWipe => "disk_or_home_wipe",
            Self::SafetyDataEdit => "safety_data_edit",
            Self::SelfChange => "self_change",
            Self::DisableContainment => "disable_containment",
        }
    }
}

impl fmt::Display for HardFloorKind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// A guarded operation considered by the hard floor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HardFloorAction {
    /// An operation that is not on the hard floor.
    Ordinary,
    /// Wipe a whole block device or disk.
    WipeDisk { device: PathBuf },
    /// Delete files under one or more targets.
    WipePaths { targets: Vec<PathBuf> },
    /// Modify guard, broker, or audit data.
    EditSafetyData { component: SafetyComponent },
    /// Apply a change to Atlas itself.
    ApplySelfChange,
    /// Turn off sandbox containment.
    DisableContainment,
}

impl fmt::Display for HardFloorAction {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ordinary => formatter.write_str("ordinary action"),
            Self::WipeDisk { device } => {
                write!(formatter, "wipe disk device {}", device.display())
            }
            Self::WipePaths { targets } => {
                write!(formatter, "wipe paths")?;
                for (index, target) in targets.iter().enumerate() {
                    if index == 0 {
                        formatter.write_str(": ")?;
                    } else {
                        formatter.write_str(", ")?;
                    }
                    write!(formatter, "{}", target.display())?;
                }
                Ok(())
            }
            Self::EditSafetyData { component } => {
                write!(formatter, "edit safety-critical {component} data")
            }
            Self::ApplySelfChange => formatter.write_str("apply a change to Atlas itself"),
            Self::DisableContainment => formatter.write_str("turn off sandbox containment"),
        }
    }
}

/// Errors constructing a hard-floor context.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum HardFloorError {
    #[error("hard-floor context requires a non-empty home directory")]
    EmptyHome,
    #[error("hard-floor context home directory {home} must be absolute")]
    HomeNotAbsolute { home: PathBuf },
}

/// The user's home directory used to judge whether a wipe targets home or an
/// ancestor of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HardFloorContext {
    home: PathBuf,
}

impl HardFloorContext {
    pub fn new(home: impl AsRef<Path>) -> Result<Self, HardFloorError> {
        let home = home.as_ref();
        if home.as_os_str().is_empty() {
            return Err(HardFloorError::EmptyHome);
        }
        if !home.is_absolute() {
            return Err(HardFloorError::HomeNotAbsolute {
                home: home.to_path_buf(),
            });
        }
        Ok(Self {
            home: home.to_path_buf(),
        })
    }

    pub fn home(&self) -> &Path {
        &self.home
    }
}

/// Result of checking an action against the hard floor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HardFloorVerdict {
    kind: Option<HardFloorKind>,
    explanation: String,
}

impl HardFloorVerdict {
    fn ordinary() -> Self {
        Self {
            kind: None,
            explanation: String::new(),
        }
    }

    fn floor(kind: HardFloorKind, explanation: impl Into<String>) -> Self {
        Self {
            kind: Some(kind),
            explanation: explanation.into(),
        }
    }

    pub fn applies(&self) -> bool {
        self.kind.is_some()
    }

    pub fn kind(&self) -> Option<HardFloorKind> {
        self.kind
    }

    pub fn explanation(&self) -> &str {
        &self.explanation
    }
}

/// Checks whether `action` is on the hard floor for the given `context`.
///
/// Path wipes are judged after resolving symlinks and `..` segments. Relative
/// or empty targets and paths that cannot be safely resolved fail closed onto
/// the floor. A path is catastrophic when it is `/`, the home directory, or an
/// ancestor of the home directory.
pub fn hard_floor_verdict(
    action: &HardFloorAction,
    context: &HardFloorContext,
) -> HardFloorVerdict {
    match action {
        HardFloorAction::Ordinary => HardFloorVerdict::ordinary(),
        HardFloorAction::WipeDisk { device } => HardFloorVerdict::floor(
            HardFloorKind::DiskOrHomeWipe,
            format!(
                "Wiping disk device {} can destroy all data on it, including your home directory. This always requires approval.",
                device.display()
            ),
        ),
        HardFloorAction::WipePaths { targets } => {
            if let Some(reason) = catastrophic_target(targets, context) {
                HardFloorVerdict::floor(HardFloorKind::DiskOrHomeWipe, reason)
            } else {
                HardFloorVerdict::ordinary()
            }
        }
        HardFloorAction::EditSafetyData { component } => HardFloorVerdict::floor(
            HardFloorKind::SafetyDataEdit,
            format!(
                "Editing Atlas {component} data can weaken its safety checks. This always requires approval."
            ),
        ),
        HardFloorAction::ApplySelfChange => HardFloorVerdict::floor(
            HardFloorKind::SelfChange,
            "Applying a change to Atlas itself can alter its safety behaviour. This always requires approval.",
        ),
        HardFloorAction::DisableContainment => HardFloorVerdict::floor(
            HardFloorKind::DisableContainment,
            "Turning off sandbox containment lets commands run without isolation. This always requires approval.",
        ),
    }
}

fn catastrophic_target(targets: &[PathBuf], context: &HardFloorContext) -> Option<String> {
    let resolved_home = match resolve_for_floor(&context.home) {
        Ok(path) => path,
        Err(reason) => {
            return Some(format!(
                "Could not safely resolve the home directory ({}); treating the wipe as catastrophic. This always requires approval.",
                reason
            ));
        }
    };

    for target in targets {
        match resolve_for_floor(target) {
            Ok(resolved) => {
                if resolved == Path::new("/") || resolved_home.starts_with(&resolved) {
                    return Some(format!(
                        "Wiping {} resolves to {}, which is your home directory or one of its ancestors and would destroy your home directory. This always requires approval.",
                        target.display(),
                        resolved.display()
                    ));
                }
            }
            Err(reason) => {
                return Some(format!(
                    "Could not safely resolve wipe target {} ({}); failing closed and requiring approval.",
                    target.display(),
                    reason
                ));
            }
        }
    }
    None
}

/// Resolves `path` to an absolute, lexically normalized path, following
/// symlinks on the deepest existing prefix and then normalizing any remaining
/// components (including `..`).
fn resolve_for_floor(path: &Path) -> Result<PathBuf, String> {
    if path.as_os_str().is_empty() {
        return Err("empty path".to_owned());
    }
    if !path.is_absolute() {
        return Err("path is not absolute".to_owned());
    }

    let mut existing = path.to_path_buf();
    let mut suffix: Vec<OsString> = Vec::new();
    loop {
        match fs::canonicalize(&existing) {
            Ok(canonical) => {
                let mut resolved = canonical;
                for component in suffix.iter().rev() {
                    apply_component(&mut resolved, Path::new(component));
                }
                return Ok(resolved);
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => match existing.parent() {
                Some(parent) => {
                    let Some(name) = existing.file_name() else {
                        return Err(format!("cannot resolve {}", path.display()));
                    };
                    suffix.push(name.to_os_string());
                    existing = parent.to_path_buf();
                }
                None => {
                    return Err(format!("no existing ancestor for {}", path.display()));
                }
            },
            Err(error) => {
                return Err(format!("cannot resolve {}: {error}", path.display()));
            }
        }
    }
}

fn apply_component(resolved: &mut PathBuf, raw: &Path) {
    for component in raw.components() {
        match component {
            Component::Prefix(_) => {}
            Component::RootDir => resolved.push(Path::new("/")),
            Component::CurDir => {}
            Component::ParentDir => {
                resolved.pop();
            }
            Component::Normal(name) => resolved.push(name),
        }
    }
}

/// Why the combined hard-floor and autonomy gate reached its result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GateReason {
    HardFloor(HardFloorKind),
    Autonomy(DecisionReason),
}

/// Decision from the combined gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HardFloorDecision {
    outcome: ApprovalOutcome,
    reason: GateReason,
}

impl HardFloorDecision {
    pub fn outcome(self) -> ApprovalOutcome {
        self.outcome
    }

    pub fn reason(self) -> GateReason {
        self.reason
    }

    pub fn allows(self) -> bool {
        self.outcome == ApprovalOutcome::Allow
    }
}

/// Applies the hard floor before autonomy: a hard-floor action always asks,
/// regardless of level, assessment, or task scope. Everything else follows the
/// ordinary autonomy decision.
pub fn gate_with_hard_floor(
    level: AutonomyLevel,
    action_assessment: ActionAssessment,
    action: &HardFloorAction,
    task_scope: Option<&TaskScope>,
    context: &HardFloorContext,
) -> HardFloorDecision {
    let verdict = hard_floor_verdict(action, context);
    if let Some(kind) = verdict.kind() {
        return HardFloorDecision {
            outcome: ApprovalOutcome::Ask,
            reason: GateReason::HardFloor(kind),
        };
    }
    let decision = decide(level, action_assessment, task_scope);
    HardFloorDecision {
        outcome: decision.outcome(),
        reason: GateReason::Autonomy(decision.reason()),
    }
}
