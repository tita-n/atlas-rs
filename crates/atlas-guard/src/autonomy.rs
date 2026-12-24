//! Autonomy levels and the decision of when to ask the user.
//!
//! Autonomy controls how often Atlas stops for confirmation on actions that
//! already require approval. It never decides whether an action is dangerous
//! in the first place. The default is [`AutonomyLevel::ConfirmAll`].

use std::collections::BTreeSet;
use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// The level Atlas starts in.
pub const DEFAULT_AUTONOMY_LEVEL: AutonomyLevel = AutonomyLevel::ConfirmAll;

/// How often Atlas asks before an approval-requiring action.
///
/// Variants are declared from most supervised to least supervised, so `Ord`
/// gives the supervision order used by [`AutonomyLevel::lowers_from`].
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[serde(rename_all = "kebab-case")]
pub enum AutonomyLevel {
    /// Ask for every approval-requiring action.
    #[default]
    ConfirmAll,
    /// Approve a task's declared categories once, ask outside that scope.
    Scoped,
    /// Do not ask for ordinary approval-requiring actions.
    Unattended,
}

impl AutonomyLevel {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ConfirmAll => "confirm-all",
            Self::Scoped => "scoped",
            Self::Unattended => "unattended",
        }
    }

    /// Whether switching from `previous` to `self` reduces supervision.
    pub fn lowers_from(self, previous: Self) -> bool {
        self > previous
    }
}

impl fmt::Display for AutonomyLevel {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl FromStr for AutonomyLevel {
    type Err = AutonomyError;

    fn from_str(input: &str) -> Result<Self, Self::Err> {
        match input {
            "confirm-all" => Ok(Self::ConfirmAll),
            "scoped" => Ok(Self::Scoped),
            "unattended" => Ok(Self::Unattended),
            _ => Err(AutonomyError::InvalidLevel {
                value: input.to_owned(),
            }),
        }
    }
}

/// Typed categories a scoped task approval can cover.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionCategory {
    InstallPackage,
    EnableService,
    AllowNetworkToHost,
    AddFolder,
    RunAsRoot,
}

impl ActionCategory {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::InstallPackage => "install_package",
            Self::EnableService => "enable_service",
            Self::AllowNetworkToHost => "allow_network_to_host",
            Self::AddFolder => "add_folder",
            Self::RunAsRoot => "run_as_root",
        }
    }
}

impl fmt::Display for ActionCategory {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl FromStr for ActionCategory {
    type Err = AutonomyError;

    fn from_str(input: &str) -> Result<Self, Self::Err> {
        match input {
            "install_package" => Ok(Self::InstallPackage),
            "enable_service" => Ok(Self::EnableService),
            "allow_network_to_host" => Ok(Self::AllowNetworkToHost),
            "add_folder" => Ok(Self::AddFolder),
            "run_as_root" => Ok(Self::RunAsRoot),
            _ => Err(AutonomyError::InvalidCategory {
                value: input.to_owned(),
            }),
        }
    }
}

/// A task's declared and approved scope: a non-empty set of categories.
///
/// Deserialization goes through [`TaskScope::new`], so an empty or unknown
/// scope can never be constructed from stored or incoming JSON.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "Vec<ActionCategory>", into = "Vec<ActionCategory>")]
pub struct TaskScope {
    categories: BTreeSet<ActionCategory>,
}

impl TaskScope {
    pub fn new(
        categories: impl IntoIterator<Item = ActionCategory>,
    ) -> Result<Self, AutonomyError> {
        let categories = categories.into_iter().collect::<BTreeSet<_>>();
        if categories.is_empty() {
            return Err(AutonomyError::EmptyTaskScope);
        }
        Ok(Self { categories })
    }

    pub fn contains(&self, category: ActionCategory) -> bool {
        self.categories.contains(&category)
    }

    pub fn categories(&self) -> impl Iterator<Item = ActionCategory> + '_ {
        self.categories.iter().copied()
    }

    pub fn len(&self) -> usize {
        self.categories.len()
    }

    pub fn is_empty(&self) -> bool {
        self.categories.is_empty()
    }
}

impl TryFrom<Vec<ActionCategory>> for TaskScope {
    type Error = AutonomyError;

    fn try_from(categories: Vec<ActionCategory>) -> Result<Self, Self::Error> {
        Self::new(categories)
    }
}

impl From<TaskScope> for Vec<ActionCategory> {
    fn from(scope: TaskScope) -> Self {
        scope.categories.into_iter().collect()
    }
}

/// Facts about an action relevant to the autonomy decision.
///
/// `requires_approval` says the action is one that normally needs a human;
/// autonomy only decides whether the current level can skip that ask.
/// `category` is `None` when the action could not be classified, which scoped
/// mode treats fail-closed as outside the approved scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ActionAssessment {
    requires_approval: bool,
    category: Option<ActionCategory>,
}

impl ActionAssessment {
    pub fn requiring_approval(category: Option<ActionCategory>) -> Self {
        Self {
            requires_approval: true,
            category,
        }
    }

    pub fn ordinary(category: Option<ActionCategory>) -> Self {
        Self {
            requires_approval: false,
            category,
        }
    }

    pub fn requires_approval(self) -> bool {
        self.requires_approval
    }

    pub fn category(self) -> Option<ActionCategory> {
        self.category
    }
}

/// Whether the gate may proceed or must ask the user.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApprovalOutcome {
    Allow,
    Ask,
}

/// Why the autonomy decision reached its outcome, for display and audit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecisionReason {
    NotApprovalRequiring,
    ConfirmAll,
    ScopedApproved,
    ScopedOutsideScope,
    ScopedScopeRequired,
    ScopedCategoryUnknown,
    Unattended,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AutonomyDecision {
    outcome: ApprovalOutcome,
    reason: DecisionReason,
}

impl AutonomyDecision {
    fn new(outcome: ApprovalOutcome, reason: DecisionReason) -> Self {
        Self { outcome, reason }
    }

    pub fn outcome(self) -> ApprovalOutcome {
        self.outcome
    }

    pub fn reason(self) -> DecisionReason {
        self.reason
    }

    pub fn allows(self) -> bool {
        self.outcome == ApprovalOutcome::Allow
    }
}

/// Decides whether an action is allowed without asking at `level`.
///
/// - Ordinary actions never ask.
/// - `ConfirmAll` asks for every approval-requiring action, even if a task
///   scope contains its category.
/// - `Scoped` allows approval-requiring actions only when the category is
///   known and present in the task scope approved once for this task; a missing
///   scope, unknown category, or category outside the scope still asks.
/// - `Unattended` allows ordinary approval-requiring actions without a scope.
///   Hard-floor actions are enforced separately and always ask.
pub fn decide(
    level: AutonomyLevel,
    action: ActionAssessment,
    task_scope: Option<&TaskScope>,
) -> AutonomyDecision {
    if !action.requires_approval {
        return AutonomyDecision::new(ApprovalOutcome::Allow, DecisionReason::NotApprovalRequiring);
    }

    match level {
        AutonomyLevel::ConfirmAll => {
            AutonomyDecision::new(ApprovalOutcome::Ask, DecisionReason::ConfirmAll)
        }
        AutonomyLevel::Unattended => {
            AutonomyDecision::new(ApprovalOutcome::Allow, DecisionReason::Unattended)
        }
        AutonomyLevel::Scoped => match (action.category, task_scope) {
            (None, _) => {
                AutonomyDecision::new(ApprovalOutcome::Ask, DecisionReason::ScopedCategoryUnknown)
            }
            (Some(_), None) => {
                AutonomyDecision::new(ApprovalOutcome::Ask, DecisionReason::ScopedScopeRequired)
            }
            (Some(category), Some(scope)) if scope.contains(category) => {
                AutonomyDecision::new(ApprovalOutcome::Allow, DecisionReason::ScopedApproved)
            }
            (Some(_), Some(_)) => {
                AutonomyDecision::new(ApprovalOutcome::Ask, DecisionReason::ScopedOutsideScope)
            }
        },
    }
}

/// Plain-language description of a level and the friction needed to set it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LevelDescription {
    pub level: AutonomyLevel,
    pub label: &'static str,
    pub risk: &'static str,
    pub requires_friction: bool,
    pub confirmation_phrase: Option<&'static str>,
}

impl LevelDescription {
    /// A red (ANSI) warning shown before a lowering can be confirmed.
    pub fn red_warning(&self) -> String {
        let phrase = self
            .confirmation_phrase
            .unwrap_or("no confirmation phrase is required");
        format!(
            "\x1b[31mRED WARNING: lowering autonomy to {} ({})\n{}\nType exactly: {phrase}\x1b[0m",
            self.label, self.level, self.risk
        )
    }
}

/// Describes what a level means and how much friction changing to it needs.
pub fn describe_level(level: AutonomyLevel) -> LevelDescription {
    match level {
        AutonomyLevel::ConfirmAll => LevelDescription {
            level,
            label: "Confirm all",
            risk: "You approve every approval-requiring action individually. This is the default and nothing changes automatically.",
            requires_friction: false,
            confirmation_phrase: None,
        },
        AutonomyLevel::Scoped => LevelDescription {
            level,
            label: "Scoped approval",
            risk: "You approve a task's declared scope once, then actions inside that scope run without asking. Anything outside the scope still asks. Lowering autonomy gives up per-action checks inside the scope.",
            requires_friction: true,
            confirmation_phrase: Some("I ACCEPT SCOPED APPROVAL"),
        },
        AutonomyLevel::Unattended => LevelDescription {
            level,
            label: "Unattended",
            risk: "Atlas runs approval-requiring actions without asking. Anything it gets wrong is yours to undo. Only hard-floor actions still ask. Lowering autonomy gives up per-action checks.",
            requires_friction: true,
            confirmation_phrase: Some("I ACCEPT UNATTENDED"),
        },
    }
}

/// The exact phrase a user must type to lower autonomy to `level`.
pub fn confirmation_phrase_for(level: AutonomyLevel) -> Option<&'static str> {
    describe_level(level).confirmation_phrase
}

/// Errors from parsing or constructing autonomy types.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum AutonomyError {
    #[error("autonomy level {value:?} is not one of confirm-all, scoped, unattended")]
    InvalidLevel { value: String },
    #[error("action category {value:?} is unknown")]
    InvalidCategory { value: String },
    #[error("a task scope must approve at least one action category")]
    EmptyTaskScope,
    #[error("typed confirmation did not match; expected exactly {required_phrase:?}")]
    ConfirmationMismatch { required_phrase: &'static str },
    #[error("autonomy storage error: {detail}")]
    Storage { detail: String },
}
