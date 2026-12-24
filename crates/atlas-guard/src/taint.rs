//! Task taint after reading outside content.
//!
//! Taint is monotonic for a task: once any web, email, message, downloaded
//! file, or other outside content enters the task, sending data out or changing
//! anything outside the sandbox requires approval at every autonomy level.
//! Operations that stay inside the sandbox continue to follow ordinary
//! autonomy rules.

use std::collections::BTreeSet;

use crate::autonomy::{
    decide, ActionAssessment, ApprovalOutcome, AutonomyLevel, DecisionReason, TaskScope,
};

/// A source of content originating outside the user's trusted local task.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum OutsideContentSource {
    DownloadedFile,
    Email,
    Message,
    OtherOutsideContent,
    Web,
}

impl OutsideContentSource {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::DownloadedFile => "downloaded_file",
            Self::Email => "email",
            Self::Message => "message",
            Self::OtherOutsideContent => "other_outside_content",
            Self::Web => "web",
        }
    }
}

/// Where an action takes effect relative to the sandbox.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ActionReach {
    /// Reads or changes that remain inside the sandbox.
    InsideSandbox,
    /// Sends data out of the machine (network, messages, email, uploads).
    SendDataOut,
    /// Changes anything outside the sandbox (host filesystem/system state).
    ChangeOutsideSandbox,
}

impl ActionReach {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::InsideSandbox => "inside_sandbox",
            Self::SendDataOut => "send_data_out",
            Self::ChangeOutsideSandbox => "change_outside_sandbox",
        }
    }

    /// Whether this action needs approval whenever the task is tainted.
    pub fn requires_approval_when_tainted(self) -> bool {
        matches!(self, Self::SendDataOut | Self::ChangeOutsideSandbox)
    }
}

/// Per-task taint state. Taint can only be added, never cleared, within a task.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TaskTaint {
    sources: BTreeSet<OutsideContentSource>,
}

impl TaskTaint {
    pub fn new() -> Self {
        Self::default()
    }

    /// Records that the task read outside content. Returns true if this is a
    /// newly observed source.
    pub fn record_outside_content(&mut self, source: OutsideContentSource) -> bool {
        self.sources.insert(source)
    }

    pub fn is_tainted(&self) -> bool {
        !self.sources.is_empty()
    }

    pub fn contains(&self, source: OutsideContentSource) -> bool {
        self.sources.contains(&source)
    }

    pub fn sources(&self) -> impl Iterator<Item = OutsideContentSource> + '_ {
        self.sources.iter().copied()
    }
}

/// Why the taint-plus-autonomy gate reached its result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TaintGateReason {
    Tainted { reach: ActionReach },
    Autonomy(DecisionReason),
}

/// Decision from the taint-aware gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TaintDecision {
    outcome: ApprovalOutcome,
    reason: TaintGateReason,
}

impl TaintDecision {
    pub fn outcome(self) -> ApprovalOutcome {
        self.outcome
    }

    pub fn reason(self) -> TaintGateReason {
        self.reason
    }

    pub fn allows(self) -> bool {
        self.outcome == ApprovalOutcome::Allow
    }
}

/// Applies task taint before autonomy: a tainted task always asks before
/// sending data out or changing anything outside the sandbox, regardless of
/// autonomy level, action category, or task scope. Everything else follows
/// the ordinary autonomy decision.
pub fn gate_with_taint(
    level: AutonomyLevel,
    action: ActionAssessment,
    taint: &TaskTaint,
    reach: ActionReach,
    task_scope: Option<&TaskScope>,
) -> TaintDecision {
    if taint.is_tainted() && reach.requires_approval_when_tainted() {
        return TaintDecision {
            outcome: ApprovalOutcome::Ask,
            reason: TaintGateReason::Tainted { reach },
        };
    }
    let decision = decide(level, action, task_scope);
    TaintDecision {
        outcome: decision.outcome(),
        reason: TaintGateReason::Autonomy(decision.reason()),
    }
}
