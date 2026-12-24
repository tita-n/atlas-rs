//! Typed command routing for sandbox execution.
//!
//! Safety decisions are made from the command's type and the containment state
//! only. Program names and argument text are opaque payload and are never
//! inspected, split, decoded, or pattern-matched.

use crate::isolation::{ReadOnlyCommand, SandboxCommand};

/// Where a typed command request is allowed to run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExecutionRoute {
    /// Run inside verified bubblewrap + seccomp + Landlock containment.
    Contained,
    /// Run only the named fixed, absolute-path, no-shell diagnostic.
    FixedReadOnly(ReadOnlyCommand),
    /// Refuse execution; containment is unavailable and the request is
    /// arbitrary.
    Refused,
}

impl ExecutionRoute {
    pub fn is_contained(self) -> bool {
        matches!(self, Self::Contained)
    }

    pub fn is_refused(self) -> bool {
        matches!(self, Self::Refused)
    }
}

/// Routes a typed command using only containment state and enum variant.
///
/// The `Arbitrary` payload is matched with `..`, so its program and argument
/// strings cannot affect the outcome. In degraded state `ReadOnly` selects a
/// fixed allowlist entry by enum value, not by command text.
pub fn route_command(contained: bool, command: &SandboxCommand<'_>) -> ExecutionRoute {
    if contained {
        return ExecutionRoute::Contained;
    }
    match command {
        SandboxCommand::ReadOnly(command) => ExecutionRoute::FixedReadOnly(*command),
        SandboxCommand::Arbitrary { .. } => ExecutionRoute::Refused,
    }
}
