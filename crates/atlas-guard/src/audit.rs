//! Approval audit recording through Atlas' append-only host-side database.
//!
//! Callers pass the completed decision object so the recorded route and
//! outcome come from the guard's actual evaluation, not a reconstructed UI
//! string. The database path is supplied by the daemon and must remain outside
//! the sandbox mount set. Dry-run mode validates the record without writing.

use std::path::Path;

use atlas_memory::{AuditEvent, AuditMode, AuditRow, Database, MemoryError};
use thiserror::Error;

use crate::dangerous_approval::{DangerousApproval, DangerousApprovalDecision};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditRunMode {
    Record,
    DryRun,
}

impl From<AuditRunMode> for AuditMode {
    fn from(value: AuditRunMode) -> Self {
        match value {
            AuditRunMode::Record => Self::Record,
            AuditRunMode::DryRun => Self::DryRun,
        }
    }
}

#[derive(Debug, Error)]
pub enum AuditError {
    #[error(transparent)]
    Memory(#[from] MemoryError),
    #[error("audit database must be outside the sandbox workspace")]
    InsideSandboxWorkspace,
    #[error("audit database or workspace path could not be resolved")]
    UnresolvableBoundary,
}

/// Audit sink backed by the daemon's host-side Atlas database.
#[derive(Debug)]
pub struct AuditStore {
    database: Database,
}

impl AuditStore {
    /// Opens the audit database only when its resolved location is outside the
    /// workspace that bubblewrap exposes to sandboxed commands.
    pub fn open(database_path: &Path, workspace: &Path) -> Result<Self, AuditError> {
        let workspace = workspace
            .canonicalize()
            .map_err(|_| AuditError::UnresolvableBoundary)?;
        let parent = database_path
            .parent()
            .ok_or(AuditError::UnresolvableBoundary)?
            .canonicalize()
            .map_err(|_| AuditError::UnresolvableBoundary)?;
        let filename = database_path
            .file_name()
            .ok_or(AuditError::UnresolvableBoundary)?;
        let resolved_database = parent.join(filename);
        if resolved_database.starts_with(&workspace) {
            return Err(AuditError::InsideSandboxWorkspace);
        }
        Ok(Self {
            database: Database::open(database_path)?,
        })
    }

    /// Records the actual decision route and outcome. Returns false in dry-run
    /// mode and true only when an append was persisted.
    pub fn record_dangerous_approval(
        &self,
        approval: &DangerousApproval,
        decision: DangerousApprovalDecision,
        mode: AuditRunMode,
    ) -> Result<bool, AuditError> {
        let outcome = match decision {
            DangerousApprovalDecision::Approved { .. } => "approved".to_owned(),
            DangerousApprovalDecision::Denied { reason, .. } => {
                format!("denied:{}", reason.as_str())
            }
        };
        let event = AuditEvent::approval(
            "dangerous_approval",
            approval.action(),
            decision.route().as_str(),
            &outcome,
        )?;
        Ok(self.database.append_audit(&event, mode.into())?)
    }

    /// Records the broker's actual authorization and host-action outcome.
    ///
    /// Callers must pass the route and outcome returned by broker execution;
    /// this method deliberately does not infer approval from a UI request.
    pub fn record_broker_action(
        &self,
        action: &str,
        approval_route: &str,
        outcome: &str,
        mode: AuditRunMode,
    ) -> Result<bool, AuditError> {
        let event = AuditEvent::approval("broker_host_action", action, approval_route, outcome)?;
        Ok(self
            .database
            .append_audit_as("atlas-broker", &event, mode.into())?)
    }

    /// Records the guard decision and execution outcome for one tool call.
    pub fn record_guard_tool(
        &self,
        action: &str,
        route: &str,
        outcome: &str,
        mode: AuditRunMode,
    ) -> Result<bool, AuditError> {
        let event = AuditEvent::approval("guarded_tool", action, route, outcome)?;
        Ok(self
            .database
            .append_audit_as("atlas-guard", &event, mode.into())?)
    }

    pub fn events(&self) -> Result<Vec<AuditRow>, AuditError> {
        Ok(self.database.audit_events()?)
    }
}
