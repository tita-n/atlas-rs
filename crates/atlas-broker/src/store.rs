//! Persistent broker grants and one-time free-form root approvals.

use std::fmt;
use std::path::Path;
use std::str::FromStr;

use atlas_memory::{ApprovalRow, Database, GrantRow, MemoryError};
use serde::{Deserialize, Deserializer, Serialize};

use crate::{
    normalize_host, normalize_service, resolve_folder, validate_port, Broker, BrokerAction,
    BrokerActionKind, BrokerError,
};

const MAX_SCOPE_LEN: usize = 128;
const MAX_REVOKE_REASON_LEN: usize = 1024;

/// A validated namespace for grants, such as `workspace` or `task/42`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct GrantScope(String);

impl<'de> Deserialize<'de> for GrantScope {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        Self::new(&value).map_err(serde::de::Error::custom)
    }
}

impl GrantScope {
    pub fn new(value: &str) -> Result<Self, BrokerError> {
        if value.is_empty() {
            return Err(invalid_scope("scope is empty"));
        }
        if value.len() > MAX_SCOPE_LEN {
            return Err(invalid_scope("scope is too long"));
        }
        if value.chars().any(char::is_control) || value.chars().any(char::is_whitespace) {
            return Err(invalid_scope(
                "scope contains whitespace or control characters",
            ));
        }
        let mut chars = value.chars();
        let first = chars
            .next()
            .ok_or_else(|| invalid_scope("scope is empty"))?;
        if !first.is_ascii_alphanumeric() {
            return Err(invalid_scope(
                "scope must start with an ASCII letter or digit",
            ));
        }
        if !chars.all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-' | ':' | '/'))
        {
            return Err(invalid_scope(
                "scope contains characters outside the safe scope allowlist",
            ));
        }
        Ok(Self(value.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for GrantScope {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl FromStr for GrantScope {
    type Err = BrokerError;

    fn from_str(input: &str) -> Result<Self, Self::Err> {
        Self::new(input)
    }
}

fn invalid_scope(reason: impl Into<String>) -> BrokerError {
    BrokerError::InvalidScope {
        reason: reason.into(),
    }
}

/// Status of a free-form root approval row.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalStatus {
    Pending,
    Approved,
    Denied,
    Expired,
    Cancelled,
}

impl ApprovalStatus {
    fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Approved => "approved",
            Self::Denied => "denied",
            Self::Expired => "expired",
            Self::Cancelled => "cancelled",
        }
    }

    fn parse(value: &str) -> Option<Self> {
        match value {
            "pending" => Some(Self::Pending),
            "approved" => Some(Self::Approved),
            "denied" => Some(Self::Denied),
            "expired" => Some(Self::Expired),
            "cancelled" => Some(Self::Cancelled),
            _ => None,
        }
    }
}

impl fmt::Display for ApprovalStatus {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// A persisted grant for one canonical typed action in one scope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Grant {
    pub id: i64,
    pub scope: GrantScope,
    pub action: BrokerAction,
    pub granted_at: i64,
    pub revoked_at: Option<i64>,
    pub revoked_reason: Option<String>,
}

impl Grant {
    pub fn is_active(&self) -> bool {
        self.revoked_at.is_none()
    }
}

/// A free-form root command shown for approval. One approved row authorizes
/// exactly one invocation of this exact command.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RootApproval {
    pub id: i64,
    pub action: BrokerAction,
    pub command_display: String,
    pub status: ApprovalStatus,
    pub requested_at: i64,
    pub decided_at: Option<i64>,
    pub consumed_at: Option<i64>,
}

/// A one-time authorization consumed for a specific root invocation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RootAuthorization {
    pub approval_id: i64,
    pub action: BrokerAction,
    pub command_display: String,
}

/// SQLite-backed broker grant and approval state.
#[derive(Debug)]
pub struct BrokerStore {
    db: Database,
}

impl BrokerStore {
    pub fn open(path: &Path) -> Result<Self, BrokerError> {
        let db = Database::open(path).map_err(storage_error)?;
        Ok(Self { db })
    }

    /// Gives a grant once for a normalized action. Calling again while the
    /// grant is active returns the same grant instead of duplicating it.
    pub fn grant(
        &mut self,
        scope: &GrantScope,
        action: &BrokerAction,
    ) -> Result<Grant, BrokerError> {
        let (_, action_json) = canonical_grant_action(action)?;
        let row = self
            .db
            .grant_once(scope.as_str(), &action_json)
            .map_err(storage_error)?;
        grant_from_row(row)
    }

    /// Lists active and revoked grants, optionally restricted to one scope.
    pub fn list_grants(&self, scope: Option<&GrantScope>) -> Result<Vec<Grant>, BrokerError> {
        let rows = self
            .db
            .list_grants(scope.map(GrantScope::as_str))
            .map_err(storage_error)?;
        rows.into_iter().map(grant_from_row).collect()
    }

    /// Exactly checks for an active grant matching the normalized action.
    pub fn is_granted(
        &self,
        scope: &GrantScope,
        action: &BrokerAction,
    ) -> Result<bool, BrokerError> {
        let (_, action_json) = canonical_grant_action(action)?;
        let row = self
            .db
            .active_grant(scope.as_str(), &action_json)
            .map_err(storage_error)?;
        Ok(row.is_some())
    }

    /// Revokes an active grant while keeping its row listed for history.
    pub fn revoke_grant(&mut self, id: i64, reason: &str) -> Result<Grant, BrokerError> {
        validate_revoke_reason(reason)?;
        let existing = self
            .db
            .grant_by_id(id)
            .map_err(storage_error)?
            .ok_or(BrokerError::GrantNotFound { id })?;
        if existing.revoked_at.is_some() {
            return Err(BrokerError::AlreadyRevoked { id });
        }
        let row = self
            .db
            .revoke_grant(id, reason)
            .map_err(storage_error)?
            .ok_or(BrokerError::AlreadyRevoked { id })?;
        grant_from_row(row)
    }

    /// Creates a pending approval request that shows the full root command.
    pub fn request_root_approval(
        &mut self,
        action: &BrokerAction,
    ) -> Result<RootApproval, BrokerError> {
        let (action_json, command_display) = root_action_details(action)?;
        let row = self
            .db
            .create_approval(&action_json, &command_display)
            .map_err(storage_error)?;
        approval_from_row(row)
    }

    /// Approves only when the caller echoes the exact command display shown.
    pub fn approve_root_approval(
        &mut self,
        id: i64,
        shown_command: &str,
    ) -> Result<RootApproval, BrokerError> {
        let current = self.root_approval(id)?;
        if current.status != ApprovalStatus::Pending {
            return Err(BrokerError::ApprovalNotPending {
                id,
                status: current.status,
            });
        }
        if current.command_display != shown_command {
            return Err(BrokerError::ApprovalCommandMismatch {
                expected: current.command_display,
                provided: shown_command.to_owned(),
            });
        }
        let row = self
            .db
            .decide_approval(id, ApprovalStatus::Approved.as_str())
            .map_err(storage_error)?
            .ok_or(BrokerError::ApprovalNotPending {
                id,
                status: current.status,
            })?;
        approval_from_row(row)
    }

    /// Denies a pending approval request.
    pub fn deny_root_approval(&mut self, id: i64) -> Result<RootApproval, BrokerError> {
        let current = self.root_approval(id)?;
        if current.status != ApprovalStatus::Pending {
            return Err(BrokerError::ApprovalNotPending {
                id,
                status: current.status,
            });
        }
        let row = self
            .db
            .decide_approval(id, ApprovalStatus::Denied.as_str())
            .map_err(storage_error)?
            .ok_or(BrokerError::ApprovalNotPending {
                id,
                status: current.status,
            })?;
        approval_from_row(row)
    }

    /// Reads one approval row, including its consumed state.
    pub fn root_approval(&self, id: i64) -> Result<RootApproval, BrokerError> {
        let row = self
            .db
            .approval_by_id(id)
            .map_err(storage_error)?
            .ok_or(BrokerError::ApprovalNotFound { id })?;
        approval_from_row(row)
    }

    /// Consumes one approved row matching this exact root command. Every
    /// invocation needs its own approved request; a grant can never authorize
    /// a root command.
    pub fn authorize_root_once(
        &mut self,
        action: &BrokerAction,
    ) -> Result<RootAuthorization, BrokerError> {
        let (action_json, command_display) = root_action_details(action)?;
        let consumed = self
            .db
            .consume_approved_action(&action_json)
            .map_err(storage_error)?;
        let Some(row) = consumed else {
            return Err(BrokerError::ApprovalRequired { command_display });
        };
        let approval = approval_from_row(row)?;
        if approval.status != ApprovalStatus::Approved || approval.consumed_at.is_none() {
            return Err(corrupt_stored("consumed approval is not in consumed state"));
        }
        if approval.command_display != command_display {
            return Err(corrupt_stored(
                "approval display does not match invoked root command",
            ));
        }
        Ok(RootAuthorization {
            approval_id: approval.id,
            action: approval.action,
            command_display: approval.command_display,
        })
    }
}

fn validate_revoke_reason(reason: &str) -> Result<(), BrokerError> {
    if reason.trim().is_empty() {
        return Err(BrokerError::InvalidRevokeReason {
            reason: "revocation reason is empty".to_owned(),
        });
    }
    if reason.len() > MAX_REVOKE_REASON_LEN {
        return Err(BrokerError::InvalidRevokeReason {
            reason: "revocation reason is too long".to_owned(),
        });
    }
    if reason.chars().any(char::is_control) {
        return Err(BrokerError::InvalidRevokeReason {
            reason: "revocation reason contains control characters".to_owned(),
        });
    }
    Ok(())
}

fn storage_error(error: MemoryError) -> BrokerError {
    BrokerError::Storage {
        detail: error.to_string(),
    }
}

fn corrupt_stored(reason: impl Into<String>) -> BrokerError {
    BrokerError::CorruptStoredAction {
        reason: reason.into(),
    }
}

fn encode_action(action: &BrokerAction) -> Result<String, BrokerError> {
    serde_json::to_string(action).map_err(|error| BrokerError::Storage {
        detail: format!("could not encode typed broker action: {error}"),
    })
}

fn canonical_grant_action(action: &BrokerAction) -> Result<(BrokerAction, String), BrokerError> {
    Broker::prepare(action)?;
    let canonical = match action {
        BrokerAction::InstallPackage { package } => BrokerAction::InstallPackage {
            package: package.clone(),
        },
        BrokerAction::EnableService { service } => BrokerAction::EnableService {
            service: normalize_service(service)?,
        },
        BrokerAction::AllowNetworkToHost { host, port } => {
            let host = normalize_host(host)?;
            validate_port(*port)?;
            BrokerAction::AllowNetworkToHost { host, port: *port }
        }
        BrokerAction::AddFolder { path } => {
            let canonical = resolve_folder(path)?;
            let path = canonical
                .to_str()
                .ok_or_else(|| BrokerError::InvalidFolder {
                    reason: "canonical folder path is not valid UTF-8".to_owned(),
                })?
                .to_owned();
            BrokerAction::AddFolder { path }
        }
        BrokerAction::RunAsRoot { .. } => {
            return Err(BrokerError::GrantNotAllowed {
                kind: action.kind(),
            })
        }
        BrokerAction::LaunchExternalAgent {
            program,
            args,
            workspace,
        } => BrokerAction::LaunchExternalAgent {
            program: std::fs::canonicalize(program)
                .map_err(|error| {
                    invalid_scope(format!("agent path could not be resolved: {error}"))
                })?
                .to_string_lossy()
                .into_owned(),
            args: args.clone(),
            workspace: std::fs::canonicalize(workspace)
                .map_err(|error| {
                    invalid_scope(format!("workspace could not be resolved: {error}"))
                })?
                .to_string_lossy()
                .into_owned(),
        },
        BrokerAction::ApplySelfUpdate { .. } => {
            return Err(BrokerError::GrantNotAllowed {
                kind: action.kind(),
            })
        }
    };
    let encoded = encode_action(&canonical)?;
    Ok((canonical, encoded))
}

fn root_action_details(action: &BrokerAction) -> Result<(String, String), BrokerError> {
    if !matches!(
        action.kind(),
        BrokerActionKind::RunAsRoot | BrokerActionKind::ApplySelfUpdate
    ) {
        return Err(BrokerError::NotRootAction {
            kind: action.kind(),
        });
    }
    let prepared = Broker::prepare(action)?;
    let command_display = prepared
        .command_display()
        .ok_or_else(|| corrupt_stored("root action did not produce command display"))?;
    let encoded = encode_action(action)?;
    Ok((encoded, command_display))
}

fn grant_from_row(row: GrantRow) -> Result<Grant, BrokerError> {
    let action: BrokerAction = serde_json::from_str(&row.action)
        .map_err(|error| corrupt_stored(format!("grant action JSON is invalid: {error}")))?;
    let (canonical, canonical_json) = canonical_grant_action(&action)
        .map_err(|error| corrupt_stored(format!("stored grant action is invalid: {error}")))?;
    if canonical != action || canonical_json != row.action {
        return Err(corrupt_stored(
            "stored grant action is not in canonical form",
        ));
    }
    let scope = GrantScope::new(&row.scope)
        .map_err(|error| corrupt_stored(format!("stored grant scope is invalid: {error}")))?;
    Ok(Grant {
        id: row.id,
        scope,
        action,
        granted_at: row.granted_at,
        revoked_at: row.revoked_at,
        revoked_reason: row.revoked_reason,
    })
}

fn approval_from_row(row: ApprovalRow) -> Result<RootApproval, BrokerError> {
    let action: BrokerAction = serde_json::from_str(&row.action)
        .map_err(|error| corrupt_stored(format!("approval action JSON is invalid: {error}")))?;
    let (action_json, command_display) = root_action_details(&action)
        .map_err(|error| corrupt_stored(format!("stored approval action is invalid: {error}")))?;
    if action_json != row.action {
        return Err(corrupt_stored(
            "stored approval action is not in canonical form",
        ));
    }
    let note = row
        .note
        .as_deref()
        .ok_or_else(|| corrupt_stored("approval is missing its full command display"))?;
    if note != command_display {
        return Err(corrupt_stored(
            "approval display does not match its root command",
        ));
    }
    let status = ApprovalStatus::parse(&row.status)
        .ok_or_else(|| corrupt_stored(format!("unknown approval status {:?}", row.status)))?;
    Ok(RootApproval {
        id: row.id,
        action,
        command_display,
        status,
        requested_at: row.requested_at,
        decided_at: row.decided_at,
        consumed_at: row.consumed_at,
    })
}
