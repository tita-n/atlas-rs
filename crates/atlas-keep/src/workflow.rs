use thiserror::Error;

use crate::{
    ActionBinding, ApprovalChallenge, ApprovalSummary, AuditError, AuditLog, AuditOutcome,
    AuditRecord, AuditRoute, KnownSecrets, OperationError, OperationRecord, OperationState,
    OperationStore,
};

#[derive(Debug, Error)]
pub enum WorkflowError {
    #[error(transparent)]
    Operation(#[from] OperationError),
    #[error(transparent)]
    Audit(#[from] AuditError),
    #[error("operation state cannot be completed from its current state")]
    InvalidCompletion,
}

fn append_audit(
    audit: &mut AuditLog,
    known: &KnownSecrets,
    reference_id: &str,
    binding: &ActionBinding,
    route: AuditRoute,
    outcome: AuditOutcome,
) -> Result<(), WorkflowError> {
    let record = AuditRecord::new(
        reference_id,
        binding.action.as_str(),
        binding.task.clone(),
        binding.item.clone(),
        binding.origin.clone(),
        route,
        outcome,
    )?;
    audit.append_checked(&record, known)?;
    Ok(())
}

fn ensure_binding_value_free(
    known: &KnownSecrets,
    reference_id: &str,
    binding: &ActionBinding,
    route: AuditRoute,
    outcome: AuditOutcome,
) -> Result<(), WorkflowError> {
    let record = AuditRecord::new(
        reference_id,
        binding.action.as_str(),
        binding.task.clone(),
        binding.item.clone(),
        binding.origin.clone(),
        route,
        outcome,
    )?;
    record.validate_against(known)?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn append_raw_audit(
    audit: &mut AuditLog,
    known: &KnownSecrets,
    reference_id: &str,
    action: &str,
    task: &str,
    item: &str,
    origin: Option<crate::Origin>,
    route: AuditRoute,
    outcome: AuditOutcome,
) -> Result<(), WorkflowError> {
    let record = AuditRecord::new(reference_id, action, task, item, origin, route, outcome)?;
    audit.append_checked(&record, known)?;
    Ok(())
}

/// Requests owner approval for an exact action binding and records the
/// pending request in the value-free audit log.
pub fn request_approval(
    operations: &mut OperationStore,
    audit: &mut AuditLog,
    known: &KnownSecrets,
    binding: ActionBinding,
    display: impl Into<String>,
    now: u64,
) -> Result<ApprovalSummary, WorkflowError> {
    let display = display.into();
    ensure_binding_value_free(
        known,
        "pending-approval",
        &binding,
        AuditRoute::ModelRequest,
        AuditOutcome::PendingApproval,
    )?;
    if known.contains(&display) {
        return Err(AuditError::InvalidField.into());
    }
    let summary = operations.request_approval(binding.clone(), display, now)?;
    append_audit(
        audit,
        known,
        &summary.id,
        &binding,
        AuditRoute::ModelRequest,
        AuditOutcome::PendingApproval,
    )?;
    Ok(summary)
}

/// Issues a fresh local-owner code for a pending approval. The audit entry
/// contains only the approval reference, never the code itself.
pub fn issue_approval_code(
    operations: &mut OperationStore,
    audit: &mut AuditLog,
    known: &KnownSecrets,
    approval_id: &str,
    now: u64,
) -> Result<ApprovalChallenge, WorkflowError> {
    let existing = operations.load_approval(approval_id)?;
    ensure_binding_value_free(
        known,
        &existing.id,
        &existing.binding,
        AuditRoute::OwnerCode,
        AuditOutcome::CodeIssued,
    )?;
    let challenge = operations.issue_approval_code(approval_id, now)?;
    append_audit(
        audit,
        known,
        &challenge.approval_id,
        &challenge.binding,
        AuditRoute::OwnerCode,
        AuditOutcome::CodeIssued,
    )?;
    Ok(challenge)
}

/// Decides a pending approval only with the exact binding and fresh code.
/// Failed decisions are audited as blocked using the stored binding so an
/// attacker-supplied binding is never copied into the log.
#[allow(clippy::too_many_arguments)]
pub fn decide_approval(
    operations: &mut OperationStore,
    audit: &mut AuditLog,
    known: &KnownSecrets,
    approval_id: &str,
    binding: &ActionBinding,
    code: &str,
    approve: bool,
    now: u64,
) -> Result<ApprovalSummary, WorkflowError> {
    let stored = operations.load_approval(approval_id);
    if let Ok(record) = &stored {
        ensure_binding_value_free(
            known,
            &record.id,
            &record.binding,
            AuditRoute::OwnerCode,
            if approve {
                AuditOutcome::Approved
            } else {
                AuditOutcome::Denied
            },
        )?;
    }
    let result = operations.decide_approval(approval_id, binding, code, approve, now);
    match result {
        Ok(summary) => {
            append_audit(
                audit,
                known,
                &summary.id,
                &summary.binding,
                AuditRoute::OwnerCode,
                if approve {
                    AuditOutcome::Approved
                } else {
                    AuditOutcome::Denied
                },
            )?;
            Ok(summary)
        }
        Err(error) => {
            if let Ok(record) = stored {
                let _ = append_audit(
                    audit,
                    known,
                    &record.id,
                    &record.binding,
                    AuditRoute::OwnerCode,
                    AuditOutcome::Blocked,
                );
            }
            Err(error.into())
        }
    }
}

/// Consumes an exact approved binding and durably claims the operation id
/// before any browser or secret is touched. Consumption happens first so a
/// crash between the two writes can only lose the approval, never leave a
/// reusable approved binding.
pub fn begin_operation(
    operations: &mut OperationStore,
    audit: &mut AuditLog,
    known: &KnownSecrets,
    operation_id: &str,
    approval_id: &str,
    binding: ActionBinding,
    now: u64,
) -> Result<OperationRecord, WorkflowError> {
    ensure_binding_value_free(
        known,
        operation_id,
        &binding,
        AuditRoute::OwnerCode,
        AuditOutcome::Running,
    )?;
    if operations.operation_exists(operation_id)? {
        return Err(OperationError::AlreadyClaimed.into());
    }
    let approval = operations.consume_approval(approval_id, &binding, operation_id, now)?;
    match operations.claim_operation(operation_id, binding.clone(), now) {
        Ok(record) => {
            append_audit(
                audit,
                known,
                operation_id,
                &approval.binding,
                AuditRoute::OwnerCode,
                AuditOutcome::Running,
            )?;
            Ok(record)
        }
        Err(error) => {
            let _ = append_raw_audit(
                audit,
                known,
                operation_id,
                binding.action.as_str(),
                &binding.task,
                &binding.item,
                binding.origin.clone(),
                AuditRoute::OwnerCode,
                AuditOutcome::Blocked,
            );
            Err(error.into())
        }
    }
}

/// Records a blocked sensitive action (for example a code rule that requires
/// approval when none was supplied).
pub fn record_blocked(
    audit: &mut AuditLog,
    known: &KnownSecrets,
    reference_id: &str,
    binding: &ActionBinding,
    route: AuditRoute,
) -> Result<(), WorkflowError> {
    append_audit(
        audit,
        known,
        reference_id,
        binding,
        route,
        AuditOutcome::Blocked,
    )?;
    Ok(())
}

/// Persists the terminal one-use state (`submitted`, `not_entered`, or
/// `uncertain`) and appends the corresponding value-free audit entry.
pub fn finish_operation(
    operations: &mut OperationStore,
    audit: &mut AuditLog,
    known: &KnownSecrets,
    operation_id: &str,
    next: OperationState,
    now: u64,
) -> Result<OperationRecord, WorkflowError> {
    let existing = operations.load_operation(operation_id)?;
    ensure_binding_value_free(
        known,
        operation_id,
        &existing.binding,
        AuditRoute::OwnerCode,
        next.audit_outcome(),
    )?;
    let record = match next {
        OperationState::Submitted => operations.mark_submitted(operation_id, now)?,
        OperationState::NotEntered => operations.mark_not_entered(operation_id, now)?,
        OperationState::Uncertain => operations.mark_uncertain(operation_id, now)?,
        OperationState::Running => return Err(WorkflowError::InvalidCompletion),
    };
    append_audit(
        audit,
        known,
        operation_id,
        &record.binding,
        AuditRoute::OwnerCode,
        next.audit_outcome(),
    )?;
    Ok(record)
}

/// Audits a crash-recovered running operation converted to uncertain.
pub fn record_recovered_uncertain(
    audit: &mut AuditLog,
    known: &KnownSecrets,
    record: &OperationRecord,
) -> Result<(), WorkflowError> {
    append_audit(
        audit,
        known,
        &record.id,
        &record.binding,
        AuditRoute::SystemRecovery,
        AuditOutcome::Uncertain,
    )?;
    Ok(())
}
