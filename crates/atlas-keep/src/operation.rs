use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use ring::digest;
use ring::rand::SecureRandom;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::Zeroizing;

use nix::unistd::geteuid;

use crate::{AuditOutcome, Origin};

const OPS_DIR: &str = "ops";
const APPROVALS_DIR: &str = "approvals";
const MAX_RECORD_BYTES: u64 = 64 * 1024;
const MAX_ID_BYTES: usize = 64;
const MAX_FIELD_BYTES: usize = 512;

#[derive(Debug, Error)]
pub enum OperationError {
    #[error("operation store I/O failed: {0}")]
    Io(#[from] io::Error),
    #[error("operation store directory or file is not private")]
    UnsafePath,
    #[error("operation or approval identifier is invalid")]
    InvalidId,
    #[error("operation or approval field is invalid")]
    InvalidField,
    #[error("operation record is malformed")]
    MalformedRecord,
    #[error("operation identifier was already claimed")]
    AlreadyClaimed,
    #[error("operation was not found")]
    NotFound,
    #[error("operation state transition is not allowed")]
    InvalidTransition,
    #[error("approval was not found")]
    ApprovalNotFound,
    #[error("approval is not pending")]
    ApprovalNotPending,
    #[error("approval binding does not match the exact request")]
    BindingMismatch,
    #[error("approval code is invalid")]
    InvalidApprovalCode,
    #[error("approval has not been granted")]
    NotApproved,
    #[error("approval was already used")]
    ApprovalConsumed,
}

/// Closed set of model-requestable secret actions. There is deliberately no
/// reveal/get-secret variant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecretAction {
    OpenSession,
    FillLogin,
    FillOtp,
    FillCard,
    SshSign,
    RunWithSecret,
    Payment,
    SensitiveClick,
}

impl SecretAction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::OpenSession => "open_session",
            Self::FillLogin => "fill_login",
            Self::FillOtp => "fill_otp",
            Self::FillCard => "fill_card",
            Self::SshSign => "ssh_sign",
            Self::RunWithSecret => "run_with_secret",
            Self::Payment => "payment",
            Self::SensitiveClick => "sensitive_click",
        }
    }

    pub fn requires_origin(self) -> bool {
        matches!(
            self,
            Self::OpenSession
                | Self::FillLogin
                | Self::FillOtp
                | Self::FillCard
                | Self::Payment
                | Self::SensitiveClick
        )
    }
}

/// Exact approval binding. Every field is rechecked verbatim when an approval
/// is decided and again when it is consumed by one operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionBinding {
    pub action: SecretAction,
    pub task: String,
    pub origin: Option<Origin>,
    pub item: String,
}

impl ActionBinding {
    pub fn new(
        action: SecretAction,
        task: impl Into<String>,
        origin: Option<Origin>,
        item: impl Into<String>,
    ) -> Result<Self, OperationError> {
        let binding = Self {
            action,
            task: task.into(),
            origin,
            item: item.into(),
        };
        binding.validate()?;
        Ok(binding)
    }

    pub fn validate(&self) -> Result<(), OperationError> {
        validate_field(&self.task)?;
        validate_field(&self.item)?;
        if self.action.requires_origin() && self.origin.is_none() {
            return Err(OperationError::InvalidField);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OperationState {
    Running,
    Submitted,
    Uncertain,
    NotEntered,
}

impl OperationState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Running => "running",
            Self::Submitted => "submitted",
            Self::Uncertain => "uncertain",
            Self::NotEntered => "not_entered",
        }
    }

    pub fn audit_outcome(self) -> AuditOutcome {
        match self {
            Self::Running => AuditOutcome::Running,
            Self::Submitted => AuditOutcome::Submitted,
            Self::Uncertain => AuditOutcome::Uncertain,
            Self::NotEntered => AuditOutcome::NotEntered,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperationRecord {
    pub id: String,
    pub binding: ActionBinding,
    pub state: OperationState,
    pub created_at: u64,
    pub updated_at: u64,
}

impl OperationRecord {
    fn validate(&self) -> Result<(), OperationError> {
        validate_id(&self.id)?;
        self.binding.validate()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalStatus {
    Pending,
    Approved,
    Denied,
    Consumed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalRecord {
    pub id: String,
    pub binding: ActionBinding,
    pub display: String,
    pub status: ApprovalStatus,
    code_hash_hex: Option<String>,
    pub created_at: u64,
    pub decided_at: Option<u64>,
    pub consumed_at: Option<u64>,
    pub consumed_by: Option<String>,
}

impl ApprovalRecord {
    fn validate(&self) -> Result<(), OperationError> {
        validate_id(&self.id)?;
        self.binding.validate()?;
        validate_field(&self.display)?;
        if let Some(consumed_by) = &self.consumed_by {
            validate_id(consumed_by)?;
        }
        Ok(())
    }
}

/// Public description shown to the owner before issuing an approval code.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalSummary {
    pub id: String,
    pub binding: ActionBinding,
    pub display: String,
    pub status: ApprovalStatus,
}

impl From<&ApprovalRecord> for ApprovalSummary {
    fn from(record: &ApprovalRecord) -> Self {
        Self {
            id: record.id.clone(),
            binding: record.binding.clone(),
            display: record.display.clone(),
            status: record.status,
        }
    }
}

/// Owner-only approval challenge. The one-time code is returned to the local
/// owner surface and is stored only as a digest.
#[derive(Clone, PartialEq, Eq)]
pub struct ApprovalChallenge {
    pub approval_id: String,
    pub binding: ActionBinding,
    pub display: String,
    pub code: Zeroizing<String>,
}

impl std::fmt::Debug for ApprovalChallenge {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ApprovalChallenge")
            .field("approval_id", &self.approval_id)
            .field("binding", &self.binding)
            .field("display", &self.display)
            .field("code", &"[REDACTED]")
            .finish()
    }
}

#[derive(Debug, Default)]
pub struct RecoveredOperations {
    pub records: Vec<OperationRecord>,
}

/// Durable file-backed operation and approval records. Every write is atomic
/// and fsynced before the caller is allowed to touch a browser or secret.
pub struct OperationStore {
    root: PathBuf,
    ops: PathBuf,
    approvals: PathBuf,
}

impl OperationStore {
    pub fn open(root: impl AsRef<Path>) -> Result<(Self, RecoveredOperations), OperationError> {
        let root = root.as_ref().to_path_buf();
        ensure_private_dir(&root)?;
        let ops = root.join(OPS_DIR);
        let approvals = root.join(APPROVALS_DIR);
        ensure_private_dir(&ops)?;
        ensure_private_dir(&approvals)?;

        let mut recovered = RecoveredOperations::default();
        for path in list_json_files(&ops)? {
            let mut record: OperationRecord = read_record(&path)?;
            record
                .validate()
                .map_err(|_| OperationError::MalformedRecord)?;
            if state_file_id(&path)? != record.id {
                return Err(OperationError::MalformedRecord);
            }
            if record.state == OperationState::Running {
                record.state = OperationState::Uncertain;
                record.updated_at = current_unix_secs()?;
                write_record(&ops, &record.id, &record)?;
                recovered.records.push(record);
            }
        }
        for path in list_json_files(&approvals)? {
            let record: ApprovalRecord = read_record(&path)?;
            record
                .validate()
                .map_err(|_| OperationError::MalformedRecord)?;
            if state_file_id(&path)? != record.id {
                return Err(OperationError::MalformedRecord);
            }
        }
        Ok((
            Self {
                root,
                ops,
                approvals,
            },
            recovered,
        ))
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn claim_operation(
        &mut self,
        operation_id: &str,
        binding: ActionBinding,
        now: u64,
    ) -> Result<OperationRecord, OperationError> {
        validate_id(operation_id)?;
        binding.validate()?;
        let path = self.op_path(operation_id)?;
        if path.exists() {
            return Err(OperationError::AlreadyClaimed);
        }
        let record = OperationRecord {
            id: operation_id.to_owned(),
            binding,
            state: OperationState::Running,
            created_at: now,
            updated_at: now,
        };
        record.validate()?;
        write_record(&self.ops, &record.id, &record)?;
        Ok(record)
    }

    pub fn load_operation(&self, operation_id: &str) -> Result<OperationRecord, OperationError> {
        validate_id(operation_id)?;
        let path = self.op_path(operation_id)?;
        let record: OperationRecord = match read_record(&path) {
            Ok(record) => record,
            Err(OperationError::Io(error)) if error.kind() == io::ErrorKind::NotFound => {
                return Err(OperationError::NotFound);
            }
            Err(error) => return Err(error),
        };
        record.validate()?;
        Ok(record)
    }

    pub fn operation_exists(&self, operation_id: &str) -> Result<bool, OperationError> {
        match self.load_operation(operation_id) {
            Ok(_) => Ok(true),
            Err(OperationError::NotFound) => Ok(false),
            Err(error) => Err(error),
        }
    }

    pub fn list_operations(&self) -> Result<Vec<OperationRecord>, OperationError> {
        let mut records = Vec::new();
        for path in list_json_files(&self.ops)? {
            let record: OperationRecord = read_record(&path)?;
            record.validate()?;
            records.push(record);
        }
        records.sort_by(|left, right| {
            left.created_at
                .cmp(&right.created_at)
                .then(left.id.cmp(&right.id))
        });
        Ok(records)
    }

    pub fn mark_submitted(
        &mut self,
        operation_id: &str,
        now: u64,
    ) -> Result<OperationRecord, OperationError> {
        self.transition(operation_id, OperationState::Submitted, now)
    }

    pub fn mark_not_entered(
        &mut self,
        operation_id: &str,
        now: u64,
    ) -> Result<OperationRecord, OperationError> {
        self.transition(operation_id, OperationState::NotEntered, now)
    }

    pub fn mark_uncertain(
        &mut self,
        operation_id: &str,
        now: u64,
    ) -> Result<OperationRecord, OperationError> {
        self.transition(operation_id, OperationState::Uncertain, now)
    }

    fn transition(
        &mut self,
        operation_id: &str,
        next: OperationState,
        now: u64,
    ) -> Result<OperationRecord, OperationError> {
        let mut record = self.load_operation(operation_id)?;
        let allowed = matches!(
            (record.state, next),
            (
                OperationState::Running,
                OperationState::Submitted | OperationState::NotEntered | OperationState::Uncertain
            ) | (OperationState::Submitted, OperationState::Uncertain)
        );
        if !allowed {
            return Err(OperationError::InvalidTransition);
        }
        record.state = next;
        record.updated_at = now;
        write_record(&self.ops, &record.id, &record)?;
        Ok(record)
    }

    pub fn request_approval(
        &mut self,
        binding: ActionBinding,
        display: impl Into<String>,
        now: u64,
    ) -> Result<ApprovalSummary, OperationError> {
        binding.validate()?;
        let display = display.into();
        validate_field(&display)?;
        let id = random_id("apr")?;
        let record = ApprovalRecord {
            id: id.clone(),
            binding,
            display,
            status: ApprovalStatus::Pending,
            code_hash_hex: None,
            created_at: now,
            decided_at: None,
            consumed_at: None,
            consumed_by: None,
        };
        record.validate()?;
        write_record(&self.approvals, &record.id, &record)?;
        Ok(ApprovalSummary::from(&record))
    }

    pub fn load_approval(&self, approval_id: &str) -> Result<ApprovalRecord, OperationError> {
        validate_id(approval_id)?;
        let path = self.approval_path(approval_id)?;
        let record: ApprovalRecord = match read_record(&path) {
            Ok(record) => record,
            Err(OperationError::Io(error)) if error.kind() == io::ErrorKind::NotFound => {
                return Err(OperationError::ApprovalNotFound);
            }
            Err(error) => return Err(error),
        };
        record.validate()?;
        Ok(record)
    }

    pub fn pending_approvals(&self) -> Result<Vec<ApprovalSummary>, OperationError> {
        let mut approvals = Vec::new();
        for path in list_json_files(&self.approvals)? {
            let record: ApprovalRecord = read_record(&path)?;
            record.validate()?;
            if record.status == ApprovalStatus::Pending {
                approvals.push(ApprovalSummary::from(&record));
            }
        }
        approvals.sort_by(|left, right| left.id.cmp(&right.id));
        Ok(approvals)
    }

    pub fn list_approvals(&self) -> Result<Vec<ApprovalRecord>, OperationError> {
        let mut approvals = Vec::new();
        for path in list_json_files(&self.approvals)? {
            let record: ApprovalRecord = read_record(&path)?;
            record.validate()?;
            approvals.push(record);
        }
        approvals.sort_by(|left, right| left.id.cmp(&right.id));
        Ok(approvals)
    }

    /// Issues a fresh confirmation code for a pending approval. Only the
    /// hexadecimal SHA-256 digest is persisted; the code is returned in a
    /// zeroizing owner-only value.
    pub fn issue_approval_code(
        &mut self,
        approval_id: &str,
        now: u64,
    ) -> Result<ApprovalChallenge, OperationError> {
        let mut record = self.load_approval(approval_id)?;
        if record.status != ApprovalStatus::Pending {
            return Err(OperationError::ApprovalNotPending);
        }
        let random = ring::rand::SystemRandom::new();
        let value = loop {
            let mut bytes = [0_u8; 4];
            random
                .fill(&mut bytes)
                .map_err(|_| OperationError::Io(io::Error::other("secure random unavailable")))?;
            let sample = u32::from_be_bytes(bytes);
            // Reject the biased tail above the largest multiple of 1,000,000.
            if sample < 4_294_000_000 {
                break sample % 1_000_000;
            }
        };
        let code = Zeroizing::new(format!("{value:06}"));
        let hash = digest::digest(&digest::SHA256, code.as_bytes());
        let hash_hex = hash
            .as_ref()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        record.code_hash_hex = Some(hash_hex);
        record.decided_at = None;
        let display = record.display.clone();
        let binding = record.binding.clone();
        write_record(&self.approvals, &record.id, &record)?;
        let _ = now;
        Ok(ApprovalChallenge {
            approval_id: record.id.clone(),
            binding,
            display,
            code,
        })
    }

    /// Decides a pending approval only when the caller supplies the exact
    /// binding and the current one-time code. A mismatch writes nothing.
    pub fn decide_approval(
        &mut self,
        approval_id: &str,
        binding: &ActionBinding,
        code: &str,
        approve: bool,
        now: u64,
    ) -> Result<ApprovalSummary, OperationError> {
        let mut record = self.load_approval(approval_id)?;
        if record.status != ApprovalStatus::Pending {
            return Err(OperationError::ApprovalNotPending);
        }
        if &record.binding != binding {
            return Err(OperationError::BindingMismatch);
        }
        validate_approval_code(code)?;
        let stored = record
            .code_hash_hex
            .as_deref()
            .ok_or(OperationError::InvalidApprovalCode)?;
        let candidate = digest::digest(&digest::SHA256, code.as_bytes());
        let candidate_hex = candidate
            .as_ref()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        if !constant_time_eq(stored.as_bytes(), candidate_hex.as_bytes()) {
            return Err(OperationError::InvalidApprovalCode);
        }
        record.status = if approve {
            ApprovalStatus::Approved
        } else {
            ApprovalStatus::Denied
        };
        record.decided_at = Some(now);
        record.code_hash_hex = None;
        write_record(&self.approvals, &record.id, &record)?;
        Ok(ApprovalSummary::from(&record))
    }

    /// Consumes an approved binding for exactly one operation identifier.
    /// Repeated use, changed fields and changed task/origin/item fail closed.
    pub fn consume_approval(
        &mut self,
        approval_id: &str,
        binding: &ActionBinding,
        operation_id: &str,
        now: u64,
    ) -> Result<ApprovalSummary, OperationError> {
        let mut record = self.load_approval(approval_id)?;
        match record.status {
            ApprovalStatus::Consumed => return Err(OperationError::ApprovalConsumed),
            ApprovalStatus::Approved => {}
            ApprovalStatus::Pending | ApprovalStatus::Denied => {
                return Err(OperationError::NotApproved);
            }
        }
        if &record.binding != binding {
            return Err(OperationError::BindingMismatch);
        }
        validate_id(operation_id)?;
        record.status = ApprovalStatus::Consumed;
        record.consumed_at = Some(now);
        record.consumed_by = Some(operation_id.to_owned());
        write_record(&self.approvals, &record.id, &record)?;
        Ok(ApprovalSummary::from(&record))
    }

    fn op_path(&self, id: &str) -> Result<PathBuf, OperationError> {
        validate_id(id)?;
        Ok(self.ops.join(format!("{id}.json")))
    }

    fn approval_path(&self, id: &str) -> Result<PathBuf, OperationError> {
        validate_id(id)?;
        Ok(self.approvals.join(format!("{id}.json")))
    }
}

/// Code-enforced sensitive-action policy. Autonomy level can never waive a
/// sensitive control. A model/heuristic caution flag can only add approval,
/// never remove a code rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AgentAutonomy {
    ConfirmAll,
    Scoped,
    Unattended,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SensitiveControl {
    Pay,
    Send,
    Delete,
    ChangePassword,
    EmailOr2fa,
}

impl SensitiveControl {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pay => "pay",
            Self::Send => "send",
            Self::Delete => "delete",
            Self::ChangePassword => "change_password",
            Self::EmailOr2fa => "email_or_2fa",
        }
    }

    /// Classifies a browser control from DOM facts supplied by the browser
    /// layer. It never trusts a model-authored label alone.
    pub fn classify_click(tag: &str, input_type: &str, text: &str, name: &str) -> Option<Self> {
        let tag = tag.to_ascii_lowercase();
        let input_type = input_type.to_ascii_lowercase();
        let haystack = format!(
            "{} {} {}",
            text.to_ascii_lowercase(),
            name.to_ascii_lowercase(),
            tag
        );
        let words: Vec<&str> = haystack
            .split(|character: char| !character.is_ascii_alphanumeric())
            .filter(|word| !word.is_empty())
            .collect();
        let has_phrase =
            |phrase: &[&str]| words.windows(phrase.len()).any(|window| window == phrase);
        let is_payment = words.iter().any(|word| {
            matches!(
                *word,
                "pay" | "payment" | "checkout" | "purchase" | "buy" | "order" | "subscribe"
            )
        }) || has_phrase(&["place", "order"])
            || has_phrase(&["complete", "purchase"])
            || has_phrase(&["confirm", "payment"]);
        if tag == "input" && input_type == "submit" && words.contains(&"pay") {
            return Some(Self::Pay);
        }
        if is_payment {
            return Some(Self::Pay);
        }
        let mentions_password = words.contains(&"password");
        if mentions_password
            && words.iter().any(|word| {
                matches!(
                    *word,
                    "change" | "reset" | "new" | "update" | "set" | "forgot" | "create"
                )
            })
        {
            return Some(Self::ChangePassword);
        }
        if has_phrase(&["email", "code"])
            || has_phrase(&["verification", "code"])
            || has_phrase(&["one", "time", "code"])
            || has_phrase(&["two", "factor"])
            || has_phrase(&["send", "code"])
            || has_phrase(&["resend", "code"])
            || words
                .iter()
                .any(|word| matches!(*word, "otp" | "2fa" | "mfa" | "verification"))
        {
            return Some(Self::EmailOr2fa);
        }
        let is_send = words.iter().any(|word| {
            matches!(
                *word,
                "send" | "post" | "publish" | "reply" | "submit" | "share" | "message"
            )
        }) || has_phrase(&["send", "message"]);
        if is_send {
            return Some(Self::Send);
        }
        if words.iter().any(|word| {
            matches!(
                *word,
                "delete" | "remove" | "destroy" | "erase" | "wipe" | "trash"
            )
        }) {
            return Some(Self::Delete);
        }
        None
    }

    /// Sensitive controls always require fresh human approval at every
    /// autonomy level; model caution can only add approval to ordinary
    /// actions.
    pub fn fresh_approval_required(
        control: Option<Self>,
        _autonomy: AgentAutonomy,
        model_caution: bool,
    ) -> bool {
        control.is_some() || model_caution
    }
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut difference = 0_u8;
    for (left, right) in left.iter().zip(right) {
        difference |= left ^ right;
    }
    difference == 0
}

/// Code-enforced approval policy. Every secret action operates on a secret
/// and therefore needs an exact one-use owner approval. Sensitive browser
/// controls always need fresh approval at every autonomy level, and a model
/// caution flag can only add approval to ordinary actions. Autonomy never
/// lowers this floor.
pub fn approval_required(
    action: Option<SecretAction>,
    control: Option<SensitiveControl>,
    autonomy: AgentAutonomy,
    model_caution: bool,
) -> bool {
    action.is_some()
        || control.is_some_and(|_| true)
        || SensitiveControl::fresh_approval_required(control, autonomy, model_caution)
}

fn validate_approval_code(code: &str) -> Result<(), OperationError> {
    if code.len() == 6 && code.bytes().all(|byte| byte.is_ascii_digit()) {
        Ok(())
    } else {
        Err(OperationError::InvalidApprovalCode)
    }
}

fn current_unix_secs() -> Result<u64, OperationError> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .map_err(|_| OperationError::Io(io::Error::other("system clock before epoch")))
}

fn validate_id(id: &str) -> Result<(), OperationError> {
    if id.is_empty()
        || id.len() > MAX_ID_BYTES
        || !id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
    {
        return Err(OperationError::InvalidId);
    }
    Ok(())
}

fn validate_field(value: &str) -> Result<(), OperationError> {
    if value.is_empty() || value.len() > MAX_FIELD_BYTES || value.chars().any(char::is_control) {
        return Err(OperationError::InvalidField);
    }
    Ok(())
}

fn ensure_private_dir(path: &Path) -> Result<(), OperationError> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => validate_private_dir(&metadata),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            fs::DirBuilder::new().mode(0o700).create(path)?;
            validate_private_dir(&fs::symlink_metadata(path)?)
        }
        Err(error) => Err(OperationError::Io(error)),
    }
}

fn validate_private_dir(metadata: &fs::Metadata) -> Result<(), OperationError> {
    if !metadata.file_type().is_dir()
        || metadata.uid() != geteuid().as_raw()
        || metadata.permissions().mode() & 0o077 != 0
    {
        return Err(OperationError::UnsafePath);
    }
    Ok(())
}

fn validate_private_file(metadata: &fs::Metadata) -> Result<(), OperationError> {
    if !metadata.file_type().is_file()
        || metadata.uid() != geteuid().as_raw()
        || metadata.permissions().mode() & 0o077 != 0
    {
        return Err(OperationError::UnsafePath);
    }
    Ok(())
}

fn list_json_files(directory: &Path) -> Result<Vec<PathBuf>, OperationError> {
    let mut paths = Vec::new();
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            return Err(OperationError::UnsafePath);
        };
        if name.starts_with(".tmp-") {
            fs::remove_file(entry.path())?;
            continue;
        }
        let Some(id) = name.strip_suffix(".json") else {
            return Err(OperationError::UnsafePath);
        };
        validate_id(id).map_err(|_| OperationError::UnsafePath)?;
        let metadata = fs::symlink_metadata(entry.path())?;
        validate_private_file(&metadata)?;
        paths.push(entry.path());
    }
    paths.sort();
    Ok(paths)
}

fn state_file_id(path: &Path) -> Result<String, OperationError> {
    path.file_stem()
        .and_then(|name| name.to_str())
        .map(ToOwned::to_owned)
        .ok_or(OperationError::MalformedRecord)
}

fn read_record<T: for<'de> Deserialize<'de>>(path: &Path) -> Result<T, OperationError> {
    let metadata = fs::symlink_metadata(path)?;
    validate_private_file(&metadata)?;
    if metadata.len() > MAX_RECORD_BYTES {
        return Err(OperationError::MalformedRecord);
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?;
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    file.take(MAX_RECORD_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_RECORD_BYTES {
        return Err(OperationError::MalformedRecord);
    }
    serde_json::from_slice(&bytes).map_err(|_| OperationError::MalformedRecord)
}

fn write_record<T: Serialize>(
    directory: &Path,
    id: &str,
    record: &T,
) -> Result<(), OperationError> {
    validate_id(id)?;
    let bytes = serde_json::to_vec(record).map_err(|_| OperationError::MalformedRecord)?;
    if bytes.len() as u64 > MAX_RECORD_BYTES {
        return Err(OperationError::MalformedRecord);
    }
    let target = directory.join(format!("{id}.json"));
    if let Ok(metadata) = fs::symlink_metadata(&target) {
        validate_private_file(&metadata)?;
    } else if let Err(error) = fs::symlink_metadata(&target) {
        if error.kind() != io::ErrorKind::NotFound {
            return Err(OperationError::Io(error));
        }
    }
    let temporary = directory.join(format!(".tmp-{}", random_suffix()?));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&temporary)?;
    if let Err(error) = file.write_all(&bytes).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = fs::remove_file(&temporary);
        return Err(OperationError::Io(error));
    }
    drop(file);
    if let Err(error) = fs::rename(&temporary, &target) {
        let _ = fs::remove_file(&temporary);
        return Err(OperationError::Io(error));
    }
    File::open(directory)?.sync_all()?;
    Ok(())
}

fn random_id(prefix: &str) -> Result<String, OperationError> {
    validate_id(prefix)?;
    let mut bytes = [0_u8; 12];
    ring::rand::SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| OperationError::Io(io::Error::other("secure random unavailable")))?;
    let suffix = bytes
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    Ok(format!("{prefix}-{suffix}"))
}

fn random_suffix() -> Result<String, OperationError> {
    let mut bytes = [0_u8; 12];
    ring::rand::SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| OperationError::Io(io::Error::other("secure random unavailable")))?;
    Ok(bytes
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>())
}
