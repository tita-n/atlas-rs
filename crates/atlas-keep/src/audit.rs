use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use nix::unistd::geteuid;

use crate::{KnownSecrets, Origin};

const MAX_AUDIT_FIELD_BYTES: usize = 1024;

#[derive(Debug, Error)]
pub enum AuditError {
    #[error("audit log I/O failed: {0}")]
    Io(#[from] io::Error),
    #[error("audit log must be a private UID-owned 0600 regular file")]
    UnsafeFile,
    #[error("audit field is empty, too long or contains control characters")]
    InvalidField,
    #[error("audit origin is invalid")]
    InvalidOrigin,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditRoute {
    ModelRequest,
    CodePolicy,
    OwnerCode,
    SystemRecovery,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditOutcome {
    Requested,
    Listed,
    PendingApproval,
    CodeIssued,
    Approved,
    Denied,
    Running,
    Submitted,
    Uncertain,
    NotEntered,
    Blocked,
    Cancelled,
}

/// Value-free audit record. It contains references and metadata only; the
/// type has no field capable of carrying a secret value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditRecord {
    pub timestamp_secs: u64,
    pub reference_id: String,
    pub action: String,
    pub task: String,
    pub item: String,
    pub origin: Option<Origin>,
    pub route: AuditRoute,
    pub outcome: AuditOutcome,
}

impl AuditRecord {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        reference_id: impl Into<String>,
        action: impl Into<String>,
        task: impl Into<String>,
        item: impl Into<String>,
        origin: Option<Origin>,
        route: AuditRoute,
        outcome: AuditOutcome,
    ) -> Result<Self, AuditError> {
        let record = Self {
            timestamp_secs: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|_| AuditError::Io(io::Error::other("system clock before epoch")))?
                .as_secs(),
            reference_id: reference_id.into(),
            action: action.into(),
            task: task.into(),
            item: item.into(),
            origin,
            route,
            outcome,
        };
        record.validate()?;
        Ok(record)
    }

    /// Rejects a record whose metadata contains a known secret value or a
    /// common encoded/separated form of one.
    pub fn validate_against(&self, known: &KnownSecrets) -> Result<(), AuditError> {
        self.validate()?;
        for field in [&self.reference_id, &self.action, &self.task, &self.item] {
            if known.contains(field) {
                return Err(AuditError::InvalidField);
            }
        }
        if let Some(origin) = &self.origin {
            if known.contains(origin.as_str()) {
                return Err(AuditError::InvalidField);
            }
        }
        Ok(())
    }

    pub fn validate(&self) -> Result<(), AuditError> {
        for field in [&self.reference_id, &self.action, &self.task, &self.item] {
            validate_audit_field(field)?;
        }
        Ok(())
    }
}

/// Append-only JSON-lines audit log owned by the Keep user.
pub struct AuditLog {
    path: PathBuf,
    file: File,
}

impl AuditLog {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, AuditError> {
        let path = path.as_ref();
        let parent = path.parent().ok_or(AuditError::UnsafeFile)?;
        validate_parent(parent)?;
        match fs::symlink_metadata(path) {
            Ok(metadata) => validate_file(&metadata)?,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                    .open(path)?;
                validate_file(&fs::symlink_metadata(path)?)?;
            }
            Err(error) => return Err(AuditError::Io(error)),
        }
        let file = OpenOptions::new()
            .append(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_APPEND)
            .open(path)?;
        validate_file(&file.metadata()?)?;
        Ok(Self {
            path: path.to_path_buf(),
            file,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn append(&mut self, record: &AuditRecord) -> Result<(), AuditError> {
        record.validate()?;
        let mut line = serde_json::to_vec(record)
            .map_err(|_| AuditError::Io(io::Error::other("audit serialization failed")))?;
        line.push(b'\n');
        self.file.write_all(&line)?;
        self.file.sync_data()?;
        Ok(())
    }

    /// Appends after verifying that no field echoes a known secret value in
    /// plain, encoded, or separator-split form.
    pub fn append_checked(
        &mut self,
        record: &AuditRecord,
        known: &KnownSecrets,
    ) -> Result<(), AuditError> {
        record.validate_against(known)?;
        self.append(record)
    }

    /// Reads the raw append-only log for verification.
    pub fn read_raw(&self) -> Result<Vec<u8>, AuditError> {
        let metadata = fs::symlink_metadata(&self.path)?;
        validate_file(&metadata)?;
        Ok(fs::read(&self.path)?)
    }

    /// Parses every line of the append-only log. Any malformed line fails
    /// closed instead of being skipped.
    pub fn read_records(&self) -> Result<Vec<AuditRecord>, AuditError> {
        let raw = self.read_raw()?;
        let mut records = Vec::new();
        for line in raw.split(|byte| *byte == b'\n') {
            if line.is_empty() {
                continue;
            }
            let record: AuditRecord = serde_json::from_slice(line)
                .map_err(|_| AuditError::Io(io::Error::other("malformed audit record")))?;
            record.validate()?;
            records.push(record);
        }
        Ok(records)
    }
}

fn validate_parent(parent: &Path) -> Result<(), AuditError> {
    let metadata = fs::symlink_metadata(parent)?;
    if !metadata.file_type().is_dir()
        || metadata.uid() != geteuid().as_raw()
        || metadata.permissions().mode() & 0o077 != 0
    {
        return Err(AuditError::UnsafeFile);
    }
    Ok(())
}

fn validate_file(metadata: &fs::Metadata) -> Result<(), AuditError> {
    if !metadata.file_type().is_file()
        || metadata.uid() != geteuid().as_raw()
        || metadata.permissions().mode() & 0o077 != 0
    {
        return Err(AuditError::UnsafeFile);
    }
    Ok(())
}

fn validate_audit_field(value: &str) -> Result<(), AuditError> {
    if value.is_empty()
        || value.len() > MAX_AUDIT_FIELD_BYTES
        || value.chars().any(char::is_control)
    {
        return Err(AuditError::InvalidField);
    }
    Ok(())
}
