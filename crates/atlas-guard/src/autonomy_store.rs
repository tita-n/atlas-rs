//! Tamper-evident persistence for the autonomy level.
//!
//! Settings live in `autonomy.json` under the XDG state directory, with a
//! companion `autonomy.sha256` file holding the SHA-256 digest of the exact
//! settings bytes. Both files are private (0600) and symlinks are refused.
//! Any missing, corrupt, unreadable, or mismatched evidence fails safe to
//! [`AutonomyLevel::ConfirmAll`] and is reported as tampered.

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use atlas_core::paths::AtlasPaths;
use serde::{Deserialize, Serialize};

use crate::autonomy::{describe_level, AutonomyError, AutonomyLevel, DEFAULT_AUTONOMY_LEVEL};

/// The persisted autonomy setting.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AutonomySettings {
    pub level: AutonomyLevel,
    pub changed_at: i64,
}

/// Whether the on-disk setting was verified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EvidenceState {
    /// No setting has been stored; the default applies.
    Default,
    /// Settings and digest matched.
    Verified,
    /// Settings were unreadable, mismatched, or otherwise unsafe.
    Tampered { reason: String },
}

/// Current effective autonomy status. The level is always safe to use: any
/// problem resolves to [`AutonomyLevel::ConfirmAll`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AutonomyStatus {
    level: AutonomyLevel,
    changed_at: Option<i64>,
    evidence: EvidenceState,
}

impl AutonomyStatus {
    pub fn level(&self) -> AutonomyLevel {
        self.level
    }

    pub fn changed_at(&self) -> Option<i64> {
        self.changed_at
    }

    pub fn evidence(&self) -> &EvidenceState {
        &self.evidence
    }
}

/// Result of asking to change the autonomy level.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AutonomyChange {
    /// The change was persisted and verified.
    Applied(AutonomySettings),
    /// The change lowers autonomy and needs the typed confirmation phrase;
    /// nothing was written yet. The warning is ANSI red.
    ConfirmationRequired {
        warning: String,
        phrase: &'static str,
    },
}

/// A store for the tamper-evident autonomy setting.
#[derive(Debug, Clone)]
pub struct AutonomyStore {
    settings_path: PathBuf,
    evidence_path: PathBuf,
}

impl AutonomyStore {
    pub fn new(paths: &AtlasPaths) -> Self {
        Self {
            settings_path: paths.autonomy_file(),
            evidence_path: paths.autonomy_evidence_file(),
        }
    }

    /// Reads and verifies the stored setting on every call, so changes take
    /// effect immediately and tampering cannot be hidden by cached state.
    pub fn status(&self) -> AutonomyStatus {
        match self.load_verified() {
            LoadOutcome::Missing => AutonomyStatus {
                level: DEFAULT_AUTONOMY_LEVEL,
                changed_at: None,
                evidence: EvidenceState::Default,
            },
            LoadOutcome::Verified(settings) => AutonomyStatus {
                level: settings.level,
                changed_at: Some(settings.changed_at),
                evidence: EvidenceState::Verified,
            },
            LoadOutcome::Tampered(reason) => AutonomyStatus {
                level: DEFAULT_AUTONOMY_LEVEL,
                changed_at: None,
                evidence: EvidenceState::Tampered { reason },
            },
        }
    }

    /// Effective current level, falling back to confirm-all on any problem.
    pub fn current_level(&self) -> AutonomyLevel {
        self.status().level()
    }

    /// Attempts to set `requested`.
    ///
    /// Lowering autonomy without `typed_confirmation` writes nothing and
    /// returns [`AutonomyChange::ConfirmationRequired`] with the red warning and
    /// exact phrase. A wrong phrase returns
    /// [`AutonomyError::ConfirmationMismatch`] and writes nothing. Raising or
    /// keeping the effective level needs no confirmation. A successful change
    /// rewrites both the digest and the settings file.
    pub fn set_level(
        &self,
        requested: AutonomyLevel,
        typed_confirmation: Option<&str>,
    ) -> Result<AutonomyChange, AutonomyError> {
        let current = self.current_level();
        if requested.lowers_from(current) {
            let description = describe_level(requested);
            let phrase = description.confirmation_phrase.ok_or_else(|| {
                storage_error("lowered autonomy level is missing a confirmation phrase")
            })?;
            match typed_confirmation {
                None => {
                    return Ok(AutonomyChange::ConfirmationRequired {
                        warning: description.red_warning(),
                        phrase,
                    });
                }
                Some(typed) if typed != phrase => {
                    return Err(AutonomyError::ConfirmationMismatch {
                        required_phrase: phrase,
                    });
                }
                Some(_) => {}
            }
        }

        let now = unix_time_now()?;
        let settings = AutonomySettings {
            level: requested,
            changed_at: now,
        };
        self.write_verified(&settings)?;
        Ok(AutonomyChange::Applied(settings))
    }

    fn load_verified(&self) -> LoadOutcome {
        match inspect_regular_file(&self.settings_path) {
            Ok(false) => {
                return match fs::symlink_metadata(&self.evidence_path) {
                    Ok(_) => LoadOutcome::Tampered(
                        "autonomy evidence exists without a settings file".to_owned(),
                    ),
                    Err(error) if error.kind() == io::ErrorKind::NotFound => LoadOutcome::Missing,
                    Err(error) => {
                        LoadOutcome::Tampered(format!("cannot inspect autonomy evidence: {error}"))
                    }
                };
            }
            Ok(true) => {}
            Err(reason) => return LoadOutcome::Tampered(reason),
        }

        let settings_bytes = match fs::read(&self.settings_path) {
            Ok(bytes) => bytes,
            Err(error) => {
                return LoadOutcome::Tampered(format!("cannot read autonomy settings: {error}"));
            }
        };

        match inspect_regular_file(&self.evidence_path) {
            Ok(true) => {}
            Ok(false) => {
                return LoadOutcome::Tampered(
                    "autonomy settings have no matching evidence file".to_owned(),
                );
            }
            Err(reason) => {
                return LoadOutcome::Tampered(format!("autonomy evidence: {reason}"));
            }
        }
        let evidence_bytes = match fs::read(&self.evidence_path) {
            Ok(bytes) => bytes,
            Err(error) => {
                return LoadOutcome::Tampered(format!("cannot read autonomy evidence: {error}"));
            }
        };
        let recorded = match std::str::from_utf8(&evidence_bytes) {
            Ok(text) => text.trim(),
            Err(_) => {
                return LoadOutcome::Tampered(
                    "autonomy evidence is not valid UTF-8 text".to_owned(),
                );
            }
        };
        let expected = sha256_hex(&settings_bytes);
        if recorded != expected {
            return LoadOutcome::Tampered(
                "autonomy evidence digest does not match the settings file".to_owned(),
            );
        }

        let settings: AutonomySettings = match serde_json::from_slice(&settings_bytes) {
            Ok(settings) => settings,
            Err(error) => {
                return LoadOutcome::Tampered(format!(
                    "autonomy settings JSON is invalid: {error}"
                ));
            }
        };
        if settings.changed_at < 0 {
            return LoadOutcome::Tampered(
                "autonomy settings contain a negative change time".to_owned(),
            );
        }
        LoadOutcome::Verified(settings)
    }

    fn write_verified(&self, settings: &AutonomySettings) -> Result<(), AutonomyError> {
        let json = serde_json::to_vec(settings).map_err(|error| {
            storage_error(format!("could not encode autonomy settings: {error}"))
        })?;
        let digest = format!("{}\n", sha256_hex(&json));
        // Validate both destinations before touching either one, so an unsafe
        // path cannot leave a half-written setting behind.
        validate_write_target(&self.evidence_path)?;
        validate_write_target(&self.settings_path)?;
        // Write evidence first: a crash between the two writes leaves a
        // mismatch, which loads as tampered and falls back to confirm-all.
        write_private_atomic(&self.evidence_path, digest.as_bytes())?;
        write_private_atomic(&self.settings_path, &json)?;
        Ok(())
    }
}

enum LoadOutcome {
    Missing,
    Verified(AutonomySettings),
    Tampered(String),
}

/// Returns `Ok(true)` for an existing regular non-symlink file, `Ok(false)`
/// when absent, and `Err(reason)` for unsafe or unreadable paths.
fn inspect_regular_file(path: &Path) -> Result<bool, String> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() {
                return Err(format!(
                    "{} is a symlink; refusing to trust it",
                    path.display()
                ));
            }
            if !metadata.is_file() {
                return Err(format!("{} is not a regular file", path.display()));
            }
            Ok(true)
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(format!("cannot inspect {}: {error}", path.display())),
    }
}

fn validate_write_target(path: &Path) -> Result<(), AutonomyError> {
    let parent = path
        .parent()
        .ok_or_else(|| storage_error(format!("autonomy path {} has no parent", path.display())))?;
    let parent_metadata = fs::symlink_metadata(parent).map_err(|error| {
        storage_error(format!(
            "cannot inspect autonomy directory {}: {error}",
            parent.display()
        ))
    })?;
    if parent_metadata.file_type().is_symlink() || !parent_metadata.is_dir() {
        return Err(storage_error(format!(
            "autonomy directory {} is not a safe directory",
            parent.display()
        )));
    }

    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() || !metadata.is_file() {
                return Err(storage_error(format!(
                    "refusing unsafe autonomy path {}",
                    path.display()
                )));
            }
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(storage_error(format!(
                "cannot inspect autonomy path {}: {error}",
                path.display()
            )));
        }
    }
    Ok(())
}

fn write_private_atomic(path: &Path, bytes: &[u8]) -> Result<(), AutonomyError> {
    validate_write_target(path)?;
    let parent = path
        .parent()
        .ok_or_else(|| storage_error(format!("autonomy path {} has no parent", path.display())))?;
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| storage_error("autonomy path has no UTF-8 file name"))?;
    let pid = std::process::id();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);

    let mut last_error = None;
    for attempt in 0..16u32 {
        let temp = parent.join(format!(".{file_name}.tmp.{pid}.{nanos}.{attempt}"));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temp)
        {
            Ok(mut file) => {
                let written = file.write_all(bytes).and_then(|()| file.sync_all());
                drop(file);
                if let Err(error) = written {
                    let _ = fs::remove_file(&temp);
                    return Err(storage_error(format!(
                        "cannot write temporary autonomy file {}: {error}",
                        temp.display()
                    )));
                }
                if let Err(error) = fs::rename(&temp, path) {
                    let _ = fs::remove_file(&temp);
                    return Err(storage_error(format!(
                        "cannot replace autonomy file {}: {error}",
                        path.display()
                    )));
                }
                return Ok(());
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                last_error = Some(error);
            }
            Err(error) => {
                return Err(storage_error(format!(
                    "cannot create temporary autonomy file {}: {error}",
                    temp.display()
                )));
            }
        }
    }
    Err(storage_error(format!(
        "could not allocate a temporary autonomy file: {}",
        last_error.map_or_else(|| "unknown error".to_owned(), |error| error.to_string())
    )))
}

fn unix_time_now() -> Result<i64, AutonomyError> {
    let duration = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|error| storage_error(format!("system clock is before Unix epoch: {error}")))?;
    i64::try_from(duration.as_secs())
        .map_err(|_| storage_error("current Unix time does not fit in i64"))
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = ring::digest::digest(&ring::digest::SHA256, bytes);
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut encoded = String::with_capacity(digest.as_ref().len() * 2);
    for &byte in digest.as_ref() {
        encoded.push(char::from(HEX[usize::from(byte >> 4)]));
        encoded.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    encoded
}

fn storage_error(detail: impl Into<String>) -> AutonomyError {
    AutonomyError::Storage {
        detail: detail.into(),
    }
}
