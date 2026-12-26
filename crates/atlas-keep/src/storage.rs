use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use ring::rand::SecureRandom;
use thiserror::Error;

use nix::unistd::geteuid;

use crate::{EncryptedEnvelope, RecoveryEnvelope, VaultBackup, VaultError};

const MAX_STORED_ENVELOPE_BYTES: u64 = 16 * 1024 * 1024 + 256;
const MAX_RECOVERY_ENVELOPE_BYTES: u64 = 128;
const MAX_BACKUP_FILE_BYTES: u64 = 64 * 1024 * 1024;
const MAX_KEY_CHECK_BYTES: u64 = 1024;
const KEY_CHECK_FILE: &str = "master-key-check.akc";

#[derive(Debug, Error)]
pub enum StoreError {
    #[error("vault store I/O failed: {0}")]
    Io(#[from] io::Error),
    #[error("vault store directory must be a real 0700 directory")]
    UnsafeDirectory,
    #[error("vault store file must be a regular 0600 file")]
    UnsafeFile,
    #[error("record identifier must contain 1-64 ASCII letters, digits, '-' or '_'")]
    InvalidRecordId,
    #[error("stored envelope exceeds the size limit")]
    TooLarge,
    #[error(transparent)]
    Vault(#[from] VaultError),
}

/// Private filesystem storage for already-encrypted envelopes.
pub struct VaultStore {
    root: PathBuf,
}

impl VaultStore {
    /// Opens or creates a dedicated vault directory. Existing paths must
    /// already be real directories with no group or other permissions.
    pub fn open(root: impl AsRef<Path>) -> Result<Self, StoreError> {
        let root = root.as_ref();
        match fs::symlink_metadata(root) {
            Ok(metadata) => {
                if !metadata.file_type().is_dir()
                    || metadata.permissions().mode() & 0o077 != 0
                    || metadata.uid() != geteuid().as_raw()
                {
                    return Err(StoreError::UnsafeDirectory);
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                fs::DirBuilder::new().mode(0o700).create(root)?;
                let metadata = fs::symlink_metadata(root)?;
                if !metadata.file_type().is_dir()
                    || metadata.permissions().mode() & 0o077 != 0
                    || metadata.uid() != geteuid().as_raw()
                {
                    return Err(StoreError::UnsafeDirectory);
                }
            }
            Err(error) => return Err(StoreError::Io(error)),
        }
        Ok(Self {
            root: root.to_path_buf(),
        })
    }

    pub fn store_record(
        &self,
        record_id: &str,
        envelope: &EncryptedEnvelope,
    ) -> Result<(), StoreError> {
        let path = self.record_path(record_id)?;
        let bytes = envelope.to_bytes()?;
        self.write_atomic(&path, &bytes, MAX_STORED_ENVELOPE_BYTES)
    }

    pub fn load_record(&self, record_id: &str) -> Result<EncryptedEnvelope, StoreError> {
        let path = self.record_path(record_id)?;
        EncryptedEnvelope::from_bytes(&self.read_private_file(&path, MAX_STORED_ENVELOPE_BYTES)?)
            .map_err(StoreError::Vault)
    }

    pub fn store_recovery(&self, envelope: &RecoveryEnvelope) -> Result<(), StoreError> {
        self.write_atomic(
            &self.root.join("recovery.akr"),
            &envelope.to_bytes()?,
            MAX_RECOVERY_ENVELOPE_BYTES,
        )
    }

    pub fn load_recovery(&self) -> Result<RecoveryEnvelope, StoreError> {
        RecoveryEnvelope::from_bytes(
            &self
                .read_private_file(&self.root.join("recovery.akr"), MAX_RECOVERY_ENVELOPE_BYTES)?,
        )
        .map_err(StoreError::Vault)
    }

    pub fn store_backup(&self, backup: &VaultBackup) -> Result<(), StoreError> {
        self.write_atomic(
            &self.root.join("recovery-backup.akb"),
            &backup.to_bytes()?,
            MAX_BACKUP_FILE_BYTES,
        )
    }

    pub fn load_backup(&self) -> Result<VaultBackup, StoreError> {
        VaultBackup::from_bytes(&self.read_private_file(
            &self.root.join("recovery-backup.akb"),
            MAX_BACKUP_FILE_BYTES,
        )?)
        .map_err(StoreError::Vault)
    }

    pub fn store_key_check(&self, envelope: &EncryptedEnvelope) -> Result<(), StoreError> {
        self.write_atomic(
            &self.root.join(KEY_CHECK_FILE),
            &envelope.to_bytes()?,
            MAX_KEY_CHECK_BYTES,
        )
    }

    pub fn load_key_check(&self) -> Result<EncryptedEnvelope, StoreError> {
        EncryptedEnvelope::from_bytes(
            &self.read_private_file(&self.root.join(KEY_CHECK_FILE), MAX_KEY_CHECK_BYTES)?,
        )
        .map_err(StoreError::Vault)
    }

    pub fn is_empty(&self) -> Result<bool, StoreError> {
        let mut entries = fs::read_dir(&self.root)?;
        match entries.next() {
            None => Ok(true),
            Some(Ok(_)) => Ok(false),
            Some(Err(error)) => Err(StoreError::Io(error)),
        }
    }

    fn record_path(&self, record_id: &str) -> Result<PathBuf, StoreError> {
        if record_id.is_empty()
            || record_id.len() > 64
            || !record_id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
        {
            return Err(StoreError::InvalidRecordId);
        }
        Ok(self.root.join(format!("{record_id}.akv")))
    }

    fn write_atomic(&self, target: &Path, bytes: &[u8], max_bytes: u64) -> Result<(), StoreError> {
        if bytes.len() as u64 > max_bytes {
            return Err(StoreError::TooLarge);
        }
        match fs::symlink_metadata(target) {
            Ok(metadata) => {
                if !metadata.file_type().is_file()
                    || metadata.permissions().mode() & 0o077 != 0
                    || metadata.uid() != geteuid().as_raw()
                {
                    return Err(StoreError::UnsafeFile);
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(StoreError::Io(error)),
        }

        let mut random_suffix = [0_u8; 16];
        ring::rand::SystemRandom::new()
            .fill(&mut random_suffix)
            .map_err(|_| StoreError::Io(io::Error::other("secure random source unavailable")))?;
        let suffix = random_suffix
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        let temporary = self.root.join(format!(".write-{suffix}"));
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&temporary)?;
        if let Err(error) = file.write_all(bytes).and_then(|()| file.sync_all()) {
            drop(file);
            let _ = fs::remove_file(&temporary);
            return Err(StoreError::Io(error));
        }
        drop(file);
        if let Err(error) = fs::rename(&temporary, target) {
            let _ = fs::remove_file(&temporary);
            return Err(StoreError::Io(error));
        }
        File::open(&self.root)?.sync_all()?;
        Ok(())
    }

    fn read_private_file(&self, path: &Path, max_bytes: u64) -> Result<Vec<u8>, StoreError> {
        let metadata = fs::symlink_metadata(path)?;
        if !metadata.file_type().is_file()
            || metadata.permissions().mode() & 0o077 != 0
            || metadata.uid() != geteuid().as_raw()
        {
            return Err(StoreError::UnsafeFile);
        }
        if metadata.size() > max_bytes {
            return Err(StoreError::TooLarge);
        }
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)?;
        let mut bytes = Vec::with_capacity(metadata.size() as usize);
        file.take(max_bytes + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > max_bytes {
            return Err(StoreError::TooLarge);
        }
        Ok(bytes)
    }
}
