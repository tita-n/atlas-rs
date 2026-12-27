use std::ffi::OsStr;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use ring::rand::SecureRandom;
use thiserror::Error;

use nix::unistd::geteuid;

use crate::{EncryptedEnvelope, RecoveryEnvelope, VaultBackup, VaultError};

const DATA_DIR: &str = "data";
const STAGING_PREFIX: &str = ".rotate-";
const MAX_STORED_ENVELOPE_BYTES: u64 = 16 * 1024 * 1024 + 256;
const MAX_RECOVERY_ENVELOPE_BYTES: u64 = 128;
const MAX_BACKUP_FILE_BYTES: u64 = 64 * 1024 * 1024;
const MAX_KEY_CHECK_BYTES: u64 = 1024;
const KEY_CHECK_FILE: &str = "master-key-check.akc";

#[derive(Debug, Error)]
pub enum StoreError {
    #[error("vault store I/O failed: {0}")]
    Io(#[from] io::Error),
    #[error("vault store directory {path} is unsafe: {reason}")]
    UnsafeDirectory { path: PathBuf, reason: String },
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
///
/// The vault root is a UID-owned 0700 directory containing a private `data`
/// directory with all envelope files. Full-vault rotation stages a sibling
/// directory inside the vault root, so it never needs write access outside the
/// vault and can be swapped atomically with `RENAME_EXCHANGE`.
pub struct VaultStore {
    root: PathBuf,
    data: PathBuf,
}

impl VaultStore {
    /// Opens or creates a dedicated vault directory. Existing paths must
    /// already be real directories with no group or other permissions.
    pub fn open(root: impl AsRef<Path>) -> Result<Self, StoreError> {
        let root = root.as_ref();
        match fs::symlink_metadata(root) {
            Ok(metadata) => validate_private_directory(root, &metadata)?,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                fs::DirBuilder::new().mode(0o700).create(root)?;
                let metadata = fs::symlink_metadata(root)?;
                validate_private_directory(root, &metadata)?;
            }
            Err(error) => return Err(StoreError::Io(error)),
        }

        let data = root.join(DATA_DIR);
        let mut has_data = false;
        for entry in fs::read_dir(root)? {
            let entry = entry?;
            let name = entry.file_name();
            if name == OsStr::new(DATA_DIR) {
                has_data = true;
                continue;
            }
            let Some(name) = name.to_str() else {
                return Err(unsafe_directory(root, "contains a non-UTF-8 entry"));
            };
            if !name.starts_with(STAGING_PREFIX) {
                return Err(unsafe_directory(
                    root,
                    format!("contains unexpected entry {name:?}"),
                ));
            }
            remove_stale_staging(&root.join(name))?;
        }

        if !has_data {
            fs::DirBuilder::new().mode(0o700).create(&data)?;
        }
        let metadata = fs::symlink_metadata(&data)?;
        validate_private_directory(&data, &metadata)?;
        Ok(Self {
            root: root.to_path_buf(),
            data,
        })
    }

    /// Builds a store view over an already-created private staging directory
    /// inside this vault root. Used only by transactional rotation.
    pub(crate) fn open_staging(&self, staging: &Path) -> Result<Self, StoreError> {
        let metadata = fs::symlink_metadata(staging)?;
        validate_private_directory(staging, &metadata)?;
        if staging.parent() != Some(self.root.as_path()) {
            return Err(unsafe_directory(
                staging,
                "staging directory is outside the vault root",
            ));
        }
        Ok(Self {
            root: self.root.clone(),
            data: staging.to_path_buf(),
        })
    }

    pub(crate) fn root(&self) -> &Path {
        &self.root
    }

    pub(crate) fn data_path(&self) -> &Path {
        &self.data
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
            &self.data.join("recovery.akr"),
            &envelope.to_bytes()?,
            MAX_RECOVERY_ENVELOPE_BYTES,
        )
    }

    pub fn load_recovery(&self) -> Result<RecoveryEnvelope, StoreError> {
        RecoveryEnvelope::from_bytes(
            &self
                .read_private_file(&self.data.join("recovery.akr"), MAX_RECOVERY_ENVELOPE_BYTES)?,
        )
        .map_err(StoreError::Vault)
    }

    pub fn store_backup(&self, backup: &VaultBackup) -> Result<(), StoreError> {
        self.write_atomic(
            &self.data.join("recovery-backup.akb"),
            &backup.to_bytes()?,
            MAX_BACKUP_FILE_BYTES,
        )
    }

    pub fn load_backup(&self) -> Result<VaultBackup, StoreError> {
        VaultBackup::from_bytes(&self.read_private_file(
            &self.data.join("recovery-backup.akb"),
            MAX_BACKUP_FILE_BYTES,
        )?)
        .map_err(StoreError::Vault)
    }

    pub fn store_key_check(&self, envelope: &EncryptedEnvelope) -> Result<(), StoreError> {
        self.write_atomic(
            &self.data.join(KEY_CHECK_FILE),
            &envelope.to_bytes()?,
            MAX_KEY_CHECK_BYTES,
        )
    }

    pub fn load_key_check(&self) -> Result<EncryptedEnvelope, StoreError> {
        EncryptedEnvelope::from_bytes(
            &self.read_private_file(&self.data.join(KEY_CHECK_FILE), MAX_KEY_CHECK_BYTES)?,
        )
        .map_err(StoreError::Vault)
    }

    pub fn is_empty(&self) -> Result<bool, StoreError> {
        let mut entries = fs::read_dir(&self.data)?;
        match entries.next() {
            None => Ok(true),
            Some(Ok(_)) => Ok(false),
            Some(Err(error)) => Err(StoreError::Io(error)),
        }
    }

    /// Lists every encrypted record identifier in the active data directory.
    /// Any unexpected entry fails closed so rotation cannot silently skip a
    /// file.
    pub(crate) fn list_record_ids(&self) -> Result<Vec<String>, StoreError> {
        let mut ids = Vec::new();
        for entry in fs::read_dir(&self.data)? {
            let entry = entry?;
            let name = entry.file_name();
            let Some(name) = name.to_str() else {
                return Err(StoreError::UnsafeFile);
            };
            if matches!(
                name,
                KEY_CHECK_FILE | "recovery.akr" | "recovery-backup.akb"
            ) {
                continue;
            }
            let id = name.strip_suffix(".akv").ok_or(StoreError::UnsafeFile)?;
            validate_record_id(id)?;
            ids.push(id.to_owned());
        }
        ids.sort();
        Ok(ids)
    }

    fn record_path(&self, record_id: &str) -> Result<PathBuf, StoreError> {
        validate_record_id(record_id)?;
        Ok(self.data.join(format!("{record_id}.akv")))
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
        let temporary = self.data.join(format!(".write-{suffix}"));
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
        File::open(&self.data)?.sync_all()?;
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

fn validate_private_directory(path: &Path, metadata: &fs::Metadata) -> Result<(), StoreError> {
    if !metadata.file_type().is_dir() {
        return Err(unsafe_directory(path, "not a real directory"));
    }
    let mode = metadata.permissions().mode() & 0o7777;
    if mode & 0o077 != 0 {
        return Err(unsafe_directory(
            path,
            format!("permissions {mode:04o} allow group or other access"),
        ));
    }
    let uid = metadata.uid();
    let expected_uid = geteuid().as_raw();
    if uid != expected_uid {
        return Err(unsafe_directory(
            path,
            format!("owned by uid {uid}, expected uid {expected_uid}"),
        ));
    }
    Ok(())
}

fn unsafe_directory(path: &Path, reason: impl Into<String>) -> StoreError {
    StoreError::UnsafeDirectory {
        path: path.to_path_buf(),
        reason: reason.into(),
    }
}

fn remove_stale_staging(path: &Path) -> Result<(), StoreError> {
    let metadata = fs::symlink_metadata(path)?;
    validate_private_directory(path, &metadata)?;
    fs::remove_dir_all(path)?;
    Ok(())
}

fn validate_record_id(record_id: &str) -> Result<(), StoreError> {
    if record_id.is_empty()
        || record_id.len() > 64
        || !record_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
    {
        return Err(StoreError::InvalidRecordId);
    }
    Ok(())
}
