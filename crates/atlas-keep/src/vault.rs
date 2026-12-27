use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use nix::fcntl::{renameat2, RenameFlags, AT_FDCWD};
use nix::unistd::geteuid;
use ring::rand::SecureRandom;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::Zeroizing;

use crate::{
    decrypt, encrypt, open_recovery_key, seal_recovery_key, validate_key_id, BackupEntry,
    EncryptedEnvelope, RecoveryEnvelope, StoreError, VaultBackup, VaultContext, VaultError,
    VaultStore,
};

pub const MASTER_KEY_CREDENTIAL_NAME: &str = "atlas-keep-master-key";
pub const DEFAULT_IDLE_LOCK_TIMEOUT: Duration = Duration::from_secs(300);

const MASTER_KEY_BYTES: usize = 32;
const KEY_CHECK_RECORD: &str = "master-key-check";
const KEY_CHECK_PURPOSE: &str = "master-key-verification";
const KEY_CHECK_MARKER: &[u8] = b"atlas-keep/master-key-check/v1";

#[derive(Debug, Error)]
pub enum KeyLoadError {
    #[error("systemd credential directory is not set")]
    MissingCredentialDirectory,
    #[error("systemd credential directory is not a private real directory")]
    UnsafeCredentialDirectory,
    #[error("systemd credential is not a regular private file")]
    UnsafeCredential,
    #[error("systemd master key credential must be exactly 32 bytes")]
    InvalidCredentialLength,
    #[error("systemd credential I/O failed: {0}")]
    Io(#[from] io::Error),
}

/// 256-bit master key. It is zeroized on drop and never rendered or cloned.
pub struct MasterKey {
    bytes: Zeroizing<[u8; MASTER_KEY_BYTES]>,
}

impl MasterKey {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, VaultError> {
        if bytes.len() != MASTER_KEY_BYTES {
            return Err(VaultError::InvalidMasterKey);
        }
        let mut key = [0_u8; MASTER_KEY_BYTES];
        key.copy_from_slice(bytes);
        Ok(Self {
            bytes: Zeroizing::new(key),
        })
    }

    /// Loads the plaintext master key delivered by systemd through
    /// `LoadCredentialEncrypted=` (systemd decrypts it before delivery).
    pub fn load_systemd_credential(directory: Option<&OsStr>) -> Result<Self, KeyLoadError> {
        let directory = directory.ok_or(KeyLoadError::MissingCredentialDirectory)?;
        if directory.is_empty() {
            return Err(KeyLoadError::MissingCredentialDirectory);
        }
        let directory = Path::new(directory);
        let directory_metadata = fs::symlink_metadata(directory)?;
        // systemd places credentials in a root-owned 0500 directory (0550
        // after adding the unit user's ACL, which appears as the group mask
        // bits). Accept that layout while still refusing group-write and any
        // permissions for other users.
        if !directory_metadata.file_type().is_dir()
            || (directory_metadata.uid() != geteuid().as_raw() && directory_metadata.uid() != 0)
            || directory_metadata.permissions().mode() & 0o027 != 0
        {
            return Err(KeyLoadError::UnsafeCredentialDirectory);
        }

        let path = directory.join(MASTER_KEY_CREDENTIAL_NAME);
        let metadata = fs::symlink_metadata(&path)?;
        if !metadata.file_type().is_file()
            || (metadata.uid() != geteuid().as_raw() && metadata.uid() != 0)
            || metadata.permissions().mode() & 0o022 != 0
        {
            return Err(KeyLoadError::UnsafeCredential);
        }
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&path)?;
        let mut bytes = Zeroizing::new(Vec::with_capacity(MASTER_KEY_BYTES + 1));
        file.take((MASTER_KEY_BYTES + 1) as u64)
            .read_to_end(&mut bytes)?;
        Self::from_bytes(&bytes[..]).map_err(|_| KeyLoadError::InvalidCredentialLength)
    }

    fn as_bytes(&self) -> &[u8; MASTER_KEY_BYTES] {
        &self.bytes
    }
}

impl fmt::Debug for MasterKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MasterKey([REDACTED])")
    }
}

#[derive(Debug, Error)]
pub enum VaultSessionError {
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error(transparent)]
    Vault(#[from] VaultError),
    #[error("vault is locked")]
    Locked,
    #[error("vault is not initialized")]
    NotInitialized,
    #[error("vault is already initialized")]
    AlreadyInitialized,
    #[error("master key does not match the vault")]
    KeyMismatch,
    #[error("idle lock timeout must be greater than zero")]
    InvalidIdleTimeout,
    #[error("rotation must provide exactly one context for every stored record")]
    RotationContextMismatch,
    #[error("rotation requires updating the existing recovery envelope")]
    RecoveryUpdateRequired,
    #[error("rotation must use a different key identifier and key")]
    RotationKeyUnchanged,
}

/// Passphrase input used to re-wrap the new master key while rotating an
/// existing vault. The passphrase is borrowed only for the rotation call.
pub struct RecoveryRotation<'a> {
    passphrase: &'a [u8],
    context: VaultContext,
}

impl<'a> RecoveryRotation<'a> {
    pub fn new(passphrase: &'a [u8], context: VaultContext) -> Self {
        Self {
            passphrase,
            context,
        }
    }

    pub fn passphrase(&self) -> &[u8] {
        self.passphrase
    }

    pub fn context(&self) -> &VaultContext {
        &self.context
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RotationReport {
    records_rotated: usize,
    backup_entries_rotated: usize,
    recovery_updated: bool,
}

impl RotationReport {
    pub fn records_rotated(&self) -> usize {
        self.records_rotated
    }

    pub fn backup_entries_rotated(&self) -> usize {
        self.backup_entries_rotated
    }

    pub fn recovery_updated(&self) -> bool {
        self.recovery_updated
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LockReason {
    Manual,
    Idle,
    Suspend,
    ScreenLock,
    ServiceStop,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VaultEvent {
    Activity,
    Timer,
    Suspend,
    ScreenLock,
    Resume,
    Lock,
    Stop,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LockPolicy {
    idle_timeout: Duration,
}

impl LockPolicy {
    pub fn new(idle_timeout: Duration) -> Result<Self, VaultSessionError> {
        if idle_timeout.is_zero() {
            return Err(VaultSessionError::InvalidIdleTimeout);
        }
        Ok(Self { idle_timeout })
    }

    pub fn idle_timeout(&self) -> Duration {
        self.idle_timeout
    }
}

impl Default for LockPolicy {
    fn default() -> Self {
        Self {
            idle_timeout: DEFAULT_IDLE_LOCK_TIMEOUT,
        }
    }
}

/// Unlocked/locked vault session over private ciphertext-only storage.
///
/// The key check envelope is verified before any unlock or write. Locking
/// drops and zeroizes the in-memory master key; only explicit key-backed
/// unlocking succeeds afterwards.
pub struct Vault {
    store: VaultStore,
    owner: String,
    key_id: String,
    master: Option<Zeroizing<[u8; MASTER_KEY_BYTES]>>,
    last_activity: Option<Instant>,
    lock_reason: Option<LockReason>,
}

impl Vault {
    pub fn initialize(
        store: VaultStore,
        owner: impl Into<String>,
        key: MasterKey,
        key_id: impl Into<String>,
        now: Instant,
    ) -> Result<Self, VaultSessionError> {
        let owner = owner.into();
        let context = key_check_context(&owner)?;
        if !store.is_empty()? {
            return Err(VaultSessionError::AlreadyInitialized);
        }
        let envelope = encrypt(key.as_bytes(), key_id, &context, KEY_CHECK_MARKER)?;
        store.store_key_check(&envelope)?;
        Ok(Self {
            store,
            owner,
            key_id: envelope.key_id().to_owned(),
            master: Some(key.bytes),
            last_activity: Some(now),
            lock_reason: None,
        })
    }

    pub fn open(
        store: VaultStore,
        owner: impl Into<String>,
        key: MasterKey,
        now: Instant,
    ) -> Result<Self, VaultSessionError> {
        let owner = owner.into();
        let context = key_check_context(&owner)?;
        let envelope = load_key_check(&store)?;
        let key_id = envelope.key_id().to_owned();
        verify_key_check(&key_id, &key.as_bytes()[..], &context, &envelope)?;
        Ok(Self {
            store,
            owner,
            key_id,
            master: Some(key.bytes),
            last_activity: Some(now),
            lock_reason: None,
        })
    }

    pub fn owner(&self) -> &str {
        &self.owner
    }

    /// Seals the unlocked vault master key under a recovery passphrase and
    /// atomically stores the recovery envelope in the private vault data dir.
    pub fn install_recovery_envelope(
        &mut self,
        passphrase: &[u8],
    ) -> Result<(), VaultSessionError> {
        let context = VaultContext::new(
            &self.owner,
            crate::RECOVERY_CONTEXT_RECORD,
            crate::RECOVERY_CONTEXT_PURPOSE,
        )?;
        let master = self.master.as_ref().ok_or(VaultSessionError::Locked)?;
        let envelope = seal_recovery_key(&master[..], passphrase, &context)?;
        self.store.store_recovery(&envelope)?;
        Ok(())
    }

    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    pub fn is_locked(&self) -> bool {
        self.master.is_none()
    }

    pub fn lock_reason(&self) -> Option<LockReason> {
        self.lock_reason
    }

    pub fn lock(&mut self, reason: LockReason) {
        if self.master.take().is_some() {
            self.lock_reason = Some(reason);
            self.last_activity = None;
        }
    }

    /// Re-verifies the key against the persisted key check before replacing
    /// the session key. A wrong key leaves the prior session state unchanged.
    pub fn unlock(&mut self, key: MasterKey, now: Instant) -> Result<(), VaultSessionError> {
        let context = key_check_context(&self.owner)?;
        let envelope = load_key_check(&self.store)?;
        if envelope.key_id() != self.key_id {
            return Err(VaultSessionError::KeyMismatch);
        }
        verify_key_check(&self.key_id, &key.as_bytes()[..], &context, &envelope)?;
        self.master = Some(key.bytes);
        self.last_activity = Some(now);
        self.lock_reason = None;
        Ok(())
    }

    /// Re-encrypts the entire vault under a new master key and key identifier.
    ///
    /// A complete replacement data directory is staged inside the private
    /// vault root and atomically exchanged with the live directory. Any
    /// validation, authentication, or I/O failure before the exchange leaves
    /// the old vault bytes and the in-memory session unchanged. Existing
    /// recovery files must be re-wrapped with `recovery` so they recover the
    /// new key, never the retired key.
    pub fn rotate_master_key(
        &mut self,
        new_key: MasterKey,
        new_key_id: impl Into<String>,
        contexts: &[VaultContext],
        recovery: Option<RecoveryRotation<'_>>,
        now: Instant,
    ) -> Result<RotationReport, VaultSessionError> {
        let new_key_id = new_key_id.into();
        validate_key_id(&new_key_id)?;
        {
            let old_key = self.master.as_ref().ok_or(VaultSessionError::Locked)?;
            if new_key_id == self.key_id || new_key.as_bytes()[..] == old_key[..] {
                return Err(VaultSessionError::RotationKeyUnchanged);
            }
            let report = rotate_store(
                &self.store,
                &self.owner,
                &old_key[..],
                &self.key_id,
                &new_key,
                &new_key_id,
                contexts,
                recovery.as_ref(),
            )?;
            self.master = Some(new_key.bytes);
            self.key_id = new_key_id;
            self.last_activity = Some(now);
            self.lock_reason = None;
            Ok(report)
        }
    }

    pub fn put_record(
        &mut self,
        context: &VaultContext,
        plaintext: &[u8],
        now: Instant,
    ) -> Result<(), VaultSessionError> {
        if context.owner() != self.owner {
            return Err(VaultError::InvalidContext.into());
        }
        let key = self.master.as_ref().ok_or(VaultSessionError::Locked)?;
        match self.store.load_record(context.record()) {
            Ok(existing) => {
                decrypt(&key[..], &self.key_id, context, &existing)
                    .map_err(|_| VaultError::AuthenticationFailed)?;
            }
            Err(StoreError::Io(error)) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        let envelope = encrypt(&key[..], &self.key_id, context, plaintext)?;
        self.store.store_record(context.record(), &envelope)?;
        self.last_activity = Some(now);
        Ok(())
    }

    pub fn get_record(
        &mut self,
        context: &VaultContext,
        now: Instant,
    ) -> Result<Zeroizing<Vec<u8>>, VaultSessionError> {
        if context.owner() != self.owner {
            return Err(VaultError::InvalidContext.into());
        }
        let key = self.master.as_ref().ok_or(VaultSessionError::Locked)?;
        let envelope = self.store.load_record(context.record())?;
        let plaintext = decrypt(&key[..], &self.key_id, context, &envelope)?;
        self.last_activity = Some(now);
        Ok(plaintext)
    }

    pub fn record_activity(&mut self, now: Instant) -> bool {
        if self.master.is_some() {
            self.last_activity = Some(now);
        }
        self.is_locked()
    }

    /// Applies a lifecycle event and returns whether the vault is locked.
    /// Timer/idle locking uses the monotonic `now` value; suspend, screen-lock,
    /// manual lock and service stop drop the key immediately. Resume and
    /// activity while locked never unlock the vault.
    pub fn apply_event(&mut self, event: VaultEvent, policy: &LockPolicy, now: Instant) -> bool {
        match event {
            VaultEvent::Activity => self.record_activity(now),
            VaultEvent::Timer => {
                if self.master.is_some() {
                    let elapsed = match self.last_activity {
                        Some(last) => now.saturating_duration_since(last),
                        None => policy.idle_timeout,
                    };
                    if elapsed >= policy.idle_timeout {
                        self.lock(LockReason::Idle);
                    }
                }
                self.is_locked()
            }
            VaultEvent::Suspend => {
                self.lock(LockReason::Suspend);
                self.is_locked()
            }
            VaultEvent::ScreenLock => {
                self.lock(LockReason::ScreenLock);
                self.is_locked()
            }
            VaultEvent::Resume => self.is_locked(),
            VaultEvent::Lock => {
                self.lock(LockReason::Manual);
                self.is_locked()
            }
            VaultEvent::Stop => {
                self.lock(LockReason::ServiceStop);
                self.is_locked()
            }
        }
    }
}

fn key_check_context(owner: &str) -> Result<VaultContext, VaultError> {
    VaultContext::new(owner, KEY_CHECK_RECORD, KEY_CHECK_PURPOSE)
}

fn load_key_check(store: &VaultStore) -> Result<EncryptedEnvelope, VaultSessionError> {
    match store.load_key_check() {
        Ok(envelope) => Ok(envelope),
        Err(StoreError::Io(error)) if error.kind() == io::ErrorKind::NotFound => {
            Err(VaultSessionError::NotInitialized)
        }
        Err(error) => Err(error.into()),
    }
}

fn verify_key_check(
    key_id: &str,
    key: &[u8],
    context: &VaultContext,
    envelope: &EncryptedEnvelope,
) -> Result<(), VaultSessionError> {
    let plaintext =
        decrypt(key, key_id, context, envelope).map_err(|_| VaultSessionError::KeyMismatch)?;
    if plaintext.as_slice() != KEY_CHECK_MARKER {
        return Err(VaultSessionError::KeyMismatch);
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn rotate_store(
    store: &VaultStore,
    owner: &str,
    old_key: &[u8],
    old_key_id: &str,
    new_key: &MasterKey,
    new_key_id: &str,
    contexts: &[VaultContext],
    recovery: Option<&RecoveryRotation<'_>>,
) -> Result<RotationReport, VaultSessionError> {
    let check_context = key_check_context(owner)?;
    let old_check = load_key_check(store)?;
    if old_check.key_id() != old_key_id {
        return Err(VaultSessionError::KeyMismatch);
    }
    verify_key_check(old_key_id, old_key, &check_context, &old_check)?;

    let mut record_contexts = BTreeMap::new();
    for context in contexts {
        if context.owner() != owner {
            return Err(VaultError::InvalidContext.into());
        }
        if record_contexts.insert(context.record(), context).is_some() {
            return Err(VaultSessionError::RotationContextMismatch);
        }
    }
    let record_ids = store.list_record_ids()?;
    if record_ids.len() != record_contexts.len()
        || record_ids
            .iter()
            .any(|id| !record_contexts.contains_key(id.as_str()))
    {
        return Err(VaultSessionError::RotationContextMismatch);
    }

    let old_recovery = match store.load_recovery() {
        Ok(envelope) => Some(envelope),
        Err(StoreError::Io(error)) if error.kind() == io::ErrorKind::NotFound => None,
        Err(error) => return Err(error.into()),
    };
    let old_backup = match store.load_backup() {
        Ok(backup) => Some(backup),
        Err(StoreError::Io(error)) if error.kind() == io::ErrorKind::NotFound => None,
        Err(error) => return Err(error.into()),
    };
    if (old_recovery.is_some() || old_backup.is_some()) && recovery.is_none() {
        return Err(VaultSessionError::RecoveryUpdateRequired);
    }

    let mut standalone_new_recovery = None;
    if let Some(old_recovery) = &old_recovery {
        let update = recovery.ok_or(VaultSessionError::RecoveryUpdateRequired)?;
        verify_recovery_update(old_recovery, update, old_key)?;
        standalone_new_recovery = Some(seal_recovery_key(
            new_key.as_bytes(),
            update.passphrase(),
            update.context(),
        )?);
    } else if old_backup.is_none() {
        if let Some(update) = recovery {
            standalone_new_recovery = Some(seal_recovery_key(
                new_key.as_bytes(),
                update.passphrase(),
                update.context(),
            )?);
        }
    }

    let rotated_backup = if let Some(backup) = old_backup {
        let update = recovery.ok_or(VaultSessionError::RecoveryUpdateRequired)?;
        let recovered = open_recovery_key(
            update.passphrase(),
            backup.recovery_context(),
            backup.recovery(),
        )?;
        if recovered.as_slice() != old_key {
            return Err(VaultError::AuthenticationFailed.into());
        }
        let backup_recovery = seal_recovery_key(
            new_key.as_bytes(),
            update.passphrase(),
            backup.recovery_context(),
        )?;
        let mut entries = Vec::with_capacity(backup.entries().len());
        for entry in backup.entries() {
            if entry.context().owner() != owner {
                return Err(VaultError::InvalidContext.into());
            }
            let plaintext = decrypt(old_key, old_key_id, entry.context(), entry.envelope())?;
            let envelope = encrypt(new_key.as_bytes(), new_key_id, entry.context(), &plaintext)?;
            entries.push(BackupEntry::new(entry.context().clone(), envelope));
        }
        Some(VaultBackup::new(
            backup.recovery_context().clone(),
            backup_recovery,
            entries,
        )?)
    } else {
        None
    };

    let (staging_path, staged) = create_staging(store)?;
    let result = (|| -> Result<RotationReport, VaultSessionError> {
        let new_check = encrypt(
            new_key.as_bytes(),
            new_key_id,
            &check_context,
            KEY_CHECK_MARKER,
        )?;
        staged.store_key_check(&new_check)?;
        for record_id in &record_ids {
            let context = record_contexts
                .get(record_id.as_str())
                .ok_or(VaultSessionError::RotationContextMismatch)?;
            let old_envelope = store.load_record(record_id)?;
            let plaintext = decrypt(old_key, old_key_id, context, &old_envelope)?;
            let envelope = encrypt(new_key.as_bytes(), new_key_id, context, &plaintext)?;
            staged.store_record(record_id, &envelope)?;
        }
        if let Some(envelope) = &standalone_new_recovery {
            staged.store_recovery(envelope)?;
        }
        if let Some(backup) = &rotated_backup {
            staged.store_backup(backup)?;
        }
        File::open(staged.data_path())
            .and_then(|dir| dir.sync_all())
            .map_err(StoreError::Io)?;
        renameat2(
            AT_FDCWD,
            store.data_path(),
            AT_FDCWD,
            &staging_path,
            RenameFlags::RENAME_EXCHANGE,
        )
        .map_err(|error| StoreError::Io(io::Error::from_raw_os_error(error as i32)))?;
        Ok(RotationReport {
            records_rotated: record_ids.len(),
            backup_entries_rotated: rotated_backup
                .as_ref()
                .map_or(0, |backup| backup.entries().len()),
            recovery_updated: standalone_new_recovery.is_some() || rotated_backup.is_some(),
        })
    })();

    match result {
        Ok(report) => {
            let _ = File::open(store.root()).and_then(|root| root.sync_all());
            let _ = fs::remove_dir_all(&staging_path);
            Ok(report)
        }
        Err(error) => {
            let _ = fs::remove_dir_all(&staging_path);
            Err(error)
        }
    }
}

fn verify_recovery_update(
    envelope: &RecoveryEnvelope,
    update: &RecoveryRotation<'_>,
    old_key: &[u8],
) -> Result<(), VaultSessionError> {
    let recovered = open_recovery_key(update.passphrase(), update.context(), envelope)?;
    if recovered.as_slice() != old_key {
        return Err(VaultError::AuthenticationFailed.into());
    }
    Ok(())
}

fn create_staging(store: &VaultStore) -> Result<(PathBuf, VaultStore), VaultSessionError> {
    let random = ring::rand::SystemRandom::new();
    for _ in 0..8 {
        let mut random_suffix = [0_u8; 16];
        random.fill(&mut random_suffix).map_err(|_| {
            StoreError::Io(io::Error::other(
                "secure random source unavailable for rotation staging",
            ))
        })?;
        let suffix = random_suffix
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        let staging_path = store.root().join(format!(".rotate-{suffix}"));
        match fs::DirBuilder::new().mode(0o700).create(&staging_path) {
            Ok(()) => match store.open_staging(&staging_path) {
                Ok(staged) => return Ok((staging_path, staged)),
                Err(error) => {
                    let _ = fs::remove_dir_all(&staging_path);
                    return Err(error.into());
                }
            },
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(StoreError::Io(error).into()),
        }
    }
    Err(StoreError::Io(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "could not allocate unique rotation staging directory",
    ))
    .into())
}
