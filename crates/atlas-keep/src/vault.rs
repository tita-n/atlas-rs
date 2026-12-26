use std::ffi::OsStr;
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::time::{Duration, Instant};

use nix::unistd::geteuid;
use thiserror::Error;
use zeroize::Zeroizing;

use crate::{
    decrypt, encrypt, EncryptedEnvelope, StoreError, VaultContext, VaultError, VaultStore,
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
        if !directory_metadata.file_type().is_dir()
            || (directory_metadata.uid() != geteuid().as_raw() && directory_metadata.uid() != 0)
            || directory_metadata.permissions().mode() & 0o077 != 0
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
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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
        verify_key_check(&key_id, &key, &context, &envelope)?;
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
        verify_key_check(&self.key_id, &key, &context, &envelope)?;
        self.master = Some(key.bytes);
        self.last_activity = Some(now);
        self.lock_reason = None;
        Ok(())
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
    key: &MasterKey,
    context: &VaultContext,
    envelope: &EncryptedEnvelope,
) -> Result<(), VaultSessionError> {
    let plaintext = decrypt(key.as_bytes(), key_id, context, envelope)
        .map_err(|_| VaultSessionError::KeyMismatch)?;
    if plaintext.as_slice() != KEY_CHECK_MARKER {
        return Err(VaultSessionError::KeyMismatch);
    }
    Ok(())
}
