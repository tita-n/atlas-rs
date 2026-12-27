use std::fmt;
use std::num::NonZeroU32;

use ring::pbkdf2;
use ring::rand::SecureRandom;
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

mod access;
mod audit;
mod browser;
mod daemon;
mod harden;
mod non_disclosure;
mod operation;
mod origin;
mod paths;
mod payment;
mod secrets;
mod storage;
mod vault;
mod workflow;

pub use access::{
    install_recovery_passphrase, open_vault_with_failover, recovery_context,
    systemd_credential_directory, verify_recovery_passphrase, OpenedVault, PromptError,
    SecretPrompt, TerminalPrompt, UnlockSource, VaultAccessError, CREDENTIALS_DIRECTORY_ENV,
    RECOVERY_CONTEXT_PURPOSE, RECOVERY_CONTEXT_RECORD,
};
pub use audit::{AuditError, AuditLog, AuditOutcome, AuditRecord, AuditRoute};
pub use browser::{
    cdp_method_allowed, BrowserError, BrowserPolicy, ChromeBrowser, ClickObservation, FieldKind,
    ModelBrowser, PrivateField, PrivateFillFailure, PrivateFillReceipt,
};
pub use daemon::{
    harden_before_start, run_daemon, DaemonConfig, DaemonError, KeepClient, KeepClientError,
    KeepDaemon, KeepRequest, KeepResponse, StatusSnapshot, DEFAULT_MASTER_KEY_ID,
    KEEP_PROTOCOL_VERSION, MAX_REQUEST_BYTES, SOCKET_FILE_NAME,
};
pub use harden::{disable_core_dumps, harden_process, lock_process_memory, HardenError};
pub use non_disclosure::{
    capture_secret_item, classify_sensitive_message, contains_card_number_shape,
    filter_message_for_model, prompt_secret_value, sanitize_model_output, sanitize_model_request,
    sanitize_speech, scrub_diagnostic, write_diagnostic_line, FilteredMessage, HiddenReason,
    NonDisclosureError, SanitizedModelRequest, SecretEntryError,
};
pub use operation::{
    approval_required, ActionBinding, AgentAutonomy, ApprovalChallenge, ApprovalRecord,
    ApprovalStatus, ApprovalSummary, OperationError, OperationRecord, OperationState,
    OperationStore, RecoveredOperations, SecretAction, SensitiveControl,
};
pub use origin::{Origin, OriginError};
pub use paths::{KeepPaths, PathsError};
pub use payment::{
    prepare_payment, prompt_cvv, reserve_payment, PaymentEntry, PaymentError, PaymentLimits,
    PaymentPlan, PaymentRequest, PaymentStore,
};
pub use secrets::{
    scrub_output, KnownSecrets, SecretError, SecretItem, SecretKind, SecretRef, SecretVault,
};
pub use storage::{StoreError, VaultStore};
pub use vault::{
    KeyLoadError, LockPolicy, LockReason, MasterKey, RecoveryRotation, RotationReport, Vault,
    VaultEvent, VaultSessionError, DEFAULT_IDLE_LOCK_TIMEOUT, MASTER_KEY_CREDENTIAL_NAME,
};
pub use workflow::{
    begin_operation, decide_approval, finish_operation, issue_approval_code, record_blocked,
    record_recovered_uncertain, request_approval, WorkflowError,
};

const RECOVERY_PBKDF2_ITERATIONS: u32 = 600_000;
const RECOVERY_SALT_BYTES: usize = 16;
const RECOVERY_NONCE_BYTES: usize = 12;
const RECOVERY_KEY_BYTES: usize = 32;
const MIN_RECOVERY_PASSPHRASE_BYTES: usize = 12;
const MAX_RECOVERY_PASSPHRASE_BYTES: usize = 4096;
const MAX_KEY_ID_BYTES: usize = 128;
const MAX_ENVELOPE_CIPHERTEXT_BYTES: usize = 16 * 1024 * 1024;
const VALUE_ENVELOPE_MAGIC: &[u8; 4] = b"ATKV";
const RECOVERY_ENVELOPE_MAGIC: &[u8; 4] = b"ATKR";
const BACKUP_MAGIC: &[u8; 4] = b"ATKB";
const MAX_BACKUP_ENTRIES: usize = 1024;
const MAX_BACKUP_BYTES: usize = 64 * 1024 * 1024;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum VaultError {
    #[error("master key must be exactly 32 bytes")]
    InvalidMasterKey,
    #[error("vault context fields must be non-empty and contain no NUL bytes")]
    InvalidContext,
    #[error("vault encryption or authentication failed")]
    AuthenticationFailed,
    #[error("vault envelope version is not supported")]
    UnsupportedVersion,
    #[error("recovery passphrase must be between 12 and 4096 bytes")]
    InvalidPassphrase,
    #[error("encrypted envelope is malformed")]
    InvalidEnvelope,
}

/// Non-secret identity metadata used as AES-256-GCM associated data.
#[derive(Clone, PartialEq, Eq)]
pub struct VaultContext {
    owner: String,
    record: String,
    purpose: String,
}

impl VaultContext {
    pub fn new(
        owner: impl Into<String>,
        record: impl Into<String>,
        purpose: impl Into<String>,
    ) -> Result<Self, VaultError> {
        let context = Self {
            owner: owner.into(),
            record: record.into(),
            purpose: purpose.into(),
        };
        if [&context.owner, &context.record, &context.purpose]
            .iter()
            .any(|value| value.is_empty() || value.as_bytes().contains(&0))
        {
            return Err(VaultError::InvalidContext);
        }
        Ok(context)
    }

    fn data_key_aad(&self) -> Vec<u8> {
        encode_context(b"atlas-keep/data-key/v1", self)
    }

    fn value_aad(&self, key_id: &str) -> Vec<u8> {
        let mut aad = encode_context(b"atlas-keep/value/v1", self);
        append_part(&mut aad, key_id.as_bytes());
        aad
    }

    pub fn owner(&self) -> &str {
        &self.owner
    }

    pub fn record(&self) -> &str {
        &self.record
    }

    pub fn purpose(&self) -> &str {
        &self.purpose
    }
}

/// Versioned envelope. `wrapped_key` and `ciphertext` include their GCM tags.
/// It intentionally has no `Debug`, `Display`, or serialization implementation.
pub struct EncryptedEnvelope {
    version: u8,
    key_id: String,
    key_nonce: [u8; 12],
    wrapped_key: Vec<u8>,
    value_nonce: [u8; 12],
    ciphertext: Vec<u8>,
}

impl EncryptedEnvelope {
    pub fn version(&self) -> u8 {
        self.version
    }

    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    pub fn wrapped_key(&self) -> &[u8] {
        &self.wrapped_key
    }

    pub fn ciphertext(&self) -> &[u8] {
        &self.ciphertext
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>, VaultError> {
        let key_id_len =
            u16::try_from(self.key_id.len()).map_err(|_| VaultError::InvalidEnvelope)?;
        let wrapped_key_len =
            u32::try_from(self.wrapped_key.len()).map_err(|_| VaultError::InvalidEnvelope)?;
        let ciphertext_len =
            u32::try_from(self.ciphertext.len()).map_err(|_| VaultError::InvalidEnvelope)?;
        let mut bytes = Vec::with_capacity(
            5 + 2
                + self.key_id.len()
                + self.key_nonce.len()
                + 4
                + self.wrapped_key.len()
                + self.value_nonce.len()
                + 4
                + self.ciphertext.len(),
        );
        bytes.extend_from_slice(VALUE_ENVELOPE_MAGIC);
        bytes.push(self.version);
        bytes.extend_from_slice(&key_id_len.to_be_bytes());
        bytes.extend_from_slice(self.key_id.as_bytes());
        bytes.extend_from_slice(&self.key_nonce);
        bytes.extend_from_slice(&wrapped_key_len.to_be_bytes());
        bytes.extend_from_slice(&self.wrapped_key);
        bytes.extend_from_slice(&self.value_nonce);
        bytes.extend_from_slice(&ciphertext_len.to_be_bytes());
        bytes.extend_from_slice(&self.ciphertext);
        Ok(bytes)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, VaultError> {
        let mut cursor = 0;
        if take(bytes, &mut cursor, VALUE_ENVELOPE_MAGIC.len())? != VALUE_ENVELOPE_MAGIC {
            return Err(VaultError::InvalidEnvelope);
        }
        let version = take(bytes, &mut cursor, 1)?[0];
        if version != 1 {
            return Err(VaultError::UnsupportedVersion);
        }
        let key_id_len = u16::from_be_bytes(
            take(bytes, &mut cursor, 2)?
                .try_into()
                .map_err(|_| VaultError::InvalidEnvelope)?,
        ) as usize;
        if key_id_len == 0 || key_id_len > MAX_KEY_ID_BYTES {
            return Err(VaultError::InvalidEnvelope);
        }
        let key_id = std::str::from_utf8(take(bytes, &mut cursor, key_id_len)?)
            .map_err(|_| VaultError::InvalidEnvelope)?
            .to_owned();
        if key_id.as_bytes().contains(&0) {
            return Err(VaultError::InvalidEnvelope);
        }
        let key_nonce = take(bytes, &mut cursor, 12)?
            .try_into()
            .map_err(|_| VaultError::InvalidEnvelope)?;
        let wrapped_key_len = u32::from_be_bytes(
            take(bytes, &mut cursor, 4)?
                .try_into()
                .map_err(|_| VaultError::InvalidEnvelope)?,
        ) as usize;
        if wrapped_key_len != RECOVERY_KEY_BYTES + ring::aead::AES_256_GCM.tag_len() {
            return Err(VaultError::InvalidEnvelope);
        }
        let wrapped_key = take(bytes, &mut cursor, wrapped_key_len)?.to_vec();
        let value_nonce = take(bytes, &mut cursor, 12)?
            .try_into()
            .map_err(|_| VaultError::InvalidEnvelope)?;
        let ciphertext_len = u32::from_be_bytes(
            take(bytes, &mut cursor, 4)?
                .try_into()
                .map_err(|_| VaultError::InvalidEnvelope)?,
        ) as usize;
        if ciphertext_len < ring::aead::AES_256_GCM.tag_len()
            || ciphertext_len > MAX_ENVELOPE_CIPHERTEXT_BYTES
        {
            return Err(VaultError::InvalidEnvelope);
        }
        let ciphertext = take(bytes, &mut cursor, ciphertext_len)?.to_vec();
        if cursor != bytes.len() {
            return Err(VaultError::InvalidEnvelope);
        }
        Ok(Self {
            version,
            key_id,
            key_nonce,
            wrapped_key,
            value_nonce,
            ciphertext,
        })
    }
}

/// Passphrase-wrapped master key for offline recovery. The passphrase-derived
/// key is never stored in the envelope.
pub struct RecoveryEnvelope {
    version: u8,
    salt: [u8; RECOVERY_SALT_BYTES],
    nonce: [u8; RECOVERY_NONCE_BYTES],
    ciphertext: Vec<u8>,
}

impl RecoveryEnvelope {
    pub fn version(&self) -> u8 {
        self.version
    }

    pub fn salt(&self) -> &[u8; RECOVERY_SALT_BYTES] {
        &self.salt
    }

    pub fn ciphertext(&self) -> &[u8] {
        &self.ciphertext
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>, VaultError> {
        let ciphertext_len =
            u32::try_from(self.ciphertext.len()).map_err(|_| VaultError::InvalidEnvelope)?;
        let mut bytes =
            Vec::with_capacity(5 + self.salt.len() + self.nonce.len() + 4 + self.ciphertext.len());
        bytes.extend_from_slice(RECOVERY_ENVELOPE_MAGIC);
        bytes.push(self.version);
        bytes.extend_from_slice(&self.salt);
        bytes.extend_from_slice(&self.nonce);
        bytes.extend_from_slice(&ciphertext_len.to_be_bytes());
        bytes.extend_from_slice(&self.ciphertext);
        Ok(bytes)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, VaultError> {
        let mut cursor = 0;
        if take(bytes, &mut cursor, RECOVERY_ENVELOPE_MAGIC.len())? != RECOVERY_ENVELOPE_MAGIC {
            return Err(VaultError::InvalidEnvelope);
        }
        let version = take(bytes, &mut cursor, 1)?[0];
        if version != 1 {
            return Err(VaultError::UnsupportedVersion);
        }
        let salt = take(bytes, &mut cursor, RECOVERY_SALT_BYTES)?
            .try_into()
            .map_err(|_| VaultError::InvalidEnvelope)?;
        let nonce = take(bytes, &mut cursor, RECOVERY_NONCE_BYTES)?
            .try_into()
            .map_err(|_| VaultError::InvalidEnvelope)?;
        let ciphertext_len = u32::from_be_bytes(
            take(bytes, &mut cursor, 4)?
                .try_into()
                .map_err(|_| VaultError::InvalidEnvelope)?,
        ) as usize;
        if ciphertext_len != RECOVERY_KEY_BYTES + ring::aead::AES_256_GCM.tag_len() {
            return Err(VaultError::InvalidEnvelope);
        }
        let ciphertext = take(bytes, &mut cursor, ciphertext_len)?.to_vec();
        if cursor != bytes.len() {
            return Err(VaultError::InvalidEnvelope);
        }
        Ok(Self {
            version,
            salt,
            nonce,
            ciphertext,
        })
    }
}

/// One encrypted item plus the public context needed to authenticate it during
/// recovery. Context is not secret and remains authenticated as AEAD data.
pub struct BackupEntry {
    context: VaultContext,
    envelope: EncryptedEnvelope,
}

impl BackupEntry {
    pub fn new(context: VaultContext, envelope: EncryptedEnvelope) -> Self {
        Self { context, envelope }
    }

    pub fn context(&self) -> &VaultContext {
        &self.context
    }

    pub fn envelope(&self) -> &EncryptedEnvelope {
        &self.envelope
    }
}

/// Portable encrypted backup. The included recovery envelope contains no
/// plaintext master key; entries contain only encrypted records.
pub struct VaultBackup {
    recovery_context: VaultContext,
    recovery: RecoveryEnvelope,
    entries: Vec<BackupEntry>,
}

impl VaultBackup {
    pub fn new(
        recovery_context: VaultContext,
        recovery: RecoveryEnvelope,
        entries: Vec<BackupEntry>,
    ) -> Result<Self, VaultError> {
        validate_backup_entries(&entries)?;
        Ok(Self {
            recovery_context,
            recovery,
            entries,
        })
    }

    pub fn recovery_context(&self) -> &VaultContext {
        &self.recovery_context
    }

    pub fn recovery(&self) -> &RecoveryEnvelope {
        &self.recovery
    }

    pub fn entries(&self) -> &[BackupEntry] {
        &self.entries
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>, VaultError> {
        validate_backup_entries(&self.entries)?;
        let recovery_bytes = self.recovery.to_bytes()?;
        let recovery_len =
            u32::try_from(recovery_bytes.len()).map_err(|_| VaultError::InvalidEnvelope)?;
        let entry_count =
            u32::try_from(self.entries.len()).map_err(|_| VaultError::InvalidEnvelope)?;
        let mut bytes = Vec::new();
        bytes.extend_from_slice(BACKUP_MAGIC);
        bytes.push(1);
        append_context(&mut bytes, &self.recovery_context)?;
        bytes.extend_from_slice(&recovery_len.to_be_bytes());
        bytes.extend_from_slice(&recovery_bytes);
        bytes.extend_from_slice(&entry_count.to_be_bytes());
        for entry in &self.entries {
            append_context(&mut bytes, &entry.context)?;
            let envelope = entry.envelope.to_bytes()?;
            let envelope_len =
                u32::try_from(envelope.len()).map_err(|_| VaultError::InvalidEnvelope)?;
            bytes.extend_from_slice(&envelope_len.to_be_bytes());
            bytes.extend_from_slice(&envelope);
            if bytes.len() > MAX_BACKUP_BYTES {
                return Err(VaultError::InvalidEnvelope);
            }
        }
        if bytes.len() > MAX_BACKUP_BYTES {
            return Err(VaultError::InvalidEnvelope);
        }
        Ok(bytes)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, VaultError> {
        if bytes.len() > MAX_BACKUP_BYTES {
            return Err(VaultError::InvalidEnvelope);
        }
        let mut cursor = 0;
        if take(bytes, &mut cursor, BACKUP_MAGIC.len())? != BACKUP_MAGIC {
            return Err(VaultError::InvalidEnvelope);
        }
        let version = take(bytes, &mut cursor, 1)?[0];
        if version != 1 {
            return Err(VaultError::UnsupportedVersion);
        }
        let recovery_context = take_context(bytes, &mut cursor)?;
        let recovery_len = take_u32(bytes, &mut cursor)? as usize;
        let recovery = RecoveryEnvelope::from_bytes(take(bytes, &mut cursor, recovery_len)?)?;
        let entry_count = take_u32(bytes, &mut cursor)? as usize;
        if entry_count > MAX_BACKUP_ENTRIES {
            return Err(VaultError::InvalidEnvelope);
        }
        let mut entries = Vec::with_capacity(entry_count);
        for _ in 0..entry_count {
            let context = take_context(bytes, &mut cursor)?;
            let envelope_len = take_u32(bytes, &mut cursor)? as usize;
            let envelope = EncryptedEnvelope::from_bytes(take(bytes, &mut cursor, envelope_len)?)?;
            entries.push(BackupEntry { context, envelope });
        }
        if cursor != bytes.len() {
            return Err(VaultError::InvalidEnvelope);
        }
        Self::new(recovery_context, recovery, entries)
    }
}

fn validate_backup_entries(entries: &[BackupEntry]) -> Result<(), VaultError> {
    if entries.len() > MAX_BACKUP_ENTRIES {
        return Err(VaultError::InvalidEnvelope);
    }
    for (index, entry) in entries.iter().enumerate() {
        if entries[..index]
            .iter()
            .any(|prior| prior.context == entry.context)
        {
            return Err(VaultError::InvalidEnvelope);
        }
    }
    Ok(())
}

fn append_context(bytes: &mut Vec<u8>, context: &VaultContext) -> Result<(), VaultError> {
    for value in [&context.owner, &context.record, &context.purpose] {
        let length = u16::try_from(value.len()).map_err(|_| VaultError::InvalidContext)?;
        bytes.extend_from_slice(&length.to_be_bytes());
        bytes.extend_from_slice(value.as_bytes());
    }
    Ok(())
}

fn take_context(bytes: &[u8], cursor: &mut usize) -> Result<VaultContext, VaultError> {
    let mut parts = Vec::with_capacity(3);
    for _ in 0..3 {
        let length = u16::from_be_bytes(
            take(bytes, cursor, 2)?
                .try_into()
                .map_err(|_| VaultError::InvalidEnvelope)?,
        ) as usize;
        if length == 0 || length > 1024 {
            return Err(VaultError::InvalidEnvelope);
        }
        parts.push(
            std::str::from_utf8(take(bytes, cursor, length)?)
                .map_err(|_| VaultError::InvalidEnvelope)?
                .to_owned(),
        );
    }
    VaultContext::new(parts.remove(0), parts.remove(0), parts.remove(0))
}

fn take_u32(bytes: &[u8], cursor: &mut usize) -> Result<u32, VaultError> {
    Ok(u32::from_be_bytes(
        take(bytes, cursor, 4)?
            .try_into()
            .map_err(|_| VaultError::InvalidEnvelope)?,
    ))
}

impl fmt::Debug for RecoveryEnvelope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecoveryEnvelope")
            .field("version", &self.version)
            .field("salt", &"[REDACTED]")
            .field("nonce", &"[REDACTED]")
            .field("ciphertext", &"[REDACTED]")
            .finish()
    }
}

impl fmt::Debug for EncryptedEnvelope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EncryptedEnvelope")
            .field("version", &self.version)
            .field("key_id", &self.key_id)
            .field("wrapped_key", &"[REDACTED]")
            .field("ciphertext", &"[REDACTED]")
            .finish()
    }
}

/// Encrypts a value with a fresh per-item data key, then wraps that key with
/// the caller's 256-bit key. Callers must keep the master key outside the
/// agent/model process and persist only the returned envelope.
pub fn encrypt(
    master_key: &[u8],
    key_id: impl Into<String>,
    context: &VaultContext,
    plaintext: &[u8],
) -> Result<EncryptedEnvelope, VaultError> {
    let key_id = key_id.into();
    validate_master_key(master_key)?;
    validate_key_id(&key_id)?;

    let mut data_key = Zeroizing::new([0_u8; 32]);
    let mut key_nonce = [0_u8; 12];
    let mut value_nonce = [0_u8; 12];
    ring::rand::SystemRandom::new()
        .fill(&mut data_key[..])
        .and_then(|_| ring::rand::SystemRandom::new().fill(&mut key_nonce))
        .and_then(|_| ring::rand::SystemRandom::new().fill(&mut value_nonce))
        .map_err(|_| VaultError::AuthenticationFailed)?;

    let wrapped_key = seal(
        master_key,
        &key_nonce,
        &context.data_key_aad(),
        &data_key[..],
    )?;
    let mut value_aad = context.value_aad(&key_id);
    let ciphertext = seal(&data_key[..], &value_nonce, &value_aad, plaintext)?;
    data_key.zeroize();
    value_aad.zeroize();

    Ok(EncryptedEnvelope {
        version: 1,
        key_id,
        key_nonce,
        wrapped_key,
        value_nonce,
        ciphertext,
    })
}

/// Decrypts only when version, key and all owner/record/purpose context match.
/// Plaintext is zeroized when the returned value is dropped.
pub fn decrypt(
    master_key: &[u8],
    expected_key_id: &str,
    context: &VaultContext,
    envelope: &EncryptedEnvelope,
) -> Result<zeroize::Zeroizing<Vec<u8>>, VaultError> {
    validate_master_key(master_key)?;
    if envelope.version != 1 {
        return Err(VaultError::UnsupportedVersion);
    }
    if envelope.key_id != expected_key_id {
        return Err(VaultError::AuthenticationFailed);
    }

    let data_key = Zeroizing::new(open(
        master_key,
        &envelope.key_nonce,
        &context.data_key_aad(),
        &envelope.wrapped_key,
    )?);
    if data_key.len() != 32 {
        return Err(VaultError::AuthenticationFailed);
    }
    let mut value_aad = context.value_aad(expected_key_id);
    let plaintext = open(
        &data_key,
        &envelope.value_nonce,
        &value_aad,
        &envelope.ciphertext,
    )?;
    value_aad.zeroize();
    Ok(Zeroizing::new(plaintext))
}

/// Re-encrypts one record under a new master key and key identifier.
///
/// The old envelope is left untouched. The caller must persist the returned
/// envelope atomically and retain the old key until every record has rotated.
pub fn rotate_envelope(
    old_master_key: &[u8],
    new_master_key: &[u8],
    new_key_id: impl Into<String>,
    context: &VaultContext,
    envelope: &EncryptedEnvelope,
) -> Result<EncryptedEnvelope, VaultError> {
    let plaintext = decrypt(old_master_key, &envelope.key_id, context, envelope)?;
    encrypt(new_master_key, new_key_id, context, &plaintext)
}

/// Wraps a vault master key using a passphrase-derived AES-256-GCM key.
///
/// The resulting recovery envelope is independent of TPM state. Callers must
/// collect the passphrase through a private prompt and store this envelope
/// separately from the TPM-sealed key and encrypted records.
pub fn seal_recovery_key(
    master_key: &[u8],
    passphrase: &[u8],
    context: &VaultContext,
) -> Result<RecoveryEnvelope, VaultError> {
    validate_master_key(master_key)?;
    validate_recovery_passphrase(passphrase)?;

    let mut salt = [0_u8; RECOVERY_SALT_BYTES];
    let mut nonce = [0_u8; RECOVERY_NONCE_BYTES];
    let random = ring::rand::SystemRandom::new();
    random
        .fill(&mut salt)
        .and_then(|_| random.fill(&mut nonce))
        .map_err(|_| VaultError::AuthenticationFailed)?;

    let iterations =
        NonZeroU32::new(RECOVERY_PBKDF2_ITERATIONS).ok_or(VaultError::InvalidEnvelope)?;
    let mut wrapping_key = Zeroizing::new([0_u8; RECOVERY_KEY_BYTES]);
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA256,
        iterations,
        &salt,
        passphrase,
        &mut wrapping_key[..],
    );
    let mut aad = encode_context(b"atlas-keep/recovery/v1", context);
    let ciphertext = seal(&wrapping_key[..], &nonce, &aad, master_key)?;
    wrapping_key.zeroize();
    aad.zeroize();

    Ok(RecoveryEnvelope {
        version: 1,
        salt,
        nonce,
        ciphertext,
    })
}

/// Recovers a master key from a passphrase-wrapped recovery envelope.
pub fn open_recovery_key(
    passphrase: &[u8],
    context: &VaultContext,
    envelope: &RecoveryEnvelope,
) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    validate_recovery_passphrase(passphrase)?;
    if envelope.version != 1 {
        return Err(VaultError::UnsupportedVersion);
    }
    if envelope.ciphertext.len() < ring::aead::AES_256_GCM.tag_len() {
        return Err(VaultError::InvalidEnvelope);
    }

    let iterations =
        NonZeroU32::new(RECOVERY_PBKDF2_ITERATIONS).ok_or(VaultError::InvalidEnvelope)?;
    let mut wrapping_key = Zeroizing::new([0_u8; RECOVERY_KEY_BYTES]);
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA256,
        iterations,
        &envelope.salt,
        passphrase,
        &mut wrapping_key[..],
    );
    let mut aad = encode_context(b"atlas-keep/recovery/v1", context);
    let recovered_key = Zeroizing::new(open(
        &wrapping_key[..],
        &envelope.nonce,
        &aad,
        &envelope.ciphertext,
    )?);
    wrapping_key.zeroize();
    aad.zeroize();
    if recovered_key.len() != RECOVERY_KEY_BYTES {
        return Err(VaultError::AuthenticationFailed);
    }
    Ok(recovered_key)
}

fn validate_recovery_passphrase(passphrase: &[u8]) -> Result<(), VaultError> {
    if !(MIN_RECOVERY_PASSPHRASE_BYTES..=MAX_RECOVERY_PASSPHRASE_BYTES).contains(&passphrase.len())
    {
        return Err(VaultError::InvalidPassphrase);
    }
    Ok(())
}

fn take<'a>(bytes: &'a [u8], cursor: &mut usize, length: usize) -> Result<&'a [u8], VaultError> {
    let end = cursor
        .checked_add(length)
        .ok_or(VaultError::InvalidEnvelope)?;
    let value = bytes.get(*cursor..end).ok_or(VaultError::InvalidEnvelope)?;
    *cursor = end;
    Ok(value)
}

pub(crate) fn validate_key_id(key_id: &str) -> Result<(), VaultError> {
    if key_id.is_empty() || key_id.len() > MAX_KEY_ID_BYTES || key_id.as_bytes().contains(&0) {
        return Err(VaultError::InvalidContext);
    }
    Ok(())
}

fn validate_master_key(master_key: &[u8]) -> Result<(), VaultError> {
    if master_key.len() == 32 {
        Ok(())
    } else {
        Err(VaultError::InvalidMasterKey)
    }
}

fn seal(key: &[u8], nonce: &[u8; 12], aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, VaultError> {
    let key = ring::aead::LessSafeKey::new(
        ring::aead::UnboundKey::new(&ring::aead::AES_256_GCM, key)
            .map_err(|_| VaultError::InvalidMasterKey)?,
    );
    let mut in_out = plaintext.to_vec();
    key.seal_in_place_append_tag(
        ring::aead::Nonce::assume_unique_for_key(*nonce),
        ring::aead::Aad::from(aad),
        &mut in_out,
    )
    .map_err(|_| VaultError::AuthenticationFailed)?;
    Ok(in_out)
}

fn open(
    key: &[u8],
    nonce: &[u8; 12],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, VaultError> {
    let key = ring::aead::LessSafeKey::new(
        ring::aead::UnboundKey::new(&ring::aead::AES_256_GCM, key)
            .map_err(|_| VaultError::InvalidMasterKey)?,
    );
    let mut in_out = ciphertext.to_vec();
    let plaintext_len = key
        .open_in_place(
            ring::aead::Nonce::assume_unique_for_key(*nonce),
            ring::aead::Aad::from(aad),
            &mut in_out,
        )
        .map_err(|_| VaultError::AuthenticationFailed)?
        .len();
    in_out.truncate(plaintext_len);
    Ok(in_out)
}

fn encode_context(domain: &[u8], context: &VaultContext) -> Vec<u8> {
    let mut encoded = Vec::new();
    append_part(&mut encoded, domain);
    append_part(&mut encoded, context.owner.as_bytes());
    append_part(&mut encoded, context.record.as_bytes());
    append_part(&mut encoded, context.purpose.as_bytes());
    encoded
}

fn append_part(encoded: &mut Vec<u8>, part: &[u8]) {
    encoded.extend_from_slice(&(part.len() as u64).to_be_bytes());
    encoded.extend_from_slice(part);
}

#[cfg(test)]
mod tests {
    use super::{decrypt, encrypt, open_recovery_key, seal_recovery_key, VaultContext, VaultError};

    #[test]
    fn ciphertext_tampering_fails_authentication() {
        let key = [0x62; 32];
        let context =
            VaultContext::new("owner", "record-1", "login-password").expect("valid context");
        let mut envelope =
            encrypt(&key, "key-1", &context, b"private value").expect("encrypt value");
        let last = envelope
            .ciphertext
            .last_mut()
            .expect("GCM ciphertext includes an authentication tag");
        *last ^= 1;

        assert_eq!(
            decrypt(&key, "key-1", &context, &envelope).err(),
            Some(VaultError::AuthenticationFailed)
        );
    }

    #[test]
    fn recovery_ciphertext_tampering_fails_authentication() {
        let master_key = [0x63; 32];
        let passphrase = b"test-only recovery phrase with enough entropy";
        let context =
            VaultContext::new("owner", "master-key-v1", "recovery").expect("valid context");
        let mut envelope =
            seal_recovery_key(&master_key, passphrase, &context).expect("seal recovery key");
        let last = envelope
            .ciphertext
            .last_mut()
            .expect("GCM ciphertext includes an authentication tag");
        *last ^= 1;

        assert_eq!(
            open_recovery_key(passphrase, &context, &envelope).err(),
            Some(VaultError::AuthenticationFailed)
        );
    }
}
