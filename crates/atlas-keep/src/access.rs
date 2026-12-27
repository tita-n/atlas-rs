use std::ffi::OsStr;
use std::io;
use std::time::Instant;

use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

use crate::{
    open_recovery_key, KeyLoadError, MasterKey, StoreError, Vault, VaultContext, VaultError,
    VaultSessionError, VaultStore,
};

/// Fixed recovery context record identifier for the vault master key.
pub const RECOVERY_CONTEXT_RECORD: &str = "master-key-v1";
/// Fixed recovery context purpose for the vault master key.
pub const RECOVERY_CONTEXT_PURPOSE: &str = "recovery";
/// Environment variable systemd sets to the read-only credential directory.
pub const CREDENTIALS_DIRECTORY_ENV: &str = "CREDENTIALS_DIRECTORY";

/// Prompt failures deliberately carry no payload. A caller-supplied reason
/// could contain keyed input or terminal output and must never reach logs,
/// model errors, or Debug representations.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum PromptError {
    #[error("secret prompt is unavailable")]
    Unavailable,
}

/// Owner-only prompt abstraction. Implementations must read without echo and
/// must not log or echo the returned bytes.
pub trait SecretPrompt {
    fn read_secret(&self, label: &str) -> Result<Zeroizing<Vec<u8>>, PromptError>;
}

/// Terminal prompt using the maintained `rpassword` crate. Input is hidden
/// while typed and the temporary string is zeroized immediately.
#[derive(Debug, Default)]
pub struct TerminalPrompt;

impl SecretPrompt for TerminalPrompt {
    fn read_secret(&self, label: &str) -> Result<Zeroizing<Vec<u8>>, PromptError> {
        let mut value = rpassword::prompt_password(format!("{label}: "))
            .map_err(|_| PromptError::Unavailable)?;
        let bytes = Zeroizing::new(value.as_bytes().to_vec());
        value.zeroize();
        Ok(bytes)
    }
}

/// Where the unlocked vault master key came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnlockSource {
    SystemdCredential,
    RecoveryPassphrase,
}

/// Result of opening a vault with failover from the systemd/TPM-sealed
/// credential to the passphrase recovery envelope.
pub struct OpenedVault {
    pub vault: Vault,
    pub source: UnlockSource,
}

#[derive(Debug, Error)]
pub enum VaultAccessError {
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error(transparent)]
    Session(#[from] VaultSessionError),
    #[error(transparent)]
    KeyLoad(#[from] KeyLoadError),
    #[error(transparent)]
    Recovery(#[from] VaultError),
    #[error(transparent)]
    Prompt(#[from] PromptError),
    #[error("no passphrase recovery envelope exists for this vault")]
    RecoveryUnavailable,
}

impl VaultContext {
    /// Standard recovery context for a vault owned by `owner`.
    pub fn recovery(owner: &str) -> Result<Self, VaultError> {
        Self::new(owner, RECOVERY_CONTEXT_RECORD, RECOVERY_CONTEXT_PURPOSE)
    }
}

/// Returns the fixed recovery context for `owner`.
pub fn recovery_context(owner: &str) -> Result<VaultContext, VaultError> {
    VaultContext::recovery(owner)
}

/// Opens an initialized vault, first trying the systemd-delivered master key
/// (decrypted by `LoadCredentialEncrypted=` from TPM2) and falling back to the
/// passphrase recovery envelope only when the hardware credential is missing,
/// mismatched, or malformed. Unsafe credential files/directories fail closed
/// and never trigger a downgrade to passphrase entry.
pub fn open_vault_with_failover(
    vault_root: &std::path::Path,
    owner: &str,
    credential_directory: Option<&OsStr>,
    prompt: &impl SecretPrompt,
    now: Instant,
) -> Result<OpenedVault, VaultAccessError> {
    match MasterKey::load_systemd_credential(credential_directory) {
        Ok(key) => {
            let store = VaultStore::open(vault_root)?;
            match Vault::open(store, owner, key, now) {
                Ok(vault) => {
                    return Ok(OpenedVault {
                        vault,
                        source: UnlockSource::SystemdCredential,
                    });
                }
                Err(VaultSessionError::KeyMismatch) => {}
                Err(VaultSessionError::Vault(VaultError::AuthenticationFailed)) => {}
                Err(error) => return Err(error.into()),
            }
        }
        Err(KeyLoadError::MissingCredentialDirectory) => {}
        Err(KeyLoadError::Io(error)) if error.kind() == io::ErrorKind::NotFound => {}
        Err(KeyLoadError::InvalidCredentialLength) => {}
        Err(error) => return Err(error.into()),
    }

    let store = VaultStore::open(vault_root)?;
    let recovery = match store.load_recovery() {
        Ok(envelope) => envelope,
        Err(StoreError::Io(error)) if error.kind() == io::ErrorKind::NotFound => {
            return Err(VaultAccessError::RecoveryUnavailable);
        }
        Err(error) => return Err(error.into()),
    };
    let context = recovery_context(owner)?;
    let passphrase = prompt.read_secret("Keep recovery passphrase")?;
    let key_bytes = open_recovery_key(&passphrase, &context, &recovery)?;
    let key = MasterKey::from_bytes(&key_bytes)?;
    let store = VaultStore::open(vault_root)?;
    let vault = Vault::open(store, owner, key, now)?;
    Ok(OpenedVault {
        vault,
        source: UnlockSource::RecoveryPassphrase,
    })
}

/// Installs or replaces the passphrase recovery envelope for an initialized,
/// unlocked vault. The caller must already have validated the master key and
/// collected the passphrase through an owner-only masked prompt.
pub fn install_recovery_passphrase(
    vault_root: &std::path::Path,
    owner: &str,
    master_key: MasterKey,
    passphrase: &[u8],
    now: Instant,
) -> Result<(), VaultAccessError> {
    let store = VaultStore::open(vault_root)?;
    let mut vault = Vault::open(store, owner, master_key, now)?;
    vault.install_recovery_envelope(passphrase)?;
    Ok(())
}

/// Verifies that a recovery passphrase unlocks the vault's actual key check.
/// This never modifies the vault and never logs or returns the passphrase or
/// recovered master key.
pub fn verify_recovery_passphrase(
    vault_root: &std::path::Path,
    owner: &str,
    passphrase: &[u8],
    now: Instant,
) -> Result<(), VaultAccessError> {
    let store = VaultStore::open(vault_root)?;
    let recovery = match store.load_recovery() {
        Ok(envelope) => envelope,
        Err(StoreError::Io(error)) if error.kind() == io::ErrorKind::NotFound => {
            return Err(VaultAccessError::RecoveryUnavailable);
        }
        Err(error) => return Err(error.into()),
    };
    let context = recovery_context(owner)?;
    let key_bytes = open_recovery_key(passphrase, &context, &recovery)?;
    let key = MasterKey::from_bytes(&key_bytes)?;
    let _vault = Vault::open(store, owner, key, now)?;
    Ok(())
}

/// Returns systemd's `$CREDENTIALS_DIRECTORY` when set and non-empty.
pub fn systemd_credential_directory() -> Option<std::ffi::OsString> {
    let value = std::env::var_os(CREDENTIALS_DIRECTORY_ENV)?;
    if value.is_empty() {
        None
    } else {
        Some(value)
    }
}
