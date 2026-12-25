use std::fmt;

use ring::rand::SecureRandom;
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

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
    if key_id.is_empty() || key_id.as_bytes().contains(&0) {
        return Err(VaultError::InvalidContext);
    }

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
    use super::{decrypt, encrypt, VaultContext, VaultError};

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
}
