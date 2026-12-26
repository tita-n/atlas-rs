use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

use crate::{Origin, Vault, VaultContext, VaultSessionError};

const SECRET_CATALOG_RECORD: &str = "secret-catalog";
const SECRET_CATALOG_PURPOSE: &str = "keep-secret-catalog";
const SECRET_ITEM_PURPOSE: &str = "keep-secret-item";
const MAX_LABEL_BYTES: usize = 128;
const MAX_SECRET_BYTES: usize = 16 * 1024;

#[derive(Debug, Error)]
pub enum SecretError {
    #[error("secret item field is invalid")]
    InvalidField,
    #[error("secret item identifier already exists")]
    DuplicateItem,
    #[error("secret item was not found")]
    NotFound,
    #[error("secret item kind does not support this operation")]
    WrongKind,
    #[error("vault is locked or unavailable")]
    Vault(#[from] VaultSessionError),
    #[error("secret catalog is malformed")]
    MalformedCatalog,
    #[error("secret item serialization failed")]
    Serialization,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecretKind {
    Login,
    Otp,
    Card,
    SshKey,
    ResetLink,
    EmailCode,
    SmsCode,
    ApiKey,
}

/// Safe item reference shown to the model. It never contains a value, full
/// card number, OTP seed, code, link, password or key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecretRef {
    pub id: String,
    pub kind: SecretKind,
    pub label: String,
    pub origin: Option<Origin>,
    pub card_last4: Option<String>,
}

/// Plaintext secret item. Intentionally has no `Clone`, `Serialize` or
/// `Debug`; the secret field zeroizes when dropped.
pub struct SecretItem {
    id: String,
    kind: SecretKind,
    label: String,
    origin: Option<Origin>,
    username: Option<String>,
    expiry: Option<String>,
    secret: Zeroizing<String>,
}

impl SecretItem {
    /// Only Keep-internal code may construct an item from plaintext; external
    /// callers must use the masked owner prompt and stored-item loading paths.
    pub(crate) fn new(
        id: impl Into<String>,
        kind: SecretKind,
        label: impl Into<String>,
        origin: Option<Origin>,
        username: Option<String>,
        expiry: Option<String>,
        secret: impl Into<String>,
    ) -> Result<Self, SecretError> {
        let item = Self {
            id: id.into(),
            kind,
            label: label.into(),
            origin,
            username,
            expiry,
            secret: Zeroizing::new(secret.into()),
        };
        item.validate()?;
        Ok(item)
    }

    pub fn id(&self) -> &str {
        &self.id
    }

    pub fn kind(&self) -> SecretKind {
        self.kind
    }

    pub fn origin(&self) -> Option<&Origin> {
        self.origin.as_ref()
    }

    pub fn username(&self) -> Option<&str> {
        self.username.as_deref()
    }

    pub fn expiry(&self) -> Option<&str> {
        self.expiry.as_deref()
    }

    pub fn secret_bytes(&self) -> &[u8] {
        self.secret.as_bytes()
    }

    pub fn secret_str(&self) -> &str {
        &self.secret
    }

    pub fn card_last4(&self) -> Option<String> {
        (self.kind == SecretKind::Card).then(|| {
            let characters: Vec<char> = self.secret.chars().collect();
            characters[characters.len() - 4..].iter().collect()
        })
    }

    pub fn to_ref(&self) -> SecretRef {
        SecretRef {
            id: self.id.clone(),
            kind: self.kind,
            label: self.label.clone(),
            origin: self.origin.clone(),
            card_last4: self.card_last4(),
        }
    }

    fn validate(&self) -> Result<(), SecretError> {
        validate_id(&self.id)?;
        validate_text(&self.label, MAX_LABEL_BYTES)?;
        if let Some(username) = &self.username {
            validate_text(username, MAX_LABEL_BYTES)?;
        }
        if let Some(expiry) = &self.expiry {
            validate_text(expiry, 32)?;
        }
        if self.secret.is_empty()
            || self.secret.len() > MAX_SECRET_BYTES
            || self.secret.chars().any(|character| character == '\0')
        {
            return Err(SecretError::InvalidField);
        }
        if matches!(
            self.kind,
            SecretKind::Login
                | SecretKind::Otp
                | SecretKind::ResetLink
                | SecretKind::EmailCode
                | SecretKind::SmsCode
                | SecretKind::ApiKey
                | SecretKind::SshKey
        ) && self.secret.is_empty()
        {
            return Err(SecretError::InvalidField);
        }
        if self.kind == SecretKind::Card {
            let digits = self.secret.as_bytes();
            if digits.len() < 4 || digits.len() > 19 || !digits.iter().all(u8::is_ascii_digit) {
                return Err(SecretError::InvalidField);
            }
            if self.expiry.is_none() {
                return Err(SecretError::InvalidField);
            }
        }
        if self.kind == SecretKind::Otp {
            // Base32 TOTP seed, optionally separated by spaces or hyphens.
            let normalized: Vec<u8> = self
                .secret
                .bytes()
                .filter(|byte| !matches!(*byte, b' ' | b'-'))
                .map(|byte| byte.to_ascii_uppercase())
                .collect();
            let valid_base32 = !normalized.is_empty()
                && normalized.len() <= 128
                && normalized.iter().all(|byte| {
                    byte.is_ascii_uppercase() || byte.is_ascii_digit() || *byte == b'='
                });
            if !valid_base32 {
                return Err(SecretError::InvalidField);
            }
        }
        Ok(())
    }
}

impl fmt::Debug for SecretItem {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SecretItem")
            .field("id", &self.id)
            .field("kind", &self.kind)
            .field("label", &self.label)
            .field("origin", &self.origin)
            .field("secret", &"[REDACTED]")
            .finish()
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredItem {
    id: String,
    kind: SecretKind,
    label: String,
    origin: Option<Origin>,
    username: Option<String>,
    expiry: Option<String>,
    secret: String,
}

impl StoredItem {
    fn from_item(item: &SecretItem) -> Self {
        Self {
            id: item.id.clone(),
            kind: item.kind,
            label: item.label.clone(),
            origin: item.origin.clone(),
            username: item.username.clone(),
            expiry: item.expiry.clone(),
            secret: item.secret.to_string(),
        }
    }

    fn into_item(mut self) -> Result<SecretItem, SecretError> {
        let secret = Zeroizing::new(std::mem::take(&mut self.secret));
        SecretItem::new(
            std::mem::take(&mut self.id),
            self.kind,
            std::mem::take(&mut self.label),
            self.origin.take(),
            self.username.take(),
            self.expiry.take(),
            secret.as_str(),
        )
    }
}

impl Drop for StoredItem {
    fn drop(&mut self) {
        self.secret.zeroize();
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredCatalog {
    version: u8,
    items: BTreeMap<String, SecretRef>,
}

impl StoredCatalog {
    fn empty() -> Self {
        Self {
            version: 1,
            items: BTreeMap::new(),
        }
    }
}

/// Encrypted secret catalog over the Keep vault. Secret values are stored in
/// per-item encrypted envelopes and are never part of `SecretRef`.
pub struct SecretVault<'a> {
    vault: &'a mut Vault,
}

impl<'a> SecretVault<'a> {
    pub fn new(vault: &'a mut Vault) -> Self {
        Self { vault }
    }

    pub fn add_item(&mut self, item: SecretItem) -> Result<SecretRef, SecretError> {
        let mut catalog = self.load_catalog()?;
        if catalog.items.contains_key(&item.id) {
            return Err(SecretError::DuplicateItem);
        }
        let stored = StoredItem::from_item(&item);
        let plaintext =
            Zeroizing::new(serde_json::to_vec(&stored).map_err(|_| SecretError::Serialization)?);
        drop(stored);
        let context = self.item_context(&item.id)?;
        self.vault
            .put_record(&context, &plaintext, std::time::Instant::now())?;
        let reference = item.to_ref();
        catalog.items.insert(item.id.clone(), reference.clone());
        self.save_catalog(&catalog)?;
        Ok(reference)
    }

    pub fn list_refs(&mut self) -> Result<Vec<SecretRef>, SecretError> {
        let catalog = self.load_catalog()?;
        Ok(catalog.items.into_values().collect())
    }

    pub fn load_item(&mut self, id: &str) -> Result<SecretItem, SecretError> {
        validate_id(id)?;
        let catalog = self.load_catalog()?;
        if !catalog.items.contains_key(id) {
            return Err(SecretError::NotFound);
        }
        let context = self.item_context(id)?;
        let plaintext = self.vault.get_record(&context, std::time::Instant::now())?;
        let stored: StoredItem =
            serde_json::from_slice(&plaintext).map_err(|_| SecretError::MalformedCatalog)?;
        stored.into_item()
    }

    fn load_catalog(&mut self) -> Result<StoredCatalog, SecretError> {
        let context = self.catalog_context()?;
        match self.vault.get_record(&context, std::time::Instant::now()) {
            Ok(plaintext) => {
                let catalog: StoredCatalog = serde_json::from_slice(&plaintext)
                    .map_err(|_| SecretError::MalformedCatalog)?;
                if catalog.version != 1 {
                    return Err(SecretError::MalformedCatalog);
                }
                Ok(catalog)
            }
            Err(VaultSessionError::Vault(crate::VaultError::AuthenticationFailed)) => {
                Err(SecretError::MalformedCatalog)
            }
            Err(VaultSessionError::Store(crate::StoreError::Io(error)))
                if error.kind() == std::io::ErrorKind::NotFound =>
            {
                Ok(StoredCatalog::empty())
            }
            Err(error) => Err(error.into()),
        }
    }

    fn save_catalog(&mut self, catalog: &StoredCatalog) -> Result<(), SecretError> {
        let context = self.catalog_context()?;
        let plaintext =
            Zeroizing::new(serde_json::to_vec(catalog).map_err(|_| SecretError::Serialization)?);
        self.vault
            .put_record(&context, &plaintext, std::time::Instant::now())?;
        Ok(())
    }

    fn catalog_context(&self) -> Result<VaultContext, SecretError> {
        VaultContext::new(
            self.vault.owner(),
            SECRET_CATALOG_RECORD,
            SECRET_CATALOG_PURPOSE,
        )
        .map_err(|_| SecretError::InvalidField)
    }

    fn item_context(&self, id: &str) -> Result<VaultContext, SecretError> {
        VaultContext::new(
            self.vault.owner(),
            format!("item-{id}"),
            SECRET_ITEM_PURPOSE,
        )
        .map_err(|_| SecretError::InvalidField)
    }
}

fn validate_id(id: &str) -> Result<(), SecretError> {
    if id.is_empty()
        || id.len() > 40
        || !id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
    {
        return Err(SecretError::InvalidField);
    }
    Ok(())
}

fn validate_text(value: &str, max_bytes: usize) -> Result<(), SecretError> {
    if value.is_empty() || value.len() > max_bytes || value.chars().any(char::is_control) {
        return Err(SecretError::InvalidField);
    }
    Ok(())
}

/// Known plaintext values retained only while a private entry is active or
/// needed for redaction. Every value zeroizes on drop.
#[derive(Default)]
pub struct KnownSecrets {
    values: Vec<Zeroizing<String>>,
}

impl KnownSecrets {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add(&mut self, value: impl Into<String>) {
        let value = value.into();
        if !value.is_empty() && !self.values.iter().any(|known| known.as_str() == value) {
            self.values.push(Zeroizing::new(value));
        }
    }

    pub fn clear(&mut self) {
        self.values.clear();
    }

    pub fn len(&self) -> usize {
        self.values.len()
    }

    pub fn is_empty(&self) -> bool {
        self.values.is_empty()
    }

    /// Returns true when `text` contains any known value in plain text or in
    /// common encoded/separated forms. This is the second defense layer after
    /// suppressing page observations entirely while secrets are present.
    pub fn contains(&self, text: &str) -> bool {
        if text.is_empty() {
            return false;
        }
        let normalized_text = normalize_separators(text);
        for secret in &self.values {
            let plain = secret.as_str();
            if text.contains(plain) {
                return true;
            }
            for variant in encoded_variants(plain) {
                if text.contains(&variant) {
                    return true;
                }
            }
            let normalized_secret = normalize_separators(plain);
            if normalized_secret.len() >= 3 && normalized_text.contains(&normalized_secret) {
                return true;
            }
        }
        false
    }

    /// Replaces known values and common encoded forms with a fixed marker.
    pub fn mask(&self, text: &str) -> Zeroizing<String> {
        let mut masked = text.to_owned();
        let normalized_secret: Vec<(String, String)> = self
            .values
            .iter()
            .map(|secret| (secret.to_string(), normalize_separators(secret)))
            .collect();
        for secret in &self.values {
            let plain = secret.as_str();
            masked = masked.replace(plain, "[REDACTED]");
            for variant in encoded_variants(plain) {
                masked = masked.replace(&variant, "[REDACTED]");
            }
        }
        // Catch simple separator-split echoes by masking runs of the same
        // non-alphanumeric separators between individual secret characters.
        for (plain, normalized) in normalized_secret {
            if normalized.len() >= 3 {
                let chars: Vec<char> = plain.chars().collect();
                let pattern = chars
                    .iter()
                    .map(|character| regex::escape(&character.to_string()))
                    .collect::<Vec<_>>()
                    .join(r"[\s._:/\\|,;~+*\-]*");
                if let Ok(regex) = regex::Regex::new(&pattern) {
                    masked = regex.replace_all(&masked, "[REDACTED]").into_owned();
                }
            }
        }
        Zeroizing::new(masked)
    }
}

fn is_separator(character: char) -> bool {
    character.is_whitespace()
        || matches!(
            character,
            '-' | '_' | '.' | ':' | '/' | '\\' | '|' | ',' | ';' | '~' | '+' | '*'
        )
}

fn normalize_separators(text: &str) -> String {
    text.chars()
        .filter(|character| !is_separator(*character))
        .collect()
}

fn encoded_variants(secret: &str) -> Vec<String> {
    let bytes = secret.as_bytes();
    let mut variants = vec![
        base64_encode(bytes, false, true),
        base64_encode(bytes, false, false),
        base64_encode(bytes, true, true),
        base64_encode(bytes, true, false),
    ];
    let mut hex_lower = String::with_capacity(bytes.len() * 2);
    let mut hex_upper = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        hex_lower.push_str(&format!("{byte:02x}"));
        hex_upper.push_str(&format!("{byte:02X}"));
    }
    variants.push(hex_lower);
    variants.push(hex_upper);
    let mut percent_upper = String::new();
    let mut percent_lower = String::new();
    for byte in bytes {
        if byte.is_ascii_alphanumeric() || matches!(*byte, b'-' | b'.' | b'_' | b'~') {
            percent_upper.push(*byte as char);
            percent_lower.push(*byte as char);
        } else {
            percent_upper.push_str(&format!("%{byte:02X}"));
            percent_lower.push_str(&format!("%{byte:02x}"));
        }
    }
    variants.push(percent_upper);
    variants.push(percent_lower);
    variants.retain(|variant| !variant.is_empty());
    variants.sort();
    variants.dedup();
    variants
}

fn base64_encode(bytes: &[u8], url_safe: bool, padded: bool) -> String {
    let alphabet: &[u8; 64] = if url_safe {
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    } else {
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    };
    let mut output = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let first = chunk[0] as u32;
        let second = chunk.get(1).copied().unwrap_or(0) as u32;
        let third = chunk.get(2).copied().unwrap_or(0) as u32;
        let combined = (first << 16) | (second << 8) | third;
        output.push(alphabet[((combined >> 18) & 63) as usize] as char);
        output.push(alphabet[((combined >> 12) & 63) as usize] as char);
        if chunk.len() > 1 {
            output.push(alphabet[((combined >> 6) & 63) as usize] as char);
        } else if padded {
            output.push('=');
        }
        if chunk.len() > 2 {
            output.push(alphabet[(combined & 63) as usize] as char);
        } else if padded {
            output.push('=');
        }
    }
    output
}

/// Scrubs a derived command output. If the output contains any known secret
/// in any scanned form, the whole output is suppressed rather than masked so
/// a caller can never reconstruct a split echo.
pub fn scrub_output(
    output: &[u8],
    known: &KnownSecrets,
    max_bytes: usize,
) -> Result<Zeroizing<String>, SecretError> {
    let bounded = &output[..output.len().min(max_bytes)];
    let text = String::from_utf8_lossy(bounded);
    if known.contains(&text) || crate::non_disclosure::classify_sensitive_message(&text).is_some() {
        let mut zeroized = Zeroizing::new(String::new());
        zeroized.zeroize();
        return Err(SecretError::InvalidField);
    }
    Ok(Zeroizing::new(text.into_owned()))
}
