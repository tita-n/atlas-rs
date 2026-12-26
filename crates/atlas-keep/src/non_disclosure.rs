use std::fmt;
use std::io::{self, Write};

use thiserror::Error;
use zeroize::Zeroizing;

use crate::Origin;
use crate::{KnownSecrets, PromptError, SecretError, SecretItem, SecretKind, SecretPrompt};

const MAX_PROMPTED_SECRET_BYTES: usize = 16 * 1024;
const MAX_PROMPT_LABEL_BYTES: usize = 128;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HiddenReason {
    KnownSecret,
    EmailOrSmsCode,
    ResetLink,
    CardNumber,
    CardCvv,
    Uncertain,
}

impl HiddenReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::KnownSecret => "known_secret",
            Self::EmailOrSmsCode => "email_or_sms_code",
            Self::ResetLink => "reset_link",
            Self::CardNumber => "card_number",
            Self::CardCvv => "card_cvv",
            Self::Uncertain => "uncertain",
        }
    }
}

/// Result of filtering an incoming message before it reaches the model.
pub enum FilteredMessage {
    Visible(Zeroizing<String>),
    Hidden(HiddenReason),
}

impl fmt::Debug for FilteredMessage {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Visible(_) => formatter.write_str("FilteredMessage::Visible([REDACTED])"),
            Self::Hidden(reason) => formatter
                .debug_tuple("FilteredMessage::Hidden")
                .field(reason)
                .finish(),
        }
    }
}

/// A model request that has passed through message classification. Hidden
/// messages are represented only by their reason and are never included in
/// `messages` or `to_json_value`; visible strings zeroize on drop.
pub struct SanitizedModelRequest {
    visible: Vec<Zeroizing<String>>,
    hidden: Vec<HiddenReason>,
}

impl SanitizedModelRequest {
    pub fn messages(&self) -> &[Zeroizing<String>] {
        &self.visible
    }

    pub fn hidden(&self) -> &[HiddenReason] {
        &self.hidden
    }

    /// Produces the only serializable model-facing representation. Hidden
    /// message text and reasons stay local; only a count is included.
    pub fn to_json_value(&self) -> serde_json::Value {
        serde_json::json!({
            "messages": self.visible.iter().map(|text| text.as_str()).collect::<Vec<_>>(),
            "hidden_count": self.hidden.len(),
        })
    }
}

impl fmt::Debug for SanitizedModelRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SanitizedModelRequest")
            .field("visible_count", &self.visible.len())
            .field("hidden_count", &self.hidden.len())
            .finish()
    }
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum NonDisclosureError {
    #[error("content is hidden from model-facing output")]
    Hidden(HiddenReason),
    #[error("secret value was detected in model-facing content")]
    SecretDisclosure,
    #[error("speech output is blocked for sensitive content")]
    SpeechBlocked,
}

#[derive(Debug, Error)]
pub enum SecretEntryError {
    #[error(transparent)]
    Prompt(#[from] PromptError),
    #[error("secret prompt returned invalid UTF-8")]
    InvalidEncoding,
    #[error("secret prompt input is empty, too long or contains control characters")]
    InvalidSecret,
    #[error(transparent)]
    Item(#[from] SecretError),
}

/// Classifies incoming email/SMS/notification text that must never be shown
/// to the model. Classification is intentionally conservative: anything that
/// mentions codes, verification, reset/magic links, tokens or CVV is hidden.
pub fn classify_sensitive_message(text: &str) -> Option<HiddenReason> {
    if text.is_empty() {
        return None;
    }
    let lower = text.to_ascii_lowercase();
    let tokens: Vec<String> = lower
        .split(|character: char| !character.is_ascii_alphanumeric() && character != '_')
        .filter(|token| !token.is_empty())
        .map(ToOwned::to_owned)
        .collect();
    let has_phrase = |phrase: &[&str]| tokens.windows(phrase.len()).any(|window| window == phrase);

    // Any URL with reset/verification/token-bearing shape is treated as a
    // secret reset/verification link.
    for raw_token in text.split_whitespace() {
        let token = raw_token
            .trim_matches(|character: char| {
                matches!(
                    character,
                    '(' | ')' | '<' | '>' | '"' | '\'' | ',' | ';' | '.'
                )
            })
            .to_ascii_lowercase();
        if token.starts_with("http://") || token.starts_with("https://") {
            let suspicious = [
                "/reset",
                "/recover",
                "/forgot",
                "/verify",
                "/confirm",
                "/magic",
                "/activate",
                "/invite",
                "token=",
                "code=",
                "secret=",
                "key=",
                "auth=",
            ];
            if suspicious.iter().any(|needle| token.contains(needle)) {
                return Some(HiddenReason::ResetLink);
            }
        }
    }
    if has_phrase(&["reset", "link"])
        || has_phrase(&["password", "reset"])
        || has_phrase(&["reset", "your", "password"])
        || has_phrase(&["login", "link"])
        || has_phrase(&["sign", "in", "link"])
        || has_phrase(&["magic", "link"])
        || has_phrase(&["recovery", "link"])
        || has_phrase(&["confirm", "your", "email"])
        || has_phrase(&["verify", "your", "email"])
    {
        return Some(HiddenReason::ResetLink);
    }

    if contains_card_number_shape(text) {
        return Some(HiddenReason::CardNumber);
    }

    if tokens
        .iter()
        .any(|token| matches!(token.as_str(), "cvv" | "cvc" | "cvv2" | "cvc2"))
        || has_phrase(&["card", "security", "code"])
        || has_phrase(&["security", "code", "on", "your", "card"])
        || has_phrase(&["three", "digit", "code", "on"])
    {
        return Some(HiddenReason::CardCvv);
    }

    let code_phrase = has_phrase(&["verification", "code"])
        || has_phrase(&["security", "code"])
        || has_phrase(&["login", "code"])
        || has_phrase(&["log", "in", "code"])
        || has_phrase(&["sign", "in", "code"])
        || has_phrase(&["signin", "code"])
        || has_phrase(&["one", "time", "code"])
        || has_phrase(&["one", "time", "password"])
        || has_phrase(&["confirmation", "code"])
        || has_phrase(&["authentication", "code"])
        || has_phrase(&["access", "code"])
        || has_phrase(&["recovery", "code"])
        || has_phrase(&["backup", "code"])
        || has_phrase(&["email", "code"])
        || has_phrase(&["sms", "code"])
        || has_phrase(&["your", "code"])
        || has_phrase(&["two", "factor"])
        || has_phrase(&["two", "step"])
        || tokens
            .iter()
            .any(|token| matches!(token.as_str(), "otp" | "2fa" | "mfa" | "passcode"))
        || lower.contains("code is")
        || lower.contains("code:");
    let has_short_digit_code = has_digit_run(&lower, 3, 8);
    if code_phrase {
        return Some(if has_short_digit_code {
            HiddenReason::EmailOrSmsCode
        } else {
            HiddenReason::Uncertain
        });
    }

    // Conservative uncertain cases: any mention of verification, one-time
    // links, or tokens can accompany a code we did not parse.
    if tokens.iter().any(|token| {
        matches!(
            token.as_str(),
            "verification" | "verify" | "two-factor" | "one-time" | "token"
        )
    }) || has_phrase(&["sign", "in"])
        || has_phrase(&["log", "in"])
        || tokens.iter().any(|token| {
            (4..=8).contains(&token.len()) && token.bytes().all(|byte| byte.is_ascii_digit())
        })
    {
        return Some(HiddenReason::Uncertain);
    }
    None
}

fn has_digit_run(text: &str, minimum: usize, maximum: usize) -> bool {
    let mut run = 0_usize;
    for character in text.chars() {
        if character.is_ascii_digit() {
            run += 1;
        } else {
            if (minimum..=maximum).contains(&run) {
                return true;
            }
            run = 0;
        }
    }
    (minimum..=maximum).contains(&run)
}

/// Returns false for any card-number-like digit run (13-19 digits ignoring
/// spaces/hyphens), used to keep card values out of speech and outputs.
pub fn contains_card_number_shape(text: &str) -> bool {
    let mut digits = 0_usize;
    for character in text.chars() {
        if character.is_ascii_digit() {
            digits += 1;
            if (13..=19).contains(&digits) {
                return true;
            }
        } else if matches!(character, ' ' | '-' | '\t') {
            continue;
        } else {
            digits = 0;
        }
    }
    false
}

/// Filters incoming message content before it is placed in a model request.
/// Known secrets and classified/uncertain messages are hidden entirely.
pub fn filter_message_for_model(text: &str, known: &KnownSecrets) -> FilteredMessage {
    if known.contains(text) {
        return FilteredMessage::Hidden(HiddenReason::KnownSecret);
    }
    if let Some(reason) = classify_sensitive_message(text) {
        return FilteredMessage::Hidden(reason);
    }
    FilteredMessage::Visible(Zeroizing::new(text.to_owned()))
}

/// Filters every message before a model request is assembled. Known secrets,
/// email/SMS codes, reset links, card data and uncertain classifications are
/// omitted entirely so they never enter prompt text or serialized request JSON.
pub fn sanitize_model_request(messages: &[&str], known: &KnownSecrets) -> SanitizedModelRequest {
    let mut visible = Vec::with_capacity(messages.len());
    let mut hidden = Vec::new();
    for message in messages {
        match filter_message_for_model(message, known) {
            FilteredMessage::Visible(text) => visible.push(text),
            FilteredMessage::Hidden(reason) => hidden.push(reason),
        }
    }
    SanitizedModelRequest { visible, hidden }
}

/// Central model-output guard: any known-value hit (plain, encoded or split)
/// or classified sensitive message fails closed instead of returning text.
pub fn sanitize_model_output(
    text: &str,
    known: &KnownSecrets,
) -> Result<Zeroizing<String>, NonDisclosureError> {
    if known.contains(text) {
        return Err(NonDisclosureError::SecretDisclosure);
    }
    if let Some(reason) = classify_sensitive_message(text) {
        return Err(NonDisclosureError::Hidden(reason));
    }
    Ok(Zeroizing::new(text.to_owned()))
}

/// Blocks speech/TTS for known secrets, codes, reset links, CVV contexts and
/// card-number shapes. Safe text is returned unchanged (masked copy).
pub fn sanitize_speech(
    text: &str,
    known: &KnownSecrets,
) -> Result<Zeroizing<String>, NonDisclosureError> {
    if known.contains(text) || contains_card_number_shape(text) {
        return Err(NonDisclosureError::SpeechBlocked);
    }
    if let Some(reason) = classify_sensitive_message(text) {
        return Err(NonDisclosureError::Hidden(reason));
    }
    Ok(Zeroizing::new(known.mask(text).to_string()))
}

/// Scrubs a diagnostic/log/error line before persistence or display. Any
/// known secret or sensitive-message shape replaces the whole line.
pub fn scrub_diagnostic(text: &str, known: &KnownSecrets) -> Zeroizing<String> {
    if known.contains(text) || classify_sensitive_message(text).is_some() {
        return Zeroizing::new("[REDACTED]".to_owned());
    }
    Zeroizing::new(known.mask(text).to_string())
}

/// Writes a diagnostic/log line only after the same fail-closed scrub used for
/// model-facing output. Callers must not format secret values into the input.
pub fn write_diagnostic_line(
    writer: &mut impl Write,
    message: &str,
    known: &KnownSecrets,
) -> io::Result<()> {
    let scrubbed = scrub_diagnostic(message, known);
    writer.write_all(scrubbed.as_bytes())?;
    writer.write_all(b"\n")
}

/// Reads a secret value only through Keep's owner-only masked prompt.
pub fn prompt_secret_value(
    prompt: &impl SecretPrompt,
    label: &str,
) -> Result<Zeroizing<String>, SecretEntryError> {
    if label.is_empty()
        || label.len() > MAX_PROMPT_LABEL_BYTES
        || label.chars().any(char::is_control)
    {
        return Err(SecretEntryError::InvalidSecret);
    }
    let bytes = prompt.read_secret(label)?;
    let text = std::str::from_utf8(&bytes).map_err(|_| SecretEntryError::InvalidEncoding)?;
    if text.is_empty()
        || text.len() > MAX_PROMPTED_SECRET_BYTES
        || text.chars().any(char::is_control)
    {
        return Err(SecretEntryError::InvalidSecret);
    }
    Ok(Zeroizing::new(text.to_owned()))
}

/// Owner-side secret creation. The value can only come from Keep's masked
/// prompt, never from a model request or chat message.
#[allow(clippy::too_many_arguments)]
pub fn capture_secret_item(
    prompt: &impl SecretPrompt,
    id: impl Into<String>,
    kind: SecretKind,
    label: impl Into<String>,
    origin: Option<Origin>,
    username: Option<String>,
    expiry: Option<String>,
) -> Result<SecretItem, SecretEntryError> {
    let secret = prompt_secret_value(prompt, "Keep secret value")?;
    SecretItem::new(id, kind, label, origin, username, expiry, secret.as_str())
        .map_err(SecretEntryError::from)
}
