//! Dangerous-approval ceremony.
//!
//! Every dangerous action first gets a plain-language explanation. Approval
//! then needs either the exact safe word paired with a verified-owner voice
//! check, or (as a fallback) the matching typed password. A matching voice
//! check without the safe word, or the safe word without verified voice, is
//! never enough. The safe word and typed password are redacted from debug
//! output and never placed in the rendered prompt.

use std::fmt;

use thiserror::Error;

/// A configured safe word for dangerous approvals.
pub struct SafeWord {
    value: String,
}

impl SafeWord {
    pub fn new(value: impl Into<String>) -> Result<Self, DangerousApprovalError> {
        let value = value.into();
        if value.is_empty() {
            return Err(DangerousApprovalError::EmptySafeWord);
        }
        reject_control(&value, "safe_word")?;
        Ok(Self { value })
    }

    /// Exact, constant-time comparison against what was spoken/transcribed.
    pub fn matches(&self, candidate: &str) -> bool {
        constant_time_eq(self.value.as_bytes(), candidate.as_bytes())
    }
}

impl fmt::Debug for SafeWord {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("SafeWord([REDACTED])")
    }
}

/// A typed password supplied as the dangerous-approval fallback.
pub struct TypedPassword {
    value: String,
}

impl TypedPassword {
    pub fn new(value: impl Into<String>) -> Result<Self, DangerousApprovalError> {
        let value = value.into();
        if value.is_empty() {
            return Err(DangerousApprovalError::EmptyPassword);
        }
        reject_control(&value, "password")?;
        Ok(Self { value })
    }

    /// Bytes for a password authority to check. Implementations must not log
    /// or retain these bytes beyond verification.
    pub fn as_bytes(&self) -> &[u8] {
        self.value.as_bytes()
    }
}

impl fmt::Debug for TypedPassword {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("TypedPassword([REDACTED])")
    }
}

/// Result of checking whether a voice sample belongs to the enrolled owner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VoiceVerification {
    VerifiedOwner,
    NotVerified,
    Unavailable,
}

/// Speaker-verification and speech-input boundary.
pub trait VoiceVerifier {
    fn verify(&self, audio: &[u8]) -> VoiceVerification;
}

/// Check implemented by the password store (the system keyring in P3-11).
pub trait PasswordAuthority {
    fn verify(&self, candidate: &TypedPassword) -> Result<bool, String>;
}

/// The route that evaluated an approval.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApprovalRoute {
    SafeWordWithVerifiedVoice,
    TypedPasswordFallback,
}

impl ApprovalRoute {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SafeWordWithVerifiedVoice => "safe_word_with_verified_voice",
            Self::TypedPasswordFallback => "typed_password_fallback",
        }
    }
}

/// Why a dangerous approval was denied.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DenialReason {
    SafeWordMismatch,
    VoiceNotVerified,
    VoiceUnavailable,
    PasswordMismatch,
    PasswordAuthorityUnavailable,
}

impl DenialReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SafeWordMismatch => "safe_word_mismatch",
            Self::VoiceNotVerified => "voice_not_verified",
            Self::VoiceUnavailable => "voice_unavailable",
            Self::PasswordMismatch => "password_mismatch",
            Self::PasswordAuthorityUnavailable => "password_authority_unavailable",
        }
    }
}

/// Outcome of a dangerous-approval attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DangerousApprovalDecision {
    Approved {
        route: ApprovalRoute,
    },
    Denied {
        route: ApprovalRoute,
        reason: DenialReason,
    },
}

impl DangerousApprovalDecision {
    pub fn is_approved(self) -> bool {
        matches!(self, Self::Approved { .. })
    }

    pub fn route(self) -> ApprovalRoute {
        match self {
            Self::Approved { route } | Self::Denied { route, .. } => route,
        }
    }

    pub fn denial_reason(self) -> Option<DenialReason> {
        match self {
            Self::Approved { .. } => None,
            Self::Denied { reason, .. } => Some(reason),
        }
    }
}

/// Errors constructing dangerous-approval inputs.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum DangerousApprovalError {
    #[error("dangerous action text must not be empty")]
    EmptyAction,
    #[error("plain-language explanation must not be empty")]
    EmptyExplanation,
    #[error("safe word must not be empty")]
    EmptySafeWord,
    #[error("password must not be empty")]
    EmptyPassword,
    #[error("{field} must not contain control characters")]
    ControlCharacter { field: &'static str },
}

/// A dangerous action together with its plain-language explanation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DangerousApproval {
    action: String,
    explanation: String,
}

impl DangerousApproval {
    pub fn new(
        action: impl Into<String>,
        explanation: impl Into<String>,
    ) -> Result<Self, DangerousApprovalError> {
        let action = action.into();
        let action = action.trim();
        if action.is_empty() {
            return Err(DangerousApprovalError::EmptyAction);
        }
        reject_control(action, "action")?;

        let explanation = explanation.into();
        let explanation = explanation.trim();
        if explanation.is_empty() {
            return Err(DangerousApprovalError::EmptyExplanation);
        }
        reject_control(explanation, "explanation")?;

        Ok(Self {
            action: action.to_owned(),
            explanation: explanation.to_owned(),
        })
    }

    pub fn action(&self) -> &str {
        &self.action
    }

    pub fn explanation(&self) -> &str {
        &self.explanation
    }

    /// Builds the user-facing prompt: explanation first, then both approval
    /// routes. The configured safe word and any password are never included.
    pub fn prompt(&self) -> ApprovalPrompt {
        ApprovalPrompt {
            text: format!(
                "Dangerous action: {}\n\
                 This is a plain-language explanation of what will happen:\n{}\n\
                 To approve, say your safe word so Atlas can check your verified voice. \
                 Voice alone is never proof. If voice verification is unavailable, \
                 type your password as a fallback.",
                self.action, self.explanation
            ),
        }
    }

    /// Evaluates the primary voice-paired route. The exact safe word and a
    /// `VerifiedOwner` voice check are both required.
    pub fn approve_with_voice(
        &self,
        safe_word: &SafeWord,
        spoken_safe_word: &str,
        audio: &[u8],
        verifier: &dyn VoiceVerifier,
    ) -> DangerousApprovalDecision {
        let route = ApprovalRoute::SafeWordWithVerifiedVoice;
        if !safe_word.matches(spoken_safe_word) {
            return DangerousApprovalDecision::Denied {
                route,
                reason: DenialReason::SafeWordMismatch,
            };
        }
        match verifier.verify(audio) {
            VoiceVerification::VerifiedOwner => DangerousApprovalDecision::Approved { route },
            VoiceVerification::NotVerified => DangerousApprovalDecision::Denied {
                route,
                reason: DenialReason::VoiceNotVerified,
            },
            VoiceVerification::Unavailable => DangerousApprovalDecision::Denied {
                route,
                reason: DenialReason::VoiceUnavailable,
            },
        }
    }

    /// Evaluates the typed-password fallback.
    pub fn approve_with_password(
        &self,
        password: &TypedPassword,
        authority: &dyn PasswordAuthority,
    ) -> DangerousApprovalDecision {
        let route = ApprovalRoute::TypedPasswordFallback;
        match authority.verify(password) {
            Ok(true) => DangerousApprovalDecision::Approved { route },
            Ok(false) => DangerousApprovalDecision::Denied {
                route,
                reason: DenialReason::PasswordMismatch,
            },
            Err(_) => DangerousApprovalDecision::Denied {
                route,
                reason: DenialReason::PasswordAuthorityUnavailable,
            },
        }
    }
}

/// Rendered approval prompt containing the explanation and instructions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalPrompt {
    text: String,
}

impl ApprovalPrompt {
    pub fn render(&self) -> &str {
        &self.text
    }
}

impl fmt::Display for ApprovalPrompt {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.text)
    }
}

fn reject_control(value: &str, field: &'static str) -> Result<(), DangerousApprovalError> {
    if value.chars().any(char::is_control) {
        return Err(DangerousApprovalError::ControlCharacter { field });
    }
    Ok(())
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut difference = 0u8;
    for (left_byte, right_byte) in left.iter().zip(right.iter()) {
        difference |= left_byte ^ right_byte;
    }
    std::hint::black_box(difference) == 0
}
