use std::cell::Cell;

use atlas_guard::dangerous_approval::{
    ApprovalRoute, DangerousApproval, DangerousApprovalDecision, DangerousApprovalError,
    DenialReason, PasswordAuthority, SafeWord, TypedPassword, VoiceVerification, VoiceVerifier,
};

struct FixedVoice {
    result: VoiceVerification,
    calls: Cell<usize>,
    expected_audio: Vec<u8>,
}

impl FixedVoice {
    fn new(result: VoiceVerification, expected_audio: &[u8]) -> Self {
        Self {
            result,
            calls: Cell::new(0),
            expected_audio: expected_audio.to_vec(),
        }
    }
}

impl VoiceVerifier for FixedVoice {
    fn verify(&self, audio: &[u8]) -> VoiceVerification {
        self.calls.set(self.calls.get() + 1);
        assert_eq!(audio, self.expected_audio.as_slice());
        self.result.clone()
    }
}

struct ExpectedPassword {
    expected: Vec<u8>,
    calls: Cell<usize>,
    fail: bool,
}

impl ExpectedPassword {
    fn new(password: &str, fail: bool) -> Self {
        Self {
            expected: password.as_bytes().to_vec(),
            calls: Cell::new(0),
            fail,
        }
    }
}

impl PasswordAuthority for ExpectedPassword {
    fn verify(&self, candidate: &TypedPassword) -> Result<bool, String> {
        self.calls.set(self.calls.get() + 1);
        if self.fail {
            return Err("keyring locked".to_owned());
        }
        let expected = &self.expected;
        let candidate = candidate.as_bytes();
        if expected.len() != candidate.len() {
            return Ok(false);
        }
        let mut difference = 0u8;
        for (left, right) in expected.iter().zip(candidate.iter()) {
            difference |= left ^ right;
        }
        Ok(std::hint::black_box(difference) == 0)
    }
}

fn approval() -> DangerousApproval {
    DangerousApproval::new(
        "Delete the project's old build folder",
        "This permanently deletes /home/tester/project/old-build and everything inside it. The rest of your files and the project source are not touched.",
    )
    .expect("valid approval")
}

fn safe_word() -> SafeWord {
    SafeWord::new("blue-lantern-42").expect("safe word")
}

#[test]
fn prompt_gives_plain_language_explanation_and_both_routes() {
    let approval = approval();
    assert_eq!(approval.action(), "Delete the project's old build folder");
    assert!(approval.explanation().contains("permanently deletes"));
    let prompt = approval.prompt();
    let rendered = prompt.render();
    assert!(rendered.contains("Delete the project's old build folder"));
    assert!(rendered.contains(approval.explanation()));
    assert!(rendered.contains("plain-language explanation"));
    assert!(rendered.contains("safe word"));
    assert!(rendered.contains("verified voice"));
    assert!(rendered.contains("type your password as a fallback"));
    assert!(
        !rendered.to_lowercase().contains("blue-lantern-42"),
        "prompt must not reveal the safe word: {rendered}"
    );
    assert!(
        !rendered.contains("correct-horse") && !rendered.contains("s3cret"),
        "prompt must not contain passwords: {rendered}"
    );

    assert!(matches!(
        DangerousApproval::new("  ", "This deletes files."),
        Err(DangerousApprovalError::EmptyAction)
    ));
    assert!(matches!(
        DangerousApproval::new("Delete files", " \n "),
        Err(DangerousApprovalError::EmptyExplanation)
    ));
    assert!(matches!(
        DangerousApproval::new("Delete \x1b[31mfiles", "Deletes files."),
        Err(DangerousApprovalError::ControlCharacter { field: "action" })
    ));
    assert!(matches!(
        DangerousApproval::new("Delete files", "Deletes\x1b[2J files."),
        Err(DangerousApprovalError::ControlCharacter {
            field: "explanation"
        })
    ));
}

#[test]
fn voice_route_requires_both_exact_safe_word_and_verified_owner_voice() {
    let approval = approval();
    let safe_word = safe_word();
    let audio = b"eight-seconds-of-owner-speech";
    let authority = ExpectedPassword::new("correct-horse-battery-staple", false);

    // Both factors present: approved through the voice-paired route.
    let owner_voice = FixedVoice::new(VoiceVerification::VerifiedOwner, audio);
    let decision = approval.approve_with_voice(&safe_word, "blue-lantern-42", audio, &owner_voice);
    assert_eq!(
        decision,
        DangerousApprovalDecision::Approved {
            route: ApprovalRoute::SafeWordWithVerifiedVoice
        }
    );
    assert!(decision.is_approved());
    assert_eq!(decision.route(), ApprovalRoute::SafeWordWithVerifiedVoice);
    assert_eq!(decision.denial_reason(), None);
    assert_eq!(owner_voice.calls.get(), 1);
    assert_eq!(authority.calls.get(), 0, "password is only a fallback");

    // A verified voice without the safe word is never proof.
    let owner_voice_again = FixedVoice::new(VoiceVerification::VerifiedOwner, audio);
    let voice_only =
        approval.approve_with_voice(&safe_word, "just-any-phrase", audio, &owner_voice_again);
    assert_eq!(
        voice_only,
        DangerousApprovalDecision::Denied {
            route: ApprovalRoute::SafeWordWithVerifiedVoice,
            reason: DenialReason::SafeWordMismatch,
        }
    );
    assert!(!voice_only.is_approved());
    assert_eq!(
        voice_only.denial_reason(),
        Some(DenialReason::SafeWordMismatch)
    );
    assert_eq!(
        owner_voice_again.calls.get(),
        0,
        "wrong safe word is refused before trusting any voice result"
    );

    assert_eq!(
        approval
            .approve_with_voice(&safe_word, "", audio, &owner_voice_again)
            .denial_reason(),
        Some(DenialReason::SafeWordMismatch)
    );
    assert_eq!(
        approval
            .approve_with_voice(&safe_word, "BLUE-LANTERN-42", audio, &owner_voice_again)
            .denial_reason(),
        Some(DenialReason::SafeWordMismatch)
    );
    assert_eq!(
        approval
            .approve_with_voice(&safe_word, "blue-lantern-42 ", audio, &owner_voice_again)
            .denial_reason(),
        Some(DenialReason::SafeWordMismatch)
    );

    // Safe word matches but the voice is not the verified owner.
    let not_owner = FixedVoice::new(VoiceVerification::NotVerified, audio);
    let denied = approval.approve_with_voice(&safe_word, "blue-lantern-42", audio, &not_owner);
    assert_eq!(
        denied,
        DangerousApprovalDecision::Denied {
            route: ApprovalRoute::SafeWordWithVerifiedVoice,
            reason: DenialReason::VoiceNotVerified,
        }
    );
    assert_eq!(not_owner.calls.get(), 1);

    // A voice-check outage fails closed for the voice route.
    let unavailable = FixedVoice::new(VoiceVerification::Unavailable, audio);
    let failed = approval.approve_with_voice(&safe_word, "blue-lantern-42", audio, &unavailable);
    assert_eq!(failed.denial_reason(), Some(DenialReason::VoiceUnavailable));
    assert_eq!(failed.route(), ApprovalRoute::SafeWordWithVerifiedVoice);

    // Empty safe words or audio are rejected up front, not treated as proof.
    assert!(matches!(
        SafeWord::new(""),
        Err(DangerousApprovalError::EmptySafeWord)
    ));
    assert!(matches!(
        SafeWord::new("blue\nlantern"),
        Err(DangerousApprovalError::ControlCharacter { field: "safe_word" })
    ));
}

#[test]
fn typed_password_fallback_works_only_with_matching_password() {
    let approval = approval();
    let safe_word = safe_word();
    let audio = b"no-voice-available";
    let unavailable = FixedVoice::new(VoiceVerification::Unavailable, audio);
    assert!(!approval
        .approve_with_voice(&safe_word, "blue-lantern-42", audio, &unavailable)
        .is_approved());

    let password = TypedPassword::new("correct-horse-battery-staple").expect("password");
    assert_eq!(
        format!("{password:?}"),
        "TypedPassword([REDACTED])",
        "debug output must not leak passwords"
    );
    assert!(!format!("{password:?}").contains("correct-horse"));

    let authority = ExpectedPassword::new("correct-horse-battery-staple", false);
    let approved = approval.approve_with_password(&password, &authority);
    assert_eq!(
        approved,
        DangerousApprovalDecision::Approved {
            route: ApprovalRoute::TypedPasswordFallback
        }
    );
    assert!(approved.is_approved());
    assert_eq!(approved.route(), ApprovalRoute::TypedPasswordFallback);
    assert_eq!(authority.calls.get(), 1);

    let wrong = TypedPassword::new("wrong-password").expect("wrong password");
    let denied = approval.approve_with_password(&wrong, &authority);
    assert_eq!(
        denied,
        DangerousApprovalDecision::Denied {
            route: ApprovalRoute::TypedPasswordFallback,
            reason: DenialReason::PasswordMismatch,
        }
    );
    assert!(!denied.is_approved());
    assert_eq!(denied.denial_reason(), Some(DenialReason::PasswordMismatch));
    assert_eq!(authority.calls.get(), 2);

    let broken = ExpectedPassword::new("correct-horse-battery-staple", true);
    let failed = approval.approve_with_password(&password, &broken);
    assert_eq!(
        failed.denial_reason(),
        Some(DenialReason::PasswordAuthorityUnavailable)
    );
    assert_eq!(failed.route(), ApprovalRoute::TypedPasswordFallback);
    assert!(!failed.is_approved());

    assert!(matches!(
        TypedPassword::new(""),
        Err(DangerousApprovalError::EmptyPassword)
    ));
    assert!(matches!(
        TypedPassword::new("pass\nword"),
        Err(DangerousApprovalError::ControlCharacter { field: "password" })
    ));

    // Denial reasons are stable identifiers for later audit records.
    assert_eq!(
        DenialReason::SafeWordMismatch.as_str(),
        "safe_word_mismatch"
    );
    assert_eq!(
        DenialReason::VoiceNotVerified.as_str(),
        "voice_not_verified"
    );
    assert_eq!(DenialReason::VoiceUnavailable.as_str(), "voice_unavailable");
    assert_eq!(DenialReason::PasswordMismatch.as_str(), "password_mismatch");
    assert_eq!(
        DenialReason::PasswordAuthorityUnavailable.as_str(),
        "password_authority_unavailable"
    );
    assert_eq!(
        ApprovalRoute::SafeWordWithVerifiedVoice.as_str(),
        "safe_word_with_verified_voice"
    );
    assert_eq!(
        ApprovalRoute::TypedPasswordFallback.as_str(),
        "typed_password_fallback"
    );
}

#[test]
fn approval_uses_constant_time_safe_word_comparison_and_exact_match() {
    let safe_word = safe_word();
    assert!(safe_word.matches("blue-lantern-42"));
    assert!(!safe_word.matches("blue-lantern-42x"));
    assert!(!safe_word.matches("blue-lantern-4"));
    assert!(!safe_word.matches(""));
    assert!(!safe_word.matches("blue-lantern-43"));
    assert!(!format!("{safe_word:?}").contains("blue-lantern-42"));
    assert_eq!(format!("{safe_word:?}"), "SafeWord([REDACTED])");
    assert!(!approval().prompt().render().contains("blue-lantern-42"));
}
