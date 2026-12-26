use std::sync::Mutex;
use std::time::Instant;

use atlas_keep::{
    capture_secret_item, classify_sensitive_message, filter_message_for_model, prompt_secret_value,
    sanitize_model_output, sanitize_model_request, sanitize_speech, scrub_diagnostic, scrub_output,
    write_diagnostic_line, AuditOutcome, AuditRecord, AuditRoute, FilteredMessage, HiddenReason,
    KnownSecrets, NonDisclosureError, Origin, PromptError, SecretEntryError, SecretKind,
    SecretPrompt, SecretVault, Vault, VaultStore,
};
use tempfile::TempDir;
use zeroize::Zeroizing;

fn b64(bytes: &[u8], url_safe: bool, padded: bool) -> String {
    let alphabet: &[u8; 64] = if url_safe {
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    } else {
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    };
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let a = chunk[0] as u32;
        let b = chunk.get(1).copied().unwrap_or(0) as u32;
        let c = chunk.get(2).copied().unwrap_or(0) as u32;
        let combined = (a << 16) | (b << 8) | c;
        out.push(alphabet[((combined >> 18) & 63) as usize] as char);
        out.push(alphabet[((combined >> 12) & 63) as usize] as char);
        if chunk.len() > 1 {
            out.push(alphabet[((combined >> 6) & 63) as usize] as char);
        } else if padded {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(alphabet[(combined & 63) as usize] as char);
        } else if padded {
            out.push('=');
        }
    }
    out
}

fn hex(bytes: &[u8], upper: bool) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    for byte in bytes {
        if upper {
            write!(&mut out, "{byte:02X}").expect("hex");
        } else {
            write!(&mut out, "{byte:02x}").expect("hex");
        }
    }
    out
}

fn percent(bytes: &[u8], upper: bool) -> String {
    let mut out = String::new();
    for byte in bytes {
        if byte.is_ascii_alphanumeric() || matches!(*byte, b'-' | b'.' | b'_' | b'~') {
            out.push(*byte as char);
        } else if upper {
            out.push_str(&format!("%{byte:02X}"));
        } else {
            out.push_str(&format!("%{byte:02x}"));
        }
    }
    out
}

#[test]
fn known_secrets_detect_and_mask_every_encoded_and_split_form() {
    let secret = "fake-secret/K5+echo?xx=mark";
    let bytes = secret.as_bytes();
    let mut known = KnownSecrets::new();
    known.add(secret);
    assert_eq!(known.len(), 1);

    let mut variants = vec![
        secret.to_owned(),
        b64(bytes, false, true),
        b64(bytes, false, false),
        b64(bytes, true, true),
        b64(bytes, true, false),
        hex(bytes, false),
        hex(bytes, true),
        percent(bytes, true),
        percent(bytes, false),
    ];
    let split_chars: Vec<String> = secret.chars().map(|c| c.to_string()).collect();
    variants.push(split_chars.join(" "));
    variants.push(split_chars.join("-"));
    variants.push(split_chars.join("."));
    variants.push(split_chars.join("\n"));
    variants.push(split_chars.join(", "));
    variants.push(split_chars.join(" / "));
    for variant in &variants {
        let framed = format!("prefix {variant} suffix");
        assert!(known.contains(&framed), "missed variant: {variant}");
        assert!(known.contains(variant), "missed bare variant: {variant}");
    }
    assert!(!known.contains("ordinary page text"));
    assert!(!known.contains(""));

    for variant in &variants {
        let masked = known.mask(&format!("before {variant} after"));
        assert_eq!(masked.as_str(), "before [REDACTED] after");
        assert!(!masked.contains(secret));
    }
    let masked = known.mask("plain text stays");
    assert_eq!(masked.as_str(), "plain text stays");

    let mut known_for_scrub = KnownSecrets::new();
    known_for_scrub.add(secret);
    let encoded = b64(bytes, false, true);
    let scrubbed = scrub_output(
        format!("tool output {encoded}").as_bytes(),
        &known_for_scrub,
        1024,
    )
    .expect_err("encoded echo must be suppressed");
    assert!(matches!(scrubbed, atlas_keep::SecretError::InvalidField));
    assert!(!format!("{scrubbed}").contains(secret));
    assert!(!format!("{scrubbed:?}").contains(&encoded));
    let safe = scrub_output(b"normal output", &known_for_scrub, 1024).expect("safe output");
    assert_eq!(safe.as_str(), "normal output");
    let truncated = scrub_output(b"abcdefghij", &known_for_scrub, 4).expect("bounded output");
    assert_eq!(truncated.as_str(), "abcd");
    // Code-shaped tool output fails closed even when no known secret matches.
    for coded in [b"code: 482913".as_slice(), b"482913".as_slice()] {
        assert!(matches!(
            scrub_output(coded, &known_for_scrub, 1024),
            Err(atlas_keep::SecretError::InvalidField)
        ));
    }
}

#[test]
fn incoming_codes_reset_links_and_cvv_are_hidden_from_model_messages() {
    let cases = [
        (
            "Your GitHub login code is 482913. It expires in 10 minutes.",
            HiddenReason::EmailOrSmsCode,
        ),
        (
            "G-731204 is your verification code. Do not share it.",
            HiddenReason::EmailOrSmsCode,
        ),
        (
            "Use this one-time code: 550192",
            HiddenReason::EmailOrSmsCode,
        ),
        (
            "Reset your account at https://accounts.example/reset?token=fake-reset-marker",
            HiddenReason::ResetLink,
        ),
        (
            "Click the magic link to sign in: https://example.test/auth?token=abc123",
            HiddenReason::ResetLink,
        ),
        (
            "Please enter the CVV printed on your card: 737",
            HiddenReason::CardCvv,
        ),
        (
            "For your security, enter the card security code now.",
            HiddenReason::CardCvv,
        ),
        (
            "We sent you a verification message; open it soon.",
            HiddenReason::Uncertain,
        ),
        (
            "Your 2FA enrollment needs attention.",
            HiddenReason::Uncertain,
        ),
        ("482913", HiddenReason::Uncertain),
    ];
    for (message, expected) in cases {
        assert_eq!(
            classify_sensitive_message(message),
            Some(expected),
            "{message}"
        );
        let filtered = filter_message_for_model(message, &KnownSecrets::new());
        match filtered {
            FilteredMessage::Hidden(reason) => assert_eq!(reason, expected),
            FilteredMessage::Visible(_) => panic!("sensitive message was visible: {message}"),
        }
        let debug = format!("{filtered:?}");
        for marker in ["482913", "731204", "550192", "fake-reset-marker", "737"] {
            assert!(!debug.contains(marker), "debug leaked {marker}");
        }
    }

    let safe = "Monthly newsletter: we shipped a new feature today.";
    assert_eq!(classify_sensitive_message(safe), None);
    match filter_message_for_model(safe, &KnownSecrets::new()) {
        FilteredMessage::Visible(text) => assert_eq!(text.as_str(), safe),
        FilteredMessage::Hidden(reason) => panic!("safe message hidden: {reason:?}"),
    }

    let mut known = KnownSecrets::new();
    known.add("fake-known-secret-marker");
    let message = "friendly message containing fake-known-secret-marker";
    assert!(matches!(
        filter_message_for_model(message, &known),
        FilteredMessage::Hidden(HiddenReason::KnownSecret)
    ));
    let debug = format!("{:?}", filter_message_for_model(safe, &KnownSecrets::new()));
    assert!(!debug.contains("Monthly newsletter"));
}

#[test]
fn model_outputs_and_speech_fail_closed_on_secret_codes_and_cards() {
    let mut known = KnownSecrets::new();
    let secret = "fake-secret-marker-K5-output";
    known.add(secret);

    for text in [
        format!("page says {secret}"),
        format!("encoded {}", b64(secret.as_bytes(), false, true)),
        secret.chars().map(|c| format!("{c} ")).collect::<String>(),
    ] {
        let error = sanitize_model_output(&text, &known).expect_err("secret output must fail");
        assert!(matches!(error, NonDisclosureError::SecretDisclosure));
        assert!(!format!("{error}").contains(secret));
        assert!(!format!("{error:?}").contains(secret));
    }
    assert_eq!(
        sanitize_model_output("Your login code is 482913", &known)
            .expect_err("code output must fail")
            .to_string(),
        "content is hidden from model-facing output"
    );
    assert_eq!(
        sanitize_model_output("safe visible text", &known)
            .expect("safe output")
            .as_str(),
        "safe visible text"
    );

    for blocked in [
        format!("the value is {secret}"),
        "Your code is 482913".to_owned(),
        "Reset link: https://example.test/reset?token=xyz".to_owned(),
        "Enter CVV 737".to_owned(),
        "Card 4111 1111 1111 4417 was charged".to_owned(),
    ] {
        let error = sanitize_speech(&blocked, &known).expect_err("speech must block");
        assert!(matches!(
            error,
            NonDisclosureError::SpeechBlocked | NonDisclosureError::Hidden(_)
        ));
        let rendered = format!("{error}");
        assert!(!rendered.contains("482913"));
        assert!(!rendered.contains("4111"));
        assert!(!rendered.contains(secret));
    }
    assert_eq!(
        sanitize_speech("The weather is sunny today.", &known)
            .expect("safe speech")
            .as_str(),
        "The weather is sunny today."
    );
}

#[test]
fn diagnostics_logs_and_errors_scrub_secrets_and_sensitive_messages() {
    let mut known = KnownSecrets::new();
    let secret = "fake-secret-marker-K5-log";
    known.add(secret);
    for text in [
        format!("error handling {secret}"),
        format!("leaked coded {}", b64(secret.as_bytes(), false, true)),
        secret.chars().map(|c| format!("{c}-")).collect::<String>(),
        "Your verification code is 482913".to_owned(),
        "Enter CVV 737".to_owned(),
    ] {
        let scrubbed = scrub_diagnostic(&text, &known);
        assert_eq!(scrubbed.as_str(), "[REDACTED]");
        assert!(!scrubbed.contains(secret));
        assert!(!scrubbed.contains("482913"));
        assert!(!scrubbed.contains("737"));
    }
    assert_eq!(
        scrub_diagnostic("safe diagnostic line", &known).as_str(),
        "safe diagnostic line"
    );
    let record = AuditRecord::new(
        "op-1",
        "fill_login",
        format!("task with {secret}"),
        "item",
        None,
        AuditRoute::ModelRequest,
        AuditOutcome::Requested,
    )
    .expect("record shape");
    let error = record
        .validate_against(&known)
        .expect_err("audit record with secret must fail");
    assert!(!format!("{error}").contains(secret));

    let mut sink: Vec<u8> = Vec::new();
    write_diagnostic_line(&mut sink, "safe diagnostic line", &known).expect("write safe line");
    write_diagnostic_line(&mut sink, &format!("failed with {secret}"), &known)
        .expect("write secret line");
    write_diagnostic_line(&mut sink, "Your verification code is 482913", &known)
        .expect("write coded line");
    let written = String::from_utf8(sink).expect("diagnostic utf-8");
    assert!(written.contains("safe diagnostic line\n[REDACTED]\n[REDACTED]\n"));
    assert!(!written.contains(secret));
    assert!(!written.contains("482913"));
}

#[test]
fn model_requests_drop_sensitive_messages_before_serialization() {
    let mut known = KnownSecrets::new();
    let secret = "fake-known-secret-K5-req";
    known.add(secret);
    let messages = [
        "safe message one",
        "Your code is 482913",
        "friendly text with fake-known-secret-K5-req inside",
        "Reset now: https://example.test/reset?token=abc123",
        "safe message two",
    ];
    let request = sanitize_model_request(&messages, &known);
    assert_eq!(request.messages().len(), 2);
    assert_eq!(request.messages()[0].as_str(), "safe message one");
    assert_eq!(request.messages()[1].as_str(), "safe message two");
    assert_eq!(
        request.hidden(),
        [
            HiddenReason::EmailOrSmsCode,
            HiddenReason::KnownSecret,
            HiddenReason::ResetLink,
        ]
        .as_slice()
    );
    let json = request.to_json_value().to_string();
    assert!(json.contains("safe message one"));
    assert!(json.contains("safe message two"));
    assert!(json.contains("\"hidden_count\":3"));
    for marker in ["482913", "fake-known-secret-K5-req", "token=abc123"] {
        assert!(!json.contains(marker), "request JSON leaked {marker}");
    }
    let debug = format!("{request:?}");
    assert!(debug.contains("visible_count: 2"));
    assert!(debug.contains("hidden_count: 3"));
    assert!(!debug.contains("safe message one"));
    assert!(!debug.contains("482913"));
}

struct FakePrompt {
    calls: Mutex<Vec<String>>,
    response: Result<Vec<u8>, ()>,
}

impl SecretPrompt for FakePrompt {
    fn read_secret(&self, label: &str) -> Result<Zeroizing<Vec<u8>>, PromptError> {
        self.calls.lock().expect("calls").push(label.to_owned());
        match &self.response {
            Ok(bytes) => Ok(Zeroizing::new(bytes.clone())),
            Err(()) => Err(PromptError::Unavailable),
        }
    }
}

#[test]
fn secrets_enter_only_through_the_masked_prompt_and_never_debug() {
    let marker = "fake-secret-marker-K5-prompt";
    let prompt = FakePrompt {
        calls: Mutex::new(Vec::new()),
        response: Ok(marker.as_bytes().to_vec()),
    };
    let value = prompt_secret_value(&prompt, "Login password").expect("prompt value");
    assert_eq!(value.as_str(), marker);
    assert_eq!(
        prompt.calls.lock().expect("calls").as_slice(),
        &["Login password".to_owned()]
    );

    let origin = Origin::parse("https://shop.example").expect("origin");
    let item = capture_secret_item(
        &prompt,
        "login-1",
        SecretKind::Login,
        "Shop login",
        Some(origin.clone()),
        Some("titan".to_owned()),
        None,
    )
    .expect("captured login");
    assert_eq!(item.secret_str(), marker);
    let debug = format!("{item:?}");
    assert!(debug.contains("[REDACTED]"));
    assert!(!debug.contains(marker));

    // Stored vault files remain ciphertext-only and list refs expose only metadata.
    let card_number = "4000000000004417";
    let card_prompt = FakePrompt {
        calls: Mutex::new(Vec::new()),
        response: Ok(card_number.as_bytes().to_vec()),
    };
    let card = capture_secret_item(
        &card_prompt,
        "card-1",
        SecretKind::Card,
        "Personal card ending 4417",
        Some(origin),
        None,
        Some("12/29".to_owned()),
    )
    .expect("captured card");
    let vault_root = TempDir::new().expect("vault root");
    std::fs::set_permissions(
        vault_root.path(),
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    )
    .expect("mode");
    let key = atlas_keep::MasterKey::from_bytes(&[9_u8; 32]).expect("key");
    let mut vault = Vault::initialize(
        VaultStore::open(vault_root.path()).expect("store"),
        "owner",
        key,
        "master-v1",
        Instant::now(),
    )
    .expect("vault");
    let reference = SecretVault::new(&mut vault)
        .add_item(card)
        .expect("add card");
    assert_eq!(reference.card_last4.as_deref(), Some("4417"));
    let serialized = serde_json::to_string(&reference).expect("ref json");
    assert!(!serialized.contains(card_number));
    // Scan every stored file for the plaintext marker/card: one hit fails.
    for entry in std::fs::read_dir(vault_root.path()).expect("vault entries") {
        let path = entry.expect("entry").path();
        if path.is_file() {
            let bytes = std::fs::read(&path).expect("read vault file");
            assert!(!bytes.windows(marker.len()).any(|w| w == marker.as_bytes()));
            assert!(!bytes
                .windows(card_number.len())
                .any(|w| w == card_number.as_bytes()));
        }
    }
}

#[test]
fn prompt_rejects_bad_values_and_prompt_errors_hide_details() {
    let invalid_utf8 = FakePrompt {
        calls: Mutex::new(Vec::new()),
        response: Ok(vec![0xff, 0xfe]),
    };
    assert!(matches!(
        prompt_secret_value(&invalid_utf8, "Value"),
        Err(SecretEntryError::InvalidEncoding)
    ));
    let control = FakePrompt {
        calls: Mutex::new(Vec::new()),
        response: Ok(b"secret\nsecond".to_vec()),
    };
    assert!(matches!(
        prompt_secret_value(&control, "Value"),
        Err(SecretEntryError::InvalidSecret)
    ));
    let unavailable = FakePrompt {
        calls: Mutex::new(Vec::new()),
        response: Err(()),
    };
    let error = prompt_secret_value(&unavailable, "Value").expect_err("prompt error");
    assert_eq!(error.to_string(), "secret prompt is unavailable");
    assert!(!format!("{error:?}").contains("fake-secret-marker"));
    assert!(matches!(
        prompt_secret_value(&unavailable, ""),
        Err(SecretEntryError::InvalidSecret)
    ));
}
