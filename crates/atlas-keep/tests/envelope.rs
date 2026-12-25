use atlas_keep::{decrypt, encrypt, VaultContext, VaultError};

fn context(owner: &str, record: &str, purpose: &str) -> VaultContext {
    VaultContext::new(owner, record, purpose).expect("valid context")
}

#[test]
fn envelope_encrypts_with_fresh_per_item_keys_and_round_trips() {
    let master = [0x45; 32];
    let context = context("atlas-user", "credential-7", "login-password");
    let marker = b"keep-secret-canary-unique";

    let first = encrypt(&master, "master-v1", &context, marker).expect("encrypt first");
    let second = encrypt(&master, "master-v1", &context, marker).expect("encrypt second");

    assert_eq!(first.version(), 1);
    assert_eq!(first.key_id(), "master-v1");
    assert_ne!(first.wrapped_key(), second.wrapped_key());
    assert_ne!(first.ciphertext(), second.ciphertext());
    assert!(!format!("{first:?}").contains("keep-secret-canary-unique"));
    assert!(!first
        .ciphertext()
        .windows(marker.len())
        .any(|window| window == marker));
    let opened = decrypt(&master, "master-v1", &context, &first).expect("decrypt");
    assert_eq!(opened.as_slice(), marker);
}

#[test]
fn envelope_authentication_binds_owner_record_purpose_and_key_id() {
    let master = [0x45; 32];
    let envelope = encrypt(
        &master,
        "master-v1",
        &context("atlas-user", "credential-7", "login-password"),
        b"canary-secret",
    )
    .expect("encrypt");

    for wrong_context in [
        context("other-user", "credential-7", "login-password"),
        context("atlas-user", "credential-8", "login-password"),
        context("atlas-user", "credential-7", "card-number"),
    ] {
        assert_eq!(
            decrypt(&master, "master-v1", &wrong_context, &envelope).err(),
            Some(VaultError::AuthenticationFailed)
        );
    }
    assert_eq!(
        decrypt(
            &master,
            "master-v2",
            &context("atlas-user", "credential-7", "login-password"),
            &envelope
        )
        .err(),
        Some(VaultError::AuthenticationFailed)
    );
    assert_eq!(
        decrypt(
            &[0x46; 32],
            "master-v1",
            &context("atlas-user", "credential-7", "login-password"),
            &envelope
        )
        .err(),
        Some(VaultError::AuthenticationFailed)
    );
}

#[test]
fn rejects_invalid_keys_and_context_without_producing_an_envelope() {
    assert_eq!(
        VaultContext::new("", "record", "purpose").err(),
        Some(VaultError::InvalidContext)
    );
    assert_eq!(
        VaultContext::new("owner", "record\0x", "purpose").err(),
        Some(VaultError::InvalidContext)
    );
    assert_eq!(
        encrypt(
            &[1; 31],
            "master-v1",
            &context("owner", "record", "purpose"),
            b"x"
        )
        .err(),
        Some(VaultError::InvalidMasterKey)
    );
    assert_eq!(
        encrypt(&[1; 32], "", &context("owner", "record", "purpose"), b"x").err(),
        Some(VaultError::InvalidContext)
    );
}
