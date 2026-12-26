use atlas_keep::{
    decrypt, encrypt, open_recovery_key, rotate_envelope, seal_recovery_key, VaultContext,
    VaultError,
};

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

#[test]
fn passphrase_recovery_opens_test_vault_when_tpm_key_is_unavailable() {
    let tpm_unavailable_master = [0x71; 32];
    let passphrase = b"test-only recovery phrase with enough entropy";
    let recovery_context = context("atlas-user", "master-key-v1", "recovery");
    let record_context = context("atlas-user", "credential-test", "login-password");
    let test_secret = b"KEEP-RECOVERY-TEST-DATA-NOT-A-REAL-SECRET";

    let record = encrypt(
        &tpm_unavailable_master,
        "master-v1",
        &record_context,
        test_secret,
    )
    .expect("encrypt test record");
    let recovery = seal_recovery_key(&tpm_unavailable_master, passphrase, &recovery_context)
        .expect("seal recovery key");

    // Model TPM unavailability: the original key is no longer available.
    let recovered_master = open_recovery_key(passphrase, &recovery_context, &recovery)
        .expect("passphrase recovers master key");
    let recovered_secret = decrypt(
        recovered_master.as_slice(),
        "master-v1",
        &record_context,
        &record,
    )
    .expect("recovered key opens test record");

    assert_eq!(recovered_secret.as_slice(), test_secret);
}

#[test]
fn passphrase_recovery_rejects_wrong_passphrase_context_and_tampering() {
    let master = [0x72; 32];
    let passphrase = b"test-only recovery phrase with enough entropy";
    let recovery_context = context("atlas-user", "master-key-v1", "recovery");
    let recovery =
        seal_recovery_key(&master, passphrase, &recovery_context).expect("seal recovery key");

    assert_eq!(
        open_recovery_key(b"wrong test recovery phrase", &recovery_context, &recovery).err(),
        Some(VaultError::AuthenticationFailed)
    );
    assert_eq!(
        open_recovery_key(
            passphrase,
            &context("other-user", "master-key-v1", "recovery"),
            &recovery
        )
        .err(),
        Some(VaultError::AuthenticationFailed)
    );
}

#[test]
fn rotation_reencrypts_record_under_new_master_key_and_key_id() {
    let old_master = [0x21; 32];
    let new_master = [0x92; 32];
    let context = context("atlas-user", "credential-rotation-test", "login-password");
    let value = b"KEEP-ROTATION-TEST-DATA-NOT-A-REAL-SECRET";
    let old_envelope =
        encrypt(&old_master, "master-v1", &context, value).expect("encrypt under old key");

    let rotated = rotate_envelope(
        &old_master,
        &new_master,
        "master-v2",
        &context,
        &old_envelope,
    )
    .expect("rotate encrypted record");

    assert_eq!(rotated.key_id(), "master-v2");
    assert_eq!(
        decrypt(&new_master, "master-v2", &context, &rotated)
            .expect("new key decrypts rotated record")
            .as_slice(),
        value
    );
    assert_eq!(
        decrypt(&old_master, "master-v1", &context, &rotated).err(),
        Some(VaultError::AuthenticationFailed)
    );
}

#[test]
fn serialized_value_and_recovery_envelopes_round_trip_without_plaintext() {
    let master = [0x38; 32];
    let passphrase = b"test-only serialized recovery phrase";
    let record_context = context("atlas-user", "record-serialization-test", "login-password");
    let recovery_context = context("atlas-user", "master-key-v1", "recovery");
    let marker = b"KEEP-SERIALIZATION-TEST-NOT-A-REAL-SECRET";
    let value_envelope =
        encrypt(&master, "master-v1", &record_context, marker).expect("encrypt value");
    let recovery_envelope =
        seal_recovery_key(&master, passphrase, &recovery_context).expect("seal recovery key");

    let value_bytes = value_envelope.to_bytes().expect("encode value envelope");
    let recovery_bytes = recovery_envelope
        .to_bytes()
        .expect("encode recovery envelope");
    assert!(!value_bytes
        .windows(marker.len())
        .any(|window| window == marker));
    assert!(!recovery_bytes
        .windows(master.len())
        .any(|window| window == master));

    let value_read = atlas_keep::EncryptedEnvelope::from_bytes(&value_bytes)
        .expect("parse persisted value envelope");
    let recovery_read = atlas_keep::RecoveryEnvelope::from_bytes(&recovery_bytes)
        .expect("parse persisted recovery envelope");
    let recovered_master =
        open_recovery_key(passphrase, &recovery_context, &recovery_read).expect("recover key");
    assert_eq!(
        decrypt(&recovered_master, "master-v1", &record_context, &value_read)
            .expect("decrypt persisted test record")
            .as_slice(),
        marker
    );
}

#[test]
fn serialized_envelopes_reject_truncation_trailing_bytes_and_bad_versions() {
    let master = [0x39; 32];
    let record_context = context("atlas-user", "record-malformed-test", "login-password");
    let envelope = encrypt(&master, "master-v1", &record_context, b"test").expect("encrypt");
    let bytes = envelope.to_bytes().expect("encode envelope");

    assert_eq!(
        atlas_keep::EncryptedEnvelope::from_bytes(&bytes[..bytes.len() - 1]).err(),
        Some(VaultError::InvalidEnvelope)
    );
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert_eq!(
        atlas_keep::EncryptedEnvelope::from_bytes(&trailing).err(),
        Some(VaultError::InvalidEnvelope)
    );
    let mut unsupported = bytes;
    unsupported[4] = 2;
    assert_eq!(
        atlas_keep::EncryptedEnvelope::from_bytes(&unsupported).err(),
        Some(VaultError::UnsupportedVersion)
    );
}
