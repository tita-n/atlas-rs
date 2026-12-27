use std::fs;
use std::os::unix::fs::{symlink, DirBuilderExt, PermissionsExt};

use atlas_keep::{
    decrypt, encrypt, open_recovery_key, seal_recovery_key, BackupEntry, StoreError, VaultBackup,
    VaultContext, VaultError, VaultStore,
};
use tempfile::TempDir;

fn context(owner: &str, record: &str, purpose: &str) -> VaultContext {
    VaultContext::new(owner, record, purpose).expect("valid context")
}

#[test]
fn private_store_persists_only_encrypted_value_and_recovery_envelopes() {
    let temp = TempDir::new().expect("temporary root");
    let root = temp.path().join("vault");
    let store = VaultStore::open(&root).expect("create private store");
    let master = [0x2a; 32];
    let passphrase = b"test-only storage recovery phrase";
    let value_context = context("owner", "record-1", "login-password");
    let recovery_context = context("owner", "master-v1", "recovery");
    let marker = b"KEEP-STORAGE-TEST-NOT-A-REAL-SECRET";
    let value = encrypt(&master, "master-v1", &value_context, marker).expect("encrypt");
    let recovery = seal_recovery_key(&master, passphrase, &recovery_context).expect("recovery");

    store
        .store_record("record-1", &value)
        .expect("persist record");
    store
        .store_recovery(&recovery)
        .expect("persist recovery envelope");

    let root_mode = fs::metadata(&root)
        .expect("store metadata")
        .permissions()
        .mode()
        & 0o777;
    let data_mode = fs::metadata(root.join("data"))
        .expect("store data metadata")
        .permissions()
        .mode()
        & 0o777;
    let record_path = root.join("data/record-1.akv");
    let recovery_path = root.join("data/recovery.akr");
    for path in [&record_path, &recovery_path] {
        let metadata = fs::metadata(path).expect("envelope metadata");
        assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
        let bytes = fs::read(path).expect("encrypted envelope bytes");
        assert!(!bytes.windows(marker.len()).any(|window| window == marker));
    }
    assert_eq!(root_mode, 0o700);
    assert_eq!(data_mode, 0o700);

    let persisted_value = store.load_record("record-1").expect("load value");
    let persisted_recovery = store.load_recovery().expect("load recovery");
    let recovered_master = open_recovery_key(passphrase, &recovery_context, &persisted_recovery)
        .expect("open recovery key");
    assert_eq!(
        decrypt(
            &recovered_master,
            "master-v1",
            &value_context,
            &persisted_value
        )
        .expect("decrypt persisted record")
        .as_slice(),
        marker
    );
}

#[test]
fn private_store_rejects_unsafe_directories_files_and_record_ids() {
    let temp = TempDir::new().expect("temporary root");
    let broad = temp.path().join("broad");
    fs::create_dir(&broad).expect("directory");
    fs::set_permissions(&broad, fs::Permissions::from_mode(0o755)).expect("broad mode");
    let error = VaultStore::open(&broad)
        .err()
        .expect("broad directory must fail");
    let message = error.to_string();
    assert!(matches!(error, StoreError::UnsafeDirectory { .. }));
    assert!(message.contains(&broad.display().to_string()));
    assert!(
        message.contains("permissions 0755"),
        "unexpected error: {message}"
    );

    let outside = temp.path().join("outside");
    fs::create_dir(&outside).expect("outside directory");
    let linked_root = temp.path().join("linked-root");
    symlink(&outside, &linked_root).expect("symlink root");
    let error = VaultStore::open(&linked_root)
        .err()
        .expect("symlink root must fail");
    let message = error.to_string();
    assert!(matches!(error, StoreError::UnsafeDirectory { .. }));
    assert!(message.contains(&linked_root.display().to_string()));
    assert!(
        message.contains("not a real directory"),
        "unexpected error: {message}"
    );

    let state_like = temp.path().join("state-like");
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&state_like)
        .expect("state-like dir");
    fs::DirBuilder::new()
        .mode(0o700)
        .create(state_like.join("vault"))
        .expect("nested vault dir");
    let error = VaultStore::open(&state_like)
        .err()
        .expect("state directory is not a vault root");
    let message = error.to_string();
    assert!(matches!(error, StoreError::UnsafeDirectory { .. }));
    assert!(message.contains(&state_like.display().to_string()));
    assert!(
        message.contains("unexpected entry \"vault\""),
        "unexpected error: {message}"
    );

    let safe_root = temp.path().join("safe");
    let store = VaultStore::open(&safe_root).expect("private store");
    assert!(matches!(
        store.load_record("../outside"),
        Err(StoreError::InvalidRecordId)
    ));
    let target = temp.path().join("target");
    fs::write(&target, b"untouched").expect("target");
    symlink(&target, safe_root.join("data/record-1.akv")).expect("symlink envelope");
    assert!(matches!(
        store.load_record("record-1"),
        Err(StoreError::UnsafeFile)
    ));
    assert_eq!(fs::read(target).expect("target remains"), b"untouched");
}

#[test]
fn encrypted_backup_restores_records_without_tpm_and_is_stored_privately() {
    let temp = TempDir::new().expect("temporary root");
    let store = VaultStore::open(temp.path().join("vault")).expect("private store");
    let master = [0x4b; 32];
    let passphrase = b"test-only portable recovery phrase";
    let recovery_context = context("owner", "master-key-v1", "recovery");
    let records = [
        (
            context("owner", "email-login", "login-password"),
            b"KEEP-BACKUP-EMAIL-TEST-NOT-SECRET".as_slice(),
        ),
        (
            context("owner", "billing-card", "card-number"),
            b"KEEP-BACKUP-CARD-TEST-NOT-SECRET".as_slice(),
        ),
    ]
    .into_iter()
    .map(|(context, value)| {
        let envelope = encrypt(&master, "master-v1", &context, value).expect("encrypt record");
        (context, value.to_vec(), envelope)
    })
    .collect::<Vec<_>>();
    let recovery =
        seal_recovery_key(&master, passphrase, &recovery_context).expect("wrap backup key");
    let expected_values = records
        .iter()
        .map(|(_, value, _)| value.clone())
        .collect::<Vec<_>>();
    let backup = VaultBackup::new(
        recovery_context.clone(),
        recovery,
        records
            .into_iter()
            .map(|(context, _, envelope)| BackupEntry::new(context, envelope))
            .collect(),
    )
    .expect("build encrypted backup");
    let encoded = backup.to_bytes().expect("encode backup");
    for value in &expected_values {
        assert!(!encoded
            .windows(value.len())
            .any(|window| window == value.as_slice()));
    }
    assert!(!encoded.windows(master.len()).any(|window| window == master));
    store.store_backup(&backup).expect("store backup");

    let path = temp.path().join("vault/data/recovery-backup.akb");
    assert_eq!(
        fs::metadata(path)
            .expect("backup metadata")
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    let loaded = store.load_backup().expect("load backup");
    let recovered_master =
        open_recovery_key(passphrase, loaded.recovery_context(), loaded.recovery())
            .expect("recover master key without TPM");
    assert_eq!(loaded.entries().len(), expected_values.len());
    for (entry, expected) in loaded.entries().iter().zip(expected_values) {
        let restored = decrypt(
            &recovered_master,
            "master-v1",
            entry.context(),
            entry.envelope(),
        )
        .expect("decrypt restored test record");
        assert_eq!(restored.as_slice(), expected);
    }

    assert_eq!(
        VaultBackup::from_bytes(&encoded[..encoded.len() - 1]).err(),
        Some(VaultError::InvalidEnvelope)
    );
    let mut trailing = encoded.clone();
    trailing.push(0);
    assert_eq!(
        VaultBackup::from_bytes(&trailing).err(),
        Some(VaultError::InvalidEnvelope)
    );

    let mut altered_context = encoded;
    let context_start = altered_context
        .windows(b"email-login".len())
        .position(|window| window == b"email-login")
        .expect("test context in manifest");
    altered_context[context_start] ^= 1;
    let altered = VaultBackup::from_bytes(&altered_context).expect("parse altered manifest");
    let altered_key = open_recovery_key(passphrase, altered.recovery_context(), altered.recovery())
        .expect("master key remains recoverable");
    let first = altered.entries().first().expect("first backup entry");
    assert_eq!(
        decrypt(&altered_key, "master-v1", first.context(), first.envelope()).err(),
        Some(VaultError::AuthenticationFailed)
    );
}
