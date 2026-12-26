use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};

use atlas_keep::{
    decrypt, encrypt, open_recovery_key, seal_recovery_key, StoreError, VaultContext, VaultStore,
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
    let record_path = root.join("record-1.akv");
    let recovery_path = root.join("recovery.akr");
    for path in [&record_path, &recovery_path] {
        let metadata = fs::metadata(path).expect("envelope metadata");
        assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
        let bytes = fs::read(path).expect("encrypted envelope bytes");
        assert!(!bytes.windows(marker.len()).any(|window| window == marker));
    }
    assert_eq!(root_mode, 0o700);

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
    assert!(matches!(
        VaultStore::open(&broad),
        Err(StoreError::UnsafeDirectory)
    ));

    let outside = temp.path().join("outside");
    fs::create_dir(&outside).expect("outside directory");
    let linked_root = temp.path().join("linked-root");
    symlink(&outside, &linked_root).expect("symlink root");
    assert!(matches!(
        VaultStore::open(&linked_root),
        Err(StoreError::UnsafeDirectory)
    ));

    let safe_root = temp.path().join("safe");
    let store = VaultStore::open(&safe_root).expect("private store");
    assert!(matches!(
        store.load_record("../outside"),
        Err(StoreError::InvalidRecordId)
    ));
    let target = temp.path().join("target");
    fs::write(&target, b"untouched").expect("target");
    symlink(&target, safe_root.join("record-1.akv")).expect("symlink envelope");
    assert!(matches!(
        store.load_record("record-1"),
        Err(StoreError::UnsafeFile)
    ));
    assert_eq!(fs::read(target).expect("target remains"), b"untouched");
}
