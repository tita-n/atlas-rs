use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::Path;
use std::time::Instant;

use atlas_keep::{
    decrypt, open_recovery_key, seal_recovery_key, BackupEntry, MasterKey, RecoveryRotation,
    StoreError, Vault, VaultBackup, VaultContext, VaultError, VaultSessionError, VaultStore,
};
use tempfile::TempDir;

const OWNER: &str = "atlas-owner";
const OLD_KEY: [u8; 32] = [0x31; 32];
const NEW_KEY: [u8; 32] = [0x7a; 32];
const PASSPHRASE: &[u8] = b"test-only rotation recovery phrase";
const LOGIN_MARKER: &[u8] = b"KEEP-ROTATION-LOGIN-CANARY-NOT-A-SECRET";
const CARD_MARKER: &[u8] = b"KEEP-ROTATION-CARD-CANARY-NOT-A-SECRET";

fn context(record: &str, purpose: &str) -> VaultContext {
    VaultContext::new(OWNER, record, purpose).expect("valid context")
}

fn record_contexts() -> [VaultContext; 2] {
    [
        context("login-1", "login-password"),
        context("card-2", "card-number"),
    ]
}

fn snapshot_data(root: &Path) -> BTreeMap<String, Vec<u8>> {
    fs::read_dir(root.join("data"))
        .expect("data directory")
        .map(|entry| {
            let entry = entry.expect("data entry");
            (
                entry.file_name().to_string_lossy().into_owned(),
                fs::read(entry.path()).expect("data file"),
            )
        })
        .collect()
}

fn root_entries(root: &Path) -> Vec<String> {
    let mut names = fs::read_dir(root)
        .expect("vault root")
        .map(|entry| {
            entry
                .expect("root entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect::<Vec<_>>();
    names.sort();
    names
}

fn setup_store_with_recovery(root: &Path) -> Vault {
    let now = Instant::now();
    let contexts = record_contexts();
    let store = VaultStore::open(root).expect("private store");
    let mut vault = Vault::initialize(
        store,
        OWNER,
        MasterKey::from_bytes(&OLD_KEY).expect("old key"),
        "master-v1",
        now,
    )
    .expect("initialize vault");
    vault
        .put_record(&contexts[0], LOGIN_MARKER, now)
        .expect("store login marker");
    vault
        .put_record(&contexts[1], CARD_MARKER, now)
        .expect("store card marker");
    drop(vault);

    let store = VaultStore::open(root).expect("reopen store");
    let recovery_context = context("master-key-v1", "recovery");
    let old_recovery =
        seal_recovery_key(&OLD_KEY, PASSPHRASE, &recovery_context).expect("seal old recovery");
    store
        .store_recovery(&old_recovery)
        .expect("store recovery envelope");
    drop(store);

    let store = VaultStore::open(root).expect("reopen store for session");
    Vault::open(
        store,
        OWNER,
        MasterKey::from_bytes(&OLD_KEY).expect("old key"),
        now,
    )
    .expect("open vault")
}

#[test]
fn full_vault_rotation_reencrypts_records_recovery_and_backup_atomically() {
    let temp = TempDir::new().expect("temporary root");
    let root = temp.path().join("vault");
    let now = Instant::now();
    let contexts = record_contexts();
    let recovery_context = context("master-key-v1", "recovery");
    let vault = setup_store_with_recovery(&root);

    // Add an encrypted backup containing both records and an old-key recovery
    // envelope, as if the user had already saved one.
    drop(vault);
    let store = VaultStore::open(&root).expect("store for backup");
    let old_recovery =
        seal_recovery_key(&OLD_KEY, PASSPHRASE, &recovery_context).expect("seal backup recovery");
    let backup = VaultBackup::new(
        recovery_context.clone(),
        old_recovery,
        vec![
            BackupEntry::new(
                contexts[0].clone(),
                store.load_record("login-1").expect("load login envelope"),
            ),
            BackupEntry::new(
                contexts[1].clone(),
                store.load_record("card-2").expect("load card envelope"),
            ),
        ],
    )
    .expect("build old backup");
    store.store_backup(&backup).expect("store backup");
    assert_eq!(root_entries(&root), vec!["data"]);
    drop(store);

    let store = VaultStore::open(&root).expect("store for rotation");
    let mut vault = Vault::open(
        store,
        OWNER,
        MasterKey::from_bytes(&OLD_KEY).expect("old key"),
        now,
    )
    .expect("open vault for rotation");
    let report = vault
        .rotate_master_key(
            MasterKey::from_bytes(&NEW_KEY).expect("new key"),
            "master-v2",
            &contexts,
            Some(RecoveryRotation::new(PASSPHRASE, recovery_context.clone())),
            now,
        )
        .expect("rotate full vault");
    assert_eq!(report.records_rotated(), 2);
    assert_eq!(report.backup_entries_rotated(), 2);
    assert!(report.recovery_updated());
    assert_eq!(vault.key_id(), "master-v2");
    assert_eq!(
        vault
            .get_record(&contexts[0], now)
            .expect("read rotated login")
            .as_slice(),
        LOGIN_MARKER
    );
    assert_eq!(
        vault
            .get_record(&contexts[1], now)
            .expect("read rotated card")
            .as_slice(),
        CARD_MARKER
    );
    drop(vault);
    assert_eq!(root_entries(&root), vec!["data"]);

    let data_files = snapshot_data(&root);
    assert_eq!(data_files.len(), 5);
    for (name, bytes) in &data_files {
        assert!(
            !bytes
                .windows(LOGIN_MARKER.len())
                .any(|window| window == LOGIN_MARKER),
            "{name}"
        );
        assert!(
            !bytes
                .windows(CARD_MARKER.len())
                .any(|window| window == CARD_MARKER),
            "{name}"
        );
        assert!(!bytes.windows(OLD_KEY.len()).any(|window| window == OLD_KEY));
        assert!(!bytes.windows(NEW_KEY.len()).any(|window| window == NEW_KEY));
    }

    let old_open = Vault::open(
        VaultStore::open(&root).expect("store for old-key check"),
        OWNER,
        MasterKey::from_bytes(&OLD_KEY).expect("old key"),
        now,
    );
    assert!(matches!(old_open, Err(VaultSessionError::KeyMismatch)));

    let store = VaultStore::open(&root).expect("store for new-key check");
    let persisted_recovery = store.load_recovery().expect("load rotated recovery");
    let recovered = open_recovery_key(PASSPHRASE, &recovery_context, &persisted_recovery)
        .expect("passphrase opens rotated recovery");
    assert_eq!(recovered.as_slice(), NEW_KEY);
    assert_eq!(
        decrypt(
            &recovered,
            "master-v2",
            &contexts[0],
            &store.load_record("login-1").expect("load rotated login")
        )
        .expect("recovered key opens rotated login")
        .as_slice(),
        LOGIN_MARKER
    );
    assert_eq!(
        decrypt(
            &recovered,
            "master-v2",
            &contexts[1],
            &store.load_record("card-2").expect("load rotated card")
        )
        .expect("recovered key opens rotated card")
        .as_slice(),
        CARD_MARKER
    );
    assert!(decrypt(
        &OLD_KEY,
        "master-v1",
        &contexts[0],
        &store.load_record("login-1").expect("load rotated login")
    )
    .is_err());

    let rotated_backup = store.load_backup().expect("load rotated backup");
    assert!(rotated_backup.recovery_context() == &recovery_context);
    let backup_key = open_recovery_key(
        PASSPHRASE,
        rotated_backup.recovery_context(),
        rotated_backup.recovery(),
    )
    .expect("rotated backup recovery opens");
    assert_eq!(backup_key.as_slice(), NEW_KEY);
    assert_eq!(rotated_backup.entries().len(), 2);
    for (entry, marker) in rotated_backup
        .entries()
        .iter()
        .zip([LOGIN_MARKER, CARD_MARKER])
    {
        assert_eq!(
            decrypt(&backup_key, "master-v2", entry.context(), entry.envelope())
                .expect("rotated backup entry decrypts")
                .as_slice(),
            marker
        );
    }
    drop(store);

    let store = VaultStore::open(&root).expect("store for new vault open");
    let mut vault = Vault::open(
        store,
        OWNER,
        MasterKey::from_bytes(&NEW_KEY).expect("new key"),
        now,
    )
    .expect("vault opens with new key");
    assert_eq!(vault.key_id(), "master-v2");
    assert_eq!(
        vault
            .get_record(&contexts[1], now)
            .expect("reopened rotated card")
            .as_slice(),
        CARD_MARKER
    );
}

#[test]
fn failed_rotation_preserves_old_vault_bytes_and_session() {
    let temp = TempDir::new().expect("temporary root");
    let root = temp.path().join("vault");
    let now = Instant::now();
    let contexts = record_contexts();
    let recovery_context = context("master-key-v1", "recovery");
    let mut vault = setup_store_with_recovery(&root);
    let before = snapshot_data(&root);

    assert!(matches!(
        vault.rotate_master_key(
            MasterKey::from_bytes(&NEW_KEY).expect("new key"),
            "master-v2",
            &[contexts[0].clone()],
            Some(RecoveryRotation::new(PASSPHRASE, recovery_context.clone())),
            now,
        ),
        Err(VaultSessionError::RotationContextMismatch)
    ));
    assert_eq!(snapshot_data(&root), before);
    assert_eq!(vault.key_id(), "master-v1");
    assert!(!vault.is_locked());

    assert!(matches!(
        vault.rotate_master_key(
            MasterKey::from_bytes(&NEW_KEY).expect("new key"),
            "master-v2",
            &[contexts[0].clone(), context("card-2", "wrong-purpose"),],
            Some(RecoveryRotation::new(PASSPHRASE, recovery_context.clone())),
            now,
        ),
        Err(VaultSessionError::Vault(VaultError::AuthenticationFailed))
    ));
    assert_eq!(snapshot_data(&root), before);
    assert_eq!(root_entries(&root), vec!["data"]);

    assert!(matches!(
        vault.rotate_master_key(
            MasterKey::from_bytes(&NEW_KEY).expect("new key"),
            "master-v2",
            &contexts,
            None,
            now,
        ),
        Err(VaultSessionError::RecoveryUpdateRequired)
    ));
    assert_eq!(snapshot_data(&root), before);

    assert!(matches!(
        vault.rotate_master_key(
            MasterKey::from_bytes(&NEW_KEY).expect("new key"),
            "master-v1",
            &contexts,
            Some(RecoveryRotation::new(PASSPHRASE, recovery_context.clone())),
            now,
        ),
        Err(VaultSessionError::RotationKeyUnchanged)
    ));
    assert!(matches!(
        vault.rotate_master_key(
            MasterKey::from_bytes(&OLD_KEY).expect("old key"),
            "master-v2",
            &contexts,
            Some(RecoveryRotation::new(PASSPHRASE, recovery_context.clone())),
            now,
        ),
        Err(VaultSessionError::RotationKeyUnchanged)
    ));
    assert_eq!(snapshot_data(&root), before);

    assert!(matches!(
        vault.rotate_master_key(
            MasterKey::from_bytes(&NEW_KEY).expect("new key"),
            "master-v2",
            &contexts,
            Some(RecoveryRotation::new(
                b"wrong recovery phrase for rotation",
                recovery_context.clone()
            )),
            now,
        ),
        Err(VaultSessionError::Vault(VaultError::AuthenticationFailed))
    ));
    assert_eq!(snapshot_data(&root), before);
    assert_eq!(root_entries(&root), vec!["data"]);
    assert_eq!(
        vault
            .get_record(&contexts[0], now)
            .expect("old session still works")
            .as_slice(),
        LOGIN_MARKER
    );

    vault.lock(atlas_keep::LockReason::Manual);
    assert!(matches!(
        vault.rotate_master_key(
            MasterKey::from_bytes(&NEW_KEY).expect("new key"),
            "master-v2",
            &contexts,
            Some(RecoveryRotation::new(PASSPHRASE, recovery_context)),
            now,
        ),
        Err(VaultSessionError::Locked)
    ));
    vault
        .unlock(MasterKey::from_bytes(&OLD_KEY).expect("old key"), now)
        .expect("old key unlocks after failed rotation");
    assert_eq!(
        vault
            .get_record(&contexts[1], now)
            .expect("card still readable")
            .as_slice(),
        CARD_MARKER
    );
}

#[test]
fn stale_rotation_staging_is_cleaned_and_unexpected_root_entries_fail_closed() {
    let temp = TempDir::new().expect("temporary root");
    let root = temp.path().join("vault");
    let now = Instant::now();
    let vault = setup_store_with_recovery(&root);
    drop(vault);

    let stale = root.join(".rotate-simulated-crash");
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&stale)
        .expect("stale staging dir");
    fs::write(stale.join("partial.akv"), b"partial").expect("partial staged file");
    fs::set_permissions(stale.join("partial.akv"), fs::Permissions::from_mode(0o600))
        .expect("partial mode");

    let store = VaultStore::open(&root).expect("open cleans stale staging");
    assert_eq!(root_entries(&root), vec!["data"]);
    assert_eq!(
        decrypt(
            &OLD_KEY,
            "master-v1",
            &record_contexts()[0],
            &store.load_record("login-1").expect("old record preserved")
        )
        .expect("record still decrypts")
        .as_slice(),
        LOGIN_MARKER
    );

    let stray = root.join("stray-file");
    fs::write(&stray, b"not-part-of-vault").expect("stray file");
    assert!(matches!(
        VaultStore::open(&root),
        Err(StoreError::UnsafeDirectory { .. })
    ));
    fs::remove_file(&stray).expect("remove stray");

    let linked = root.join(".rotate-link");
    std::os::unix::fs::symlink(temp.path(), &linked).expect("staging symlink");
    assert!(matches!(
        VaultStore::open(&root),
        Err(StoreError::UnsafeDirectory { .. })
    ));
    fs::remove_file(&linked).expect("remove symlink");
    let store = VaultStore::open(&root).expect("store reopens after cleanup");
    let _ = Vault::open(
        store,
        OWNER,
        MasterKey::from_bytes(&OLD_KEY).expect("old key"),
        now,
    )
    .expect("vault still opens after failed stale cleanup checks");
}

#[test]
fn rotation_rejects_invalid_new_key_and_ids_without_changing_store() {
    let temp = TempDir::new().expect("temporary root");
    let root = temp.path().join("vault");
    let now = Instant::now();
    let contexts = record_contexts();
    let mut vault = setup_store_with_recovery(&root);
    let before = snapshot_data(&root);

    assert!(matches!(
        vault.rotate_master_key(
            MasterKey::from_bytes(&NEW_KEY).expect("new key"),
            "",
            &contexts,
            None,
            now,
        ),
        Err(VaultSessionError::Vault(VaultError::InvalidContext))
    ));
    assert!(matches!(
        vault.rotate_master_key(
            MasterKey::from_bytes(&NEW_KEY).expect("new key"),
            "master\0v2",
            &contexts,
            None,
            now,
        ),
        Err(VaultSessionError::Vault(VaultError::InvalidContext))
    ));
    let mut wrong_owner = contexts.to_vec();
    wrong_owner[0] =
        VaultContext::new("other-owner", "login-1", "login-password").expect("other-owner context");
    assert!(matches!(
        vault.rotate_master_key(
            MasterKey::from_bytes(&NEW_KEY).expect("new key"),
            "master-v2",
            &wrong_owner,
            None,
            now,
        ),
        Err(VaultSessionError::Vault(VaultError::InvalidContext))
    ));
    assert_eq!(snapshot_data(&root), before);
    assert_eq!(root_entries(&root), vec!["data"]);
    assert_eq!(vault.key_id(), "master-v1");
}
