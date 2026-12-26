use std::fs;
use std::os::unix::fs::{symlink, DirBuilderExt, PermissionsExt};
use std::time::{Duration, Instant};

use atlas_keep::{
    encrypt, KeyLoadError, LockPolicy, LockReason, MasterKey, Vault, VaultContext, VaultError,
    VaultEvent, VaultSessionError, VaultStore, MASTER_KEY_CREDENTIAL_NAME,
};
use tempfile::TempDir;

fn context(owner: &str, record: &str, purpose: &str) -> VaultContext {
    VaultContext::new(owner, record, purpose).expect("valid context")
}

#[test]
fn vault_verifies_key_before_use_and_blocks_wrong_or_locked_access() {
    let temp = TempDir::new().expect("temporary root");
    let root = temp.path().join("vault");
    let store = VaultStore::open(&root).expect("private store");
    let now = Instant::now();
    let master = [0x51; 32];
    let wrong = [0x52; 32];
    let owner = "atlas-owner";
    let record = context(owner, "login-1", "login-password");
    let marker = b"KEEP-VAULT-SESSION-TEST-NOT-A-SECRET";

    let mut vault = Vault::initialize(
        store,
        owner,
        MasterKey::from_bytes(&master).expect("master key"),
        "master-v1",
        now,
    )
    .expect("initialize vault");
    vault
        .put_record(&record, marker, now)
        .expect("store test record");

    let key_check_path = root.join("data/master-key-check.akc");
    assert_eq!(
        fs::metadata(&key_check_path)
            .expect("key check metadata")
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    let key_check_bytes = fs::read(&key_check_path).expect("key check bytes");
    assert!(!key_check_bytes
        .windows(master.len())
        .any(|window| window == master));
    let record_path = root.join("data/login-1.akv");
    let record_bytes = fs::read(&record_path).expect("record bytes");
    assert!(!record_bytes
        .windows(marker.len())
        .any(|window| window == marker));

    vault.lock(LockReason::Manual);
    assert!(vault.is_locked());
    assert_eq!(vault.lock_reason(), Some(LockReason::Manual));
    assert!(matches!(
        vault.get_record(&record, now),
        Err(VaultSessionError::Locked)
    ));
    assert!(matches!(
        vault.put_record(&record, b"replacement", now),
        Err(VaultSessionError::Locked)
    ));
    assert!(matches!(
        vault.unlock(MasterKey::from_bytes(&wrong).expect("wrong key"), now),
        Err(VaultSessionError::KeyMismatch)
    ));
    assert!(vault.is_locked());

    vault
        .unlock(MasterKey::from_bytes(&master).expect("master key"), now)
        .expect("correct key unlocks");
    assert!(!vault.is_locked());
    assert_eq!(vault.lock_reason(), None);
    assert_eq!(vault.key_id(), "master-v1");
    assert_eq!(
        vault
            .get_record(&record, now)
            .expect("decrypt stored record")
            .as_slice(),
        marker
    );

    let reopened = VaultStore::open(&root).expect("reopen store");
    assert!(matches!(
        Vault::open(
            reopened,
            owner,
            MasterKey::from_bytes(&wrong).expect("wrong key"),
            now
        ),
        Err(VaultSessionError::KeyMismatch)
    ));
    assert_eq!(
        fs::read(&record_path).expect("record unchanged"),
        record_bytes
    );

    let reopened = VaultStore::open(&root).expect("reopen store again");
    assert!(matches!(
        Vault::initialize(
            reopened,
            owner,
            MasterKey::from_bytes(&master).expect("master key"),
            "master-v2",
            now
        ),
        Err(VaultSessionError::AlreadyInitialized)
    ));
    assert_eq!(
        fs::read(&key_check_path).expect("key check unchanged"),
        key_check_bytes
    );

    let reopened = VaultStore::open(&root).expect("reopen store for valid open");
    let mut reopened = Vault::open(
        reopened,
        owner,
        MasterKey::from_bytes(&master).expect("master key"),
        now,
    )
    .expect("open with valid key");
    assert_eq!(
        reopened
            .get_record(&record, now)
            .expect("decrypt after reopen")
            .as_slice(),
        marker
    );
}

#[test]
fn vault_refuses_to_overwrite_a_record_it_cannot_verify() {
    let temp = TempDir::new().expect("temporary root");
    let root = temp.path().join("vault");
    let now = Instant::now();
    let master = [0x61; 32];
    let foreign = [0x62; 32];
    let owner = "atlas-owner";
    let record = context(owner, "login-2", "login-password");

    let mut vault = Vault::initialize(
        VaultStore::open(&root).expect("store"),
        owner,
        MasterKey::from_bytes(&master).expect("master key"),
        "master-v1",
        now,
    )
    .expect("initialize vault");
    vault
        .put_record(&record, b"original", now)
        .expect("store original");

    let foreign_envelope =
        encrypt(&foreign, "master-v1", &record, b"foreign").expect("foreign envelope");
    let record_path = root.join("data/login-2.akv");
    fs::write(
        &record_path,
        foreign_envelope.to_bytes().expect("encode foreign"),
    )
    .expect("replace record with foreign envelope");
    let foreign_bytes = fs::read(&record_path).expect("foreign bytes");

    assert!(matches!(
        vault.put_record(&record, b"replacement", now),
        Err(VaultSessionError::Vault(VaultError::AuthenticationFailed))
    ));
    assert_eq!(
        fs::read(&record_path).expect("record preserved"),
        foreign_bytes
    );
}

#[test]
fn lock_lifecycle_locks_on_idle_suspend_screen_lock_and_stop() {
    let temp = TempDir::new().expect("temporary root");
    let root = temp.path().join("vault");
    let t0 = Instant::now();
    let owner = "atlas-owner";
    let record = context(owner, "login-idle", "login-password");
    let master = [0x71; 32];
    let policy = LockPolicy::new(Duration::from_secs(60)).expect("lock policy");

    let mut vault = Vault::initialize(
        VaultStore::open(&root).expect("store"),
        owner,
        MasterKey::from_bytes(&master).expect("master key"),
        "master-v1",
        t0,
    )
    .expect("initialize vault");
    vault
        .put_record(&record, b"idle-secret", t0)
        .expect("store record");

    assert!(!vault.apply_event(VaultEvent::Timer, &policy, t0 + Duration::from_secs(59)));
    assert_eq!(vault.lock_reason(), None);
    assert!(!vault.apply_event(VaultEvent::Activity, &policy, t0 + Duration::from_secs(30)));
    assert!(!vault.apply_event(VaultEvent::Timer, &policy, t0 + Duration::from_secs(89)));
    assert!(vault.apply_event(VaultEvent::Timer, &policy, t0 + Duration::from_secs(90)));
    assert_eq!(vault.lock_reason(), Some(LockReason::Idle));
    assert!(matches!(
        vault.get_record(&record, t0 + Duration::from_secs(91)),
        Err(VaultSessionError::Locked)
    ));
    assert!(vault.apply_event(VaultEvent::Activity, &policy, t0 + Duration::from_secs(91)));
    assert!(vault.apply_event(VaultEvent::Resume, &policy, t0 + Duration::from_secs(92)));
    assert!(vault.is_locked());

    vault
        .unlock(
            MasterKey::from_bytes(&master).expect("master key"),
            t0 + Duration::from_secs(100),
        )
        .expect("unlock after idle lock");
    assert!(!vault.is_locked());
    assert_eq!(vault.lock_reason(), None);

    assert!(vault.apply_event(VaultEvent::Suspend, &policy, t0 + Duration::from_secs(101)));
    assert_eq!(vault.lock_reason(), Some(LockReason::Suspend));
    assert!(vault.apply_event(VaultEvent::Resume, &policy, t0 + Duration::from_secs(102)));
    assert!(vault.is_locked());

    vault
        .unlock(
            MasterKey::from_bytes(&master).expect("master key"),
            t0 + Duration::from_secs(103),
        )
        .expect("unlock after suspend");
    assert!(vault.apply_event(
        VaultEvent::ScreenLock,
        &policy,
        t0 + Duration::from_secs(104)
    ));
    assert_eq!(vault.lock_reason(), Some(LockReason::ScreenLock));

    vault
        .unlock(
            MasterKey::from_bytes(&master).expect("master key"),
            t0 + Duration::from_secs(105),
        )
        .expect("unlock after screen lock");
    assert!(vault.apply_event(VaultEvent::Lock, &policy, t0 + Duration::from_secs(106)));
    assert_eq!(vault.lock_reason(), Some(LockReason::Manual));

    vault
        .unlock(
            MasterKey::from_bytes(&master).expect("master key"),
            t0 + Duration::from_secs(107),
        )
        .expect("unlock before stop");
    assert!(vault.apply_event(VaultEvent::Stop, &policy, t0 + Duration::from_secs(108)));
    assert_eq!(vault.lock_reason(), Some(LockReason::ServiceStop));
    assert_eq!(
        LockPolicy::default().idle_timeout(),
        Duration::from_secs(300)
    );
    assert!(matches!(
        LockPolicy::new(Duration::ZERO),
        Err(VaultSessionError::InvalidIdleTimeout)
    ));
}

#[test]
fn loads_systemd_master_key_credential_and_rejects_unsafe_inputs() {
    let temp = TempDir::new().expect("temporary root");
    let directory = temp.path().join("credentials");
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&directory)
        .expect("credential directory");
    let credential = directory.join(MASTER_KEY_CREDENTIAL_NAME);
    fs::write(&credential, [0x77; 32]).expect("32-byte credential");
    fs::set_permissions(&credential, fs::Permissions::from_mode(0o400))
        .expect("private credential mode");

    let key =
        MasterKey::load_systemd_credential(Some(directory.as_os_str())).expect("load credential");
    assert_eq!(format!("{key:?}"), "MasterKey([REDACTED])");
    assert!(matches!(
        MasterKey::from_bytes(&[0_u8; 31]),
        Err(VaultError::InvalidMasterKey)
    ));
    assert!(matches!(
        MasterKey::load_systemd_credential(None),
        Err(KeyLoadError::MissingCredentialDirectory)
    ));

    fs::set_permissions(&credential, fs::Permissions::from_mode(0o600))
        .expect("restore writable private mode");
    fs::write(&credential, [0x77; 31]).expect("short credential");
    assert!(matches!(
        MasterKey::load_systemd_credential(Some(directory.as_os_str())),
        Err(KeyLoadError::InvalidCredentialLength)
    ));
    fs::write(&credential, [0x77; 33]).expect("long credential");
    assert!(matches!(
        MasterKey::load_systemd_credential(Some(directory.as_os_str())),
        Err(KeyLoadError::InvalidCredentialLength)
    ));

    fs::remove_file(&credential).expect("remove credential");
    let target = temp.path().join("target");
    fs::write(&target, [0x77; 32]).expect("symlink target");
    symlink(&target, &credential).expect("symlink credential");
    assert!(matches!(
        MasterKey::load_systemd_credential(Some(directory.as_os_str())),
        Err(KeyLoadError::UnsafeCredential)
    ));

    let broad = temp.path().join("broad-credentials");
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&broad)
        .expect("broad directory");
    fs::set_permissions(&broad, fs::Permissions::from_mode(0o755)).expect("broad directory mode");
    assert!(matches!(
        MasterKey::load_systemd_credential(Some(broad.as_os_str())),
        Err(KeyLoadError::UnsafeCredentialDirectory)
    ));
}
