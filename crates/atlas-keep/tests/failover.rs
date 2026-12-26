use std::fs;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::time::Instant;

use atlas_keep::{
    open_vault_with_failover, recovery_context, seal_recovery_key, KeepPaths, LockPolicy,
    MasterKey, PathsError, PromptError, SecretPrompt, UnlockSource, Vault, VaultAccessError,
    VaultContext, VaultEvent, VaultStore, MASTER_KEY_CREDENTIAL_NAME,
};
use tempfile::TempDir;
use zeroize::Zeroizing;

const OWNER: &str = "atlas-owner";
const MASTER: [u8; 32] = [0x43; 32];
const PASSPHRASE: &[u8] = b"test-only failover recovery phrase";
const MARKER: &[u8] = b"KEEP-FAILOVER-TEST-MARKER";

struct StaticPrompt {
    secret: Zeroizing<Vec<u8>>,
    calls: std::cell::Cell<usize>,
}

impl StaticPrompt {
    fn new(secret: &[u8]) -> Self {
        Self {
            secret: Zeroizing::new(secret.to_vec()),
            calls: std::cell::Cell::new(0),
        }
    }
}

impl SecretPrompt for StaticPrompt {
    fn read_secret(&self, _label: &str) -> Result<Zeroizing<Vec<u8>>, PromptError> {
        self.calls.set(self.calls.get() + 1);
        Ok(self.secret.clone())
    }
}

fn setup_vault(root: &std::path::Path) -> (Instant, VaultContext) {
    let now = Instant::now();
    let context = VaultContext::new(OWNER, "login-1", "login-password").expect("context");
    let store = VaultStore::open(root).expect("store");
    let mut vault = Vault::initialize(
        store,
        OWNER,
        MasterKey::from_bytes(&MASTER).expect("master"),
        "master-v1",
        now,
    )
    .expect("initialize");
    vault.put_record(&context, MARKER, now).expect("put marker");
    drop(vault);
    let store = VaultStore::open(root).expect("store for recovery");
    let recovery = seal_recovery_key(&MASTER, PASSPHRASE, &recovery_context(OWNER).expect("ctx"))
        .expect("seal recovery");
    store.store_recovery(&recovery).expect("store recovery");
    (now, context)
}

#[test]
fn missing_tpm_credential_fails_over_to_passphrase_recovery() {
    let temp = TempDir::new().expect("temp");
    let root = temp.path().join("vault");
    let (now, context) = setup_vault(&root);
    let prompt = StaticPrompt::new(PASSPHRASE);

    let opened = open_vault_with_failover(&root, OWNER, None, &prompt, now)
        .expect("open through recovery passphrase");
    assert_eq!(opened.source, UnlockSource::RecoveryPassphrase);
    assert_eq!(prompt.calls.get(), 1);
    let mut vault = opened.vault;
    assert_eq!(
        vault.get_record(&context, now).expect("read").as_slice(),
        MARKER
    );

    let wrong_prompt = StaticPrompt::new(b"wrong recovery passphrase");
    assert!(matches!(
        open_vault_with_failover(&root, OWNER, None, &wrong_prompt, now),
        Err(VaultAccessError::Recovery(_))
    ));
    assert!(!vault.is_locked());
    vault.lock(atlas_keep::LockReason::Manual);
    assert!(vault.apply_event(VaultEvent::Stop, &LockPolicy::default(), now));
}

#[test]
fn systemd_acl_masked_credential_layout_is_accepted() {
    let temp = TempDir::new().expect("temp");
    let root = temp.path().join("vault");
    let (now, _context) = setup_vault(&root);
    let credentials = temp.path().join("credentials");
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&credentials)
        .expect("credential directory");
    let credential = credentials.join(MASTER_KEY_CREDENTIAL_NAME);
    fs::write(&credential, MASTER).expect("write credential");
    fs::set_permissions(&credential, fs::Permissions::from_mode(0o440))
        .expect("systemd credential mode");
    // systemd 262 with User= presents root-owned 0550 dir / 0440 file to the
    // service's stat() because the unit user's ACL entry sets the mask bits.
    fs::set_permissions(&credentials, fs::Permissions::from_mode(0o550))
        .expect("systemd directory mode");
    let prompt = StaticPrompt::new(PASSPHRASE);
    let opened =
        open_vault_with_failover(&root, OWNER, Some(credentials.as_os_str()), &prompt, now)
            .expect("systemd ACL layout opens without prompting");
    assert_eq!(opened.source, UnlockSource::SystemdCredential);
    assert_eq!(prompt.calls.get(), 0);

    fs::set_permissions(&credentials, fs::Permissions::from_mode(0o551)).expect("other-exec mode");
    assert!(matches!(
        open_vault_with_failover(&root, OWNER, Some(credentials.as_os_str()), &prompt, now),
        Err(VaultAccessError::KeyLoad(_))
    ));
    assert_eq!(prompt.calls.get(), 0);
}

#[test]
fn systemd_credential_opens_without_prompting_and_wrong_key_falls_back() {
    let temp = TempDir::new().expect("temp");
    let root = temp.path().join("vault");
    let (now, context) = setup_vault(&root);
    let credentials = temp.path().join("credentials");
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&credentials)
        .expect("credential directory");
    let credential = credentials.join(MASTER_KEY_CREDENTIAL_NAME);
    fs::write(&credential, MASTER).expect("write credential");
    fs::set_permissions(&credential, fs::Permissions::from_mode(0o400)).expect("credential mode");
    let prompt = StaticPrompt::new(PASSPHRASE);

    let opened =
        open_vault_with_failover(&root, OWNER, Some(credentials.as_os_str()), &prompt, now)
            .expect("open through systemd credential");
    assert_eq!(opened.source, UnlockSource::SystemdCredential);
    assert_eq!(prompt.calls.get(), 0);
    let mut vault = opened.vault;
    assert_eq!(
        vault.get_record(&context, now).expect("read").as_slice(),
        MARKER
    );

    fs::set_permissions(&credential, fs::Permissions::from_mode(0o600)).expect("mode");
    fs::write(&credential, [0x99; 32]).expect("wrong key credential");
    let opened =
        open_vault_with_failover(&root, OWNER, Some(credentials.as_os_str()), &prompt, now)
            .expect("wrong TPM key falls back to recovery passphrase");
    assert_eq!(opened.source, UnlockSource::RecoveryPassphrase);
    assert_eq!(prompt.calls.get(), 1);

    fs::write(&credential, [0x99; 31]).expect("short credential");
    let opened =
        open_vault_with_failover(&root, OWNER, Some(credentials.as_os_str()), &prompt, now)
            .expect("malformed credential falls back to recovery passphrase");
    assert_eq!(opened.source, UnlockSource::RecoveryPassphrase);
    assert_eq!(prompt.calls.get(), 2);
}

#[test]
fn unsafe_credential_fails_closed_without_asking_for_passphrase() {
    let temp = TempDir::new().expect("temp");
    let root = temp.path().join("vault");
    let (now, _) = setup_vault(&root);
    let prompt = StaticPrompt::new(PASSPHRASE);
    let broad = temp.path().join("broad");
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&broad)
        .expect("broad directory");
    fs::set_permissions(&broad, fs::Permissions::from_mode(0o755)).expect("broad mode");

    assert!(matches!(
        open_vault_with_failover(&root, OWNER, Some(broad.as_os_str()), &prompt, now),
        Err(VaultAccessError::KeyLoad(_))
    ));
    assert_eq!(prompt.calls.get(), 0);
}

#[test]
fn keep_paths_enforce_private_base_directory_and_fixed_layout() {
    let temp = TempDir::new().expect("temp");
    let base = temp.path().join("state");
    let paths = KeepPaths::new(&base).expect("absolute path accepted");
    paths.ensure_state_dir().expect("create private state");
    assert_eq!(
        fs::metadata(&base)
            .expect("base metadata")
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    assert_eq!(paths.vault_root(), base.join("vault"));
    assert_eq!(paths.operations_dir(), base.join("operations"));
    assert_eq!(paths.audit_file(), base.join("audit.log"));

    assert!(matches!(
        KeepPaths::new("relative/state"),
        Err(PathsError::RelativeStateDirectory)
    ));

    let broad = temp.path().join("broad-state");
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&broad)
        .expect("broad dir");
    fs::set_permissions(&broad, fs::Permissions::from_mode(0o755)).expect("broad mode");
    let broad_paths = KeepPaths::new(&broad).expect("absolute path");
    assert!(matches!(
        broad_paths.ensure_state_dir(),
        Err(PathsError::UnsafeStateDirectory)
    ));
}
