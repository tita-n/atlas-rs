use std::fs;
use std::time::Instant;

use atlas_keep::{
    install_recovery_passphrase, verify_recovery_passphrase, MasterKey, Vault, VaultAccessError,
    VaultStore,
};
use tempfile::TempDir;

const OWNER: &str = "titan";
const MASTER: [u8; 32] = [0x61; 32];
const PASSPHRASE: &[u8] = b"test-only owner recovery passphrase";

fn initialize_vault(root: &std::path::Path) {
    let store = VaultStore::open(root).expect("store");
    Vault::initialize(
        store,
        OWNER,
        MasterKey::from_bytes(&MASTER).expect("master"),
        "master-v1",
        Instant::now(),
    )
    .expect("initialize");
}

#[test]
fn owner_command_installs_and_verifies_recovery_passphrase() {
    let temp = TempDir::new().expect("temp");
    let root = temp.path().join("vault");
    initialize_vault(&root);

    install_recovery_passphrase(
        &root,
        OWNER,
        MasterKey::from_bytes(&MASTER).expect("master"),
        PASSPHRASE,
        Instant::now(),
    )
    .expect("install recovery");
    let recovery_path = root.join("data/recovery.akr");
    let installed = fs::read(&recovery_path).expect("recovery file");

    verify_recovery_passphrase(&root, OWNER, PASSPHRASE, Instant::now())
        .expect("verify correct passphrase");
    assert!(matches!(
        verify_recovery_passphrase(&root, OWNER, b"wrong recovery passphrase", Instant::now()),
        Err(VaultAccessError::Recovery(_))
    ));
    assert!(matches!(
        verify_recovery_passphrase(&root, "other-owner", PASSPHRASE, Instant::now()),
        Err(VaultAccessError::Recovery(_))
    ));
    assert_eq!(
        fs::read(&recovery_path).expect("recovery file"),
        installed,
        "verification must not modify the vault"
    );
}

#[test]
fn installing_again_replaces_only_the_recovery_envelope() {
    let temp = TempDir::new().expect("temp");
    let root = temp.path().join("vault");
    initialize_vault(&root);
    install_recovery_passphrase(
        &root,
        OWNER,
        MasterKey::from_bytes(&MASTER).expect("master"),
        PASSPHRASE,
        Instant::now(),
    )
    .expect("first install");
    let key_check = fs::read(root.join("data/master-key-check.akc")).expect("key check");

    let new_passphrase = b"replacement owner recovery phrase";
    install_recovery_passphrase(
        &root,
        OWNER,
        MasterKey::from_bytes(&MASTER).expect("master"),
        new_passphrase,
        Instant::now(),
    )
    .expect("second install");
    assert!(matches!(
        verify_recovery_passphrase(&root, OWNER, PASSPHRASE, Instant::now()),
        Err(VaultAccessError::Recovery(_))
    ));
    verify_recovery_passphrase(&root, OWNER, new_passphrase, Instant::now())
        .expect("new phrase verifies");
    assert_eq!(
        fs::read(root.join("data/master-key-check.akc")).expect("key check"),
        key_check,
        "master key and existing records must remain unchanged"
    );
}

#[test]
fn verify_reports_missing_recovery_envelope_and_setup_requires_vault() {
    let temp = TempDir::new().expect("temp");
    let root = temp.path().join("vault");
    initialize_vault(&root);
    assert!(matches!(
        verify_recovery_passphrase(&root, OWNER, PASSPHRASE, Instant::now()),
        Err(VaultAccessError::RecoveryUnavailable)
    ));

    let missing = temp.path().join("uninitialized");
    assert!(matches!(
        install_recovery_passphrase(
            &missing,
            OWNER,
            MasterKey::from_bytes(&MASTER).expect("master"),
            PASSPHRASE,
            Instant::now()
        ),
        Err(VaultAccessError::Session(_))
    ));
}

#[test]
fn rejects_short_passphrase_without_writing_recovery() {
    let temp = TempDir::new().expect("temp");
    let root = temp.path().join("vault");
    initialize_vault(&root);
    let error = install_recovery_passphrase(
        &root,
        OWNER,
        MasterKey::from_bytes(&MASTER).expect("master"),
        b"too-short",
        Instant::now(),
    )
    .expect_err("short passphrase must be rejected");
    assert!(
        matches!(
            error,
            VaultAccessError::Recovery(_) | VaultAccessError::Session(_)
        ),
        "unexpected error: {error}"
    );
    assert!(!root.join("data/recovery.akr").exists());
}

#[test]
fn owner_recovery_cli_help_documents_masked_command() {
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_atlas-keepd"))
        .args(["recovery", "--help"])
        .output()
        .expect("run atlas-keepd recovery --help");
    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).expect("utf8");
    assert!(stdout.contains("recovery setup"));
    assert!(stdout.contains("recovery verify"));
    assert!(stdout.contains("--drop-to"));
}
