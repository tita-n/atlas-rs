use std::fs;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use atlas_keep::{
    install_recovery_passphrase, verify_recovery_passphrase, KeepClient, KeepRequest, MasterKey,
    Vault, VaultAccessError, VaultStore, MASTER_KEY_CREDENTIAL_NAME,
};
use tempfile::TempDir;

const OWNER: &str = "titan";
const MASTER: [u8; 32] = [0x61; 32];
const PASSPHRASE: &[u8] = b"test-only owner recovery passphrase";

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn current_user_name() -> String {
    let euid = nix::unistd::geteuid();
    nix::unistd::User::from_uid(euid)
        .expect("resolve current user")
        .expect("current user exists")
        .name
}

fn spawn_serve(state: &Path, runtime: &Path, credentials: &Path, allowed_uid: u32) -> ChildGuard {
    let child = Command::new(env!("CARGO_BIN_EXE_atlas-keepd"))
        .args([
            "serve",
            "--state-dir",
            state.to_str().expect("state path"),
            "--runtime-dir",
            runtime.to_str().expect("runtime path"),
            "--owner",
            OWNER,
            "--allowed-agent-uid",
            &allowed_uid.to_string(),
            "--initialize",
        ])
        .env("CREDENTIALS_DIRECTORY", credentials)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn atlas-keepd serve");
    ChildGuard(child)
}

fn wait_for_daemon(socket: &Path) {
    let client = KeepClient::new(socket);
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Ok(response) = client.request(&KeepRequest::Status) {
            if response.ok {
                return;
            }
        }
        assert!(
            Instant::now() < deadline,
            "daemon socket did not become ready"
        );
        thread::sleep(Duration::from_millis(25));
    }
}

fn run_recovery_with_pty(temp: &TempDir, input: &[u8], args: &[&str]) -> (bool, String) {
    let input_path = temp.path().join("prompt-input");
    fs::write(&input_path, input).expect("write prompt input");
    fs::set_permissions(&input_path, fs::Permissions::from_mode(0o600)).expect("prompt input mode");
    let helper = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/pty_prompt.py");
    let output = Command::new("python3")
        .arg(&helper)
        .arg(&input_path)
        .arg(env!("CARGO_BIN_EXE_atlas-keepd"))
        .args(args)
        .output()
        .expect("run atlas-keepd recovery in a pseudo-terminal");
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    assert!(
        output.status.success() || stdout.contains("atlas-keepd:"),
        "unexpected pty helper failure: status={:?} stdout={stdout:?} stderr={stderr:?}",
        output.status
    );
    (output.status.success(), stdout)
}

#[test]
fn recovery_commands_work_against_active_serve_with_install_command_flags() {
    let temp = TempDir::new().expect("temp");
    let state = temp.path().join("state");
    let runtime = temp.path().join("runtime");
    let credentials = temp.path().join("credentials");
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&state)
        .expect("state dir");
    fs::DirBuilder::new()
        .mode(0o711)
        .create(&runtime)
        .expect("runtime dir");
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&credentials)
        .expect("credential dir");
    let credential = credentials.join(MASTER_KEY_CREDENTIAL_NAME);
    fs::write(&credential, MASTER).expect("write credential");
    fs::set_permissions(&credential, fs::Permissions::from_mode(0o400)).expect("credential mode");

    let uid = nix::unistd::geteuid().as_raw();
    let mut daemon = spawn_serve(&state, &runtime, &credentials, uid);
    let socket = runtime.join("agent.sock");
    wait_for_daemon(&socket);

    let state_arg = state.to_str().expect("state path");
    let credentials_arg = credentials.to_str().expect("credentials path");
    let drop_to = current_user_name();
    let passphrase = std::str::from_utf8(PASSPHRASE).expect("utf8 passphrase");
    let setup_input = format!("{passphrase}\n{passphrase}\n");
    let (setup_ok, setup_output) = run_recovery_with_pty(
        &temp,
        setup_input.as_bytes(),
        &[
            "recovery",
            "setup",
            "--owner",
            OWNER,
            "--state-dir",
            state_arg,
            "--credential-dir",
            credentials_arg,
            "--drop-to",
            &drop_to,
        ],
    );
    assert!(
        setup_ok,
        "recovery setup failed; output was:\n{setup_output}"
    );
    assert!(
        setup_output.contains("Keep recovery passphrase installed and verified for owner titan."),
        "unexpected setup output:\n{setup_output}"
    );
    let recovery_path = state.join("vault/data/recovery.akr");
    assert!(recovery_path.exists(), "recovery envelope was not written");

    let verify_input = format!("{passphrase}\n");
    let (verify_ok, verify_output) = run_recovery_with_pty(
        &temp,
        verify_input.as_bytes(),
        &[
            "recovery",
            "verify",
            "--owner",
            OWNER,
            "--state-dir",
            state_arg,
            "--drop-to",
            &drop_to,
        ],
    );
    assert!(
        verify_ok,
        "recovery verify failed; output was:\n{verify_output}"
    );
    assert!(
        verify_output.contains("Keep recovery passphrase verified for owner titan."),
        "unexpected verify output:\n{verify_output}"
    );

    let status = KeepClient::new(&socket)
        .request(&KeepRequest::Status)
        .expect("status after recovery setup");
    assert!(status.ok, "daemon stopped serving after recovery setup");
    let exit_status = Command::new("/usr/bin/kill")
        .args(["-s", "TERM", &daemon.0.id().to_string()])
        .status()
        .expect("send TERM");
    assert!(exit_status.success());
    assert!(daemon.0.wait().expect("wait daemon").success());
}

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
