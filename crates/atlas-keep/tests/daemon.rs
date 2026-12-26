use std::cell::Cell;
use std::fs;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use atlas_keep::{
    open_vault_with_failover, recovery_context, seal_recovery_key, DaemonConfig, KeepClient,
    KeepDaemon, KeepPaths, KeepRequest, LockReason, MasterKey, PromptError, SecretPrompt,
    StatusSnapshot, UnlockSource, Vault, VaultContext, VaultEvent, VaultStore,
    MASTER_KEY_CREDENTIAL_NAME,
};
use tempfile::TempDir;
use zeroize::Zeroizing;

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn prepare(temp: &TempDir) -> (std::path::PathBuf, std::path::PathBuf, std::path::PathBuf) {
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
    fs::write(&credential, [0x5a; 32]).expect("write credential");
    fs::set_permissions(&credential, fs::Permissions::from_mode(0o400)).expect("credential mode");
    (state, runtime, credentials)
}

fn spawn_daemon(state: &Path, runtime: &Path, credentials: &Path, allowed_uid: u32) -> ChildGuard {
    spawn_daemon_with_idle(state, runtime, credentials, allowed_uid, 60)
}

fn spawn_daemon_with_idle(
    state: &Path,
    runtime: &Path,
    credentials: &Path,
    allowed_uid: u32,
    idle_lock_secs: u64,
) -> ChildGuard {
    let child = Command::new(env!("CARGO_BIN_EXE_atlas-keepd"))
        .args([
            "serve",
            "--state-dir",
            state.to_str().expect("state path"),
            "--runtime-dir",
            runtime.to_str().expect("runtime path"),
            "--owner",
            "atlas-owner",
            "--credential-dir",
            credentials.to_str().expect("credential path"),
            "--allowed-agent-uid",
            &allowed_uid.to_string(),
            "--initialize",
            "--idle-lock-secs",
            &idle_lock_secs.to_string(),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn atlas-keepd");
    ChildGuard(child)
}

fn wait_for_status(socket: &Path) -> atlas_keep::StatusSnapshot {
    let client = KeepClient::new(socket);
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Ok(response) = client.request(&KeepRequest::Status) {
            if response.ok {
                return serde_json::from_value(response.result.expect("status result"))
                    .expect("decode status");
            }
        }
        assert!(
            Instant::now() < deadline,
            "daemon socket did not become ready"
        );
        thread::sleep(Duration::from_millis(25));
    }
}

fn send_signal(child: &Child, signal: &str) {
    let status = Command::new("/usr/bin/kill")
        .args(["-s", signal, &child.id().to_string()])
        .status()
        .expect("run kill");
    assert!(status.success(), "kill -s {signal} failed");
}

#[test]
fn keep_daemon_serves_authenticated_status_and_wires_lock_signals() {
    let temp = TempDir::new().expect("temp");
    let (state, runtime, credentials) = prepare(&temp);
    let mut daemon = spawn_daemon(
        &state,
        &runtime,
        &credentials,
        nix::unistd::geteuid().as_raw(),
    );
    let socket = runtime.join("agent.sock");

    let status = wait_for_status(&socket);
    assert_eq!(status.protocol_version, 1);
    assert!(!status.locked);
    assert_eq!(status.key_id, "master-v1");
    assert_eq!(
        fs::metadata(state.join("vault"))
            .expect("vault metadata")
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    assert_eq!(
        fs::metadata(&runtime)
            .expect("runtime metadata")
            .permissions()
            .mode()
            & 0o777,
        0o711
    );
    assert_eq!(
        fs::metadata(runtime.join("agent.sock"))
            .expect("socket metadata")
            .permissions()
            .mode()
            & 0o777,
        0o666
    );
    let pid = daemon.0.id();
    let limits = fs::read_to_string(format!("/proc/{pid}/limits")).expect("read process limits");
    let core = limits
        .lines()
        .find(|line| line.trim_start().starts_with("Max core file size"))
        .expect("core limit line");
    let core_fields: Vec<&str> = core.split_whitespace().collect();
    assert_eq!(&core_fields[4..6], ["0", "0"]);
    let process_status =
        fs::read_to_string(format!("/proc/{pid}/status")).expect("read process status");
    let vmlck = process_status
        .lines()
        .find_map(|line| {
            line.strip_prefix("VmLck:")
                .and_then(|value| value.split_whitespace().next())
                .and_then(|value| value.parse::<u64>().ok())
        })
        .expect("VmLck in process status");
    assert!(vmlck > 0);
    send_signal(&daemon.0, "USR2");
    let locked = wait_for_locked(&socket);
    assert!(locked);
    let response = KeepClient::new(&socket)
        .request(&KeepRequest::Status)
        .expect("status after lock");
    assert!(response.ok);
    let snapshot: atlas_keep::StatusSnapshot =
        serde_json::from_value(response.result.expect("status")).expect("decode");
    assert!(snapshot.locked);
    assert_eq!(
        snapshot.lock_reason,
        Some(atlas_keep::LockReason::ScreenLock)
    );

    send_signal(&daemon.0, "TERM");
    let exit = daemon.0.wait().expect("wait daemon");
    assert!(exit.success());
    assert!(!socket.exists());
}

fn wait_for_locked(socket: &Path) -> bool {
    let client = KeepClient::new(socket);
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Ok(response) = client.request(&KeepRequest::Status) {
            if response.ok {
                let snapshot: atlas_keep::StatusSnapshot =
                    serde_json::from_value(response.result.expect("status")).expect("decode");
                if snapshot.locked {
                    return true;
                }
            }
        }
        assert!(
            Instant::now() < deadline,
            "daemon did not process lock signal"
        );
        thread::sleep(Duration::from_millis(25));
    }
}

#[test]
fn keep_daemon_rejects_socket_peer_from_unlisted_uid() {
    let temp = TempDir::new().expect("temp");
    let (state, runtime, credentials) = prepare(&temp);
    let other_uid = nix::unistd::geteuid().as_raw().wrapping_add(1);
    let _daemon = spawn_daemon(&state, &runtime, &credentials, other_uid);
    let socket = runtime.join("agent.sock");
    let deadline = Instant::now() + Duration::from_secs(10);
    while !socket.exists() {
        assert!(Instant::now() < deadline, "daemon socket never appeared");
        thread::sleep(Duration::from_millis(25));
    }
    let response = KeepClient::new(&socket).request(&KeepRequest::Status);
    assert!(response.is_err());
}

#[test]
fn keep_daemon_binary_processes_idle_suspend_and_resume_signals() {
    let temp = TempDir::new().expect("temp");
    let (state, runtime, credentials) = prepare(&temp);
    let mut daemon = spawn_daemon(
        &state,
        &runtime,
        &credentials,
        nix::unistd::geteuid().as_raw(),
    );
    let socket = runtime.join("agent.sock");
    assert!(!wait_for_status(&socket).locked);
    send_signal(&daemon.0, "USR1");
    let reason = wait_for_lock_reason(&socket);
    assert_eq!(reason, Some(LockReason::Suspend));
    send_signal(&daemon.0, "HUP");
    thread::sleep(Duration::from_millis(100));
    let snapshot = wait_for_status(&socket);
    assert!(snapshot.locked);
    assert_eq!(snapshot.lock_reason, Some(LockReason::Suspend));
    send_signal(&daemon.0, "TERM");
    let exit = daemon.0.wait().expect("wait daemon");
    assert!(exit.success());
    assert!(!socket.exists());

    let temp = TempDir::new().expect("temp");
    let (state, runtime, credentials) = prepare(&temp);
    let mut daemon = spawn_daemon_with_idle(
        &state,
        &runtime,
        &credentials,
        nix::unistd::geteuid().as_raw(),
        1,
    );
    let socket = runtime.join("agent.sock");
    assert!(!wait_for_status(&socket).locked);
    let reason = wait_for_lock_reason(&socket);
    assert_eq!(reason, Some(LockReason::Idle));
    send_signal(&daemon.0, "TERM");
    let exit = daemon.0.wait().expect("wait daemon");
    assert!(exit.success());
    assert!(!socket.exists());
}

fn wait_for_lock_reason(socket: &Path) -> Option<LockReason> {
    let client = KeepClient::new(socket);
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Ok(response) = client.request(&KeepRequest::Status) {
            if response.ok {
                let snapshot: StatusSnapshot =
                    serde_json::from_value(response.result.expect("status")).expect("decode");
                if snapshot.locked {
                    return snapshot.lock_reason;
                }
            }
        }
        assert!(Instant::now() < deadline, "daemon did not lock");
        thread::sleep(Duration::from_millis(25));
    }
}

struct PanicPrompt;

impl SecretPrompt for PanicPrompt {
    fn read_secret(&self, _label: &str) -> Result<Zeroizing<Vec<u8>>, PromptError> {
        panic!("secret prompt must not be used when the systemd credential is valid");
    }
}

struct StaticPrompt {
    secret: Zeroizing<Vec<u8>>,
    calls: Cell<usize>,
}

impl SecretPrompt for StaticPrompt {
    fn read_secret(&self, _label: &str) -> Result<Zeroizing<Vec<u8>>, PromptError> {
        self.calls.set(self.calls.get() + 1);
        Ok(self.secret.clone())
    }
}

fn open_in_process(
    state: &Path,
    runtime: &Path,
    credentials: Option<&Path>,
    initialize_if_missing: bool,
    prompt: &impl SecretPrompt,
    now: Instant,
) -> KeepDaemon {
    KeepDaemon::open(
        DaemonConfig {
            paths: KeepPaths::new(state).expect("keep paths"),
            runtime_dir: runtime.to_path_buf(),
            owner: "atlas-owner".to_owned(),
            allowed_agent_uid: nix::unistd::geteuid().as_raw(),
            idle_timeout: Duration::from_secs(60),
            credential_directory: credentials.map(|path| path.as_os_str().to_os_string()),
            initialize_if_missing,
        },
        prompt,
        now,
    )
    .expect("open Keep daemon")
}

#[test]
fn keep_daemon_locks_on_idle_suspend_screen_lock_manual_and_stop_events() {
    let temp = TempDir::new().expect("temp");
    let (state, runtime, credentials) = prepare(&temp);
    let now = Instant::now();
    let daemon = open_in_process(
        &state,
        &runtime,
        Some(&credentials),
        true,
        &PanicPrompt,
        now,
    );

    assert!(!daemon.status().locked);
    assert!(!daemon.tick(now + Duration::from_secs(59)));
    assert_eq!(daemon.status().lock_reason, None);
    assert!(daemon.tick(now + Duration::from_secs(60)));
    assert_eq!(daemon.status().lock_reason, Some(LockReason::Idle));
    assert!(daemon.apply_event(VaultEvent::Resume, now + Duration::from_secs(61)));
    assert_eq!(daemon.status().lock_reason, Some(LockReason::Idle));
    assert!(daemon.apply_event(VaultEvent::Activity, now + Duration::from_secs(62)));
    assert_eq!(daemon.status().lock_reason, Some(LockReason::Idle));

    for (event, expected) in [
        (VaultEvent::Suspend, LockReason::Suspend),
        (VaultEvent::ScreenLock, LockReason::ScreenLock),
        (VaultEvent::Lock, LockReason::Manual),
        (VaultEvent::Stop, LockReason::ServiceStop),
    ] {
        let temp = TempDir::new().expect("temp");
        let (state, runtime, credentials) = prepare(&temp);
        let daemon = open_in_process(
            &state,
            &runtime,
            Some(&credentials),
            true,
            &PanicPrompt,
            now,
        );
        assert!(!daemon.status().locked);
        assert!(daemon.apply_event(event, now + Duration::from_secs(1)));
        assert!(daemon.status().locked);
        assert_eq!(daemon.status().lock_reason, Some(expected));
        assert!(daemon.apply_event(VaultEvent::Resume, now + Duration::from_secs(2)));
        assert_eq!(daemon.status().lock_reason, Some(expected));
    }
}

#[test]
fn keep_daemon_reopens_initialized_vault_without_reinitializing() {
    let temp = TempDir::new().expect("temp");
    let (state, runtime, credentials) = prepare(&temp);
    let now = Instant::now();
    let first = open_in_process(
        &state,
        &runtime,
        Some(&credentials),
        true,
        &PanicPrompt,
        now,
    );
    assert_eq!(first.status().key_id, "master-v1");
    drop(first);

    let reopened = open_in_process(
        &state,
        &runtime,
        Some(&credentials),
        false,
        &PanicPrompt,
        now,
    );
    assert!(!reopened.status().locked);
    assert_eq!(reopened.status().key_id, "master-v1");
}

#[test]
fn keep_daemon_fails_over_to_recovery_prompt_when_credential_is_missing() {
    let temp = TempDir::new().expect("temp");
    let (state, runtime, _credentials) = prepare(&temp);
    let now = Instant::now();
    let master = [0x5a; 32];
    let context = VaultContext::new("atlas-owner", "login-1", "login-password").expect("context");
    let store = VaultStore::open(state.join("vault")).expect("store");
    let mut vault = Vault::initialize(
        store,
        "atlas-owner",
        MasterKey::from_bytes(&master).expect("master key"),
        "master-v1",
        now,
    )
    .expect("initialize vault");
    vault
        .put_record(&context, b"KEEP-DAEMON-FAILOVER-TEST-MARKER", now)
        .expect("put record");
    drop(vault);
    let store = VaultStore::open(state.join("vault")).expect("store");
    store
        .store_recovery(
            &seal_recovery_key(
                &master,
                b"test-only daemon recovery phrase",
                &recovery_context("atlas-owner").expect("recovery context"),
            )
            .expect("seal recovery"),
        )
        .expect("store recovery");

    let prompt = StaticPrompt {
        secret: Zeroizing::new(b"test-only daemon recovery phrase".to_vec()),
        calls: Cell::new(0),
    };
    let daemon = open_in_process(&state, &runtime, None, false, &prompt, now);
    assert_eq!(prompt.calls.get(), 1);
    assert!(!daemon.status().locked);
    assert_eq!(daemon.status().key_id, "master-v1");

    let wrong_prompt = StaticPrompt {
        secret: Zeroizing::new(b"wrong daemon recovery phrase".to_vec()),
        calls: Cell::new(0),
    };
    assert!(KeepDaemon::open(
        DaemonConfig {
            paths: KeepPaths::new(&state).expect("keep paths"),
            runtime_dir: runtime,
            owner: "atlas-owner".to_owned(),
            allowed_agent_uid: nix::unistd::geteuid().as_raw(),
            idle_timeout: Duration::from_secs(60),
            credential_directory: None,
            initialize_if_missing: false,
        },
        &wrong_prompt,
        now,
    )
    .is_err());
    assert_eq!(wrong_prompt.calls.get(), 1);
}

#[test]
fn failover_helper_reports_source_and_rejects_bad_passphrase() {
    let temp = TempDir::new().expect("temp");
    let root = temp.path().join("vault");
    let now = Instant::now();
    let master = [0x77; 32];
    let store = VaultStore::open(&root).expect("store");
    Vault::initialize(
        store,
        "atlas-owner",
        MasterKey::from_bytes(&master).expect("master"),
        "master-v1",
        now,
    )
    .expect("initialize");
    VaultStore::open(&root)
        .expect("store")
        .store_recovery(
            &seal_recovery_key(
                &master,
                b"test-only helper recovery phrase",
                &recovery_context("atlas-owner").expect("context"),
            )
            .expect("seal"),
        )
        .expect("store recovery");

    let valid = StaticPrompt {
        secret: Zeroizing::new(b"test-only helper recovery phrase".to_vec()),
        calls: Cell::new(0),
    };
    let opened = open_vault_with_failover(&root, "atlas-owner", None, &valid, now)
        .expect("open with recovery");
    assert_eq!(opened.source, UnlockSource::RecoveryPassphrase);
    assert_eq!(valid.calls.get(), 1);
    drop(opened);

    let invalid = StaticPrompt {
        secret: Zeroizing::new(b"wrong helper recovery phrase".to_vec()),
        calls: Cell::new(0),
    };
    assert!(open_vault_with_failover(&root, "atlas-owner", None, &invalid, now).is_err());
}
