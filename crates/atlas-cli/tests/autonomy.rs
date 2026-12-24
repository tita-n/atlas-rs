use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

fn settings_path(root: &Path) -> PathBuf {
    root.join("state/atlas/autonomy.json")
}

fn evidence_path(root: &Path) -> PathBuf {
    root.join("state/atlas/autonomy.sha256")
}

fn run_autonomy(root: &Path, args: &[&str], stdin: Option<&str>) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_atlas"))
        .arg("autonomy")
        .args(args)
        .env("HOME", root.join("home"))
        .env("XDG_CONFIG_HOME", root.join("config"))
        .env("XDG_DATA_HOME", root.join("data"))
        .env("XDG_CACHE_HOME", root.join("cache"))
        .env("XDG_STATE_HOME", root.join("state"))
        .env("XDG_RUNTIME_DIR", root.join("runtime"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn atlas autonomy");
    if let Some(input) = stdin {
        child
            .stdin
            .as_mut()
            .expect("piped stdin")
            .write_all(input.as_bytes())
            .expect("write autonomy stdin");
    }
    drop(child.stdin.take());
    child.wait_with_output().expect("wait for atlas autonomy")
}

#[test]
fn cli_autonomy_defaults_to_confirm_all_and_lowering_needs_red_typed_confirmation() {
    let root = tempfile::tempdir().expect("tempdir");
    let base = root.path();

    let status = run_autonomy(base, &["status"], None);
    assert!(
        status.status.success(),
        "status failed: {}",
        String::from_utf8_lossy(&status.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&status.stdout),
        "autonomy: confirm-all\n"
    );
    assert_eq!(String::from_utf8_lossy(&status.stderr), "");
    assert!(!settings_path(base).exists());

    let wrong = run_autonomy(base, &["set", "unattended"], Some("yes\n"));
    assert!(!wrong.status.success(), "wrong phrase must fail");
    let wrong_stderr = String::from_utf8_lossy(&wrong.stderr);
    assert!(
        wrong_stderr.contains("\x1b[31m"),
        "stderr: {wrong_stderr:?}"
    );
    assert!(
        wrong_stderr.contains("RED WARNING"),
        "stderr: {wrong_stderr}"
    );
    assert!(
        wrong_stderr.contains("Unattended"),
        "stderr: {wrong_stderr}"
    );
    assert!(
        wrong_stderr.contains("I ACCEPT UNATTENDED"),
        "stderr: {wrong_stderr}"
    );
    assert!(
        wrong_stderr.contains("yours to undo"),
        "stderr: {wrong_stderr}"
    );
    assert!(!settings_path(base).exists());
    assert_eq!(
        String::from_utf8_lossy(&run_autonomy(base, &["status"], None).stdout),
        "autonomy: confirm-all\n"
    );

    let missing = run_autonomy(base, &["set", "unattended"], None);
    assert!(!missing.status.success(), "missing typed phrase must fail");
    assert!(String::from_utf8_lossy(&missing.stderr).contains("I ACCEPT UNATTENDED"));
    assert!(!settings_path(base).exists());

    let confirmed = run_autonomy(base, &["set", "unattended"], Some("I ACCEPT UNATTENDED\n"));
    assert!(
        confirmed.status.success(),
        "confirmed change failed: {}",
        String::from_utf8_lossy(&confirmed.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&confirmed.stdout),
        "autonomy: unattended\n"
    );
    let confirmed_stderr = String::from_utf8_lossy(&confirmed.stderr);
    assert!(confirmed_stderr.contains("\x1b[31m"));
    assert!(confirmed_stderr.contains("I ACCEPT UNATTENDED"));
    for path in [settings_path(base), evidence_path(base)] {
        let mode = fs::metadata(&path)
            .expect("autonomy file metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "{} must be 0600", path.display());
    }

    let status = run_autonomy(base, &["status"], None);
    assert!(status.status.success());
    assert_eq!(
        String::from_utf8_lossy(&status.stdout),
        "autonomy: unattended\n"
    );
    assert_eq!(String::from_utf8_lossy(&status.stderr), "");

    // Raising supervision needs no typed confirmation or input.
    let raised = run_autonomy(base, &["set", "confirm-all"], None);
    assert!(
        raised.status.success(),
        "raising failed: {}",
        String::from_utf8_lossy(&raised.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&raised.stdout),
        "autonomy: confirm-all\n"
    );
    assert_eq!(String::from_utf8_lossy(&raised.stderr), "");
    assert_eq!(
        String::from_utf8_lossy(&run_autonomy(base, &["status"], None).stdout),
        "autonomy: confirm-all\n"
    );
}

#[test]
fn cli_scoped_and_unattended_use_distinct_confirmation_phrases() {
    let root = tempfile::tempdir().expect("tempdir");
    let base = root.path();

    let scoped = run_autonomy(base, &["set", "scoped"], Some("I ACCEPT SCOPED APPROVAL\n"));
    assert!(
        scoped.status.success(),
        "scoped failed: {}",
        String::from_utf8_lossy(&scoped.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&scoped.stdout),
        "autonomy: scoped\n"
    );
    let scoped_stderr = String::from_utf8_lossy(&scoped.stderr);
    assert!(scoped_stderr.contains("\x1b[31m"));
    assert!(scoped_stderr.contains("I ACCEPT SCOPED APPROVAL"));
    assert!(scoped_stderr.contains("Scoped approval"));

    let wrong = run_autonomy(
        base,
        &["set", "unattended"],
        Some("I ACCEPT SCOPED APPROVAL\n"),
    );
    assert!(
        !wrong.status.success(),
        "scoped phrase cannot lower to unattended"
    );
    assert!(String::from_utf8_lossy(&wrong.stderr).contains("I ACCEPT UNATTENDED"));
    assert_eq!(
        String::from_utf8_lossy(&run_autonomy(base, &["status"], None).stdout),
        "autonomy: scoped\n"
    );

    let unattended = run_autonomy(base, &["set", "unattended"], Some("I ACCEPT UNATTENDED\n"));
    assert!(
        unattended.status.success(),
        "unattended failed: {}",
        String::from_utf8_lossy(&unattended.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&unattended.stdout),
        "autonomy: unattended\n"
    );
    assert_eq!(
        String::from_utf8_lossy(&run_autonomy(base, &["status"], None).stdout),
        "autonomy: unattended\n"
    );
}

#[test]
fn cli_status_warns_and_falls_back_when_stored_autonomy_is_tampered() {
    let root = tempfile::tempdir().expect("tempdir");
    let base = root.path();
    let confirmed = run_autonomy(base, &["set", "unattended"], Some("I ACCEPT UNATTENDED\n"));
    assert!(confirmed.status.success());

    let raw = fs::read_to_string(settings_path(base)).expect("saved settings");
    let forged = raw.replace("\"unattended\"", "\"scoped\"");
    assert_ne!(raw, forged);
    fs::write(settings_path(base), forged).expect("tamper settings");

    let status = run_autonomy(base, &["status"], None);
    assert!(status.status.success());
    assert_eq!(
        String::from_utf8_lossy(&status.stdout),
        "autonomy: confirm-all\n",
        "tampered setting must fall back to confirm-all"
    );
    let stderr = String::from_utf8_lossy(&status.stderr);
    assert!(stderr.contains("\x1b[31m"), "stderr: {stderr:?}");
    assert!(stderr.contains("failed verification"), "stderr: {stderr}");

    // The tampered level is not honored, so even setting scoped still needs
    // the typed confirmation ceremony.
    let lower = run_autonomy(base, &["set", "scoped"], None);
    assert!(!lower.status.success());
    assert!(String::from_utf8_lossy(&lower.stderr).contains("I ACCEPT SCOPED APPROVAL"));
}
