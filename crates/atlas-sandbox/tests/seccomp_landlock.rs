use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use atlas_sandbox::seccomp::SeccompMode;
use atlas_sandbox::{
    BubblewrapSandbox, LandlockPolicy, SandboxError, SandboxSpec, HELPER_EXIT_CODE,
};
use tempfile::TempDir;

const HELPER: &str = env!("CARGO_BIN_EXE_atlas-sandbox-helper");

fn workspace() -> TempDir {
    tempfile::tempdir().expect("temp workspace")
}

fn helper_args(
    workspace: &Path,
    network: &str,
    program: &str,
    args: &[&str],
    cwd: Option<&Path>,
) -> Output {
    let mut command = Command::new(HELPER);
    command
        .args(["--workspace", workspace.to_str().expect("utf8 workspace")])
        .args(["--network", network, "--", program])
        .args(args);
    if let Some(cwd) = cwd {
        command.current_dir(cwd);
    }
    command.output().expect("run sandbox helper")
}

fn stdout(output: &Output) -> String {
    String::from_utf8(output.stdout.clone()).expect("utf8 stdout")
}

fn stderr(output: &Output) -> String {
    String::from_utf8(output.stderr.clone()).expect("utf8 stderr")
}

fn assert_helper_success(output: &Output) -> String {
    assert!(
        output.status.success(),
        "helper failed with {:?}\nstdout: {}\nstderr: {}",
        output.status.code(),
        stdout(output),
        stderr(output)
    );
    stdout(output)
}

#[test]
fn seccomp_restricted_denies_inet_sockets_but_allows_unix_ipc_and_workspace_io() {
    let root = workspace();
    let script = r#"
import errno, socket, sys
try:
    socket.socket(socket.AF_INET, socket.SOCK_STREAM)
except OSError as exc:
    if exc.errno != errno.EPERM:
        sys.exit(f"expected EPERM for AF_INET, got {exc!r}")
else:
    sys.exit("AF_INET socket unexpectedly allowed")
left, right = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
left.sendall(b"ping")
if right.recv(4) != b"ping":
    sys.exit("AF_UNIX socketpair failed")
with open("workspace-write.txt", "w", encoding="utf-8") as handle:
    handle.write("written")
with open("/dev/null", "w", encoding="utf-8") as handle:
    handle.write("discarded")
print("SECCOMP_RESTRICTED_OK")
"#;
    let output = helper_args(
        root.path(),
        "isolated",
        "/usr/bin/python3",
        &["-c", script],
        Some(root.path()),
    );
    let out = assert_helper_success(&output);
    assert!(out.contains("SECCOMP_RESTRICTED_OK"), "{out}");
    assert_eq!(
        fs::read_to_string(root.path().join("workspace-write.txt")).expect("workspace write"),
        "written"
    );
}

#[test]
fn seccomp_baseline_keeps_inet_available_while_denying_ptrace() {
    let root = workspace();
    let script = r#"
import ctypes, errno, socket, sys
sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
sock.close()
libc = ctypes.CDLL(None, use_errno=True)
libc.ptrace.restype = ctypes.c_long
result = libc.ptrace(0, 0, 0, 0)
if result != -1:
    sys.exit(f"ptrace unexpectedly succeeded with {result}")
err = ctypes.get_errno()
if err != errno.EPERM:
    sys.exit(f"expected EPERM for ptrace, got errno {err}")
print("SECCOMP_BASELINE_OK")
"#;
    let output = helper_args(
        root.path(),
        "enabled",
        "/usr/bin/python3",
        &["-c", script],
        Some(root.path()),
    );
    let out = assert_helper_success(&output);
    assert!(out.contains("SECCOMP_BASELINE_OK"), "{out}");
}

#[test]
fn landlock_denies_writes_outside_workspace_tmp_and_dev() {
    let root = tempfile::Builder::new()
        .prefix("atlas-landlock-")
        .tempdir_in("/var/tmp")
        .expect("temp root under /var/tmp");
    let workspace = root.path().join("workspace");
    let outside = root.path().join("outside");
    fs::create_dir(&workspace).expect("workspace dir");
    fs::create_dir(&outside).expect("outside dir");
    let secret = outside.join("secret.txt");
    fs::write(&secret, b"outside-secret").expect("write outside secret");
    assert_eq!(
        fs::read_to_string(&secret).expect("host can read outside fixture"),
        "outside-secret"
    );
    fs::write(outside.join("host-control.txt"), b"writable-by-host")
        .expect("outside fixture must be host-writable before sandboxing");
    fs::remove_file(outside.join("host-control.txt")).expect("remove control file");

    let script = r#"
import errno, os, subprocess, sys
root, workspace, outside = sys.argv[1], sys.argv[2], sys.argv[3]
with open(os.path.join(outside, "secret.txt"), "r", encoding="utf-8") as handle:
    if handle.read() != "outside-secret":
        sys.exit("outside read content mismatch")
with open(os.path.join(workspace, "allowed.txt"), "w", encoding="utf-8") as handle:
    handle.write("allowed")
os.truncate(os.path.join(workspace, "allowed.txt"), 3)
with open(os.path.join(workspace, "allowed.txt"), "r", encoding="utf-8") as handle:
    if handle.read() != "all":
        sys.exit("workspace truncate/write failed")
denied = []
for target in [os.path.join(outside, "new.txt"), os.path.join(outside, "secret.txt")]:
    try:
        with open(target, "w", encoding="utf-8") as handle:
            handle.write("escape")
    except OSError as exc:
        if exc.errno not in (errno.EACCES, errno.EPERM):
            sys.exit(f"unexpected errno for {target}: {exc!r}")
        denied.append(target)
    else:
        sys.exit(f"write outside workspace unexpectedly succeeded: {target}")
if len(denied) != 2:
    sys.exit("outside writes were not denied")
with open("/dev/null", "w", encoding="utf-8") as handle:
    handle.write("discard")
result = subprocess.run(["/bin/echo", "child-ok"], capture_output=True, text=True, check=True)
if result.stdout.strip() != "child-ok":
    sys.exit("read/execute of system binaries failed")
print("LANDLOCK_OK")
"#;
    let output = helper_args(
        &workspace,
        "enabled",
        "/usr/bin/python3",
        &[
            "-c",
            script,
            root.path().to_str().expect("utf8 root"),
            workspace.to_str().expect("utf8 workspace"),
            outside.to_str().expect("utf8 outside"),
        ],
        Some(root.path()),
    );
    let out = assert_helper_success(&output);
    assert!(out.contains("LANDLOCK_OK"), "{out}");
    assert_eq!(
        fs::read_to_string(workspace.join("allowed.txt")).expect("allowed file"),
        "all"
    );
    assert_eq!(
        fs::read_to_string(&secret).expect("outside secret intact"),
        "outside-secret"
    );
    assert!(!outside.join("new.txt").exists());
}

#[test]
fn helper_refuses_incomplete_or_invalid_containment_requests() {
    let root = workspace();
    let marker = root.path().join("must-not-exist");
    let marker_arg = marker.to_str().expect("utf8 marker");

    let missing_workspace = Command::new(HELPER)
        .args([
            "--workspace",
            root.path()
                .join("missing-workspace")
                .to_str()
                .expect("utf8 missing workspace"),
            "--network",
            "isolated",
            "--",
            "/bin/sh",
            "-c",
            &format!("touch '{marker_arg}'"),
        ])
        .output()
        .expect("run helper with missing workspace");
    assert_eq!(missing_workspace.status.code(), Some(HELPER_EXIT_CODE));
    assert!(stderr(&missing_workspace).contains("workspace"));
    assert!(!marker.exists(), "command ran despite invalid workspace");

    let invalid_network = helper_args(
        root.path(),
        "invalid",
        "/bin/sh",
        &["-c", &format!("touch '{marker_arg}'")],
        None,
    );
    assert_eq!(invalid_network.status.code(), Some(HELPER_EXIT_CODE));
    assert!(stderr(&invalid_network).contains("network"));
    assert!(!marker.exists(), "command ran despite invalid network mode");

    let missing_program = Command::new(HELPER)
        .args([
            "--workspace",
            root.path().to_str().expect("utf8 workspace"),
            "--network",
            "isolated",
            "--",
        ])
        .output()
        .expect("run helper without command");
    assert_eq!(missing_program.status.code(), Some(HELPER_EXIT_CODE));
    assert!(stderr(&missing_program).contains("command"));

    let no_args = Command::new(HELPER)
        .output()
        .expect("run helper with no args");
    assert_eq!(no_args.status.code(), Some(HELPER_EXIT_CODE));
    assert!(!stderr(&no_args).is_empty());

    let impossible_exec = helper_args(
        root.path(),
        "isolated",
        "/definitely/not/a/real/binary",
        &[],
        None,
    );
    assert_eq!(impossible_exec.status.code(), Some(HELPER_EXIT_CODE));
    assert!(stderr(&impossible_exec).contains("exec"));
}

#[test]
fn bubblewrap_sandbox_loads_seccomp_and_landlock_before_exec() {
    let root = workspace();
    let spec = SandboxSpec::new(root.path()).expect("spec");
    let sandbox = BubblewrapSandbox::new(spec).expect("sandbox");
    let script = r#"
import errno, socket, sys
status = open("/proc/self/status", encoding="utf-8").read()
fields = {}
for line in status.splitlines():
    if ":" in line:
        key, value = line.split(":", 1)
        fields[key.strip()] = value.strip()
if fields.get("NoNewPrivs") != "1":
    sys.exit(f"NoNewPrivs not set: {fields.get('NoNewPrivs')!r}")
if fields.get("Seccomp") != "2":
    sys.exit(f"seccomp filter not loaded: {fields.get('Seccomp')!r}")
try:
    socket.socket(socket.AF_INET, socket.SOCK_STREAM)
except OSError as exc:
    if exc.errno != errno.EPERM:
        sys.exit(f"expected EPERM for AF_INET, got {exc!r}")
else:
    sys.exit("AF_INET socket unexpectedly allowed")
unix_sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
unix_sock.close()
with open("layered-output.txt", "w", encoding="utf-8") as handle:
    handle.write("layers-active")
with open("/tmp/private-layer-file", "w", encoding="utf-8") as handle:
    handle.write("private")
print("LAYERED_SANDBOX_OK")
"#;
    let mut command = sandbox.command("/usr/bin/python3", &["-c", script]);
    let output = command.output().expect("run layered sandbox");
    let out = assert_helper_success(&output);
    assert!(out.contains("LAYERED_SANDBOX_OK"), "{out}");
    assert_eq!(
        fs::read_to_string(root.path().join("layered-output.txt"))
            .expect("sandbox wrote workspace output"),
        "layers-active"
    );
    assert!(!Path::new("/tmp/private-layer-file").exists());
}

#[test]
fn public_containment_types_expose_validated_modes_and_policies() {
    assert_eq!(
        SeccompMode::from_network_enabled(false),
        SeccompMode::NetworkRestricted
    );
    assert_eq!(
        SeccompMode::from_network_enabled(true),
        SeccompMode::NetworkAllowed
    );

    let root = workspace();
    let policy = LandlockPolicy::for_workspace(root.path()).expect("landlock policy");
    assert!(policy
        .writable_roots()
        .contains(&root.path().canonicalize().expect("canonical")));
    assert!(policy.writable_roots().contains(&PathBuf::from("/tmp")));
    assert!(policy.writable_roots().contains(&PathBuf::from("/dev")));

    let invalid = LandlockPolicy::new([PathBuf::from("relative/path")])
        .expect_err("relative writable root rejected");
    assert!(matches!(invalid, SandboxError::InvalidLandlockPath { .. }));
    let invalid = LandlockPolicy::new([PathBuf::from("/definitely/missing/atlas-root")])
        .expect_err("missing writable root rejected");
    assert!(matches!(invalid, SandboxError::InvalidLandlockPath { .. }));
}
