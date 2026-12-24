use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Output;

use atlas_sandbox::{
    BubblewrapSandbox, ReadOnlyCommand, SandboxCommand, SandboxError, SandboxSpec, SandboxStart,
};
use tempfile::TempDir;

fn workspace() -> TempDir {
    tempfile::tempdir().expect("temp workspace")
}

fn stdout(output: &Output) -> String {
    String::from_utf8(output.stdout.clone()).expect("utf8 stdout")
}

fn stderr(output: &Output) -> String {
    String::from_utf8(output.stderr.clone()).expect("utf8 stderr")
}

#[test]
fn start_verifies_isolation_from_inside_and_supports_contained_execution() {
    let root = workspace();
    let spec = SandboxSpec::new(root.path()).expect("spec");
    let started = SandboxStart::start(spec);

    let verified = started.verified().expect("sandbox should be verified");
    let report = verified.isolation_report();
    assert!(report.ok, "isolation report failed: {}", report.detail);
    for check in &report.checks {
        assert!(check.ok, "failed check {}: {}", check.name, check.detail);
    }
    assert!(report
        .checks
        .iter()
        .any(|check| check.name == "no-new-privs"));
    assert!(report.checks.iter().any(|check| check.name == "seccomp"));
    assert!(report
        .checks
        .iter()
        .any(|check| check.name == "root-read-only"));
    assert!(report
        .checks
        .iter()
        .any(|check| check.name == "network-policy"));
    assert!(report
        .checks
        .iter()
        .any(|check| check.name == "host-paths-hidden"));
    assert!(started.refusing().is_none());
    assert!(started.is_contained());
    assert!(
        started.describe().contains("contained"),
        "{}",
        started.describe()
    );

    let request = SandboxCommand::Arbitrary {
        program: "/bin/sh",
        args: &["-c", "printf contained > verified-output.txt"],
    };
    let output = started.execute(&request).expect("execute verified command");
    assert!(
        output.status.success(),
        "contained command failed: {}",
        stderr(&output)
    );
    assert_eq!(
        fs::read_to_string(root.path().join("verified-output.txt"))
            .expect("workspace output written"),
        "contained"
    );
}

#[test]
fn start_verifies_network_enabled_policy_from_inside() {
    let root = workspace();
    let spec = SandboxSpec::new(root.path())
        .expect("spec")
        .with_network(true);
    let started = SandboxStart::start(spec);
    let verified = started
        .verified()
        .expect("network-enabled sandbox should be verified");
    let report = verified.isolation_report();
    assert!(report.ok, "isolation report failed: {}", report.detail);
    let network = report
        .checks
        .iter()
        .find(|check| check.name == "network-policy")
        .expect("network check present");
    assert!(network.ok, "{}", network.detail);
    assert!(
        network.detail.contains("allowed") && network.detail.contains("reachable"),
        "{}",
        network.detail
    );
}

#[test]
fn failed_isolation_refuses_arbitrary_commands_and_says_why() {
    let root = workspace();
    let ws = root.path().join("workspace");
    fs::create_dir(&ws).expect("workspace dir");
    fs::set_permissions(&ws, fs::Permissions::from_mode(0o555)).expect("make workspace read-only");

    let spec = SandboxSpec::new(&ws).expect("valid spec");
    let started = SandboxStart::start(spec);
    let refusing = started
        .refusing()
        .expect("read-only workspace must fail isolation verification");
    let reason = refusing.reason();
    assert!(
        reason.contains("workspace-writable"),
        "refusal must explain the failed check: {reason}"
    );
    assert!(started.verified().is_none());
    assert!(!started.is_contained());
    assert_eq!(refusing.allowed_commands(), ReadOnlyCommand::ALL);
    let explanation = refusing.execution_message();
    assert!(
        explanation.contains(reason),
        "explanation must say why: {explanation}"
    );
    assert!(
        explanation.contains("fixed read-only diagnostics")
            && explanation.contains("Nothing falls back"),
        "{explanation}"
    );
    let described = started.describe();
    assert!(described.contains("refusing"), "{}", described);
    assert!(described.contains("read-only"), "{}", described);
    assert!(described.contains(reason), "{}", described);
    assert!(!described.contains("full-access"), "{}", described);
    assert!(!described.contains("network: on"), "{}", described);
    let workspace_before: Vec<_> = fs::read_dir(&ws)
        .expect("list workspace before diagnostics")
        .map(|entry| entry.expect("workspace entry").file_name())
        .collect();
    assert!(workspace_before.is_empty());

    let sentinel = root.path().join("must-not-exist");
    let script = format!("touch '{}'", sentinel.display());
    let shell_request = SandboxCommand::Arbitrary {
        program: "/bin/sh",
        args: &["-c", script.as_str()],
    };
    let error = started
        .execute(&shell_request)
        .expect_err("arbitrary shell must be refused");
    assert!(
        matches!(error, SandboxError::ContainmentUnavailable { .. }),
        "unexpected error: {error}"
    );
    assert!(error.to_string().contains(reason), "{error}");
    assert!(!sentinel.exists(), "refused shell command ran on the host");

    let touch_request = SandboxCommand::Arbitrary {
        program: "/bin/touch",
        args: &[sentinel.to_str().expect("utf8 sentinel")],
    };
    let error = started
        .execute(&touch_request)
        .expect_err("arbitrary binary must be refused");
    assert!(matches!(error, SandboxError::ContainmentUnavailable { .. }));
    assert!(!sentinel.exists(), "refused binary ran on the host");

    let pwd_request = SandboxCommand::ReadOnly(ReadOnlyCommand::Pwd);
    let pwd_output = started
        .execute(&pwd_request)
        .expect("allowed read-only diagnostic runs");
    assert!(pwd_output.status.success(), "{}", stderr(&pwd_output));
    assert_eq!(
        stdout(&pwd_output).trim(),
        ws.canonicalize().expect("canonical ws").to_string_lossy()
    );

    for command in ReadOnlyCommand::ALL {
        let output = started
            .execute(&SandboxCommand::ReadOnly(*command))
            .expect("read-only command starts");
        assert!(
            output.status.success(),
            "allowed command {} failed: {}",
            command.name(),
            stderr(&output)
        );
    }
    assert!(
        !sentinel.exists(),
        "allowed diagnostics must stay read-only"
    );
    let workspace_after: Vec<_> = fs::read_dir(&ws)
        .expect("list workspace after diagnostics")
        .map(|entry| entry.expect("workspace entry").file_name())
        .collect();
    assert!(
        workspace_after.is_empty(),
        "allowed diagnostics changed the workspace: {workspace_after:?}"
    );

    fs::set_permissions(&ws, fs::Permissions::from_mode(0o755))
        .expect("restore workspace permissions");
}

#[test]
fn every_start_reverifies_isolation_from_inside() {
    let root = workspace();
    let ws = root.path().join("workspace");
    fs::create_dir(&ws).expect("workspace dir");

    let first = SandboxStart::start(SandboxSpec::new(&ws).expect("valid spec"));
    assert!(
        first.verified().is_some(),
        "writable workspace should verify: {}",
        first.describe()
    );

    fs::set_permissions(&ws, fs::Permissions::from_mode(0o555)).expect("make workspace read-only");
    let second = SandboxStart::start(SandboxSpec::new(&ws).expect("valid spec"));
    let refusing = second
        .refusing()
        .expect("a fresh start must re-run the isolation check");
    assert!(
        refusing.reason().contains("workspace-writable"),
        "unexpected reason: {}",
        refusing.reason()
    );
    assert!(second.verified().is_none());
    assert!(!second.is_contained());

    fs::set_permissions(&ws, fs::Permissions::from_mode(0o755))
        .expect("restore workspace permissions");
}

#[test]
fn fixed_read_only_list_uses_absolute_programs_without_a_shell() {
    assert!(!ReadOnlyCommand::ALL.is_empty());
    let mut names = std::collections::BTreeSet::new();
    for command in ReadOnlyCommand::ALL {
        assert!(command
            .name()
            .chars()
            .all(|ch| ch.is_ascii_lowercase() || ch == '-'));
        assert!(
            Path::new(command.program()).is_absolute(),
            "program must be absolute: {}",
            command.program()
        );
        assert!(
            !command.program().ends_with("/sh") && !command.program().ends_with("/bash"),
            "shell must not be in the fixed diagnostics list: {}",
            command.program()
        );
        assert!(
            command.args().iter().all(|arg| arg != &"-c"),
            "shell-style -c must not appear in fixed diagnostics"
        );
        assert!(names.insert(command.name()), "duplicate command name");
    }
    let expected_programs = [
        ReadOnlyCommand::Pwd,
        ReadOnlyCommand::ListWorkspace,
        ReadOnlyCommand::Identity,
        ReadOnlyCommand::Kernel,
        ReadOnlyCommand::DiskFree,
    ];
    for command in expected_programs {
        assert!(ReadOnlyCommand::ALL.contains(&command));
    }
}

#[test]
fn raw_bubblewrap_construction_fails_when_isolation_cannot_be_verified() {
    let root = workspace();
    let ws = root.path().join("workspace");
    fs::create_dir(&ws).expect("workspace dir");
    fs::set_permissions(&ws, fs::Permissions::from_mode(0o555)).expect("make workspace read-only");
    let spec = SandboxSpec::new(&ws).expect("spec");
    let error = BubblewrapSandbox::new(spec).expect_err("unverified sandbox must not be created");
    assert!(
        matches!(error, SandboxError::IsolationUnverified { .. }),
        "unexpected error: {error}"
    );
    assert!(
        error.to_string().contains("workspace-writable"),
        "reason missing: {error}"
    );
    fs::set_permissions(&ws, fs::Permissions::from_mode(0o755))
        .expect("restore workspace permissions");
}

#[test]
fn probe_mount_is_read_only_and_verified_before_use() {
    let root = workspace();
    let sandbox =
        BubblewrapSandbox::new(SandboxSpec::new(root.path()).expect("spec")).expect("sandbox");
    assert!(sandbox.isolation_report().ok);
    let args: Vec<String> = sandbox
        .bwrap_args()
        .iter()
        .map(|arg| arg.to_string_lossy().into_owned())
        .collect();
    let probe_path = "/opt/atlas/atlas-sandbox-probe";
    assert!(
        args.windows(3)
            .any(|window| window[0] == "--ro-bind" && window[2] == probe_path),
        "probe must be mounted read-only: {args:?}"
    );
    let probe_host_path: PathBuf = args
        .windows(3)
        .find(|window| window[0] == "--ro-bind" && window[2] == probe_path)
        .map(|window| PathBuf::from(&window[1]))
        .expect("probe mount source");
    assert!(probe_host_path.is_file());
}
