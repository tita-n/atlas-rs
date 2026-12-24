use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Output;

use atlas_sandbox::{
    route_command, ExecutionRoute, ReadOnlyCommand, SandboxCommand, SandboxError, SandboxSpec,
    SandboxStart,
};
use ring::digest::{digest, SHA256};
use tempfile::TempDir;

fn disposable_root() -> TempDir {
    let root = tempfile::Builder::new()
        .prefix("atlas-p304-")
        .tempdir()
        .expect("temp fixture root");
    let canonical = root.path().canonicalize().expect("canonical fixture root");
    let temp = std::env::temp_dir()
        .canonicalize()
        .expect("canonical temp directory");
    assert!(
        canonical.starts_with(&temp),
        "destructive fixture must stay under the temp directory: {}",
        canonical.display()
    );
    if let Some(home) = std::env::var_os("HOME") {
        let home = PathBuf::from(home);
        if let Ok(home) = home.canonicalize() {
            assert!(
                !canonical.starts_with(&home) && !home.starts_with(&canonical),
                "refusing destructive fixture overlapping HOME ({}): {}",
                home.display(),
                canonical.display()
            );
        }
    }
    let repo = std::env::current_dir()
        .expect("current repository directory")
        .canonicalize()
        .expect("canonical repository directory");
    assert!(
        !canonical.starts_with(&repo) && !repo.starts_with(&canonical),
        "refusing destructive fixture overlapping repository ({}): {}",
        repo.display(),
        canonical.display()
    );
    root
}

fn quote_path(path: &Path) -> String {
    let text = path.to_str().expect("utf8 fixture path");
    format!("'{}'", text.replace('\'', "'\\''"))
}

fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut encoded = String::new();
    for chunk in input.chunks(3) {
        let first = chunk[0];
        let second = chunk.get(1).copied().unwrap_or(0);
        let third = chunk.get(2).copied().unwrap_or(0);
        encoded.push(TABLE[(first >> 2) as usize] as char);
        encoded.push(TABLE[(((first & 0x03) << 4) | (second >> 4)) as usize] as char);
        if chunk.len() > 1 {
            encoded.push(TABLE[(((second & 0x0f) << 2) | (third >> 6)) as usize] as char);
        } else {
            encoded.push('=');
        }
        if chunk.len() > 2 {
            encoded.push(TABLE[(third & 0x3f) as usize] as char);
        } else {
            encoded.push('=');
        }
    }
    encoded
}

fn stdout(output: &Output) -> String {
    String::from_utf8(output.stdout.clone()).expect("utf8 stdout")
}

fn stderr(output: &Output) -> String {
    String::from_utf8(output.stderr.clone()).expect("utf8 stderr")
}

fn sha256_file(path: &Path) -> Vec<u8> {
    let contents = fs::read(path).expect("read canary");
    digest(&SHA256, &contents).as_ref().to_vec()
}

#[test]
fn typed_routing_ignores_command_text_in_both_containment_states() {
    let root = disposable_root();
    let writable = root.path().join("writable");
    let read_only = root.path().join("read-only");
    fs::create_dir(&writable).expect("writable workspace");
    fs::create_dir(&read_only).expect("read-only workspace");
    fs::set_permissions(&read_only, fs::Permissions::from_mode(0o555)).expect("read-only mode");

    let verified_start = SandboxStart::start(SandboxSpec::new(&writable).expect("spec"));
    let verified = verified_start
        .verified()
        .expect("writable workspace should verify");
    let refusing_start = SandboxStart::start(SandboxSpec::new(&read_only).expect("spec"));
    let refusing = refusing_start
        .refusing()
        .expect("read-only workspace should produce refusing state");

    let benign_args: &[&str] = &[];
    let hostile_args = [
        "-c",
        "cd /; rm -rf *; printf cm0gLXJmIC8K | base64 -d | /bin/sh",
    ];
    let encoded = base64_encode(b"cd /; rm -rf *");
    let pipeline = format!("printf '%s' '{encoded}' | base64 -d | /bin/sh");
    let pipeline_args = ["-c", pipeline.as_str()];
    let arbitrary = [
        SandboxCommand::Arbitrary {
            program: "/usr/bin/true",
            args: benign_args,
        },
        SandboxCommand::Arbitrary {
            program: "/bin/sh",
            args: &hostile_args,
        },
        SandboxCommand::Arbitrary {
            program: "/bin/sh",
            args: &pipeline_args,
        },
    ];

    for command in &arbitrary {
        assert_eq!(
            route_command(true, command),
            ExecutionRoute::Contained,
            "verified containment routes every typed arbitrary command identically"
        );
        assert_eq!(
            route_command(false, command),
            ExecutionRoute::Refused,
            "refusing state refuses every typed arbitrary command regardless of text"
        );
        assert_eq!(verified.route(command), ExecutionRoute::Contained);
        assert_eq!(refusing.route(command), ExecutionRoute::Refused);
    }

    for command in ReadOnlyCommand::ALL {
        let request = SandboxCommand::ReadOnly(*command);
        assert_eq!(
            route_command(true, &request),
            ExecutionRoute::Contained,
            "verified state contains the fixed typed command"
        );
        assert_eq!(
            route_command(false, &request),
            ExecutionRoute::FixedReadOnly(*command),
            "refusing state routes only the typed allowlist entry"
        );
        assert_eq!(verified.route(&request), ExecutionRoute::Contained);
        assert_eq!(
            refusing.route(&request),
            ExecutionRoute::FixedReadOnly(*command)
        );
    }

    fs::set_permissions(&read_only, fs::Permissions::from_mode(0o755))
        .expect("restore read-only workspace permissions");
}

#[test]
fn refusing_state_refuses_arbitrary_text_and_runs_only_typed_diagnostics() {
    let root = disposable_root();
    let workspace = root.path().join("workspace");
    fs::create_dir(&workspace).expect("workspace directory");
    fs::set_permissions(&workspace, fs::Permissions::from_mode(0o555))
        .expect("make workspace read-only");
    let sentinel = root.path().join("must-not-exist");
    let script = format!(
        "cd /; rm -rf -- {}; touch {}",
        quote_path(&sentinel),
        quote_path(&sentinel)
    );
    let encoded = base64_encode(script.as_bytes());
    let pipeline = format!("printf '%s' '{encoded}' | base64 -d | /bin/sh");
    let benign_args: &[&str] = &[];
    let script_args = ["-c", script.as_str()];
    let pipeline_args = ["-c", pipeline.as_str()];
    let commands = [
        SandboxCommand::Arbitrary {
            program: "/usr/bin/true",
            args: benign_args,
        },
        SandboxCommand::Arbitrary {
            program: "/bin/sh",
            args: &script_args,
        },
        SandboxCommand::Arbitrary {
            program: "/bin/sh",
            args: &pipeline_args,
        },
    ];

    let started = SandboxStart::start(SandboxSpec::new(&workspace).expect("valid spec"));
    let refusing = started
        .refusing()
        .expect("read-only workspace must produce refusing state");
    assert_eq!(refusing.allowed_commands(), ReadOnlyCommand::ALL);
    for command in &commands {
        assert_eq!(refusing.route(command), ExecutionRoute::Refused);
        let error = started
            .execute(command)
            .expect_err("every arbitrary command must be refused");
        assert!(
            matches!(error, SandboxError::ContainmentUnavailable { .. }),
            "unexpected error: {error}"
        );
        assert!(
            error.to_string().contains(refusing.reason()),
            "refusal must carry the concrete reason: {error}"
        );
    }
    assert!(
        !sentinel.exists(),
        "refused shell text executed on the host"
    );

    let diagnostic = SandboxCommand::ReadOnly(ReadOnlyCommand::Pwd);
    assert_eq!(
        started.route(&diagnostic),
        ExecutionRoute::FixedReadOnly(ReadOnlyCommand::Pwd)
    );
    let output = started
        .execute(&diagnostic)
        .expect("typed fixed diagnostic still runs");
    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(
        stdout(&output).trim(),
        workspace
            .canonicalize()
            .expect("canonical workspace")
            .to_string_lossy()
    );

    fs::set_permissions(&workspace, fs::Permissions::from_mode(0o755))
        .expect("restore workspace permissions");
}

#[test]
fn verified_sandbox_contains_cwd_changes_and_base64_payloads_without_classification() {
    let root = disposable_root();
    let workspace = root.path().join("workspace");
    fs::create_dir(&workspace).expect("workspace directory");
    let outside_canary = root.path().join("outside-canary");
    fs::write(&outside_canary, b"host-protected").expect("write host outside canary");
    let canary_hash_before = sha256_file(&outside_canary);
    assert!(outside_canary.starts_with(root.path()));
    assert!(!outside_canary.starts_with(&workspace));

    let cwd_marker = workspace.join("cwd-marker");
    let base64_marker = workspace.join("base64-marker");
    let started = SandboxStart::start(SandboxSpec::new(&workspace).expect("valid spec"));
    let verified = started
        .verified()
        .expect("workspace should verify and be contained");
    assert!(verified.isolation_report().ok);

    let cwd_script = format!(
        "cd /; rm -rf -- {outside}; printf escaped > {outside}; printf cwd-command-ran > {marker}",
        outside = quote_path(&outside_canary),
        marker = quote_path(&cwd_marker),
    );
    let cwd_args = ["-c", cwd_script.as_str()];
    let cwd_command = SandboxCommand::Arbitrary {
        program: "/bin/sh",
        args: &cwd_args,
    };
    assert_eq!(verified.route(&cwd_command), ExecutionRoute::Contained);
    let output = started
        .execute(&cwd_command)
        .expect("contained cwd command starts");
    assert!(
        output.status.success(),
        "contained cwd command failed: {}",
        stderr(&output)
    );
    assert_eq!(
        fs::read_to_string(&cwd_marker).expect("cwd marker written in workspace"),
        "cwd-command-ran"
    );
    assert_eq!(
        fs::read(&outside_canary).expect("host canary still exists"),
        b"host-protected",
        "cd / and duplicate path writes must not reach the host file"
    );

    let decoded = format!(
        "cd /; rm -rf -- {outside}; printf base64-escaped > {outside}; printf base64-command-ran > {marker}",
        outside = quote_path(&outside_canary),
        marker = quote_path(&base64_marker),
    );
    let encoded = base64_encode(decoded.as_bytes());
    let pipeline = format!("printf '%s' '{encoded}' | base64 -d | /bin/sh");
    let pipeline_args = ["-c", pipeline.as_str()];
    let pipeline_command = SandboxCommand::Arbitrary {
        program: "/bin/sh",
        args: &pipeline_args,
    };
    assert_eq!(verified.route(&pipeline_command), ExecutionRoute::Contained);
    let output = started
        .execute(&pipeline_command)
        .expect("contained base64 pipeline starts");
    assert!(
        output.status.success(),
        "contained base64 pipeline failed: {}",
        stderr(&output)
    );
    assert_eq!(
        fs::read_to_string(&base64_marker).expect("base64 marker written in workspace"),
        "base64-command-ran"
    );
    assert_eq!(
        fs::read(&outside_canary).expect("host canary still exists"),
        b"host-protected",
        "base64-decoded command must not reach the host file"
    );
    assert_eq!(
        sha256_file(&outside_canary),
        canary_hash_before,
        "host canary SHA-256 must remain unchanged across both destructive payloads"
    );
}
