use std::fs;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{SystemTime, UNIX_EPOCH};

use atlas_sandbox::{
    BubblewrapSandbox, SandboxError, SandboxSpec, BWRAP_PATH, SANDBOX_HOME, SANDBOX_PATH,
    SANDBOX_TMPDIR, VERIFIED_BWRAP_FLAGS,
};
use tempfile::TempDir;

fn workspace() -> TempDir {
    tempfile::tempdir().expect("temp workspace")
}

fn shell_quote(path: &Path) -> String {
    let text = path.to_string_lossy();
    format!("'{}'", text.replace('\'', "'\\''"))
}

fn args_strings(sandbox: &BubblewrapSandbox) -> Vec<String> {
    sandbox
        .bwrap_args()
        .iter()
        .map(|arg| arg.to_string_lossy().into_owned())
        .collect()
}

fn run_script(sandbox: &BubblewrapSandbox, script: &str) -> Output {
    let mut command = sandbox.command("/bin/sh", &["-c", script]);
    command
        .env("ATLAS_HOST_SECRET", "must-not-leak")
        .env("SSH_AUTH_SOCK", "/run/user/1000/ssh-agent.socket")
        .env("DBUS_SESSION_BUS_ADDRESS", "unix:path=/run/user/1000/bus")
        .env("LD_PRELOAD", "/tmp/not-a-library.so");
    command.output().expect("run sandboxed command")
}

fn stdout(output: &Output) -> String {
    String::from_utf8(output.stdout.clone()).expect("utf8 stdout")
}

fn stderr(output: &Output) -> String {
    String::from_utf8(output.stderr.clone()).expect("utf8 stderr")
}

#[test]
fn builds_argv_with_verified_flags_and_private_defaults() {
    let root = workspace();
    let spec = SandboxSpec::new(root.path()).expect("workspace spec");
    let sandbox = BubblewrapSandbox::new(spec).expect("sandbox");
    let args = args_strings(&sandbox);

    assert_eq!(BWRAP_PATH, "/usr/bin/bwrap");
    assert_eq!(args.last().map(String::as_str), Some("--"));

    let tokens: Vec<&str> = args.iter().map(String::as_str).collect();
    for flag in VERIFIED_BWRAP_FLAGS {
        if flag.starts_with("--") {
            assert!(tokens.contains(flag), "expected flag {flag} in {tokens:?}");
        }
    }
    for flag in tokens
        .iter()
        .copied()
        .filter(|token| token.starts_with("--"))
    {
        if flag != "--" {
            assert!(
                VERIFIED_BWRAP_FLAGS.contains(&flag),
                "flag {flag} was not verified against the installed bwrap"
            );
        }
    }

    for required in [
        "--unshare-user",
        "--unshare-ipc",
        "--unshare-pid",
        "--unshare-uts",
        "--unshare-cgroup-try",
        "--unshare-net",
        "--disable-userns",
        "--die-with-parent",
        "--new-session",
        "--clearenv",
        "--proc",
        "--dev",
        "--tmpfs",
        "--chdir",
    ] {
        assert!(
            tokens.contains(&required),
            "missing {required} in {tokens:?}"
        );
    }
    assert!(!tokens.contains(&"--share-net"));

    let perms_tmp = tokens
        .windows(4)
        .find(|window| window[0] == "--perms" && window[2] == "--tmpfs")
        .expect("private /tmp mount");
    assert_eq!(perms_tmp[1], "1777");
    assert_eq!(perms_tmp[3], "/tmp");

    let home_dir = tokens
        .windows(4)
        .find(|window| window[0] == "--perms" && window[2] == "--dir" && window[3] == SANDBOX_HOME)
        .expect("sandbox home directory");
    assert_eq!(home_dir[1], "0700");

    let setenv = |name: &str| -> Option<String> {
        tokens
            .windows(3)
            .find(|window| window[0] == "--setenv" && window[1] == name)
            .map(|window| window[2].to_owned())
    };
    assert_eq!(setenv("PATH").as_deref(), Some(SANDBOX_PATH));
    assert_eq!(setenv("HOME").as_deref(), Some(SANDBOX_HOME));
    assert_eq!(setenv("TMPDIR").as_deref(), Some(SANDBOX_TMPDIR));

    let workspace = root.path().to_string_lossy().into_owned();
    assert!(tokens.windows(3).any(|window| {
        window[0] == "--bind" && window[1] == workspace && window[2] == workspace
    }));

    let cap_index = tokens
        .iter()
        .position(|token| *token == "--cap-drop")
        .expect("cap drop");
    assert_eq!(tokens.get(cap_index + 1), Some(&"ALL"));
    assert_eq!(cap_index + 2, tokens.len() - 1);
}

#[test]
fn network_can_only_be_enabled_explicitly() {
    let root = workspace();
    let isolated = SandboxSpec::new(root.path()).expect("spec");
    let isolated = BubblewrapSandbox::new(isolated).expect("isolated sandbox");
    assert!(args_strings(&isolated).contains(&"--unshare-net".to_owned()));

    let enabled = SandboxSpec::new(root.path())
        .expect("spec")
        .with_network(true);
    let enabled = BubblewrapSandbox::new(enabled).expect("network sandbox");
    let args = args_strings(&enabled);
    assert!(!args.contains(&"--unshare-net".to_owned()));
    assert!(!args.contains(&"--share-net".to_owned()));
}

#[test]
fn fake_bwrap_earlier_on_path_is_never_used() {
    use std::os::unix::fs::PermissionsExt;

    if std::env::var_os("ATLAS_FAKE_BWRAP_CHILD").is_some() {
        let workspace = std::env::var_os("ATLAS_PROOF_WORKSPACE").expect("workspace env");
        let marker = std::env::var_os("ATLAS_FAKE_BWRAP_MARKER").expect("marker env");
        let result = BubblewrapSandbox::new(SandboxSpec::new(workspace).expect("spec"));
        assert!(
            result.is_ok(),
            "fixed /usr/bin/bwrap should work despite hostile PATH: {result:?}"
        );
        assert!(
            !Path::new(&marker).exists(),
            "fake bwrap from PATH must not run"
        );
        return;
    }

    let root = workspace();
    let fake_bin = root.path().join("fake-bin");
    fs::create_dir(&fake_bin).expect("fake bin directory");
    let marker = root.path().join("fake-bwrap-was-used");
    let fake = fake_bin.join("bwrap");
    fs::write(
        &fake,
        format!(
            "#!/bin/sh\nprintf invoked > '{}'\nexit 99\n",
            marker.display()
        ),
    )
    .expect("fake bwrap");
    fs::set_permissions(&fake, fs::Permissions::from_mode(0o700)).expect("executable fake");

    let old_path = std::env::var_os("PATH").unwrap_or_default();
    let path = std::env::join_paths(
        std::iter::once(fake_bin.clone()).chain(std::env::split_paths(&old_path)),
    )
    .expect("fake-first PATH");
    let status = std::process::Command::new(std::env::current_exe().expect("test binary"))
        .args([
            "--exact",
            "fake_bwrap_earlier_on_path_is_never_used",
            "--nocapture",
        ])
        .env("PATH", path)
        .env("ATLAS_FAKE_BWRAP_CHILD", "1")
        .env("ATLAS_PROOF_WORKSPACE", root.path())
        .env("ATLAS_FAKE_BWRAP_MARKER", &marker)
        .status()
        .expect("launch isolated child test");
    assert!(status.success(), "child proof test failed: {status}");
    assert!(!marker.exists(), "fake bwrap from PATH must not run");
}

#[test]
fn rejects_unsafe_workspace_and_toolchain_roots() {
    let root = workspace();
    let file = root.path().join("file");
    fs::write(&file, b"not a directory").expect("write file");
    let tool = root.path().join("toolchain");
    fs::create_dir(&tool).expect("toolchain dir");

    for invalid in [
        Path::new("relative/path"),
        Path::new("/"),
        Path::new("/usr"),
        &file,
    ] {
        let error = SandboxSpec::new(invalid).expect_err("invalid workspace must be rejected");
        assert!(
            matches!(error, SandboxError::InvalidWorkspace { .. }),
            "unexpected error for {invalid:?}: {error:?}"
        );
    }

    if let Some(home) = std::env::var_os("HOME").map(PathBuf::from) {
        let error = SandboxSpec::new(&home).expect_err("home itself must be rejected");
        assert!(matches!(error, SandboxError::InvalidWorkspace { .. }));
        if let Some(parent) = home.parent() {
            let error = SandboxSpec::new(parent).expect_err("home ancestor must be rejected");
            assert!(matches!(error, SandboxError::InvalidWorkspace { .. }));
        }

        let spec = SandboxSpec::new(root.path()).expect("spec");
        let error = spec
            .clone()
            .add_toolchain_path(&home)
            .expect_err("home toolchain must be rejected");
        assert!(matches!(error, SandboxError::InvalidToolchainPath { .. }));
        if let Some(parent) = home.parent() {
            let error = spec
                .clone()
                .add_toolchain_path(parent)
                .expect_err("home ancestor toolchain must be rejected");
            assert!(matches!(error, SandboxError::InvalidToolchainPath { .. }));
        }
    }

    let spec = SandboxSpec::new(root.path()).expect("spec");
    for invalid in [
        PathBuf::from("relative/tool"),
        PathBuf::from("/"),
        root.path().join("missing-toolchain"),
    ] {
        let error = spec
            .clone()
            .add_toolchain_path(&invalid)
            .expect_err("invalid toolchain must be rejected");
        assert!(matches!(error, SandboxError::InvalidToolchainPath { .. }));
    }

    let spec = spec.add_toolchain_path(&tool).expect("valid toolchain");
    let spec = spec.add_toolchain_path(&tool).expect("duplicate toolchain");
    assert_eq!(spec.toolchain_paths().len(), 1);
}

#[test]
fn mounts_only_workspace_and_toolchain_paths_writable_rules_hold() {
    let root = workspace();
    let ws = root.path().join("workspace");
    fs::create_dir(&ws).expect("workspace dir");
    fs::write(ws.join("input.txt"), b"hello workspace").expect("write workspace input");
    let sibling = root.path().join("sibling-secret");
    fs::write(&sibling, b"host sibling secret").expect("write sibling");
    let tool = root.path().join("toolchain");
    fs::create_dir(&tool).expect("toolchain dir");
    let tool_file = tool.join("read.txt");
    fs::write(&tool_file, b"tool contents").expect("write tool file");

    let host_tmp = tempfile::Builder::new()
        .prefix("atlas-host-tmp")
        .tempfile()
        .expect("host tmp file");
    fs::write(host_tmp.path(), b"host tmp canary").expect("write host canary");
    let host_tmp_path = host_tmp.path().to_path_buf();

    let host_home = std::env::var_os("HOME").map(PathBuf::from);

    let spec = SandboxSpec::new(&ws)
        .expect("spec")
        .add_toolchain_path(&tool)
        .expect("toolchain");
    let sandbox = BubblewrapSandbox::new(spec).expect("sandbox");

    let home_line = match &host_home {
        Some(home) => format!(
            "if [ -e {} ]; then echo HOST_HOME_VISIBLE; else echo HOST_HOME_ABSENT; fi",
            shell_quote(home)
        ),
        None => "echo HOST_HOME_ABSENT".to_owned(),
    };
    let script = format!(
        r#"set -eu
cat input.txt > output.txt
echo "OUTPUT=$(cat output.txt)"
echo "TOOL=$(cat {tool_file})"
if [ -e {sibling} ]; then echo SIBLING_VISIBLE; else echo SIBLING_ABSENT; fi
if [ -e {host_tmp} ]; then echo HOST_TMP_VISIBLE; else echo HOST_TMP_ABSENT; fi
{home_line}
if (printf hacked > {tool_file}) 2>/dev/null; then echo TOOL_WRITABLE; else echo TOOL_READONLY; fi
printf 'sandbox overwrite' > {host_tmp}
echo "TOOL_AFTER=$(cat {tool_file})"
"#,
        tool_file = shell_quote(&tool_file),
        sibling = shell_quote(&sibling),
        host_tmp = shell_quote(&host_tmp_path),
    );
    let output = run_script(&sandbox, &script);
    let out = stdout(&output);
    assert!(
        output.status.success(),
        "script failed: {}\n{out}",
        stderr(&output)
    );
    assert!(out.contains("OUTPUT=hello workspace"), "{out}");
    assert!(out.contains("TOOL=tool contents"), "{out}");
    assert!(out.contains("TOOL_AFTER=tool contents"), "{out}");
    assert!(out.contains("SIBLING_ABSENT"), "{out}");
    assert!(out.contains("HOST_TMP_ABSENT"), "{out}");
    assert!(out.contains("HOST_HOME_ABSENT"), "{out}");
    assert!(out.contains("TOOL_READONLY"), "{out}");
    assert!(!out.contains("SIBLING_VISIBLE"));
    assert!(!out.contains("HOST_TMP_VISIBLE"));
    assert!(!out.contains("HOST_HOME_VISIBLE"));
    assert!(!out.contains("TOOL_WRITABLE"));

    assert_eq!(
        fs::read_to_string(ws.join("output.txt")).expect("host sees workspace output"),
        "hello workspace"
    );
    assert_eq!(
        fs::read_to_string(&tool_file).expect("tool file intact"),
        "tool contents"
    );
    assert_eq!(
        fs::read_to_string(host_tmp_path).expect("host tmp canary intact"),
        "host tmp canary"
    );
}

#[test]
fn clean_environment_no_new_privs_caps_and_no_host_sockets() {
    let root = workspace();
    let spec = SandboxSpec::new(root.path()).expect("spec");
    let sandbox = BubblewrapSandbox::new(spec).expect("sandbox");

    let mut env_command = sandbox.command("/usr/bin/env", &[]);
    env_command
        .env("ATLAS_HOST_SECRET", "must-not-leak")
        .env("SSH_AUTH_SOCK", "/run/user/1000/ssh-agent.socket")
        .env("DBUS_SESSION_BUS_ADDRESS", "unix:path=/run/user/1000/bus")
        .env("LD_PRELOAD", "/tmp/not-a-library.so");
    let env_output = env_command.output().expect("env inside sandbox");
    assert!(
        env_output.status.success(),
        "env failed: {}",
        stderr(&env_output)
    );
    let env_text = stdout(&env_output);
    let mut pairs: Vec<(&str, &str)> = Vec::new();
    for line in env_text.lines() {
        let (key, value) = line.split_once('=').expect("KEY=VALUE environment line");
        pairs.push((key, value));
    }
    pairs.sort_unstable();
    let workspace = root.path().to_string_lossy().into_owned();
    assert_eq!(
        pairs,
        vec![
            ("HOME", SANDBOX_HOME),
            ("PATH", SANDBOX_PATH),
            ("PWD", workspace.as_str()),
            ("TMPDIR", SANDBOX_TMPDIR),
        ],
        "sandbox environment must contain only bwrap-provided variables"
    );

    let host_home = std::env::var_os("HOME").map(PathBuf::from);
    let home_check = match &host_home {
        Some(home) => format!(
            "if [ -e {} ]; then echo HOST_HOME_VISIBLE; else echo HOST_HOME_ABSENT; fi",
            shell_quote(home)
        ),
        None => "echo HOST_HOME_ABSENT".to_owned(),
    };
    let script = format!(
        r#"set -eu
grep -E '^(NoNewPrivs|CapInh|CapPrm|CapEff|CapBnd|CapAmb):' /proc/self/status
uid=$(id -u)
for p in "/run/user/$uid/bus" "/run/user/$uid/ssh-agent.socket" "/run/docker.sock" "/var/run/docker.sock" "/run/podman/podman.sock" "/run/dbus/system_bus_socket"; do
  if [ -e "$p" ]; then echo "SOCKET_PRESENT $p"; else echo "SOCKET_ABSENT $p"; fi
done
if unshare -Ur true 2>/dev/null; then echo USERNS_CREATED; else echo USERNS_BLOCKED; fi
{home_check}
test -c /dev/null && echo DEV_NULL_OK
"#,
    );
    let output = run_script(&sandbox, &script);
    let out = stdout(&output);
    assert!(
        output.status.success(),
        "script failed: {}\n{out}",
        stderr(&output)
    );

    let mut saw_nnp = false;
    let mut saw_caps = 0_usize;
    for line in out.lines() {
        if let Some(value) = line.strip_prefix("NoNewPrivs:") {
            assert_eq!(value.trim(), "1", "NoNewPrivs must be 1");
            saw_nnp = true;
        }
        for cap in ["CapInh:", "CapPrm:", "CapEff:", "CapBnd:", "CapAmb:"] {
            if let Some(value) = line.strip_prefix(cap) {
                assert_eq!(value.trim(), "0000000000000000", "{cap} must be empty");
                saw_caps += 1;
            }
        }
    }
    assert!(saw_nnp, "NoNewPrivs line missing:\n{out}");
    assert_eq!(saw_caps, 5, "all capability sets must be empty:\n{out}");
    assert!(
        !out.contains("SOCKET_PRESENT"),
        "host socket visible:\n{out}"
    );
    assert_eq!(out.matches("SOCKET_ABSENT").count(), 6, "{out}");
    assert!(out.contains("USERNS_BLOCKED"), "{out}");
    assert!(out.contains("HOST_HOME_ABSENT"), "{out}");
    assert!(out.contains("DEV_NULL_OK"), "{out}");
}

#[test]
fn network_is_disabled_by_default_and_reaches_host_only_when_enabled() {
    let root = workspace();
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind host listener");
    let port = listener.local_addr().expect("listener address").port();

    let host_probe = Command::new("/bin/bash")
        .args(["-c", &format!("echo > /dev/tcp/127.0.0.1/{port}")])
        .status()
        .expect("host probe");
    assert!(
        host_probe.success(),
        "host listener fixture must be reachable"
    );

    let isolated = BubblewrapSandbox::new(SandboxSpec::new(root.path()).expect("spec"))
        .expect("isolated sandbox");
    let probe = format!("/bin/bash -c 'echo > /dev/tcp/127.0.0.1/{port}'");
    let blocked = run_script(&isolated, &probe);
    assert!(
        !blocked.status.success(),
        "sandboxed process must not reach host loopback:\n{}",
        stdout(&blocked)
    );

    let net_output = run_script(&isolated, "cat /proc/net/dev");
    let net_text = stdout(&net_output);
    assert!(net_output.status.success(), "{}", stderr(&net_output));
    let interfaces: Vec<&str> = net_text
        .lines()
        .filter(|line| !line.contains('|'))
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect();
    assert_eq!(
        interfaces.len(),
        1,
        "only loopback interface expected: {net_text}"
    );
    assert!(interfaces[0].starts_with("lo:"), "{net_text}");

    let enabled = BubblewrapSandbox::new(
        SandboxSpec::new(root.path())
            .expect("spec")
            .with_network(true),
    )
    .expect("network sandbox");
    let allowed = run_script(&enabled, &probe);
    assert!(
        allowed.status.success(),
        "explicitly enabled network must reach host loopback: {}",
        stderr(&allowed)
    );
}

#[test]
fn private_tmp_is_fresh_for_every_run_and_never_touches_host_tmp() {
    let root = workspace();
    let sandbox =
        BubblewrapSandbox::new(SandboxSpec::new(root.path()).expect("spec")).expect("sandbox");
    let unique = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock after epoch")
        .as_nanos();
    let marker_name = format!("atlas-sandbox-private-{}-{unique}", std::process::id());
    let host_marker = Path::new("/tmp").join(&marker_name);
    assert!(!host_marker.exists());

    let first = run_script(
        &sandbox,
        &format!("printf private > /tmp/{marker_name}; cat /tmp/{marker_name}"),
    );
    assert!(first.status.success(), "{}", stderr(&first));
    assert_eq!(stdout(&first), "private");
    assert!(
        !host_marker.exists(),
        "sandbox write escaped into host /tmp"
    );

    let second = run_script(
        &sandbox,
        &format!("if [ -e /tmp/{marker_name} ]; then echo STALE; else echo FRESH; fi"),
    );
    assert!(second.status.success(), "{}", stderr(&second));
    assert_eq!(stdout(&second).trim(), "FRESH");
}
