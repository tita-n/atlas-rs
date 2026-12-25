use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::Path;
use std::str::FromStr;

use atlas_broker::{Broker, BrokerAction, BrokerActionKind, BrokerEffect, BrokerError};
use tempfile::TempDir;

fn temp_dir(prefix: &str) -> TempDir {
    tempfile::Builder::new()
        .prefix(prefix)
        .tempdir()
        .expect("temp fixture")
}

#[test]
fn exposes_only_the_typed_action_kinds() {
    assert_eq!(
        Broker::action_kinds(),
        &[
            BrokerActionKind::InstallPackage,
            BrokerActionKind::EnableService,
            BrokerActionKind::AllowNetworkToHost,
            BrokerActionKind::AddFolder,
            BrokerActionKind::RunAsRoot,
            BrokerActionKind::LaunchExternalAgent,
            BrokerActionKind::ApplySelfUpdate,
        ]
    );

    let examples = [
        r#"{"action":"install_package","package":"ripgrep"}"#,
        r#"{"action":"enable_service","service":"sshd.service"}"#,
        r#"{"action":"allow_network_to_host","host":"example.com","port":443}"#,
        r#"{"action":"add_folder","path":"/tmp"}"#,
        r#"{"action":"run_as_root","program":"/usr/bin/true","args":[]}"#,
    ];
    for example in examples {
        let action: BrokerAction = serde_json::from_str(example).expect("valid typed action JSON");
        assert_eq!(
            action.kind().wire_name(),
            example
                .split("\"action\":\"")
                .nth(1)
                .and_then(|rest| rest.split('"').next())
                .expect("action name in fixture")
        );
    }

    for free_form in [
        r#"{"command":"dnf install ripgrep"}"#,
        r#"{"action":"shell","command":"rm -rf /"}"#,
        r#"{"action":"install_package","package":"ripgrep","args":["--allowerasing"]}"#,
        r#"{"action":"enable_service","service":"sshd.service","command":"systemctl enable sshd"}"#,
        r#"{"action":"allow_network_to_host","host":"example.com","port":443,"shell":"sh"}"#,
        r#"{"action":"add_folder","path":"/tmp","run":"true"}"#,
        r#"{"action":"run_as_root","program":"/usr/bin/true","args":[],"extra":true}"#,
    ] {
        assert!(
            Broker::prepare_json(free_form).is_err(),
            "free-form or extended request must be rejected: {free_form}"
        );
        assert!(
            Broker::parse_action_json(free_form).is_err(),
            "unknown fields must be rejected on parse: {free_form}"
        );
    }

    assert!(matches!(
        Broker::prepare_json("not json"),
        Err(BrokerError::MalformedRequest { .. })
    ));
}

#[test]
fn external_agent_launch_is_user_scoped_and_uses_an_exact_program_argv() {
    let root = temp_dir("atlas-broker-agent-");
    let agent = root.path().join("opencode");
    fs::write(&agent, "#!/bin/sh\nexit 0\n").expect("agent fixture");
    fs::set_permissions(&agent, fs::Permissions::from_mode(0o700)).expect("executable mode");
    let workspace = root.path().join("workspace");
    fs::create_dir(&workspace).expect("workspace");

    let action = BrokerAction::launch_external_agent(
        agent.to_str().expect("agent path"),
        &["--non-interactive", "inspect this workspace"],
        workspace.to_str().expect("workspace path"),
    )
    .expect("recognized agent launch");
    let prepared = Broker::prepare(&action).expect("prepared agent launch");
    assert_eq!(prepared.kind(), BrokerActionKind::LaunchExternalAgent);
    assert!(!prepared.requires_root());
    assert!(prepared
        .command_display()
        .expect("full launch display")
        .contains("'inspect this workspace'"));
    assert!(matches!(
        prepared.effect(),
        BrokerEffect::UserCommand {
            args,
            working_directory,
            ..
        } if args.len() == 2 && working_directory == &workspace.canonicalize().expect("canonical workspace")
    ));

    let unrecognized = root.path().join("arbitrary");
    fs::write(&unrecognized, "#!/bin/sh\nexit 0\n").expect("other executable");
    fs::set_permissions(&unrecognized, fs::Permissions::from_mode(0o700))
        .expect("other executable mode");
    assert!(BrokerAction::launch_external_agent(
        unrecognized.to_str().expect("path"),
        &[],
        workspace.to_str().expect("workspace")
    )
    .is_err());
}

#[test]
fn package_and_service_actions_build_fixed_absolute_argv() {
    let install = BrokerAction::install_package("ripgrep").expect("valid package");
    let plan = Broker::prepare(&install).expect("package plan");
    assert_eq!(plan.kind(), BrokerActionKind::InstallPackage);
    assert_eq!(
        plan.effect(),
        &BrokerEffect::PrivilegedCommand {
            program: "/usr/bin/dnf".to_owned(),
            args: vec![
                "install".to_owned(),
                "--assumeyes".to_owned(),
                "ripgrep".to_owned()
            ],
        }
    );
    assert_eq!(
        plan.command_display().as_deref(),
        Some("'/usr/bin/dnf' 'install' '--assumeyes' 'ripgrep'")
    );
    assert!(plan.requires_root());

    let service = BrokerAction::enable_service("sshd").expect("valid service");
    let plan = Broker::prepare(&service).expect("service plan");
    assert_eq!(plan.kind(), BrokerActionKind::EnableService);
    assert_eq!(
        plan.effect(),
        &BrokerEffect::PrivilegedCommand {
            program: "/usr/bin/systemctl".to_owned(),
            args: vec![
                "enable".to_owned(),
                "--now".to_owned(),
                "sshd.service".to_owned()
            ],
        }
    );
    assert_eq!(
        plan.command_display().as_deref(),
        Some("'/usr/bin/systemctl' 'enable' '--now' 'sshd.service'")
    );

    let explicit = BrokerAction::enable_service("my.app.service").expect("valid service");
    assert_eq!(explicit.service().expect("service field"), "my.app.service");

    for package in [
        "",
        " ripgrep",
        "--allowerasing",
        "ripgrep; rm -rf /",
        "$(id)",
        "`id`",
        "ripgrep ripgrep",
        "ripgrep\ninstall",
        "a/b",
        "a\\b",
        "pkg|sh",
        "pkg&",
        "pkg>file",
        "pkg<file",
        "*",
    ] {
        assert!(
            BrokerAction::install_package(package).is_err(),
            "unsafe package must be rejected: {package:?}"
        );
    }

    for service in [
        "",
        " sshd",
        "-sshd.service",
        "../sshd.service",
        "sshd.service; id",
        "sshd.service --now",
        "sshd\n.service",
        "sshd@.service",
        "foo/bar",
        "foo\\bar",
        "foo.socket",
        "foo.service.service",
        ".service",
        "@.service",
    ] {
        assert!(
            BrokerAction::enable_service(service).is_err(),
            "unsafe service must be rejected: {service:?}"
        );
    }

    let direct = BrokerAction::InstallPackage {
        package: "ripgrep; rm -rf /".to_owned(),
    };
    assert!(matches!(
        Broker::prepare(&direct),
        Err(BrokerError::InvalidPackage { .. })
    ));
}

#[test]
fn network_and_folder_actions_produce_typed_grants_never_commands() {
    for (host, port, expected_host) in [
        ("Example.COM", 443, "example.com"),
        ("sub-domain.example.com", 8443, "sub-domain.example.com"),
        ("127.0.0.1", 80, "127.0.0.1"),
        ("::1", 8443, "::1"),
        ("localhost", 3000, "localhost"),
    ] {
        let action = BrokerAction::allow_network_to_host(host, port).expect("valid host");
        let plan = Broker::prepare(&action).expect("network plan");
        assert_eq!(plan.kind(), BrokerActionKind::AllowNetworkToHost);
        assert_eq!(
            plan.effect(),
            &BrokerEffect::SandboxNetworkGrant {
                host: expected_host.to_owned(),
                port,
            }
        );
        assert_eq!(plan.command_display(), None);
        assert!(!plan.requires_root());
    }

    for (host, port) in [
        ("", 443),
        ("example.com", 0),
        ("example.com; id", 443),
        ("http://example.com", 443),
        ("example.com/path", 443),
        ("bad host", 443),
        ("-bad.example.com", 443),
        ("bad-.example.com", 443),
        ("bad..example.com", 443),
        ("example.com.", 443),
        ("256.256.256.256", 443),
        ("example.com\n", 443),
        ("[::1]", 443),
        ("fe80::1%eth0", 443),
    ] {
        assert!(
            BrokerAction::allow_network_to_host(host, port).is_err(),
            "invalid network grant must be rejected: {host:?}:{port}"
        );
    }

    let root = temp_dir("atlas-broker-folder-");
    let first = root.path().join("first");
    let second = root.path().join("second");
    fs::create_dir(&first).expect("first folder");
    fs::create_dir(&second).expect("second folder");
    let link = root.path().join("link-to-second");
    symlink(&second, &link).expect("folder symlink");
    let file = root.path().join("not-a-folder");
    fs::write(&file, b"file").expect("file fixture");

    let plan = Broker::prepare(
        &BrokerAction::add_folder(first.to_str().expect("utf8 folder")).expect("absolute folder"),
    )
    .expect("folder plan");
    assert_eq!(plan.kind(), BrokerActionKind::AddFolder);
    assert_eq!(
        plan.effect(),
        &BrokerEffect::SandboxFolderGrant {
            path: fs::canonicalize(&first).expect("canonical first"),
        }
    );
    assert_eq!(plan.command_display(), None);

    let linked = Broker::prepare(
        &BrokerAction::add_folder(link.to_str().expect("utf8 link"))
            .expect("absolute symlink folder"),
    )
    .expect("linked folder plan");
    assert_eq!(
        linked.effect(),
        &BrokerEffect::SandboxFolderGrant {
            path: fs::canonicalize(&second).expect("canonical second"),
        }
    );

    for bad in [
        String::new(),
        "relative/folder".to_owned(),
        file.to_str().expect("utf8 file").to_owned(),
        root.path()
            .join("missing")
            .to_str()
            .expect("utf8 missing")
            .to_owned(),
        "/".to_owned(),
        "/proc".to_owned(),
        "/sys".to_owned(),
        "/dev".to_owned(),
        "/run".to_owned(),
        "/etc".to_owned(),
        "/usr".to_owned(),
        "/var".to_owned(),
        "/tmp/../etc".to_owned(),
    ] {
        assert!(
            BrokerAction::add_folder(&bad).is_err(),
            "unsafe folder path must be rejected: {bad:?}"
        );
    }
    if let Some(home) = std::env::var_os("HOME") {
        let home = Path::new(&home);
        if home.is_dir() {
            assert!(
                BrokerAction::add_folder(home.to_str().expect("utf8 home")).is_err(),
                "the whole home directory must not be added"
            );
        }
    }
}

#[test]
fn preparation_revalidates_direct_structs_and_parse_validates_each_variant() {
    assert!(matches!(
        Broker::prepare(&BrokerAction::EnableService {
            service: "sshd; id".to_owned(),
        }),
        Err(BrokerError::InvalidService { .. })
    ));
    assert!(matches!(
        Broker::prepare(&BrokerAction::AllowNetworkToHost {
            host: "example.com/path".to_owned(),
            port: 443,
        }),
        Err(BrokerError::InvalidHost { .. })
    ));
    assert!(matches!(
        Broker::prepare(&BrokerAction::AllowNetworkToHost {
            host: "example.com".to_owned(),
            port: 0,
        }),
        Err(BrokerError::InvalidPort)
    ));
    assert!(matches!(
        Broker::prepare(&BrokerAction::AddFolder {
            path: "/".to_owned(),
        }),
        Err(BrokerError::InvalidFolder { .. })
    ));
    assert!(matches!(
        Broker::prepare(&BrokerAction::RunAsRoot {
            program: "true".to_owned(),
            args: Vec::new(),
        }),
        Err(BrokerError::InvalidRootCommand { .. })
    ));

    for (input, check) in [
        (
            r#"{"action":"enable_service","service":"sshd; id"}"#,
            BrokerError::InvalidService {
                reason: String::new(),
            },
        ),
        (
            r#"{"action":"allow_network_to_host","host":"bad host","port":443}"#,
            BrokerError::InvalidHost {
                reason: String::new(),
            },
        ),
        (
            r#"{"action":"allow_network_to_host","host":"example.com","port":0}"#,
            BrokerError::InvalidPort,
        ),
        (
            r#"{"action":"add_folder","path":"relative"}"#,
            BrokerError::InvalidFolder {
                reason: String::new(),
            },
        ),
        (
            r#"{"action":"run_as_root","program":"true","args":[]}"#,
            BrokerError::InvalidRootCommand {
                reason: String::new(),
            },
        ),
    ] {
        let error = Broker::prepare_json(input).expect_err("invalid action must be rejected");
        assert_eq!(
            std::mem::discriminant(&error),
            std::mem::discriminant(&check),
            "unexpected validation error for {input}: {error}"
        );
    }
}

#[test]
fn run_as_root_is_argv_only_and_shows_the_full_command() {
    let action = BrokerAction::run_as_root(
        "/usr/bin/true",
        &[
            "two words",
            "$(touch /tmp/should-not-exist)",
            "semi;colon",
            "line\nbreak",
        ],
    )
    .expect("absolute executable and opaque args");
    let plan = Broker::prepare(&action).expect("root plan");
    assert_eq!(plan.kind(), BrokerActionKind::RunAsRoot);
    assert_eq!(
        plan.effect(),
        &BrokerEffect::PrivilegedCommand {
            program: "/usr/bin/true".to_owned(),
            args: vec![
                "two words".to_owned(),
                "$(touch /tmp/should-not-exist)".to_owned(),
                "semi;colon".to_owned(),
                "line\nbreak".to_owned(),
            ],
        }
    );
    assert!(plan.requires_root());
    let display = plan.command_display().expect("full command display");
    assert!(display.starts_with("'/usr/bin/true' 'two words'"));
    assert!(display.contains("'$(touch /tmp/should-not-exist)'"));
    assert!(!display.contains("/bin/sh"));
    assert_eq!(
        plan.effect().args(),
        Some(
            &[
                "two words".to_owned(),
                "$(touch /tmp/should-not-exist)".to_owned(),
                "semi;colon".to_owned(),
                "line\nbreak".to_owned(),
            ][..]
        )
    );

    let root = temp_dir("atlas-broker-root-");
    let relative = "usr/bin/true";
    let missing = root.path().join("missing-program");
    let directory = root.path().join("directory-program");
    fs::create_dir(&directory).expect("directory fixture");
    let not_executable = root.path().join("not-executable");
    fs::write(&not_executable, b"#!/bin/sh\n").expect("script fixture");
    fs::set_permissions(&not_executable, fs::Permissions::from_mode(0o644))
        .expect("non-executable mode");
    let executable = root.path().join("executable");
    fs::write(&executable, b"#!/bin/sh\nexit 0\n").expect("exec fixture");
    fs::set_permissions(&executable, fs::Permissions::from_mode(0o755)).expect("executable mode");

    for program in [
        "",
        "true",
        relative,
        "relative/path",
        "/usr/bin/../bin/true",
        "/usr/./bin/true",
        missing.to_str().expect("utf8 missing"),
        directory.to_str().expect("utf8 directory"),
        not_executable.to_str().expect("utf8 nonexec"),
        "/usr/bin/true\u{0}",
    ] {
        assert!(
            BrokerAction::run_as_root(program, &[]).is_err(),
            "invalid root program must be rejected: {program:?}"
        );
    }

    for args in [
        vec!["nul\u{0}byte".to_owned()],
        vec!["a".repeat(4097)],
        vec!["arg".to_owned(); 129],
    ] {
        let arg_refs = args.iter().map(String::as_str).collect::<Vec<_>>();
        assert!(
            BrokerAction::run_as_root(executable.to_str().expect("utf8 exec"), &arg_refs).is_err(),
            "invalid root arguments must be rejected: {args:?}"
        );
    }

    let ok = BrokerAction::run_as_root(executable.to_str().expect("utf8 exec"), &[])
        .expect("executable temp fixture accepted");
    assert_eq!(
        Broker::prepare(&ok).expect("prepared").effect().program(),
        Some(executable.to_str().expect("utf8 exec"))
    );

    assert!(matches!(
        BrokerAction::from_str(r#"{"action":"run_as_root","program":"sh","args":["-c","id"]}"#),
        Err(BrokerError::InvalidRootCommand { .. })
    ));
}
