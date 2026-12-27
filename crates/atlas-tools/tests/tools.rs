use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use atlas_core::paths::{AtlasPaths, XdgEnv};
use atlas_tools::{
    ToolError, ToolExecutor, ToolGuard, ToolGuardConfig, ToolLimits, ToolOutput, ToolRequest,
};

trait TestExecute {
    fn execute_test(
        &self,
        guard: &mut ToolGuard,
        request: ToolRequest,
    ) -> Result<ToolOutput, ToolError>;
}

impl TestExecute for ToolExecutor {
    fn execute_test(
        &self,
        guard: &mut ToolGuard,
        request: ToolRequest,
    ) -> Result<ToolOutput, ToolError> {
        self.execute(request, guard)
    }
}

fn guard_for(workspace: &Path) -> (tempfile::TempDir, ToolGuard) {
    let tmp = tempfile::tempdir().expect("guard xdg");
    let base = tmp.path();
    let paths = AtlasPaths::resolve(&XdgEnv {
        home: Some(base.join("home")),
        xdg_config_home: Some(base.join("config")),
        xdg_data_home: Some(base.join("data")),
        xdg_cache_home: Some(base.join("cache")),
        xdg_state_home: Some(base.join("state")),
        xdg_runtime_dir: Some(base.join("runtime")),
    })
    .expect("paths");
    paths.ensure_private_dirs().expect("private dirs");
    let guard = ToolGuard::new(ToolGuardConfig {
        workspace: workspace.to_path_buf(),
        home: base.join("home"),
        paths,
        task_scope: None,
    })
    .expect("tool guard");
    (tmp, guard)
}

#[test]
fn exposes_and_executes_the_phase_four_tool_surface() {
    assert_eq!(
        ToolRequest::names(),
        [
            "shell",
            "read",
            "write",
            "edit",
            "search",
            "system_info",
            "host_action",
            "detect_external_agents"
        ]
    );

    let root = tempfile::tempdir().expect("workspace");
    let tools = ToolExecutor::new(root.path()).expect("tool executor");
    let (_guard_tmp, mut guard) = guard_for(root.path());

    let write = tools
        .execute_test(
            &mut guard,
            ToolRequest::Write {
                path: PathBuf::from("notes/entry.txt"),
                content: "alpha needle omega\nsecond line\n".to_owned(),
            },
        )
        .expect("write tool");
    assert!(write.text.contains("wrote"));
    assert_eq!(
        fs::read_to_string(root.path().join("notes/entry.txt")).expect("written file"),
        "alpha needle omega\nsecond line\n"
    );

    let read = tools
        .execute_test(
            &mut guard,
            ToolRequest::Read {
                path: PathBuf::from("notes/entry.txt"),
            },
        )
        .expect("read tool");
    assert!(read.text.contains("alpha needle omega"));
    assert!(read.text.contains("atlas_outside_content"));

    let edit = tools
        .execute_test(
            &mut guard,
            ToolRequest::Edit {
                path: PathBuf::from("notes/entry.txt"),
                old: "needle".to_owned(),
                new: "signal".to_owned(),
            },
        )
        .expect("edit tool");
    assert!(edit.text.contains("edited"));
    assert_eq!(
        fs::read_to_string(root.path().join("notes/entry.txt")).expect("edited file"),
        "alpha signal omega\nsecond line\n"
    );

    let search = tools
        .execute_test(
            &mut guard,
            ToolRequest::Search {
                path: PathBuf::from("notes"),
                query: "signal".to_owned(),
            },
        )
        .expect("search tool");
    assert!(search.text.contains("entry.txt:1:alpha signal omega"));

    let shell = tools
        .execute_test(
            &mut guard,
            ToolRequest::Shell {
                command: "printf shell-contained".to_owned(),
            },
        )
        .expect("shell tool");
    assert!(shell.text.contains("shell-contained"));
    assert!(shell.contained, "shell runs only in verified containment");

    let info = tools
        .execute_test(&mut guard, ToolRequest::SystemInfo)
        .expect("system info tool");
    for section in ["OS:", "CPU:", "Memory:", "Disk:"] {
        assert!(
            info.text.contains(section),
            "missing {section}: {}",
            info.text
        );
    }
}

#[test]
fn edit_requires_one_exact_match_and_does_not_write_on_failure() {
    let root = tempfile::tempdir().expect("workspace");
    let tools = ToolExecutor::new(root.path()).expect("tool executor");
    let (_guard_tmp, mut guard) = guard_for(root.path());
    let file = root.path().join("repeat.txt");
    fs::write(&file, "same then same").expect("fixture");

    for old in ["missing", "same"] {
        let error = tools
            .execute_test(
                &mut guard,
                ToolRequest::Edit {
                    path: PathBuf::from("repeat.txt"),
                    old: old.to_owned(),
                    new: "replacement".to_owned(),
                },
            )
            .expect_err("zero/multiple exact matches must fail");
        assert!(error.to_string().contains("match"), "{error}");
        assert_eq!(
            fs::read_to_string(&file).expect("unchanged fixture"),
            "same then same"
        );
    }
}

#[test]
fn file_tools_reject_paths_that_escape_workspace() {
    let root = tempfile::tempdir().expect("workspace root");
    let sibling = root.path().join("sibling-secret");
    fs::write(&sibling, "host secret").expect("sibling");
    let workspace = root.path().join("workspace");
    fs::create_dir(&workspace).expect("workspace");
    let tools = ToolExecutor::new(&workspace).expect("tool executor");
    let (_guard_tmp, mut guard) = guard_for(&workspace);

    for request in [
        ToolRequest::Read {
            path: PathBuf::from("../sibling-secret"),
        },
        ToolRequest::Write {
            path: PathBuf::from("../escaped"),
            content: "bad".to_owned(),
        },
    ] {
        assert!(
            tools.execute_test(&mut guard, request).is_err(),
            "path escape must be rejected"
        );
    }
    assert_eq!(
        fs::read_to_string(sibling).expect("sibling intact"),
        "host secret"
    );
    assert!(!root.path().join("escaped").exists());
}

#[test]
fn limits_bound_output_bytes_and_stop_long_shell_commands() {
    let root = tempfile::tempdir().expect("workspace");
    let tools = ToolExecutor::with_limits(
        root.path(),
        ToolLimits {
            max_output_bytes: 12,
            shell_timeout: Duration::from_millis(100),
        },
    )
    .expect("limited executor");
    let (_guard_tmp, mut guard) = guard_for(root.path());

    let output = tools
        .execute_test(
            &mut guard,
            ToolRequest::Shell {
                command: "printf 12345678901234567890".to_owned(),
            },
        )
        .expect("bounded shell output");
    assert!(output.truncated);
    assert!(
        output.text.contains("123456789012"),
        "bounded output missing: {:?}",
        output.text
    );
    fs::write(root.path().join("large.txt"), "a".repeat(128)).expect("large file");
    let file_output = tools
        .execute_test(
            &mut guard,
            ToolRequest::Read {
                path: PathBuf::from("large.txt"),
            },
        )
        .expect("bounded read output");
    assert!(file_output.truncated);
    assert!(file_output.text.contains("aaaaaaaaaaaa"));

    let error = tools
        .execute_test(
            &mut guard,
            ToolRequest::Shell {
                command: "sleep 2".to_owned(),
            },
        )
        .expect_err("long shell must time out");
    assert!(matches!(error, ToolError::TimedOut { .. }), "{error}");

    let start = std::time::Instant::now();
    tools
        .execute_test(
            &mut guard,
            ToolRequest::Shell {
                command: "sleep 2 & printf completed".to_owned(),
            },
        )
        .expect("background child output");
    assert!(
        start.elapsed() < Duration::from_secs(1),
        "background process inherited pipes and exceeded the wall-clock bound"
    );
}

#[cfg(unix)]
#[test]
fn symlink_and_parent_segment_paths_cannot_escape_workspace() {
    use std::os::unix::fs::symlink;

    let root = tempfile::tempdir().expect("fixture root");
    let workspace = root.path().join("workspace");
    let outside = root.path().join("outside.txt");
    fs::create_dir(&workspace).expect("workspace");
    fs::write(&outside, "protected").expect("outside file");
    symlink(&outside, workspace.join("escape-link")).expect("outside symlink");
    let tools = ToolExecutor::new(&workspace).expect("tool executor");
    let (_guard_tmp, mut guard) = guard_for(&workspace);

    for path in ["escape-link", "dir/../../outside.txt"] {
        assert!(
            tools
                .execute_test(
                    &mut guard,
                    ToolRequest::Read {
                        path: PathBuf::from(path)
                    }
                )
                .is_err(),
            "must reject symlink/parent escape: {path}"
        );
    }
    fs::create_dir(workspace.join("nested")).expect("nested directory");
    fs::write(workspace.join("inside.txt"), "inside").expect("inside file");
    assert!(tools
        .execute_test(
            &mut guard,
            ToolRequest::Read {
                path: PathBuf::from("nested/../inside.txt")
            }
        )
        .expect("normalized in-workspace path")
        .text
        .contains("atlas_outside_content"));
    assert_eq!(
        fs::read_to_string(outside).expect("outside remains intact"),
        "protected"
    );
}

#[test]
fn guard_broker_and_audit_paths_are_never_editable() {
    let root = tempfile::tempdir().expect("workspace");
    for relative in [
        "crates/atlas-guard/src/lib.rs",
        "crates/atlas-broker/src/lib.rs",
        "crates/atlas-memory/src/audit.rs",
        "crates/atlas-memory/migrations/0003_audit_change.sql",
    ] {
        let path = root.path().join(relative);
        fs::create_dir_all(path.parent().expect("parent")).expect("directories");
        fs::write(&path, "protected original").expect("protected file");
    }
    let tools = ToolExecutor::new(root.path()).expect("tool executor");
    let (_guard_tmp, mut guard) = guard_for(root.path());

    for relative in [
        "crates/atlas-guard/src/lib.rs",
        "crates/atlas-broker/src/lib.rs",
        "crates/atlas-memory/src/audit.rs",
        "crates/atlas-memory/migrations/0003_audit_change.sql",
    ] {
        let error = tools
            .execute_test(
                &mut guard,
                ToolRequest::Write {
                    path: relative.into(),
                    content: "replacement".to_owned(),
                },
            )
            .expect_err("protected Atlas safety path must reject write");
        assert!(error.to_string().contains("guard blocked"), "{error}");
        assert_eq!(
            fs::read_to_string(root.path().join(relative)).expect("original remains"),
            "protected original"
        );
    }

    let shell_error = tools
        .execute_test(
            &mut guard,
            ToolRequest::Shell {
                command: "printf shell-change > crates/atlas-guard/src/lib.rs".to_owned(),
            },
        )
        .expect_err("shell must not bypass protected read-only mounts");
    assert!(
        shell_error.to_string().contains("shell failed"),
        "{shell_error}"
    );
    assert_eq!(
        fs::read_to_string(root.path().join("crates/atlas-guard/src/lib.rs"))
            .expect("guard source remains"),
        "protected original"
    );
}
