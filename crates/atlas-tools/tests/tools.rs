use std::fs;
use std::path::PathBuf;

use atlas_tools::{ToolExecutor, ToolRequest};

#[test]
fn exposes_and_executes_the_phase_four_tool_surface() {
    assert_eq!(
        ToolRequest::names(),
        ["shell", "read", "write", "edit", "search", "system_info"]
    );

    let root = tempfile::tempdir().expect("workspace");
    let tools = ToolExecutor::new(root.path()).expect("tool executor");

    let write = tools
        .execute(ToolRequest::Write {
            path: PathBuf::from("notes/entry.txt"),
            content: "alpha needle omega\nsecond line\n".to_owned(),
        })
        .expect("write tool");
    assert!(write.text.contains("wrote"));
    assert_eq!(
        fs::read_to_string(root.path().join("notes/entry.txt")).expect("written file"),
        "alpha needle omega\nsecond line\n"
    );

    let read = tools
        .execute(ToolRequest::Read {
            path: PathBuf::from("notes/entry.txt"),
        })
        .expect("read tool");
    assert_eq!(read.text, "alpha needle omega\nsecond line\n");

    let edit = tools
        .execute(ToolRequest::Edit {
            path: PathBuf::from("notes/entry.txt"),
            old: "needle".to_owned(),
            new: "signal".to_owned(),
        })
        .expect("edit tool");
    assert!(edit.text.contains("edited"));
    assert_eq!(
        fs::read_to_string(root.path().join("notes/entry.txt")).expect("edited file"),
        "alpha signal omega\nsecond line\n"
    );

    let search = tools
        .execute(ToolRequest::Search {
            path: PathBuf::from("notes"),
            query: "signal".to_owned(),
        })
        .expect("search tool");
    assert!(search.text.contains("entry.txt:1:alpha signal omega"));

    let shell = tools
        .execute(ToolRequest::Shell {
            command: "printf shell-contained".to_owned(),
        })
        .expect("shell tool");
    assert!(shell.text.contains("shell-contained"));
    assert!(shell.contained, "shell runs only in verified containment");

    let info = tools
        .execute(ToolRequest::SystemInfo)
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
    let file = root.path().join("repeat.txt");
    fs::write(&file, "same then same").expect("fixture");

    for old in ["missing", "same"] {
        let error = tools
            .execute(ToolRequest::Edit {
                path: PathBuf::from("repeat.txt"),
                old: old.to_owned(),
                new: "replacement".to_owned(),
            })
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
            tools.execute(request).is_err(),
            "path escape must be rejected"
        );
    }
    assert_eq!(
        fs::read_to_string(sibling).expect("sibling intact"),
        "host secret"
    );
    assert!(!root.path().join("escaped").exists());
}
