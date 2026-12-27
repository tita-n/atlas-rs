use std::fs;
use std::path::{Path, PathBuf};

fn production_sources(root: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    let crates = root.join("crates");
    for entry in fs::read_dir(&crates).expect("crates directory") {
        let entry = entry.expect("crate entry");
        let src = entry.path().join("src");
        if src.is_dir() {
            collect_rs(&src, &mut files);
        }
    }
    files
}

fn collect_rs(dir: &Path, files: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).expect("source directory") {
        let entry = entry.expect("source entry");
        let path = entry.path();
        if path.is_dir() {
            collect_rs(&path, files);
        } else if path.extension().and_then(|value| value.to_str()) == Some("rs") {
            files.push(path);
        }
    }
}

#[test]
fn no_tool_execution_path_bypasses_the_guard() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let root = manifest_dir.join("../..");
    let lib = fs::read_to_string(manifest_dir.join("src/lib.rs")).expect("tools lib");
    let guard = fs::read_to_string(manifest_dir.join("src/guard.rs")).expect("guard source");

    // The raw executor is private and has exactly one call site: inside the
    // public guarded `execute` method.
    assert!(
        lib.contains("fn execute_raw("),
        "raw executor must exist as a private function"
    );
    assert!(
        !lib.contains("pub fn execute_raw("),
        "raw executor must never be public"
    );
    assert_eq!(
        lib.matches("execute_raw(").count(),
        2,
        "raw executor must have exactly one definition and one guarded call site"
    );
    assert!(
        lib.contains("guard: &mut ToolGuard"),
        "public execute must require a mutable ToolGuard"
    );
    assert!(
        lib.contains("guard.check(&request)"),
        "execute must call guard.check before raw execution"
    );
    assert!(
        lib.contains("guard.record(&decision, &result)"),
        "execute must record the guard/audit decision"
    );

    // Every public ToolExecutor method that can execute something must be the
    // guarded `execute`; adding an unguarded public alias fails this test.
    let executor_block = lib
        .split("impl ToolExecutor {")
        .nth(1)
        .and_then(|rest| rest.split("\n}\n").next())
        .expect("ToolExecutor impl block");
    let suspicious_public_methods = executor_block
        .lines()
        .filter_map(|line| {
            let trimmed = line.trim_start();
            let rest = trimmed.strip_prefix("pub fn ")?;
            let name = rest.split('(').next()?.trim();
            let lower = name.to_ascii_lowercase();
            if lower.contains("exec") || lower.contains("raw") || lower.contains("run") {
                Some(name.to_owned())
            } else {
                None
            }
        })
        .collect::<Vec<_>>();
    assert_eq!(
        suspicious_public_methods,
        vec!["execute".to_owned()],
        "only the guarded execute method may expose tool execution"
    );

    // The guard itself must use the guard modules rather than a simplified
    // pass-through.
    for required in [
        "hard_floor_verdict",
        "gate_with_taint",
        "OutsideContent::new",
        "DangerousApproval::new",
        "record_guard_tool",
    ] {
        assert!(guard.contains(required), "guard source must use {required}");
    }

    // Across every production source file, the only ToolExecutor execution
    // call site must pass the guard lock; no other file may name the raw
    // executor or call a ToolExecutor `execute` without a guard.
    let mut guarded_calls = 0_usize;
    for file in production_sources(&root) {
        let relative = file.strip_prefix(&root).unwrap_or(&file);
        let source = fs::read_to_string(&file).expect("source file");
        assert!(
            !source.contains("execute_raw(")
                || relative == Path::new("crates/atlas-tools/src/lib.rs"),
            "raw tool execution referenced outside atlas-tools: {}",
            relative.display()
        );
        for (index, line) in source.lines().enumerate() {
            if !line.contains(".tools.execute(") && !line.contains("ToolExecutor::execute(") {
                continue;
            }
            if line.contains("self.tools.execute(request, &mut guard)") {
                guarded_calls += 1;
                continue;
            }
            panic!(
                "possible unguarded tool call in {}:{}: {}",
                relative.display(),
                index + 1,
                line.trim()
            );
        }
    }
    assert_eq!(
        guarded_calls, 1,
        "agent must have exactly one guarded tool execution call site"
    );
}
