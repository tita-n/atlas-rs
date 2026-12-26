use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Output};

use atlas_core::config::Config;
use atlas_core::paths::{AtlasPaths, XdgEnv};
use atlas_daemon::Daemon;
use atlas_memory::{Database, MessageRole, DEFAULT_PERSONALITY};
use rusqlite::Connection;
use std::time::Duration;

fn temp_paths(root: &Path) -> AtlasPaths {
    AtlasPaths::resolve(&XdgEnv {
        home: Some(root.join("home")),
        xdg_config_home: Some(root.join("config")),
        xdg_data_home: Some(root.join("data")),
        xdg_cache_home: Some(root.join("cache")),
        xdg_state_home: Some(root.join("state")),
        xdg_runtime_dir: Some(root.join("runtime")),
    })
    .expect("paths")
}

fn run_atlas(root: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_atlas"))
        .args(args)
        .env("HOME", root.join("home"))
        .env("XDG_CONFIG_HOME", root.join("config"))
        .env("XDG_DATA_HOME", root.join("data"))
        .env("XDG_CACHE_HOME", root.join("cache"))
        .env("XDG_STATE_HOME", root.join("state"))
        .env("XDG_RUNTIME_DIR", root.join("runtime"))
        .output()
        .expect("run atlas binary")
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

async fn start_daemon(
    root: &Path,
) -> (
    tokio::task::JoinHandle<Result<(), atlas_daemon::DaemonError>>,
    atlas_core::paths::AtlasPaths,
) {
    let paths = temp_paths(root);
    paths.ensure_private_dirs().expect("private dirs");
    let daemon = Daemon::bind(&paths, Config::default()).expect("bind daemon");
    let handle = tokio::spawn(daemon.serve());
    (handle, paths)
}

async fn await_daemon(handle: tokio::task::JoinHandle<Result<(), atlas_daemon::DaemonError>>) {
    let result = tokio::time::timeout(Duration::from_secs(5), handle)
        .await
        .expect("daemon should stop promptly")
        .expect("daemon task should not panic");
    result.expect("daemon should serve without error");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn memory_cli_lists_edits_deletes_and_imports() {
    let root = tempfile::tempdir().expect("tempdir");
    let paths = temp_paths(root.path());
    paths.ensure_private_dirs().expect("private dirs");
    {
        let db = Database::open(&paths.database_file()).expect("database");
        let user = db
            .append_message(
                MessageRole::User,
                "Never say X, my name is Sam and I use Neovim.",
                None,
            )
            .expect("user message");
        db.store_fact("identity", "User is called Sam", "my name is Sam", user.id)
            .expect("fact");
        db.store_correction("assistant said X", "Never say X", "Never say X", user.id)
            .expect("correction");
    }
    let (daemon, _paths) = start_daemon(root.path()).await;

    let list = run_atlas(root.path(), &["memory", "list"]);
    assert!(list.status.success(), "list stderr: {}", stderr(&list));
    let text = stdout(&list);
    assert!(text.contains("facts: 1"), "stdout: {text}");
    assert!(text.contains("fact #1 [identity]: User is called Sam"));
    assert!(text.contains("corrections: 1"), "stdout: {text}");
    assert!(text.contains("correction #1: Never say X"));

    let edit = run_atlas(
        root.path(),
        &[
            "memory",
            "edit-fact",
            "1",
            "--key",
            "identity",
            "--value",
            "User is called Sam Rivera",
        ],
    );
    assert!(edit.status.success(), "edit stderr: {}", stderr(&edit));
    assert!(stdout(&edit).contains("fact #1 [identity]: User is called Sam Rivera"));
    let list = run_atlas(root.path(), &["memory", "list"]);
    assert!(stdout(&list).contains("User is called Sam Rivera"));

    let edit_correction = run_atlas(
        root.path(),
        &[
            "memory",
            "edit-correction",
            "1",
            "--correction",
            "Never write X",
        ],
    );
    assert!(
        edit_correction.status.success(),
        "edit correction stderr: {}",
        stderr(&edit_correction)
    );
    assert!(stdout(&edit_correction).contains("correction #1: Never write X"));

    let delete_correction = run_atlas(root.path(), &["memory", "delete-correction", "1"]);
    assert!(
        delete_correction.status.success(),
        "delete correction stderr: {}",
        stderr(&delete_correction)
    );
    assert_eq!(stdout(&delete_correction).trim(), "correction #1 deleted");

    let legacy_path = root.path().join("old-atlas.db");
    let legacy = Connection::open(&legacy_path).expect("legacy db");
    legacy
        .execute_batch(
            "CREATE TABLE messages (id INTEGER PRIMARY KEY, role TEXT, content TEXT);
             CREATE TABLE memory_facts (
                 id INTEGER PRIMARY KEY, content TEXT, category TEXT,
                 source_message_id INTEGER
             );
             INSERT INTO messages (id, role, content)
                 VALUES (1, 'user', 'I live in Berlin.');
             INSERT INTO memory_facts (id, content, category, source_message_id)
                 VALUES (1, 'User lives in Berlin', 'location', 1);",
        )
        .expect("legacy rows");
    drop(legacy);

    let import = run_atlas(
        root.path(),
        &[
            "memory",
            "import",
            legacy_path.to_str().expect("legacy path"),
        ],
    );
    assert!(
        import.status.success(),
        "import stderr: {}",
        stderr(&import)
    );
    assert_eq!(
        stdout(&import).trim(),
        "imported messages=1 facts=1 corrections=0 skipped=0"
    );

    let list = run_atlas(root.path(), &["memory", "list"]);
    let text = stdout(&list);
    assert!(text.contains("facts: 2"), "stdout: {text}");
    assert!(text.contains("fact #2 [location]: User lives in Berlin"));
    assert!(text.contains("corrections: 0"), "stdout: {text}");

    let delete_fact = run_atlas(root.path(), &["memory", "delete-fact", "1"]);
    assert!(
        delete_fact.status.success(),
        "delete stderr: {}",
        stderr(&delete_fact)
    );
    assert_eq!(stdout(&delete_fact).trim(), "fact #1 deleted");
    let list = run_atlas(root.path(), &["memory", "list"]);
    let text = stdout(&list);
    assert!(
        !text.contains("User is called Sam Rivera"),
        "stdout: {text}"
    );
    assert!(text.contains("facts: 1"), "stdout: {text}");

    let missing = run_atlas(root.path(), &["memory", "delete-fact", "999"]);
    assert!(!missing.status.success());
    assert!(stderr(&missing).contains("fact #999 not found"));

    let stop = run_atlas(root.path(), &["daemon", "stop"]);
    assert!(stop.status.success(), "stop stderr: {}", stderr(&stop));
    await_daemon(daemon).await;
}

#[test]
fn personality_cli_creates_private_default_and_shows_edits() {
    let root = tempfile::tempdir().expect("tempdir");
    let paths = temp_paths(root.path());

    let path_output = run_atlas(root.path(), &["personality", "path"]);
    assert!(
        path_output.status.success(),
        "path stderr: {}",
        stderr(&path_output)
    );
    let path = std::path::PathBuf::from(stdout(&path_output).trim());
    assert_eq!(path, paths.personality_file());
    let mode = std::fs::metadata(&path)
        .expect("metadata")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600);

    let show = run_atlas(root.path(), &["personality", "show"]);
    assert!(show.status.success(), "show stderr: {}", stderr(&show));
    assert_eq!(stdout(&show).trim(), DEFAULT_PERSONALITY.trim());

    std::fs::write(&path, "Be a calm, direct engineer.\n").expect("edit personality");
    let show = run_atlas(root.path(), &["personality", "show"]);
    assert!(show.status.success(), "show stderr: {}", stderr(&show));
    assert_eq!(stdout(&show).trim(), "Be a calm, direct engineer.");
}
