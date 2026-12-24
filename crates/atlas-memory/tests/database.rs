use std::fs;
use std::os::unix::fs::PermissionsExt;

use atlas_core::paths::{ensure_private_file, AtlasPaths, XdgEnv};
use atlas_memory::{Database, MemoryError, REQUIRED_TABLES, SCHEMA_VERSION};
use rusqlite::Connection;

fn temp_paths(root: &std::path::Path) -> AtlasPaths {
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

#[test]
fn opens_private_database_and_applies_initial_migration() {
    let root = tempfile::tempdir().expect("tempdir");
    let paths = temp_paths(root.path());
    paths.ensure_private_dirs().expect("private dirs");
    let db_path = paths.database_file();

    let db = Database::open(&db_path).expect("database opens");
    assert_eq!(db.schema_version().expect("version"), SCHEMA_VERSION);
    assert_eq!(SCHEMA_VERSION, 2);

    let mode = fs::metadata(&db_path)
        .expect("database metadata")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600, "database file must be 0600");
    drop(db);

    let conn = Connection::open(&db_path).expect("raw read connection");
    let mut stmt = conn
        .prepare("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")
        .expect("prepare tables");
    let tables: Vec<String> = stmt
        .query_map([], |row| row.get(0))
        .expect("query tables")
        .collect::<Result<_, _>>()
        .expect("table names");
    for required in REQUIRED_TABLES {
        assert!(
            tables.contains(&required.to_string()),
            "missing table {required}"
        );
    }
    let version: u32 = conn
        .query_row("PRAGMA user_version", [], |row| row.get(0))
        .expect("user_version");
    assert_eq!(version, SCHEMA_VERSION);
}

#[test]
fn migrations_are_idempotent_and_preserve_data() {
    let root = tempfile::tempdir().expect("tempdir");
    let db_path = root.path().join("atlas.db");

    {
        let db = Database::open(&db_path).expect("first open");
        assert_eq!(db.schema_version().expect("version"), SCHEMA_VERSION);
    }

    let conn = Connection::open(&db_path).expect("raw connection");
    conn.execute(
        "INSERT INTO messages (role, content) VALUES ('user', 'remember this')",
        [],
    )
    .expect("insert message");
    drop(conn);

    let db = Database::open(&db_path).expect("second open");
    assert_eq!(db.schema_version().expect("version"), SCHEMA_VERSION);
    drop(db);

    let conn = Connection::open(&db_path).expect("raw connection");
    let count: i64 = conn
        .query_row("SELECT COUNT(*) FROM messages", [], |row| row.get(0))
        .expect("count");
    assert_eq!(count, 1);
    let version: u32 = conn
        .query_row("PRAGMA user_version", [], |row| row.get(0))
        .expect("user_version");
    assert_eq!(version, SCHEMA_VERSION);
}

#[test]
fn refuses_future_schema_versions() {
    let root = tempfile::tempdir().expect("tempdir");
    let db_path = root.path().join("future.db");
    ensure_private_file(&db_path).expect("private db file");
    let conn = Connection::open(&db_path).expect("raw connection");
    conn.pragma_update(None, "user_version", 999)
        .expect("set future version");
    drop(conn);

    let error = Database::open(&db_path).expect_err("future schema must fail");
    assert!(matches!(
        error,
        MemoryError::SchemaTooNew {
            found: 999,
            supported: SCHEMA_VERSION
        }
    ));
}

#[test]
fn schema_enforces_constraints_and_append_only_audit() {
    let root = tempfile::tempdir().expect("tempdir");
    let db_path = root.path().join("constraints.db");
    let _db = Database::open(&db_path).expect("database opens");

    let conn = Connection::open(&db_path).expect("raw connection");
    conn.execute_batch(
        "PRAGMA foreign_keys = ON;
         INSERT INTO facts (key, value, quote) VALUES ('editor', 'neovim', 'I use neovim');
         INSERT INTO corrections (original, correction, quote) VALUES ('a', 'b', 'no, b');
         INSERT INTO approvals (action, status, decided_at) VALUES ('install pkg', 'approved', 42);
         INSERT INTO grants (scope, action) VALUES ('workspace', 'write');
         INSERT INTO routines (name, schedule, action) VALUES ('brief', 'daily', 'summarize');
         INSERT INTO tasks (title, status) VALUES ('task', 'pending');
         INSERT INTO usage (provider, model, input_tokens, output_tokens, cost_micros)
             VALUES ('mock', 'model', 10, 5, 25);
         INSERT INTO skills (name, content) VALUES ('format', 'content');
         INSERT INTO audit (event_type, actor, payload) VALUES ('start', 'daemon', '{}');",
    )
    .expect("valid inserts");

    let duplicate_active_grant = conn.execute(
        "INSERT INTO grants (scope, action) VALUES ('workspace', 'write')",
        [],
    );
    assert!(
        duplicate_active_grant.is_err(),
        "duplicate active grants must be rejected"
    );

    let invalid_role = conn.execute(
        "INSERT INTO messages (role, content) VALUES ('invalid', 'x')",
        [],
    );
    assert!(invalid_role.is_err(), "invalid message role must fail");

    let missing_source = conn.execute(
        "INSERT INTO facts (key, value, quote, source_message_id) VALUES ('k', 'v', 'q', 999)",
        [],
    );
    assert!(missing_source.is_err(), "foreign key must be enforced");

    let update_audit = conn.execute("UPDATE audit SET payload = 'changed' WHERE id = 1", []);
    assert!(update_audit.is_err(), "audit updates must be rejected");
    let delete_audit = conn.execute("DELETE FROM audit WHERE id = 1", []);
    assert!(delete_audit.is_err(), "audit deletes must be rejected");
    let audit_count: i64 = conn
        .query_row("SELECT COUNT(*) FROM audit", [], |row| row.get(0))
        .expect("audit count");
    assert_eq!(audit_count, 1);
}

#[test]
fn typed_audit_records_real_approval_route_outcome_and_supports_dry_run() {
    use atlas_memory::{AuditEvent, AuditMode};

    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("atlas.db");
    let db = Database::open(&path).expect("database");

    let event = AuditEvent::approval(
        "dangerous_action",
        "run privileged package install",
        "typed_password_fallback",
        "approved",
    )
    .expect("valid approval event");
    assert!(db
        .append_audit(&event, AuditMode::Record)
        .expect("append audit event"));
    assert!(!db
        .append_audit(&event, AuditMode::DryRun)
        .expect("dry-run audit event"));

    let rows = db.audit_events().expect("audit rows");
    assert_eq!(rows.len(), 1, "dry-run must not mutate the audit log");
    assert_eq!(rows[0].event_type, "dangerous_action");
    assert_eq!(rows[0].actor, "atlas-guard");
    let payload: serde_json::Value =
        serde_json::from_str(&rows[0].payload).expect("audit payload JSON");
    assert_eq!(payload["action"], "run privileged package install");
    assert_eq!(payload["approval_route"], "typed_password_fallback");
    assert_eq!(payload["outcome"], "approved");

    let voice_denial = AuditEvent::approval(
        "dangerous_action",
        "wipe target disk",
        "safe_word_with_verified_voice",
        "denied:voice_not_verified",
    )
    .expect("denial event");
    db.append_audit(&voice_denial, AuditMode::Record)
        .expect("append denial");
    let rows = db.audit_events().expect("audit rows");
    assert_eq!(rows.len(), 2);
    let payload: serde_json::Value = serde_json::from_str(&rows[1].payload).expect("denial JSON");
    assert_eq!(payload["approval_route"], "safe_word_with_verified_voice");
    assert_eq!(payload["outcome"], "denied:voice_not_verified");

    let raw = Connection::open(&path).expect("raw audit connection");
    let update = raw.execute("UPDATE audit SET payload = '{}' WHERE id = 1", []);
    assert!(update.is_err(), "recorded audit rows remain append-only");
}
