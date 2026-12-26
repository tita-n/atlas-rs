//! SQLite storage and migrations owned by the Atlas daemon.

use std::path::Path;

use atlas_core::paths::{ensure_private_file, PathError};
use rusqlite::{params, Connection, OptionalExtension, Row};

mod memory;
pub use memory::{
    build_memory_system_prompt, derive_trigger_terms, detect_tone, fact_quote_supported_by,
    load_or_create_personality, parse_correction_extraction, parse_fact_extraction,
    save_personality, Correction, CorrectionCandidate, CorrectionExtractor, Fact, FactCandidate,
    FactExtractor, ImportReport, MessageRole, StoredMessage, Tone, DEFAULT_PERSONALITY,
};

pub const SCHEMA_VERSION: u32 = 3;

pub const REQUIRED_TABLES: [&str; 10] = [
    "messages",
    "facts",
    "corrections",
    "audit",
    "approvals",
    "grants",
    "routines",
    "tasks",
    "usage",
    "skills",
];

struct Migration {
    version: u32,
    sql: &'static str,
}

const MIGRATIONS: &[Migration] = &[
    Migration {
        version: 1,
        sql: include_str!("../migrations/0001_initial.sql"),
    },
    Migration {
        version: 2,
        sql: include_str!("../migrations/0002_broker_consumption.sql"),
    },
    Migration {
        version: 3,
        sql: include_str!("../migrations/0003_memory_personality.sql"),
    },
];

#[derive(Debug)]
pub struct Database {
    conn: Connection,
}

impl Database {
    pub fn open(path: &Path) -> Result<Self, MemoryError> {
        ensure_private_file(path)?;
        let mut conn = Connection::open(path)?;
        conn.execute_batch(
            "PRAGMA foreign_keys = ON;
             PRAGMA synchronous = FULL;",
        )?;
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        migrate(&mut conn)?;
        ensure_private_file(path)?;
        Ok(Self { conn })
    }

    pub fn schema_version(&self) -> Result<u32, MemoryError> {
        let version = self
            .conn
            .query_row("PRAGMA user_version", [], |row| row.get::<_, u32>(0))?;
        Ok(version)
    }

    /// Appends a typed audit event. Dry-run returns `false` and performs no
    /// database write; recorded events are protected by schema triggers.
    pub fn append_audit(&self, event: &AuditEvent, mode: AuditMode) -> Result<bool, MemoryError> {
        self.append_audit_as("atlas-guard", event, mode)
    }

    /// Appends an event under a fixed, validated subsystem actor.
    pub fn append_audit_as(
        &self,
        actor: &str,
        event: &AuditEvent,
        mode: AuditMode,
    ) -> Result<bool, MemoryError> {
        if mode == AuditMode::DryRun {
            return Ok(false);
        }
        if actor.trim().is_empty() || actor.chars().any(char::is_control) {
            return Err(MemoryError::InvalidAuditEvent);
        }
        let payload =
            serde_json::to_string(&event.payload).map_err(|_| MemoryError::InvalidAuditEvent)?;
        self.conn.execute(
            "INSERT INTO audit (event_type, actor, payload) VALUES (?1, ?2, ?3)",
            params![event.event_type, actor, payload],
        )?;
        Ok(true)
    }

    /// Reads audit rows in insertion order for display and verification.
    pub fn audit_events(&self) -> Result<Vec<AuditRow>, MemoryError> {
        let mut statement = self.conn.prepare(
            "SELECT id, event_type, actor, payload, created_at FROM audit ORDER BY id ASC",
        )?;
        let rows = statement.query_map([], |row| {
            Ok(AuditRow {
                id: row.get(0)?,
                event_type: row.get(1)?,
                actor: row.get(2)?,
                payload: row.get(3)?,
                created_at: row.get(4)?,
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(MemoryError::from)
    }

    /// Creates an active grant if one does not already exist and returns the
    /// active grant for `(scope, action)`. The partial unique index on active
    /// grants makes this safe against duplicate active records.
    pub fn grant_once(&self, scope: &str, action: &str) -> Result<GrantRow, MemoryError> {
        self.conn.execute(
            "INSERT OR IGNORE INTO grants (scope, action) VALUES (?1, ?2)",
            params![scope, action],
        )?;
        self.conn
            .query_row(
                "SELECT id, scope, action, granted_at, revoked_at, revoked_reason
                 FROM grants
                 WHERE scope = ?1 AND action = ?2 AND revoked_at IS NULL
                 ORDER BY id DESC LIMIT 1",
                params![scope, action],
                grant_from_row,
            )
            .map_err(MemoryError::from)
    }

    pub fn active_grant(&self, scope: &str, action: &str) -> Result<Option<GrantRow>, MemoryError> {
        self.conn
            .query_row(
                "SELECT id, scope, action, granted_at, revoked_at, revoked_reason
                 FROM grants
                 WHERE scope = ?1 AND action = ?2 AND revoked_at IS NULL
                 ORDER BY id DESC LIMIT 1",
                params![scope, action],
                grant_from_row,
            )
            .optional()
            .map_err(MemoryError::from)
    }

    pub fn grant_by_id(&self, id: i64) -> Result<Option<GrantRow>, MemoryError> {
        self.conn
            .query_row(
                "SELECT id, scope, action, granted_at, revoked_at, revoked_reason
                 FROM grants WHERE id = ?1",
                params![id],
                grant_from_row,
            )
            .optional()
            .map_err(MemoryError::from)
    }

    pub fn list_grants(&self, scope: Option<&str>) -> Result<Vec<GrantRow>, MemoryError> {
        let mut rows = Vec::new();
        if let Some(scope) = scope {
            let mut statement = self.conn.prepare(
                "SELECT id, scope, action, granted_at, revoked_at, revoked_reason
                 FROM grants WHERE scope = ?1 ORDER BY id ASC",
            )?;
            let mapped = statement.query_map(params![scope], grant_from_row)?;
            for row in mapped {
                rows.push(row?);
            }
        } else {
            let mut statement = self.conn.prepare(
                "SELECT id, scope, action, granted_at, revoked_at, revoked_reason
                 FROM grants ORDER BY id ASC",
            )?;
            let mapped = statement.query_map([], grant_from_row)?;
            for row in mapped {
                rows.push(row?);
            }
        }
        Ok(rows)
    }

    pub fn revoke_grant(&self, id: i64, reason: &str) -> Result<Option<GrantRow>, MemoryError> {
        let updated = self.conn.execute(
            "UPDATE grants
             SET revoked_at = CAST(strftime('%s', 'now') AS INTEGER),
                 revoked_reason = ?2
             WHERE id = ?1 AND revoked_at IS NULL",
            params![id, reason],
        )?;
        if updated == 0 {
            return Ok(None);
        }
        self.grant_by_id(id)
    }

    pub fn create_approval(&self, action: &str, note: &str) -> Result<ApprovalRow, MemoryError> {
        self.conn.execute(
            "INSERT INTO approvals (action, status, note) VALUES (?1, 'pending', ?2)",
            params![action, note],
        )?;
        let id = self.conn.last_insert_rowid();
        self.approval_by_id(id)?
            .ok_or_else(|| MemoryError::MissingApproval { id })
    }

    pub fn approval_by_id(&self, id: i64) -> Result<Option<ApprovalRow>, MemoryError> {
        self.conn
            .query_row(
                "SELECT id, action, status, requested_at, decided_at, note, consumed_at
                 FROM approvals WHERE id = ?1",
                params![id],
                approval_from_row,
            )
            .optional()
            .map_err(MemoryError::from)
    }

    /// Moves a pending approval to `approved` or `denied`.
    pub fn decide_approval(
        &self,
        id: i64,
        status: &str,
    ) -> Result<Option<ApprovalRow>, MemoryError> {
        let updated = self.conn.execute(
            "UPDATE approvals
             SET status = ?2,
                 decided_at = CAST(strftime('%s', 'now') AS INTEGER)
             WHERE id = ?1 AND status = 'pending'",
            params![id, status],
        )?;
        if updated == 0 {
            return Ok(None);
        }
        self.approval_by_id(id)
    }

    /// Atomically consumes one unconsumed approved row for `action`, marking
    /// `consumed_at` so the approval can never authorize a second use.
    pub fn consume_approved_action(
        &mut self,
        action: &str,
    ) -> Result<Option<ApprovalRow>, MemoryError> {
        let tx = self.conn.transaction()?;
        let row: Option<ApprovalRow> = tx
            .query_row(
                "SELECT id, action, status, requested_at, decided_at, note, consumed_at
                 FROM approvals
                 WHERE action = ?1 AND status = 'approved' AND consumed_at IS NULL
                 ORDER BY id ASC LIMIT 1",
                params![action],
                approval_from_row,
            )
            .optional()?;
        let Some(mut row) = row else {
            tx.commit()?;
            return Ok(None);
        };
        tx.execute(
            "UPDATE approvals
             SET consumed_at = CAST(strftime('%s', 'now') AS INTEGER)
             WHERE id = ?1 AND consumed_at IS NULL",
            params![row.id],
        )?;
        let consumed_at: Option<i64> = tx.query_row(
            "SELECT consumed_at FROM approvals WHERE id = ?1",
            params![row.id],
            |query_row| query_row.get(0),
        )?;
        row.consumed_at = consumed_at;
        tx.commit()?;
        Ok(Some(row))
    }
}

/// Whether an audit event is persisted or merely evaluated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditMode {
    Record,
    DryRun,
}

/// Validated approval event with the actual route and outcome.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditEvent {
    event_type: String,
    payload: serde_json::Value,
}

impl AuditEvent {
    pub fn approval(
        event_type: &str,
        action: &str,
        approval_route: &str,
        outcome: &str,
    ) -> Result<Self, MemoryError> {
        for value in [event_type, action, approval_route, outcome] {
            if value.trim().is_empty() || value.chars().any(char::is_control) {
                return Err(MemoryError::InvalidAuditEvent);
            }
        }
        Ok(Self {
            event_type: event_type.to_owned(),
            payload: serde_json::json!({
                "action": action,
                "approval_route": approval_route,
                "outcome": outcome,
            }),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditRow {
    pub id: i64,
    pub event_type: String,
    pub actor: String,
    pub payload: String,
    pub created_at: i64,
}

fn grant_from_row(row: &Row<'_>) -> rusqlite::Result<GrantRow> {
    Ok(GrantRow {
        id: row.get(0)?,
        scope: row.get(1)?,
        action: row.get(2)?,
        granted_at: row.get(3)?,
        revoked_at: row.get(4)?,
        revoked_reason: row.get(5)?,
    })
}

fn approval_from_row(row: &Row<'_>) -> rusqlite::Result<ApprovalRow> {
    Ok(ApprovalRow {
        id: row.get(0)?,
        action: row.get(1)?,
        status: row.get(2)?,
        requested_at: row.get(3)?,
        decided_at: row.get(4)?,
        note: row.get(5)?,
        consumed_at: row.get(6)?,
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantRow {
    pub id: i64,
    pub scope: String,
    pub action: String,
    pub granted_at: i64,
    pub revoked_at: Option<i64>,
    pub revoked_reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalRow {
    pub id: i64,
    pub action: String,
    pub status: String,
    pub requested_at: i64,
    pub decided_at: Option<i64>,
    pub note: Option<String>,
    pub consumed_at: Option<i64>,
}

fn migrate(conn: &mut Connection) -> Result<(), MemoryError> {
    migrate_with(conn, MIGRATIONS)
}

fn migrate_with(conn: &mut Connection, migrations: &[Migration]) -> Result<(), MemoryError> {
    let latest = migrations
        .iter()
        .map(|migration| migration.version)
        .max()
        .unwrap_or(0);
    let current: u32 = conn.query_row("PRAGMA user_version", [], |row| row.get(0))?;
    if current > latest {
        return Err(MemoryError::SchemaTooNew {
            found: current,
            supported: latest,
        });
    }

    let tx = conn.transaction()?;
    let mut applied = current;
    for migration in migrations {
        if migration.version <= applied {
            continue;
        }
        tx.execute_batch(migration.sql)
            .map_err(|source| MemoryError::Migration {
                version: migration.version,
                source,
            })?;
        tx.pragma_update(None, "user_version", migration.version)?;
        applied = migration.version;
    }
    tx.commit()?;
    Ok(())
}

#[derive(Debug, thiserror::Error)]
pub enum MemoryError {
    #[error(transparent)]
    Path(#[from] PathError),
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("database schema version {found} is newer than supported version {supported}")]
    SchemaTooNew { found: u32, supported: u32 },
    #[error("database migration {version} failed: {source}")]
    Migration {
        version: u32,
        #[source]
        source: rusqlite::Error,
    },
    #[error("approval row {id} disappeared after insert")]
    MissingApproval { id: i64 },
    #[error("audit event fields must be non-empty and contain no control characters")]
    InvalidAuditEvent,
    #[error("invalid message: {reason}")]
    InvalidMessage { reason: &'static str },
    #[error("message row {id} disappeared after insert")]
    MissingMessage { id: i64 },
    #[error("invalid fact: {reason}")]
    InvalidFact { reason: &'static str },
    #[error("fact quote source message {id} does not exist")]
    QuoteSourceMissing { id: i64 },
    #[error("fact quote source message {id} is not a user message")]
    QuoteSourceNotUser { id: i64 },
    #[error("quote does not occur in the user's message")]
    QuoteNotInUserText,
    #[error("invalid correction: {reason}")]
    InvalidCorrection { reason: &'static str },
    #[error("memory extraction request failed: {0}")]
    Extraction(String),
    #[error("old Atlas import failed: {0}")]
    Import(String),
    #[error("invalid personality: {reason}")]
    InvalidPersonality { reason: &'static str },
    #[error("personality I/O failed: {0}")]
    PersonalityIo(#[from] std::io::Error),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn migration_versions_are_unique_and_increasing() {
        assert!(!MIGRATIONS.is_empty());
        let mut previous = 0;
        for migration in MIGRATIONS {
            assert!(migration.version > previous);
            previous = migration.version;
        }
        assert_eq!(previous, SCHEMA_VERSION);
    }

    #[test]
    fn failed_migration_rolls_back_schema_and_version() {
        let mut conn = Connection::open_in_memory().expect("in-memory database");
        let migrations = [
            Migration {
                version: 1,
                sql: "CREATE TABLE first_step (id INTEGER PRIMARY KEY);",
            },
            Migration {
                version: 2,
                sql: "CREATE TABLE second_step (id INTEGER PRIMARY KEY); THIS IS NOT SQL;",
            },
        ];

        let error = migrate_with(&mut conn, &migrations).expect_err("second migration fails");
        assert!(matches!(error, MemoryError::Migration { version: 2, .. }));

        let version: u32 = conn
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .expect("read user_version");
        assert_eq!(version, 0, "version must roll back with the transaction");
        let tables: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'first_step'",
                [],
                |row| row.get(0),
            )
            .expect("check rolled-back table");
        assert_eq!(tables, 0, "first migration must roll back too");
    }
}
