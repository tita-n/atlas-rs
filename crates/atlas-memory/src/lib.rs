//! SQLite storage and migrations owned by the Atlas daemon.

use std::path::Path;

use atlas_core::paths::{ensure_private_file, PathError};
use rusqlite::Connection;

pub const SCHEMA_VERSION: u32 = 1;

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

const MIGRATIONS: &[Migration] = &[Migration {
    version: 1,
    sql: include_str!("../migrations/0001_initial.sql"),
}];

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
