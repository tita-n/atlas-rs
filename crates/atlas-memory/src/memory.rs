//! Phase 5 memory: one continuous conversation, quoted facts, corrections,
//! retrieval/prompt assembly, personality, and legacy Atlas import.

use rusqlite::params;

use crate::{Database, MemoryError};

const MAX_MESSAGE_BYTES: usize = 1024 * 1024;

/// Role stored with a conversation message. There is deliberately no session
/// or conversation id: Atlas keeps one continuous conversation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageRole {
    System,
    User,
    Assistant,
    Tool,
}

impl MessageRole {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::System => "system",
            Self::User => "user",
            Self::Assistant => "assistant",
            Self::Tool => "tool",
        }
    }

    pub fn parse(value: &str) -> Result<Self, MemoryError> {
        match value {
            "system" => Ok(Self::System),
            "user" => Ok(Self::User),
            "assistant" => Ok(Self::Assistant),
            "tool" => Ok(Self::Tool),
            _ => Err(MemoryError::InvalidMessage {
                reason: "unknown message role",
            }),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredMessage {
    pub id: i64,
    pub role: MessageRole,
    pub content: String,
    pub created_at: i64,
    pub metadata: Option<String>,
}

impl Database {
    /// Appends one message to the single continuous conversation.
    pub fn append_message(
        &self,
        role: MessageRole,
        content: &str,
        metadata: Option<&str>,
    ) -> Result<StoredMessage, MemoryError> {
        if content.trim().is_empty() {
            return Err(MemoryError::InvalidMessage {
                reason: "message content must not be empty",
            });
        }
        if content.len() > MAX_MESSAGE_BYTES {
            return Err(MemoryError::InvalidMessage {
                reason: "message content is too large",
            });
        }
        if metadata.is_some_and(|value| value.len() > MAX_MESSAGE_BYTES) {
            return Err(MemoryError::InvalidMessage {
                reason: "message metadata is too large",
            });
        }
        self.conn.execute(
            "INSERT INTO messages (role, content, metadata) VALUES (?1, ?2, ?3)",
            params![role.as_str(), content, metadata],
        )?;
        let id = self.conn.last_insert_rowid();
        self.message_by_id(id)?
            .ok_or(MemoryError::MissingMessage { id })
    }

    pub fn message_by_id(&self, id: i64) -> Result<Option<StoredMessage>, MemoryError> {
        self.conn
            .query_row(
                "SELECT id, role, content, created_at, metadata FROM messages WHERE id = ?1",
                params![id],
                message_from_row,
            )
            .optional_message()
    }

    /// Returns the continuous conversation in chronological order. When
    /// `limit` is set, the most recent `limit` messages are returned oldest
    /// first so the history reads naturally.
    pub fn conversation_messages(
        &self,
        limit: Option<usize>,
    ) -> Result<Vec<StoredMessage>, MemoryError> {
        match limit {
            Some(0) => Ok(Vec::new()),
            Some(limit) => {
                if limit > i64::MAX as usize {
                    return Err(MemoryError::InvalidMessage {
                        reason: "message limit is too large",
                    });
                }
                let limit = i64::try_from(limit).map_err(|_| MemoryError::InvalidMessage {
                    reason: "message limit is too large",
                })?;
                let mut statement = self.conn.prepare(
                    "SELECT id, role, content, created_at, metadata
                     FROM (
                         SELECT id, role, content, created_at, metadata
                         FROM messages ORDER BY id DESC LIMIT ?1
                     )
                     ORDER BY id ASC",
                )?;
                let rows = statement.query_map(params![limit], message_from_row)?;
                collect_messages(rows)
            }
            None => {
                let mut statement = self.conn.prepare(
                    "SELECT id, role, content, created_at, metadata
                     FROM messages ORDER BY id ASC",
                )?;
                let rows = statement.query_map([], message_from_row)?;
                collect_messages(rows)
            }
        }
    }

    pub fn conversation_message_count(&self) -> Result<usize, MemoryError> {
        let count: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM messages", [], |row| row.get(0))?;
        usize::try_from(count).map_err(|_| MemoryError::InvalidMessage {
            reason: "message count is out of range",
        })
    }
}

fn message_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<StoredMessage> {
    let role: String = row.get(1)?;
    let role = MessageRole::parse(&role).map_err(|_| {
        rusqlite::Error::FromSqlConversionFailure(
            1,
            rusqlite::types::Type::Text,
            Box::new(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "unknown message role",
            )),
        )
    })?;
    Ok(StoredMessage {
        id: row.get(0)?,
        role,
        content: row.get(2)?,
        created_at: row.get(3)?,
        metadata: row.get(4)?,
    })
}

fn collect_messages<F>(rows: rusqlite::MappedRows<'_, F>) -> Result<Vec<StoredMessage>, MemoryError>
where
    F: FnMut(&rusqlite::Row<'_>) -> rusqlite::Result<StoredMessage>,
{
    rows.collect::<Result<Vec<_>, _>>()
        .map_err(MemoryError::from)
}

trait OptionalMessage {
    fn optional_message(self) -> Result<Option<StoredMessage>, MemoryError>;
}

impl OptionalMessage for rusqlite::Result<StoredMessage> {
    fn optional_message(self) -> Result<Option<StoredMessage>, MemoryError> {
        match self {
            Ok(message) => Ok(Some(message)),
            Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
            Err(error) => Err(MemoryError::from(error)),
        }
    }
}
