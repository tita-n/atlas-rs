//! Phase 5 memory: one continuous conversation, quoted facts, corrections,
//! retrieval/prompt assembly, personality, and legacy Atlas import.

use std::sync::Arc;

use atlas_llm::{
    CancellationToken, CompletionRequest, Message as LlmMessage, Provider, Role as LlmRole,
};
use rusqlite::{params, OptionalExtension};

use crate::{Database, MemoryError};

const MAX_MESSAGE_BYTES: usize = 1024 * 1024;
const MAX_FACT_KEY_BYTES: usize = 128;
const MAX_FACT_VALUE_BYTES: usize = 1000;
const MAX_FACT_QUOTE_BYTES: usize = 1000;
const FACT_EXTRACTION_PROMPT: &str = "Extract durable facts about the user from the exchange. Only store facts explicitly stated by the user, such as identity, stable preferences, ongoing projects, or corrections. Do not store opinions, one-off task details, assistant statements, or guesses. For EVERY fact you must also give \"quote\": the exact, verbatim span of the USER message that states it, copied character for character. If you cannot quote supporting text, do not report the fact at all. A fact that cannot be quoted is invented. Return JSON only in the form {\"facts\":[{\"content\":\"standalone fact\",\"category\":\"optional tag\",\"quote\":\"exact words from the user message\"}]}. Return {\"facts\":[]} when nothing qualifies. Output ONLY a JSON object as plain text. Do not call any tools. Do not write anything other than the JSON.";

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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fact {
    pub id: i64,
    pub key: String,
    pub value: String,
    pub quote: String,
    pub source_message_id: Option<i64>,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FactCandidate {
    pub key: String,
    pub value: String,
    pub quote: String,
}

/// Compares a proposed fact quote against the user's real message. Whitespace
/// and casing may be normalized, but the quoted words themselves must occur.
pub fn fact_quote_supported_by(user_text: &str, quote: &str) -> bool {
    let quote = normalize_quote(quote);
    if quote.is_empty() {
        return false;
    }
    // A bare acknowledgement like "OK" is not durable evidence. Require at
    // least one substantive word so "Say OK." cannot become a stored fact.
    let substantive = quote
        .split_whitespace()
        .any(|word| word.chars().filter(|c| c.is_alphanumeric()).count() >= 4);
    substantive && normalize_quote(user_text).contains(&quote)
}

fn normalize_quote(value: &str) -> String {
    value
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase()
}

/// Parses the extractor's deliberately narrow JSON response format. Malformed
/// output or malformed entries yield no candidate rather than a guess.
pub fn parse_fact_extraction(text: &str) -> Vec<FactCandidate> {
    let trimmed = text.trim();
    let Some(start) = trimmed.find('{') else {
        return Vec::new();
    };
    let Some(end) = trimmed.rfind('}') else {
        return Vec::new();
    };
    if end <= start {
        return Vec::new();
    }
    let Ok(value) = serde_json::from_str::<serde_json::Value>(&trimmed[start..=end]) else {
        return Vec::new();
    };
    let Some(facts) = value.get("facts").and_then(serde_json::Value::as_array) else {
        return Vec::new();
    };
    let mut candidates = Vec::new();
    for fact in facts.iter().take(10) {
        let Some(content) = fact
            .get("content")
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
        else {
            continue;
        };
        if content.is_empty() || content.len() > 500 {
            continue;
        }
        let category = fact
            .get("category")
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|category| !category.is_empty());
        if category.is_some_and(|category| category.len() > 80) {
            continue;
        }
        let quote = fact
            .get("quote")
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .unwrap_or("");
        if quote.len() > 600 {
            continue;
        }
        candidates.push(FactCandidate {
            key: category.unwrap_or("general").to_owned(),
            value: content.to_owned(),
            quote: quote.to_owned(),
        });
    }
    candidates
}

impl Database {
    /// Stores a fact only when the required quote occurs in an existing user
    /// message. A missing assistant/non-user source or invented quote fails.
    pub fn store_fact(
        &self,
        key: &str,
        value: &str,
        quote: &str,
        source_message_id: i64,
    ) -> Result<Fact, MemoryError> {
        let key = key.trim();
        let value = value.trim();
        let quote = quote.trim();
        validate_fact_fields(key, value, quote)?;
        let source =
            self.message_by_id(source_message_id)?
                .ok_or(MemoryError::QuoteSourceMissing {
                    id: source_message_id,
                })?;
        if source.role != MessageRole::User {
            return Err(MemoryError::QuoteSourceNotUser {
                id: source_message_id,
            });
        }
        if !fact_quote_supported_by(&source.content, quote) {
            return Err(MemoryError::QuoteNotInUserText);
        }
        self.conn.execute(
            "INSERT INTO facts (key, value, quote, source_message_id, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, CAST(strftime('%s', 'now') AS INTEGER), CAST(strftime('%s', 'now') AS INTEGER))",
            params![key, value, quote, source_message_id],
        )?;
        let id = self.conn.last_insert_rowid();
        self.fact_by_id(id)?.ok_or(MemoryError::InvalidFact {
            reason: "fact row disappeared after insert",
        })
    }

    /// Validates a model extraction result against the persisted user message,
    /// drops unsupported or duplicate facts, and stores only supported ones.
    pub fn store_fact_candidates(
        &self,
        source_message_id: i64,
        candidates: &[FactCandidate],
    ) -> Result<Vec<Fact>, MemoryError> {
        let source =
            self.message_by_id(source_message_id)?
                .ok_or(MemoryError::QuoteSourceMissing {
                    id: source_message_id,
                })?;
        if source.role != MessageRole::User {
            return Err(MemoryError::QuoteSourceNotUser {
                id: source_message_id,
            });
        }
        let mut existing = self
            .list_facts()?
            .into_iter()
            .map(|fact| normalize_quote(&fact.value))
            .collect::<std::collections::BTreeSet<_>>();
        let mut stored = Vec::new();
        for candidate in candidates {
            if !fact_quote_supported_by(&source.content, &candidate.quote) {
                continue;
            }
            let value = candidate.value.trim();
            if normalize_quote(value).is_empty() || existing.contains(&normalize_quote(value)) {
                continue;
            }
            let key = candidate.key.trim();
            if validate_fact_fields(key, value, candidate.quote.trim()).is_err() {
                continue;
            }
            let fact = self.store_fact(key, value, &candidate.quote, source_message_id)?;
            existing.insert(normalize_quote(&fact.value));
            stored.push(fact);
        }
        Ok(stored)
    }

    pub fn fact_by_id(&self, id: i64) -> Result<Option<Fact>, MemoryError> {
        self.conn
            .query_row(
                "SELECT id, key, value, quote, source_message_id, created_at, updated_at
                 FROM facts WHERE id = ?1",
                params![id],
                fact_from_row,
            )
            .optional()
            .map_err(MemoryError::from)
    }

    pub fn list_facts(&self) -> Result<Vec<Fact>, MemoryError> {
        let mut statement = self.conn.prepare(
            "SELECT id, key, value, quote, source_message_id, created_at, updated_at
             FROM facts ORDER BY created_at ASC, id ASC",
        )?;
        let rows = statement.query_map([], fact_from_row)?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(MemoryError::from)
    }

    pub fn update_fact(
        &self,
        id: i64,
        key: &str,
        value: &str,
    ) -> Result<Option<Fact>, MemoryError> {
        let key = key.trim();
        let value = value.trim();
        validate_fact_fields(key, value, "not-empty")?;
        let updated = self.conn.execute(
            "UPDATE facts
             SET key = ?2, value = ?3, updated_at = CAST(strftime('%s', 'now') AS INTEGER)
             WHERE id = ?1",
            params![id, key, value],
        )?;
        if updated == 0 {
            return Ok(None);
        }
        self.fact_by_id(id)
    }

    pub fn delete_fact(&self, id: i64) -> Result<bool, MemoryError> {
        Ok(self
            .conn
            .execute("DELETE FROM facts WHERE id = ?1", params![id])?
            > 0)
    }
}

fn validate_fact_fields(key: &str, value: &str, quote: &str) -> Result<(), MemoryError> {
    if key.is_empty() || key.len() > MAX_FACT_KEY_BYTES {
        return Err(MemoryError::InvalidFact {
            reason: "fact key must be 1..=128 bytes",
        });
    }
    if value.is_empty() || value.len() > MAX_FACT_VALUE_BYTES {
        return Err(MemoryError::InvalidFact {
            reason: "fact value must be 1..=1000 bytes",
        });
    }
    if quote.is_empty() || quote.len() > MAX_FACT_QUOTE_BYTES {
        return Err(MemoryError::InvalidFact {
            reason: "fact quote must be 1..=1000 bytes",
        });
    }
    Ok(())
}

fn fact_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<Fact> {
    Ok(Fact {
        id: row.get(0)?,
        key: row.get(1)?,
        value: row.get(2)?,
        quote: row.get(3)?,
        source_message_id: row.get(4)?,
        created_at: row.get(5)?,
        updated_at: row.get(6)?,
    })
}

/// Conservative provider-backed fact extractor. It asks for a narrow JSON
/// format and never stores a candidate unless its quote occurs in the user's
/// actual persisted message.
pub struct FactExtractor {
    provider: Arc<dyn Provider>,
    model: String,
    max_tokens: u32,
}

impl FactExtractor {
    pub fn new(provider: Arc<dyn Provider>, model: impl Into<String>) -> Self {
        Self {
            provider,
            model: model.into(),
            max_tokens: 1200,
        }
    }

    pub async fn extract_and_store(
        &self,
        db: &Database,
        user_message_id: i64,
        assistant_content: &str,
    ) -> Result<Vec<Fact>, MemoryError> {
        let message =
            db.message_by_id(user_message_id)?
                .ok_or(MemoryError::QuoteSourceMissing {
                    id: user_message_id,
                })?;
        if message.role != MessageRole::User {
            return Err(MemoryError::QuoteSourceNotUser {
                id: user_message_id,
            });
        }
        if message.content.trim().is_empty() {
            return Ok(Vec::new());
        }
        let request = CompletionRequest {
            model: self.model.clone(),
            messages: vec![
                LlmMessage::text(LlmRole::System, FACT_EXTRACTION_PROMPT),
                LlmMessage::text(
                    LlmRole::User,
                    format!(
                        "User message:\n\"\"\"\n{}\n\"\"\"\n\nAssistant response for context:\n\"\"\"\n{}\n\"\"\"",
                        message.content, assistant_content
                    ),
                ),
            ],
            max_tokens: Some(self.max_tokens),
            temperature: Some(0.0),
            tools: Vec::new(),
        };
        let response = self
            .provider
            .complete_with_cancel(request, CancellationToken::new())
            .await
            .map_err(|error| MemoryError::Extraction(error.to_string()))?;
        let candidates = parse_fact_extraction(&response.content);
        db.store_fact_candidates(user_message_id, &candidates)
    }
}
