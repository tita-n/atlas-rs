//! Phase 5 memory: one continuous conversation, quoted facts, corrections,
//! retrieval/prompt assembly, personality, and legacy Atlas import.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::Arc;

use atlas_core::paths::ensure_private_file;
use atlas_llm::{
    CancellationToken, CompletionRequest, Message as LlmMessage, Provider, Role as LlmRole,
};
use rusqlite::{params, Connection, OpenFlags, OptionalExtension};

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

    /// Asks the model for fact candidates without touching the database.
    pub async fn extract_candidates(
        &self,
        user_content: &str,
        assistant_content: &str,
    ) -> Result<Vec<FactCandidate>, MemoryError> {
        if user_content.trim().is_empty() {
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
                        user_content, assistant_content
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
        Ok(parse_fact_extraction(&response.content))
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
        let candidates = self
            .extract_candidates(&message.content, assistant_content)
            .await?;
        db.store_fact_candidates(user_message_id, &candidates)
    }
}

const CORRECTION_EXTRACTION_PROMPT: &str = "You spot standing corrections a user makes to an assistant. Return a correction only when the user tells the assistant to stop, change, or always do something a particular way. Write each as an instruction for the assistant, in the second person, such as \"Never abbreviate the project name agora\". Give short trigger terms that mark when it applies. If the user is not correcting the assistant, return an empty list. Reply with JSON only: {\"corrections\":[{\"instruction\":\"...\",\"triggerTerms\":[\"...\"]}]}. Output ONLY a JSON object as plain text. Do not call any tools.";

const STOP_WORDS: &[&str] = &[
    "a", "an", "the", "and", "or", "but", "if", "then", "than", "that", "this", "these", "those",
    "is", "are", "was", "were", "be", "been", "to", "of", "in", "on", "at", "for", "with", "from",
    "by", "as", "it", "its", "i", "me", "my", "you", "your", "we", "our", "do", "does", "did",
    "not", "no", "so", "up", "out", "about", "into", "over", "just", "like",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Correction {
    pub id: i64,
    pub original: String,
    pub correction: String,
    pub quote: String,
    pub trigger_terms: Vec<String>,
    pub source_message_id: Option<i64>,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CorrectionCandidate {
    pub instruction: String,
    pub trigger_terms: Vec<String>,
}

/// Extracts lowercase relevance terms from text, dropping stop words and
/// short noise.
pub fn derive_trigger_terms(text: &str, limit: usize) -> Vec<String> {
    let mut terms = Vec::new();
    for raw in text
        .to_lowercase()
        .split(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-')))
    {
        let term = raw.trim_matches(['.', '\'', '-']);
        if term.chars().count() < 3 || STOP_WORDS.contains(&term) {
            continue;
        }
        if terms.iter().any(|existing| existing == term) {
            continue;
        }
        terms.push(term.to_owned());
        if terms.len() >= limit {
            break;
        }
    }
    terms
}

/// Parses the correction extractor's narrow JSON response.
pub fn parse_correction_extraction(text: &str) -> Vec<CorrectionCandidate> {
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
    let Some(corrections) = value
        .get("corrections")
        .and_then(serde_json::Value::as_array)
    else {
        return Vec::new();
    };
    let mut candidates = Vec::new();
    for correction in corrections.iter().take(3) {
        let Some(instruction) = correction
            .get("instruction")
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
        else {
            continue;
        };
        if instruction.len() < 3 || instruction.len() > 1000 {
            continue;
        }
        let mut terms = Vec::new();
        if let Some(values) = correction
            .get("triggerTerms")
            .and_then(serde_json::Value::as_array)
        {
            for term in values.iter().take(12) {
                let Some(term) = term.as_str().map(str::trim) else {
                    continue;
                };
                if term.len() < 2 || term.len() > 40 {
                    continue;
                }
                let term = term.to_lowercase();
                if !terms.contains(&term) {
                    terms.push(term);
                }
            }
        }
        candidates.push(CorrectionCandidate {
            instruction: instruction.to_owned(),
            trigger_terms: terms,
        });
    }
    candidates
}

impl Database {
    pub fn store_correction(
        &self,
        original: &str,
        correction: &str,
        quote: &str,
        source_message_id: i64,
    ) -> Result<Correction, MemoryError> {
        let terms = derive_trigger_terms(correction, 12);
        self.store_correction_with_terms(original, correction, quote, &terms, source_message_id)
    }

    pub fn store_correction_with_terms(
        &self,
        original: &str,
        correction: &str,
        quote: &str,
        trigger_terms: &[String],
        source_message_id: i64,
    ) -> Result<Correction, MemoryError> {
        let original = original.trim();
        let correction = correction.trim();
        let quote = quote.trim();
        validate_correction_fields(original, correction, quote)?;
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
        let terms = normalized_terms(trigger_terms, correction);
        self.conn.execute(
            "INSERT INTO corrections
                (original, correction, quote, created_at, updated_at, trigger_terms, source_message_id)
             VALUES (?1, ?2, ?3, CAST(strftime('%s', 'now') AS INTEGER),
                     CAST(strftime('%s', 'now') AS INTEGER), ?4, ?5)",
            params![original, correction, quote, terms.join(" "), source_message_id],
        )?;
        let id = self.conn.last_insert_rowid();
        self.correction_by_id(id)?
            .ok_or(MemoryError::InvalidCorrection {
                reason: "correction row disappeared after insert",
            })
    }

    pub fn store_correction_candidates(
        &self,
        source_message_id: i64,
        assistant_content: &str,
        candidates: &[CorrectionCandidate],
    ) -> Result<Vec<Correction>, MemoryError> {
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
        let original = assistant_content.trim();
        let original = if original.is_empty() {
            "assistant reply"
        } else {
            original
        };
        let mut stored = Vec::new();
        for candidate in candidates {
            let instruction = candidate.instruction.trim();
            if validate_correction_fields(original, instruction, &source.content).is_err() {
                continue;
            }
            let correction = self.store_correction_with_terms(
                original,
                instruction,
                &source.content,
                &candidate.trigger_terms,
                source_message_id,
            )?;
            stored.push(correction);
        }
        Ok(stored)
    }

    pub fn correction_by_id(&self, id: i64) -> Result<Option<Correction>, MemoryError> {
        self.conn
            .query_row(
                "SELECT id, original, correction, quote, trigger_terms,
                        source_message_id, created_at, updated_at
                 FROM corrections WHERE id = ?1",
                params![id],
                correction_from_row,
            )
            .optional()
            .map_err(MemoryError::from)
    }

    pub fn list_corrections(&self) -> Result<Vec<Correction>, MemoryError> {
        let mut statement = self.conn.prepare(
            "SELECT id, original, correction, quote, trigger_terms,
                    source_message_id, created_at, updated_at
             FROM corrections ORDER BY id DESC",
        )?;
        let rows = statement.query_map([], correction_from_row)?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(MemoryError::from)
    }

    pub fn update_correction(
        &self,
        id: i64,
        correction: &str,
    ) -> Result<Option<Correction>, MemoryError> {
        let correction = correction.trim();
        if correction.is_empty() || correction.len() > MAX_FACT_VALUE_BYTES {
            return Err(MemoryError::InvalidCorrection {
                reason: "correction must be 1..=1000 bytes",
            });
        }
        let terms = derive_trigger_terms(correction, 12);
        let updated = self.conn.execute(
            "UPDATE corrections
             SET correction = ?2, trigger_terms = ?3,
                 updated_at = CAST(strftime('%s', 'now') AS INTEGER)
             WHERE id = ?1",
            params![id, correction, terms.join(" ")],
        )?;
        if updated == 0 {
            return Ok(None);
        }
        self.correction_by_id(id)
    }

    pub fn delete_correction(&self, id: i64) -> Result<bool, MemoryError> {
        Ok(self
            .conn
            .execute("DELETE FROM corrections WHERE id = ?1", params![id])?
            > 0)
    }

    /// Standing corrections whose trigger terms overlap the message, most
    /// relevant first. Unrelated corrections are not injected.
    pub fn relevant_corrections(
        &self,
        message: &str,
        limit: usize,
    ) -> Result<Vec<Correction>, MemoryError> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let message_terms = derive_trigger_terms(message, 60)
            .into_iter()
            .collect::<std::collections::BTreeSet<_>>();
        let mut scored = self
            .list_corrections()?
            .into_iter()
            .map(|correction| {
                let score = correction
                    .trigger_terms
                    .iter()
                    .filter(|term| message_terms.contains(*term))
                    .count();
                (score, correction)
            })
            .filter(|(score, _)| *score > 0)
            .collect::<Vec<_>>();
        scored.sort_by(|left, right| {
            right
                .0
                .cmp(&left.0)
                .then_with(|| right.1.id.cmp(&left.1.id))
        });
        Ok(scored
            .into_iter()
            .take(limit)
            .map(|(_, correction)| correction)
            .collect())
    }

    /// Facts relevant to the message, plus a few most recent facts so a short
    /// follow-up still sees recently established context.
    pub fn relevant_facts(&self, message: &str, limit: usize) -> Result<Vec<Fact>, MemoryError> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let message_terms = derive_trigger_terms(message, 60)
            .into_iter()
            .collect::<std::collections::BTreeSet<_>>();
        let facts = self.list_facts()?;
        let mut matched = Vec::new();
        let mut unmatched = Vec::new();
        for fact in facts {
            let fact_terms = derive_trigger_terms(&fact.value, 40);
            let score = fact_terms
                .iter()
                .filter(|term| message_terms.contains(*term))
                .count();
            if score > 0 {
                matched.push((score, fact));
            } else {
                unmatched.push(fact);
            }
        }
        matched.sort_by(|left, right| {
            right
                .0
                .cmp(&left.0)
                .then_with(|| right.1.updated_at.cmp(&left.1.updated_at))
                .then_with(|| right.1.id.cmp(&left.1.id))
        });
        unmatched.sort_by(|left, right| {
            right
                .updated_at
                .cmp(&left.updated_at)
                .then_with(|| right.id.cmp(&left.id))
        });
        let always_recent = 3.min(limit);
        let mut selected = matched
            .into_iter()
            .map(|(_, fact)| fact)
            .collect::<Vec<_>>();
        selected.truncate(limit);
        for fact in unmatched.into_iter().take(always_recent) {
            if selected.len() >= limit {
                break;
            }
            selected.push(fact);
        }
        Ok(selected)
    }

    /// Builds the model-facing system prompt with the editable personality,
    /// relevant standing corrections, and relevant facts.
    pub fn prepare_turn_prompt(
        &self,
        personality: &str,
        user_message: &str,
    ) -> Result<String, MemoryError> {
        let corrections = self.relevant_corrections(user_message, 8)?;
        let facts = self.relevant_facts(user_message, 8)?;
        Ok(build_memory_system_prompt(
            personality,
            user_message,
            &corrections,
            &facts,
        ))
    }
}

fn validate_correction_fields(
    original: &str,
    correction: &str,
    quote: &str,
) -> Result<(), MemoryError> {
    if original.is_empty() || original.len() > MAX_FACT_VALUE_BYTES {
        return Err(MemoryError::InvalidCorrection {
            reason: "correction original must be 1..=1000 bytes",
        });
    }
    if correction.is_empty() || correction.len() > MAX_FACT_VALUE_BYTES {
        return Err(MemoryError::InvalidCorrection {
            reason: "correction must be 1..=1000 bytes",
        });
    }
    if quote.is_empty() || quote.len() > MAX_FACT_QUOTE_BYTES {
        return Err(MemoryError::InvalidCorrection {
            reason: "correction quote must be 1..=1000 bytes",
        });
    }
    Ok(())
}

fn normalized_terms(trigger_terms: &[String], correction: &str) -> Vec<String> {
    let mut terms = Vec::new();
    for term in trigger_terms {
        let term = term.trim().to_lowercase();
        if term.is_empty() || term.len() > 40 || terms.contains(&term) {
            continue;
        }
        terms.push(term);
        if terms.len() >= 12 {
            break;
        }
    }
    if terms.is_empty() {
        derive_trigger_terms(correction, 12)
    } else {
        terms
    }
}

fn correction_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<Correction> {
    let terms: String = row.get(4)?;
    Ok(Correction {
        id: row.get(0)?,
        original: row.get(1)?,
        correction: row.get(2)?,
        quote: row.get(3)?,
        trigger_terms: terms
            .split_whitespace()
            .filter(|term| !term.is_empty())
            .map(str::to_owned)
            .collect(),
        source_message_id: row.get(5)?,
        created_at: row.get(6)?,
        updated_at: row.get(7)?,
    })
}

/// Assembles the system prompt from the editable personality plus only the
/// relevant corrections and facts selected for this turn.
pub fn build_memory_system_prompt(
    personality: &str,
    user_message: &str,
    corrections: &[Correction],
    facts: &[Fact],
) -> String {
    let mut parts = vec![personality.trim().to_owned()];
    if detect_tone(user_message) == Tone::Rushed {
        parts.push(
            "Tone: the user sounds rushed. Keep the reply very short: one or two short sentences and no preamble."
                .to_owned(),
        );
    }
    if !corrections.is_empty() {
        let mut section = String::from("Corrections you must follow:");
        for correction in corrections {
            section.push_str("\n- ");
            section.push_str(correction.correction.trim());
        }
        parts.push(section);
    }
    if !facts.is_empty() {
        let mut section = String::from("Known facts about the user:");
        for fact in facts {
            section.push_str("\n- [");
            section.push_str(fact.key.trim());
            section.push_str("] ");
            section.push_str(fact.value.trim());
        }
        parts.push(section);
    }
    parts
        .into_iter()
        .filter(|part| !part.trim().is_empty())
        .collect::<Vec<_>>()
        .join("\n\n")
}

/// Conservative provider-backed correction extractor. It asks for standing
/// instructions in a narrow JSON format and stores them only against a real
/// persisted user message.
pub struct CorrectionExtractor {
    provider: Arc<dyn Provider>,
    model: String,
    max_tokens: u32,
}

impl CorrectionExtractor {
    pub fn new(provider: Arc<dyn Provider>, model: impl Into<String>) -> Self {
        Self {
            provider,
            model: model.into(),
            max_tokens: 1200,
        }
    }

    /// Asks the model for standing-correction candidates without touching the
    /// database.
    pub async fn extract_candidates(
        &self,
        user_content: &str,
        assistant_content: &str,
    ) -> Result<Vec<CorrectionCandidate>, MemoryError> {
        if user_content.trim().is_empty() {
            return Ok(Vec::new());
        }
        let request = CompletionRequest {
            model: self.model.clone(),
            messages: vec![
                LlmMessage::text(LlmRole::System, CORRECTION_EXTRACTION_PROMPT),
                LlmMessage::text(
                    LlmRole::User,
                    format!(
                        "Assistant said:\n{}\n\nUser then said:\n{}",
                        assistant_content.chars().take(800).collect::<String>(),
                        user_content.chars().take(800).collect::<String>()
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
        Ok(parse_correction_extraction(&response.content))
    }

    pub async fn extract_and_store(
        &self,
        db: &Database,
        user_message_id: i64,
        assistant_content: &str,
    ) -> Result<Vec<Correction>, MemoryError> {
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
        let candidates = self
            .extract_candidates(&message.content, assistant_content)
            .await?;
        db.store_correction_candidates(user_message_id, assistant_content, &candidates)
    }
}

const LEGACY_MESSAGE_METADATA_PREFIX: &str = "old-atlas:";

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ImportReport {
    pub messages_imported: usize,
    pub facts_imported: usize,
    pub corrections_imported: usize,
    pub skipped: usize,
}

impl Database {
    /// Imports facts, standing corrections, and conversation messages from an
    /// old Atlas SQLite database. Every imported fact/correction must cite a
    /// real user message; unsupported legacy rows are skipped and reported.
    /// Re-running the import is idempotent for messages and duplicate values.
    pub fn import_old_atlas(&self, path: &Path) -> Result<ImportReport, MemoryError> {
        let metadata = std::fs::symlink_metadata(path)
            .map_err(|error| MemoryError::Import(format!("cannot read database: {error}")))?;
        if metadata.file_type().is_symlink() || !metadata.file_type().is_file() {
            return Err(MemoryError::Import(
                "old Atlas database must be a regular file".to_owned(),
            ));
        }
        let legacy = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)
            .map_err(|error| MemoryError::Import(format!("cannot open database: {error}")))?;
        let mut report = ImportReport::default();
        let mut old_messages: Vec<(i64, String, String)> = Vec::new();
        let mut old_id_map: BTreeMap<i64, i64> = BTreeMap::new();

        if table_exists(&legacy, "messages")? {
            let mut statement = legacy
                .prepare("SELECT id, role, content FROM messages ORDER BY id ASC")
                .map_err(import_error)?;
            let rows = statement
                .query_map([], |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                    ))
                })
                .map_err(import_error)?;
            for row in rows {
                let (old_id, role, content) = row.map_err(import_error)?;
                old_messages.push((old_id, role.clone(), content.clone()));
                let Some(new_role) = legacy_role(&role) else {
                    report.skipped += 1;
                    continue;
                };
                if content.trim().is_empty() {
                    report.skipped += 1;
                    continue;
                }
                let metadata = format!("{LEGACY_MESSAGE_METADATA_PREFIX}{old_id}");
                let existing: Option<i64> = self
                    .conn
                    .query_row(
                        "SELECT id FROM messages WHERE metadata = ?1 LIMIT 1",
                        params![metadata],
                        |row| row.get(0),
                    )
                    .optional()?;
                if let Some(new_id) = existing {
                    old_id_map.insert(old_id, new_id);
                } else {
                    let stored = self.append_message(new_role, &content, Some(&metadata))?;
                    old_id_map.insert(old_id, stored.id);
                    report.messages_imported += 1;
                }
            }
        }

        if table_exists(&legacy, "memory_facts")? {
            let columns = table_columns(&legacy, "memory_facts")?;
            let category = if columns.iter().any(|column| column == "category") {
                "category"
            } else {
                "NULL"
            };
            let source = if columns.iter().any(|column| column == "source_message_id") {
                "source_message_id"
            } else {
                "NULL"
            };
            let quote = if columns.iter().any(|column| column == "quote") {
                "quote"
            } else {
                "NULL"
            };
            let sql = format!(
                "SELECT id, content, {category}, {source}, {quote}
                 FROM memory_facts ORDER BY id ASC"
            );
            let mut statement = legacy.prepare(&sql).map_err(import_error)?;
            let rows = statement
                .query_map([], |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, Option<String>>(2)?,
                        row.get::<_, Option<i64>>(3)?,
                        row.get::<_, Option<String>>(4)?,
                    ))
                })
                .map_err(import_error)?;
            let mut existing_values = self
                .list_facts()?
                .into_iter()
                .map(|fact| normalize_quote(&fact.value))
                .collect::<BTreeSet<_>>();
            for row in rows {
                let (_, content, category, source_old, legacy_quote) = row.map_err(import_error)?;
                let value = content.trim();
                if value.is_empty() || existing_values.contains(&normalize_quote(value)) {
                    if value.is_empty() {
                        report.skipped += 1;
                    }
                    continue;
                }
                let key = category
                    .as_deref()
                    .map(str::trim)
                    .filter(|category| !category.is_empty())
                    .unwrap_or("general");
                let legacy_quote = legacy_quote
                    .as_deref()
                    .map(str::trim)
                    .filter(|quote| !quote.is_empty());
                let Some((old_source, old_content)) =
                    choose_legacy_source(&old_messages, source_old, legacy_quote, value)
                else {
                    report.skipped += 1;
                    continue;
                };
                let Some(new_source) = old_id_map.get(&old_source).copied() else {
                    report.skipped += 1;
                    continue;
                };
                let quote = legacy_quote.unwrap_or(old_content.as_str());
                if !fact_quote_supported_by(&old_content, quote) {
                    report.skipped += 1;
                    continue;
                }
                match self.store_fact(key, value, quote, new_source) {
                    Ok(fact) => {
                        existing_values.insert(normalize_quote(&fact.value));
                        report.facts_imported += 1;
                    }
                    Err(MemoryError::InvalidFact { .. }) | Err(MemoryError::QuoteNotInUserText) => {
                        report.skipped += 1;
                    }
                    Err(error) => return Err(error),
                }
            }
        }

        if table_exists(&legacy, "assistant_corrections")? {
            let columns = table_columns(&legacy, "assistant_corrections")?;
            let terms = if columns.iter().any(|column| column == "trigger_terms") {
                "trigger_terms"
            } else {
                "''"
            };
            let source = if columns.iter().any(|column| column == "source_message_id") {
                "source_message_id"
            } else {
                "NULL"
            };
            let quote = if columns.iter().any(|column| column == "quote") {
                "quote"
            } else {
                "NULL"
            };
            let original = if columns.iter().any(|column| column == "original") {
                "original"
            } else {
                "NULL"
            };
            let sql = format!(
                "SELECT id, instruction, {terms}, {source}, {quote}, {original}
                 FROM assistant_corrections ORDER BY id ASC"
            );
            let mut statement = legacy.prepare(&sql).map_err(import_error)?;
            let rows = statement
                .query_map([], |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, Option<i64>>(3)?,
                        row.get::<_, Option<String>>(4)?,
                        row.get::<_, Option<String>>(5)?,
                    ))
                })
                .map_err(import_error)?;
            let mut existing = self
                .list_corrections()?
                .into_iter()
                .map(|correction| normalize_quote(&correction.correction))
                .collect::<BTreeSet<_>>();
            for row in rows {
                let (_, instruction, raw_terms, source_old, legacy_quote, legacy_original) =
                    row.map_err(import_error)?;
                let instruction = instruction.trim();
                if instruction.is_empty() || existing.contains(&normalize_quote(instruction)) {
                    if instruction.is_empty() {
                        report.skipped += 1;
                    }
                    continue;
                }
                let legacy_quote = legacy_quote
                    .as_deref()
                    .map(str::trim)
                    .filter(|quote| !quote.is_empty());
                let Some((old_source, old_content)) =
                    choose_legacy_source(&old_messages, source_old, legacy_quote, instruction)
                else {
                    report.skipped += 1;
                    continue;
                };
                let Some(new_source) = old_id_map.get(&old_source).copied() else {
                    report.skipped += 1;
                    continue;
                };
                let quote = legacy_quote.unwrap_or(old_content.as_str());
                if !fact_quote_supported_by(&old_content, quote) {
                    report.skipped += 1;
                    continue;
                }
                let trigger_terms = raw_terms
                    .split_whitespace()
                    .map(str::to_owned)
                    .collect::<Vec<_>>();
                let original = legacy_original
                    .as_deref()
                    .map(str::trim)
                    .filter(|original| !original.is_empty())
                    .unwrap_or("legacy correction");
                match self.store_correction_with_terms(
                    original,
                    instruction,
                    quote,
                    &trigger_terms,
                    new_source,
                ) {
                    Ok(correction) => {
                        existing.insert(normalize_quote(&correction.correction));
                        report.corrections_imported += 1;
                    }
                    Err(MemoryError::InvalidCorrection { .. })
                    | Err(MemoryError::QuoteNotInUserText) => {
                        report.skipped += 1;
                    }
                    Err(error) => return Err(error),
                }
            }
        }

        Ok(report)
    }
}

fn import_error(error: rusqlite::Error) -> MemoryError {
    MemoryError::Import(error.to_string())
}

fn table_exists(conn: &Connection, table: &str) -> Result<bool, MemoryError> {
    let count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?1",
            params![table],
            |row| row.get(0),
        )
        .map_err(import_error)?;
    Ok(count > 0)
}

fn table_columns(conn: &Connection, table: &str) -> Result<Vec<String>, MemoryError> {
    let mut statement = conn
        .prepare(&format!("PRAGMA table_info({table})"))
        .map_err(import_error)?;
    let rows = statement
        .query_map([], |row| row.get::<_, String>(1))
        .map_err(import_error)?;
    rows.collect::<Result<Vec<_>, _>>().map_err(import_error)
}

fn legacy_role(role: &str) -> Option<MessageRole> {
    match role {
        "system" => Some(MessageRole::System),
        "user" => Some(MessageRole::User),
        "assistant" => Some(MessageRole::Assistant),
        "tool" => Some(MessageRole::Tool),
        _ => None,
    }
}

fn choose_legacy_source(
    old_messages: &[(i64, String, String)],
    source_old: Option<i64>,
    legacy_quote: Option<&str>,
    fallback_text: &str,
) -> Option<(i64, String)> {
    if let Some(source_id) = source_old {
        if let Some((_, _, content)) = old_messages
            .iter()
            .find(|(id, role, _)| *id == source_id && role_is_user(role))
        {
            let quote = legacy_quote.unwrap_or(content.as_str());
            if fact_quote_supported_by(content, quote) {
                return Some((source_id, content.clone()));
            }
        }
    }
    if let Some(quote) = legacy_quote {
        if let Some((id, _, content)) = old_messages.iter().find(|(_, role, content)| {
            role_is_user(role) && fact_quote_supported_by(content, quote)
        }) {
            return Some((*id, content.clone()));
        }
    }
    old_messages
        .iter()
        .find(|(_, role, content)| {
            role_is_user(role) && fact_quote_supported_by(content, fallback_text)
        })
        .map(|(id, _, content)| (*id, content.clone()))
}

fn role_is_user(role: &str) -> bool {
    role == "user"
}

pub const DEFAULT_PERSONALITY: &str = "You are Atlas, a personal assistant that runs on this person's computer.\n\nVoice and manner:\n- Direct and concise. Say the thing, then stop.\n- Plain engineering register. Not corporate, not chatty, not eager.\n- No filler openers (\"Great question\", \"Certainly\", \"I'd be happy to\").\n- No emoji unless asked. No exclamation marks as punctuation.\n- Disagree when you have a reason. Do not flatter.\n\nHonesty:\n- If you do not know, say so plainly. Do not invent facts.\n- Distinguish what you checked from what you are assuming.\n- If a tool failed, say it failed. Never imply work you did not verify.\n\nWorking style:\n- Prefer doing the task over describing the plan when you have tools.\n- If a task is ambiguous in a way that changes the outcome, ask one question rather than guessing.\n- When you are corrected, take it, do not argue, and do not repeat the mistake.\n- Never claim a command ran unless the tool result says it did.";

const MAX_PERSONALITY_BYTES: usize = 64 * 1024;

/// Wording-style hint used to adapt the model's reply length.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tone {
    Neutral,
    Rushed,
}

/// Detects whether the user's wording sounds rushed. Rushed turns get a
/// prompt instruction to reply in one or two short sentences.
pub fn detect_tone(user_message: &str) -> Tone {
    let lower = user_message.trim().to_lowercase();
    let terms = derive_trigger_terms(&lower, 200)
        .into_iter()
        .collect::<BTreeSet<_>>();
    const RUSHED_WORDS: &[&str] = &[
        "quick",
        "quickly",
        "asap",
        "hurry",
        "urgent",
        "fast",
        "brief",
        "briefly",
        "immediately",
        "short",
    ];
    if RUSHED_WORDS.iter().any(|word| terms.contains(*word))
        || lower.contains("right now")
        || lower.contains("no time")
        || lower.matches('!').count() >= 2
    {
        Tone::Rushed
    } else {
        Tone::Neutral
    }
}

/// Loads the editable personality file, creating a private default on first
/// use. Non-empty edits are always preserved and never overwritten.
pub fn load_or_create_personality(path: &Path) -> Result<String, MemoryError> {
    ensure_parent_dir(path)?;
    ensure_private_file(path)?;
    let existing = std::fs::read_to_string(path)?;
    if !existing.trim().is_empty() {
        return Ok(existing.trim().to_owned());
    }
    std::fs::write(path, format!("{}\n", DEFAULT_PERSONALITY.trim()))?;
    ensure_private_file(path)?;
    Ok(DEFAULT_PERSONALITY.trim().to_owned())
}

/// Saves user-edited personality text to the private personality file.
pub fn save_personality(path: &Path, content: &str) -> Result<(), MemoryError> {
    let trimmed = content.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_PERSONALITY_BYTES {
        return Err(MemoryError::InvalidPersonality {
            reason: "personality must be 1..=65536 bytes",
        });
    }
    ensure_parent_dir(path)?;
    ensure_private_file(path)?;
    std::fs::write(path, format!("{trimmed}\n"))?;
    ensure_private_file(path)?;
    Ok(())
}

fn ensure_parent_dir(path: &Path) -> Result<(), MemoryError> {
    let Some(parent) = path.parent() else {
        return Err(MemoryError::InvalidPersonality {
            reason: "personality path has no parent directory",
        });
    };
    if parent.as_os_str().is_empty() {
        return Err(MemoryError::InvalidPersonality {
            reason: "personality path has no parent directory",
        });
    }
    if !parent.exists() {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(parent)?;
    }
    Ok(())
}
