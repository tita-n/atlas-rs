use std::collections::VecDeque;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use atlas_llm::{
    CancellationToken, CompletionRequest, CompletionResponse, FinishReason, Provider,
    ProviderError, ProviderStream,
};
use atlas_memory::{
    derive_trigger_terms, detect_tone, fact_quote_supported_by, load_or_create_personality,
    parse_correction_extraction, parse_fact_extraction, save_personality, CorrectionExtractor,
    Database, FactExtractor, MemoryError, MessageRole, Tone, DEFAULT_PERSONALITY,
};
use rusqlite::Connection;

#[derive(Clone)]
struct ScriptedProvider {
    replies: Arc<Mutex<VecDeque<String>>>,
    requests: Arc<Mutex<Vec<CompletionRequest>>>,
}

impl ScriptedProvider {
    fn new(replies: impl IntoIterator<Item = &'static str>) -> Self {
        Self {
            replies: Arc::new(Mutex::new(replies.into_iter().map(str::to_owned).collect())),
            requests: Arc::new(Mutex::new(Vec::new())),
        }
    }
}

#[async_trait]
impl Provider for ScriptedProvider {
    fn id(&self) -> &'static str {
        "scripted"
    }

    async fn complete_with_cancel(
        &self,
        request: CompletionRequest,
        _cancel: CancellationToken,
    ) -> Result<CompletionResponse, ProviderError> {
        self.requests.lock().expect("requests").push(request);
        let content = self
            .replies
            .lock()
            .expect("replies")
            .pop_front()
            .ok_or_else(|| ProviderError::InvalidConfig("script exhausted".to_owned()))?;
        Ok(CompletionResponse {
            content,
            reasoning: String::new(),
            tool_calls: Vec::new(),
            finish_reason: FinishReason::Stop,
        })
    }

    async fn stream_with_cancel(
        &self,
        _request: CompletionRequest,
        _cancel: CancellationToken,
    ) -> Result<ProviderStream, ProviderError> {
        Err(ProviderError::InvalidConfig(
            "streaming is not used by memory tests".to_owned(),
        ))
    }
}

#[test]
fn continuous_conversation_persists_across_restart_without_sessions() {
    let root = tempfile::tempdir().expect("tempdir");
    let db_path = root.path().join("atlas.db");

    {
        let db = Database::open(&db_path).expect("open database");
        db.append_message(MessageRole::User, "Hello Atlas", None)
            .expect("append user turn");
        db.append_message(MessageRole::Assistant, "Hello.", None)
            .expect("append assistant turn");
        assert_eq!(db.conversation_message_count().expect("count"), 2);
    }

    // Reopening the database is the restart boundary: no session id is passed
    // anywhere, and the conversation continues in the same ordered thread.
    let db = Database::open(&db_path).expect("reopen database");
    db.append_message(MessageRole::User, "Still there?", None)
        .expect("append after restart");
    let messages = db.conversation_messages(None).expect("conversation");
    assert_eq!(messages.len(), 3);
    assert_eq!(messages[0].role, MessageRole::User);
    assert_eq!(messages[0].content, "Hello Atlas");
    assert_eq!(messages[1].role, MessageRole::Assistant);
    assert_eq!(messages[1].content, "Hello.");
    assert_eq!(messages[2].role, MessageRole::User);
    assert_eq!(messages[2].content, "Still there?");

    let recent = db.conversation_messages(Some(2)).expect("recent");
    assert_eq!(recent.len(), 2);
    assert_eq!(recent[0].content, "Hello.");
    assert_eq!(recent[1].content, "Still there?");

    assert!(matches!(
        db.append_message(MessageRole::User, "   ", None),
        Err(MemoryError::InvalidMessage { .. })
    ));

    let conn = Connection::open(&db_path).expect("raw connection");
    let mut statement = conn
        .prepare("PRAGMA table_info(messages)")
        .expect("table info");
    let columns = statement
        .query_map([], |row| row.get::<_, String>(1))
        .expect("columns")
        .collect::<Result<Vec<_>, _>>()
        .expect("column names");
    assert!(
        !columns.iter().any(|name| name.contains("conversation")),
        "messages must not be partitioned by sessions: {columns:?}"
    );
    assert!(
        !columns.iter().any(|name| name.contains("session")),
        "messages must not be partitioned by sessions: {columns:?}"
    );
}

#[test]
fn fact_quote_must_exist_in_the_user_message_and_source_must_be_user() {
    let root = tempfile::tempdir().expect("tempdir");
    let db = Database::open(&root.path().join("atlas.db")).expect("database");
    let user = db
        .append_message(
            MessageRole::User,
            "Hi, my name is Sam and I prefer short answers.",
            None,
        )
        .expect("user message");
    let assistant = db
        .append_message(MessageRole::Assistant, "Nice to meet you, Sam.", None)
        .expect("assistant message");

    assert!(fact_quote_supported_by(
        "Hi my name is Sam",
        "My  Name IS Sam"
    ));
    assert!(!fact_quote_supported_by("Say OK.", "OK"));
    assert!(!fact_quote_supported_by("Say OK.", ""));
    assert!(!fact_quote_supported_by(
        "Say OK.",
        "I have a parrot named Ratchet"
    ));
    assert!(parse_fact_extraction("not json").is_empty());
    let parsed = parse_fact_extraction(
        "```json\n{\"facts\":[{\"content\":\"I live in Berlin.\",\"category\":\"identity\",\"quote\":\"i live in berlin\"}]}\n```",
    );
    assert_eq!(parsed.len(), 1);
    assert_eq!(parsed[0].key, "identity");
    assert_eq!(parsed[0].value, "I live in Berlin.");
    assert_eq!(parsed[0].quote, "i live in berlin");

    let stored = db
        .store_fact("name", "User is called Sam", "my name is Sam", user.id)
        .expect("supported quote stores");
    assert_eq!(stored.source_message_id, Some(user.id));
    assert_eq!(db.list_facts().expect("facts"), vec![stored]);

    assert!(matches!(
        db.store_fact("pet", "User has a parrot", "I have a parrot", user.id),
        Err(MemoryError::QuoteNotInUserText)
    ));
    assert!(matches!(
        db.store_fact("name", "User is called Sam", "my name is Sam", assistant.id),
        Err(MemoryError::QuoteSourceNotUser { .. })
    ));
    assert!(matches!(
        db.store_fact("name", "User is called Sam", "my name is Sam", 999_999),
        Err(MemoryError::QuoteSourceMissing { .. })
    ));
    assert!(matches!(
        db.store_fact("name", "User is called Sam", "  ", user.id),
        Err(MemoryError::InvalidFact { .. })
    ));
}

#[tokio::test]
async fn say_ok_stores_zero_facts_even_when_model_invents_them() {
    let root = tempfile::tempdir().expect("tempdir");
    let db = Database::open(&root.path().join("atlas.db")).expect("database");
    let user = db
        .append_message(MessageRole::User, "Say OK.", None)
        .expect("user message");
    let provider = Arc::new(ScriptedProvider::new([
        r#"{"facts":[{"content":"user has a pet parrot named Ricochet"},{"content":"user owns a dog"},{"content":"user runs an RTX 4090"},{"content":"user prefers vim over emacs"},{"content":"user speaks German"}]}"#,
        r#"{"facts":[{"content":"user has a parrot","quote":"i have a parrot named ratchet"}]}"#,
        r#"{"facts":[{"content":"user said OK","quote":"OK"}]}"#,
    ]));
    let extractor = FactExtractor::new(provider.clone(), "stub");

    for _ in 0..3 {
        let stored = extractor
            .extract_and_store(&db, user.id, "OK")
            .await
            .expect("extraction does not fail");
        assert!(
            stored.is_empty(),
            "invented facts must be rejected: {stored:?}"
        );
    }
    assert!(db.list_facts().expect("facts").is_empty());
    assert_eq!(provider.requests.lock().expect("requests").len(), 3);
}

#[tokio::test]
async fn fact_extractor_stores_supported_fact_and_dedupes() {
    let root = tempfile::tempdir().expect("tempdir");
    let db = Database::open(&root.path().join("atlas.db")).expect("database");
    let user = db
        .append_message(
            MessageRole::User,
            "Hi, my name is Sam and I'm a machinist",
            None,
        )
        .expect("user message");
    let reply = r#"{"facts":[{"content":"User is called Sam","category":"identity","quote":"my name is Sam"}]}"#;
    let provider = Arc::new(ScriptedProvider::new([reply, reply]));
    let extractor = FactExtractor::new(provider, "stub");

    let first = extractor
        .extract_and_store(&db, user.id, "Nice to meet you Sam.")
        .await
        .expect("first extraction");
    assert_eq!(first.len(), 1);
    assert_eq!(first[0].key, "identity");
    assert_eq!(first[0].value, "User is called Sam");
    assert_eq!(first[0].quote, "my name is Sam");

    let second = extractor
        .extract_and_store(&db, user.id, "Nice to meet you Sam.")
        .await
        .expect("second extraction");
    assert!(second.is_empty(), "duplicate fact must not be stored");
    assert_eq!(db.list_facts().expect("facts").len(), 1);
}

#[tokio::test]
async fn correction_is_injected_when_relevant_and_holds_after_restart() {
    let root = tempfile::tempdir().expect("tempdir");
    let db_path = root.path().join("atlas.db");
    let correction_id = {
        let db = Database::open(&db_path).expect("database");
        let user = db
            .append_message(
                MessageRole::User,
                "No, never abbreviate the project name agora. Write it out.",
                None,
            )
            .expect("user message");
        let correction = db
            .store_correction(
                "assistant abbreviated agora",
                "Never abbreviate the project name agora",
                "never abbreviate the project name agora",
                user.id,
            )
            .expect("store correction");
        assert!(correction.trigger_terms.contains(&"abbreviate".to_owned()));
        assert!(correction.trigger_terms.contains(&"agora".to_owned()));

        let relevant = db
            .relevant_corrections("What is the agora project status?", 8)
            .expect("relevant corrections");
        assert_eq!(relevant.len(), 1);
        assert_eq!(relevant[0].id, correction.id);
        assert!(db
            .relevant_corrections("What is the weather?", 8)
            .expect("unrelated corrections")
            .is_empty());
        let prompt = db
            .prepare_turn_prompt("You are Atlas.", "What is the agora project status?")
            .expect("turn prompt");
        assert!(prompt.contains("Corrections you must follow:"));
        assert!(prompt.contains("Never abbreviate the project name agora"));
        let unrelated = db
            .prepare_turn_prompt("You are Atlas.", "What is the weather?")
            .expect("unrelated prompt");
        assert!(!unrelated.contains("Never abbreviate the project name agora"));
        correction.id
    };

    // Restart: reopen the database, rebuild the prompt, and the correction is
    // still injected for a relevant turn.
    let reopened = Database::open(&db_path).expect("reopen database");
    let corrections = reopened.list_corrections().expect("list corrections");
    assert_eq!(corrections.len(), 1);
    assert_eq!(corrections[0].id, correction_id);
    let prompt = reopened
        .prepare_turn_prompt("You are Atlas.", "Tell me about the agora project")
        .expect("prompt after restart");
    assert!(prompt.contains("Never abbreviate the project name agora"));

    assert!(derive_trigger_terms("The and of", 12).is_empty());
    assert!(parse_correction_extraction("not json").is_empty());
}

#[tokio::test]
async fn correction_extractor_stores_a_standing_instruction() {
    let root = tempfile::tempdir().expect("tempdir");
    let db = Database::open(&root.path().join("atlas.db")).expect("database");
    let user = db
        .append_message(
            MessageRole::User,
            "No, never abbreviate the project name agora.",
            None,
        )
        .expect("user message");
    let provider = Arc::new(ScriptedProvider::new([
        r#"{"corrections":[{"instruction":"Never abbreviate the project name agora","triggerTerms":["agora","project"]}]}"#,
    ]));
    let extractor = CorrectionExtractor::new(provider, "stub");
    let stored = extractor
        .extract_and_store(&db, user.id, "I abbreviated it to AG.")
        .await
        .expect("extract correction");
    assert_eq!(stored.len(), 1);
    assert_eq!(
        stored[0].correction,
        "Never abbreviate the project name agora"
    );
    assert_eq!(
        stored[0].trigger_terms,
        vec!["agora".to_owned(), "project".to_owned()]
    );
    assert_eq!(stored[0].original, "I abbreviated it to AG.");
    assert_eq!(stored[0].source_message_id, Some(user.id));
}

fn create_legacy_atlas_database(path: &std::path::Path) {
    let conn = Connection::open(path).expect("legacy database");
    conn.execute_batch(
        "CREATE TABLE messages (
             id INTEGER PRIMARY KEY, role TEXT NOT NULL, content TEXT NOT NULL
         );
         CREATE TABLE memory_facts (
             id INTEGER PRIMARY KEY, content TEXT NOT NULL,
             category TEXT, source_message_id INTEGER
         );
         CREATE TABLE assistant_corrections (
             id INTEGER PRIMARY KEY, instruction TEXT NOT NULL,
             trigger_terms TEXT NOT NULL, source_message_id INTEGER
         );
         INSERT INTO messages (id, role, content) VALUES
             (1, 'user', 'My name is Sam and I use Neovim.'),
             (2, 'assistant', 'Noted.'),
             (3, 'user', 'No, never abbreviate the project name agora.');
         INSERT INTO memory_facts (id, content, category, source_message_id) VALUES
             (1, 'User is called Sam', 'identity', 1),
             (2, 'User uses Neovim', 'editor', 1),
             (3, 'User has a parrot', 'pet', NULL);
         INSERT INTO assistant_corrections (id, instruction, trigger_terms, source_message_id) VALUES
             (1, 'Never abbreviate the project name agora', 'agora project', 3);",
    )
    .expect("legacy schema and rows");
}

#[test]
fn imports_old_atlas_memory_and_supports_view_edit_delete() {
    let root = tempfile::tempdir().expect("tempdir");
    let legacy_path = root.path().join("old-atlas.db");
    create_legacy_atlas_database(&legacy_path);
    let db = Database::open(&root.path().join("atlas.db")).expect("database");

    let report = db.import_old_atlas(&legacy_path).expect("import legacy");
    assert_eq!(report.messages_imported, 3);
    assert_eq!(report.facts_imported, 2);
    assert_eq!(report.corrections_imported, 1);
    assert_eq!(report.skipped, 1, "unbacked parrot fact must be skipped");

    let messages = db.conversation_messages(None).expect("messages");
    assert_eq!(messages.len(), 3);
    assert_eq!(messages[0].content, "My name is Sam and I use Neovim.");
    assert_eq!(messages[0].metadata.as_deref(), Some("old-atlas:1"));

    let facts = db.list_facts().expect("facts");
    assert_eq!(facts.len(), 2);
    assert_eq!(facts[0].value, "User is called Sam");
    assert_eq!(facts[0].key, "identity");
    assert_eq!(
        facts[0].quote, "My name is Sam and I use Neovim.",
        "legacy fact gets its supporting quote from the old user message"
    );
    assert_eq!(facts[0].source_message_id, Some(messages[0].id));

    let corrections = db.list_corrections().expect("corrections");
    assert_eq!(corrections.len(), 1);
    assert_eq!(
        corrections[0].correction,
        "Never abbreviate the project name agora"
    );
    assert_eq!(
        corrections[0].trigger_terms,
        vec!["agora".to_owned(), "project".to_owned()]
    );
    assert_eq!(corrections[0].source_message_id, Some(messages[2].id));

    let rerun = db.import_old_atlas(&legacy_path).expect("reimport");
    assert_eq!(rerun.messages_imported, 0);
    assert_eq!(rerun.facts_imported, 0);
    assert_eq!(rerun.corrections_imported, 0);
    assert_eq!(rerun.skipped, 1);
    assert_eq!(db.conversation_message_count().expect("count"), 3);
    assert_eq!(db.list_facts().expect("facts").len(), 2);
    assert_eq!(db.list_corrections().expect("corrections").len(), 1);

    let updated = db
        .update_fact(facts[0].id, "identity", "User is called Sam Rivera")
        .expect("update fact")
        .expect("fact exists");
    assert_eq!(updated.value, "User is called Sam Rivera");
    assert!(db.delete_fact(facts[1].id).expect("delete fact"));
    assert!(!db.delete_fact(facts[1].id).expect("delete missing fact"));
    assert_eq!(db.list_facts().expect("facts after delete").len(), 1);

    let updated = db
        .update_correction(corrections[0].id, "Never write agora as AG")
        .expect("update correction")
        .expect("correction exists");
    assert_eq!(updated.correction, "Never write agora as AG");
    assert!(db
        .delete_correction(corrections[0].id)
        .expect("delete correction"));
    assert!(db
        .list_corrections()
        .expect("corrections after delete")
        .is_empty());

    assert!(matches!(
        db.import_old_atlas(&root.path().join("missing.db")),
        Err(MemoryError::Import(_))
    ));
}

#[test]
fn personality_file_is_private_editable_and_tone_adapts_to_rushed_wording() {
    let root = tempfile::tempdir().expect("tempdir");
    let personality_path = root.path().join("config/atlas/personality.md");
    let created = load_or_create_personality(&personality_path).expect("create personality");
    assert_eq!(created, DEFAULT_PERSONALITY.trim());
    let mode = fs::metadata(&personality_path)
        .expect("personality metadata")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600, "personality file must be private");

    // Editing the plain-text file must be respected and never overwritten.
    fs::write(&personality_path, "Speak like a calm engineer.\n").expect("edit personality");
    assert_eq!(
        load_or_create_personality(&personality_path).expect("reload edited"),
        "Speak like a calm engineer."
    );
    save_personality(&personality_path, "Be very direct.").expect("save personality");
    assert_eq!(
        load_or_create_personality(&personality_path).expect("reload saved"),
        "Be very direct."
    );
    assert!(matches!(
        save_personality(&personality_path, "   "),
        Err(MemoryError::InvalidPersonality { .. })
    ));

    assert_eq!(detect_tone("Quick, what's the build status?"), Tone::Rushed);
    assert_eq!(detect_tone("Right now, status?"), Tone::Rushed);
    assert_eq!(
        detect_tone("Please explain the memory subsystem in detail."),
        Tone::Neutral
    );

    let db = Database::open(&root.path().join("atlas.db")).expect("database");
    let rushed = db
        .prepare_turn_prompt("You are Atlas.", "Quick, what's the build status?")
        .expect("rushed prompt");
    assert!(rushed.contains("You are Atlas."));
    assert!(rushed.contains("very short"));
    assert!(rushed.contains("one or two short sentences"));
    let neutral = db
        .prepare_turn_prompt("You are Atlas.", "Explain the memory subsystem in detail.")
        .expect("neutral prompt");
    assert!(neutral.contains("You are Atlas."));
    assert!(!neutral.contains("sounds rushed"));
}
