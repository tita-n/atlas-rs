use atlas_memory::{Database, MemoryError, MessageRole};
use rusqlite::Connection;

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
