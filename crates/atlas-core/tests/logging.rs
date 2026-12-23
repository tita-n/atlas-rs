use atlas_core::logging::{redact, LogCapture, REDACTED};
use tracing_subscriber::fmt;
use tracing_subscriber::fmt::MakeWriter;

#[test]
fn redacts_common_secret_shapes_and_preserves_context() {
    let raw = concat!(
        "starting request api_key=sk-proj-abcdef1234567890 ",
        "json={\"password\":\"hunter2-secret\",\"note\":\"keep\"} ",
        "header=Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.payload ",
        "standalone using Bearer abcdefghijklmnop ",
        "url=https://alice:topsecret@example.com/path ",
        "standalone sk-ant-api03-abcdefghijklmnop ",
        "github ghp_abcdefghijklmnopqrstuvwxyz123456 ",
        "db password: swordfish"
    );

    let cleaned = redact(raw);

    for leaked in [
        "sk-proj-abcdef1234567890",
        "hunter2-secret",
        "eyJhbGciOiJIUzI1NiJ9.payload",
        "abcdefghijklmnop",
        "topsecret",
        "sk-ant-api03-abcdefghijklmnop",
        "ghp_abcdefghijklmnopqrstuvwxyz123456",
        "swordfish",
    ] {
        assert!(
            !cleaned.contains(leaked),
            "leaked secret {leaked:?} in {cleaned}"
        );
    }
    assert!(cleaned.contains("api_key=[REDACTED]"));
    assert!(cleaned.contains("\"password\":\"[REDACTED]\""));
    assert!(cleaned.contains("\"note\":\"keep\""));
    assert!(cleaned.contains("Authorization: [REDACTED]"));
    assert!(cleaned.contains("using Bearer [REDACTED]"));
    assert!(cleaned.contains("https://alice:[REDACTED]@example.com/path"));
    assert!(cleaned.contains("starting request"));
}

#[test]
fn leaves_ordinary_text_untouched() {
    let raw = "daemon started on socket /run/user/1000/atlas/daemon.sock pid=42";
    assert_eq!(redact(raw), raw);
    assert!(!raw.contains(REDACTED));
}

#[test]
fn structured_json_events_are_redacted_and_remain_valid_json() {
    let capture = LogCapture::new();
    let subscriber = fmt()
        .json()
        .with_ansi(false)
        .with_max_level(tracing::Level::TRACE)
        .with_writer(capture.clone())
        .finish();

    tracing::subscriber::with_default(subscriber, || {
        tracing::info!(
            api_key = "sk-live-abcdefghijklmnop",
            "outbound request token=plain-secret-value"
        );
        tracing::warn!(password = "another-secret", "login retry");
    });
    let output = capture.contents();
    let lines: Vec<&str> = output.lines().filter(|line| !line.is_empty()).collect();
    assert_eq!(lines.len(), 2, "expected two JSON log lines, got {output}");

    for leaked in [
        "sk-live-abcdefghijklmnop",
        "plain-secret-value",
        "another-secret",
    ] {
        assert!(!output.contains(leaked), "leaked {leaked:?} in {output}");
    }

    for line in lines {
        let value: serde_json::Value = serde_json::from_str(line).expect("redacted log is JSON");
        assert!(value.is_object());
        assert!(value
            .get("level")
            .and_then(|level| level.as_str())
            .is_some());
    }
    assert!(output.contains(REDACTED));
}

#[test]
fn split_writes_are_redacted_only_after_complete_line() {
    let capture = LogCapture::new();
    {
        use std::io::Write;
        let mut writer = capture.make_writer();
        writer
            .write_all(b"password=split-sec")
            .expect("first write");
        writer.write_all(b"ret-value\n").expect("second write");
        writer.flush().expect("flush");
    }
    let output = capture.contents();
    assert!(!output.contains("split-secret-value"));
    assert!(output.contains("password=[REDACTED]"));
    assert!(output.ends_with('\n'));
}
