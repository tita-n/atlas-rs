use std::sync::{Arc, Mutex};

use atlas_llm::{
    AnthropicProvider, CompletionRequest, OpenAiProvider, Provider, ReasoningFilter, ReasoningLane,
    Role, StreamEvent,
};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[derive(Debug, Clone)]
struct CapturedRequest {
    #[allow(dead_code)]
    body: String,
}

async fn read_request(stream: &mut tokio::net::TcpStream) -> CapturedRequest {
    let mut buffer = Vec::new();
    let mut chunk = [0_u8; 4096];
    let header_end;
    loop {
        let read = stream.read(&mut chunk).await.expect("read request");
        assert!(read > 0, "connection closed before request headers");
        buffer.extend_from_slice(&chunk[..read]);
        if let Some(position) = buffer.windows(4).position(|w| w == b"\r\n\r\n") {
            header_end = position + 4;
            break;
        }
    }
    let header_text = String::from_utf8(buffer[..header_end].to_vec()).expect("utf8 headers");
    let mut content_length = 0_usize;
    for line in header_text.split("\r\n") {
        if let Some((name, value)) = line.split_once(':') {
            if name.eq_ignore_ascii_case("content-length") {
                content_length = value.trim().parse().expect("content length");
            }
        }
    }
    let mut body = buffer[header_end..].to_vec();
    while body.len() < content_length {
        let read = stream.read(&mut chunk).await.expect("read request body");
        assert!(read > 0, "connection closed before request body");
        body.extend_from_slice(&chunk[..read]);
    }
    CapturedRequest {
        body: String::from_utf8(body[..content_length].to_vec()).expect("utf8 body"),
    }
}

async fn spawn_json_server(
    response_body: &'static str,
    capture: Arc<Mutex<Option<CapturedRequest>>>,
) -> String {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock server");
    let address = listener.local_addr().expect("mock address");
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("accept");
        let captured = read_request(&mut stream).await;
        *capture.lock().expect("capture lock") = Some(captured);
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{response_body}",
            response_body.len()
        );
        stream
            .write_all(response.as_bytes())
            .await
            .expect("write response");
        stream.shutdown().await.expect("shutdown");
    });
    format!("http://{address}/v1")
}

async fn spawn_sse_server(body: &[u8], split: usize) -> String {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock server");
    let address = listener.local_addr().expect("mock address");
    let pieces: Vec<Vec<u8>> = {
        let mut pieces = Vec::new();
        let mut offset = 0;
        while offset < body.len() {
            let end = (offset + split).min(body.len());
            pieces.push(body[offset..end].to_vec());
            offset = end;
        }
        pieces
    };
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("accept");
        read_request(&mut stream).await;
        stream
            .write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
            )
            .await
            .expect("write headers");
        for piece in pieces {
            let prefix = format!("{:x}\r\n", piece.len());
            stream
                .write_all(prefix.as_bytes())
                .await
                .expect("write chunk size");
            stream.write_all(&piece).await.expect("write chunk body");
            stream.write_all(b"\r\n").await.expect("write chunk end");
            stream.flush().await.expect("flush chunk");
        }
        stream
            .write_all(b"0\r\n\r\n")
            .await
            .expect("write final chunk");
        stream.shutdown().await.expect("shutdown");
    });
    format!("http://{address}/v1")
}

fn run_filter(input: &str, chunk_size: usize) -> (String, String) {
    let mut filter = ReasoningFilter::new();
    let mut visible = String::new();
    let mut reasoning = String::new();
    for chunk in input.as_bytes().chunks(chunk_size) {
        let chunk = std::str::from_utf8(chunk).expect("ascii test input");
        for delta in filter.push(chunk) {
            match delta.lane {
                ReasoningLane::Text => visible.push_str(&delta.text),
                ReasoningLane::Reasoning => reasoning.push_str(&delta.text),
            }
        }
    }
    for delta in filter.finish() {
        match delta.lane {
            ReasoningLane::Text => visible.push_str(&delta.text),
            ReasoningLane::Reasoning => reasoning.push_str(&delta.text),
        }
    }
    assert_eq!(reasoning, filter.reasoning());
    (visible, reasoning)
}

#[test]
fn reasoning_filter_strips_all_tag_forms_across_every_chunk_boundary() {
    let complete = "Before \x3cthinking>secret plan\x3c/thinking>After";
    let complete_underscore = "Before \x3cthinking>secret\x3c/thinking>After";
    let unclosed = "Before \x3cthinking>unfinished secret";
    let lone_close = "Visible \x3c/thinking>After";
    let only_close = "\x3c/thinking>Only answer";
    let upper = "A \x3c THINK >inner\x3c/ THINK >B";
    let namespaced = "A \x3cmm:think>inner\x3c/mm:think>B";
    let unrelated = "A \x3cthinker>kept\x3c/thinker> \x3cwidget>ok\x3c/widget>";
    let multiple =
        "First \x3cthinking>one\x3c/thinking> middle \x3cthinking>two\x3c/thinking> last";

    let cases: &[(&str, &str, &str)] = &[
        (complete, "Before After", "secret plan"),
        (complete_underscore, "Before After", "secret"),
        (unclosed, "Before ", "unfinished secret"),
        (lone_close, "Visible After", ""),
        (only_close, "Only answer", ""),
        (upper, "A B", "inner"),
        (namespaced, "A B", "inner"),
        (unrelated, unrelated, ""),
        (multiple, "First  middle  last", "onetwo"),
    ];

    for (input, expected_visible, expected_reasoning) in cases {
        for size in [1, 2, 3, 5, 11, input.len()] {
            let (visible, reasoning) = run_filter(input, size);
            assert_eq!(
                &visible, expected_visible,
                "visible mismatch for {input:?} chunk size {size}"
            );
            assert_eq!(
                &reasoning, expected_reasoning,
                "reasoning mismatch for {input:?} chunk size {size}"
            );
        }
    }
}

#[tokio::test]
async fn openai_completion_separates_reasoning_fields_and_inline_blocks() {
    let capture = Arc::new(Mutex::new(None));
    let base_url = spawn_json_server(
        r#"{
            "choices": [{
                "message": {
                    "role": "assistant",
                    "content": "Before \u003cthinking>inline hidden\u003c/thinking>After",
                    "reasoning_content": "field hidden"
                },
                "finish_reason": "stop"
            }]
        }"#,
        Arc::clone(&capture),
    )
    .await;
    let provider = OpenAiProvider::new(base_url, "sk-test").expect("provider");
    let response = provider
        .complete(CompletionRequest::text("gpt-test", Role::User, "Hi"))
        .await
        .expect("completion");
    assert_eq!(response.content, "Before After");
    assert!(!response.content.contains("hidden"));
    assert!(response.reasoning.contains("inline hidden"));
    assert!(response.reasoning.contains("field hidden"));
    assert!(capture
        .lock()
        .expect("capture lock")
        .as_ref()
        .expect("captured")
        .body
        .contains("gpt-test"));
}

#[tokio::test]
async fn openai_completion_accepts_reasoning_alias_instead_of_reasoning_content() {
    let capture = Arc::new(Mutex::new(None));
    let base_url = spawn_json_server(
        r#"{
            "choices": [{
                "message": {
                    "role": "assistant",
                    "content": "Answer",
                    "reasoning": "alias hidden"
                },
                "finish_reason": "stop"
            }]
        }"#,
        Arc::clone(&capture),
    )
    .await;
    let provider = OpenAiProvider::new(base_url, "sk-test").expect("provider");
    let response = provider
        .complete(CompletionRequest::text("gpt-test", Role::User, "Hi"))
        .await
        .expect("completion");
    assert_eq!(response.content, "Answer");
    assert_eq!(response.reasoning, "alias hidden");
}

#[tokio::test]
async fn anthropic_completion_separates_thinking_blocks_and_inline_tags() {
    let capture = Arc::new(Mutex::new(None));
    let base_url = spawn_json_server(
        r#"{
            "content": [
                {"type": "thinking", "thinking": "block hidden"},
                {"type": "text", "text": "Before \u003cthinking>inline hidden\u003c/thinking>After"}
            ],
            "stop_reason": "end_turn"
        }"#,
        Arc::clone(&capture),
    )
    .await;
    let provider = AnthropicProvider::new(base_url, "sk-ant-test").expect("provider");
    let response = provider
        .complete(CompletionRequest::text("claude-test", Role::User, "Hi"))
        .await
        .expect("completion");
    assert_eq!(response.content, "Before After");
    assert!(!response.content.contains("hidden"));
    assert!(response.reasoning.contains("block hidden"));
    assert!(response.reasoning.contains("inline hidden"));
    assert!(capture
        .lock()
        .expect("capture lock")
        .as_ref()
        .expect("captured")
        .body
        .contains("claude-test"));
}

fn openai_event(value: serde_json::Value) -> String {
    format!("data: {value}\n\n")
}

fn anthropic_event(kind: &str, value: serde_json::Value) -> String {
    format!("event: {kind}\ndata: {value}\n\n")
}

#[tokio::test]
async fn openai_stream_suppresses_split_inline_reasoning_and_emits_reasoning_lane() {
    let mut body = String::new();
    for (content, reasoning) in [
        ("A \x3cthi", None),
        ("nk>hidden\x3c/th", None),
        ("ink>B", Some("field stream hidden")),
        (" C\x3c/thinking>D", None),
        (" \x3cthinking>unfinished", None),
    ] {
        let mut delta = json!({"content": content});
        if let Some(reasoning) = reasoning {
            delta["reasoning_content"] = json!(reasoning);
        }
        body.push_str(&openai_event(json!({
            "choices": [{
                "index": 0,
                "delta": delta,
                "finish_reason": null
            }]
        })));
    }
    body.push_str(&openai_event(json!({
        "choices": [{
            "index": 0,
            "delta": {},
            "finish_reason": "stop"
        }]
    })));
    body.push_str("data: [DONE]\n\n");

    let base_url = spawn_sse_server(body.as_bytes(), 7).await;
    let provider = OpenAiProvider::new(base_url, "sk-test").expect("provider");
    let mut stream = provider
        .stream(CompletionRequest::text("gpt-test", Role::User, "Hi"))
        .await
        .expect("stream");
    let mut text = String::new();
    let mut reasoning = String::new();
    while let Some(event) = stream.next().await {
        match event.expect("stream event") {
            StreamEvent::TextDelta(delta) => text.push_str(&delta),
            StreamEvent::ReasoningDelta(delta) => reasoning.push_str(&delta),
            StreamEvent::ToolCallDelta { .. } => panic!("unexpected tool call"),
            StreamEvent::Done { .. } => {}
        }
    }
    assert_eq!(text, "A B CD ");
    assert!(!text.contains("hidden"));
    assert!(reasoning.contains("hidden"));
    assert!(reasoning.contains("unfinished"));
    assert!(reasoning.contains("field stream hidden"));
}

#[tokio::test]
async fn anthropic_stream_separates_thinking_deltas_and_split_inline_tags() {
    let mut body = String::new();
    body.push_str(&anthropic_event(
        "content_block_start",
        json!({
            "type": "content_block_start",
            "index": 0,
            "content_block": {"type": "text", "text": ""}
        }),
    ));
    body.push_str(&anthropic_event(
        "content_block_delta",
        json!({
            "type": "content_block_delta",
            "index": 0,
            "delta": {"type": "text_delta", "text": "Hi \x3cthink"}
        }),
    ));
    body.push_str(&anthropic_event(
        "content_block_delta",
        json!({
            "type": "content_block_delta",
            "index": 1,
            "delta": {"type": "thinking_delta", "thinking": "separate hidden"}
        }),
    ));
    body.push_str(&anthropic_event(
        "content_block_delta",
        json!({
            "type": "content_block_delta",
            "index": 0,
            "delta": {"type": "text_delta", "text": ">secret reasoning\x3c/thinking> there"}
        }),
    ));
    body.push_str(&anthropic_event(
        "message_delta",
        json!({
            "type": "message_delta",
            "delta": {"stop_reason": "end_turn"}
        }),
    ));
    body.push_str(&anthropic_event(
        "message_stop",
        json!({"type": "message_stop"}),
    ));

    let base_url = spawn_sse_server(body.as_bytes(), 5).await;
    let provider = AnthropicProvider::new(base_url, "sk-ant-test").expect("provider");
    let mut stream = provider
        .stream(CompletionRequest::text("claude-test", Role::User, "Hi"))
        .await
        .expect("stream");
    let mut text = String::new();
    let mut reasoning = String::new();
    while let Some(event) = stream.next().await {
        match event.expect("stream event") {
            StreamEvent::TextDelta(delta) => text.push_str(&delta),
            StreamEvent::ReasoningDelta(delta) => reasoning.push_str(&delta),
            StreamEvent::ToolCallDelta { .. } => panic!("unexpected tool call"),
            StreamEvent::Done { .. } => {}
        }
    }
    assert_eq!(text, "Hi  there");
    assert!(!text.contains("hidden"));
    assert!(!text.contains("secret"));
    assert!(reasoning.contains("separate hidden"));
    assert!(reasoning.contains("secret reasoning"));
}
