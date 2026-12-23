use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use atlas_llm::{
    collect_stream, AnthropicProvider, CompletionRequest, OpenAiProvider, Provider, ProviderError,
    RetryPolicy, RetryingProvider, Role,
};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

async fn read_request(stream: &mut TcpStream) -> String {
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
        assert!(read > 0, "connection closed before request body complete");
        body.extend_from_slice(&chunk[..read]);
    }
    body.truncate(content_length);
    String::from_utf8(body).expect("utf8 request body")
}

struct ScriptedResponse {
    content_type: &'static str,
    body: String,
}

impl ScriptedResponse {
    fn json(body: impl Into<String>) -> Self {
        Self {
            content_type: "application/json",
            body: body.into(),
        }
    }

    fn sse(body: impl Into<String>) -> Self {
        Self {
            content_type: "text/event-stream",
            body: body.into(),
        }
    }
}

async fn spawn_scripted_server(
    responses: Vec<ScriptedResponse>,
) -> (String, Arc<AtomicUsize>, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind scripted server");
    let address = listener.local_addr().expect("scripted server address");
    let attempts = Arc::new(AtomicUsize::new(0));
    let bodies = Arc::new(Mutex::new(Vec::new()));
    let attempts_task = Arc::clone(&attempts);
    let bodies_task = Arc::clone(&bodies);
    tokio::spawn(async move {
        for response in responses {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let body = read_request(&mut stream).await;
            attempts_task.fetch_add(1, Ordering::SeqCst);
            bodies_task.lock().expect("bodies lock").push(body);
            let reply = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                response.content_type,
                response.body.len(),
                response.body
            );
            let _ = stream.write_all(reply.as_bytes()).await;
            let _ = stream.shutdown().await;
        }
    });
    (format!("http://{address}/v1"), attempts, bodies)
}

fn policy(max_attempts: u32) -> RetryPolicy {
    RetryPolicy::new(max_attempts)
        .with_backoff(Duration::from_millis(20), Duration::from_millis(100))
}

fn openai_answer(content: &str) -> String {
    json!({
        "choices": [{
            "index": 0,
            "message": {"role": "assistant", "content": content},
            "finish_reason": "stop"
        }]
    })
    .to_string()
}

fn openai_reasoning_field(answer: &str) -> String {
    json!({
        "choices": [{
            "index": 0,
            "message": {
                "role": "assistant",
                "content": "",
                "reasoning_content": answer
            },
            "finish_reason": "stop"
        }]
    })
    .to_string()
}

fn anthropic_thinking_only(thinking: &str) -> String {
    json!({
        "content": [{"type": "thinking", "thinking": thinking}],
        "stop_reason": "end_turn"
    })
    .to_string()
}

fn anthropic_answer(content: &str) -> String {
    json!({
        "content": [{"type": "text", "text": content}],
        "stop_reason": "end_turn"
    })
    .to_string()
}

fn openai_event(value: serde_json::Value) -> String {
    format!("data: {value}\n\n")
}

fn openai_reasoning_stream() -> String {
    let mut body = String::new();
    body.push_str(&openai_event(json!({
        "choices": [{
            "index": 0,
            "delta": {"content": "\x3cthinking>leaked "},
            "finish_reason": null
        }]
    })));
    body.push_str(&openai_event(json!({
        "choices": [{
            "index": 0,
            "delta": {"content": "reasoning\x3c/thinking>"},
            "finish_reason": null
        }]
    })));
    body.push_str(&openai_event(json!({
        "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}]
    })));
    body.push_str("data: [DONE]\n\n");
    body
}

fn openai_answer_stream() -> String {
    let mut body = String::new();
    body.push_str(&openai_event(json!({
        "choices": [{
            "index": 0,
            "delta": {"reasoning_content": "kept reasoning"},
            "finish_reason": null
        }]
    })));
    body.push_str(&openai_event(json!({
        "choices": [{
            "index": 0,
            "delta": {"content": "recov"},
            "finish_reason": null
        }]
    })));
    body.push_str(&openai_event(json!({
        "choices": [{
            "index": 0,
            "delta": {"content": "ered"},
            "finish_reason": null
        }]
    })));
    body.push_str(&openai_event(json!({
        "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}]
    })));
    body.push_str("data: [DONE]\n\n");
    body
}

fn anthropic_event(kind: &str, value: serde_json::Value) -> String {
    format!("event: {kind}\ndata: {value}\n\n")
}

fn anthropic_thinking_stream() -> String {
    let mut body = String::new();
    body.push_str(&anthropic_event(
        "content_block_start",
        json!({
            "type": "content_block_start",
            "index": 0,
            "content_block": {"type": "thinking", "thinking": ""}
        }),
    ));
    body.push_str(&anthropic_event(
        "content_block_delta",
        json!({
            "type": "content_block_delta",
            "index": 0,
            "delta": {"type": "thinking_delta", "thinking": "leaked reasoning"}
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
    body
}

fn anthropic_answer_stream() -> String {
    let mut body = String::new();
    body.push_str(&anthropic_event(
        "content_block_start",
        json!({
            "type": "content_block_start",
            "index": 0,
            "content_block": {"type": "thinking", "thinking": ""}
        }),
    ));
    body.push_str(&anthropic_event(
        "content_block_delta",
        json!({
            "type": "content_block_delta",
            "index": 0,
            "delta": {"type": "thinking_delta", "thinking": "kept reasoning"}
        }),
    ));
    body.push_str(&anthropic_event(
        "content_block_start",
        json!({
            "type": "content_block_start",
            "index": 1,
            "content_block": {"type": "text", "text": ""}
        }),
    ));
    body.push_str(&anthropic_event(
        "content_block_delta",
        json!({
            "type": "content_block_delta",
            "index": 1,
            "delta": {"type": "text_delta", "text": "recov"}
        }),
    ));
    body.push_str(&anthropic_event(
        "content_block_delta",
        json!({
            "type": "content_block_delta",
            "index": 1,
            "delta": {"type": "text_delta", "text": "ered"}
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
    body
}

#[tokio::test]
async fn bare_completions_reject_reasoning_only_replies() {
    let inline_only = json!({
        "choices": [{
            "index": 0,
            "message": {
                "role": "assistant",
                "content": "\x3cthinking>leaked reasoning\x3c/thinking>"
            },
            "finish_reason": "stop"
        }]
    })
    .to_string();
    let (openai_url, openai_attempts, _) =
        spawn_scripted_server(vec![ScriptedResponse::json(inline_only)]).await;
    let openai = OpenAiProvider::new(openai_url, "sk-test").expect("openai provider");
    let error = openai
        .complete(CompletionRequest::text("model", Role::User, "Hi"))
        .await
        .expect_err("reasoning-only completion must fail");
    assert!(matches!(
        error,
        ProviderError::ReasoningOnly { provider: "openai" }
    ));
    assert_eq!(openai_attempts.load(Ordering::SeqCst), 1);

    let (anthropic_url, anthropic_attempts, _) =
        spawn_scripted_server(vec![ScriptedResponse::json(anthropic_thinking_only(
            "leaked reasoning",
        ))])
        .await;
    let anthropic =
        AnthropicProvider::new(anthropic_url, "sk-ant-test").expect("anthropic provider");
    let error = anthropic
        .complete(CompletionRequest::text("model", Role::User, "Hi"))
        .await
        .expect_err("reasoning-only completion must fail");
    assert!(matches!(
        error,
        ProviderError::ReasoningOnly {
            provider: "anthropic"
        }
    ));
    assert_eq!(anthropic_attempts.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn reasoning_alongside_a_tool_call_is_a_valid_reply() {
    let body = json!({
        "choices": [{
            "index": 0,
            "message": {
                "role": "assistant",
                "content": "",
                "reasoning_content": "hidden",
                "tool_calls": [{
                    "id": "call_1",
                    "type": "function",
                    "function": {"name": "ping", "arguments": "{\"x\":1}"}
                }]
            },
            "finish_reason": "tool_calls"
        }]
    })
    .to_string();
    let (url, _, _) = spawn_scripted_server(vec![ScriptedResponse::json(body)]).await;
    let provider = OpenAiProvider::new(url, "sk-test").expect("openai provider");
    let response = provider
        .complete(CompletionRequest::text("model", Role::User, "Hi"))
        .await
        .expect("tool call is not reasoning-only");
    assert!(response.content.is_empty());
    assert_eq!(response.tool_calls.len(), 1);
    assert_eq!(response.reasoning, "hidden");
}

#[tokio::test]
async fn retrying_provider_retries_reasoning_only_completions() {
    let (openai_url, openai_attempts, openai_bodies) = spawn_scripted_server(vec![
        ScriptedResponse::json(openai_reasoning_field("leaked reasoning")),
        ScriptedResponse::json(openai_answer("recovered-openai")),
    ])
    .await;
    let openai = RetryingProvider::new(
        OpenAiProvider::new(openai_url, "sk-test").expect("openai provider"),
        policy(3),
    );
    let started = Instant::now();
    let response = openai
        .complete(CompletionRequest::text("model", Role::User, "Hi"))
        .await
        .expect("retry succeeds");
    assert_eq!(response.content, "recovered-openai");
    assert_eq!(response.reasoning, "");
    assert_eq!(openai_attempts.load(Ordering::SeqCst), 2);
    assert!(started.elapsed() >= Duration::from_millis(15));
    for body in openai_bodies.lock().expect("bodies lock").iter() {
        let sent: serde_json::Value = serde_json::from_str(body).expect("request JSON");
        assert_eq!(sent["stream"], serde_json::Value::Null);
    }

    let (anthropic_url, anthropic_attempts, _) = spawn_scripted_server(vec![
        ScriptedResponse::json(anthropic_thinking_only("leaked reasoning")),
        ScriptedResponse::json(anthropic_answer("recovered-anthropic")),
    ])
    .await;
    let anthropic = RetryingProvider::new(
        AnthropicProvider::new(anthropic_url, "sk-ant-test").expect("anthropic provider"),
        policy(3),
    );
    let started = Instant::now();
    let response = anthropic
        .complete(CompletionRequest::text("model", Role::User, "Hi"))
        .await
        .expect("retry succeeds");
    assert_eq!(response.content, "recovered-anthropic");
    assert_eq!(response.reasoning, "");
    assert_eq!(anthropic_attempts.load(Ordering::SeqCst), 2);
    assert!(started.elapsed() >= Duration::from_millis(15));
}

#[tokio::test]
async fn retrying_provider_stops_after_max_reasoning_only_completions() {
    let (url, attempts, _) = spawn_scripted_server(vec![
        ScriptedResponse::json(openai_reasoning_field("first")),
        ScriptedResponse::json(openai_reasoning_field("second")),
    ])
    .await;
    let provider = RetryingProvider::new(
        OpenAiProvider::new(url, "sk-test").expect("openai provider"),
        policy(2),
    );
    let started = Instant::now();
    let error = provider
        .complete(CompletionRequest::text("model", Role::User, "Hi"))
        .await
        .expect_err("all reasoning-only attempts must fail");
    assert!(matches!(
        error,
        ProviderError::ReasoningOnly { provider: "openai" }
    ));
    assert_eq!(attempts.load(Ordering::SeqCst), 2);
    assert!(started.elapsed() >= Duration::from_millis(15));
}

#[tokio::test]
async fn retrying_provider_retries_reasoning_only_openai_stream_without_exposing_it() {
    let (url, attempts, bodies) = spawn_scripted_server(vec![
        ScriptedResponse::sse(openai_reasoning_stream()),
        ScriptedResponse::sse(openai_answer_stream()),
    ])
    .await;
    let provider = RetryingProvider::new(
        OpenAiProvider::new(url, "sk-test").expect("openai provider"),
        policy(3),
    );
    let started = Instant::now();
    let stream = provider
        .stream(CompletionRequest::text("model", Role::User, "Hi"))
        .await
        .expect("stream setup succeeds");
    let response = collect_stream(stream).await.expect("retry succeeds");
    assert_eq!(response.content, "recovered");
    assert_eq!(response.reasoning, "kept reasoning");
    assert!(!response.content.contains("leaked"));
    assert!(!response.reasoning.contains("leaked"));
    assert_eq!(attempts.load(Ordering::SeqCst), 2);
    assert!(started.elapsed() >= Duration::from_millis(15));
    let captured = bodies.lock().expect("bodies lock");
    assert_eq!(captured.len(), 2);
    for body in captured.iter() {
        let sent: serde_json::Value = serde_json::from_str(body).expect("request JSON");
        assert_eq!(sent["stream"], true);
    }
}

#[tokio::test]
async fn retrying_provider_retries_reasoning_only_anthropic_stream_without_exposing_it() {
    let (url, attempts, _) = spawn_scripted_server(vec![
        ScriptedResponse::sse(anthropic_thinking_stream()),
        ScriptedResponse::sse(anthropic_answer_stream()),
    ])
    .await;
    let provider = RetryingProvider::new(
        AnthropicProvider::new(url, "sk-ant-test").expect("anthropic provider"),
        policy(3),
    );
    let started = Instant::now();
    let stream = provider
        .stream(CompletionRequest::text("model", Role::User, "Hi"))
        .await
        .expect("stream setup succeeds");
    let response = collect_stream(stream).await.expect("retry succeeds");
    assert_eq!(response.content, "recovered");
    assert_eq!(response.reasoning, "kept reasoning");
    assert!(!response.content.contains("leaked"));
    assert!(!response.reasoning.contains("leaked"));
    assert_eq!(attempts.load(Ordering::SeqCst), 2);
    assert!(started.elapsed() >= Duration::from_millis(15));
}
