use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use atlas_llm::{
    collect_stream, AnthropicProvider, CompletionRequest, FallbackProvider, FallbackTarget,
    FinishReason, OpenAiProvider, Provider, ProviderError, RetryPolicy, RetryingProvider, Role,
    StreamEvent,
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

enum Reply {
    Json {
        status: u16,
        body: String,
    },
    Chunked {
        chunks: Vec<Vec<u8>>,
        complete: bool,
    },
    Drop,
}

async fn spawn_replies(replies: Vec<Reply>) -> (String, Arc<AtomicUsize>, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock server");
    let address = listener.local_addr().expect("mock server address");
    let attempts = Arc::new(AtomicUsize::new(0));
    let bodies = Arc::new(Mutex::new(Vec::new()));
    let attempts_task = Arc::clone(&attempts);
    let bodies_task = Arc::clone(&bodies);
    tokio::spawn(async move {
        for reply in replies {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let body = read_request(&mut stream).await;
            attempts_task.fetch_add(1, Ordering::SeqCst);
            bodies_task.lock().expect("bodies lock").push(body);
            match reply {
                Reply::Drop => {
                    let _ = stream.shutdown().await;
                }
                Reply::Json { status, body } => {
                    let reason = match status {
                        200 => "OK",
                        429 => "Too Many Requests",
                        500 => "Internal Server Error",
                        _ => "Status",
                    };
                    let response = format!(
                        "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        status,
                        reason,
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(response.as_bytes()).await;
                    let _ = stream.shutdown().await;
                }
                Reply::Chunked { chunks, complete } => {
                    let headers = b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
                    let _ = stream.write_all(headers).await;
                    let _ = stream.flush().await;
                    for chunk in chunks {
                        let prefix = format!("{:x}\r\n", chunk.len());
                        let _ = stream.write_all(prefix.as_bytes()).await;
                        let _ = stream.write_all(&chunk).await;
                        let _ = stream.write_all(b"\r\n").await;
                        let _ = stream.flush().await;
                        tokio::time::sleep(Duration::from_millis(2)).await;
                    }
                    if complete {
                        let _ = stream.write_all(b"0\r\n\r\n").await;
                        let _ = stream.flush().await;
                    }
                    let _ = stream.shutdown().await;
                }
            }
        }
    });
    (format!("http://{address}/v1"), attempts, bodies)
}

fn captured(bodies: &Arc<Mutex<Vec<String>>>) -> Vec<String> {
    bodies.lock().expect("bodies lock").clone()
}

fn openai_success(content: &str) -> String {
    json!({
        "choices": [{
            "index": 0,
            "message": {"role": "assistant", "content": content},
            "finish_reason": "stop"
        }]
    })
    .to_string()
}

fn anthropic_success(content: &str) -> String {
    json!({
        "content": [{"type": "text", "text": content}],
        "stop_reason": "end_turn"
    })
    .to_string()
}

fn openai_sse(content: &str) -> String {
    let event = json!({
        "choices": [{
            "index": 0,
            "delta": {"content": content},
            "finish_reason": "stop"
        }]
    });
    format!("data: {event}\n\ndata: [DONE]\n\n")
}

fn openai_reasoning_event(reasoning: &str) -> String {
    let event = json!({
        "choices": [{
            "index": 0,
            "delta": {"reasoning_content": reasoning},
            "finish_reason": null
        }]
    });
    format!("data: {event}\n\n")
}

fn anthropic_sse(content: &str) -> String {
    let start = json!({
        "type": "content_block_start",
        "index": 0,
        "content_block": {"type": "text", "text": ""}
    });
    let delta = json!({
        "type": "content_block_delta",
        "index": 0,
        "delta": {"type": "text_delta", "text": content}
    });
    let message = json!({
        "type": "message_delta",
        "delta": {"stop_reason": "end_turn"}
    });
    let stop = json!({"type": "message_stop"});
    format!(
        "event: content_block_start\ndata: {start}\n\n\
         event: content_block_delta\ndata: {delta}\n\n\
         event: message_delta\ndata: {message}\n\n\
         event: message_stop\ndata: {stop}\n\n"
    )
}

fn split_bytes(body: &str, size: usize) -> Vec<Vec<u8>> {
    body.as_bytes().chunks(size).map(<[u8]>::to_vec).collect()
}

fn retry_policy() -> RetryPolicy {
    RetryPolicy::new(2).with_backoff(Duration::from_millis(10), Duration::from_millis(20))
}

async fn collect_partial_stream(
    mut stream: atlas_llm::ProviderStream,
) -> (String, bool, Option<ProviderError>) {
    let mut text = String::new();
    let mut done = false;
    let mut error = None;
    while let Some(item) = stream.next().await {
        match item {
            Ok(StreamEvent::TextDelta(delta)) => text.push_str(&delta),
            Ok(StreamEvent::ReasoningDelta(_)) => {}
            Ok(StreamEvent::ToolCallDelta { .. }) => panic!("unexpected tool call delta"),
            Ok(StreamEvent::Done { .. }) => {
                done = true;
            }
            Err(failure) => {
                error = Some(failure);
                break;
            }
        }
    }
    (text, done, error)
}

#[tokio::test]
async fn split_chunk_streams_deliver_exact_text_for_both_providers() {
    let openai_body = concat!(
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"Hel\"},\"finish_reason\":null}]}\n\n",
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"lo é\"},\"finish_reason\":\"stop\"}]}\n\n",
        "data: [DONE]\n\n"
    );
    let (openai_url, openai_attempts, _) = spawn_replies(vec![Reply::Chunked {
        chunks: split_bytes(openai_body, 7),
        complete: true,
    }])
    .await;
    let openai = OpenAiProvider::new(openai_url, "sk-proof").expect("openai provider");
    let stream = openai
        .stream(CompletionRequest::text("gpt-proof", Role::User, "Hi"))
        .await
        .expect("openai stream starts");
    let response = collect_stream(stream)
        .await
        .expect("openai stream completes");
    assert_eq!(response.content, "Hello é");
    assert_eq!(response.finish_reason, FinishReason::Stop);
    assert_eq!(openai_attempts.load(Ordering::SeqCst), 1);

    let anthropic_body = anthropic_sse("Claude é");
    let (anthropic_url, anthropic_attempts, _) = spawn_replies(vec![Reply::Chunked {
        chunks: split_bytes(&anthropic_body, 5),
        complete: true,
    }])
    .await;
    let anthropic =
        AnthropicProvider::new(anthropic_url, "sk-ant-proof").expect("anthropic provider");
    let stream = anthropic
        .stream(CompletionRequest::text("claude-proof", Role::User, "Hi"))
        .await
        .expect("anthropic stream starts");
    let response = collect_stream(stream)
        .await
        .expect("anthropic stream completes");
    assert_eq!(response.content, "Claude é");
    assert_eq!(response.finish_reason, FinishReason::Stop);
    assert_eq!(anthropic_attempts.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn mock_server_http_errors_map_to_structured_provider_errors() {
    let (openai_url, openai_attempts, _) = spawn_replies(vec![Reply::Json {
        status: 429,
        body: json!({"error": {"message": "slow down"}}).to_string(),
    }])
    .await;
    let openai = OpenAiProvider::new(openai_url, "sk-proof").expect("openai provider");
    let error = openai
        .complete(CompletionRequest::text("gpt-proof", Role::User, "Hi"))
        .await
        .expect_err("429 must fail");
    match error {
        ProviderError::Api {
            provider,
            status,
            message,
        } => {
            assert_eq!(provider, "openai");
            assert_eq!(status, 429);
            assert_eq!(message, "slow down");
        }
        other => panic!("expected structured API error, got {other:?}"),
    }
    assert_eq!(openai_attempts.load(Ordering::SeqCst), 1);

    let (anthropic_url, anthropic_attempts, _) = spawn_replies(vec![Reply::Json {
        status: 500,
        body: json!({"error": {"message": "upstream down"}}).to_string(),
    }])
    .await;
    let anthropic =
        AnthropicProvider::new(anthropic_url, "sk-ant-proof").expect("anthropic provider");
    let error = match anthropic
        .stream(CompletionRequest::text("claude-proof", Role::User, "Hi"))
        .await
    {
        Ok(_) => panic!("HTTP 500 must fail before yielding a stream"),
        Err(error) => error,
    };
    match error {
        ProviderError::Api {
            provider,
            status,
            message,
        } => {
            assert_eq!(provider, "anthropic");
            assert_eq!(status, 500);
            assert_eq!(message, "upstream down");
        }
        other => panic!("expected structured API error, got {other:?}"),
    }
    assert_eq!(anthropic_attempts.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn retrying_provider_recovers_from_dropped_connections_for_both_providers() {
    let (openai_url, openai_attempts, _) = spawn_replies(vec![
        Reply::Drop,
        Reply::Json {
            status: 200,
            body: openai_success("recovered-openai"),
        },
    ])
    .await;
    let openai = RetryingProvider::new(
        OpenAiProvider::new(openai_url, "sk-proof").expect("openai provider"),
        retry_policy(),
    );
    let response = openai
        .complete(CompletionRequest::text("gpt-proof", Role::User, "Hi"))
        .await
        .expect("openai retry after dropped connection");
    assert_eq!(response.content, "recovered-openai");
    assert_eq!(openai_attempts.load(Ordering::SeqCst), 2);

    let (anthropic_url, anthropic_attempts, _) = spawn_replies(vec![
        Reply::Drop,
        Reply::Json {
            status: 200,
            body: anthropic_success("recovered-anthropic"),
        },
    ])
    .await;
    let anthropic = RetryingProvider::new(
        AnthropicProvider::new(anthropic_url, "sk-ant-proof").expect("anthropic provider"),
        retry_policy(),
    );
    let response = anthropic
        .complete(CompletionRequest::text("claude-proof", Role::User, "Hi"))
        .await
        .expect("anthropic retry after dropped connection");
    assert_eq!(response.content, "recovered-anthropic");
    assert_eq!(anthropic_attempts.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn mid_stream_dropped_connections_surface_errors_without_fake_completion() {
    let openai_partial = format!(
        "data: {}\n\n",
        json!({
            "choices": [{
                "index": 0,
                "delta": {"content": "partial-openai"},
                "finish_reason": null
            }]
        })
    );
    let (openai_url, openai_attempts, _) = spawn_replies(vec![Reply::Chunked {
        chunks: vec![openai_partial.into_bytes()],
        complete: false,
    }])
    .await;
    let openai = OpenAiProvider::new(openai_url, "sk-proof").expect("openai provider");
    let stream = openai
        .stream(CompletionRequest::text("gpt-proof", Role::User, "Hi"))
        .await
        .expect("stream headers arrive");
    let (text, done, error) = collect_partial_stream(stream).await;
    assert_eq!(text, "partial-openai");
    assert!(!done, "dropped stream must not emit Done");
    assert!(matches!(
        error,
        Some(ProviderError::Stream { .. } | ProviderError::Http(_))
    ));
    assert_eq!(openai_attempts.load(Ordering::SeqCst), 1);

    let anthropic_partial = format!(
        "event: content_block_delta\ndata: {}\n\n",
        json!({
            "type": "content_block_delta",
            "index": 0,
            "delta": {"type": "text_delta", "text": "partial-anthropic"}
        })
    );
    let (anthropic_url, anthropic_attempts, _) = spawn_replies(vec![Reply::Chunked {
        chunks: vec![anthropic_partial.into_bytes()],
        complete: false,
    }])
    .await;
    let anthropic =
        AnthropicProvider::new(anthropic_url, "sk-ant-proof").expect("anthropic provider");
    let stream = anthropic
        .stream(CompletionRequest::text("claude-proof", Role::User, "Hi"))
        .await
        .expect("stream headers arrive");
    let (text, done, error) = collect_partial_stream(stream).await;
    assert_eq!(text, "partial-anthropic");
    assert!(!done, "dropped stream must not emit Done");
    assert!(matches!(
        error,
        Some(ProviderError::Stream { .. } | ProviderError::Http(_))
    ));
    assert_eq!(anthropic_attempts.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn dropped_reasoning_stream_falls_back_without_exposing_failed_reasoning() {
    let primary_chunk = openai_reasoning_event("leaked failed reasoning");
    let (primary_url, primary_attempts, _) = spawn_replies(vec![Reply::Chunked {
        chunks: vec![primary_chunk.into_bytes()],
        complete: false,
    }])
    .await;
    let fallback_chunk = openai_sse("local recovery");
    let (local_url, local_attempts, local_bodies) = spawn_replies(vec![Reply::Chunked {
        chunks: vec![fallback_chunk.into_bytes()],
        complete: true,
    }])
    .await;
    let primary: Arc<dyn Provider> =
        Arc::new(OpenAiProvider::new(primary_url, "sk-primary").expect("primary provider"));
    let local = Arc::new(OpenAiProvider::new(local_url, "local-key").expect("local provider"));
    let provider = FallbackProvider::new(vec![
        FallbackTarget::new(primary),
        FallbackTarget::new(local).with_model("local-model"),
    ])
    .expect("fallback provider");

    let stream = provider
        .stream(CompletionRequest::text("cloud-model", Role::User, "Hi"))
        .await
        .expect("primary setup succeeds");
    let response = collect_stream(stream)
        .await
        .expect("fallback recovers after dropped stream");
    assert_eq!(response.content, "local recovery");
    assert_eq!(response.reasoning, "");
    assert!(!response.content.contains("leaked"));
    assert_eq!(primary_attempts.load(Ordering::SeqCst), 1);
    assert_eq!(local_attempts.load(Ordering::SeqCst), 1);

    let local_bodies = captured(&local_bodies);
    let sent: serde_json::Value =
        serde_json::from_str(&local_bodies[0]).expect("local request JSON");
    assert_eq!(sent["model"], "local-model");
    assert_eq!(sent["stream"], true);
}
