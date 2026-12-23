use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use atlas_llm::{
    collect_stream, AnthropicProvider, CancellationToken, CompletionRequest, FinishReason,
    OpenAiProvider, Provider, ProviderError, RetryPolicy, RetryingProvider, Role,
};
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
    status: u16,
    content_type: &'static str,
    body: String,
}

impl ScriptedResponse {
    fn json(status: u16, body: impl Into<String>) -> Self {
        Self {
            status,
            content_type: "application/json",
            body: body.into(),
        }
    }

    fn sse(body: impl Into<String>) -> Self {
        Self {
            status: 200,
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
            let reason = match response.status {
                200 => "OK",
                400 => "Bad Request",
                429 => "Too Many Requests",
                500 => "Internal Server Error",
                503 => "Service Unavailable",
                _ => "Status",
            };
            let reply = format!(
                "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                response.status,
                reason,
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

fn policy(max_attempts: u32, initial_ms: u64, max_ms: u64) -> RetryPolicy {
    RetryPolicy::new(max_attempts).with_backoff(
        Duration::from_millis(initial_ms),
        Duration::from_millis(max_ms),
    )
}

fn error_body(message: &str) -> String {
    format!("{{\"error\":{{\"message\":\"{message}\",\"type\":\"server_error\"}}}}")
}

fn openai_success(content: &str) -> String {
    format!(
        "{{\"choices\":[{{\"index\":0,\"message\":{{\"role\":\"assistant\",\"content\":\"{content}\"}},\"finish_reason\":\"stop\"}}]}}"
    )
}

fn anthropic_success(content: &str) -> String {
    format!(
        "{{\"content\":[{{\"type\":\"text\",\"text\":\"{content}\"}}],\"stop_reason\":\"end_turn\"}}"
    )
}

#[tokio::test]
async fn retries_transient_errors_with_backoff_until_success_for_both_providers() {
    let (openai_url, openai_attempts, _) = spawn_scripted_server(vec![
        ScriptedResponse::json(500, error_body("first failure")),
        ScriptedResponse::json(429, error_body("rate limited")),
        ScriptedResponse::json(200, openai_success("recovered")),
    ])
    .await;
    let openai = RetryingProvider::new(
        OpenAiProvider::new(openai_url, "sk-retry").expect("openai provider"),
        policy(3, 20, 100),
    );
    let started = Instant::now();
    let response = openai
        .complete(CompletionRequest::text("model", Role::User, "Hi"))
        .await
        .expect("third attempt succeeds");
    assert_eq!(response.content, "recovered");
    assert_eq!(openai_attempts.load(Ordering::SeqCst), 3);
    assert!(started.elapsed() >= Duration::from_millis(50));

    let (anthropic_url, anthropic_attempts, _) = spawn_scripted_server(vec![
        ScriptedResponse::json(503, error_body("unavailable")),
        ScriptedResponse::json(200, anthropic_success("recovered-claude")),
    ])
    .await;
    let anthropic = RetryingProvider::new(
        AnthropicProvider::new(anthropic_url, "sk-ant-retry").expect("anthropic provider"),
        policy(3, 20, 100),
    );
    let started = Instant::now();
    let response = anthropic
        .complete(CompletionRequest::text("model", Role::User, "Hi"))
        .await
        .expect("second attempt succeeds");
    assert_eq!(response.content, "recovered-claude");
    assert_eq!(anthropic_attempts.load(Ordering::SeqCst), 2);
    assert!(started.elapsed() >= Duration::from_millis(15));
}

#[tokio::test]
async fn stops_after_max_attempts_and_returns_last_error() {
    let (url, attempts, _) = spawn_scripted_server(vec![
        ScriptedResponse::json(500, error_body("first")),
        ScriptedResponse::json(500, error_body("second")),
        ScriptedResponse::json(500, error_body("third")),
    ])
    .await;
    let provider = RetryingProvider::new(
        OpenAiProvider::new(url, "sk-retry").expect("openai provider"),
        policy(2, 20, 100),
    );
    let started = Instant::now();
    let error = provider
        .complete(CompletionRequest::text("model", Role::User, "Hi"))
        .await
        .expect_err("all attempts fail");
    match error {
        ProviderError::Api {
            status, message, ..
        } => {
            assert_eq!(status, 500);
            assert!(message.contains("second"), "message was {message:?}");
        }
        other => panic!("expected API error, got {other:?}"),
    }
    assert_eq!(attempts.load(Ordering::SeqCst), 2);
    assert!(started.elapsed() >= Duration::from_millis(15));
    tokio::time::sleep(Duration::from_millis(60)).await;
    assert_eq!(attempts.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn does_not_retry_non_retryable_client_errors() {
    let (url, attempts, _) = spawn_scripted_server(vec![
        ScriptedResponse::json(400, error_body("bad request")),
        ScriptedResponse::json(200, openai_success("should not happen")),
    ])
    .await;
    let provider = RetryingProvider::new(
        OpenAiProvider::new(url, "sk-retry").expect("openai provider"),
        policy(3, 20, 100),
    );
    let error = provider
        .complete(CompletionRequest::text("model", Role::User, "Hi"))
        .await
        .expect_err("400 must not be retried");
    match error {
        ProviderError::Api { status, .. } => assert_eq!(status, 400),
        other => panic!("expected API error, got {other:?}"),
    }
    assert_eq!(attempts.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn cancellation_interrupts_retry_backoff() {
    let (url, attempts, _) = spawn_scripted_server(vec![
        ScriptedResponse::json(500, error_body("retry me")),
        ScriptedResponse::json(200, openai_success("should not happen")),
    ])
    .await;
    let provider = RetryingProvider::new(
        OpenAiProvider::new(url, "sk-retry").expect("openai provider"),
        policy(3, 500, 500),
    );
    let cancel = CancellationToken::new();
    let canceller_token = cancel.clone();
    let canceller = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(40)).await;
        canceller_token.cancel();
    });
    let started = Instant::now();
    let result = tokio::time::timeout(
        Duration::from_secs(1),
        provider.complete_with_cancel(CompletionRequest::text("model", Role::User, "Hi"), cancel),
    )
    .await
    .expect("cancellation during backoff must return promptly");
    assert!(matches!(result, Err(ProviderError::Cancelled)));
    assert!(started.elapsed() < Duration::from_millis(300));
    assert_eq!(attempts.load(Ordering::SeqCst), 1);
    canceller.await.expect("canceller task");
}

#[tokio::test]
async fn retries_stream_start_failures_before_returning_a_stream() {
    let sse_body = concat!(
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"streamed\"},\"finish_reason\":\"stop\"}]}\n\n",
        "data: [DONE]\n\n"
    );
    let (url, attempts, bodies) = spawn_scripted_server(vec![
        ScriptedResponse::json(500, error_body("temporary")),
        ScriptedResponse::sse(sse_body),
    ])
    .await;
    let provider = RetryingProvider::new(
        OpenAiProvider::new(url, "sk-retry").expect("openai provider"),
        policy(3, 20, 100),
    );
    let started = Instant::now();
    let stream = provider
        .stream(CompletionRequest::text("model", Role::User, "Hi"))
        .await
        .expect("stream starts on retry");
    let response = collect_stream(stream)
        .await
        .expect("stream completes after retry");
    assert_eq!(response.content, "streamed");
    assert_eq!(response.finish_reason, FinishReason::Stop);
    assert_eq!(attempts.load(Ordering::SeqCst), 2);
    assert!(started.elapsed() >= Duration::from_millis(15));
    let captured = bodies.lock().expect("bodies lock");
    assert_eq!(captured.len(), 2);
    for body in captured.iter() {
        let sent: serde_json::Value = serde_json::from_str(body).expect("request JSON");
        assert_eq!(sent["stream"], true);
    }
}
