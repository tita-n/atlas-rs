use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use atlas_llm::{
    collect_stream, AnthropicProvider, CancellationToken, CompletionRequest, FallbackProvider,
    FallbackTarget, OpenAiProvider, Provider, ProviderError, Role, StreamEvent,
    ATLAS_IDENTITY_INSTRUCTION,
};
use serde_json::{json, Value};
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

enum ScriptedReply {
    Json { status: u16, body: String },
    Sse { body: String },
    DropConnection,
    AbortedStream,
    Stall { duration: Duration, body: String },
}

impl ScriptedReply {
    fn json(status: u16, body: impl Into<String>) -> Self {
        Self::Json {
            status,
            body: body.into(),
        }
    }

    fn sse(body: impl Into<String>) -> Self {
        Self::Sse { body: body.into() }
    }
}

async fn spawn_scripted_server(
    replies: Vec<ScriptedReply>,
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
        for reply in replies {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let body = read_request(&mut stream).await;
            attempts_task.fetch_add(1, Ordering::SeqCst);
            bodies_task.lock().expect("bodies lock").push(body);
            match reply {
                ScriptedReply::DropConnection => {
                    let _ = stream.shutdown().await;
                }
                ScriptedReply::AbortedStream => {
                    let header = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: 64\r\nConnection: close\r\n\r\n";
                    let _ = stream.write_all(header.as_bytes()).await;
                    let _ = stream.shutdown().await;
                }
                ScriptedReply::Stall { duration, body } => {
                    tokio::time::sleep(duration).await;
                    let reply = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(reply.as_bytes()).await;
                    let _ = stream.shutdown().await;
                }
                ScriptedReply::Json { status, body } => {
                    let reason = match status {
                        200 => "OK",
                        401 => "Unauthorized",
                        503 => "Service Unavailable",
                        _ => "Status",
                    };
                    let reply = format!(
                        "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        status,
                        reason,
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(reply.as_bytes()).await;
                    let _ = stream.shutdown().await;
                }
                ScriptedReply::Sse { body } => {
                    let reply = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(reply.as_bytes()).await;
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

fn error_body(message: &str) -> String {
    json!({"error": {"message": message, "type": "error"}}).to_string()
}

fn openai_sse(content: &str) -> String {
    let first = json!({
        "choices": [{
            "index": 0,
            "delta": {"content": content},
            "finish_reason": "stop"
        }]
    });
    format!("data: {first}\n\ndata: [DONE]\n\n")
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

fn parse_body(body: &str) -> Value {
    serde_json::from_str(body).expect("request body JSON")
}

fn provider_arc<P: Provider + 'static>(provider: P) -> Arc<dyn Provider> {
    Arc::new(provider)
}

#[test]
fn rejects_empty_fallback_configuration_and_blank_model_overrides() {
    let error = FallbackProvider::new(Vec::<FallbackTarget>::new())
        .expect_err("an empty fallback chain is invalid");
    assert!(matches!(error, ProviderError::InvalidConfig(_)));

    let provider =
        provider_arc(OpenAiProvider::new("http://127.0.0.1:1/v1", "sk-test").expect("provider"));
    let error = FallbackProvider::new(vec![FallbackTarget::new(provider).with_model("   ")])
        .expect_err("blank model override is invalid");
    assert!(matches!(error, ProviderError::InvalidConfig(_)));
}

#[tokio::test]
async fn falls_back_to_local_model_after_network_drop() {
    let (cloud_url, cloud_attempts, cloud_bodies) =
        spawn_scripted_server(vec![ScriptedReply::DropConnection]).await;
    let (local_url, local_attempts, local_bodies) =
        spawn_scripted_server(vec![ScriptedReply::json(
            200,
            openai_success("local answer"),
        )])
        .await;
    let cloud = provider_arc(OpenAiProvider::new(cloud_url, "sk-cloud").expect("cloud provider"));
    let local = provider_arc(OpenAiProvider::new(local_url, "local-key").expect("local provider"));
    let provider = FallbackProvider::new(vec![
        FallbackTarget::new(cloud),
        FallbackTarget::new(local).with_model("local-model"),
    ])
    .expect("fallback provider");

    let response = provider
        .complete(CompletionRequest::text(
            "cloud-model",
            Role::User,
            "Hello from fallback",
        ))
        .await
        .expect("local fallback answers");
    assert_eq!(response.content, "local answer");
    assert_eq!(cloud_attempts.load(Ordering::SeqCst), 1);
    assert_eq!(local_attempts.load(Ordering::SeqCst), 1);

    let cloud_bodies = captured(&cloud_bodies);
    let cloud_sent = parse_body(&cloud_bodies[0]);
    assert_eq!(cloud_sent["model"], "cloud-model");

    let local_bodies = captured(&local_bodies);
    let local_sent = parse_body(&local_bodies[0]);
    assert_eq!(local_sent["model"], "local-model");
    let messages = local_sent["messages"].as_array().expect("messages array");
    assert_eq!(messages.len(), 2);
    assert_eq!(messages[0]["role"], "system");
    assert_eq!(messages[0]["content"], ATLAS_IDENTITY_INSTRUCTION);
    assert_eq!(messages[1]["role"], "user");
    assert_eq!(messages[1]["content"], "Hello from fallback");
}

#[tokio::test]
async fn falls_back_to_another_provider_when_primary_is_unavailable() {
    let (primary_url, primary_attempts, _) =
        spawn_scripted_server(vec![ScriptedReply::json(503, error_body("overloaded"))]).await;
    let (fallback_url, fallback_attempts, fallback_bodies) =
        spawn_scripted_server(vec![ScriptedReply::json(
            200,
            anthropic_success("fallback claude"),
        )])
        .await;
    let primary =
        provider_arc(OpenAiProvider::new(primary_url, "sk-primary").expect("primary provider"));
    let fallback = provider_arc(
        AnthropicProvider::new(fallback_url, "sk-ant-fallback").expect("fallback provider"),
    );
    let provider = FallbackProvider::new(vec![
        FallbackTarget::new(primary),
        FallbackTarget::new(fallback),
    ])
    .expect("fallback provider");

    let response = provider
        .complete(CompletionRequest::text(
            "primary-model",
            Role::User,
            "Hello providers",
        ))
        .await
        .expect("fallback provider answers");
    assert_eq!(response.content, "fallback claude");
    assert_eq!(primary_attempts.load(Ordering::SeqCst), 1);
    assert_eq!(fallback_attempts.load(Ordering::SeqCst), 1);

    let fallback_bodies = captured(&fallback_bodies);
    let sent = parse_body(&fallback_bodies[0]);
    assert_eq!(sent["model"], "primary-model");
    assert_eq!(sent["system"], ATLAS_IDENTITY_INSTRUCTION);
}

#[tokio::test]
async fn falls_back_after_a_network_timeout() {
    let (primary_url, primary_attempts, _) = spawn_scripted_server(vec![ScriptedReply::Stall {
        duration: Duration::from_secs(1),
        body: openai_success("too late"),
    }])
    .await;
    let (fallback_url, fallback_attempts, _) = spawn_scripted_server(vec![ScriptedReply::json(
        200,
        openai_success("after timeout"),
    )])
    .await;
    let primary = provider_arc(
        OpenAiProvider::new(primary_url, "sk-primary")
            .expect("primary provider")
            .with_timeout(Duration::from_millis(50)),
    );
    let fallback =
        provider_arc(OpenAiProvider::new(fallback_url, "local-key").expect("fallback provider"));
    let provider = FallbackProvider::new(vec![
        FallbackTarget::new(primary),
        FallbackTarget::new(fallback),
    ])
    .expect("fallback provider");

    let started = Instant::now();
    let response = provider
        .complete(CompletionRequest::text("model", Role::User, "Hi"))
        .await
        .expect("fallback answers after timeout");
    assert_eq!(response.content, "after timeout");
    assert_eq!(primary_attempts.load(Ordering::SeqCst), 1);
    assert_eq!(fallback_attempts.load(Ordering::SeqCst), 1);
    assert!(started.elapsed() >= Duration::from_millis(30));
    assert!(started.elapsed() < Duration::from_millis(500));
}

#[tokio::test]
async fn does_not_fall_back_on_client_errors() {
    let (primary_url, primary_attempts, _) =
        spawn_scripted_server(vec![ScriptedReply::json(401, error_body("bad key"))]).await;
    let (fallback_url, fallback_attempts, _) = spawn_scripted_server(vec![ScriptedReply::json(
        200,
        anthropic_success("should not happen"),
    )])
    .await;
    let primary =
        provider_arc(OpenAiProvider::new(primary_url, "sk-primary").expect("primary provider"));
    let fallback = provider_arc(
        AnthropicProvider::new(fallback_url, "sk-ant-fallback").expect("fallback provider"),
    );
    let provider = FallbackProvider::new(vec![
        FallbackTarget::new(primary),
        FallbackTarget::new(fallback),
    ])
    .expect("fallback provider");

    let error = provider
        .complete(CompletionRequest::text("model", Role::User, "Hi"))
        .await
        .expect_err("401 must be surfaced");
    assert!(matches!(error, ProviderError::Api { status: 401, .. }));
    assert_eq!(primary_attempts.load(Ordering::SeqCst), 1);
    assert_eq!(fallback_attempts.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn cancellation_during_primary_does_not_fall_back() {
    let (primary_url, primary_attempts, _) = spawn_scripted_server(vec![ScriptedReply::Stall {
        duration: Duration::from_secs(1),
        body: openai_success("too late"),
    }])
    .await;
    let (fallback_url, fallback_attempts, _) = spawn_scripted_server(vec![ScriptedReply::json(
        200,
        openai_success("should not happen"),
    )])
    .await;
    let primary =
        provider_arc(OpenAiProvider::new(primary_url, "sk-primary").expect("primary provider"));
    let fallback =
        provider_arc(OpenAiProvider::new(fallback_url, "local-key").expect("fallback provider"));
    let provider = FallbackProvider::new(vec![
        FallbackTarget::new(primary),
        FallbackTarget::new(fallback),
    ])
    .expect("fallback provider");
    let cancel = CancellationToken::new();
    let cancel_task = cancel.clone();
    let attempts_watch = Arc::clone(&primary_attempts);
    let canceller = tokio::spawn(async move {
        loop {
            if attempts_watch.load(Ordering::SeqCst) > 0 {
                cancel_task.cancel();
                return;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    });

    let started = Instant::now();
    let result = tokio::time::timeout(
        Duration::from_secs(1),
        provider.complete_with_cancel(CompletionRequest::text("model", Role::User, "Hi"), cancel),
    )
    .await
    .expect("cancellation must return promptly");
    assert!(matches!(result, Err(ProviderError::Cancelled)));
    assert!(started.elapsed() < Duration::from_millis(500));
    canceller.await.expect("canceller task");
    assert_eq!(primary_attempts.load(Ordering::SeqCst), 1);
    assert_eq!(fallback_attempts.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn streaming_falls_back_when_primary_setup_fails() {
    let (primary_url, primary_attempts, primary_bodies) =
        spawn_scripted_server(vec![ScriptedReply::json(503, error_body("unavailable"))]).await;
    let (fallback_url, fallback_attempts, fallback_bodies) =
        spawn_scripted_server(vec![ScriptedReply::sse(anthropic_sse("stream fallback"))]).await;
    let primary =
        provider_arc(OpenAiProvider::new(primary_url, "sk-primary").expect("primary provider"));
    let fallback = provider_arc(
        AnthropicProvider::new(fallback_url, "sk-ant-fallback").expect("fallback provider"),
    );
    let provider = FallbackProvider::new(vec![
        FallbackTarget::new(primary),
        FallbackTarget::new(fallback),
    ])
    .expect("fallback provider");

    let stream = provider
        .stream(CompletionRequest::text("stream-model", Role::User, "Hi"))
        .await
        .expect("fallback stream starts");
    let response = collect_stream(stream)
        .await
        .expect("fallback stream completes");
    assert_eq!(response.content, "stream fallback");
    assert_eq!(primary_attempts.load(Ordering::SeqCst), 1);
    assert_eq!(fallback_attempts.load(Ordering::SeqCst), 1);
    let primary_bodies = captured(&primary_bodies);
    assert_eq!(parse_body(&primary_bodies[0])["stream"], true);
    let fallback_bodies = captured(&fallback_bodies);
    assert_eq!(parse_body(&fallback_bodies[0])["stream"], true);
}

#[tokio::test]
async fn streaming_falls_back_to_local_model_when_connection_drops_before_first_event() {
    let (primary_url, primary_attempts, _) =
        spawn_scripted_server(vec![ScriptedReply::AbortedStream]).await;
    let (local_url, local_attempts, local_bodies) =
        spawn_scripted_server(vec![ScriptedReply::sse(openai_sse("local stream"))]).await;
    let primary =
        provider_arc(OpenAiProvider::new(primary_url, "sk-primary").expect("primary provider"));
    let local = provider_arc(OpenAiProvider::new(local_url, "local-key").expect("local provider"));
    let provider = FallbackProvider::new(vec![
        FallbackTarget::new(primary),
        FallbackTarget::new(local).with_model("local-stream-model"),
    ])
    .expect("fallback provider");

    let stream = provider
        .stream(CompletionRequest::text(
            "cloud-stream-model",
            Role::User,
            "Hi",
        ))
        .await
        .expect("stream setup succeeds on primary");
    let response = collect_stream(stream)
        .await
        .expect("fallback stream answers after primary drop");
    assert_eq!(response.content, "local stream");
    assert_eq!(primary_attempts.load(Ordering::SeqCst), 1);
    assert_eq!(local_attempts.load(Ordering::SeqCst), 1);
    let local_bodies = captured(&local_bodies);
    let sent = parse_body(&local_bodies[0]);
    assert_eq!(sent["model"], "local-stream-model");
    assert_eq!(sent["stream"], true);
}

#[tokio::test]
async fn streaming_does_not_replay_after_visible_output_started() {
    let partial = format!(
        "data: {}\n\n",
        json!({
            "choices": [{
                "index": 0,
                "delta": {"content": "partial"},
                "finish_reason": null
            }]
        })
    );
    let (primary_url, primary_attempts, _) =
        spawn_scripted_server(vec![ScriptedReply::sse(partial)]).await;
    let (fallback_url, fallback_attempts, _) =
        spawn_scripted_server(vec![ScriptedReply::sse(openai_sse("should not happen"))]).await;
    let primary =
        provider_arc(OpenAiProvider::new(primary_url, "sk-primary").expect("primary provider"));
    let fallback =
        provider_arc(OpenAiProvider::new(fallback_url, "local-key").expect("fallback provider"));
    let provider = FallbackProvider::new(vec![
        FallbackTarget::new(primary),
        FallbackTarget::new(fallback),
    ])
    .expect("fallback provider");

    let mut stream = provider
        .stream(CompletionRequest::text("model", Role::User, "Hi"))
        .await
        .expect("stream starts");
    match stream.next().await {
        Some(Ok(StreamEvent::TextDelta(text))) => assert_eq!(text, "partial"),
        other => panic!("expected partial text delta, got {other:?}"),
    }
    let error = stream
        .next()
        .await
        .expect("stream failure after partial output")
        .expect_err("partial stream must fail rather than replay");
    assert!(matches!(error, ProviderError::Stream { .. }));
    assert_eq!(primary_attempts.load(Ordering::SeqCst), 1);
    assert_eq!(fallback_attempts.load(Ordering::SeqCst), 0);
}
