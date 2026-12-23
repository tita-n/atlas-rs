use std::sync::{Arc, Mutex};

use atlas_llm::{
    AnthropicProvider, CompletionRequest, FinishReason, Message, OpenAiProvider, Provider,
    ProviderError, Role, ATLAS_IDENTITY_INSTRUCTION,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[derive(Debug, Clone)]
struct CapturedRequest {
    method: String,
    path: String,
    headers: Vec<(String, String)>,
    body: String,
}

impl CapturedRequest {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }
}

async fn spawn_mock_server(
    status: u16,
    response_body: &'static str,
    capture: Arc<Mutex<Option<CapturedRequest>>>,
) -> String {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock server");
    let address = listener.local_addr().expect("mock server address");
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("accept connection");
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
        let mut lines = header_text.split("\r\n");
        let request_line = lines.next().expect("request line");
        let mut request_parts = request_line.split_whitespace();
        let method = request_parts.next().expect("method").to_owned();
        let path = request_parts.next().expect("path").to_owned();
        let mut headers = Vec::new();
        let mut content_length = 0_usize;
        for line in lines {
            if line.is_empty() {
                continue;
            }
            if let Some((name, value)) = line.split_once(':') {
                let value = value.trim().to_owned();
                if name.eq_ignore_ascii_case("content-length") {
                    content_length = value.parse().expect("content length");
                }
                headers.push((name.to_owned(), value));
            }
        }

        let mut body = buffer[header_end..].to_vec();
        while body.len() < content_length {
            let read = stream.read(&mut chunk).await.expect("read request body");
            assert!(read > 0, "connection closed before request body completed");
            body.extend_from_slice(&chunk[..read]);
        }
        let body = String::from_utf8(body[..content_length].to_vec()).expect("utf8 body");

        *capture.lock().expect("capture lock") = Some(CapturedRequest {
            method,
            path,
            headers,
            body,
        });

        let reason = match status {
            200 => "OK",
            429 => "Too Many Requests",
            500 => "Internal Server Error",
            _ => "Status",
        };
        let response = format!(
            "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{response_body}",
            response_body.len()
        );
        stream
            .write_all(response.as_bytes())
            .await
            .expect("write response");
        stream.shutdown().await.expect("shutdown stream");
    });
    format!("http://{address}/v1")
}

#[tokio::test]
async fn openai_provider_sends_compatible_request_and_parses_response() {
    let capture = Arc::new(Mutex::new(None));
    let base_url = spawn_mock_server(
        200,
        r#"{
            "id": "chatcmpl-1",
            "object": "chat.completion",
            "created": 1,
            "model": "gpt-test",
            "choices": [{
                "index": 0,
                "message": {"role": "assistant", "content": "Hi there"},
                "finish_reason": "stop"
            }],
            "usage": {"prompt_tokens": 3, "completion_tokens": 2, "total_tokens": 5}
        }"#,
        Arc::clone(&capture),
    )
    .await;

    let provider = OpenAiProvider::new(base_url, "sk-test").expect("openai provider");
    assert_eq!(provider.id(), "openai");
    let request = CompletionRequest {
        model: "gpt-test".to_owned(),
        messages: vec![Message::text(Role::User, "Hello")],
        max_tokens: Some(64),
        temperature: Some(0.0),
        tools: Vec::new(),
    };

    let response = provider.complete(request).await.expect("completion");
    assert_eq!(response.content, "Hi there");
    assert!(response.tool_calls.is_empty());
    assert_eq!(response.finish_reason, FinishReason::Stop);

    let captured = capture
        .lock()
        .expect("capture lock")
        .clone()
        .expect("captured request");
    assert_eq!(captured.method, "POST");
    assert_eq!(captured.path, "/v1/chat/completions");
    assert_eq!(captured.header("authorization"), Some("Bearer sk-test"));
    let sent: serde_json::Value = serde_json::from_str(&captured.body).expect("request body JSON");
    assert_eq!(sent["model"], "gpt-test");
    let messages = sent["messages"].as_array().expect("messages array");
    assert_eq!(messages.len(), 2);
    assert_eq!(messages[0]["role"], "system");
    assert_eq!(messages[0]["content"], ATLAS_IDENTITY_INSTRUCTION);
    assert_eq!(messages[1]["role"], "user");
    assert_eq!(messages[1]["content"], "Hello");
    assert_eq!(sent["max_tokens"], 64);
    assert_eq!(sent["temperature"], 0.0);
}

#[tokio::test]
async fn anthropic_provider_sends_compatible_request_and_parses_response() {
    let capture = Arc::new(Mutex::new(None));
    let base_url = spawn_mock_server(
        200,
        r#"{
            "id": "msg_1",
            "type": "message",
            "role": "assistant",
            "model": "claude-test",
            "content": [
                {"type": "text", "text": "Hello "},
                {"type": "thinking", "thinking": "hidden reasoning"},
                {"type": "text", "text": "from Claude"}
            ],
            "stop_reason": "end_turn",
            "usage": {"input_tokens": 4, "output_tokens": 3}
        }"#,
        Arc::clone(&capture),
    )
    .await;

    let provider = AnthropicProvider::new(base_url, "sk-ant-test").expect("anthropic provider");
    assert_eq!(provider.id(), "anthropic");
    let request = CompletionRequest {
        model: "claude-test".to_owned(),
        messages: vec![
            Message::text(Role::System, "Be concise."),
            Message::text(Role::User, "Hello"),
        ],
        max_tokens: Some(128),
        temperature: None,
        tools: Vec::new(),
    };

    let response = provider.complete(request).await.expect("completion");
    assert_eq!(response.content, "Hello from Claude");
    assert!(response.tool_calls.is_empty());
    assert_eq!(response.finish_reason, FinishReason::Stop);

    let captured = capture
        .lock()
        .expect("capture lock")
        .clone()
        .expect("captured request");
    assert_eq!(captured.method, "POST");
    assert_eq!(captured.path, "/v1/messages");
    assert_eq!(captured.header("x-api-key"), Some("sk-ant-test"));
    assert_eq!(captured.header("anthropic-version"), Some("2023-06-01"));
    assert!(captured.header("authorization").is_none());
    let sent: serde_json::Value = serde_json::from_str(&captured.body).expect("request body JSON");
    assert_eq!(sent["model"], "claude-test");
    assert_eq!(
        sent["system"],
        format!("{ATLAS_IDENTITY_INSTRUCTION}\n\nBe concise.")
    );
    assert_eq!(sent["max_tokens"], 128);
    assert_eq!(
        sent["messages"].as_array().expect("messages array").len(),
        1
    );
    assert_eq!(sent["messages"][0]["role"], "user");
    assert_eq!(sent["messages"][0]["content"], "Hello");
}

#[tokio::test]
async fn provider_trait_objects_are_usable_for_both_implementations() {
    let openai_capture = Arc::new(Mutex::new(None));
    let openai_url = spawn_mock_server(
        200,
        r#"{"choices":[{"index":0,"message":{"role":"assistant","content":"openai"},"finish_reason":"stop"}]}"#,
        Arc::clone(&openai_capture),
    )
    .await;
    let anthropic_capture = Arc::new(Mutex::new(None));
    let anthropic_url = spawn_mock_server(
        200,
        r#"{"content":[{"type":"text","text":"anthropic"}],"stop_reason":"stop_sequence"}"#,
        Arc::clone(&anthropic_capture),
    )
    .await;

    let providers: Vec<Box<dyn Provider>> = vec![
        Box::new(OpenAiProvider::new(openai_url, "key-1").expect("openai provider")),
        Box::new(AnthropicProvider::new(anthropic_url, "key-2").expect("anthropic provider")),
    ];
    let request = CompletionRequest::text("model-test", Role::User, "Hi");
    assert_eq!(
        providers[0]
            .complete(request.clone())
            .await
            .expect("openai")
            .content,
        "openai"
    );
    assert_eq!(
        providers[1]
            .complete(request)
            .await
            .expect("anthropic")
            .content,
        "anthropic"
    );
}

#[tokio::test]
async fn provider_maps_http_errors_to_structured_api_error() {
    let capture = Arc::new(Mutex::new(None));
    let base_url = spawn_mock_server(
        429,
        r#"{"error":{"message":"slow down","type":"rate_limit_error"}}"#,
        capture,
    )
    .await;
    let provider = OpenAiProvider::new(base_url, "sk-test").expect("openai provider");

    let error = provider
        .complete(CompletionRequest::text("gpt-test", Role::User, "Hi"))
        .await
        .expect_err("429 must be an error");
    match error {
        ProviderError::Api {
            status, message, ..
        } => {
            assert_eq!(status, 429);
            assert!(message.contains("slow down"), "message was {message:?}");
        }
        other => panic!("expected API error, got {other:?}"),
    }
}

#[test]
fn message_constructor_preserves_role_and_content() {
    let message = Message::text(Role::Assistant, "ready");
    assert_eq!(message.role, Role::Assistant);
    assert_eq!(message.content, "ready");
}
