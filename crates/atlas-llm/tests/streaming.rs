use std::sync::{Arc, Mutex};

use atlas_llm::{
    collect_stream, AnthropicProvider, CompletionRequest, FinishReason, OpenAiProvider, Provider,
    ProviderError, Role, StreamEvent,
};
use serde_json::json;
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

async fn spawn_streaming_server(
    status: u16,
    chunks: Vec<Vec<u8>>,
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

        if status == 200 {
            stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
                )
                .await
                .expect("write headers");
            for piece in chunks {
                let prefix = format!("{:x}\r\n", piece.len());
                stream
                    .write_all(prefix.as_bytes())
                    .await
                    .expect("write chunk size");
                stream.write_all(&piece).await.expect("write chunk body");
                stream.write_all(b"\r\n").await.expect("write chunk end");
                stream.flush().await.expect("flush chunk");
                tokio::time::sleep(std::time::Duration::from_millis(2)).await;
            }
            stream
                .write_all(b"0\r\n\r\n")
                .await
                .expect("write final chunk");
        } else {
            let reason = if status == 500 {
                "Internal Server Error"
            } else {
                "Status"
            };
            let body = "{\"error\":{\"message\":\"upstream failed\",\"type\":\"server_error\"}}";
            let response = format!(
                "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            stream
                .write_all(response.as_bytes())
                .await
                .expect("write error response");
        }
        stream.shutdown().await.expect("shutdown stream");
    });
    format!("http://{address}/v1")
}

fn split_at_byte_boundaries(body: &[u8], cut: usize) -> Vec<Vec<u8>> {
    let mut pieces = Vec::new();
    let mut start = 0;
    for boundary in [cut, cut + 7, cut + 19, cut + 31] {
        if boundary > start && boundary < body.len() {
            pieces.push(body[start..boundary].to_vec());
            start = boundary;
        }
    }
    if start < body.len() {
        pieces.push(body[start..].to_vec());
    }
    pieces
}

async fn collect_events(stream: &mut atlas_llm::ProviderStream) -> Vec<StreamEvent> {
    let mut events = Vec::new();
    while let Some(item) = stream.next().await {
        events.push(item.expect("stream event"));
    }
    events
}

#[tokio::test]
async fn openai_stream_yields_split_text_deltas_and_done() {
    let body = concat!(
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"content\":\"Hel\"},\"finish_reason\":null}]}\n\n",
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"lo \"},\"finish_reason\":null}]}\n\n",
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"é\"},\"finish_reason\":\"stop\"}]}\n\n",
        "data: [DONE]\n\n"
    );
    let multibyte = body.find('é').expect("multibyte character") + 1;
    let chunks = split_at_byte_boundaries(body.as_bytes(), multibyte);
    let capture = Arc::new(Mutex::new(None));
    let base_url = spawn_streaming_server(200, chunks, Arc::clone(&capture)).await;

    let provider = OpenAiProvider::new(base_url, "sk-stream").expect("openai provider");
    let request = CompletionRequest::text("gpt-stream", Role::User, "Hello");
    let mut stream = provider.stream(request).await.expect("openai stream");
    let events = collect_events(&mut stream).await;

    let mut text = String::new();
    let mut done = None;
    for event in events {
        match event {
            StreamEvent::TextDelta(delta) => text.push_str(&delta),
            StreamEvent::ReasoningDelta(_) => {
                panic!("text-only stream must not emit reasoning deltas")
            }
            StreamEvent::Done { finish_reason } => done = Some(finish_reason),
            StreamEvent::ToolCallDelta { .. } => {
                panic!("text-only stream must not emit tool call deltas")
            }
        }
    }
    assert_eq!(text, "Hello é");
    assert_eq!(done, Some(FinishReason::Stop));

    let captured = capture
        .lock()
        .expect("capture lock")
        .clone()
        .expect("captured request");
    assert_eq!(captured.method, "POST");
    assert_eq!(captured.path, "/v1/chat/completions");
    assert_eq!(captured.header("authorization"), Some("Bearer sk-stream"));
    let sent: serde_json::Value = serde_json::from_str(&captured.body).expect("request body JSON");
    assert_eq!(sent["stream"], true);
}

#[tokio::test]
async fn anthropic_stream_yields_split_text_deltas_and_done() {
    let body = concat!(
        "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_1\",\"type\":\"message\",\"role\":\"assistant\",\"content\":[],\"model\":\"claude-stream\"}}\n\n",
        "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n\n",
        "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"Hel\"}}\n\n",
        "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"thinking_delta\",\"thinking\":\"hidden\"}}\n\n",
        "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":1,\"delta\":{\"type\":\"text_delta\",\"text\":\"lo\"}}\n\n",
        "event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n",
        "event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":2}}\n\n",
        "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"
    );
    let chunks = split_at_byte_boundaries(body.as_bytes(), 5);
    let capture = Arc::new(Mutex::new(None));
    let base_url = spawn_streaming_server(200, chunks, Arc::clone(&capture)).await;

    let provider = AnthropicProvider::new(base_url, "sk-ant-stream").expect("anthropic provider");
    let request = CompletionRequest::text("claude-stream", Role::User, "Hello");
    let mut stream = provider.stream(request).await.expect("anthropic stream");
    let events = collect_events(&mut stream).await;

    let mut text = String::new();
    let mut reasoning = String::new();
    let mut done = None;
    for event in events {
        match event {
            StreamEvent::TextDelta(delta) => text.push_str(&delta),
            StreamEvent::ReasoningDelta(delta) => reasoning.push_str(&delta),
            StreamEvent::Done { finish_reason } => done = Some(finish_reason),
            StreamEvent::ToolCallDelta { .. } => {
                panic!("text-only stream must not emit tool call deltas")
            }
        }
    }
    assert_eq!(text, "Hello");
    assert_eq!(reasoning, "hidden");
    assert_eq!(done, Some(FinishReason::Stop));

    let captured = capture
        .lock()
        .expect("capture lock")
        .clone()
        .expect("captured request");
    assert_eq!(captured.path, "/v1/messages");
    assert_eq!(captured.header("x-api-key"), Some("sk-ant-stream"));
    let sent: serde_json::Value = serde_json::from_str(&captured.body).expect("request body JSON");
    assert_eq!(sent["stream"], true);
}

#[tokio::test]
async fn stream_http_errors_are_structured_api_errors() {
    let capture = Arc::new(Mutex::new(None));
    let base_url = spawn_streaming_server(500, Vec::new(), capture).await;
    let provider = AnthropicProvider::new(base_url, "sk-ant-stream").expect("anthropic provider");

    let error = match provider
        .stream(CompletionRequest::text("claude-stream", Role::User, "Hi"))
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
            assert!(message.contains("upstream failed"), "message: {message}");
        }
        other => panic!("expected API error, got {other:?}"),
    }
}

fn openai_sse(value: serde_json::Value) -> String {
    format!("data: {value}\n\n")
}

fn anthropic_sse(event: &str, value: serde_json::Value) -> String {
    format!("event: {event}\ndata: {value}\n\n")
}

#[tokio::test]
async fn openai_stream_assembles_interleaved_tool_call_fragments() {
    let mut body = String::new();
    body.push_str(&openai_sse(json!({
        "choices": [{
            "index": 0,
            "delta": {"content": "Calling. "},
            "finish_reason": null
        }]
    })));
    body.push_str(&openai_sse(json!({
        "choices": [{
            "index": 0,
            "delta": {
                "tool_calls": [{
                    "index": 0,
                    "id": "call_1",
                    "type": "function",
                    "function": {"name": "get_weather", "arguments": "{\"city\":\"Pa"}
                }]
            },
            "finish_reason": null
        }]
    })));
    body.push_str(&openai_sse(json!({
        "choices": [{
            "index": 0,
            "delta": {
                "tool_calls": [
                    {"index": 0, "function": {"arguments": "ris\"}"}},
                    {
                        "index": 1,
                        "id": "call_2",
                        "type": "function",
                        "function": {"name": "get_time", "arguments": "{\"tz\":\"UTC\"}"}
                    }
                ]
            },
            "finish_reason": null
        }]
    })));
    body.push_str(&openai_sse(json!({
        "choices": [{"index": 0, "delta": {}, "finish_reason": "tool_calls"}]
    })));
    body.push_str("data: [DONE]\n\n");
    let chunks = split_at_byte_boundaries(body.as_bytes(), 11);

    let capture = Arc::new(Mutex::new(None));
    let base_url = spawn_streaming_server(200, chunks, capture).await;
    let provider = OpenAiProvider::new(base_url, "sk-tools").expect("openai provider");
    let stream = provider
        .stream(CompletionRequest::text("gpt-tools", Role::User, "weather?"))
        .await
        .expect("openai stream");
    let response = collect_stream(stream).await.expect("assembled response");

    assert_eq!(response.content, "Calling. ");
    assert_eq!(response.finish_reason, FinishReason::ToolCalls);
    assert_eq!(response.tool_calls.len(), 2);
    assert_eq!(response.tool_calls[0].id, "call_1");
    assert_eq!(response.tool_calls[0].name, "get_weather");
    assert_eq!(response.tool_calls[0].arguments, json!({"city": "Paris"}));
    assert_eq!(response.tool_calls[1].id, "call_2");
    assert_eq!(response.tool_calls[1].name, "get_time");
    assert_eq!(response.tool_calls[1].arguments, json!({"tz": "UTC"}));
}

#[tokio::test]
async fn anthropic_stream_assembles_tool_calls_from_input_json_deltas() {
    let mut body = String::new();
    body.push_str(&anthropic_sse(
        "message_start",
        json!({"type": "message_start", "message": {
            "id": "msg_tools", "type": "message", "role": "assistant",
            "content": [], "model": "claude-tools"
        }}),
    ));
    body.push_str(&anthropic_sse(
        "content_block_start",
        json!({"type": "content_block_start", "index": 0, "content_block": {
            "type": "tool_use", "id": "toolu_1", "name": "get_weather", "input": {}
        }}),
    ));
    body.push_str(&anthropic_sse(
        "content_block_delta",
        json!({"type": "content_block_delta", "index": 0, "delta": {
            "type": "text_delta", "text": "Checking. "
        }}),
    ));
    body.push_str(&anthropic_sse(
        "content_block_delta",
        json!({"type": "content_block_delta", "index": 0, "delta": {
            "type": "input_json_delta", "partial_json": "{\"city\":\"Pa"
        }}),
    ));
    body.push_str(&anthropic_sse(
        "content_block_start",
        json!({"type": "content_block_start", "index": 1, "content_block": {
            "type": "tool_use", "id": "toolu_2", "name": "get_time", "input": {}
        }}),
    ));
    body.push_str(&anthropic_sse(
        "content_block_delta",
        json!({"type": "content_block_delta", "index": 1, "delta": {
            "type": "input_json_delta", "partial_json": "{\"tz\":\"UTC\"}"
        }}),
    ));
    body.push_str(&anthropic_sse(
        "content_block_delta",
        json!({"type": "content_block_delta", "index": 0, "delta": {
            "type": "input_json_delta", "partial_json": "ris\"}"
        }}),
    ));
    body.push_str(&anthropic_sse(
        "content_block_stop",
        json!({"type": "content_block_stop", "index": 0}),
    ));
    body.push_str(&anthropic_sse(
        "content_block_stop",
        json!({"type": "content_block_stop", "index": 1}),
    ));
    body.push_str(&anthropic_sse(
        "message_delta",
        json!({"type": "message_delta", "delta": {"stop_reason": "tool_use"}}),
    ));
    body.push_str(&anthropic_sse(
        "message_stop",
        json!({"type": "message_stop"}),
    ));
    let chunks = split_at_byte_boundaries(body.as_bytes(), 13);

    let capture = Arc::new(Mutex::new(None));
    let base_url = spawn_streaming_server(200, chunks, capture).await;
    let provider = AnthropicProvider::new(base_url, "sk-ant-tools").expect("anthropic provider");
    let stream = provider
        .stream(CompletionRequest::text(
            "claude-tools",
            Role::User,
            "weather?",
        ))
        .await
        .expect("anthropic stream");
    let response = collect_stream(stream).await.expect("assembled response");

    assert_eq!(response.content, "Checking. ");
    assert_eq!(response.finish_reason, FinishReason::ToolCalls);
    assert_eq!(response.tool_calls.len(), 2);
    assert_eq!(response.tool_calls[0].id, "toolu_1");
    assert_eq!(response.tool_calls[0].name, "get_weather");
    assert_eq!(response.tool_calls[0].arguments, json!({"city": "Paris"}));
    assert_eq!(response.tool_calls[1].id, "toolu_2");
    assert_eq!(response.tool_calls[1].name, "get_time");
    assert_eq!(response.tool_calls[1].arguments, json!({"tz": "UTC"}));
}

#[tokio::test]
async fn assembler_rejects_invalid_tool_call_arguments() {
    let mut body = String::new();
    body.push_str(&openai_sse(json!({
        "choices": [{
            "index": 0,
            "delta": {"tool_calls": [{
                "index": 0, "id": "call_bad", "type": "function",
                "function": {"name": "broken", "arguments": "not-json"}
            }]},
            "finish_reason": null
        }]
    })));
    body.push_str(&openai_sse(json!({
        "choices": [{"index": 0, "delta": {}, "finish_reason": "tool_calls"}]
    })));
    body.push_str("data: [DONE]\n\n");

    let capture = Arc::new(Mutex::new(None));
    let base_url = spawn_streaming_server(200, vec![body.into_bytes()], capture).await;
    let provider = OpenAiProvider::new(base_url, "sk-tools").expect("openai provider");
    let stream = provider
        .stream(CompletionRequest::text("gpt-tools", Role::User, "bad args"))
        .await
        .expect("openai stream");
    let error = match collect_stream(stream).await {
        Ok(_) => panic!("invalid tool arguments must error"),
        Err(error) => error,
    };
    assert!(
        matches!(error, ProviderError::InvalidToolArguments { .. }),
        "unexpected error: {error:?}"
    );
}
