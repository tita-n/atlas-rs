use std::sync::{Arc, Mutex};

use atlas_llm::{
    AnthropicProvider, CompletionRequest, FinishReason, OpenAiProvider, Provider, ProviderError,
    Role, StreamEvent,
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
            StreamEvent::Done { finish_reason } => done = Some(finish_reason),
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
    let mut done = None;
    for event in events {
        match event {
            StreamEvent::TextDelta(delta) => text.push_str(&delta),
            StreamEvent::Done { finish_reason } => done = Some(finish_reason),
        }
    }
    assert_eq!(text, "Hello");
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
