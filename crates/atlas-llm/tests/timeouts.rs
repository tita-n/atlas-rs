use std::time::{Duration, Instant};

use atlas_llm::{
    AnthropicProvider, CompletionRequest, OpenAiProvider, Provider, ProviderError, Role,
    StreamEvent,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const TEST_TIMEOUT: Duration = Duration::from_millis(100);

async fn read_request(stream: &mut TcpStream) {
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
    let mut body_len = buffer.len() - header_end;
    while body_len < content_length {
        let read = stream.read(&mut chunk).await.expect("read request body");
        assert!(read > 0, "connection closed before request body complete");
        body_len += read;
    }
}

async fn spawn_hanging_server() -> String {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind hanging server");
    let address = listener.local_addr().expect("hanging server address");
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("accept connection");
        read_request(&mut stream).await;
        tokio::time::sleep(Duration::from_secs(5)).await;
    });
    format!("http://{address}/v1")
}

async fn spawn_stalled_stream_server(initial_sse: &'static [u8]) -> String {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind stalling server");
    let address = listener.local_addr().expect("stalling server address");
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("accept connection");
        read_request(&mut stream).await;
        stream
            .write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
            )
            .await
            .expect("write headers");
        let size = format!("{:x}\r\n", initial_sse.len());
        stream.write_all(size.as_bytes()).await.expect("write size");
        stream.write_all(initial_sse).await.expect("write chunk");
        stream.write_all(b"\r\n").await.expect("write chunk end");
        stream.flush().await.expect("flush chunk");
        tokio::time::sleep(Duration::from_secs(5)).await;
    });
    format!("http://{address}/v1")
}

async fn openai(base_url: String) -> OpenAiProvider {
    OpenAiProvider::new(base_url, "sk-timeout")
        .expect("openai provider")
        .with_timeout(TEST_TIMEOUT)
}

async fn anthropic(base_url: String) -> AnthropicProvider {
    AnthropicProvider::new(base_url, "sk-ant-timeout")
        .expect("anthropic provider")
        .with_timeout(TEST_TIMEOUT)
}

async fn assert_completion_times_out(provider: Box<dyn Provider>, expected: &'static str) {
    let started = Instant::now();
    let result = tokio::time::timeout(
        Duration::from_secs(1),
        provider.complete(CompletionRequest::text("model", Role::User, "Hi")),
    )
    .await
    .expect("request timeout must fire before outer timeout");
    match result {
        Err(ProviderError::Timeout { provider }) => assert_eq!(provider, expected),
        other => panic!("expected Timeout for {expected}, got {other:?}"),
    }
    assert!(started.elapsed() >= Duration::from_millis(50));
    assert!(started.elapsed() < Duration::from_secs(1));
}

#[tokio::test]
async fn completion_requests_time_out_for_both_providers() {
    let openai_provider = Box::new(openai(spawn_hanging_server().await).await);
    assert_completion_times_out(openai_provider, "openai").await;

    let anthropic_provider = Box::new(anthropic(spawn_hanging_server().await).await);
    assert_completion_times_out(anthropic_provider, "anthropic").await;
}

async fn assert_stream_start_times_out(provider: Box<dyn Provider>, expected: &'static str) {
    let result = tokio::time::timeout(
        Duration::from_secs(1),
        provider.stream(CompletionRequest::text("model", Role::User, "Hi")),
    )
    .await
    .expect("stream start timeout must fire before outer timeout");
    match result {
        Err(ProviderError::Timeout { provider }) => assert_eq!(provider, expected),
        Ok(_) => panic!("expected Timeout for {expected}, stream started unexpectedly"),
        Err(other) => panic!("unexpected error for {expected}: {other:?}"),
    }
}

#[tokio::test]
async fn stream_start_times_out_when_server_never_responds() {
    let openai_provider = Box::new(openai(spawn_hanging_server().await).await);
    assert_stream_start_times_out(openai_provider, "openai").await;

    let anthropic_provider = Box::new(anthropic(spawn_hanging_server().await).await);
    assert_stream_start_times_out(anthropic_provider, "anthropic").await;
}

async fn assert_stalled_stream_times_out(provider: Box<dyn Provider>, expected: &'static str) {
    let mut stream = provider
        .stream(CompletionRequest::text("model", Role::User, "Hi"))
        .await
        .expect("stream should start");
    let first = stream
        .next()
        .await
        .expect("first event missing")
        .expect("first event failed");
    match first {
        StreamEvent::TextDelta(text) => assert_eq!(text, "partial"),
        other => panic!("expected partial text, got {other:?}"),
    }

    let started = Instant::now();
    let next = tokio::time::timeout(Duration::from_secs(1), stream.next())
        .await
        .expect("stalled stream timeout must fire before outer timeout");
    match next {
        Some(Err(ProviderError::Timeout { provider })) => assert_eq!(provider, expected),
        other => panic!("expected Timeout for {expected}, got {other:?}"),
    }
    assert!(started.elapsed() >= Duration::from_millis(50));
    assert!(started.elapsed() < Duration::from_secs(1));
}

#[tokio::test]
async fn stalled_streams_time_out_for_both_providers() {
    let openai_sse =
        b"data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"partial\"},\"finish_reason\":null}]}\n\n";
    let openai_provider = Box::new(openai(spawn_stalled_stream_server(openai_sse).await).await);
    assert_stalled_stream_times_out(openai_provider, "openai").await;

    let anthropic_sse = b"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"partial\"}}\n\n";
    let anthropic_provider =
        Box::new(anthropic(spawn_stalled_stream_server(anthropic_sse).await).await);
    assert_stalled_stream_times_out(anthropic_provider, "anthropic").await;
}
