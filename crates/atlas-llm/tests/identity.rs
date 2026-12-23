use std::sync::{Arc, Mutex};

use atlas_llm::{
    AnthropicProvider, CompletionRequest, Message, OpenAiProvider, Provider, Role,
    ATLAS_IDENTITY_INSTRUCTION,
};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

struct Reply {
    status: u16,
    content_type: &'static str,
    body: String,
}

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

async fn spawn_replies(replies: Vec<Reply>) -> (String, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock server");
    let address = listener.local_addr().expect("mock address");
    let bodies = Arc::new(Mutex::new(Vec::new()));
    let captured_bodies = Arc::clone(&bodies);
    tokio::spawn(async move {
        for reply in replies {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let body = read_request(&mut stream).await;
            captured_bodies.lock().expect("bodies lock").push(body);
            let reason = match reply.status {
                200 => "OK",
                500 => "Internal Server Error",
                _ => "Status",
            };
            let response = format!(
                "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                reply.status,
                reason,
                reply.content_type,
                reply.body.len(),
                reply.body
            );
            let _ = stream.write_all(response.as_bytes()).await;
            let _ = stream.shutdown().await;
        }
    });
    (format!("http://{address}/v1"), bodies)
}

fn json_reply(body: Value) -> Reply {
    Reply {
        status: 200,
        content_type: "application/json",
        body: body.to_string(),
    }
}

fn sse_reply(body: String) -> Reply {
    Reply {
        status: 200,
        content_type: "text/event-stream",
        body,
    }
}

fn openai_answer() -> Reply {
    json_reply(json!({
        "choices": [{
            "index": 0,
            "message": {"role": "assistant", "content": "ok"},
            "finish_reason": "stop"
        }]
    }))
}

fn anthropic_answer() -> Reply {
    json_reply(json!({
        "content": [{"type": "text", "text": "ok"}],
        "stop_reason": "end_turn"
    }))
}

fn openai_stream() -> Reply {
    sse_reply(
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"ok\"},\"finish_reason\":\"stop\"}]}\n\n\
         data: [DONE]\n\n"
            .to_owned(),
    )
}

fn anthropic_stream() -> Reply {
    let body = concat!(
        "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n\n",
        "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"ok\"}}\n\n",
        "event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"}}\n\n",
        "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"
    );
    sse_reply(body.to_owned())
}

fn parse_body(body: &str) -> Value {
    serde_json::from_str(body).expect("request body JSON")
}

#[test]
fn identity_instruction_is_authoritative_and_provider_independent() {
    assert!(ATLAS_IDENTITY_INSTRUCTION.contains("You are Atlas."));
    assert!(ATLAS_IDENTITY_INSTRUCTION.contains("personal assistant"));
    assert!(ATLAS_IDENTITY_INSTRUCTION.contains("language model"));
    for vendor in [
        "OpenAI",
        "Anthropic",
        "Claude",
        "GPT",
        "ChatGPT",
        "Gemini",
        "Llama",
    ] {
        assert!(
            !ATLAS_IDENTITY_INSTRUCTION.contains(vendor),
            "identity must not name vendor {vendor}"
        );
    }
}

#[tokio::test]
async fn completion_requests_carry_identity_for_both_providers_without_a_system_prompt() {
    let (openai_url, openai_bodies) = spawn_replies(vec![openai_answer()]).await;
    let openai = OpenAiProvider::new(openai_url, "sk-test").expect("openai provider");
    let response = openai
        .complete(CompletionRequest::text(
            "some-local-model",
            Role::User,
            "Hello",
        ))
        .await
        .expect("completion");
    assert_eq!(response.content, "ok");
    let openai_bodies = openai_bodies.lock().expect("bodies lock").clone();
    let sent = parse_body(&openai_bodies[0]);
    assert_eq!(sent["model"], "some-local-model");
    let messages = sent["messages"].as_array().expect("messages array");
    assert_eq!(messages.len(), 2);
    assert_eq!(messages[0]["role"], "system");
    assert_eq!(messages[0]["content"], ATLAS_IDENTITY_INSTRUCTION);
    assert_eq!(messages[1]["role"], "user");
    assert_eq!(messages[1]["content"], "Hello");

    let (anthropic_url, anthropic_bodies) = spawn_replies(vec![anthropic_answer()]).await;
    let anthropic =
        AnthropicProvider::new(anthropic_url, "sk-ant-test").expect("anthropic provider");
    let response = anthropic
        .complete(CompletionRequest::text("another-model", Role::User, "Hi"))
        .await
        .expect("completion");
    assert_eq!(response.content, "ok");
    let anthropic_bodies = anthropic_bodies.lock().expect("bodies lock").clone();
    let sent = parse_body(&anthropic_bodies[0]);
    assert_eq!(sent["model"], "another-model");
    assert_eq!(sent["system"], ATLAS_IDENTITY_INSTRUCTION);
    let messages = sent["messages"].as_array().expect("messages array");
    assert_eq!(messages.len(), 1);
    assert_eq!(messages[0]["role"], "user");
    assert_eq!(messages[0]["content"], "Hi");
}

#[tokio::test]
async fn identity_leads_existing_system_prompts_without_replacing_them() {
    let mut openai_request = CompletionRequest::text("gpt-test", Role::User, "Hello");
    openai_request
        .messages
        .insert(0, Message::text(Role::System, "Be concise."));
    let (openai_url, openai_bodies) = spawn_replies(vec![openai_answer()]).await;
    let openai = OpenAiProvider::new(openai_url, "sk-test").expect("openai provider");
    openai.complete(openai_request).await.expect("completion");
    let openai_bodies = openai_bodies.lock().expect("bodies lock").clone();
    let sent = parse_body(&openai_bodies[0]);
    let messages = sent["messages"].as_array().expect("messages array");
    assert_eq!(messages.len(), 3);
    assert_eq!(messages[0]["role"], "system");
    assert_eq!(messages[0]["content"], ATLAS_IDENTITY_INSTRUCTION);
    assert_eq!(messages[1]["role"], "system");
    assert_eq!(messages[1]["content"], "Be concise.");
    assert_eq!(messages[2]["role"], "user");
    assert_eq!(messages[2]["content"], "Hello");

    let mut anthropic_request = CompletionRequest::text("claude-test", Role::User, "Hi");
    anthropic_request
        .messages
        .insert(0, Message::text(Role::System, "Be concise."));
    let (anthropic_url, anthropic_bodies) = spawn_replies(vec![anthropic_answer()]).await;
    let anthropic =
        AnthropicProvider::new(anthropic_url, "sk-ant-test").expect("anthropic provider");
    anthropic
        .complete(anthropic_request)
        .await
        .expect("completion");
    let anthropic_bodies = anthropic_bodies.lock().expect("bodies lock").clone();
    let sent = parse_body(&anthropic_bodies[0]);
    assert_eq!(
        sent["system"],
        format!("{ATLAS_IDENTITY_INSTRUCTION}\n\nBe concise.")
    );
    let messages = sent["messages"].as_array().expect("messages array");
    assert_eq!(messages.len(), 1);
    assert_eq!(messages[0]["role"], "user");
}

#[tokio::test]
async fn streaming_requests_carry_identity_once_for_both_providers() {
    let (openai_url, openai_bodies) = spawn_replies(vec![openai_stream()]).await;
    let openai = OpenAiProvider::new(openai_url, "sk-test").expect("openai provider");
    let mut stream = openai
        .stream(CompletionRequest::text("gpt-stream", Role::User, "Hello"))
        .await
        .expect("stream");
    while let Some(event) = stream.next().await {
        event.expect("stream event");
    }
    let openai_bodies = openai_bodies.lock().expect("bodies lock").clone();
    let sent = parse_body(&openai_bodies[0]);
    let messages = sent["messages"].as_array().expect("messages array");
    assert_eq!(messages.len(), 2);
    assert_eq!(messages[0]["role"], "system");
    assert_eq!(messages[0]["content"], ATLAS_IDENTITY_INSTRUCTION);
    assert_eq!(messages[1]["role"], "user");

    let (anthropic_url, anthropic_bodies) = spawn_replies(vec![anthropic_stream()]).await;
    let anthropic =
        AnthropicProvider::new(anthropic_url, "sk-ant-test").expect("anthropic provider");
    let mut stream = anthropic
        .stream(CompletionRequest::text("claude-stream", Role::User, "Hi"))
        .await
        .expect("stream");
    while let Some(event) = stream.next().await {
        event.expect("stream event");
    }
    let anthropic_bodies = anthropic_bodies.lock().expect("bodies lock").clone();
    let sent = parse_body(&anthropic_bodies[0]);
    assert_eq!(sent["system"], ATLAS_IDENTITY_INSTRUCTION);
    let messages = sent["messages"].as_array().expect("messages array");
    assert_eq!(messages.len(), 1);
    assert_eq!(messages[0]["role"], "user");
}

#[tokio::test]
async fn identity_is_not_duplicated_when_already_present() {
    let mut request = CompletionRequest::text("gpt-test", Role::User, "Hello");
    request
        .messages
        .insert(0, Message::text(Role::System, ATLAS_IDENTITY_INSTRUCTION));
    let (openai_url, openai_bodies) = spawn_replies(vec![openai_answer()]).await;
    let openai = OpenAiProvider::new(openai_url, "sk-test").expect("openai provider");
    openai.complete(request).await.expect("completion");
    let openai_bodies = openai_bodies.lock().expect("bodies lock").clone();
    let sent = parse_body(&openai_bodies[0]);
    let messages = sent["messages"].as_array().expect("messages array");
    assert_eq!(messages.len(), 2);
    assert_eq!(messages[0]["role"], "system");
    assert_eq!(messages[0]["content"], ATLAS_IDENTITY_INSTRUCTION);
    assert_eq!(messages[1]["role"], "user");
}

#[tokio::test]
async fn identity_is_injected_on_every_streaming_retry_attempt() {
    let error_reply = Reply {
        status: 500,
        content_type: "application/json",
        body: "{\"error\":{\"message\":\"temporary\"}}".to_owned(),
    };
    let (url, bodies) = spawn_replies(vec![error_reply, openai_stream()]).await;
    let provider = atlas_llm::RetryingProvider::new(
        OpenAiProvider::new(url, "sk-test").expect("openai provider"),
        atlas_llm::RetryPolicy::new(3).with_backoff(
            std::time::Duration::from_millis(10),
            std::time::Duration::from_millis(20),
        ),
    );
    let stream = provider
        .stream(CompletionRequest::text("gpt-stream", Role::User, "Hello"))
        .await
        .expect("second attempt succeeds");
    atlas_llm::collect_stream(stream)
        .await
        .expect("stream result");
    let bodies = bodies.lock().expect("bodies lock").clone();
    assert_eq!(bodies.len(), 2);
    for body in bodies.iter() {
        let sent = parse_body(body);
        let messages = sent["messages"].as_array().expect("messages array");
        assert_eq!(messages[0]["role"], "system");
        assert_eq!(messages[0]["content"], ATLAS_IDENTITY_INSTRUCTION);
        assert_eq!(
            messages
                .iter()
                .filter(|message| message["role"] == "system")
                .count(),
            1
        );
    }
}
