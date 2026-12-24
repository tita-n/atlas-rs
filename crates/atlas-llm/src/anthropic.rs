//! Anthropic-compatible messages provider.

use std::fmt;
use std::time::Duration;

use async_trait::async_trait;
use futures_util::StreamExt;
use serde::Deserialize;
use serde_json::json;
use tokio_util::sync::CancellationToken;

use crate::error::ProviderError;
use crate::identity::ensure_identity_instruction;
use crate::provider::{
    api_error_message, build_http_client, normalize_base_url, Provider, ProviderStream,
    DEFAULT_REQUEST_TIMEOUT,
};
use crate::reasoning::{
    extend_stream_events, require_completion_answer, require_stream_answer, split_inline_reasoning,
    ReasoningFilter,
};
use crate::sse::{SseDecoder, SseEvent};
use crate::types::{
    parse_anthropic_finish_reason, CompletionRequest, CompletionResponse, Role, StreamEvent,
    ToolCall,
};

pub const ANTHROPIC_DEFAULT_BASE_URL: &str = "https://api.anthropic.com/v1";
pub const ANTHROPIC_VERSION: &str = "2023-06-01";
const DEFAULT_MAX_TOKENS: u32 = 4096;

#[derive(Clone)]
pub struct AnthropicProvider {
    client: reqwest::Client,
    base_url: String,
    api_key: String,
    request_timeout: Duration,
}

impl fmt::Debug for AnthropicProvider {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AnthropicProvider")
            .field("base_url", &self.base_url)
            .field("api_key", &"[REDACTED]")
            .field("request_timeout", &self.request_timeout)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod credential_boundary_tests {
    use super::*;

    #[test]
    fn provider_debug_redacts_credential_and_request_body_excludes_it() {
        let secret = "atlas-anthropic-canary-secret-789";
        let provider = AnthropicProvider::with_default_url(secret).expect("provider");
        let debug = format!("{provider:?}");
        assert!(
            !debug.contains(secret),
            "provider Debug leaked key: {debug}"
        );

        let body = AnthropicProvider::request_body(
            &CompletionRequest::text("model", Role::User, "hello"),
            false,
        );
        let encoded = body.to_string();
        assert!(
            !encoded.contains(secret),
            "request body leaked key: {encoded}"
        );
    }
}

impl AnthropicProvider {
    pub fn new(
        base_url: impl Into<String>,
        api_key: impl Into<String>,
    ) -> Result<Self, ProviderError> {
        Ok(Self {
            client: build_http_client()?,
            base_url: normalize_base_url(&base_url.into())?,
            api_key: api_key.into(),
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
        })
    }

    pub fn with_default_url(api_key: impl Into<String>) -> Result<Self, ProviderError> {
        Self::new(ANTHROPIC_DEFAULT_BASE_URL, api_key)
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.request_timeout = timeout;
        self
    }

    fn request_body(request: &CompletionRequest, streaming: bool) -> serde_json::Value {
        let mut system_parts = Vec::new();
        let mut messages = Vec::new();
        for message in &request.messages {
            if message.role == Role::System {
                if !message.content.is_empty() {
                    system_parts.push(message.content.clone());
                }
                continue;
            }
            messages.push(json!({
                "role": message.role.as_str(),
                "content": message.content,
            }));
        }
        let mut body = json!({
            "model": request.model,
            "max_tokens": request.max_tokens.unwrap_or(DEFAULT_MAX_TOKENS),
            "messages": messages,
        });
        if !system_parts.is_empty() {
            body["system"] = json!(system_parts.join("\n\n"));
        }
        if let Some(temperature) = request.temperature {
            body["temperature"] = json!(temperature);
        }
        if !request.tools.is_empty() {
            let tools: Vec<serde_json::Value> = request
                .tools
                .iter()
                .map(|tool| {
                    json!({
                        "name": tool.name,
                        "description": tool.description,
                        "input_schema": tool.parameters,
                    })
                })
                .collect();
            body["tools"] = json!(tools);
        }
        if streaming {
            body["stream"] = json!(true);
        }
        body
    }

    async fn send(
        &self,
        request: &CompletionRequest,
        streaming: bool,
    ) -> Result<reqwest::Response, ProviderError> {
        let url = format!("{}/messages", self.base_url);
        let prepared = ensure_identity_instruction(request.clone());
        let body = Self::request_body(&prepared, streaming);
        let mut builder = self
            .client
            .post(url)
            .header("x-api-key", &self.api_key)
            .header("anthropic-version", ANTHROPIC_VERSION)
            .json(&body);
        if streaming {
            builder = builder.header("accept", "text/event-stream");
        }
        let response = builder.send().await?;
        let status = response.status();
        if !status.is_success() {
            let text = response.text().await?;
            return Err(ProviderError::Api {
                provider: "anthropic",
                status: status.as_u16(),
                message: api_error_message(&text),
            });
        }
        Ok(response)
    }
}

#[async_trait]
impl Provider for AnthropicProvider {
    fn id(&self) -> &'static str {
        "anthropic"
    }

    async fn complete_with_cancel(
        &self,
        request: CompletionRequest,
        cancel: CancellationToken,
    ) -> Result<CompletionResponse, ProviderError> {
        if cancel.is_cancelled() {
            return Err(ProviderError::Cancelled);
        }
        let timeout = self.request_timeout;
        tokio::select! {
            biased;
            _ = cancel.cancelled() => Err(ProviderError::Cancelled),
            _ = tokio::time::sleep(timeout) => Err(ProviderError::Timeout { provider: "anthropic" }),
            result = async {
                let response = self.send(&request, false).await?;
                let text = response.text().await?;
                parse_anthropic_response(&text)
            } => result,
        }
    }

    async fn stream_with_cancel(
        &self,
        request: CompletionRequest,
        cancel: CancellationToken,
    ) -> Result<ProviderStream, ProviderError> {
        if cancel.is_cancelled() {
            return Err(ProviderError::Cancelled);
        }
        let timeout = self.request_timeout;
        let response = tokio::select! {
            biased;
            _ = cancel.cancelled() => return Err(ProviderError::Cancelled),
            _ = tokio::time::sleep(timeout) => return Err(ProviderError::Timeout { provider: "anthropic" }),
            result = self.send(&request, true) => result?,
        };
        let byte_stream = response.bytes_stream();
        let stream_cancel = cancel.clone();
        let stream = async_stream::stream! {
            let mut decoder = SseDecoder::new();
            let mut reasoning_filter = ReasoningFilter::new();
            let mut finish_reason = None;
            let mut saw_done = false;
            let mut bytes = byte_stream;

            loop {
                let next = tokio::select! {
                    biased;
                    _ = stream_cancel.cancelled() => {
                        yield Err(ProviderError::Cancelled);
                        return;
                    }
                    _ = tokio::time::sleep(timeout) => {
                        yield Err(ProviderError::Timeout { provider: "anthropic" });
                        return;
                    }
                    next = bytes.next() => next,
                };
                let Some(chunk) = next else {
                    break;
                };
                match chunk {
                    Ok(chunk) => match decoder.feed(&chunk) {
                        Ok(events) => {
                            match process_anthropic_events(
                                events,
                                &mut finish_reason,
                                &mut saw_done,
                                &mut reasoning_filter,
                            ) {
                                Ok(out) => {
                                    for event in out {
                                        yield Ok(event);
                                    }
                                    if saw_done {
                                        break;
                                    }
                                }
                                Err(error) => {
                                    yield Err(error);
                                    return;
                                }
                            }
                        }
                        Err(message) => {
                            yield Err(ProviderError::Stream {
                                provider: "anthropic",
                                message,
                            });
                            return;
                        }
                    },
                    Err(error) => {
                        yield Err(ProviderError::Http(error));
                        return;
                    }
                }
            }

            if !saw_done {
                match decoder.finish() {
                    Ok(events) => {
                        match process_anthropic_events(
                            events,
                            &mut finish_reason,
                            &mut saw_done,
                            &mut reasoning_filter,
                        ) {
                            Ok(out) => {
                                for event in out {
                                    yield Ok(event);
                                }
                            }
                            Err(error) => {
                                yield Err(error);
                                return;
                            }
                        }
                    }
                    Err(message) => {
                        yield Err(ProviderError::Stream {
                            provider: "anthropic",
                            message,
                        });
                        return;
                    }
                }
            }

            if saw_done {
                let mut tail = Vec::new();
                extend_stream_events(&mut tail, reasoning_filter.finish());
                for event in tail {
                    yield Ok(event);
                }
                yield Ok(StreamEvent::Done {
                    finish_reason: parse_anthropic_finish_reason(finish_reason.as_deref()),
                });
            } else {
                yield Err(ProviderError::Stream {
                    provider: "anthropic",
                    message: "stream ended before completion marker".to_owned(),
                });
            }
        };
        Ok(require_stream_answer(
            "anthropic",
            ProviderStream::new(stream),
        ))
    }
}

#[derive(Debug, Deserialize)]
struct AnthropicResponse {
    #[serde(default)]
    content: Vec<AnthropicBlock>,
    #[serde(default)]
    stop_reason: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum AnthropicBlock {
    Text {
        text: String,
    },
    Thinking {
        #[serde(default)]
        thinking: String,
    },
    ToolUse {
        id: String,
        name: String,
        #[serde(default)]
        input: serde_json::Value,
    },
    #[serde(other)]
    Other,
}

fn parse_anthropic_response(text: &str) -> Result<CompletionResponse, ProviderError> {
    let response: AnthropicResponse =
        serde_json::from_str(text).map_err(|error| ProviderError::InvalidResponse {
            provider: "anthropic",
            message: error.to_string(),
        })?;
    let mut raw_content = String::new();
    let mut reasoning = String::new();
    let mut tool_calls = Vec::new();
    for block in response.content {
        match block {
            AnthropicBlock::Text { text } => raw_content.push_str(&text),
            AnthropicBlock::Thinking { thinking } => reasoning.push_str(&thinking),
            AnthropicBlock::Other => {}
            AnthropicBlock::ToolUse { id, name, input } => {
                let arguments = if input.is_null() {
                    serde_json::Value::Object(serde_json::Map::new())
                } else {
                    input
                };
                tool_calls.push(ToolCall {
                    id,
                    name,
                    arguments,
                });
            }
        }
    }
    let (content, inline_reasoning) = split_inline_reasoning(&raw_content);
    reasoning.push_str(&inline_reasoning);
    require_completion_answer(
        "anthropic",
        CompletionResponse {
            content,
            reasoning,
            tool_calls,
            finish_reason: parse_anthropic_finish_reason(response.stop_reason.as_deref()),
        },
    )
}

#[derive(Debug, Deserialize)]
struct AnthropicStreamEnvelope {
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    index: Option<usize>,
    #[serde(default)]
    delta: Option<AnthropicStreamDelta>,
    #[serde(default)]
    content_block: Option<AnthropicStreamContentBlock>,
    #[serde(default)]
    error: Option<AnthropicStreamError>,
}

#[derive(Debug, Deserialize)]
struct AnthropicStreamDelta {
    #[serde(rename = "type", default)]
    kind: Option<String>,
    #[serde(default)]
    text: Option<String>,
    #[serde(default)]
    thinking: Option<String>,
    #[serde(default)]
    partial_json: Option<String>,
    #[serde(default)]
    stop_reason: Option<String>,
}

#[derive(Debug, Deserialize)]
struct AnthropicStreamContentBlock {
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    text: Option<String>,
    #[serde(default)]
    thinking: Option<String>,
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    input: Option<serde_json::Value>,
}

#[derive(Debug, Deserialize)]
struct AnthropicStreamError {
    #[serde(default)]
    message: Option<String>,
}

enum AnthropicStreamAction {
    Events(Vec<StreamEvent>),
    Done,
}

fn decode_anthropic_event(
    event: &SseEvent,
    finish_reason: &mut Option<String>,
    reasoning_filter: &mut ReasoningFilter,
) -> Result<AnthropicStreamAction, ProviderError> {
    let envelope: AnthropicStreamEnvelope =
        serde_json::from_str(&event.data).map_err(|error| ProviderError::Stream {
            provider: "anthropic",
            message: format!("invalid SSE JSON: {error}"),
        })?;
    let AnthropicStreamEnvelope {
        kind,
        index,
        delta,
        content_block,
        error,
    } = envelope;
    if event.event.as_deref() == Some("error") || kind == "error" {
        let message = error
            .and_then(|error| error.message)
            .unwrap_or_else(|| "unknown stream error".to_owned());
        return Err(ProviderError::Stream {
            provider: "anthropic",
            message,
        });
    }
    let index = index.unwrap_or(0);
    match kind.as_str() {
        "content_block_start" => {
            let mut events = Vec::new();
            if let Some(block) = content_block {
                if block.kind == "tool_use" {
                    let id = block.id.filter(|value| !value.is_empty());
                    let name = block.name.filter(|value| !value.is_empty());
                    let arguments_delta = block
                        .input
                        .filter(|value| {
                            !(value.is_object()
                                && value.as_object().is_some_and(serde_json::Map::is_empty))
                        })
                        .map(|value| value.to_string())
                        .unwrap_or_default();
                    events.push(StreamEvent::ToolCallDelta {
                        index,
                        id,
                        name,
                        arguments_delta,
                    });
                } else if block.kind == "thinking" {
                    if let Some(thinking) = block.thinking.filter(|value| !value.is_empty()) {
                        events.push(StreamEvent::ReasoningDelta(thinking));
                    }
                } else if block.kind == "text" {
                    if let Some(text) = block.text.filter(|value| !value.is_empty()) {
                        extend_stream_events(&mut events, reasoning_filter.push(&text));
                    }
                }
            }
            Ok(AnthropicStreamAction::Events(events))
        }
        "content_block_delta" => {
            let Some(delta) = delta else {
                return Ok(AnthropicStreamAction::Events(Vec::new()));
            };
            match delta.kind.as_deref() {
                Some("text_delta") => match delta.text {
                    Some(text) if !text.is_empty() => {
                        let mut events = Vec::new();
                        extend_stream_events(&mut events, reasoning_filter.push(&text));
                        Ok(AnthropicStreamAction::Events(events))
                    }
                    _ => Ok(AnthropicStreamAction::Events(Vec::new())),
                },
                Some("thinking_delta") => match delta.thinking {
                    Some(thinking) if !thinking.is_empty() => {
                        Ok(AnthropicStreamAction::Events(vec![
                            StreamEvent::ReasoningDelta(thinking),
                        ]))
                    }
                    _ => Ok(AnthropicStreamAction::Events(Vec::new())),
                },
                Some("input_json_delta") => match delta.partial_json {
                    Some(partial_json) if !partial_json.is_empty() => {
                        Ok(AnthropicStreamAction::Events(vec![
                            StreamEvent::ToolCallDelta {
                                index,
                                id: None,
                                name: None,
                                arguments_delta: partial_json,
                            },
                        ]))
                    }
                    _ => Ok(AnthropicStreamAction::Events(Vec::new())),
                },
                _ => Ok(AnthropicStreamAction::Events(Vec::new())),
            }
        }
        "message_delta" => {
            if let Some(delta) = delta {
                if let Some(reason) = delta.stop_reason {
                    *finish_reason = Some(reason);
                }
            }
            Ok(AnthropicStreamAction::Events(Vec::new()))
        }
        "message_stop" => Ok(AnthropicStreamAction::Done),
        _ => Ok(AnthropicStreamAction::Events(Vec::new())),
    }
}

fn process_anthropic_events(
    events: Vec<SseEvent>,
    finish_reason: &mut Option<String>,
    saw_done: &mut bool,
    reasoning_filter: &mut ReasoningFilter,
) -> Result<Vec<StreamEvent>, ProviderError> {
    let mut out = Vec::new();
    for event in events {
        match decode_anthropic_event(&event, finish_reason, reasoning_filter)? {
            AnthropicStreamAction::Events(events) => out.extend(events),
            AnthropicStreamAction::Done => {
                *saw_done = true;
                break;
            }
        }
    }
    Ok(out)
}
