//! OpenAI-compatible chat completions provider.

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
    parse_openai_finish_reason, CompletionRequest, CompletionResponse, StreamEvent, ToolCall,
};

pub const OPENAI_DEFAULT_BASE_URL: &str = "https://api.openai.com/v1";

#[derive(Clone)]
pub struct OpenAiProvider {
    client: reqwest::Client,
    base_url: String,
    api_key: String,
    request_timeout: Duration,
}

impl fmt::Debug for OpenAiProvider {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("OpenAiProvider")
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
        let secret = "atlas-openai-canary-secret-456";
        let provider = OpenAiProvider::with_default_url(secret).expect("provider");
        let debug = format!("{provider:?}");
        assert!(
            !debug.contains(secret),
            "provider Debug leaked key: {debug}"
        );

        let body = OpenAiProvider::request_body(
            &CompletionRequest::text("model", crate::types::Role::User, "hello"),
            false,
        );
        let encoded = body.to_string();
        assert!(
            !encoded.contains(secret),
            "request body leaked key: {encoded}"
        );
    }
}

impl OpenAiProvider {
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
        Self::new(OPENAI_DEFAULT_BASE_URL, api_key)
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.request_timeout = timeout;
        self
    }

    fn request_body(request: &CompletionRequest, streaming: bool) -> serde_json::Value {
        let messages: Vec<serde_json::Value> = request
            .messages
            .iter()
            .map(|message| {
                json!({
                    "role": message.role.as_str(),
                    "content": message.content,
                })
            })
            .collect();
        let mut body = json!({
            "model": request.model,
            "messages": messages,
        });
        if let Some(max_tokens) = request.max_tokens {
            body["max_tokens"] = json!(max_tokens);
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
                        "type": "function",
                        "function": {
                            "name": tool.name,
                            "description": tool.description,
                            "parameters": tool.parameters,
                        }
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
        let url = format!("{}/chat/completions", self.base_url);
        let prepared = ensure_identity_instruction(request.clone());
        let body = Self::request_body(&prepared, streaming);
        let mut builder = self.client.post(url).bearer_auth(&self.api_key).json(&body);
        if streaming {
            builder = builder.header("accept", "text/event-stream");
        }
        let response = builder.send().await?;
        let status = response.status();
        if !status.is_success() {
            let text = response.text().await?;
            return Err(ProviderError::Api {
                provider: "openai",
                status: status.as_u16(),
                message: api_error_message(&text),
            });
        }
        Ok(response)
    }
}

#[async_trait]
impl Provider for OpenAiProvider {
    fn id(&self) -> &'static str {
        "openai"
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
            _ = tokio::time::sleep(timeout) => Err(ProviderError::Timeout { provider: "openai" }),
            result = async {
                let response = self.send(&request, false).await?;
                let text = response.text().await?;
                parse_openai_response(&text)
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
            _ = tokio::time::sleep(timeout) => return Err(ProviderError::Timeout { provider: "openai" }),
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
                        yield Err(ProviderError::Timeout { provider: "openai" });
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
                            match process_openai_events(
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
                                provider: "openai",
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
                        match process_openai_events(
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
                            provider: "openai",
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
                    finish_reason: parse_openai_finish_reason(finish_reason.as_deref()),
                });
            } else {
                yield Err(ProviderError::Stream {
                    provider: "openai",
                    message: "stream ended before completion marker".to_owned(),
                });
            }
        };
        Ok(require_stream_answer("openai", ProviderStream::new(stream)))
    }
}

#[derive(Debug, Deserialize)]
struct OpenAiResponse {
    #[serde(default)]
    choices: Vec<OpenAiChoice>,
}

#[derive(Debug, Deserialize)]
struct OpenAiChoice {
    message: OpenAiMessage,
    #[serde(default)]
    finish_reason: Option<String>,
}

#[derive(Debug, Deserialize)]
struct OpenAiMessage {
    #[serde(default)]
    content: Option<String>,
    #[serde(default)]
    reasoning_content: Option<String>,
    #[serde(default)]
    reasoning: Option<String>,
    #[serde(default)]
    tool_calls: Vec<OpenAiToolCall>,
}

#[derive(Debug, Deserialize)]
struct OpenAiToolCall {
    #[serde(default)]
    id: String,
    function: OpenAiFunction,
}

#[derive(Debug, Deserialize)]
struct OpenAiFunction {
    name: String,
    #[serde(default)]
    arguments: String,
}

fn parse_openai_response(text: &str) -> Result<CompletionResponse, ProviderError> {
    let response: OpenAiResponse =
        serde_json::from_str(text).map_err(|error| ProviderError::InvalidResponse {
            provider: "openai",
            message: error.to_string(),
        })?;
    let choice =
        response
            .choices
            .into_iter()
            .next()
            .ok_or_else(|| ProviderError::InvalidResponse {
                provider: "openai",
                message: "response contained no choices".to_owned(),
            })?;
    let mut tool_calls = Vec::with_capacity(choice.message.tool_calls.len());
    for call in choice.message.tool_calls {
        let arguments = if call.function.arguments.trim().is_empty() {
            serde_json::Value::Object(serde_json::Map::new())
        } else {
            serde_json::from_str(&call.function.arguments).map_err(|error| {
                ProviderError::InvalidResponse {
                    provider: "openai",
                    message: format!("invalid tool call arguments: {error}"),
                }
            })?
        };
        tool_calls.push(ToolCall {
            id: call.id,
            name: call.function.name,
            arguments,
        });
    }
    let (content, inline_reasoning) =
        split_inline_reasoning(&choice.message.content.unwrap_or_default());
    let mut reasoning = String::new();
    for field in [choice.message.reasoning_content, choice.message.reasoning]
        .into_iter()
        .flatten()
    {
        reasoning.push_str(&field);
    }
    reasoning.push_str(&inline_reasoning);
    require_completion_answer(
        "openai",
        CompletionResponse {
            content,
            reasoning,
            tool_calls,
            finish_reason: parse_openai_finish_reason(choice.finish_reason.as_deref()),
        },
    )
}

#[derive(Debug, Deserialize)]
struct OpenAiStreamChunk {
    #[serde(default)]
    choices: Vec<OpenAiStreamChoice>,
}

#[derive(Debug, Deserialize)]
struct OpenAiStreamChoice {
    #[serde(default)]
    delta: OpenAiStreamDelta,
    #[serde(default)]
    finish_reason: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
struct OpenAiStreamDelta {
    #[serde(default)]
    content: Option<String>,
    #[serde(default)]
    reasoning_content: Option<String>,
    #[serde(default)]
    reasoning: Option<String>,
    #[serde(default)]
    tool_calls: Vec<OpenAiStreamToolCall>,
}

#[derive(Debug, Default, Deserialize)]
struct OpenAiStreamToolCall {
    #[serde(default)]
    index: usize,
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    function: Option<OpenAiStreamFunction>,
}

#[derive(Debug, Default, Deserialize)]
struct OpenAiStreamFunction {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    arguments: Option<String>,
}

enum OpenAiStreamAction {
    Events(Vec<StreamEvent>),
    Done,
}

fn decode_openai_event(
    event: &SseEvent,
    finish_reason: &mut Option<String>,
    reasoning_filter: &mut ReasoningFilter,
) -> Result<OpenAiStreamAction, ProviderError> {
    if event.data.trim() == "[DONE]" {
        return Ok(OpenAiStreamAction::Done);
    }
    let chunk: OpenAiStreamChunk =
        serde_json::from_str(&event.data).map_err(|error| ProviderError::Stream {
            provider: "openai",
            message: format!("invalid SSE JSON: {error}"),
        })?;
    let Some(choice) = chunk.choices.into_iter().next() else {
        return Ok(OpenAiStreamAction::Events(Vec::new()));
    };
    if let Some(reason) = choice.finish_reason {
        *finish_reason = Some(reason);
    }
    let OpenAiStreamDelta {
        content,
        reasoning_content,
        reasoning,
        tool_calls,
    } = choice.delta;
    let mut events = Vec::new();
    if let Some(text) = content {
        extend_stream_events(&mut events, reasoning_filter.push(&text));
    }
    for field in [reasoning_content, reasoning].into_iter().flatten() {
        if !field.is_empty() {
            events.push(StreamEvent::ReasoningDelta(field));
        }
    }
    for call in tool_calls {
        let id = call.id.filter(|value| !value.is_empty());
        let (name, arguments_delta) = match call.function {
            Some(function) => (
                function.name.filter(|value| !value.is_empty()),
                function.arguments.unwrap_or_default(),
            ),
            None => (None, String::new()),
        };
        if id.is_some() || name.is_some() || !arguments_delta.is_empty() {
            events.push(StreamEvent::ToolCallDelta {
                index: call.index,
                id,
                name,
                arguments_delta,
            });
        }
    }
    Ok(OpenAiStreamAction::Events(events))
}

fn process_openai_events(
    events: Vec<SseEvent>,
    finish_reason: &mut Option<String>,
    saw_done: &mut bool,
    reasoning_filter: &mut ReasoningFilter,
) -> Result<Vec<StreamEvent>, ProviderError> {
    let mut out = Vec::new();
    for event in events {
        match decode_openai_event(&event, finish_reason, reasoning_filter)? {
            OpenAiStreamAction::Events(events) => out.extend(events),
            OpenAiStreamAction::Done => {
                *saw_done = true;
                break;
            }
        }
    }
    Ok(out)
}
