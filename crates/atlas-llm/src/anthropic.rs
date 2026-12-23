//! Anthropic-compatible messages provider.

use async_trait::async_trait;
use serde::Deserialize;
use serde_json::json;

use crate::error::ProviderError;
use crate::provider::{api_error_message, build_http_client, normalize_base_url, Provider};
use crate::types::{
    parse_anthropic_finish_reason, CompletionRequest, CompletionResponse, Role, ToolCall,
};

pub const ANTHROPIC_DEFAULT_BASE_URL: &str = "https://api.anthropic.com/v1";
pub const ANTHROPIC_VERSION: &str = "2023-06-01";
const DEFAULT_MAX_TOKENS: u32 = 4096;

#[derive(Debug, Clone)]
pub struct AnthropicProvider {
    client: reqwest::Client,
    base_url: String,
    api_key: String,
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
        })
    }

    pub fn with_default_url(api_key: impl Into<String>) -> Result<Self, ProviderError> {
        Self::new(ANTHROPIC_DEFAULT_BASE_URL, api_key)
    }

    fn request_body(request: &CompletionRequest) -> serde_json::Value {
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
        body
    }
}

#[async_trait]
impl Provider for AnthropicProvider {
    fn id(&self) -> &'static str {
        "anthropic"
    }

    async fn complete(
        &self,
        request: CompletionRequest,
    ) -> Result<CompletionResponse, ProviderError> {
        let url = format!("{}/messages", self.base_url);
        let body = Self::request_body(&request);
        let response = self
            .client
            .post(url)
            .header("x-api-key", &self.api_key)
            .header("anthropic-version", ANTHROPIC_VERSION)
            .json(&body)
            .send()
            .await?;

        let status = response.status();
        let text = response.text().await?;
        if !status.is_success() {
            return Err(ProviderError::Api {
                provider: "anthropic",
                status: status.as_u16(),
                message: api_error_message(&text),
            });
        }

        parse_anthropic_response(&text)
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
    Thinking,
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
    let mut content = String::new();
    let mut tool_calls = Vec::new();
    for block in response.content {
        match block {
            AnthropicBlock::Text { text } => content.push_str(&text),
            AnthropicBlock::Thinking | AnthropicBlock::Other => {}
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
    Ok(CompletionResponse {
        content,
        tool_calls,
        finish_reason: parse_anthropic_finish_reason(response.stop_reason.as_deref()),
    })
}
