//! Reconstructs a complete response from streamed provider events.

use std::collections::BTreeMap;

use crate::error::ProviderError;
use crate::provider::ProviderStream;
use crate::types::{CompletionResponse, FinishReason, StreamEvent, ToolCall};

#[derive(Debug, Default)]
struct PartialToolCall {
    id: String,
    name: String,
    arguments: String,
}

#[derive(Debug, Default)]
pub struct StreamAssembler {
    content: String,
    reasoning: String,
    tool_calls: BTreeMap<usize, PartialToolCall>,
    finish_reason: Option<FinishReason>,
    done: bool,
}

impl StreamAssembler {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push(&mut self, event: StreamEvent) {
        match event {
            StreamEvent::TextDelta(text) => self.content.push_str(&text),
            StreamEvent::ReasoningDelta(text) => self.reasoning.push_str(&text),
            StreamEvent::ToolCallDelta {
                index,
                id,
                name,
                arguments_delta,
            } => {
                let call = self.tool_calls.entry(index).or_default();
                if let Some(id) = id {
                    call.id.push_str(&id);
                }
                if let Some(name) = name {
                    call.name.push_str(&name);
                }
                call.arguments.push_str(&arguments_delta);
            }
            StreamEvent::Done { finish_reason } => {
                self.finish_reason = Some(finish_reason);
                self.done = true;
            }
        }
    }

    pub fn finish(self) -> Result<CompletionResponse, ProviderError> {
        let finish_reason = if self.done {
            self.finish_reason.ok_or(ProviderError::IncompleteStream)?
        } else {
            return Err(ProviderError::IncompleteStream);
        };
        let mut tool_calls = Vec::with_capacity(self.tool_calls.len());
        for (_, call) in self.tool_calls {
            let trimmed = call.arguments.trim();
            let arguments = if trimmed.is_empty() {
                serde_json::Value::Object(serde_json::Map::new())
            } else {
                serde_json::from_str(trimmed).map_err(|error| {
                    ProviderError::InvalidToolArguments {
                        message: error.to_string(),
                    }
                })?
            };
            tool_calls.push(ToolCall {
                id: call.id,
                name: call.name,
                arguments,
            });
        }
        Ok(CompletionResponse {
            content: self.content,
            reasoning: self.reasoning,
            tool_calls,
            finish_reason,
        })
    }
}

/// Collects a whole provider stream into one assembled completion response.
pub async fn collect_stream(
    mut stream: ProviderStream,
) -> Result<CompletionResponse, ProviderError> {
    let mut assembler = StreamAssembler::new();
    while let Some(item) = stream.next().await {
        assembler.push(item?);
    }
    assembler.finish()
}
