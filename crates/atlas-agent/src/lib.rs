//! Bounded gather/model/tool/repeat loop for Atlas.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use atlas_llm::{
    CompletionRequest, Message, Provider, ProviderError, Role, ToolCall, ToolDefinition,
};
use atlas_tools::{ToolExecutor, ToolGuard, ToolRequest};
use thiserror::Error;
use tokio_util::sync::CancellationToken;

const TASK_GUIDANCE: &str = "For non-trivial tasks, state a brief, actionable plan before using tools; then take the direct route and avoid unnecessary exploration. For trivial requests, answer or act directly.";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentConfig {
    pub model: String,
    pub max_steps: usize,
    pub repeated_failure_limit: usize,
    /// Approximate prompt-token budget. Messages are estimated at four UTF-8
    /// bytes per token plus per-message overhead; provider-specific tool
    /// schemas and hidden tokens are not included.
    pub max_context_tokens: usize,
}

impl Default for AgentConfig {
    fn default() -> Self {
        Self {
            model: "default".to_owned(),
            max_steps: 12,
            repeated_failure_limit: 3,
            max_context_tokens: 32_000,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentResult {
    pub answer: String,
    pub steps: usize,
    pub tool_calls: usize,
    pub verifications: Vec<VerificationResult>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerificationCheck {
    /// Confirm a workspace-relative file can be resolved and read.
    FileExists(std::path::PathBuf),
    /// Run a verification command through the configured sandbox.
    CommandSucceeds(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerificationResult {
    pub description: String,
    pub passed: bool,
    pub detail: String,
}

#[derive(Debug, Error)]
pub enum AgentError {
    #[error("invalid agent configuration: {reason}")]
    InvalidConfig { reason: &'static str },
    #[error("model provider failed: {0}")]
    Provider(#[from] ProviderError),
    #[error("agent reached the configured limit of {max_steps} model steps")]
    StepLimit { max_steps: usize },
    #[error("agent context must include at least one user message")]
    MissingUserMessage,
    #[error("system and user instructions require approximately {required_tokens} tokens, exceeding the context budget of {max_tokens}")]
    InstructionsExceedContext {
        required_tokens: usize,
        max_tokens: usize,
    },
    #[error("tool {tool} failed identically {failures} times; stopping the loop")]
    RepeatedFailure { tool: String, failures: usize },
    #[error("tool call {name} has invalid arguments: {reason}")]
    InvalidToolArguments { name: String, reason: &'static str },
    #[error("tool call arguments could not be serialized")]
    SerializeToolCall,
    #[error("tool execution failed: {0}")]
    ToolExecutor(#[from] atlas_tools::ToolError),
    #[error("tool guard is unavailable")]
    ToolGuardUnavailable,
}

pub struct Agent {
    provider: Arc<dyn Provider>,
    tools: ToolExecutor,
    guard: Arc<Mutex<ToolGuard>>,
    config: AgentConfig,
}

impl Agent {
    pub fn new(
        provider: Arc<dyn Provider>,
        guard: Arc<Mutex<ToolGuard>>,
        config: AgentConfig,
    ) -> Result<Self, AgentError> {
        if config.model.trim().is_empty() {
            return Err(AgentError::InvalidConfig {
                reason: "model must not be empty",
            });
        }
        if config.max_steps == 0 {
            return Err(AgentError::InvalidConfig {
                reason: "max_steps must be greater than zero",
            });
        }
        if config.repeated_failure_limit == 0 {
            return Err(AgentError::InvalidConfig {
                reason: "repeated_failure_limit must be greater than zero",
            });
        }
        if config.max_context_tokens == 0 {
            return Err(AgentError::InvalidConfig {
                reason: "max_context_tokens must be greater than zero",
            });
        }
        let workspace = guard
            .lock()
            .map_err(|_| AgentError::ToolGuardUnavailable)?
            .workspace()
            .to_path_buf();
        Ok(Self {
            provider,
            tools: ToolExecutor::new(workspace)?,
            guard,
            config,
        })
    }

    pub async fn run(&self, user_input: &str) -> Result<AgentResult, AgentError> {
        self.run_with_context(vec![Message::text(Role::User, user_input)])
            .await
    }

    /// Runs a turn with an assembled system prompt (personality, relevant
    /// memory, corrections) before the user message.
    pub async fn run_with_system_prompt(
        &self,
        system_prompt: &str,
        user_input: &str,
    ) -> Result<AgentResult, AgentError> {
        self.run_with_context(vec![
            Message::text(Role::System, system_prompt),
            Message::text(Role::User, user_input),
        ])
        .await
    }

    /// Runs the model/tool loop, then checks caller-declared acceptance
    /// evidence against real workspace state. Failed checks are surfaced in
    /// the returned answer so an unsupported "done" claim is not presented as
    /// verified completion.
    pub async fn run_verified(
        &self,
        user_input: &str,
        checks: &[VerificationCheck],
    ) -> Result<AgentResult, AgentError> {
        let mut result = self.run(user_input).await?;
        result.verifications = checks.iter().map(|check| self.verify(check)).collect();
        let failed = result
            .verifications
            .iter()
            .filter(|verification| !verification.passed)
            .collect::<Vec<_>>();
        if !failed.is_empty() {
            result.answer.push_str("\n\nState check failed:");
            for verification in failed {
                result.answer.push_str(&format!(
                    "\n- {}: {}",
                    verification.description, verification.detail
                ));
            }
        }
        Ok(result)
    }

    /// Continues from caller-supplied context, preserving all messages between
    /// model turns and appending tool call/result messages as the loop runs.
    pub async fn run_with_context(
        &self,
        mut messages: Vec<Message>,
    ) -> Result<AgentResult, AgentError> {
        if !messages.iter().any(|message| message.role == Role::User) {
            return Err(AgentError::MissingUserMessage);
        }
        if !messages
            .iter()
            .any(|message| message.role == Role::System && message.content == TASK_GUIDANCE)
        {
            messages.insert(0, Message::text(Role::System, TASK_GUIDANCE));
        }
        let definitions = tool_definitions();
        let mut steps = 0usize;
        let mut tool_calls = 0usize;
        let mut failing_calls: BTreeMap<String, usize> = BTreeMap::new();
        let mut pending_checks: Vec<VerificationCheck> = Vec::new();

        loop {
            if steps >= self.config.max_steps {
                return Err(AgentError::StepLimit {
                    max_steps: self.config.max_steps,
                });
            }
            fit_context(&mut messages, self.config.max_context_tokens)?;
            let request = CompletionRequest {
                model: self.config.model.clone(),
                messages: messages.clone(),
                max_tokens: None,
                temperature: None,
                tools: definitions.clone(),
            };
            let response = self
                .provider
                .complete_with_cancel(request, CancellationToken::new())
                .await?;
            steps += 1;
            if response.tool_calls.is_empty() {
                let result = AgentResult {
                    answer: response.content,
                    steps,
                    tool_calls,
                    verifications: Vec::new(),
                };
                return Ok(self.apply_checks(result, &pending_checks));
            }
            if steps >= self.config.max_steps {
                return Err(AgentError::StepLimit {
                    max_steps: self.config.max_steps,
                });
            }

            let assistant_calls = serde_json::to_string(
                &response
                    .tool_calls
                    .iter()
                    .map(|call| {
                        serde_json::json!({
                            "id": call.id,
                            "name": call.name,
                            "arguments": call.arguments,
                        })
                    })
                    .collect::<Vec<_>>(),
            )
            .map_err(|_| AgentError::SerializeToolCall)?;
            messages.push(Message::text(
                Role::Assistant,
                format!("tool_calls={assistant_calls}"),
            ));

            for call in response.tool_calls {
                tool_calls += 1;
                let key = serde_json::to_string(&serde_json::json!({
                    "name": call.name,
                    "arguments": call.arguments,
                }))
                .map_err(|_| AgentError::SerializeToolCall)?;
                let result = self.execute_tool_call(&call);
                match result {
                    Ok((text, check)) => {
                        failing_calls.remove(&key);
                        if let Some(check) = check {
                            if !pending_checks.contains(&check) {
                                pending_checks.push(check);
                            }
                        }
                        messages.push(tool_message(&call, &text));
                    }
                    Err(error) => {
                        let failures = failing_calls.entry(key).or_default();
                        *failures += 1;
                        let error_text = error.to_string();
                        messages.push(tool_message(&call, &format!("Tool error: {error_text}")));
                        if *failures >= self.config.repeated_failure_limit {
                            return Err(AgentError::RepeatedFailure {
                                tool: call.name,
                                failures: *failures,
                            });
                        }
                    }
                }
            }
        }
    }

    fn execute_tool_call(
        &self,
        call: &ToolCall,
    ) -> Result<(String, Option<VerificationCheck>), AgentError> {
        let request = request_from_call(call)?;
        let check = match &request {
            ToolRequest::Write { path, .. } | ToolRequest::Edit { path, .. } => {
                Some(VerificationCheck::FileExists(path.clone()))
            }
            _ => None,
        };
        let output = self.execute_guarded(request)?;
        let truncation = if output.truncated {
            "\n[tool output truncated]"
        } else {
            ""
        };
        Ok((format!("{}{}", output.text, truncation), check))
    }

    fn execute_guarded(&self, request: ToolRequest) -> Result<atlas_tools::ToolOutput, AgentError> {
        let mut guard = self
            .guard
            .lock()
            .map_err(|_| AgentError::ToolGuardUnavailable)?;
        Ok(self.tools.execute(request, &mut guard)?)
    }

    fn apply_checks(&self, mut result: AgentResult, checks: &[VerificationCheck]) -> AgentResult {
        if checks.is_empty() {
            return result;
        }
        let verifications = checks
            .iter()
            .map(|check| self.verify(check))
            .collect::<Vec<_>>();
        let failed = verifications
            .iter()
            .filter(|verification| !verification.passed)
            .collect::<Vec<_>>();
        if !failed.is_empty() {
            result.answer.push_str("\n\nState check failed:");
            for verification in failed {
                result.answer.push_str(&format!(
                    "\n- {}: {}",
                    verification.description, verification.detail
                ));
            }
        }
        result.verifications.extend(verifications);
        result
    }

    fn verify(&self, check: &VerificationCheck) -> VerificationResult {
        match check {
            VerificationCheck::FileExists(path) => {
                let description = format!("file exists: {}", path.display());
                match self.execute_guarded(ToolRequest::Read { path: path.clone() }) {
                    Ok(_) => VerificationResult {
                        description,
                        passed: true,
                        detail: "file was read from the workspace".to_owned(),
                    },
                    Err(error) => VerificationResult {
                        description,
                        passed: false,
                        detail: error.to_string(),
                    },
                }
            }
            VerificationCheck::CommandSucceeds(command) => {
                let description = format!("command succeeds: {command}");
                match self.execute_guarded(ToolRequest::Shell {
                    command: command.clone(),
                }) {
                    Ok(output) => VerificationResult {
                        description,
                        passed: true,
                        detail: output.text,
                    },
                    Err(error) => VerificationResult {
                        description,
                        passed: false,
                        detail: error.to_string(),
                    },
                }
            }
        }
    }
}

/// Keeps every system/user message intact and removes the oldest non-user
/// history first until the approximate token budget is met. If instructions
/// alone exceed the budget, fail explicitly rather than silently dropping
/// them.
fn fit_context(messages: &mut Vec<Message>, max_tokens: usize) -> Result<(), AgentError> {
    let pinned_tokens = messages
        .iter()
        .filter(|message| matches!(message.role, Role::System | Role::User))
        .map(estimate_message_tokens)
        .sum::<usize>();
    if pinned_tokens > max_tokens {
        return Err(AgentError::InstructionsExceedContext {
            required_tokens: pinned_tokens,
            max_tokens,
        });
    }

    while estimate_context_tokens(messages) > max_tokens {
        let Some(index) = messages
            .iter()
            .position(|message| !matches!(message.role, Role::System | Role::User))
        else {
            return Err(AgentError::InstructionsExceedContext {
                required_tokens: pinned_tokens,
                max_tokens,
            });
        };
        messages.remove(index);
    }
    Ok(())
}

fn estimate_context_tokens(messages: &[Message]) -> usize {
    messages.iter().map(estimate_message_tokens).sum()
}

fn estimate_message_tokens(message: &Message) -> usize {
    // Four bytes/token is a conservative, deterministic approximation for
    // English prose, with four tokens reserved for role/message framing.
    message.content.len().div_ceil(4).saturating_add(4)
}

fn tool_message(call: &ToolCall, content: &str) -> Message {
    Message::text(
        Role::Tool,
        format!("tool={} id={}\n{content}", call.name, call.id),
    )
}

fn request_from_call(call: &ToolCall) -> Result<ToolRequest, AgentError> {
    let invalid = |reason| AgentError::InvalidToolArguments {
        name: call.name.clone(),
        reason,
    };
    let object = call
        .arguments
        .as_object()
        .ok_or_else(|| invalid("arguments must be an object"))?;
    let string = |key: &'static str| {
        object
            .get(key)
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| invalid("required string argument is missing"))
    };
    match call.name.as_str() {
        "shell" => Ok(ToolRequest::Shell {
            command: string("command")?.to_owned(),
        }),
        "read" => Ok(ToolRequest::Read {
            path: string("path")?.into(),
        }),
        "write" => Ok(ToolRequest::Write {
            path: string("path")?.into(),
            content: string("content")?.to_owned(),
        }),
        "edit" => Ok(ToolRequest::Edit {
            path: string("path")?.into(),
            old: string("old")?.to_owned(),
            new: string("new")?.to_owned(),
        }),
        "search" => Ok(ToolRequest::Search {
            path: string("path")?.into(),
            query: string("query")?.to_owned(),
        }),
        "system_info" => Ok(ToolRequest::SystemInfo),
        "host_action" => Ok(ToolRequest::HostAction {
            action_json: string("action_json")?.to_owned(),
            scope: string("scope")?.to_owned(),
        }),
        "detect_external_agents" => Ok(ToolRequest::DetectExternalAgents),
        _ => Err(invalid("unknown tool name")),
    }
}

fn tool_definitions() -> Vec<ToolDefinition> {
    let schema = |required: &[&str], properties: serde_json::Value| {
        serde_json::json!({
            "type": "object",
            "properties": properties,
            "required": required,
            "additionalProperties": false
        })
    };
    vec![
        ToolDefinition {
            name: "shell".to_owned(),
            description: "Run a shell command inside verified Atlas containment.".to_owned(),
            parameters: schema(
                &["command"],
                serde_json::json!({"command":{"type":"string"}}),
            ),
        },
        ToolDefinition {
            name: "read".to_owned(),
            description: "Read a UTF-8 text file inside the workspace.".to_owned(),
            parameters: schema(&["path"], serde_json::json!({"path":{"type":"string"}})),
        },
        ToolDefinition {
            name: "write".to_owned(),
            description: "Write text to a file inside the workspace.".to_owned(),
            parameters: schema(
                &["path", "content"],
                serde_json::json!({"path":{"type":"string"},"content":{"type":"string"}}),
            ),
        },
        ToolDefinition {
            name: "edit".to_owned(),
            description: "Replace one exact text match; zero or multiple matches fail.".to_owned(),
            parameters: schema(
                &["path", "old", "new"],
                serde_json::json!({
                    "path":{"type":"string"},
                    "old":{"type":"string"},
                    "new":{"type":"string"}
                }),
            ),
        },
        ToolDefinition {
            name: "search".to_owned(),
            description: "Find a literal string in workspace files.".to_owned(),
            parameters: schema(
                &["path", "query"],
                serde_json::json!({"path":{"type":"string"},"query":{"type":"string"}}),
            ),
        },
        ToolDefinition {
            name: "system_info".to_owned(),
            description: "Report OS, CPU, memory, and disk information.".to_owned(),
            parameters: schema(&[], serde_json::json!({})),
        },
        ToolDefinition {
            name: "host_action".to_owned(),
            description: "Request a typed host action through the separate Atlas broker. The broker enforces grants or one-time approval; never use shell for host changes. If the broker is unavailable or denies the request, report that without trying a workaround.".to_owned(),
            parameters: schema(
                &["action_json", "scope"],
                serde_json::json!({
                    "action_json":{"type":"string","description":"Strict JSON object for one typed broker action; not shell text."},
                    "scope":{"type":"string","description":"Previously approved grant scope, normally workspace."}
                }),
            ),
        },
        ToolDefinition {
            name: "detect_external_agents".to_owned(),
            description: "Ask the separate broker to detect installed Claude Code, OpenCode, and Codex executables on the host. Does not launch anything.".to_owned(),
            parameters: schema(&[], serde_json::json!({})),
        },
    ]
}
