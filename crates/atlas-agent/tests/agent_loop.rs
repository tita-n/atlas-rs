use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
mod support;

use atlas_agent::{Agent, AgentConfig, AgentError, VerificationCheck};
use atlas_llm::{
    CancellationToken, CompletionRequest, CompletionResponse, FinishReason, Message, Provider,
    ProviderError, ProviderStream, Role, ToolCall,
};
use support::test_guard;

#[derive(Clone)]
struct ScriptedProvider {
    responses: Arc<Mutex<VecDeque<CompletionResponse>>>,
    requests: Arc<Mutex<Vec<CompletionRequest>>>,
}

impl ScriptedProvider {
    fn new(responses: impl IntoIterator<Item = CompletionResponse>) -> Self {
        Self {
            responses: Arc::new(Mutex::new(responses.into_iter().collect())),
            requests: Arc::new(Mutex::new(Vec::new())),
        }
    }

    fn request_count(&self) -> usize {
        self.requests.lock().expect("request lock").len()
    }
}

#[async_trait]
impl Provider for ScriptedProvider {
    fn id(&self) -> &'static str {
        "scripted"
    }

    async fn complete_with_cancel(
        &self,
        request: CompletionRequest,
        _cancel: CancellationToken,
    ) -> Result<CompletionResponse, ProviderError> {
        self.requests.lock().expect("request lock").push(request);
        self.responses
            .lock()
            .expect("response lock")
            .pop_front()
            .ok_or_else(|| ProviderError::InvalidConfig("script exhausted".to_owned()))
    }

    async fn stream_with_cancel(
        &self,
        _request: CompletionRequest,
        _cancel: CancellationToken,
    ) -> Result<ProviderStream, ProviderError> {
        Err(ProviderError::InvalidConfig(
            "streaming is not used by these loop tests".to_owned(),
        ))
    }
}

fn completion(content: &str, tool_calls: Vec<ToolCall>) -> CompletionResponse {
    CompletionResponse {
        content: content.to_owned(),
        reasoning: String::new(),
        tool_calls,
        finish_reason: if content.is_empty() {
            FinishReason::ToolCalls
        } else {
            FinishReason::Stop
        },
    }
}

fn call(name: &str, arguments: serde_json::Value) -> ToolCall {
    ToolCall {
        id: format!("call-{name}"),
        name: name.to_owned(),
        arguments,
    }
}

#[tokio::test]
async fn gathers_context_executes_tool_and_returns_followup_answer() {
    let root = tempfile::tempdir().expect("workspace");
    let provider = ScriptedProvider::new([
        completion(
            "",
            vec![call(
                "write",
                serde_json::json!({"path":"result.txt","content":"created by tool"}),
            )],
        ),
        completion("The file was created and verified.", vec![]),
    ]);
    let _guard = test_guard(root.path());
    let agent = Agent::new(
        Arc::new(provider.clone()),
        _guard.guard.clone(),
        AgentConfig {
            model: "test-model".to_owned(),
            max_steps: 4,
            repeated_failure_limit: 2,
            max_context_tokens: 10_000,
        },
    )
    .expect("agent");

    let result = agent
        .run_with_context(vec![
            Message::text(Role::System, "Preserve this operator constraint."),
            Message::text(Role::User, "Create result.txt with a short note."),
        ])
        .await
        .expect("run");
    assert_eq!(result.answer, "The file was created and verified.");
    assert_eq!(result.steps, 2);
    assert_eq!(result.tool_calls, 1);
    assert_eq!(provider.request_count(), 2);
    let requests = provider.requests.lock().expect("request lock");
    assert!(requests[0]
        .messages
        .iter()
        .any(|message| message.content == "Preserve this operator constraint."));
    assert!(requests[0].messages.iter().any(|message| {
        message.role == Role::System
            && message
                .content
                .contains("For non-trivial tasks, state a brief")
    }));
    assert!(requests[1]
        .messages
        .iter()
        .any(|message| message.content == "Preserve this operator constraint."));
    assert_eq!(
        requests[0]
            .tools
            .iter()
            .map(|tool| tool.name.as_str())
            .collect::<Vec<_>>(),
        ToolRequestNames::EXPECTED
    );
    assert_eq!(
        std::fs::read_to_string(root.path().join("result.txt")).expect("created file"),
        "created by tool"
    );
}

struct ToolRequestNames;

impl ToolRequestNames {
    const EXPECTED: [&'static str; 8] = [
        "shell",
        "read",
        "write",
        "edit",
        "search",
        "system_info",
        "host_action",
        "detect_external_agents",
    ];
}

#[tokio::test]
async fn max_step_limit_stops_before_an_extra_tool_execution() {
    let root = tempfile::tempdir().expect("workspace");
    let provider = ScriptedProvider::new([completion(
        "",
        vec![call(
            "write",
            serde_json::json!({"path":"should-not-exist","content":"no"}),
        )],
    )]);
    let _guard = test_guard(root.path());
    let agent = Agent::new(
        Arc::new(provider.clone()),
        _guard.guard.clone(),
        AgentConfig {
            model: "test-model".to_owned(),
            max_steps: 1,
            repeated_failure_limit: 2,
            max_context_tokens: 10_000,
        },
    )
    .expect("agent");
    assert!(matches!(
        agent.run("do it").await,
        Err(AgentError::StepLimit { max_steps: 1 })
    ));
    assert!(!root.path().join("should-not-exist").exists());
    assert_eq!(provider.request_count(), 1);
}

#[tokio::test]
async fn repeated_identical_tool_failures_stop_the_loop() {
    let root = tempfile::tempdir().expect("workspace");
    let repeated = call(
        "edit",
        serde_json::json!({"path":"missing.txt","old":"x","new":"y"}),
    );
    let provider = ScriptedProvider::new([
        completion("", vec![repeated.clone()]),
        completion(
            "",
            vec![ToolCall {
                id: "different-call-id".to_owned(),
                ..repeated
            }],
        ),
        completion("should never be requested", vec![]),
    ]);
    let _guard = test_guard(root.path());
    let agent = Agent::new(
        Arc::new(provider.clone()),
        _guard.guard.clone(),
        AgentConfig {
            model: "test-model".to_owned(),
            max_steps: 5,
            repeated_failure_limit: 2,
            max_context_tokens: 10_000,
        },
    )
    .expect("agent");
    assert!(matches!(
        agent.run("edit the file").await,
        Err(AgentError::RepeatedFailure { tool, failures })
            if tool == "edit" && failures == 2
    ));
    assert_eq!(provider.request_count(), 2);
}

#[tokio::test]
async fn malformed_and_unknown_tool_calls_are_reported_to_model() {
    let root = tempfile::tempdir().expect("workspace");
    let provider = ScriptedProvider::new([
        completion(
            "",
            vec![
                call("unknown", serde_json::json!({})),
                call("read", serde_json::json!({"path":false})),
            ],
        ),
        completion("I cannot run that tool.", vec![]),
    ]);
    let _guard = test_guard(root.path());
    let agent = Agent::new(
        Arc::new(provider.clone()),
        _guard.guard.clone(),
        AgentConfig {
            model: "test-model".to_owned(),
            max_steps: 3,
            repeated_failure_limit: 2,
            max_context_tokens: 10_000,
        },
    )
    .expect("agent");
    let result = agent.run("try unknown tool").await.expect("run");
    assert_eq!(result.answer, "I cannot run that tool.");
    assert_eq!(result.tool_calls, 2);
    let requests = provider.requests.lock().expect("request lock");
    assert!(requests[1]
        .messages
        .iter()
        .any(|message| message.role == Role::Tool && message.content.contains("unknown tool")));
    assert!(requests[1].messages.iter().any(|message| {
        message.role == Role::Tool && message.content.contains("required string argument")
    }));
}

#[tokio::test]
async fn context_budget_drops_old_assistant_tool_history_but_keeps_instructions() {
    let root = tempfile::tempdir().expect("workspace");
    let provider = ScriptedProvider::new([completion("done", vec![])]);
    let _guard = test_guard(root.path());
    let agent = Agent::new(
        Arc::new(provider.clone()),
        _guard.guard.clone(),
        AgentConfig {
            model: "test-model".to_owned(),
            max_steps: 2,
            repeated_failure_limit: 2,
            max_context_tokens: 80,
        },
    )
    .expect("agent");

    let system = "Keep the operator constraint.";
    let user = "Finish the current request.";
    let result = agent
        .run_with_context(vec![
            Message::text(Role::System, system),
            Message::text(Role::User, user),
            Message::text(Role::Assistant, "old assistant response ".repeat(40)),
            Message::text(Role::Tool, "old tool result ".repeat(40)),
        ])
        .await
        .expect("history trimmed");
    assert_eq!(result.answer, "done");

    let requests = provider.requests.lock().expect("request lock");
    let messages = &requests[0].messages;
    assert!(messages
        .iter()
        .any(|message| message.role == Role::System && message.content == system));
    assert!(messages
        .iter()
        .any(|message| message.role == Role::User && message.content == user));
    assert!(!messages
        .iter()
        .any(|message| message.content.starts_with("old ")));
}

#[tokio::test]
async fn context_budget_fails_instead_of_dropping_user_instructions() {
    let root = tempfile::tempdir().expect("workspace");
    let provider = ScriptedProvider::new([completion("should not run", vec![])]);
    let _guard = test_guard(root.path());
    let agent = Agent::new(
        Arc::new(provider.clone()),
        _guard.guard.clone(),
        AgentConfig {
            model: "test-model".to_owned(),
            max_steps: 2,
            repeated_failure_limit: 2,
            max_context_tokens: 8,
        },
    )
    .expect("agent");

    assert!(matches!(
        agent
            .run("A user instruction that is larger than the tiny budget")
            .await,
        Err(AgentError::InstructionsExceedContext { max_tokens: 8, .. })
    ));
    assert_eq!(provider.request_count(), 0);
}

#[tokio::test]
async fn verified_run_checks_real_file_and_command_state_before_final_answer() {
    let root = tempfile::tempdir().expect("workspace");
    let provider = ScriptedProvider::new([completion("All done.", vec![])]);
    let _guard = test_guard(root.path());
    let agent = Agent::new(
        Arc::new(provider),
        _guard.guard.clone(),
        AgentConfig {
            model: "test-model".to_owned(),
            max_steps: 2,
            repeated_failure_limit: 2,
            max_context_tokens: 10_000,
        },
    )
    .expect("agent");
    std::fs::write(root.path().join("result.txt"), "real output").expect("fixture");

    let result = agent
        .run_verified(
            "Create result.txt and run its tests.",
            &[
                VerificationCheck::FileExists("result.txt".into()),
                VerificationCheck::CommandSucceeds(
                    "test \"$(cat result.txt)\" = 'real output'".into(),
                ),
                VerificationCheck::CommandSucceeds("test -f missing.txt".into()),
            ],
        )
        .await
        .expect("verified run");

    assert_eq!(result.verifications.len(), 3);
    assert!(result.verifications[0].passed);
    assert!(result.verifications[1].passed);
    assert!(!result.verifications[2].passed);
    assert!(result.answer.contains("State check failed"));
    assert!(result.answer.contains("missing.txt"));
}

#[tokio::test]
async fn proof_creates_two_real_files_and_runs_their_test_script() {
    let root = tempfile::tempdir().expect("workspace");
    let provider = ScriptedProvider::new([
        completion(
            "",
            vec![call(
                "write",
                serde_json::json!({"path":"first.txt","content":"alpha"}),
            )],
        ),
        completion(
            "",
            vec![call(
                "write",
                serde_json::json!({"path":"second.txt","content":"beta"}),
            )],
        ),
        completion(
            "",
            vec![call(
                "write",
                serde_json::json!({
                    "path":"test-files.sh",
                    "content":"#!/bin/sh\nset -eu\ntest \"$(cat first.txt)\" = alpha\ntest \"$(cat second.txt)\" = beta\nprintf '2 files verified\\n'\n"
                }),
            )],
        ),
        completion(
            "",
            vec![call(
                "shell",
                serde_json::json!({"command":"sh test-files.sh"}),
            )],
        ),
        completion(
            "Created both files and ran their checks successfully.",
            vec![],
        ),
    ]);
    let _guard = test_guard(root.path());
    let agent = Agent::new(
        Arc::new(provider),
        _guard.guard.clone(),
        AgentConfig {
            model: "test-model".to_owned(),
            max_steps: 6,
            repeated_failure_limit: 2,
            max_context_tokens: 10_000,
        },
    )
    .expect("agent");

    let result = agent
        .run("Create two files and run their tests.")
        .await
        .expect("proof workflow");
    assert_eq!(
        std::fs::read_to_string(root.path().join("first.txt")).expect("first file"),
        "alpha"
    );
    assert_eq!(
        std::fs::read_to_string(root.path().join("second.txt")).expect("second file"),
        "beta"
    );
    assert!(root.path().join("test-files.sh").is_file());
    assert!(result.answer.contains("successfully"));
    assert_eq!(result.steps, 5);
    assert_eq!(result.tool_calls, 4);
}

#[tokio::test]
async fn automatic_verification_reports_removed_written_file_before_done() {
    let root = tempfile::tempdir().expect("workspace");
    let provider = ScriptedProvider::new([
        completion(
            "",
            vec![call(
                "write",
                serde_json::json!({"path":"temporary.txt","content":"created"}),
            )],
        ),
        completion(
            "",
            vec![call(
                "shell",
                serde_json::json!({"command":"rm temporary.txt"}),
            )],
        ),
        completion("Done.", vec![]),
    ]);
    let _guard = test_guard(root.path());
    let agent = Agent::new(
        Arc::new(provider),
        _guard.guard.clone(),
        AgentConfig {
            model: "test-model".to_owned(),
            max_steps: 5,
            repeated_failure_limit: 2,
            max_context_tokens: 10_000,
        },
    )
    .expect("agent");

    let result = agent
        .run_with_context(vec![Message::text(Role::User, "Create temporary.txt")])
        .await
        .expect("run");
    assert_eq!(result.verifications.len(), 1);
    assert!(!result.verifications[0].passed);
    assert!(result.answer.contains("State check failed"));
    assert!(result.answer.contains("temporary.txt"));
}

#[test]
fn config_rejects_zero_step_or_repeat_limits() {
    let root = tempfile::tempdir().expect("workspace");
    let provider = ScriptedProvider::new([]);
    let _guard = test_guard(root.path());
    let error = Agent::new(
        Arc::new(provider),
        _guard.guard.clone(),
        AgentConfig {
            model: "test-model".to_owned(),
            max_steps: 0,
            repeated_failure_limit: 1,
            max_context_tokens: 10_000,
        },
    )
    .err()
    .expect("zero steps rejected");
    assert!(matches!(error, AgentError::InvalidConfig { .. }));

    let provider = ScriptedProvider::new([]);
    let _guard = test_guard(root.path());
    let error = Agent::new(
        Arc::new(provider),
        _guard.guard.clone(),
        AgentConfig {
            model: "test-model".to_owned(),
            max_steps: 1,
            repeated_failure_limit: 0,
            max_context_tokens: 10_000,
        },
    )
    .err()
    .expect("zero repeat limit rejected");
    assert!(matches!(error, AgentError::InvalidConfig { .. }));
}
