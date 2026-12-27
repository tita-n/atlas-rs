use std::sync::{Arc, Mutex};

use async_trait::async_trait;
mod support;

use atlas_agent::{Agent, AgentConfig};
use atlas_llm::{
    CancellationToken, CompletionRequest, CompletionResponse, FinishReason, Provider,
    ProviderError, ProviderStream, Role,
};
use atlas_memory::{load_or_create_personality, save_personality, Database, MessageRole};
use support::test_guard;

#[derive(Clone)]
struct RecordingProvider {
    requests: Arc<Mutex<Vec<CompletionRequest>>>,
}

#[async_trait]
impl Provider for RecordingProvider {
    fn id(&self) -> &'static str {
        "recording"
    }

    async fn complete_with_cancel(
        &self,
        request: CompletionRequest,
        _cancel: CancellationToken,
    ) -> Result<CompletionResponse, ProviderError> {
        self.requests.lock().expect("request lock").push(request);
        Ok(CompletionResponse {
            content: "The agora project is ready.".to_owned(),
            reasoning: String::new(),
            tool_calls: Vec::new(),
            finish_reason: FinishReason::Stop,
        })
    }

    async fn stream_with_cancel(
        &self,
        _request: CompletionRequest,
        _cancel: CancellationToken,
    ) -> Result<ProviderStream, ProviderError> {
        Err(ProviderError::InvalidConfig(
            "streaming is not used by this test".to_owned(),
        ))
    }
}

#[tokio::test]
async fn memory_prompt_reaches_model_request_after_restart() {
    let root = tempfile::tempdir().expect("tempdir");
    let db_path = root.path().join("atlas.db");
    let personality_path = root.path().join("config/personality.md");
    load_or_create_personality(&personality_path).expect("personality");
    save_personality(&personality_path, "Be a calm, direct engineer.").expect("save personality");
    let personality = load_or_create_personality(&personality_path).expect("reload personality");
    assert_eq!(personality, "Be a calm, direct engineer.");
    assert!(!personality.is_empty());

    {
        let db = Database::open(&db_path).expect("database");
        let user = db
            .append_message(
                MessageRole::User,
                "No, never abbreviate the project name agora. Write it out.",
                None,
            )
            .expect("user message");
        db.store_correction(
            "assistant abbreviated agora",
            "Never abbreviate the project name agora",
            "never abbreviate the project name agora",
            user.id,
        )
        .expect("correction");
    }

    // Restart: reopen the database before building the prompt for the model.
    let reopened = Database::open(&db_path).expect("reopen database");
    let user_input = "What is the agora project status?";
    let prompt = reopened
        .prepare_turn_prompt(&personality, user_input)
        .expect("turn prompt");
    assert!(prompt.contains("Be a calm, direct engineer."));
    assert!(prompt.contains("Never abbreviate the project name agora"));

    let provider = RecordingProvider {
        requests: Arc::new(Mutex::new(Vec::new())),
    };
    let _guard = test_guard(root.path());
    let agent = Agent::new(
        Arc::new(provider.clone()),
        _guard.guard.clone(),
        AgentConfig {
            model: "test-model".to_owned(),
            max_steps: 2,
            repeated_failure_limit: 2,
            max_context_tokens: 10_000,
        },
    )
    .expect("agent");
    let result = agent
        .run_with_system_prompt(&prompt, user_input)
        .await
        .expect("run");
    assert_eq!(result.answer, "The agora project is ready.");
    assert_eq!(result.steps, 1);

    let requests = provider.requests.lock().expect("request lock");
    assert_eq!(requests.len(), 1);
    let system_text = requests[0]
        .messages
        .iter()
        .filter(|message| message.role == Role::System)
        .map(|message| message.content.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(system_text.contains("Be a calm, direct engineer."));
    assert!(system_text.contains("Corrections you must follow:"));
    assert!(system_text.contains("Never abbreviate the project name agora"));
    assert!(requests[0]
        .messages
        .iter()
        .any(|message| message.role == Role::User && message.content == user_input));
}
