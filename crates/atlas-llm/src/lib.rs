//! Language-model provider clients, streaming, and model metadata.

mod anthropic;
mod assembler;
mod catalog;
mod error;
mod fallback;
mod identity;
mod openai;
mod provider;
mod reasoning;
mod retry;
mod sse;
mod types;

pub use anthropic::{AnthropicProvider, ANTHROPIC_DEFAULT_BASE_URL, ANTHROPIC_VERSION};
pub use assembler::{collect_stream, StreamAssembler};
pub use catalog::{
    CatalogError, CatalogModel, CatalogProvider, ModelCatalog, ModelCatalogClient, ModelCost,
    CATALOG_REFRESH_INTERVAL, MODELS_DEV_URL,
};
pub use error::ProviderError;
pub use fallback::{FallbackProvider, FallbackTarget};
pub use identity::{ensure_identity_instruction, ATLAS_IDENTITY, ATLAS_IDENTITY_INSTRUCTION};
pub use openai::{OpenAiProvider, OPENAI_DEFAULT_BASE_URL};
pub use provider::{Provider, ProviderStream, DEFAULT_REQUEST_TIMEOUT};
pub use reasoning::{ReasoningDelta, ReasoningFilter, ReasoningLane};
pub use retry::{RetryPolicy, RetryingProvider};
pub use tokio_util::sync::CancellationToken;
pub use types::{
    CompletionRequest, CompletionResponse, FinishReason, Message, Role, StreamEvent, ToolCall,
    ToolDefinition,
};
