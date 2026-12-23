//! Errors returned by language-model providers.

#[derive(Debug, thiserror::Error)]
pub enum ProviderError {
    #[error("invalid provider configuration: {0}")]
    InvalidConfig(String),
    #[error("HTTP request failed: {0}")]
    Http(#[from] reqwest::Error),
    #[error("{provider} returned HTTP {status}: {message}")]
    Api {
        provider: &'static str,
        status: u16,
        message: String,
    },
    #[error("{provider} returned an invalid response: {message}")]
    InvalidResponse {
        provider: &'static str,
        message: String,
    },
    #[error("{provider} stream failed: {message}")]
    Stream {
        provider: &'static str,
        message: String,
    },
    #[error("{provider} returned only reasoning and no visible answer")]
    ReasoningOnly { provider: &'static str },
    #[error("stream ended before completion")]
    IncompleteStream,
    #[error("invalid tool call arguments: {message}")]
    InvalidToolArguments { message: String },
    #[error("request was cancelled")]
    Cancelled,
    #[error("{provider} request timed out")]
    Timeout { provider: &'static str },
}
