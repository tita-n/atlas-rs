//! The common interface implemented by every model provider.

use async_trait::async_trait;

use crate::error::ProviderError;
use crate::types::{CompletionRequest, CompletionResponse};

#[async_trait]
pub trait Provider: Send + Sync {
    /// Stable provider identifier used in logs and configuration.
    fn id(&self) -> &'static str;

    /// Performs one non-streaming completion request.
    async fn complete(
        &self,
        request: CompletionRequest,
    ) -> Result<CompletionResponse, ProviderError>;
}

/// Validates a base URL and removes trailing slashes for endpoint joining.
pub(crate) fn normalize_base_url(raw: &str) -> Result<String, ProviderError> {
    let parsed = reqwest::Url::parse(raw)
        .map_err(|error| ProviderError::InvalidConfig(format!("invalid base URL: {error}")))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(ProviderError::InvalidConfig(
            "base URL scheme must be http or https".to_owned(),
        ));
    }
    if parsed.host_str().is_none() {
        return Err(ProviderError::InvalidConfig(
            "base URL must include a host".to_owned(),
        ));
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(ProviderError::InvalidConfig(
            "base URL must not include a query or fragment".to_owned(),
        ));
    }
    Ok(raw.trim_end_matches('/').to_owned())
}

/// Extracts a provider error message from a response body when available.
pub(crate) fn api_error_message(body: &str) -> String {
    let trimmed = body.trim();
    if let Ok(value) = serde_json::from_str::<serde_json::Value>(trimmed) {
        if let Some(message) = value
            .get("error")
            .and_then(|error| error.get("message"))
            .and_then(serde_json::Value::as_str)
        {
            return message.to_owned();
        }
    }
    if trimmed.is_empty() {
        "empty error body".to_owned()
    } else {
        trimmed.to_owned()
    }
}

pub(crate) fn build_http_client() -> Result<reqwest::Client, ProviderError> {
    reqwest::Client::builder()
        .build()
        .map_err(ProviderError::Http)
}
