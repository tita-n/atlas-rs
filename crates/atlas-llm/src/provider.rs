//! The common interface implemented by every model provider.

use std::pin::Pin;
use std::time::Duration;

use async_trait::async_trait;
use futures_util::{Stream, StreamExt};
use tokio_util::sync::CancellationToken;

use crate::error::ProviderError;
use crate::types::{CompletionRequest, CompletionResponse, StreamEvent};

pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(120);

#[async_trait]
pub trait Provider: Send + Sync {
    /// Stable provider identifier used in logs and configuration.
    fn id(&self) -> &'static str;

    /// Performs one cancellable completion request.
    async fn complete_with_cancel(
        &self,
        request: CompletionRequest,
        cancel: CancellationToken,
    ) -> Result<CompletionResponse, ProviderError>;

    /// Performs one completion request without external cancellation.
    async fn complete(
        &self,
        request: CompletionRequest,
    ) -> Result<CompletionResponse, ProviderError> {
        self.complete_with_cancel(request, CancellationToken::new())
            .await
    }

    /// Starts one cancellable streaming completion request.
    async fn stream_with_cancel(
        &self,
        request: CompletionRequest,
        cancel: CancellationToken,
    ) -> Result<ProviderStream, ProviderError>;

    /// Starts one streaming completion request without external cancellation.
    async fn stream(&self, request: CompletionRequest) -> Result<ProviderStream, ProviderError> {
        self.stream_with_cancel(request, CancellationToken::new())
            .await
    }
}

/// A stream of provider-neutral streaming events.
pub struct ProviderStream {
    inner: Pin<Box<dyn Stream<Item = Result<StreamEvent, ProviderError>> + Send>>,
}

impl ProviderStream {
    pub(crate) fn new(
        stream: impl Stream<Item = Result<StreamEvent, ProviderError>> + Send + 'static,
    ) -> Self {
        Self {
            inner: Box::pin(stream),
        }
    }

    /// Returns the next event, or `None` once the provider stream has ended.
    pub async fn next(&mut self) -> Option<Result<StreamEvent, ProviderError>> {
        self.inner.next().await
    }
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
