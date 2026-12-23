//! Retry wrapper with bounded exponential backoff.

use std::time::Duration;

use async_trait::async_trait;
use tokio_util::sync::CancellationToken;

use crate::error::ProviderError;
use crate::provider::{Provider, ProviderStream};
use crate::types::{CompletionRequest, CompletionResponse};

const DEFAULT_INITIAL_BACKOFF: Duration = Duration::from_millis(250);
const DEFAULT_MAX_BACKOFF: Duration = Duration::from_secs(10);

/// Bounded retry configuration.
#[derive(Debug, Clone)]
pub struct RetryPolicy {
    max_attempts: u32,
    initial_backoff: Duration,
    max_backoff: Duration,
}

impl RetryPolicy {
    /// Creates a policy allowing `max_attempts` total attempts (at least one).
    pub fn new(max_attempts: u32) -> Self {
        Self {
            max_attempts: max_attempts.max(1),
            initial_backoff: DEFAULT_INITIAL_BACKOFF,
            max_backoff: DEFAULT_MAX_BACKOFF,
        }
    }

    /// Sets the initial delay and the cap for exponential backoff.
    pub fn with_backoff(mut self, initial: Duration, max: Duration) -> Self {
        self.initial_backoff = initial;
        self.max_backoff = max.max(initial);
        self
    }

    /// Delay after the attempt at zero-based `attempt` failed.
    fn delay_after(&self, attempt: u32) -> Duration {
        let factor = 1_u32.checked_shl(attempt).unwrap_or(u32::MAX);
        self.initial_backoff
            .saturating_mul(factor)
            .min(self.max_backoff)
    }
}

/// Wraps another provider with retries for transient failures.
#[derive(Debug)]
pub struct RetryingProvider<P> {
    inner: P,
    policy: RetryPolicy,
}

impl<P: Provider> RetryingProvider<P> {
    pub fn new(inner: P, policy: RetryPolicy) -> Self {
        Self { inner, policy }
    }
}

fn is_retryable(error: &ProviderError) -> bool {
    match error {
        ProviderError::Api { status, .. } => {
            *status == 408 || *status == 429 || (500..=599).contains(status)
        }
        ProviderError::Http(_) | ProviderError::Timeout { .. } => true,
        _ => false,
    }
}

async fn wait_or_cancel(delay: Duration, cancel: &CancellationToken) -> Result<(), ProviderError> {
    if cancel.is_cancelled() {
        return Err(ProviderError::Cancelled);
    }
    tokio::select! {
        biased;
        _ = cancel.cancelled() => Err(ProviderError::Cancelled),
        _ = tokio::time::sleep(delay) => Ok(()),
    }
}

#[async_trait]
impl<P: Provider> Provider for RetryingProvider<P> {
    fn id(&self) -> &'static str {
        self.inner.id()
    }

    async fn complete_with_cancel(
        &self,
        request: CompletionRequest,
        cancel: CancellationToken,
    ) -> Result<CompletionResponse, ProviderError> {
        let mut attempt = 0_u32;
        loop {
            if cancel.is_cancelled() {
                return Err(ProviderError::Cancelled);
            }
            match self
                .inner
                .complete_with_cancel(request.clone(), cancel.clone())
                .await
            {
                Ok(response) => return Ok(response),
                Err(error) => {
                    attempt += 1;
                    if attempt >= self.policy.max_attempts || !is_retryable(&error) {
                        return Err(error);
                    }
                    wait_or_cancel(self.policy.delay_after(attempt - 1), &cancel).await?;
                }
            }
        }
    }

    async fn stream_with_cancel(
        &self,
        request: CompletionRequest,
        cancel: CancellationToken,
    ) -> Result<ProviderStream, ProviderError> {
        let mut attempt = 0_u32;
        loop {
            if cancel.is_cancelled() {
                return Err(ProviderError::Cancelled);
            }
            match self
                .inner
                .stream_with_cancel(request.clone(), cancel.clone())
                .await
            {
                Ok(stream) => return Ok(stream),
                Err(error) => {
                    attempt += 1;
                    if attempt >= self.policy.max_attempts || !is_retryable(&error) {
                        return Err(error);
                    }
                    wait_or_cancel(self.policy.delay_after(attempt - 1), &cancel).await?;
                }
            }
        }
    }
}
