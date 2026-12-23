//! Retry wrapper with bounded exponential backoff.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use tokio_util::sync::CancellationToken;

use crate::error::ProviderError;
use crate::provider::{Provider, ProviderStream};
use crate::types::{CompletionRequest, CompletionResponse, StreamEvent};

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
    inner: Arc<P>,
    policy: RetryPolicy,
}

impl<P: Provider + 'static> RetryingProvider<P> {
    pub fn new(inner: P, policy: RetryPolicy) -> Self {
        Self {
            inner: Arc::new(inner),
            policy,
        }
    }
}

fn is_retryable(error: &ProviderError) -> bool {
    match error {
        ProviderError::Api { status, .. } => {
            *status == 408 || *status == 429 || (500..=599).contains(status)
        }
        ProviderError::Http(_)
        | ProviderError::Timeout { .. }
        | ProviderError::ReasoningOnly { .. } => true,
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
impl<P: Provider + 'static> Provider for RetryingProvider<P> {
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
        let mut attempts = 0_u32;
        let initial_stream = loop {
            if cancel.is_cancelled() {
                return Err(ProviderError::Cancelled);
            }
            attempts += 1;
            match self
                .inner
                .stream_with_cancel(request.clone(), cancel.clone())
                .await
            {
                Ok(stream) => break stream,
                Err(error) => {
                    if attempts >= self.policy.max_attempts || !is_retryable(&error) {
                        return Err(error);
                    }
                    wait_or_cancel(self.policy.delay_after(attempts - 1), &cancel).await?;
                }
            }
        };

        let inner = Arc::clone(&self.inner);
        let policy = self.policy.clone();
        let retry_cancel = cancel.clone();
        let retry_request = request;
        let stream = async_stream::stream! {
            let mut current = initial_stream;
            let mut attempts = attempts;
            loop {
                let mut pending: Vec<StreamEvent> = Vec::new();
                let mut answered = false;
                let mut retry_reasoning_only = false;

                while let Some(item) = current.next().await {
                    match item {
                        Ok(StreamEvent::ReasoningDelta(delta)) => {
                            if answered {
                                yield Ok(StreamEvent::ReasoningDelta(delta));
                            } else {
                                pending.push(StreamEvent::ReasoningDelta(delta));
                            }
                        }
                        Ok(StreamEvent::TextDelta(delta)) => {
                            if answered {
                                yield Ok(StreamEvent::TextDelta(delta));
                            } else if delta.trim().is_empty() {
                                pending.push(StreamEvent::TextDelta(delta));
                            } else {
                                answered = true;
                                let buffered = std::mem::take(&mut pending);
                                for event in buffered {
                                    yield Ok(event);
                                }
                                yield Ok(StreamEvent::TextDelta(delta));
                            }
                        }
                        Ok(event @ StreamEvent::ToolCallDelta { .. }) => {
                            if answered {
                                yield Ok(event);
                            } else {
                                answered = true;
                                let buffered = std::mem::take(&mut pending);
                                for buffered_event in buffered {
                                    yield Ok(buffered_event);
                                }
                                yield Ok(event);
                            }
                        }
                        Ok(StreamEvent::Done { finish_reason }) => {
                            let buffered = std::mem::take(&mut pending);
                            for event in buffered {
                                yield Ok(event);
                            }
                            yield Ok(StreamEvent::Done { finish_reason });
                            return;
                        }
                        Err(ProviderError::ReasoningOnly { .. }) => {
                            retry_reasoning_only = true;
                            break;
                        }
                        Err(error) => {
                            yield Err(error);
                            return;
                        }
                    }
                }

                if !retry_reasoning_only {
                    yield Err(ProviderError::IncompleteStream);
                    return;
                }

                if attempts >= policy.max_attempts {
                    let provider = inner.id();
                    yield Err(ProviderError::ReasoningOnly { provider });
                    return;
                }

                let delay = policy.delay_after(attempts - 1);
                if let Err(error) = wait_or_cancel(delay, &retry_cancel).await {
                    yield Err(error);
                    return;
                }

                loop {
                    if retry_cancel.is_cancelled() {
                        yield Err(ProviderError::Cancelled);
                        return;
                    }
                    attempts += 1;
                    match inner
                        .stream_with_cancel(retry_request.clone(), retry_cancel.clone())
                        .await
                    {
                        Ok(stream) => {
                            current = stream;
                            break;
                        }
                        Err(error) => {
                            if attempts >= policy.max_attempts || !is_retryable(&error) {
                                yield Err(error);
                                return;
                            }
                            let delay = policy.delay_after(attempts - 1);
                            if let Err(error) = wait_or_cancel(delay, &retry_cancel).await {
                                yield Err(error);
                                return;
                            }
                        }
                    }
                }
            }
        };
        Ok(ProviderStream::new(stream))
    }
}
