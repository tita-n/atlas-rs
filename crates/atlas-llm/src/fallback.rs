//! Ordered fallback between providers when network access fails.

use std::fmt;
use std::sync::Arc;

use async_trait::async_trait;
use tokio_util::sync::CancellationToken;

use crate::error::ProviderError;
use crate::provider::{Provider, ProviderStream};
use crate::types::{CompletionRequest, CompletionResponse, StreamEvent};

/// One provider in a fallback chain, optionally with its own model name.
#[derive(Clone)]
pub struct FallbackTarget {
    provider: Arc<dyn Provider>,
    model: Option<String>,
}

impl FallbackTarget {
    /// Uses the request's model unchanged for this provider.
    pub fn new(provider: Arc<dyn Provider>) -> Self {
        Self {
            provider,
            model: None,
        }
    }

    /// Overrides the request model for this provider, such as a local model.
    pub fn with_model(mut self, model: impl Into<String>) -> Self {
        self.model = Some(model.into().trim().to_owned());
        self
    }

    fn request_for(&self, request: &CompletionRequest) -> CompletionRequest {
        let mut prepared = request.clone();
        if let Some(model) = &self.model {
            prepared.model = model.clone();
        }
        prepared
    }
}

/// Tries each provider in order on network failures.
pub struct FallbackProvider {
    targets: Vec<FallbackTarget>,
}

impl fmt::Debug for FallbackProvider {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let ids: Vec<&'static str> = self
            .targets
            .iter()
            .map(|target| target.provider.id())
            .collect();
        formatter
            .debug_struct("FallbackProvider")
            .field("targets", &ids)
            .finish()
    }
}

impl FallbackProvider {
    /// Builds a fallback chain; at least one target is required.
    pub fn new(targets: impl IntoIterator<Item = FallbackTarget>) -> Result<Self, ProviderError> {
        let targets: Vec<FallbackTarget> = targets.into_iter().collect();
        if targets.is_empty() {
            return Err(ProviderError::InvalidConfig(
                "fallback provider requires at least one target".to_owned(),
            ));
        }
        for target in &targets {
            if let Some(model) = &target.model {
                if model.is_empty() || model.chars().any(char::is_control) {
                    return Err(ProviderError::InvalidConfig(
                        "fallback target model must be non-empty and contain no control characters"
                            .to_owned(),
                    ));
                }
            }
        }
        Ok(Self { targets })
    }
}

fn is_fallback_eligible(error: &ProviderError) -> bool {
    match error {
        ProviderError::Api { status, .. } => {
            *status == 408 || *status == 429 || (500..=599).contains(status)
        }
        ProviderError::Http(_) | ProviderError::Timeout { .. } | ProviderError::Stream { .. } => {
            true
        }
        _ => false,
    }
}

#[async_trait]
impl Provider for FallbackProvider {
    fn id(&self) -> &'static str {
        "fallback"
    }

    async fn complete_with_cancel(
        &self,
        request: CompletionRequest,
        cancel: CancellationToken,
    ) -> Result<CompletionResponse, ProviderError> {
        let mut last_error = None;
        for target in &self.targets {
            if cancel.is_cancelled() {
                return Err(ProviderError::Cancelled);
            }
            let attempt = target.request_for(&request);
            match target
                .provider
                .complete_with_cancel(attempt, cancel.clone())
                .await
            {
                Ok(response) => return Ok(response),
                Err(error) => {
                    if !is_fallback_eligible(&error) {
                        return Err(error);
                    }
                    last_error = Some(error);
                }
            }
        }
        if cancel.is_cancelled() {
            return Err(ProviderError::Cancelled);
        }
        match last_error {
            Some(error) => Err(error),
            None => Err(ProviderError::InvalidConfig(
                "fallback provider requires at least one target".to_owned(),
            )),
        }
    }

    async fn stream_with_cancel(
        &self,
        request: CompletionRequest,
        cancel: CancellationToken,
    ) -> Result<ProviderStream, ProviderError> {
        let mut opened = None;
        let mut last_error = None;
        for (index, target) in self.targets.iter().enumerate() {
            if cancel.is_cancelled() {
                return Err(ProviderError::Cancelled);
            }
            let attempt = target.request_for(&request);
            match target
                .provider
                .stream_with_cancel(attempt, cancel.clone())
                .await
            {
                Ok(stream) => {
                    opened = Some((index, stream));
                    break;
                }
                Err(error) => {
                    if !is_fallback_eligible(&error) {
                        return Err(error);
                    }
                    last_error = Some(error);
                }
            }
        }
        let Some((current_index, current_stream)) = opened else {
            if cancel.is_cancelled() {
                return Err(ProviderError::Cancelled);
            }
            return Err(match last_error {
                Some(error) => error,
                None => ProviderError::InvalidConfig(
                    "fallback provider requires at least one target".to_owned(),
                ),
            });
        };

        let targets = self.targets.clone();
        let stream_cancel = cancel.clone();
        let stream = async_stream::stream! {
            let mut current_index = current_index;
            let mut current = current_stream;
            let mut pending: Vec<StreamEvent> = Vec::new();
            let mut answered = false;

            loop {
                match current.next().await {
                    Some(Ok(StreamEvent::ReasoningDelta(delta))) => {
                        if answered {
                            yield Ok(StreamEvent::ReasoningDelta(delta));
                        } else {
                            pending.push(StreamEvent::ReasoningDelta(delta));
                        }
                    }
                    Some(Ok(StreamEvent::TextDelta(delta))) => {
                        if answered {
                            yield Ok(StreamEvent::TextDelta(delta));
                        } else if delta.trim().is_empty() {
                            pending.push(StreamEvent::TextDelta(delta));
                        } else {
                            answered = true;
                            for event in std::mem::take(&mut pending) {
                                yield Ok(event);
                            }
                            yield Ok(StreamEvent::TextDelta(delta));
                        }
                    }
                    Some(Ok(event @ StreamEvent::ToolCallDelta { .. })) => {
                        if !answered {
                            answered = true;
                            for buffered in std::mem::take(&mut pending) {
                                yield Ok(buffered);
                            }
                        }
                        yield Ok(event);
                    }
                    Some(Ok(StreamEvent::Done { finish_reason })) => {
                        for buffered in std::mem::take(&mut pending) {
                            yield Ok(buffered);
                        }
                        yield Ok(StreamEvent::Done { finish_reason });
                        return;
                    }
                    Some(Err(error)) => {
                        if answered || !is_fallback_eligible(&error) {
                            yield Err(error);
                            return;
                        }
                        pending.clear();
                        let mut last_error = error;
                        let mut replacement = None;
                        while current_index + 1 < targets.len() {
                            current_index += 1;
                            if stream_cancel.is_cancelled() {
                                yield Err(ProviderError::Cancelled);
                                return;
                            }
                            let target = &targets[current_index];
                            match target
                                .provider
                                .stream_with_cancel(
                                    target.request_for(&request),
                                    stream_cancel.clone(),
                                )
                                .await
                            {
                                Ok(next_stream) => {
                                    replacement = Some(next_stream);
                                    break;
                                }
                                Err(next_error) => {
                                    if !is_fallback_eligible(&next_error) {
                                        yield Err(next_error);
                                        return;
                                    }
                                    last_error = next_error;
                                }
                            }
                        }
                        match replacement {
                            Some(next_stream) => {
                                current = next_stream;
                                answered = false;
                            }
                            None => {
                                if stream_cancel.is_cancelled() {
                                    yield Err(ProviderError::Cancelled);
                                } else {
                                    yield Err(last_error);
                                }
                                return;
                            }
                        }
                    }
                    None => {
                        if stream_cancel.is_cancelled() {
                            yield Err(ProviderError::Cancelled);
                        } else {
                            yield Err(ProviderError::IncompleteStream);
                        }
                        return;
                    }
                }
            }
        };
        Ok(ProviderStream::new(stream))
    }
}
