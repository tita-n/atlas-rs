//! Separates inline provider reasoning blocks from visible answer text.

use crate::error::ProviderError;
use crate::provider::ProviderStream;
use crate::types::{CompletionResponse, StreamEvent};

const REASONING_TAG_BODIES: [&str; 18] = [
    "think",
    "thinking",
    "thought",
    "reasoning",
    "internal",
    "antthinking",
    "mm:think",
    "mm:thinking",
    "mm:thought",
    "mm:reasoning",
    "mm:internal",
    "mm:antthinking",
    "antml:think",
    "antml:thinking",
    "antml:thought",
    "antml:reasoning",
    "antml:internal",
    "antml:antthinking",
];

const FENCE: &str = "```";

/// Which output lane a filtered reasoning delta belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReasoningLane {
    Text,
    Reasoning,
}

/// A chunk of visible text or separated reasoning.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReasoningDelta {
    pub lane: ReasoningLane,
    pub text: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TagVerdict {
    Confirmed { close: bool, length: usize },
    Partial,
    Invalid,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FenceVerdict {
    Open { length: usize },
    Partial,
    None,
}

fn char_len_at(text: &str, at: usize) -> usize {
    text[at..].chars().next().map(char::len_utf8).unwrap_or(0)
}

fn skip_whitespace(text: &str, mut at: usize) -> usize {
    while at < text.len() {
        let Some(ch) = text[at..].chars().next() else {
            break;
        };
        if !ch.is_whitespace() {
            break;
        }
        at += ch.len_utf8();
    }
    at
}

fn classify_tag_at(text: &str, at: usize) -> TagVerdict {
    let bytes = text.as_bytes();
    if bytes.get(at) != Some(&b'<') {
        return TagVerdict::Invalid;
    }
    let mut position = skip_whitespace(text, at + 1);
    let mut close = false;
    if bytes.get(position) == Some(&b'/') {
        close = true;
        position = skip_whitespace(text, position + 1);
    }
    let name_start = position;
    while let Some(byte) = bytes.get(position).copied() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b':' | b'-' | b'_') {
            position += 1;
        } else {
            break;
        }
    }
    let name = &text[name_start..position];
    if name.is_empty() {
        return if position == text.len() {
            TagVerdict::Partial
        } else {
            TagVerdict::Invalid
        };
    }
    let lowered = name.to_ascii_lowercase();
    let exact = REASONING_TAG_BODIES.contains(&lowered.as_str());
    let prefix = REASONING_TAG_BODIES
        .iter()
        .any(|body| body.starts_with(&lowered));

    let Some(&following) = bytes.get(position) else {
        return if exact || prefix {
            TagVerdict::Partial
        } else {
            TagVerdict::Invalid
        };
    };
    if !exact {
        return TagVerdict::Invalid;
    }
    if following == b'>' {
        return TagVerdict::Confirmed {
            close,
            length: position + 1 - at,
        };
    }
    if following == b'-' {
        return TagVerdict::Invalid;
    }
    let Some(following_char) = text[position..].chars().next() else {
        return TagVerdict::Invalid;
    };
    if !following_char.is_whitespace() {
        return TagVerdict::Invalid;
    }
    let mut scan = position;
    while scan < text.len() {
        let Some(ch) = text[scan..].chars().next() else {
            break;
        };
        scan += ch.len_utf8();
        if ch == '>' {
            return TagVerdict::Confirmed {
                close,
                length: scan - at,
            };
        }
        if ch == '<' {
            return TagVerdict::Invalid;
        }
    }
    TagVerdict::Partial
}

fn backtick_run(text: &str, from: usize) -> usize {
    let bytes = text.as_bytes();
    let mut end = from;
    while bytes.get(end) == Some(&b'`') {
        end += 1;
    }
    end - from
}

fn classify_fence_at(text: &str, at: usize) -> FenceVerdict {
    let run = backtick_run(text, at);
    if run >= FENCE.len() {
        return FenceVerdict::Open { length: run };
    }
    if run == 0 || at + run < text.len() {
        return FenceVerdict::None;
    }
    FenceVerdict::Partial
}

fn find_fence_close(text: &str, from: usize, open_length: usize) -> Option<usize> {
    let bytes = text.as_bytes();
    let mut at = from;
    while at < text.len() {
        if bytes.get(at) != Some(&b'`') {
            let length = char_len_at(text, at);
            if length == 0 {
                break;
            }
            at += length;
            continue;
        }
        let run = backtick_run(text, at);
        if run >= open_length {
            return Some(at + run);
        }
        at += run;
    }
    None
}

fn literal_emit_end(text: &str, from: usize) -> usize {
    let bytes = text.as_bytes();
    let mut end = text.len();
    while end > from && bytes.get(end - 1) == Some(&b'`') {
        end -= 1;
    }
    end
}

/// Stateful filter that can be fed arbitrary chunk sizes with identical results.
#[derive(Debug, Clone)]
pub struct ReasoningFilter {
    held: String,
    reasoning: String,
    inside: bool,
    inside_fence: bool,
    fence_length: usize,
    depth: usize,
    saw_answer: bool,
    saw_bare_closer: bool,
    saw_opener: bool,
}

impl Default for ReasoningFilter {
    fn default() -> Self {
        Self::new()
    }
}

impl ReasoningFilter {
    pub fn new() -> Self {
        Self {
            held: String::new(),
            reasoning: String::new(),
            inside: false,
            inside_fence: false,
            fence_length: 0,
            depth: 0,
            saw_answer: false,
            saw_bare_closer: false,
            saw_opener: false,
        }
    }

    /// Starts in reasoning mode, for models whose replies begin with bare reasoning.
    pub fn with_inline_reasoning(mut self, expects_reasoning: bool) -> Self {
        self.inside = expects_reasoning;
        self
    }

    pub fn reasoning(&self) -> &str {
        &self.reasoning
    }

    pub fn produced_answer(&self) -> bool {
        self.saw_answer
    }

    pub fn inside_reasoning(&self) -> bool {
        self.inside
    }

    pub fn saw_bare_closer(&self) -> bool {
        self.saw_bare_closer
    }

    pub fn push(&mut self, chunk: &str) -> Vec<ReasoningDelta> {
        if chunk.is_empty() {
            return Vec::new();
        }
        self.held.push_str(chunk);
        self.drain(false)
    }

    pub fn finish(&mut self) -> Vec<ReasoningDelta> {
        self.drain(true)
    }

    fn drain(&mut self, final_pass: bool) -> Vec<ReasoningDelta> {
        let held = std::mem::take(&mut self.held);
        let bytes = held.as_bytes();
        let mut index = 0;
        let mut text_out = String::new();
        let mut reasoning_out = String::new();

        while index < held.len() {
            if self.inside_fence {
                let Some(close) = find_fence_close(&held, index, self.fence_length) else {
                    let emit_to = literal_emit_end(&held, index);
                    text_out.push_str(&held[index..emit_to]);
                    index = emit_to;
                    break;
                };
                text_out.push_str(&held[index..close]);
                index = close;
                self.inside_fence = false;
                self.fence_length = 0;
                continue;
            }

            if self.inside {
                match classify_tag_at(&held, index) {
                    TagVerdict::Invalid => {
                        let length = char_len_at(&held, index);
                        reasoning_out.push_str(&held[index..index + length]);
                        index += length;
                        continue;
                    }
                    TagVerdict::Partial => {
                        if !final_pass {
                            break;
                        }
                        reasoning_out.push_str(&held[index..]);
                        index = held.len();
                        break;
                    }
                    TagVerdict::Confirmed { close, length } => {
                        if !close {
                            self.depth += 1;
                        } else if self.depth > 0 {
                            self.depth -= 1;
                        } else {
                            self.inside = false;
                            self.depth = 0;
                            if !self.saw_opener {
                                self.saw_bare_closer = true;
                            }
                        }
                        index += length;
                        continue;
                    }
                }
            }

            let fence = if bytes.get(index) == Some(&b'`') {
                classify_fence_at(&held, index)
            } else {
                FenceVerdict::None
            };
            if let FenceVerdict::Open { length } = fence {
                text_out.push_str(&held[index..index + length]);
                index += length;
                self.inside_fence = true;
                self.fence_length = length;
                continue;
            }
            let verdict = if fence == FenceVerdict::Partial {
                TagVerdict::Partial
            } else {
                classify_tag_at(&held, index)
            };
            match verdict {
                TagVerdict::Invalid => {
                    let length = char_len_at(&held, index);
                    text_out.push_str(&held[index..index + length]);
                    index += length;
                }
                TagVerdict::Partial => {
                    if !final_pass {
                        break;
                    }
                    text_out.push_str(&held[index..]);
                    index = held.len();
                    break;
                }
                TagVerdict::Confirmed { close, length } => {
                    if close {
                        self.saw_bare_closer = true;
                        self.saw_answer = false;
                    } else {
                        self.inside = true;
                        self.saw_opener = true;
                        self.depth = 0;
                    }
                    index += length;
                }
            }
        }

        if final_pass {
            let remainder = &held[index..];
            if self.inside {
                reasoning_out.push_str(remainder);
            } else {
                text_out.push_str(remainder);
            }
        } else if index < held.len() {
            self.held = held[index..].to_owned();
        }

        self.reasoning.push_str(&reasoning_out);
        if !text_out.trim().is_empty() {
            self.saw_answer = true;
        }

        let mut deltas = Vec::new();
        if !reasoning_out.is_empty() {
            deltas.push(ReasoningDelta {
                lane: ReasoningLane::Reasoning,
                text: reasoning_out,
            });
        }
        if !text_out.is_empty() {
            deltas.push(ReasoningDelta {
                lane: ReasoningLane::Text,
                text: text_out,
            });
        }
        deltas
    }
}

pub(crate) fn extend_stream_events(events: &mut Vec<StreamEvent>, deltas: Vec<ReasoningDelta>) {
    for delta in deltas {
        match delta.lane {
            ReasoningLane::Text => {
                if !delta.text.is_empty() {
                    events.push(StreamEvent::TextDelta(delta.text));
                }
            }
            ReasoningLane::Reasoning => {
                if !delta.text.is_empty() {
                    events.push(StreamEvent::ReasoningDelta(delta.text));
                }
            }
        }
    }
}

pub(crate) fn accumulate_visible(text: &str, filter: &mut ReasoningFilter) -> String {
    let mut visible = String::new();
    for delta in filter.push(text).into_iter().chain(filter.finish()) {
        if delta.lane == ReasoningLane::Text {
            visible.push_str(&delta.text);
        }
    }
    visible
}

pub(crate) fn split_inline_reasoning(text: &str) -> (String, String) {
    let mut filter = ReasoningFilter::new();
    let visible = accumulate_visible(text, &mut filter);
    (visible, filter.reasoning().to_owned())
}

pub(crate) fn require_completion_answer(
    provider: &'static str,
    response: CompletionResponse,
) -> Result<CompletionResponse, ProviderError> {
    if response.tool_calls.is_empty()
        && response.content.trim().is_empty()
        && !response.reasoning.trim().is_empty()
    {
        return Err(ProviderError::ReasoningOnly { provider });
    }
    Ok(response)
}

pub(crate) fn require_stream_answer(
    provider: &'static str,
    mut stream: ProviderStream,
) -> ProviderStream {
    let wrapped = async_stream::stream! {
        let mut has_answer = false;
        let mut has_reasoning = false;
        while let Some(item) = stream.next().await {
            match item {
                Ok(StreamEvent::TextDelta(text)) => {
                    if !text.trim().is_empty() {
                        has_answer = true;
                    }
                    yield Ok(StreamEvent::TextDelta(text));
                }
                Ok(StreamEvent::ReasoningDelta(text)) => {
                    if !text.trim().is_empty() {
                        has_reasoning = true;
                    }
                    yield Ok(StreamEvent::ReasoningDelta(text));
                }
                Ok(StreamEvent::ToolCallDelta {
                    index,
                    id,
                    name,
                    arguments_delta,
                }) => {
                    has_answer = true;
                    yield Ok(StreamEvent::ToolCallDelta {
                        index,
                        id,
                        name,
                        arguments_delta,
                    });
                }
                Ok(StreamEvent::Done { finish_reason }) => {
                    if !has_answer && has_reasoning {
                        yield Err(ProviderError::ReasoningOnly { provider });
                        return;
                    }
                    yield Ok(StreamEvent::Done { finish_reason });
                    return;
                }
                Err(error) => {
                    yield Err(error);
                    return;
                }
            }
        }
    };
    ProviderStream::new(wrapped)
}
