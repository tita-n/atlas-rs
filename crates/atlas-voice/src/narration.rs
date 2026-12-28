//! Sentence splitting and narration filtering for streamed speech.
//!
//! Only short spoken narration is sent to TTS. Reasoning, code, tool calls,
//! and anything rejected by Keep's non-disclosure filter are never spoken.

use atlas_keep::{sanitize_speech, KnownSecrets};

pub const MAX_SPOKEN_SENTENCE_CHARS: usize = 320;

#[derive(Debug, Clone)]
pub struct NarrationFilter {
    max_sentence_chars: usize,
}

impl Default for NarrationFilter {
    fn default() -> Self {
        Self {
            max_sentence_chars: MAX_SPOKEN_SENTENCE_CHARS,
        }
    }
}

impl NarrationFilter {
    pub fn new(max_sentence_chars: usize) -> Self {
        Self {
            max_sentence_chars: max_sentence_chars.max(32),
        }
    }

    /// Returns the safe sentence to speak, or None when it must stay silent.
    pub fn speakable(&self, sentence: &str, known: &KnownSecrets) -> Option<String> {
        let trimmed = sentence.trim();
        if trimmed.is_empty() || trimmed.chars().count() > self.max_sentence_chars {
            return None;
        }
        if looks_like_code_or_reasoning(trimmed) {
            return None;
        }
        let safe = sanitize_speech(trimmed, known).ok()?;
        if safe.as_str() != trimmed {
            // A mask or scrub changed the text; fail closed instead of
            // speaking a partial or masked secret sentence.
            return None;
        }
        Some(safe.as_str().to_owned())
    }
}

fn looks_like_code_or_reasoning(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    let code_markers = [
        "```",
        "`",
        "function ",
        "fn ",
        "def ",
        "class ",
        "import ",
        "#include",
        "=>",
        "{\"",
        "\":",
        "</",
        "<tool",
        "tool_call",
        "tool call",
        "reasoning:",
        "thought:",
        "chain of thought",
        "system prompt",
    ];
    if code_markers.iter().any(|marker| lower.contains(marker)) {
        return true;
    }
    let stripped = text.trim_start();
    stripped.starts_with('{')
        || stripped.starts_with('[')
        || stripped.starts_with('$')
        || stripped.starts_with('#')
        || stripped.starts_with("//")
        || stripped.starts_with("/*")
        || stripped.starts_with("def ")
        || stripped.starts_with("fn ")
}

/// Accumulates streamed text and yields complete sentences.
pub struct SentenceStreamer {
    buffer: String,
}

impl SentenceStreamer {
    pub fn new() -> Self {
        Self {
            buffer: String::new(),
        }
    }

    pub fn push(&mut self, delta: &str, done: bool) -> Vec<String> {
        self.buffer.push_str(delta);
        let mut sentences = Vec::new();
        while let Some(index) = self.buffer.find(['.', '!', '?', '\n']) {
            let end = index
                + self.buffer[index..]
                    .chars()
                    .next()
                    .map(char::len_utf8)
                    .unwrap_or(1);
            let sentence = self.buffer[..end].trim().to_owned();
            self.buffer.drain(..end);
            if !sentence.is_empty() {
                sentences.push(sentence);
            }
        }
        if done {
            let tail = self.buffer.trim().to_owned();
            self.buffer.clear();
            if !tail.is_empty() {
                sentences.push(tail);
            }
        }
        sentences
    }
}

impl Default for SentenceStreamer {
    fn default() -> Self {
        Self::new()
    }
}
