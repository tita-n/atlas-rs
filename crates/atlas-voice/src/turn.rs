//! Turn detection inspired by Smart Turn: acoustic pause timing plus a
//! semantic completion check so a thinking pause does not cut off a sentence.

use crate::VoiceError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TurnConfig {
    /// Silence after which a complete sentence ends the turn.
    pub base_silence_ms: u64,
    /// Additional wait when the partial transcript looks unfinished.
    pub thinking_pause_ms: u64,
    /// Hard maximum speech duration for one turn.
    pub max_turn_ms: u64,
}

impl Default for TurnConfig {
    fn default() -> Self {
        Self {
            base_silence_ms: 700,
            thinking_pause_ms: 1_500,
            max_turn_ms: 30_000,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TurnDecision {
    Continue,
    Finished,
    MaxReached,
}

#[derive(Debug, Clone, Copy)]
pub struct SmartTurn {
    config: TurnConfig,
}

impl SmartTurn {
    pub fn new(config: TurnConfig) -> Result<Self, VoiceError> {
        if config.base_silence_ms == 0
            || config.max_turn_ms == 0
            || config.base_silence_ms >= config.max_turn_ms
            || config.thinking_pause_ms > config.max_turn_ms
        {
            return Err(VoiceError::InvalidConfig(
                "turn timing must have positive, ordered values",
            ));
        }
        Ok(Self { config })
    }

    pub fn config(&self) -> TurnConfig {
        self.config
    }

    /// Decide whether the turn is complete. `transcript` is the partial
    /// speech-to-text result at the current pause, if available.
    pub fn evaluate(
        &self,
        speech_ms: u64,
        silence_ms: u64,
        transcript: Option<&str>,
    ) -> TurnDecision {
        if speech_ms >= self.config.max_turn_ms {
            return TurnDecision::MaxReached;
        }
        if silence_ms < self.config.base_silence_ms {
            return TurnDecision::Continue;
        }
        if let Some(text) = transcript {
            if looks_unfinished(text) && silence_ms < self.config.thinking_pause_ms {
                return TurnDecision::Continue;
            }
        }
        TurnDecision::Finished
    }
}

impl Default for SmartTurn {
    fn default() -> Self {
        Self::new(TurnConfig::default()).unwrap_or(Self {
            config: TurnConfig {
                base_silence_ms: 700,
                thinking_pause_ms: 1_500,
                max_turn_ms: 30_000,
            },
        })
    }
}

fn looks_unfinished(text: &str) -> bool {
    let trimmed = text.trim().trim_end_matches([',', ';', '-', '—']);
    if trimmed.is_empty() {
        return true;
    }
    if trimmed.ends_with(['.', '!', '?']) {
        return false;
    }
    let last = trimmed
        .split_whitespace()
        .last()
        .unwrap_or("")
        .trim_matches(|character: char| !character.is_alphanumeric())
        .to_ascii_lowercase();
    matches!(
        last.as_str(),
        "and"
            | "but"
            | "or"
            | "so"
            | "because"
            | "if"
            | "when"
            | "while"
            | "the"
            | "a"
            | "an"
            | "to"
            | "of"
            | "for"
            | "with"
            | "at"
            | "on"
            | "in"
            | "um"
            | "uh"
            | "like"
            | "then"
            | "that"
    ) || trimmed.ends_with(',')
        || trimmed.ends_with(';')
        || trimmed.ends_with('-')
        || trimmed.ends_with('—')
}
