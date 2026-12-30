//! Shared real-model helpers for the Phase 6 integration tests.

use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

use atlas_voice::{
    AudioBuffer, EnrolledSpeaker, KokoroTts, SpeechSynthesizer, SpeechToText, Transcript,
    VoiceError, VoiceModelPaths, VoiceProfile, WeSpeakerEmbedder, WhisperStt,
};

pub fn fixture_path(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/audio")
        .join(format!("{name}.wav"))
}

pub fn fixture(name: &str) -> AudioBuffer {
    AudioBuffer::read_wav_file(&fixture_path(name)).expect("fixture wav")
}

pub fn models() -> VoiceModelPaths {
    VoiceModelPaths::resolve()
}

fn embedder_cell() -> &'static OnceLock<Arc<WeSpeakerEmbedder>> {
    static CELL: OnceLock<Arc<WeSpeakerEmbedder>> = OnceLock::new();
    &CELL
}

pub fn embedder() -> Arc<WeSpeakerEmbedder> {
    Arc::clone(embedder_cell().get_or_init(|| {
        let path = models().speaker().expect("WeSpeaker model");
        Arc::new(WeSpeakerEmbedder::from_model(&path).expect("WeSpeaker embedder"))
    }))
}

pub fn enrolled_speaker() -> EnrolledSpeaker {
    let embedder = embedder();
    let profile = VoiceProfile::enroll(
        embedder.as_ref(),
        &[
            fixture("enroll_owner_01"),
            fixture("enroll_owner_02"),
            fixture("enroll_owner_03"),
        ],
        "American",
        0.50,
    )
    .expect("voice profile");
    EnrolledSpeaker::new(embedder, profile).expect("enrolled speaker")
}

/// Whisper with lowercase punctuation-free text for command assertions.
pub struct NormalizedWhisper {
    inner: WhisperStt,
}

impl NormalizedWhisper {
    pub fn new() -> Result<Self, VoiceError> {
        Ok(Self {
            inner: WhisperStt::new(&models())?,
        })
    }
}

impl SpeechToText for NormalizedWhisper {
    fn transcribe(&mut self, audio: &AudioBuffer) -> Result<Transcript, VoiceError> {
        if audio.rms() < 0.002 {
            return Err(VoiceError::Stt("audio is silent".to_owned()));
        }
        let crossings = audio
            .samples
            .windows(2)
            .filter(|pair| (pair[0] >= 0.0) != (pair[1] >= 0.0))
            .count();
        let zero_crossing_rate = crossings as f32 / audio.samples.len().max(1) as f32;
        if zero_crossing_rate > 0.35 {
            return Err(VoiceError::Stt("audio is noise, not speech".to_owned()));
        }
        let transcript = self.inner.transcribe(audio)?;
        let mut text = String::new();
        for ch in transcript.text.chars() {
            if ch.is_ascii_alphanumeric() {
                text.push(ch.to_ascii_lowercase());
            } else if (ch.is_ascii_whitespace() || ch == '\'')
                && !text.ends_with(' ')
                && !text.is_empty()
            {
                text.push(' ');
            }
        }
        let text = text.trim().to_owned();
        if text.is_empty() {
            return Err(VoiceError::Stt("no speech recognized".to_owned()));
        }
        Ok(Transcript { text, ..transcript })
    }

    fn engine_id(&self) -> &'static str {
        self.inner.engine_id()
    }
}

pub fn local_stt() -> NormalizedWhisper {
    NormalizedWhisper::new().expect("Whisper STT")
}

/// Boxed Kokoro clone-equivalent for `VoiceEngines`.
pub fn local_tts() -> Box<dyn SpeechSynthesizer> {
    Box::new(KokoroTts::new(&models()).expect("Kokoro TTS"))
}
