//! Phase 6 voice pipeline: audio front-end, wake word, speaker check, VAD,
//! turn detection, local/cloud STT and TTS, sentence streaming, and barge-in.

mod audio;
mod features;
mod frontend;
mod narration;
mod onboarding;
mod pipeline;
mod speaker;
mod stt;
mod tts;
mod turn;
mod vad;
mod wake;

pub use audio::{
    AudioBuffer, AudioDucker, AudioOutput, AudioSource, BufferSource, CommandAudioOutput,
    MicrophoneSource, NoopDucker, RecordingDucker, VirtualOutput, WavSource, VOICE_SAMPLE_RATE,
};
pub use features::{FeatureConfig, LogMel, LogMelStream};
pub use frontend::{AudioFrontEnd, EchoCanceller, NoiseSuppressor};
pub use narration::{NarrationFilter, SentenceStreamer};
pub use onboarding::{
    onboard, test_microphone, MicrophoneTestResult, OnboardingResult, SudoPasswordSink,
};
pub use pipeline::{
    AgentChunk, EngineKind, LatencyAccuracy, ScriptedAgent, SessionReport, VoiceAgent, VoiceConfig,
    VoiceEngines, VoiceEvent, VoiceEventKind, VoicePipeline,
};
pub use speaker::{CorrectionOutcome, EnrolledSpeaker, SpeakerVerification, VoiceProfile};
pub use stt::{CloudStt, SpeechToText, TemplateStt, Transcript};
pub use tts::{CloudTts, EspeakTts, SpeechSynthesizer};
pub use turn::{SmartTurn, TurnConfig, TurnDecision};
pub use vad::{VadConfig, VadResult, VoiceActivityDetector};
pub use wake::{train_wake_model, WakeDetector, WakeEvent, WakeModel, WakeTrainingReport};

use thiserror::Error;

#[derive(Debug, Error)]
pub enum VoiceError {
    #[error("invalid audio: {0}")]
    InvalidAudio(&'static str),
    #[error("audio I/O failed: {0}")]
    Io(#[from] std::io::Error),
    #[error("microphone failed: {0}")]
    Microphone(String),
    #[error("audio output failed: {0}")]
    Output(String),
    #[error("invalid voice configuration: {0}")]
    InvalidConfig(&'static str),
    #[error("invalid wake model: {0}")]
    InvalidWakeModel(String),
    #[error("invalid speaker profile: {0}")]
    InvalidSpeakerProfile(String),
    #[error("speaker is not enrolled")]
    SpeakerNotEnrolled,
    #[error("speech-to-text failed: {0}")]
    Stt(String),
    #[error("speech was not recognized")]
    UnrecognizedSpeech,
    #[error("text-to-speech failed: {0}")]
    Tts(String),
    #[error("agent failed: {0}")]
    Agent(String),
    #[error("onboarding failed: {0}")]
    Onboarding(String),
}
