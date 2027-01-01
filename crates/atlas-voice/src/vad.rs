//! Voice activity detection using Silero VAD through sherpa-onnx.

use std::path::Path;

use sherpa_onnx::{
    SileroVadModelConfig, VadModelConfig as SherpaVadModelConfig,
    VoiceActivityDetector as SherpaVad,
};

use crate::VoiceError;

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct VadConfig {
    /// Speech probability threshold (Silero).
    pub threshold: f32,
    /// Silence needed before the detector reports the end of speech (seconds).
    pub min_silence_seconds: f32,
    /// Minimum speech duration before a segment starts (seconds).
    pub min_speech_seconds: f32,
    /// Maximum single speech segment (seconds).
    pub max_speech_seconds: f32,
}

impl Default for VadConfig {
    fn default() -> Self {
        Self {
            threshold: 0.5,
            min_silence_seconds: 0.25,
            min_speech_seconds: 0.1,
            max_speech_seconds: 30.0,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct VadResult {
    pub speech: bool,
    pub started: bool,
    pub ended: bool,
    pub rms: f32,
}

pub struct VoiceActivityDetector {
    vad: SherpaVad,
    was_detected: bool,
}

impl VoiceActivityDetector {
    pub fn new(config: VadConfig, model: &Path) -> Result<Self, VoiceError> {
        if !(0.0..=1.0).contains(&config.threshold)
            || config.min_silence_seconds <= 0.0
            || config.min_speech_seconds < 0.0
            || config.max_speech_seconds <= config.min_speech_seconds
        {
            return Err(VoiceError::InvalidConfig(
                "VAD thresholds and durations are invalid",
            ));
        }
        let model = model
            .to_str()
            .ok_or(VoiceError::InvalidConfig("VAD model path is not UTF-8"))?
            .to_owned();
        let model_config = SherpaVadModelConfig {
            silero_vad: SileroVadModelConfig {
                model: Some(model),
                threshold: config.threshold,
                min_silence_duration: config.min_silence_seconds,
                min_speech_duration: config.min_speech_seconds,
                window_size: 512,
                max_speech_duration: config.max_speech_seconds,
            },
            sample_rate: 16_000,
            num_threads: 2,
            provider: Some("cpu".to_owned()),
            debug: false,
            ..Default::default()
        };
        let vad = SherpaVad::create(&model_config, 30.0)
            .ok_or(VoiceError::InvalidConfig("could not create Silero VAD"))?;
        Ok(Self {
            vad,
            was_detected: false,
        })
    }

    /// Resets the detector at the start of a new listening window.
    pub fn reset(&mut self) {
        self.vad.reset();
        self.was_detected = false;
    }

    pub fn is_speech(&self) -> bool {
        self.was_detected
    }

    pub fn process(&mut self, block: &[f32]) -> VadResult {
        let rms = if block.is_empty() {
            0.0
        } else {
            (block.iter().map(|sample| sample * sample).sum::<f32>() / block.len() as f32).sqrt()
        };
        self.vad.accept_waveform(block);
        let detected = self.vad.detected();
        let started = detected && !self.was_detected;
        let ended = !detected && self.was_detected;
        self.was_detected = detected;
        VadResult {
            speech: detected,
            started,
            ended,
            rms,
        }
    }
}

/// Minimum overall level and speech activity required for an onboarding or
/// verification sample. Silence and room noise fail this gate.
pub const SPEECH_SAMPLE_MIN_RMS: f32 = 0.01;
pub const SPEECH_SAMPLE_MIN_PEAK: f32 = 0.03;
pub const SPEECH_SAMPLE_MIN_DURATION_MS: u64 = 500;
pub const SPEECH_SAMPLE_MIN_SPEECH_MS: u64 = 300;

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SpeechSampleReport {
    pub rms: f32,
    pub peak: f32,
    pub duration_ms: u64,
    pub speech_ms: u64,
}

impl SpeechSampleReport {
    pub fn accepts(&self) -> bool {
        self.rejection_reason().is_none()
    }

    pub fn rejection_reason(&self) -> Option<String> {
        let mut reasons = Vec::new();
        if self.duration_ms < SPEECH_SAMPLE_MIN_DURATION_MS {
            reasons.push(format!(
                "it is too short: {:.2} s of audio, need at least {:.2} s",
                self.duration_ms as f32 / 1000.0,
                SPEECH_SAMPLE_MIN_DURATION_MS as f32 / 1000.0
            ));
        }
        if self.rms < SPEECH_SAMPLE_MIN_RMS || self.peak < SPEECH_SAMPLE_MIN_PEAK {
            reasons.push(format!(
                "it is too quiet: overall level {:.4} (peak {:.4}) is below {:.4} RMS / {:.4} peak",
                self.rms, self.peak, SPEECH_SAMPLE_MIN_RMS, SPEECH_SAMPLE_MIN_PEAK
            ));
        }
        if self.speech_ms < SPEECH_SAMPLE_MIN_SPEECH_MS {
            reasons.push(format!(
                "it has too little speech: only {} ms of speech detected, need at least {} ms",
                self.speech_ms, SPEECH_SAMPLE_MIN_SPEECH_MS
            ));
        }
        if reasons.is_empty() {
            None
        } else {
            Some(reasons.join("; "))
        }
    }
}

/// Measures overall level, duration, and VAD speech time for a sample.
pub fn measure_speech_sample(
    audio: &crate::AudioBuffer,
    vad: &mut VoiceActivityDetector,
) -> SpeechSampleReport {
    vad.reset();
    let mut speech_samples = 0_usize;
    for block in audio.samples.chunks(512) {
        let result = vad.process(block);
        if result.speech {
            speech_samples += block.len();
        }
    }
    SpeechSampleReport {
        rms: audio.rms(),
        peak: audio.peak(),
        duration_ms: audio.duration_ms(),
        speech_ms: (speech_samples as u64 * 1000) / 16_000,
    }
}
