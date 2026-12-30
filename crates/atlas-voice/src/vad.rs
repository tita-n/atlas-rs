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
