//! Text-to-speech engines: local Kokoro neural TTS through sherpa-onnx and a
//! cloud HTTP client.

use std::fmt;
use std::path::Path;
use std::time::Duration;

use reqwest::blocking::Client;
use sherpa_onnx::{
    GenerationConfig, OfflineTts, OfflineTtsConfig, OfflineTtsKokoroModelConfig,
    OfflineTtsModelConfig,
};
use zeroize::Zeroizing;

use crate::audio::AudioBuffer;
use crate::models::VoiceModelPaths;
use crate::VoiceError;

pub trait SpeechSynthesizer {
    fn synthesize(&mut self, text: &str) -> Result<AudioBuffer, VoiceError>;
    fn engine_id(&self) -> &'static str;
}

/// Natural local voice using Kokoro-82M (ONNX) through sherpa-onnx.
pub struct KokoroTts {
    tts: OfflineTts,
    speaker_id: i32,
    model_name: String,
}

impl KokoroTts {
    pub fn new(models: &VoiceModelPaths) -> Result<Self, VoiceError> {
        Self::with_speaker(models, 0)
    }

    pub fn with_speaker(models: &VoiceModelPaths, speaker_id: i32) -> Result<Self, VoiceError> {
        let model = models.kokoro_model()?;
        let voices = models.kokoro_voices()?;
        let tokens = models.kokoro_tokens()?;
        let lexicon = models.kokoro_lexicon()?;
        let config = OfflineTtsConfig {
            model: OfflineTtsModelConfig {
                kokoro: OfflineTtsKokoroModelConfig {
                    model: Some(path_string(&model)?),
                    voices: Some(path_string(&voices)?),
                    tokens: Some(path_string(&tokens)?),
                    lexicon: Some(path_string(&lexicon)?),
                    lang: Some("en-us".to_owned()),
                    ..Default::default()
                },
                num_threads: 4,
                debug: false,
                provider: Some("cpu".to_owned()),
                ..Default::default()
            },
            ..Default::default()
        };
        let tts = OfflineTts::create(&config)
            .ok_or_else(|| VoiceError::Tts("could not create Kokoro TTS".to_owned()))?;
        let speakers = tts.num_speakers();
        if speakers <= 0 || speaker_id < 0 || speaker_id >= speakers {
            return Err(VoiceError::InvalidConfig(
                "Kokoro speaker id is out of range",
            ));
        }
        Ok(Self {
            tts,
            speaker_id,
            model_name: "kokoro-multi-lang-v1_0".to_owned(),
        })
    }

    pub fn speaker_count(&self) -> i32 {
        self.tts.num_speakers()
    }

    pub fn set_speaker(&mut self, speaker_id: i32) -> Result<(), VoiceError> {
        let speakers = self.tts.num_speakers();
        if speaker_id < 0 || speaker_id >= speakers {
            return Err(VoiceError::InvalidConfig(
                "Kokoro speaker id is out of range",
            ));
        }
        self.speaker_id = speaker_id;
        Ok(())
    }

    pub fn model_name(&self) -> &str {
        &self.model_name
    }

    /// Synthesizes speech at a custom speed (1.0 is normal).
    pub fn synthesize_with_speed(
        &mut self,
        text: &str,
        speed: f32,
    ) -> Result<AudioBuffer, VoiceError> {
        if !(0.5..=2.0).contains(&speed) || !speed.is_finite() {
            return Err(VoiceError::InvalidConfig(
                "speech speed must be between 0.5 and 2.0",
            ));
        }
        self.synthesize_at_speed(text, speed)
    }

    fn synthesize_at_speed(&mut self, text: &str, speed: f32) -> Result<AudioBuffer, VoiceError> {
        let text = text.trim();
        if text.is_empty() {
            return Err(VoiceError::Tts("TTS text must not be empty".to_owned()));
        }
        let config = GenerationConfig {
            sid: self.speaker_id,
            speed,
            ..Default::default()
        };
        let audio = self
            .tts
            .generate_with_config(text, &config, None::<fn(&[f32], f32) -> bool>)
            .ok_or_else(|| VoiceError::Tts("Kokoro synthesis failed".to_owned()))?;
        let samples = audio.samples();
        if samples.is_empty() {
            return Err(VoiceError::Tts("Kokoro returned no audio".to_owned()));
        }
        let sample_rate = u32::try_from(audio.sample_rate())
            .map_err(|_| VoiceError::Tts("Kokoro returned an invalid sample rate".to_owned()))?;
        if sample_rate == 0 {
            return Err(VoiceError::Tts(
                "Kokoro returned a zero sample rate".to_owned(),
            ));
        }
        let buffer = AudioBuffer {
            samples: samples.to_vec(),
            sample_rate,
        };
        buffer.resample(16_000)
    }
}

fn path_string(path: &Path) -> Result<String, VoiceError> {
    path.to_str()
        .map(str::to_owned)
        .ok_or_else(|| VoiceError::Tts("model path is not valid UTF-8".to_owned()))
}

impl SpeechSynthesizer for KokoroTts {
    fn synthesize(&mut self, text: &str) -> Result<AudioBuffer, VoiceError> {
        self.synthesize_at_speed(text, 1.0)
    }

    fn engine_id(&self) -> &'static str {
        "local-kokoro"
    }
}

pub struct CloudTts {
    endpoint: String,
    api_key: Zeroizing<String>,
    model: String,
    voice: String,
    client: Client,
}

impl fmt::Debug for CloudTts {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CloudTts")
            .field("endpoint", &self.endpoint)
            .field("model", &self.model)
            .field("voice", &self.voice)
            .field("api_key", &"[REDACTED]")
            .finish()
    }
}

impl CloudTts {
    pub fn new(
        endpoint: impl Into<String>,
        api_key: impl Into<String>,
        model: impl Into<String>,
        voice: impl Into<String>,
    ) -> Result<Self, VoiceError> {
        let endpoint = endpoint.into();
        if !(endpoint.starts_with("http://") || endpoint.starts_with("https://")) {
            return Err(VoiceError::InvalidConfig(
                "cloud TTS endpoint must be http or https",
            ));
        }
        let api_key = api_key.into();
        if api_key.is_empty() {
            return Err(VoiceError::InvalidConfig(
                "cloud TTS API key must not be empty",
            ));
        }
        let model = model.into();
        let voice = voice.into();
        if model.trim().is_empty() || voice.trim().is_empty() {
            return Err(VoiceError::InvalidConfig(
                "cloud TTS model and voice must not be empty",
            ));
        }
        let client = Client::builder()
            .timeout(Duration::from_secs(30))
            .build()
            .map_err(|error| VoiceError::Tts(error.to_string()))?;
        Ok(Self {
            endpoint,
            api_key: Zeroizing::new(api_key),
            model,
            voice,
            client,
        })
    }

    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }
}

impl SpeechSynthesizer for CloudTts {
    fn synthesize(&mut self, text: &str) -> Result<AudioBuffer, VoiceError> {
        let text = text.trim();
        if text.is_empty() {
            return Err(VoiceError::Tts("TTS text must not be empty".to_owned()));
        }
        let response = self
            .client
            .post(&self.endpoint)
            .bearer_auth(self.api_key.as_str())
            .json(&serde_json::json!({
                "model": self.model,
                "voice": self.voice,
                "input": text,
                "response_format": "wav",
            }))
            .send()
            .map_err(|error| VoiceError::Tts(error.to_string()))?;
        let status = response.status();
        if !status.is_success() {
            return Err(VoiceError::Tts(format!("cloud TTS returned HTTP {status}")));
        }
        let bytes = response
            .bytes()
            .map_err(|error| VoiceError::Tts(error.to_string()))?;
        if bytes.is_empty() {
            return Err(VoiceError::Tts("cloud TTS returned no audio".to_owned()));
        }
        AudioBuffer::read_wav_bytes(&bytes).map_err(|error| VoiceError::Tts(error.to_string()))
    }

    fn engine_id(&self) -> &'static str {
        "cloud-http"
    }
}
