//! Speech-to-text engines: local Whisper through sherpa-onnx and a cloud
//! OpenAI-compatible transcription client.

use std::fmt;
use std::path::Path;
use std::time::Duration;

use reqwest::blocking::{multipart, Client};
use sherpa_onnx::{OfflineRecognizer, OfflineRecognizerConfig, OfflineWhisperModelConfig};
use zeroize::Zeroizing;

use crate::audio::AudioBuffer;
use crate::models::VoiceModelPaths;
use crate::VoiceError;

#[derive(Debug, Clone, PartialEq)]
pub struct Transcript {
    pub text: String,
    pub confidence: f32,
}

pub trait SpeechToText {
    fn transcribe(&mut self, audio: &AudioBuffer) -> Result<Transcript, VoiceError>;
    fn engine_id(&self) -> &'static str;
}

/// Local open-vocabulary speech recognizer using Whisper (ONNX) through
/// sherpa-onnx. Accepts arbitrary English speech; no command templates.
pub struct WhisperStt {
    recognizer: OfflineRecognizer,
    num_threads: i32,
}

impl WhisperStt {
    pub fn new(models: &VoiceModelPaths) -> Result<Self, VoiceError> {
        Self::with_threads(models, 4)
    }

    pub fn with_threads(models: &VoiceModelPaths, num_threads: i32) -> Result<Self, VoiceError> {
        if !(1..=32).contains(&num_threads) {
            return Err(VoiceError::InvalidConfig(
                "Whisper thread count must be between 1 and 32",
            ));
        }
        let encoder = models.whisper_encoder()?;
        let decoder = models.whisper_decoder()?;
        let tokens = models.whisper_tokens()?;
        let mut config = OfflineRecognizerConfig::default();
        config.model_config.whisper = OfflineWhisperModelConfig {
            encoder: Some(path_string(&encoder)?),
            decoder: Some(path_string(&decoder)?),
            language: Some("en".to_owned()),
            task: Some("transcribe".to_owned()),
            tail_paddings: 0,
            enable_token_timestamps: false,
            enable_segment_timestamps: false,
        };
        config.model_config.tokens = Some(path_string(&tokens)?);
        config.model_config.num_threads = num_threads;
        config.model_config.provider = Some("cpu".to_owned());
        let recognizer = OfflineRecognizer::create(&config)
            .ok_or_else(|| VoiceError::Stt("could not create Whisper recognizer".to_owned()))?;
        Ok(Self {
            recognizer,
            num_threads,
        })
    }

    pub fn num_threads(&self) -> i32 {
        self.num_threads
    }
}

fn path_string(path: &Path) -> Result<String, VoiceError> {
    path.to_str()
        .map(str::to_owned)
        .ok_or_else(|| VoiceError::Stt("model path is not valid UTF-8".to_owned()))
}

impl SpeechToText for WhisperStt {
    fn transcribe(&mut self, audio: &AudioBuffer) -> Result<Transcript, VoiceError> {
        if audio.sample_rate != 16_000 {
            return Err(VoiceError::InvalidAudio("STT audio must be 16 kHz"));
        }
        if audio.samples.len() < 1_600 || audio.rms() < 0.002 {
            return Err(VoiceError::UnrecognizedSpeech);
        }
        let stream = self.recognizer.create_stream();
        stream.accept_waveform(16_000, &audio.samples);
        self.recognizer.decode(&stream);
        let Some(result) = stream.get_result() else {
            return Err(VoiceError::Stt("Whisper returned no result".to_owned()));
        };
        let text = result.text.trim().to_owned();
        if text.is_empty() {
            return Err(VoiceError::UnrecognizedSpeech);
        }
        let confidence = if result.ys_log_probs.is_empty() {
            0.0
        } else {
            let mean = result.ys_log_probs.iter().sum::<f32>() / result.ys_log_probs.len() as f32;
            mean.exp().clamp(0.0, 1.0)
        };
        Ok(Transcript { text, confidence })
    }

    fn engine_id(&self) -> &'static str {
        "local-whisper"
    }
}

pub struct CloudStt {
    endpoint: String,
    api_key: Zeroizing<String>,
    model: String,
    language: Option<String>,
    client: Client,
}

impl fmt::Debug for CloudStt {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CloudStt")
            .field("endpoint", &self.endpoint)
            .field("model", &self.model)
            .field("api_key", &"[REDACTED]")
            .finish()
    }
}

impl CloudStt {
    pub fn new(
        endpoint: impl Into<String>,
        api_key: impl Into<String>,
        model: impl Into<String>,
    ) -> Result<Self, VoiceError> {
        let endpoint = endpoint.into();
        if !(endpoint.starts_with("http://") || endpoint.starts_with("https://")) {
            return Err(VoiceError::InvalidConfig(
                "cloud STT endpoint must be http or https",
            ));
        }
        let api_key = api_key.into();
        if api_key.is_empty() {
            return Err(VoiceError::InvalidConfig(
                "cloud STT API key must not be empty",
            ));
        }
        let model = model.into();
        if model.trim().is_empty() {
            return Err(VoiceError::InvalidConfig(
                "cloud STT model must not be empty",
            ));
        }
        let client = Client::builder()
            .timeout(Duration::from_secs(30))
            .build()
            .map_err(|error| VoiceError::Stt(error.to_string()))?;
        Ok(Self {
            endpoint,
            api_key: Zeroizing::new(api_key),
            model,
            language: None,
            client,
        })
    }

    pub fn with_language(mut self, language: impl Into<String>) -> Result<Self, VoiceError> {
        let language = language.into();
        if language.trim().is_empty() || language.chars().any(char::is_control) {
            return Err(VoiceError::InvalidConfig(
                "cloud STT language must be a plain tag",
            ));
        }
        self.language = Some(language);
        Ok(self)
    }

    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }
}

impl SpeechToText for CloudStt {
    fn transcribe(&mut self, audio: &AudioBuffer) -> Result<Transcript, VoiceError> {
        let wav = audio.encode_wav()?;
        let file = multipart::Part::bytes(wav)
            .file_name("audio.wav")
            .mime_str("audio/wav")
            .map_err(|error| VoiceError::Stt(error.to_string()))?;
        let mut form = multipart::Form::new()
            .text("model", self.model.clone())
            .part("file", file);
        if let Some(language) = &self.language {
            form = form.text("language", language.clone());
        }
        let response = self
            .client
            .post(&self.endpoint)
            .bearer_auth(self.api_key.as_str())
            .multipart(form)
            .send()
            .map_err(|error| VoiceError::Stt(error.to_string()))?;
        let status = response.status();
        if !status.is_success() {
            return Err(VoiceError::Stt(format!("cloud STT returned HTTP {status}")));
        }
        let body = response
            .json::<serde_json::Value>()
            .map_err(|error| VoiceError::Stt(error.to_string()))?;
        let text = body
            .get("text")
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|text| !text.is_empty())
            .ok_or(VoiceError::UnrecognizedSpeech)?;
        Ok(Transcript {
            text: text.to_owned(),
            confidence: body
                .get("confidence")
                .and_then(serde_json::Value::as_f64)
                .map(|value| value as f32)
                .unwrap_or(0.85)
                .clamp(0.0, 1.0),
        })
    }

    fn engine_id(&self) -> &'static str {
        "cloud-http"
    }
}
