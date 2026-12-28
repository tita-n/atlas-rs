//! Speech-to-text engines: a local template recognizer and a cloud
//! OpenAI-compatible transcription client.

use std::fmt;
use std::time::Duration;

use reqwest::blocking::{multipart, Client};
use zeroize::Zeroizing;

use crate::audio::AudioBuffer;
use crate::features::{cosine_similarity, normalize_frame, FeatureConfig, LogMel};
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

/// Local closed-vocabulary recognizer using DTW over log-mel frames. It works
/// on enrolled command recordings and needs no model download; open-vocabulary
/// speech uses the cloud engine or a separately installed local engine.
pub struct TemplateStt {
    front: LogMel,
    templates: Vec<(String, Vec<Vec<f32>>)>,
    max_distance: f32,
}

impl TemplateStt {
    pub fn new() -> Result<Self, VoiceError> {
        Ok(Self {
            front: LogMel::new(FeatureConfig::default())?,
            templates: Vec::new(),
            max_distance: 0.18,
        })
    }

    pub fn with_max_distance(mut self, max_distance: f32) -> Result<Self, VoiceError> {
        if !(0.0..=1.0).contains(&max_distance) || !max_distance.is_finite() {
            return Err(VoiceError::InvalidConfig(
                "STT template threshold must be between 0 and 1",
            ));
        }
        self.max_distance = max_distance;
        Ok(self)
    }

    pub fn add_template(&mut self, text: &str, audio: &AudioBuffer) -> Result<(), VoiceError> {
        let text = text.trim();
        if text.is_empty() || text.chars().any(char::is_control) {
            return Err(VoiceError::InvalidConfig(
                "template text must be plain and non-empty",
            ));
        }
        let frames = self.features(audio)?;
        if frames.len() < 3 {
            return Err(VoiceError::InvalidAudio("template audio is too short"));
        }
        self.templates.push((text.to_owned(), frames));
        Ok(())
    }

    pub fn template_count(&self) -> usize {
        self.templates.len()
    }

    fn features(&self, audio: &AudioBuffer) -> Result<Vec<Vec<f32>>, VoiceError> {
        if audio.sample_rate != 16_000 {
            return Err(VoiceError::InvalidAudio("STT audio must be 16 kHz"));
        }
        let frames = self.front.frames(&audio.samples);
        Ok(frames.iter().map(|frame| normalize_frame(frame)).collect())
    }
}

impl SpeechToText for TemplateStt {
    fn transcribe(&mut self, audio: &AudioBuffer) -> Result<Transcript, VoiceError> {
        if self.templates.is_empty() {
            return Err(VoiceError::Stt(
                "no local templates are enrolled".to_owned(),
            ));
        }
        let query = self.features(audio)?;
        if query.len() < 3 || audio.rms() < 0.002 {
            return Err(VoiceError::UnrecognizedSpeech);
        }
        let mut best: Option<(f32, String)> = None;
        for (text, template) in &self.templates {
            let distance = dtw_cosine_distance(&query, template);
            if best
                .as_ref()
                .map(|(current, _)| distance < *current)
                .unwrap_or(true)
            {
                best = Some((distance, text.clone()));
            }
        }
        let Some((distance, text)) = best else {
            return Err(VoiceError::UnrecognizedSpeech);
        };
        if distance > self.max_distance {
            return Err(VoiceError::UnrecognizedSpeech);
        }
        Ok(Transcript {
            text,
            confidence: (1.0 - distance).clamp(0.0, 1.0),
        })
    }

    fn engine_id(&self) -> &'static str {
        "local-template"
    }
}

fn dtw_cosine_distance(a: &[Vec<f32>], b: &[Vec<f32>]) -> f32 {
    if a.is_empty() || b.is_empty() {
        return 1.0;
    }
    let rows = a.len();
    let cols = b.len();
    let mut previous = vec![f32::MAX; cols + 1];
    let mut current = vec![f32::MAX; cols + 1];
    previous[0] = 0.0;
    for row in 1..=rows {
        current.fill(f32::MAX);
        current[0] = 0.0;
        for col in 1..=cols {
            let distance = 1.0 - cosine_similarity(&a[row - 1], &b[col - 1]);
            let cost = distance.clamp(0.0, 1.0);
            let best_previous = previous[col].min(current[col - 1]).min(previous[col - 1]);
            current[col] = cost + best_previous;
        }
        std::mem::swap(&mut previous, &mut current);
    }
    let path = (rows + cols) as f32;
    (previous[cols] / path).clamp(0.0, 1.0)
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
