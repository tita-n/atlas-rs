//! Text-to-speech engines: local espeak-ng and a cloud HTTP client.

use std::fmt;
use std::path::PathBuf;
use std::process::Command;
use std::time::Duration;

use reqwest::blocking::Client;
use zeroize::Zeroizing;

use crate::audio::AudioBuffer;
use crate::VoiceError;

pub const ESPEAK_PATH: &str = "/usr/bin/espeak-ng";

pub trait SpeechSynthesizer {
    fn synthesize(&mut self, text: &str) -> Result<AudioBuffer, VoiceError>;
    fn engine_id(&self) -> &'static str;
}

pub struct EspeakTts {
    program: PathBuf,
    voice: String,
    speed: u16,
    pitch: u16,
}

impl EspeakTts {
    pub fn new() -> Self {
        Self {
            program: PathBuf::from(ESPEAK_PATH),
            voice: "en-us".to_owned(),
            speed: 150,
            pitch: 45,
        }
    }

    pub fn with_voice(
        mut self,
        voice: impl Into<String>,
        speed: u16,
        pitch: u16,
    ) -> Result<Self, VoiceError> {
        let voice = voice.into();
        if voice.trim().is_empty() || voice.chars().any(char::is_control) {
            return Err(VoiceError::InvalidConfig("espeak voice must be plain"));
        }
        if !(80..=450).contains(&speed) || pitch > 99 {
            return Err(VoiceError::InvalidConfig(
                "espeak speed or pitch is out of range",
            ));
        }
        self.voice = voice;
        self.speed = speed;
        self.pitch = pitch;
        Ok(self)
    }
}

impl Default for EspeakTts {
    fn default() -> Self {
        Self::new()
    }
}

impl SpeechSynthesizer for EspeakTts {
    fn synthesize(&mut self, text: &str) -> Result<AudioBuffer, VoiceError> {
        let text = text.trim();
        if text.is_empty() || text.chars().any(char::is_control) {
            return Err(VoiceError::Tts(
                "TTS text must be plain and non-empty".to_owned(),
            ));
        }
        let output = Command::new(&self.program)
            .arg("--stdout")
            .arg("-v")
            .arg(&self.voice)
            .arg("-s")
            .arg(self.speed.to_string())
            .arg("-p")
            .arg(self.pitch.to_string())
            .arg("--")
            .arg(text)
            .output()
            .map_err(|error| VoiceError::Tts(error.to_string()))?;
        if !output.status.success() {
            return Err(VoiceError::Tts(format!(
                "espeak exited with status {}",
                output.status
            )));
        }
        if output.stdout.is_empty() {
            return Err(VoiceError::Tts("espeak returned no audio".to_owned()));
        }
        AudioBuffer::read_wav_bytes(&output.stdout)
            .map_err(|error| VoiceError::Tts(error.to_string()))
    }

    fn engine_id(&self) -> &'static str {
        "local-espeak"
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
