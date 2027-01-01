//! Locations of the installed voice models.
//!
//! Models are not committed to the repository (they are large). The
//! installer script downloads them into `$XDG_DATA_HOME/atlas/models/voice`
//! (or `~/.local/share/atlas/models/voice`). `ATLAS_VOICE_MODELS` overrides
//! the directory for tests and proofs.

use std::path::{Path, PathBuf};

use crate::VoiceError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VoiceModelPaths {
    root: PathBuf,
}

impl VoiceModelPaths {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    pub fn resolve() -> Self {
        if let Some(value) = std::env::var_os("ATLAS_VOICE_MODELS") {
            if !value.is_empty() {
                return Self::new(PathBuf::from(value));
            }
        }
        if let Some(data) = std::env::var_os("XDG_DATA_HOME") {
            if !data.is_empty() {
                return Self::new(
                    PathBuf::from(data)
                        .join("atlas")
                        .join("models")
                        .join("voice"),
                );
            }
        }
        let home = std::env::var_os("HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("."));
        Self::new(
            home.join(".local")
                .join("share")
                .join("atlas")
                .join("models")
                .join("voice"),
        )
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    fn require(&self, name: &str, relative: &str) -> Result<PathBuf, VoiceError> {
        let path = self.root.join(relative);
        if path.is_file() {
            Ok(path)
        } else {
            Err(VoiceError::Model(format!(
                "missing {name} model at {}; run scripts/install-voice-models.sh",
                path.display()
            )))
        }
    }

    pub fn whisper_encoder(&self) -> Result<PathBuf, VoiceError> {
        self.require(
            "Whisper encoder",
            "sherpa-onnx-whisper-base.en/base.en-encoder.int8.onnx",
        )
    }

    pub fn whisper_decoder(&self) -> Result<PathBuf, VoiceError> {
        self.require(
            "Whisper decoder",
            "sherpa-onnx-whisper-base.en/base.en-decoder.int8.onnx",
        )
    }

    pub fn whisper_tokens(&self) -> Result<PathBuf, VoiceError> {
        self.require(
            "Whisper tokens",
            "sherpa-onnx-whisper-base.en/base.en-tokens.txt",
        )
    }

    pub fn silero_vad(&self) -> Result<PathBuf, VoiceError> {
        self.require("Silero VAD", "silero_vad.onnx")
    }

    pub fn speaker(&self) -> Result<PathBuf, VoiceError> {
        self.require("WeSpeaker", "wespeaker_en_voxceleb_resnet34_LM.onnx")
    }

    pub fn smart_turn(&self) -> Result<PathBuf, VoiceError> {
        self.require("Smart Turn", "smart-turn-v3.2-cpu.onnx")
    }

    pub fn onnxruntime(&self) -> Result<PathBuf, VoiceError> {
        self.require("ONNX Runtime", "onnxruntime/libonnxruntime.so")
    }

    pub fn kokoro_model(&self) -> Result<PathBuf, VoiceError> {
        self.require("Kokoro", "kokoro-multi-lang-v1_0/model.onnx")
    }

    pub fn kokoro_voices(&self) -> Result<PathBuf, VoiceError> {
        self.require("Kokoro voices", "kokoro-multi-lang-v1_0/voices.bin")
    }

    pub fn kokoro_tokens(&self) -> Result<PathBuf, VoiceError> {
        self.require("Kokoro tokens", "kokoro-multi-lang-v1_0/tokens.txt")
    }

    pub fn kokoro_lexicon(&self) -> Result<PathBuf, VoiceError> {
        self.require("Kokoro lexicon", "kokoro-multi-lang-v1_0/lexicon-us-en.txt")
    }

    pub fn oww_melspectrogram(&self) -> Result<PathBuf, VoiceError> {
        self.require(
            "openWakeWord melspectrogram",
            "openwakeword/melspectrogram.onnx",
        )
    }

    pub fn oww_embedding(&self) -> Result<PathBuf, VoiceError> {
        self.require(
            "openWakeWord embedding",
            "openwakeword/embedding_model.onnx",
        )
    }

    pub fn wake_model(&self) -> Result<PathBuf, VoiceError> {
        let installed = self.root.join("hey-atlas.wake.json");
        if installed.is_file() {
            return Ok(installed);
        }
        let bundled = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("models")
            .join("hey-atlas.wake.json");
        if bundled.is_file() {
            return Ok(bundled);
        }
        Err(VoiceError::InvalidConfig(
            "missing wake model hey-atlas.wake.json; run scripts/install-voice-models.sh",
        ))
    }

    pub fn stop_model(&self) -> Result<PathBuf, VoiceError> {
        let installed = self.root.join("hey-atlas-stop.wake.json");
        if installed.is_file() {
            return Ok(installed);
        }
        let bundled = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("models")
            .join("hey-atlas-stop.wake.json");
        if bundled.is_file() {
            return Ok(bundled);
        }
        Err(VoiceError::InvalidConfig(
            "missing stop model hey-atlas-stop.wake.json; run scripts/install-voice-models.sh",
        ))
    }
}
