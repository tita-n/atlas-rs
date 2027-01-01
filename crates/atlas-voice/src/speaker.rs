//! Speaker enrolment, verification, and correction-based improvement using a
//! trained speaker embedding model (WeSpeaker ResNet34 through sherpa-onnx).

use std::fs;
use std::path::Path;
use std::sync::Arc;

use atlas_guard::dangerous_approval::{VoiceVerification, VoiceVerifier};
use serde::{Deserialize, Serialize};
use sherpa_onnx::{SpeakerEmbeddingExtractor, SpeakerEmbeddingExtractorConfig};

use crate::audio::AudioBuffer;
use crate::features::{cosine_similarity, l2_normalize};
use crate::models::VoiceModelPaths;
use crate::vad::{measure_speech_sample, VadConfig, VoiceActivityDetector};
use crate::VoiceError;

pub const WESPEAKER_MODEL_ID: &str = "wespeaker_en_voxceleb_resnet34_LM";

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum SpeakerVerification {
    VerifiedOwner { similarity: f32 },
    Rejected { similarity: f32 },
}

impl SpeakerVerification {
    pub fn is_owner(self) -> bool {
        matches!(self, Self::VerifiedOwner { .. })
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct CorrectionOutcome {
    pub before: SpeakerVerification,
    pub after: SpeakerVerification,
}

/// Computes a speaker embedding for 16 kHz mono audio.
pub trait SpeakerEmbedder: Send + Sync {
    fn embed(&self, audio: &AudioBuffer) -> Result<Vec<f32>, VoiceError>;
    fn model_id(&self) -> &'static str;
}

/// Trained WeSpeaker speaker verification model.
pub struct WeSpeakerEmbedder {
    extractor: SpeakerEmbeddingExtractor,
}

impl WeSpeakerEmbedder {
    pub fn from_model(path: &Path) -> Result<Self, VoiceError> {
        let model = path
            .to_str()
            .ok_or_else(|| VoiceError::InvalidSpeakerProfile("model path is not UTF-8".to_owned()))?
            .to_owned();
        let config = SpeakerEmbeddingExtractorConfig {
            model: Some(model),
            num_threads: 2,
            debug: false,
            provider: Some("cpu".to_owned()),
        };
        let extractor = SpeakerEmbeddingExtractor::create(&config).ok_or_else(|| {
            VoiceError::InvalidSpeakerProfile("could not load WeSpeaker model".to_owned())
        })?;
        Ok(Self { extractor })
    }

    pub fn dim(&self) -> i32 {
        self.extractor.dim()
    }
}

impl SpeakerEmbedder for WeSpeakerEmbedder {
    fn embed(&self, audio: &AudioBuffer) -> Result<Vec<f32>, VoiceError> {
        if audio.sample_rate != 16_000 {
            return Err(VoiceError::InvalidAudio("speaker audio must be 16 kHz"));
        }
        if audio.samples.len() < 1_600 || audio.rms() < 0.002 {
            return Err(VoiceError::InvalidSpeakerProfile(
                "audio sample is too short or too quiet".to_owned(),
            ));
        }
        let stream = self.extractor.create_stream().ok_or_else(|| {
            VoiceError::InvalidSpeakerProfile("could not create speaker stream".to_owned())
        })?;
        stream.accept_waveform(16_000, &audio.samples);
        stream.input_finished();
        if !self.extractor.is_ready(&stream) {
            return Err(VoiceError::InvalidSpeakerProfile(
                "audio sample is too short for a speaker embedding".to_owned(),
            ));
        }
        let embedding = self
            .extractor
            .compute(&stream)
            .ok_or_else(|| VoiceError::InvalidSpeakerProfile("embedding failed".to_owned()))?;
        if embedding.is_empty() || embedding.iter().any(|value| !value.is_finite()) {
            return Err(VoiceError::InvalidSpeakerProfile(
                "embedding contains invalid values".to_owned(),
            ));
        }
        Ok(embedding)
    }

    fn model_id(&self) -> &'static str {
        WESPEAKER_MODEL_ID
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VoiceProfile {
    embedding_model: String,
    owner_centroid: Vec<f32>,
    owner_samples: usize,
    #[serde(default)]
    positive_examples: Vec<Vec<f32>>,
    negatives: Vec<Vec<f32>>,
    accent: String,
    threshold: f32,
}

impl VoiceProfile {
    pub fn enroll(
        embedder: &dyn SpeakerEmbedder,
        samples: &[AudioBuffer],
        accent: &str,
        threshold: f32,
    ) -> Result<Self, VoiceError> {
        if samples.len() < 3 {
            return Err(VoiceError::Onboarding(
                "voice enrolment needs at least three samples".to_owned(),
            ));
        }
        let accent = accent.trim();
        if accent.is_empty() || accent.len() > 64 || accent.chars().any(char::is_control) {
            return Err(VoiceError::Onboarding(
                "accent must be a short plain label".to_owned(),
            ));
        }
        if !(0.3..=0.99).contains(&threshold) || !threshold.is_finite() {
            return Err(VoiceError::InvalidSpeakerProfile(
                "threshold must be between 0.3 and 0.99".to_owned(),
            ));
        }
        let vad_model = VoiceModelPaths::resolve().silero_vad()?;
        let mut vad = VoiceActivityDetector::new(VadConfig::default(), &vad_model)?;
        for (index, sample) in samples.iter().enumerate() {
            let report = measure_speech_sample(sample, &mut vad);
            if let Some(reason) = report.rejection_reason() {
                return Err(VoiceError::Onboarding(format!(
                    "sample {} rejected: {}",
                    index + 1,
                    reason
                )));
            }
        }
        let embeddings = samples
            .iter()
            .map(|sample| embedder.embed(sample))
            .collect::<Result<Vec<_>, _>>()?;
        let dim = embeddings[0].len();
        let mut centroid = vec![0.0_f32; dim];
        for embedding in &embeddings {
            if embedding.len() != dim {
                return Err(VoiceError::InvalidSpeakerProfile(
                    "inconsistent embedding size".to_owned(),
                ));
            }
            for (slot, value) in centroid.iter_mut().zip(embedding) {
                *slot += value;
            }
        }
        for slot in &mut centroid {
            *slot /= embeddings.len() as f32;
        }
        l2_normalize(&mut centroid);
        let profile = Self {
            embedding_model: embedder.model_id().to_owned(),
            owner_centroid: centroid,
            owner_samples: embeddings.len(),
            positive_examples: Vec::new(),
            negatives: Vec::new(),
            accent: accent.to_owned(),
            threshold,
        };
        profile.validate(embedder.model_id())?;
        Ok(profile)
    }

    pub fn accent(&self) -> &str {
        &self.accent
    }

    pub fn threshold(&self) -> f32 {
        self.threshold
    }

    pub fn owner_samples(&self) -> usize {
        self.owner_samples
    }

    pub fn negative_samples(&self) -> usize {
        self.negatives.len()
    }

    pub fn embedding_model(&self) -> &str {
        &self.embedding_model
    }

    pub fn validate(&self, expected_model: &str) -> Result<(), VoiceError> {
        let dim = self.owner_centroid.len();
        if self.embedding_model != expected_model {
            return Err(VoiceError::InvalidSpeakerProfile(format!(
                "profile uses embedding model {:?}, expected {:?}",
                self.embedding_model, expected_model
            )));
        }
        if dim == 0
            || self.owner_samples < 3
            || !(0.3..=0.99).contains(&self.threshold)
            || !self.threshold.is_finite()
            || self.accent.trim().is_empty()
            || self.accent.chars().any(char::is_control)
            || self
                .positive_examples
                .iter()
                .chain(self.negatives.iter())
                .any(|embedding| embedding.len() != dim)
            || self
                .owner_centroid
                .iter()
                .chain(self.positive_examples.iter().flatten())
                .chain(self.negatives.iter().flatten())
                .any(|value| !value.is_finite())
        {
            return Err(VoiceError::InvalidSpeakerProfile(
                "profile fields are invalid".to_owned(),
            ));
        }
        Ok(())
    }

    pub fn similarity(
        &self,
        embedder: &dyn SpeakerEmbedder,
        audio: &AudioBuffer,
    ) -> Result<f32, VoiceError> {
        self.validate(embedder.model_id())?;
        let embedding = embedder.embed(audio)?;
        Ok(self.owner_similarity(&embedding))
    }

    fn owner_similarity(&self, embedding: &[f32]) -> f32 {
        let mut best = cosine_similarity(embedding, &self.owner_centroid);
        for example in &self.positive_examples {
            best = best.max(cosine_similarity(embedding, example));
        }
        best
    }

    pub fn negative_similarity(
        &self,
        embedder: &dyn SpeakerEmbedder,
        audio: &AudioBuffer,
    ) -> Result<f32, VoiceError> {
        self.validate(embedder.model_id())?;
        let embedding = embedder.embed(audio)?;
        Ok(self
            .negatives
            .iter()
            .map(|negative| cosine_similarity(&embedding, negative))
            .fold(0.0_f32, f32::max))
    }

    pub fn check(
        &self,
        embedder: &dyn SpeakerEmbedder,
        audio: &AudioBuffer,
    ) -> Result<SpeakerVerification, VoiceError> {
        self.validate(embedder.model_id())?;
        let embedding = embedder.embed(audio)?;
        let similarity = self.owner_similarity(&embedding);
        let negative_similarity = self
            .negatives
            .iter()
            .map(|negative| cosine_similarity(&embedding, negative))
            .fold(0.0_f32, f32::max);
        if similarity >= self.threshold
            && (self.negatives.is_empty() || similarity > negative_similarity + 0.02)
        {
            Ok(SpeakerVerification::VerifiedOwner { similarity })
        } else {
            Ok(SpeakerVerification::Rejected { similarity })
        }
    }

    /// Owner correction: when the owner says a rejected sample was theirs,
    /// move the centroid and keep the approved sample as a positive example.
    /// When a sample was wrongly accepted, store it as a negative example.
    pub fn apply_correction(
        &mut self,
        embedder: &dyn SpeakerEmbedder,
        audio: &AudioBuffer,
        corrected_owner: bool,
    ) -> Result<CorrectionOutcome, VoiceError> {
        self.validate(embedder.model_id())?;
        let before = self.check(embedder, audio)?;
        let embedding = embedder.embed(audio)?;
        if corrected_owner {
            let count = self.owner_samples as f32;
            for (slot, value) in self.owner_centroid.iter_mut().zip(&embedding) {
                *slot = (*slot * count + value) / (count + 1.0);
            }
            l2_normalize(&mut self.owner_centroid);
            self.owner_samples += 1;
            if !self
                .positive_examples
                .iter()
                .any(|example| example == &embedding)
            {
                if self.positive_examples.len() >= 16 {
                    self.positive_examples.remove(0);
                }
                self.positive_examples.push(embedding);
            }
        } else if !self.negatives.iter().any(|negative| negative == &embedding) {
            if self.negatives.len() >= 16 {
                self.negatives.remove(0);
            }
            self.negatives.push(embedding);
        }
        let after = self.check(embedder, audio)?;
        Ok(CorrectionOutcome { before, after })
    }

    pub fn save(&self, path: &Path) -> Result<(), VoiceError> {
        self.validate(&self.embedding_model)?;
        let text = serde_json::to_string_pretty(self)
            .map_err(|error| VoiceError::InvalidSpeakerProfile(error.to_string()))?;
        fs::write(path, text)?;
        Ok(())
    }

    pub fn load(path: &Path) -> Result<Self, VoiceError> {
        let text = fs::read_to_string(path)?;
        let profile: Self = serde_json::from_str(&text)
            .map_err(|error| VoiceError::InvalidSpeakerProfile(error.to_string()))?;
        profile.validate(&profile.embedding_model)?;
        Ok(profile)
    }
}

/// Verified owner speaker: trained embedder plus enrolled profile.
#[derive(Clone)]
pub struct EnrolledSpeaker {
    embedder: Arc<dyn SpeakerEmbedder>,
    profile: VoiceProfile,
}

impl std::fmt::Debug for EnrolledSpeaker {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("EnrolledSpeaker")
            .field("embedder", &self.embedder.model_id())
            .field("accent", &self.profile.accent)
            .field("threshold", &self.profile.threshold)
            .finish()
    }
}

impl EnrolledSpeaker {
    pub fn new(
        embedder: Arc<dyn SpeakerEmbedder>,
        profile: VoiceProfile,
    ) -> Result<Self, VoiceError> {
        profile.validate(embedder.model_id())?;
        Ok(Self { embedder, profile })
    }

    pub fn embedder(&self) -> &dyn SpeakerEmbedder {
        self.embedder.as_ref()
    }

    pub fn profile(&self) -> &VoiceProfile {
        &self.profile
    }

    pub fn check(&self, audio: &AudioBuffer) -> Result<SpeakerVerification, VoiceError> {
        self.profile.check(self.embedder.as_ref(), audio)
    }

    pub fn apply_correction(
        &mut self,
        audio: &AudioBuffer,
        corrected_owner: bool,
    ) -> Result<CorrectionOutcome, VoiceError> {
        self.profile
            .apply_correction(self.embedder.as_ref(), audio, corrected_owner)
    }

    pub fn save_profile(&self, path: &Path) -> Result<(), VoiceError> {
        self.profile.save(path)
    }
}

impl VoiceVerifier for EnrolledSpeaker {
    fn verify(&self, audio: &[u8]) -> VoiceVerification {
        let Ok(buffer) = AudioBuffer::read_wav_bytes(audio) else {
            return VoiceVerification::Unavailable;
        };
        match self.check(&buffer) {
            Ok(verification) if verification.is_owner() => VoiceVerification::VerifiedOwner,
            Ok(_) => VoiceVerification::NotVerified,
            Err(_) => VoiceVerification::Unavailable,
        }
    }
}
