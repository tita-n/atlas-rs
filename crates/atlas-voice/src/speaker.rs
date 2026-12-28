//! Speaker enrolment, verification, and correction-based improvement.

use std::fs;
use std::path::Path;

use atlas_guard::dangerous_approval::{VoiceVerification, VoiceVerifier};
use serde::{Deserialize, Serialize};

use crate::audio::AudioBuffer;
use crate::features::{center_frame, cosine_similarity, l2_normalize, FeatureConfig, LogMel};
use crate::VoiceError;

pub type EnrolledSpeaker = VoiceProfile;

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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VoiceProfile {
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
        let embeddings = samples
            .iter()
            .map(embed_audio)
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
        Ok(Self {
            owner_centroid: centroid,
            owner_samples: embeddings.len(),
            positive_examples: Vec::new(),
            negatives: Vec::new(),
            accent: accent.to_owned(),
            threshold,
        })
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

    pub fn validate(&self) -> Result<(), VoiceError> {
        let dim = self.owner_centroid.len();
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

    pub fn similarity(&self, audio: &AudioBuffer) -> Result<f32, VoiceError> {
        let embedding = embed_audio(audio)?;
        Ok(self.owner_similarity(&embedding))
    }

    fn owner_similarity(&self, embedding: &[f32]) -> f32 {
        let mut best = cosine_similarity(embedding, &self.owner_centroid);
        for example in &self.positive_examples {
            best = best.max(cosine_similarity(embedding, example));
        }
        best
    }

    pub fn negative_similarity(&self, audio: &AudioBuffer) -> Result<f32, VoiceError> {
        let embedding = embed_audio(audio)?;
        Ok(self
            .negatives
            .iter()
            .map(|negative| cosine_similarity(&embedding, negative))
            .fold(0.0_f32, f32::max))
    }

    pub fn check(&self, audio: &AudioBuffer) -> Result<SpeakerVerification, VoiceError> {
        let embedding = embed_audio(audio)?;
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
        audio: &AudioBuffer,
        corrected_owner: bool,
    ) -> Result<CorrectionOutcome, VoiceError> {
        let before = self.check(audio)?;
        let embedding = embed_audio(audio)?;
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
        let after = self.check(audio)?;
        Ok(CorrectionOutcome { before, after })
    }

    pub fn save(&self, path: &Path) -> Result<(), VoiceError> {
        let text = serde_json::to_string_pretty(self)
            .map_err(|error| VoiceError::InvalidSpeakerProfile(error.to_string()))?;
        fs::write(path, text)?;
        Ok(())
    }

    pub fn load(path: &Path) -> Result<Self, VoiceError> {
        let text = fs::read_to_string(path)?;
        let profile: Self = serde_json::from_str(&text)
            .map_err(|error| VoiceError::InvalidSpeakerProfile(error.to_string()))?;
        profile.validate()?;
        Ok(profile)
    }
}

impl VoiceVerifier for VoiceProfile {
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

fn embed_audio(audio: &AudioBuffer) -> Result<Vec<f32>, VoiceError> {
    if audio.sample_rate != 16_000 {
        return Err(VoiceError::InvalidAudio("speaker audio must be 16 kHz"));
    }
    if audio.samples.len() < 1_600 || audio.rms() < 0.002 {
        return Err(VoiceError::InvalidSpeakerProfile(
            "audio sample is too short or too quiet".to_owned(),
        ));
    }
    let front = LogMel::new(FeatureConfig::default())?;
    let frames = front.frames(&audio.samples);
    if frames.len() < 10 {
        return Err(VoiceError::InvalidSpeakerProfile(
            "audio sample is too short for a speaker embedding".to_owned(),
        ));
    }
    let hop = front.config().hop_size;
    let frame_size = front.config().frame_size;
    let mut active_frames = Vec::new();
    for (index, frame) in frames.iter().enumerate() {
        let start = index * hop;
        let end = (start + frame_size).min(audio.samples.len());
        if start >= end {
            continue;
        }
        let rms = (audio.samples[start..end]
            .iter()
            .map(|sample| sample * sample)
            .sum::<f32>()
            / (end - start) as f32)
            .sqrt();
        if rms > 0.008 {
            active_frames.push(frame.clone());
        }
    }
    if active_frames.len() < 10 {
        return Err(VoiceError::InvalidSpeakerProfile(
            "audio sample has too little speech".to_owned(),
        ));
    }
    let bins = front.config().mel_bins;
    let mut mean = vec![0.0_f32; bins];
    let mut square = vec![0.0_f32; bins];
    let mut centroid_sum = 0.0_f32;
    for frame in &active_frames {
        let centered = center_frame(frame);
        for (slot, value) in mean.iter_mut().zip(&centered) {
            *slot += value;
        }
        for (slot, value) in square.iter_mut().zip(&centered) {
            *slot += value * value;
        }
        centroid_sum += front.centroid(frame);
    }
    let count = active_frames.len() as f32;
    for slot in &mut mean {
        *slot /= count;
    }
    for slot in &mut square {
        *slot = (*slot / count).sqrt();
    }
    let mut spectral = Vec::with_capacity(bins * 2);
    spectral.extend(mean);
    spectral.extend(square);
    l2_normalize(&mut spectral);

    let f0 = estimate_pitch(&audio.samples)?;
    let centroid = centroid_sum / count;
    let zcr = zero_crossing_rate(&audio.samples);
    // Pitch and spectral shape are separate groups so a different voice
    // cannot hide behind an almost identical averaged spectrum.
    let mut prosody = vec![
        (f0 - 100.0) / 25.0,
        (centroid - 1_500.0) / 500.0,
        (zcr - 0.14) / 0.08,
    ];
    l2_normalize(&mut prosody);
    let mut embedding = Vec::with_capacity(spectral.len() + prosody.len());
    embedding.extend(spectral.iter().copied());
    embedding.extend(prosody.iter().map(|value| value * 2.0));
    l2_normalize(&mut embedding);
    Ok(embedding)
}

fn estimate_pitch(samples: &[f32]) -> Result<f32, VoiceError> {
    let frame = 640_usize;
    let hop = 320_usize;
    let min_lag = 40_usize;
    let max_lag = 267_usize;
    let mut values = Vec::new();
    let mut start = 0;
    while start + frame <= samples.len() {
        let window = &samples[start..start + frame];
        let rms = (window.iter().map(|sample| sample * sample).sum::<f32>() / frame as f32).sqrt();
        if rms > 0.01 {
            let mean = window.iter().sum::<f32>() / frame as f32;
            let centered: Vec<f32> = window.iter().map(|value| value - mean).collect();
            let energy: f32 = centered.iter().map(|value| value * value).sum();
            if energy > 1e-4 {
                let mut best_lag = 0_usize;
                let mut best = 0.0_f32;
                for lag in min_lag..=max_lag.min(frame - 1) {
                    let mut dot = 0.0_f32;
                    for index in 0..frame - lag {
                        dot += centered[index] * centered[index + lag];
                    }
                    let norm = (energy
                        * centered[..frame - lag]
                            .iter()
                            .map(|value| value * value)
                            .sum::<f32>())
                    .sqrt();
                    if norm > 1e-6 {
                        let score = dot / norm;
                        if score > best {
                            best = score;
                            best_lag = lag;
                        }
                    }
                }
                if best >= 0.35 && best_lag > 0 {
                    values.push(16_000.0 / best_lag as f32);
                }
            }
        }
        start += hop;
    }
    if values.len() < 3 {
        return Err(VoiceError::InvalidSpeakerProfile(
            "no voiced speech found for speaker verification".to_owned(),
        ));
    }
    values.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    Ok(values[values.len() / 2])
}

fn zero_crossing_rate(samples: &[f32]) -> f32 {
    if samples.len() < 2 {
        return 0.0;
    }
    let crossings = samples
        .windows(2)
        .filter(|pair| (pair[0] >= 0.0) != (pair[1] >= 0.0))
        .count();
    crossings as f32 / (samples.len() - 1) as f32
}
