//! Dedicated wake-word model and streaming detector.
//!
//! The model follows the openWakeWord method: log-mel frames from 16 kHz
//! audio, a sliding context window, and a small trained neural classifier.
//! Training code is included so the phrase can be retrained on the owner's
//! own recordings; the phrase and threshold are part of the model.

use std::collections::VecDeque;
use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::audio::AudioBuffer;
use crate::features::{normalize_frame, FeatureConfig, LogMel, LogMelStream};
use crate::VoiceError;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WakeModel {
    pub phrase: String,
    pub threshold: f32,
    pub feature: FeatureConfig,
    pub context_frames: usize,
    pub input_dim: usize,
    pub hidden_dim: usize,
    /// Row-major hidden layer weights: hidden_dim x input_dim.
    pub w1: Vec<f32>,
    pub b1: Vec<f32>,
    /// Output layer weights: hidden_dim.
    pub w2: Vec<f32>,
    pub b2: f32,
}

impl WakeModel {
    pub fn from_json(text: &str) -> Result<Self, VoiceError> {
        let model: Self = serde_json::from_str(text)
            .map_err(|error| VoiceError::InvalidWakeModel(error.to_string()))?;
        model.validate()?;
        Ok(model)
    }

    pub fn to_json_pretty(&self) -> Result<String, VoiceError> {
        serde_json::to_string_pretty(self)
            .map_err(|error| VoiceError::InvalidWakeModel(error.to_string()))
    }

    pub fn load(path: &Path) -> Result<Self, VoiceError> {
        let text = fs::read_to_string(path)?;
        Self::from_json(&text)
    }

    pub fn save(&self, path: &Path) -> Result<(), VoiceError> {
        fs::write(path, self.to_json_pretty()?)?;
        Ok(())
    }

    pub fn validate(&self) -> Result<(), VoiceError> {
        if self.phrase.trim().is_empty() {
            return Err(VoiceError::InvalidWakeModel(
                "phrase must not be empty".to_owned(),
            ));
        }
        if !(0.0..=1.0).contains(&self.threshold) || !self.threshold.is_finite() {
            return Err(VoiceError::InvalidWakeModel(
                "threshold must be between 0 and 1".to_owned(),
            ));
        }
        if !(2..=96).contains(&self.context_frames) {
            return Err(VoiceError::InvalidWakeModel(
                "context_frames must be between 2 and 96".to_owned(),
            ));
        }
        let expected_input = self.feature.mel_bins * self.context_frames;
        if self.input_dim != expected_input {
            return Err(VoiceError::InvalidWakeModel(format!(
                "input_dim must equal mel_bins * context_frames ({expected_input})"
            )));
        }
        if self.hidden_dim == 0 || self.hidden_dim > 128 {
            return Err(VoiceError::InvalidWakeModel(
                "hidden_dim is out of range".to_owned(),
            ));
        }
        if self.w1.len() != self.hidden_dim * self.input_dim
            || self.b1.len() != self.hidden_dim
            || self.w2.len() != self.hidden_dim
        {
            return Err(VoiceError::InvalidWakeModel(
                "weight matrix dimensions do not match".to_owned(),
            ));
        }
        if !self.b2.is_finite()
            || self
                .w1
                .iter()
                .chain(&self.b1)
                .chain(&self.w2)
                .any(|value| !value.is_finite())
        {
            return Err(VoiceError::InvalidWakeModel(
                "weights contain a non-finite value".to_owned(),
            ));
        }
        Ok(())
    }

    pub fn feature_config(&self) -> FeatureConfig {
        self.feature
    }

    /// Scores a context of exactly `context_frames` raw log-mel frames.
    pub fn score_context(&self, frames: &[Vec<f32>]) -> Option<f32> {
        if frames.len() != self.context_frames {
            return None;
        }
        let mut input = Vec::with_capacity(self.input_dim);
        for frame in frames {
            if frame.len() != self.feature.mel_bins {
                return None;
            }
            input.extend(normalize_frame(frame));
        }
        let mut hidden = vec![0.0_f32; self.hidden_dim];
        for unit in 0..self.hidden_dim {
            let row = &self.w1[unit * self.input_dim..(unit + 1) * self.input_dim];
            let mut sum = self.b1[unit];
            for (weight, value) in row.iter().zip(&input) {
                sum += weight * value;
            }
            hidden[unit] = sum.tanh();
        }
        let mut output = self.b2;
        for (weight, value) in self.w2.iter().zip(&hidden) {
            output += weight * value;
        }
        Some(sigmoid(output))
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct WakeEvent {
    pub phrase: String,
    pub score: f32,
    pub at_ms: u64,
}

pub struct WakeDetector {
    model: WakeModel,
    threshold: f32,
    stream: LogMelStream,
    context: VecDeque<Vec<f32>>,
    hits: usize,
    required_hits: usize,
    cooldown_ms: u64,
    cooldown_until_ms: u64,
}

impl WakeDetector {
    pub fn new(model: WakeModel, threshold_override: Option<f32>) -> Result<Self, VoiceError> {
        model.validate()?;
        let threshold = threshold_override.unwrap_or(model.threshold);
        if !(0.0..=1.0).contains(&threshold) || !threshold.is_finite() {
            return Err(VoiceError::InvalidConfig(
                "wake threshold must be between 0 and 1",
            ));
        }
        let front = LogMel::new(model.feature)?;
        let context_frames = model.context_frames;
        Ok(Self {
            model,
            threshold,
            stream: LogMelStream::new(front),
            context: VecDeque::with_capacity(context_frames),
            hits: 0,
            required_hits: 2,
            cooldown_ms: 1_200,
            cooldown_until_ms: 0,
        })
    }

    pub fn phrase(&self) -> &str {
        &self.model.phrase
    }

    pub fn threshold(&self) -> f32 {
        self.threshold
    }

    /// Process a 16 kHz block and return at most one wake event for the block.
    pub fn push(&mut self, samples: &[f32], block_start_ms: u64) -> Vec<WakeEvent> {
        let frames = self.stream.push(samples);
        let block_end_ms = block_start_ms + (samples.len() as u64 * 1000) / 16_000;
        let mut events = Vec::new();
        for frame in frames {
            self.context.push_back(frame);
            while self.context.len() > self.model.context_frames {
                self.context.pop_front();
            }
            if self.context.len() < self.model.context_frames {
                continue;
            }
            let context: Vec<Vec<f32>> = self.context.iter().cloned().collect();
            let Some(score) = self.model.score_context(&context) else {
                continue;
            };
            if score >= self.threshold {
                self.hits += 1;
            } else {
                self.hits = 0;
            }
            if self.hits >= self.required_hits && block_end_ms >= self.cooldown_until_ms {
                events.push(WakeEvent {
                    phrase: self.model.phrase.clone(),
                    score,
                    at_ms: block_end_ms,
                });
                self.hits = 0;
                self.context.clear();
                self.cooldown_until_ms = block_end_ms + self.cooldown_ms;
            }
        }
        events
    }

    pub fn reset(&mut self) {
        self.context.clear();
        self.hits = 0;
        self.cooldown_until_ms = 0;
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct WakeTrainingReport {
    pub positives: usize,
    pub negatives: usize,
    pub positive_windows: usize,
    pub negative_windows: usize,
    pub epochs: usize,
    pub accuracy: f32,
}

fn sigmoid(value: f32) -> f32 {
    if value >= 0.0 {
        1.0 / (1.0 + (-value).exp())
    } else {
        let exp = value.exp();
        exp / (1.0 + exp)
    }
}

fn context_patches(
    front: &LogMel,
    audio: &AudioBuffer,
    context_frames: usize,
    stride: usize,
    positive: bool,
) -> (Vec<Vec<f32>>, Vec<Vec<f32>>) {
    let mut padded = Vec::with_capacity(audio.samples.len() + 4_800);
    padded.extend(std::iter::repeat_n(0.0, 1_600));
    padded.extend_from_slice(&audio.samples);
    padded.extend(std::iter::repeat_n(0.0, 3_200));
    let frames = front.frames(&padded);
    let mut positives = Vec::new();
    let mut negatives = Vec::new();
    if frames.len() < context_frames {
        return (positives, negatives);
    }
    let hop = front.config().hop_size;
    let frame_size = front.config().frame_size;
    let active: Vec<bool> = (0..frames.len())
        .map(|index| {
            let start = index * hop;
            let end = (start + frame_size).min(padded.len());
            if start >= end {
                return false;
            }
            let rms = (padded[start..end]
                .iter()
                .map(|sample| sample * sample)
                .sum::<f32>()
                / (end - start) as f32)
                .sqrt();
            rms > 0.012
        })
        .collect();
    let total_active = active.iter().filter(|value| **value).count();
    let mut start = 0;
    while start + context_frames <= frames.len() {
        let mut patch = Vec::with_capacity(front.config().mel_bins * context_frames);
        for frame in &frames[start..start + context_frames] {
            patch.extend(normalize_frame(frame));
        }
        if positive && total_active > 0 {
            let covered = active[start..start + context_frames]
                .iter()
                .filter(|value| **value)
                .count();
            if covered as f32 / total_active as f32 >= 0.80 {
                positives.push(patch);
            } else {
                negatives.push(patch);
            }
        } else {
            negatives.push(patch);
        }
        start += stride.max(1);
    }
    (positives, negatives)
}

pub fn train_wake_model(
    phrase: &str,
    feature: FeatureConfig,
    context_frames: usize,
    positives: &[AudioBuffer],
    negatives: &[AudioBuffer],
) -> Result<(WakeModel, WakeTrainingReport), VoiceError> {
    if phrase.trim().is_empty() {
        return Err(VoiceError::InvalidConfig("wake phrase must not be empty"));
    }
    if positives.is_empty() || negatives.is_empty() {
        return Err(VoiceError::InvalidConfig(
            "wake training needs positive and negative recordings",
        ));
    }
    let front = LogMel::new(feature)?;
    let input_dim = feature.mel_bins * context_frames;
    let hidden_dim = 16_usize;
    let mut positive_patches = Vec::new();
    let mut negative_patches = Vec::new();
    for audio in positives {
        let (good, other) = context_patches(&front, audio, context_frames, 2, true);
        positive_patches.extend(good);
        negative_patches.extend(other);
    }
    for audio in negatives {
        let (_, other) = context_patches(&front, audio, context_frames, 2, false);
        negative_patches.extend(other);
    }
    if positive_patches.is_empty() || negative_patches.is_empty() {
        return Err(VoiceError::InvalidConfig(
            "recordings are too short for the wake context window",
        ));
    }
    let positive_count = positive_patches.len();
    let negative_count = negative_patches.len();
    let mut rng = 0x1234_5678_u32;
    let mut next = || {
        rng ^= rng << 13;
        rng ^= rng >> 17;
        rng ^= rng << 5;
        ((rng % 10_001) as f32 / 10_001.0 - 0.5) * 0.12
    };
    let mut w1: Vec<f32> = (0..hidden_dim * input_dim).map(|_| next()).collect();
    let mut b1 = vec![0.0_f32; hidden_dim];
    let mut w2: Vec<f32> = (0..hidden_dim).map(|_| next()).collect();
    let mut b2 = 0.0_f32;
    let epochs = 120_usize;
    let learning_rate = 0.05_f32;
    let l2 = 1e-4_f32;
    let pos_weight = negative_count as f32 / positive_count as f32;

    let mut examples: Vec<(Vec<f32>, f32, f32)> =
        Vec::with_capacity(positive_count + negative_count);
    for patch in positive_patches {
        examples.push((patch, 1.0, pos_weight));
    }
    for patch in negative_patches {
        examples.push((patch, 0.0, 1.0));
    }

    let mut gw1 = vec![0.0_f32; w1.len()];
    let mut gb1 = vec![0.0_f32; b1.len()];
    let mut gw2 = vec![0.0_f32; w2.len()];
    let mut hidden = vec![0.0_f32; hidden_dim];
    for _ in 0..epochs {
        gw1.fill(0.0);
        gb1.fill(0.0);
        gw2.fill(0.0);
        let mut gb2 = 0.0_f32;
        for (input, target, weight) in &examples {
            for unit in 0..hidden_dim {
                let row = &w1[unit * input_dim..(unit + 1) * input_dim];
                let mut sum = b1[unit];
                for (weight, value) in row.iter().zip(input.iter()) {
                    sum += weight * value;
                }
                hidden[unit] = sum.tanh();
            }
            let mut output = b2;
            for (weight, value) in w2.iter().zip(hidden.iter()) {
                output += weight * value;
            }
            let prediction = sigmoid(output);
            let delta = (prediction - target) * weight;
            gb2 += delta;
            for unit in 0..hidden_dim {
                gw2[unit] += delta * hidden[unit];
            }
            for unit in 0..hidden_dim {
                let d = delta * w2[unit] * (1.0 - hidden[unit] * hidden[unit]);
                gb1[unit] += d;
                let row = &mut gw1[unit * input_dim..(unit + 1) * input_dim];
                for (gradient, value) in row.iter_mut().zip(input.iter()) {
                    *gradient += d * value;
                }
            }
        }
        let scale = 1.0 / examples.len() as f32;
        for (weight, gradient) in w1.iter_mut().zip(&gw1) {
            *weight -= learning_rate * (gradient * scale + l2 * *weight);
        }
        for (weight, gradient) in b1.iter_mut().zip(&gb1) {
            *weight -= learning_rate * gradient * scale;
        }
        for (weight, gradient) in w2.iter_mut().zip(&gw2) {
            *weight -= learning_rate * (gradient * scale + l2 * *weight);
        }
        b2 -= learning_rate * gb2 * scale;
    }

    let model = WakeModel {
        phrase: phrase.trim().to_owned(),
        threshold: 0.85,
        feature,
        context_frames,
        input_dim,
        hidden_dim,
        w1,
        b1,
        w2,
        b2,
    };
    model.validate()?;
    let mut correct = 0_usize;
    for (input, target, _) in &examples {
        let mut pattern = Vec::with_capacity(context_frames);
        for chunk in input.chunks(feature.mel_bins) {
            // score_context normalizes again; undo nothing: patches are
            // normalized frames, so re-normalizing zero-mean/unit-variance
            // frames keeps them stable.
            pattern.push(chunk.to_vec());
        }
        let prediction = model.score_context(&pattern).unwrap_or(0.0);
        let predicted = prediction >= model.threshold;
        if predicted == (*target > 0.5) {
            correct += 1;
        }
    }
    let report = WakeTrainingReport {
        positives: positives.len(),
        negatives: negatives.len(),
        positive_windows: positive_count,
        negative_windows: negative_count,
        epochs,
        accuracy: correct as f32 / examples.len() as f32,
    };
    Ok((model, report))
}
