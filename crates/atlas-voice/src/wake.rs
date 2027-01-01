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
use crate::models::VoiceModelPaths;
use crate::oww::{OwwBackbone, OwwClassifier, OwwRuntime};
use crate::VoiceError;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ConvWeights {
    /// Channels in both temporal convolution layers.
    pub channels: usize,
    pub kernel: usize,
    pub stride1: usize,
    pub dilation2: usize,
    pub w1: Vec<f32>,
    pub b1: Vec<f32>,
    pub w2: Vec<f32>,
    pub b2: Vec<f32>,
    pub w3: Vec<f32>,
    pub b3: f32,
}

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
    /// Optional temporal-convolution classifier weights. When present they
    /// are used instead of the dense MLP fields.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conv: Option<ConvWeights>,
    /// Optional openWakeWord-style embedding classifier. When present it
    /// replaces both the dense MLP and the temporal CNN.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oww: Option<OwwClassifier>,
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
        if let Some(oww) = &self.oww {
            oww.validate()?;
            return Ok(());
        }
        if !(2..=256).contains(&self.context_frames) {
            return Err(VoiceError::InvalidWakeModel(
                "context_frames must be between 2 and 256".to_owned(),
            ));
        }
        if let Some(conv) = &self.conv {
            let mel = self.feature.mel_bins;
            let channels = conv.channels;
            if channels == 0 || channels > 64 || conv.kernel < 2 || conv.kernel > 16 {
                return Err(VoiceError::InvalidWakeModel(
                    "convolution dimensions are out of range".to_owned(),
                ));
            }
            if conv.stride1 == 0 || conv.stride1 > 16 || conv.dilation2 == 0 || conv.dilation2 > 32
            {
                return Err(VoiceError::InvalidWakeModel(
                    "convolution strides are out of range".to_owned(),
                ));
            }
            let span = (conv.kernel - 1) * conv.dilation2;
            let layer1 = self.context_frames.div_ceil(conv.stride1);
            if layer1 <= span {
                return Err(VoiceError::InvalidWakeModel(
                    "convolution window is larger than the context".to_owned(),
                ));
            }
            if conv.w1.len() != channels * conv.kernel * mel
                || conv.b1.len() != channels
                || conv.w2.len() != channels * conv.kernel * channels
                || conv.b2.len() != channels
                || conv.w3.len() != channels
            {
                return Err(VoiceError::InvalidWakeModel(
                    "convolution weight dimensions do not match".to_owned(),
                ));
            }
            if !conv.b3.is_finite()
                || conv
                    .w1
                    .iter()
                    .chain(&conv.b1)
                    .chain(&conv.w2)
                    .chain(&conv.b2)
                    .chain(&conv.w3)
                    .any(|value| !value.is_finite())
            {
                return Err(VoiceError::InvalidWakeModel(
                    "convolution weights contain a non-finite value".to_owned(),
                ));
            }
            return Ok(());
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
        if let Some(conv) = &self.conv {
            let mel = self.feature.mel_bins;
            let mut input = vec![0.0_f32; mel * self.context_frames];
            for (t, frame) in frames.iter().enumerate() {
                if frame.len() != mel {
                    return None;
                }
                let normalized = normalize_frame(frame);
                for (f, value) in normalized.iter().enumerate() {
                    input[f * self.context_frames + t] = *value;
                }
            }
            let (a1, l1) = conv_layer(
                &input,
                self.context_frames,
                mel,
                &conv.w1,
                &conv.b1,
                conv.channels,
                conv.kernel,
                conv.stride1,
                1,
                true,
            );
            let (a2, l2) = conv_layer(
                &a1,
                l1,
                conv.channels,
                &conv.w2,
                &conv.b2,
                conv.channels,
                conv.kernel,
                1,
                conv.dilation2,
                true,
            );
            let mut output = conv.b3;
            for channel in 0..conv.channels {
                let mut pooled = 0.0_f32;
                for t in 0..l2 {
                    pooled = pooled.max(a2[channel * l2 + t]);
                }
                output += conv.w3[channel] * pooled;
            }
            return Some(sigmoid(output));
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
    last_score: f32,
    oww: Option<OwwRuntime>,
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
        let zero_frame = vec![0.0_f32; model.feature.mel_bins];
        let mut context = VecDeque::with_capacity(context_frames + 1);
        for _ in 0..context_frames {
            context.push_back(zero_frame.clone());
        }
        let oww = match model.oww.as_ref() {
            Some(classifier) => {
                let backbone = OwwBackbone::from_models(&VoiceModelPaths::resolve())?;
                Some(OwwRuntime::new(backbone, classifier.history))
            }
            None => None,
        };
        Ok(Self {
            model,
            threshold,
            stream: LogMelStream::new(front),
            context,
            hits: 0,
            required_hits: 3,
            cooldown_ms: 1_600,
            cooldown_until_ms: 0,
            last_score: 0.0,
            oww,
        })
    }

    pub fn phrase(&self) -> &str {
        &self.model.phrase
    }

    pub fn threshold(&self) -> f32 {
        self.threshold
    }

    /// Highest frame score seen in the most recent `push` call.
    pub fn last_score(&self) -> f32 {
        self.last_score
    }

    pub fn set_required_hits(&mut self, hits: usize) {
        self.required_hits = hits.max(1);
    }

    pub fn set_cooldown_ms(&mut self, cooldown_ms: u64) {
        self.cooldown_ms = cooldown_ms;
    }

    /// Process a 16 kHz block and return at most one wake event for the block.
    pub fn push(&mut self, samples: &[f32], block_start_ms: u64) -> Vec<WakeEvent> {
        if let Some(oww) = self.oww.as_mut() {
            let classifier = self
                .model
                .oww
                .as_ref()
                .expect("OWW runtime requires an OWW classifier");
            let events = oww.push(
                samples,
                block_start_ms,
                &self.model.phrase,
                classifier,
                self.threshold,
                self.required_hits,
                self.cooldown_ms,
            );
            self.last_score = oww.last_score();
            return events;
        }
        let frames = self.stream.push(samples);
        let block_end_ms = block_start_ms + (samples.len() as u64 * 1000) / 16_000;
        let mut events = Vec::new();
        self.last_score = 0.0;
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
            self.last_score = self.last_score.max(score);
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
        if let Some(oww) = self.oww.as_mut() {
            oww.reset();
        }
        self.context.clear();
        let zero_frame = vec![0.0_f32; self.model.feature.mel_bins];
        for _ in 0..self.model.context_frames {
            self.context.push_back(zero_frame.clone());
        }
        self.hits = 0;
        self.cooldown_until_ms = 0;
        self.last_score = 0.0;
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

/// Training settings for the wake-word classifier.
#[derive(Debug, Clone)]
pub struct WakeTrainConfig {
    pub hidden_dim: usize,
    pub epochs: usize,
    pub batch_size: usize,
    pub learning_rate: f32,
    pub coverage: f32,
    pub positive_stride: usize,
    pub negative_stride: usize,
    pub negative_windows_per_clip: usize,
    pub max_positive_windows: usize,
    pub max_negative_windows: usize,
    pub threshold: f32,
    pub seed: u32,
}

impl Default for WakeTrainConfig {
    fn default() -> Self {
        Self {
            hidden_dim: 24,
            epochs: 18,
            batch_size: 64,
            learning_rate: 0.0025,
            coverage: 0.65,
            positive_stride: 2,
            negative_stride: 5,
            negative_windows_per_clip: 48,
            max_positive_windows: 8_000,
            max_negative_windows: 24_000,
            threshold: 0.85,
            seed: 0x1234_5678,
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn conv_layer(
    input: &[f32],
    frames: usize,
    in_channels: usize,
    weights: &[f32],
    bias: &[f32],
    out_channels: usize,
    kernel: usize,
    stride: usize,
    dilation: usize,
    relu: bool,
) -> (Vec<f32>, usize) {
    let receptive = (kernel - 1) * dilation + 1;
    if frames < receptive || in_channels == 0 || out_channels == 0 {
        return (Vec::new(), 0);
    }
    let out_frames = (frames - receptive) / stride + 1;
    let mut output = vec![0.0_f32; out_channels * out_frames];
    for channel in 0..out_channels {
        for t in 0..out_frames {
            let mut sum = bias[channel];
            for k in 0..kernel {
                let frame_index = t * stride + k * dilation;
                let weight_base = (channel * kernel + k) * in_channels;
                for input_channel in 0..in_channels {
                    sum += weights[weight_base + input_channel]
                        * input[input_channel * frames + frame_index];
                }
            }
            output[channel * out_frames + t] = if relu { sum.max(0.0) } else { sum };
        }
    }
    (output, out_frames)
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
    _coverage: f32,
    positive: bool,
    max_patches: Option<usize>,
) -> (Vec<Vec<f32>>, Vec<Vec<f32>>) {
    let mut positives = Vec::new();
    let mut negatives = Vec::new();
    let hop = front.config().hop_size;
    if positive {
        let lead = context_frames * hop;
        let trailing = context_frames * hop;
        let mut padded = Vec::with_capacity(audio.samples.len() + lead + trailing);
        padded.extend(std::iter::repeat_n(0.0, lead));
        padded.extend_from_slice(&audio.samples);
        padded.extend(std::iter::repeat_n(0.0, trailing));
        let frames = front.frames(&padded);
        if frames.len() < context_frames {
            return (positives, negatives);
        }
        let frame_size = front.config().frame_size;
        let energies: Vec<f32> = (0..frames.len())
            .map(|index| {
                let start = index * hop;
                let end = (start + frame_size).min(padded.len());
                if start >= end {
                    return 0.0;
                }
                padded[start..end]
                    .iter()
                    .map(|sample| sample * sample)
                    .sum::<f32>()
                    / (end - start) as f32
            })
            .collect();
        let peak = energies.iter().cloned().fold(0.0_f32, f32::max);
        if peak <= 0.0 {
            return (positives, negatives);
        }
        let mut weighted = 0.0_f32;
        let mut weight_sum = 0.0_f32;
        for (index, energy) in energies.iter().enumerate() {
            if *energy >= peak * 0.08 {
                weighted += index as f32 * *energy;
                weight_sum += *energy;
            }
        }
        if weight_sum <= 0.0 {
            return (positives, negatives);
        }
        let center = (weighted / weight_sum).round() as isize;
        let half = (context_frames / 2) as isize;
        for offset in -3_isize..=3 {
            let start = center - half + offset;
            if start < 0 || (start as usize) + context_frames > frames.len() {
                continue;
            }
            let start = start as usize;
            let mut patch = Vec::with_capacity(front.config().mel_bins * context_frames);
            for frame in &frames[start..start + context_frames] {
                patch.extend(normalize_frame(frame));
            }
            positives.push(patch);
        }
        return (positives, negatives);
    }
    let edge = context_frames * hop;
    let mut padded = Vec::with_capacity(audio.samples.len() + 2 * edge);
    padded.extend(std::iter::repeat_n(0.0, edge));
    padded.extend_from_slice(&audio.samples);
    padded.extend(std::iter::repeat_n(0.0, edge));
    let frames = front.frames(&padded);
    if frames.len() < context_frames {
        return (positives, negatives);
    }
    let mut step = stride.max(1);
    if let Some(cap) = max_patches {
        let span = frames.len().saturating_sub(context_frames);
        if cap > 0 && span > 0 {
            let needed = span.div_ceil(cap);
            step = step.max(needed);
        }
    }
    let mut start = 0;
    while start + context_frames <= frames.len() {
        let mut patch = Vec::with_capacity(front.config().mel_bins * context_frames);
        for frame in &frames[start..start + context_frames] {
            patch.extend(normalize_frame(frame));
        }
        negatives.push(patch);
        start += step;
    }
    (positives, negatives)
}

struct Reservoir {
    windows: Vec<Vec<f32>>,
    capacity: usize,
    seen: usize,
    rng: u32,
}

impl Reservoir {
    fn new(capacity: usize, seed: u32) -> Self {
        Self {
            windows: Vec::with_capacity(capacity.min(1024)),
            capacity,
            seen: 0,
            rng: seed | 1,
        }
    }

    fn push(&mut self, patch: Vec<f32>) {
        if self.capacity == 0 {
            return;
        }
        self.seen += 1;
        if self.windows.len() < self.capacity {
            self.windows.push(patch);
            return;
        }
        self.rng ^= self.rng << 13;
        self.rng ^= self.rng >> 17;
        self.rng ^= self.rng << 5;
        let slot = (self.rng as usize) % self.seen;
        if slot < self.capacity {
            self.windows[slot] = patch;
        }
    }
}

/// Returns true when the transcript contains the wake phrase as a
/// consecutive sequence of words, ignoring case and punctuation.
pub fn phrase_matches_transcript(transcript: &str, phrase: &str) -> bool {
    let normalize = |text: &str| -> Vec<String> {
        text.split(|ch: char| !ch.is_alphanumeric())
            .filter(|word| !word.is_empty())
            .map(str::to_lowercase)
            .collect()
    };
    let phrase_words = normalize(phrase);
    if phrase_words.is_empty() {
        return false;
    }
    let transcript_words = normalize(transcript);
    transcript_words
        .windows(phrase_words.len())
        .any(|window| window == phrase_words.as_slice())
}

#[derive(Clone)]
struct ConvGrads {
    w1: Vec<f32>,
    b1: Vec<f32>,
    w2: Vec<f32>,
    b2: Vec<f32>,
    w3: Vec<f32>,
    b3: f32,
}

impl ConvGrads {
    fn zeroed(weights: &ConvWeights) -> Self {
        Self {
            w1: vec![0.0; weights.w1.len()],
            b1: vec![0.0; weights.b1.len()],
            w2: vec![0.0; weights.w2.len()],
            b2: vec![0.0; weights.b2.len()],
            w3: vec![0.0; weights.w3.len()],
            b3: 0.0,
        }
    }

    fn add(&mut self, other: &Self) {
        for (slot, value) in self.w1.iter_mut().zip(&other.w1) {
            *slot += value;
        }
        for (slot, value) in self.b1.iter_mut().zip(&other.b1) {
            *slot += value;
        }
        for (slot, value) in self.w2.iter_mut().zip(&other.w2) {
            *slot += value;
        }
        for (slot, value) in self.b2.iter_mut().zip(&other.b2) {
            *slot += value;
        }
        for (slot, value) in self.w3.iter_mut().zip(&other.w3) {
            *slot += value;
        }
        self.b3 += other.b3;
    }
}

#[allow(clippy::too_many_arguments)]
fn conv_backward(
    input: &[f32],
    frames: usize,
    in_channels: usize,
    weights: &[f32],
    out_channels: usize,
    kernel: usize,
    stride: usize,
    dilation: usize,
    output: &[f32],
    d_out: &[f32],
) -> (Vec<f32>, Vec<f32>, Vec<f32>) {
    let receptive = (kernel - 1) * dilation + 1;
    let out_frames = (frames - receptive) / stride + 1;
    let mut d_input = vec![0.0_f32; in_channels * frames];
    let mut d_weights = vec![0.0_f32; weights.len()];
    let mut d_bias = vec![0.0_f32; out_channels];
    for (channel, bias) in d_bias.iter_mut().enumerate() {
        for t in 0..out_frames {
            let index = channel * out_frames + t;
            if output[index] <= 0.0 {
                continue;
            }
            let d = d_out[index];
            if d == 0.0 {
                continue;
            }
            *bias += d;
            for k in 0..kernel {
                let frame_index = t * stride + k * dilation;
                let weight_base = (channel * kernel + k) * in_channels;
                for input_channel in 0..in_channels {
                    let x = input[input_channel * frames + frame_index];
                    d_weights[weight_base + input_channel] += d * x;
                    d_input[input_channel * frames + frame_index] +=
                        d * weights[weight_base + input_channel];
                }
            }
        }
    }
    (d_input, d_weights, d_bias)
}

fn conv_example_grads(
    input_time_major: &[f32],
    frames: usize,
    mel_bins: usize,
    weights: &ConvWeights,
    target: f32,
    weight: f32,
) -> ConvGrads {
    let channels = weights.channels;
    let kernel = weights.kernel;
    let mut x = vec![0.0_f32; mel_bins * frames];
    for frame in 0..frames {
        for bin in 0..mel_bins {
            x[bin * frames + frame] = input_time_major[frame * mel_bins + bin];
        }
    }
    let (a1, l1) = conv_layer(
        &x,
        frames,
        mel_bins,
        &weights.w1,
        &weights.b1,
        channels,
        kernel,
        weights.stride1,
        1,
        true,
    );
    let (a2, l2) = conv_layer(
        &a1,
        l1,
        channels,
        &weights.w2,
        &weights.b2,
        channels,
        kernel,
        1,
        weights.dilation2,
        true,
    );
    if l2 == 0 {
        return ConvGrads::zeroed(weights);
    }
    let mut argmax = vec![0_usize; channels];
    let mut pooled = vec![0.0_f32; channels];
    for channel in 0..channels {
        let mut best = f32::MIN;
        let mut best_t = 0_usize;
        for t in 0..l2 {
            let value = a2[channel * l2 + t];
            if value > best {
                best = value;
                best_t = t;
            }
        }
        pooled[channel] = best;
        argmax[channel] = best_t;
    }
    let mut logit = weights.b3;
    for channel in 0..channels {
        logit += weights.w3[channel] * pooled[channel];
    }
    let delta = (sigmoid(logit) - target) * weight;
    let mut grads = ConvGrads::zeroed(weights);
    grads.b3 = delta;
    for channel in 0..channels {
        grads.w3[channel] = delta * pooled[channel];
    }
    let mut d_a2 = vec![0.0_f32; channels * l2];
    for channel in 0..channels {
        d_a2[channel * l2 + argmax[channel]] = delta * weights.w3[channel];
    }
    let (d_a1, d_w2, d_b2) = conv_backward(
        &a1,
        l1,
        channels,
        &weights.w2,
        channels,
        kernel,
        1,
        weights.dilation2,
        &a2,
        &d_a2,
    );
    grads.w2 = d_w2;
    grads.b2 = d_b2;
    let (_d_x, d_w1, d_b1) = conv_backward(
        &x,
        frames,
        mel_bins,
        &weights.w1,
        channels,
        kernel,
        weights.stride1,
        1,
        &a1,
        &d_a1,
    );
    grads.w1 = d_w1;
    grads.b1 = d_b1;
    grads
}

pub fn train_wake_model(
    phrase: &str,
    feature: FeatureConfig,
    context_frames: usize,
    positives: &[AudioBuffer],
    negatives: &[AudioBuffer],
) -> Result<(WakeModel, WakeTrainingReport), VoiceError> {
    train_wake_model_with_config(
        phrase,
        feature,
        context_frames,
        positives,
        negatives,
        &WakeTrainConfig::default(),
    )
}

/// Trains a wake classifier with mini-batch Adam and capped training windows.
pub fn train_wake_model_with_config(
    phrase: &str,
    feature: FeatureConfig,
    context_frames: usize,
    positives: &[AudioBuffer],
    negatives: &[AudioBuffer],
    config: &WakeTrainConfig,
) -> Result<(WakeModel, WakeTrainingReport), VoiceError> {
    if phrase.trim().is_empty() {
        return Err(VoiceError::InvalidConfig("wake phrase must not be empty"));
    }
    if positives.is_empty() || negatives.is_empty() {
        return Err(VoiceError::InvalidConfig(
            "wake training needs positive and negative recordings",
        ));
    }
    if config.hidden_dim == 0 || config.hidden_dim > 128 {
        return Err(VoiceError::InvalidConfig(
            "wake hidden dimension is out of range",
        ));
    }
    let front = LogMel::new(feature)?;
    let mut positive_reservoir = Reservoir::new(config.max_positive_windows, config.seed);
    let mut negative_reservoir = Reservoir::new(
        config.max_negative_windows,
        config.seed.wrapping_mul(2_654_435_761),
    );
    for audio in positives {
        let (good, other) = context_patches(
            &front,
            audio,
            context_frames,
            config.positive_stride,
            config.coverage,
            true,
            None,
        );
        for patch in good {
            positive_reservoir.push(patch);
        }
        for patch in other {
            negative_reservoir.push(patch);
        }
    }
    for audio in negatives {
        let (_, other) = context_patches(
            &front,
            audio,
            context_frames,
            config.negative_stride,
            config.coverage,
            false,
            Some(config.negative_windows_per_clip),
        );
        for patch in other {
            negative_reservoir.push(patch);
        }
    }
    let positive_patches = positive_reservoir.windows;
    let negative_patches = negative_reservoir.windows;
    if positive_patches.is_empty() || negative_patches.is_empty() {
        return Err(VoiceError::InvalidConfig(
            "recordings are too short for the wake context window",
        ));
    }
    let positive_count = positive_patches.len();
    let negative_count = negative_patches.len();
    let mut rng = config.seed | 1;
    let mut next_unit = || {
        rng ^= rng << 13;
        rng ^= rng >> 17;
        rng ^= rng << 5;
        (rng as f32 / u32::MAX as f32) * 2.0 - 1.0
    };
    let pos_weight = ((negative_count as f32 / positive_count as f32).sqrt()).clamp(1.0, 6.0);

    let mut examples: Vec<(Vec<f32>, f32, f32)> =
        Vec::with_capacity(positive_count + negative_count);
    for patch in positive_patches {
        examples.push((patch, 1.0, pos_weight));
    }
    for patch in negative_patches {
        examples.push((patch, 0.0, 1.0));
    }
    let example_count = examples.len();
    let channels = config.hidden_dim.clamp(4, 64);
    let kernel = 5_usize;
    let stride1 = 4_usize;
    let dilation2 = 5_usize;
    let mel_bins = feature.mel_bins;
    let layer1 = context_frames.div_ceil(stride1);
    let span = (kernel - 1) * dilation2;
    if layer1 <= span {
        return Err(VoiceError::InvalidConfig(
            "convolution window is larger than the wake context",
        ));
    }
    let mut order: Vec<usize> = (0..example_count).collect();
    let scale1 = (6.0_f32 / (kernel * mel_bins + channels) as f32).sqrt();
    let scale2 = (6.0_f32 / (kernel * channels + channels) as f32).sqrt();
    let scale3 = (6.0_f32 / (channels + 1) as f32).sqrt();
    let mut weights = ConvWeights {
        channels,
        kernel,
        stride1,
        dilation2,
        w1: (0..channels * kernel * mel_bins)
            .map(|_| next_unit() * scale1)
            .collect(),
        b1: vec![0.0_f32; channels],
        w2: (0..channels * kernel * channels)
            .map(|_| next_unit() * scale2)
            .collect(),
        b2: vec![0.0_f32; channels],
        w3: (0..channels).map(|_| next_unit() * scale3).collect(),
        b3: ((positive_count as f32 * pos_weight) / negative_count as f32)
            .max(1e-3)
            .ln(),
    };
    let mut adam = ConvGrads::zeroed(&weights);
    let mut velocity = ConvGrads::zeroed(&weights);
    let batch_size = config.batch_size.max(1);
    let beta1 = 0.9_f32;
    let beta2 = 0.999_f32;
    let eps = 1e-8_f32;
    let l2 = 1e-4_f32;
    let mut step = 0_u64;
    let examples_ref = &examples;

    for epoch in 0..config.epochs.max(1) {
        for index in (1..order.len()).rev() {
            rng ^= rng << 13;
            rng ^= rng >> 17;
            rng ^= rng << 5;
            let swap = (rng as usize) % (index + 1);
            order.swap(index, swap);
        }
        let learning_rate = config.learning_rate
            * (0.5 * (1.0 + ((config.epochs - epoch) as f32 / config.epochs.max(1) as f32)));
        for batch in order.chunks(batch_size) {
            let partials = std::thread::scope(|scope| -> Result<Vec<ConvGrads>, VoiceError> {
                let workers = 8_usize.min(batch.len());
                let per_worker = batch.len().div_ceil(workers);
                let mut handles = Vec::new();
                for chunk in batch.chunks(per_worker) {
                    let examples = examples_ref;
                    let weights = &weights;
                    handles.push(scope.spawn(move || {
                        let mut local = ConvGrads::zeroed(weights);
                        for &index in chunk {
                            let (input, target, weight) = &examples[index];
                            let grads = conv_example_grads(
                                input,
                                context_frames,
                                mel_bins,
                                weights,
                                *target,
                                *weight,
                            );
                            local.add(&grads);
                        }
                        local
                    }));
                }
                let mut partials = Vec::with_capacity(handles.len());
                for handle in handles {
                    match handle.join() {
                        Ok(partial) => partials.push(partial),
                        Err(_) => {
                            return Err(VoiceError::InvalidConfig("wake training worker panicked"))
                        }
                    }
                }
                Ok(partials)
            })?;
            let mut grad = ConvGrads::zeroed(&weights);
            for partial in &partials {
                grad.add(partial);
            }
            let scale = 1.0 / batch.len() as f32;
            step += 1;
            let bias1 = 1.0 - beta1.powi(step as i32);
            let bias2 = 1.0 - beta2.powi(step as i32);
            let lr_t = learning_rate * bias2.sqrt() / bias1;
            type AdamGroup<'a> = (
                &'a mut Vec<f32>,
                &'a mut Vec<f32>,
                &'a mut Vec<f32>,
                &'a Vec<f32>,
                &'a Vec<f32>,
                f32,
            );
            let groups: [AdamGroup; 5] = [
                (
                    &mut weights.w1,
                    &mut adam.w1,
                    &mut velocity.w1,
                    &grad.w1,
                    &grad.w1,
                    0.0,
                ),
                (
                    &mut weights.b1,
                    &mut adam.b1,
                    &mut velocity.b1,
                    &grad.b1,
                    &grad.b1,
                    0.0,
                ),
                (
                    &mut weights.w2,
                    &mut adam.w2,
                    &mut velocity.w2,
                    &grad.w2,
                    &grad.w2,
                    l2,
                ),
                (
                    &mut weights.b2,
                    &mut adam.b2,
                    &mut velocity.b2,
                    &grad.b2,
                    &grad.b2,
                    0.0,
                ),
                (
                    &mut weights.w3,
                    &mut adam.w3,
                    &mut velocity.w3,
                    &grad.w3,
                    &grad.w3,
                    l2,
                ),
            ];
            for (values, first_moment, second_moment, grads, _, decay) in groups {
                for index in 0..values.len() {
                    let gradient = grads[index] * scale + decay * values[index];
                    first_moment[index] = beta1 * first_moment[index] + (1.0 - beta1) * gradient;
                    second_moment[index] =
                        beta2 * second_moment[index] + (1.0 - beta2) * gradient * gradient;
                    values[index] -=
                        lr_t * first_moment[index] / (second_moment[index].sqrt() + eps);
                }
            }
            let gradient = grad.b3 * scale;
            adam.b3 = beta1 * adam.b3 + (1.0 - beta1) * gradient;
            velocity.b3 = beta2 * velocity.b3 + (1.0 - beta2) * gradient * gradient;
            weights.b3 -= lr_t * adam.b3 / (velocity.b3.sqrt() + eps);
        }
    }

    let model = WakeModel {
        phrase: phrase.trim().to_owned(),
        threshold: config.threshold,
        feature,
        context_frames,
        input_dim: feature.mel_bins * context_frames,
        hidden_dim: channels,
        w1: Vec::new(),
        b1: Vec::new(),
        w2: Vec::new(),
        b2: 0.0,
        conv: Some(weights),
        oww: None,
    };
    model.validate()?;
    let mut correct = 0_usize;
    for (input, target, _) in &examples {
        let mut pattern = Vec::with_capacity(context_frames);
        for chunk in input.chunks(feature.mel_bins) {
            pattern.push(chunk.to_vec());
        }
        let prediction = model.score_context(&pattern).unwrap_or(0.0);
        if (prediction >= model.threshold) == (*target > 0.5) {
            correct += 1;
        }
    }
    let report = WakeTrainingReport {
        positives: positives.len(),
        negatives: negatives.len(),
        positive_windows: positive_count,
        negative_windows: negative_count,
        epochs: config.epochs,
        accuracy: correct as f32 / examples.len() as f32,
    };
    Ok((model, report))
}
