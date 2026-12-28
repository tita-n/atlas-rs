//! Log-mel audio features shared by the wake model, speaker check, and local
//! template recognizer. This follows the openWakeWord front-end shape: a 16 kHz
//! waveform becomes short overlapping log-mel frames.

use serde::{Deserialize, Serialize};

use crate::VoiceError;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeatureConfig {
    pub sample_rate: u32,
    pub fft_size: usize,
    pub frame_size: usize,
    pub hop_size: usize,
    pub mel_bins: usize,
    pub f_min: u32,
    pub f_max: u32,
}

impl Default for FeatureConfig {
    fn default() -> Self {
        Self {
            sample_rate: 16_000,
            fft_size: 512,
            frame_size: 400,
            hop_size: 160,
            mel_bins: 16,
            f_min: 80,
            f_max: 7_600,
        }
    }
}

#[derive(Debug, Clone)]
pub struct LogMel {
    config: FeatureConfig,
    filters: Vec<Vec<f32>>,
    centers: Vec<f32>,
    window: Vec<f32>,
}

impl LogMel {
    pub fn new(config: FeatureConfig) -> Result<Self, VoiceError> {
        if config.sample_rate != 16_000 {
            return Err(VoiceError::InvalidAudio(
                "log-mel front-end requires 16 kHz",
            ));
        }
        if !config.fft_size.is_power_of_two() {
            return Err(VoiceError::InvalidAudio("FFT size must be a power of two"));
        }
        if config.frame_size == 0
            || config.frame_size > config.fft_size
            || config.hop_size == 0
            || config.hop_size > config.frame_size
        {
            return Err(VoiceError::InvalidAudio("invalid frame or hop size"));
        }
        if !(2..=64).contains(&config.mel_bins) {
            return Err(VoiceError::InvalidAudio("mel bin count is out of range"));
        }
        if config.f_min >= config.f_max || config.f_max as usize >= config.sample_rate as usize / 2
        {
            return Err(VoiceError::InvalidAudio("invalid mel frequency range"));
        }
        let mut filters = Vec::with_capacity(config.mel_bins);
        let mut centers = Vec::with_capacity(config.mel_bins);
        let f_min_mel = hertz_to_mel(config.f_min as f32);
        let f_max_mel = hertz_to_mel(config.f_max as f32);
        let bin_count = config.fft_size / 2 + 1;
        let bin_hz = config.sample_rate as f32 / config.fft_size as f32;
        for mel_index in 0..config.mel_bins {
            let left =
                f_min_mel + (f_max_mel - f_min_mel) * mel_index as f32 / config.mel_bins as f32;
            let center = f_min_mel
                + (f_max_mel - f_min_mel) * (mel_index as f32 + 1.0) / config.mel_bins as f32;
            let right = f_min_mel
                + (f_max_mel - f_min_mel) * (mel_index as f32 + 2.0) / config.mel_bins as f32;
            let left_hz = mel_to_hertz(left);
            let center_hz = mel_to_hertz(center);
            let right_hz = mel_to_hertz(right);
            centers.push(center_hz);
            let mut weights = vec![0.0_f32; bin_count];
            for (bin, weight) in weights.iter_mut().enumerate() {
                let frequency = bin as f32 * bin_hz;
                *weight = if frequency >= left_hz && frequency <= center_hz {
                    (frequency - left_hz) / (center_hz - left_hz).max(1e-6)
                } else if frequency > center_hz && frequency <= right_hz {
                    (right_hz - frequency) / (right_hz - center_hz).max(1e-6)
                } else {
                    0.0
                };
            }
            filters.push(weights);
        }
        let window = (0..config.frame_size)
            .map(|index| {
                let phase = 2.0 * std::f32::consts::PI * index as f32
                    / (config.frame_size as f32 - 1.0).max(1.0);
                0.5 - 0.5 * phase.cos()
            })
            .collect();
        Ok(Self {
            config,
            filters,
            centers,
            window,
        })
    }

    pub fn config(&self) -> FeatureConfig {
        self.config
    }

    /// Energy-weighted spectral centroid in Hz for a raw log-mel frame.
    pub fn centroid(&self, frame: &[f32]) -> f32 {
        let mut total = 0.0_f32;
        let mut weighted = 0.0_f32;
        for (value, center) in frame.iter().zip(&self.centers) {
            let energy = value.exp().min(1e12);
            total += energy;
            weighted += energy * center;
        }
        if total <= 1e-12 {
            0.0
        } else {
            weighted / total
        }
    }

    /// Computes raw log-mel frames from a complete 16 kHz buffer.
    pub fn frames(&self, samples: &[f32]) -> Vec<Vec<f32>> {
        let mut stream = LogMelStream::new(self.clone());
        stream.push(samples)
    }

    fn frame(&self, frame: &[f32]) -> Vec<f32> {
        let mut re = vec![0.0_f32; self.config.fft_size];
        let mut im = vec![0.0_f32; self.config.fft_size];
        for index in 0..self.config.frame_size.min(frame.len()) {
            re[index] = frame[index] * self.window[index];
        }
        fft_in_place(&mut re, &mut im);
        let mut values = Vec::with_capacity(self.config.mel_bins);
        for filter in &self.filters {
            let mut energy = 0.0_f32;
            for (bin, weight) in filter.iter().enumerate() {
                if *weight > 0.0 {
                    energy += (re[bin] * re[bin] + im[bin] * im[bin]) * weight;
                }
            }
            values.push((energy / self.config.fft_size as f32 + 1e-8).ln());
        }
        values
    }
}

#[derive(Debug, Clone)]
pub struct LogMelStream {
    front: LogMel,
    pending: Vec<f32>,
}

impl LogMelStream {
    pub fn new(front: LogMel) -> Self {
        Self {
            front,
            pending: Vec::new(),
        }
    }

    pub fn push(&mut self, samples: &[f32]) -> Vec<Vec<f32>> {
        self.pending.extend_from_slice(samples);
        let mut frames = Vec::new();
        let frame_size = self.front.config.frame_size;
        let hop = self.front.config.hop_size;
        while self.pending.len() >= frame_size {
            let frame = self.pending[..frame_size].to_vec();
            frames.push(self.front.frame(&frame));
            self.pending.drain(..hop);
        }
        frames
    }
}

/// Zero-mean, unit-variance normalization for one log-mel frame.
pub fn normalize_frame(frame: &[f32]) -> Vec<f32> {
    if frame.is_empty() {
        return Vec::new();
    }
    let mean = frame.iter().sum::<f32>() / frame.len() as f32;
    let variance = frame
        .iter()
        .map(|value| {
            let delta = value - mean;
            delta * delta
        })
        .sum::<f32>()
        / frame.len() as f32;
    let scale = (variance + 1e-4).sqrt();
    frame.iter().map(|value| (value - mean) / scale).collect()
}

/// Centers each frame around its own mean but keeps the relative spectral
/// shape. Used for speaker embeddings, where spectral shape carries identity.
pub fn center_frame(frame: &[f32]) -> Vec<f32> {
    if frame.is_empty() {
        return Vec::new();
    }
    let mean = frame.iter().sum::<f32>() / frame.len() as f32;
    frame.iter().map(|value| value - mean).collect()
}

pub fn l2_normalize(values: &mut [f32]) {
    let norm = values.iter().map(|value| value * value).sum::<f32>().sqrt();
    if norm > 1e-8 {
        for value in values {
            *value /= norm;
        }
    }
}

pub fn cosine_similarity(a: &[f32], b: &[f32]) -> f32 {
    if a.len() != b.len() || a.is_empty() {
        return 0.0;
    }
    let mut dot = 0.0_f32;
    let mut norm_a = 0.0_f32;
    let mut norm_b = 0.0_f32;
    for (left, right) in a.iter().zip(b) {
        dot += left * right;
        norm_a += left * left;
        norm_b += right * right;
    }
    if norm_a <= 1e-8 || norm_b <= 1e-8 {
        return 0.0;
    }
    dot / (norm_a * norm_b).sqrt()
}

fn hertz_to_mel(hz: f32) -> f32 {
    2595.0 * (1.0 + hz / 700.0).log10()
}

fn mel_to_hertz(mel: f32) -> f32 {
    700.0 * (10.0_f32.powf(mel / 2595.0) - 1.0)
}

fn fft_in_place(re: &mut [f32], im: &mut [f32]) {
    let n = re.len();
    debug_assert_eq!(n, im.len());
    let mut j = 0_usize;
    for i in 1..n {
        let mut bit = n >> 1;
        while j & bit != 0 {
            j ^= bit;
            bit >>= 1;
        }
        j ^= bit;
        if i < j {
            re.swap(i, j);
            im.swap(i, j);
        }
    }
    let mut length = 2_usize;
    while length <= n {
        let angle = -2.0 * std::f32::consts::PI / length as f32;
        let wlen_re = angle.cos();
        let wlen_im = angle.sin();
        for start in (0..n).step_by(length) {
            let mut w_re = 1.0_f32;
            let mut w_im = 0.0_f32;
            for offset in 0..length / 2 {
                let u_re = re[start + offset];
                let u_im = im[start + offset];
                let v_re =
                    re[start + offset + length / 2] * w_re - im[start + offset + length / 2] * w_im;
                let v_im =
                    re[start + offset + length / 2] * w_im + im[start + offset + length / 2] * w_re;
                re[start + offset] = u_re + v_re;
                im[start + offset] = u_im + v_im;
                re[start + offset + length / 2] = u_re - v_re;
                im[start + offset + length / 2] = u_im - v_im;
                let next_w_re = w_re * wlen_re - w_im * wlen_im;
                let next_w_im = w_re * wlen_im + w_im * wlen_re;
                w_re = next_w_re;
                w_im = next_w_im;
            }
        }
        length <<= 1;
    }
}
