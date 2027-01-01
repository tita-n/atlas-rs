//! Turn detection using the Smart Turn v3.2 ONNX model (Pipecat).
//!
//! Smart Turn takes the last 8 seconds of 16 kHz audio, computes Whisper
//! log-mel features (80 x 800), and predicts whether the speaker finished
//! their turn. A short silence window plus the model probability separates a
//! finished sentence from a thinking pause.

use std::path::Path;
use std::sync::OnceLock;

use ort::environment::Environment;
use ort::session::Session;
use ort::value::Tensor;
use rustfft::num_complex::Complex;
use rustfft::FftPlanner;

use crate::VoiceError;

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct TurnConfig {
    /// Silence after which the model is first asked to evaluate the turn.
    pub base_silence_ms: u64,
    /// Additional wait when Smart Turn still predicts an incomplete turn.
    pub thinking_pause_ms: u64,
    /// Hard maximum speech duration for one turn.
    pub max_turn_ms: u64,
    /// Probability above which Smart Turn reports a completed turn.
    pub model_threshold: f32,
}

impl Default for TurnConfig {
    fn default() -> Self {
        Self {
            base_silence_ms: 700,
            thinking_pause_ms: 1_500,
            max_turn_ms: 30_000,
            model_threshold: 0.5,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TurnDecision {
    Continue,
    Finished,
    MaxReached,
}

const SAMPLE_RATE: usize = 16_000;
const CHUNK_SAMPLES: usize = 8 * SAMPLE_RATE;
const N_FFT: usize = 400;
const HOP: usize = 160;
const N_MELS: usize = 80;
const N_BINS: usize = N_FFT / 2 + 1;
const N_FRAMES: usize = CHUNK_SAMPLES / HOP;

pub(crate) fn ort_environment(runtime: &Path) -> Result<&'static Environment, VoiceError> {
    static ENV: OnceLock<Result<Environment, String>> = OnceLock::new();
    let runtime = runtime.to_path_buf();
    let value = ENV.get_or_init(|| {
        let builder = ort::init_from(runtime)
            .map_err(|error| format!("could not load ONNX Runtime: {error}"))?;
        let pool = ort::environment::GlobalThreadPoolOptions::default()
            .with_intra_threads(1)
            .and_then(|pool| pool.with_spin_control(false))
            .map_err(|error| format!("ONNX Runtime thread pool failed: {error}"))?;
        builder
            .with_name("atlas-voice")
            .with_global_thread_pool(pool)
            .build()
            .map_err(|error| format!("ONNX Runtime environment failed: {error}"))
    });
    match value {
        Ok(environment) => Ok(environment),
        Err(error) => Err(VoiceError::Model(error.clone())),
    }
}

pub struct SmartTurn {
    config: TurnConfig,
    session: Session,
    mel_filters: Vec<f32>,
    window: Vec<f32>,
}

impl SmartTurn {
    pub fn new(config: TurnConfig, model: &Path) -> Result<Self, VoiceError> {
        if config.base_silence_ms == 0
            || config.max_turn_ms == 0
            || config.base_silence_ms >= config.max_turn_ms
            || config.thinking_pause_ms > config.max_turn_ms
            || !(0.0..=1.0).contains(&config.model_threshold)
            || !config.model_threshold.is_finite()
        {
            return Err(VoiceError::InvalidConfig(
                "turn timing must have positive, ordered values",
            ));
        }
        let runtime = model
            .parent()
            .map(|parent| parent.join("onnxruntime").join("libonnxruntime.so"))
            .ok_or_else(|| {
                VoiceError::Model("Smart Turn model has no parent directory".to_owned())
            })?;
        let environment = ort_environment(&runtime)?;
        let session = Session::builder(environment)
            .and_then(|mut builder| builder.commit_from_file(model))
            .map_err(|error| {
                VoiceError::Model(format!("could not load Smart Turn model: {error}"))
            })?;
        let window = (0..N_FFT)
            .map(|index| {
                0.5 - 0.5 * (2.0 * std::f32::consts::PI * index as f32 / N_FFT as f32).cos()
            })
            .collect();
        Ok(Self {
            config,
            session,
            mel_filters: slaney_mel_filters(),
            window,
        })
    }

    pub fn config(&self) -> TurnConfig {
        self.config
    }

    pub fn model_threshold(&self) -> f32 {
        self.config.model_threshold
    }

    /// Returns the Smart Turn completion probability in 0..=1.
    /// Only the last 8 seconds are used; shorter audio is padded at the start.
    pub fn completion_probability(&mut self, audio: &[f32]) -> Result<f32, VoiceError> {
        let features = self.features(audio);
        if std::env::var_os("ATLAS_SMART_TURN_DEBUG").is_some() {
            let min = features.iter().cloned().fold(f32::INFINITY, f32::min);
            let max = features.iter().cloned().fold(f32::NEG_INFINITY, f32::max);
            let mean = features.iter().sum::<f32>() / features.len() as f32;
            eprintln!(
                "smart-turn features len {} min {min} max {max} mean {mean}",
                features.len()
            );
            eprintln!(
                "smart-turn outputs would be keys {:?}",
                self.session
                    .outputs()
                    .iter()
                    .map(|o| o.name())
                    .collect::<Vec<_>>()
            );
            eprintln!(
                "smart-turn inputs {:?}",
                self.session
                    .inputs()
                    .iter()
                    .map(|o| o.name())
                    .collect::<Vec<_>>()
            );
        }
        let tensor = Tensor::from_array((vec![1_i64, N_MELS as i64, N_FRAMES as i64], features))
            .map_err(|error| VoiceError::Model(format!("Smart Turn input failed: {error}")))?;
        let outputs = self
            .session
            .run(ort::inputs![tensor])
            .map_err(|error| VoiceError::Model(format!("Smart Turn inference failed: {error}")))?;
        if std::env::var_os("ATLAS_SMART_TURN_DEBUG").is_some() {
            eprintln!(
                "smart-turn output keys {:?}",
                outputs.keys().collect::<Vec<_>>()
            );
        }
        let output = &outputs[0_usize];
        let (shape, data) = output
            .try_extract_tensor::<f32>()
            .map_err(|error| VoiceError::Model(format!("Smart Turn output failed: {error}")))?;
        if std::env::var_os("ATLAS_SMART_TURN_DEBUG").is_some() {
            eprintln!("smart-turn output shape {:?} data {:?}", shape, data);
        }
        let probability = data.first().copied().unwrap_or(0.0);
        if !probability.is_finite() {
            return Err(VoiceError::Model(
                "Smart Turn returned a non-finite probability".to_owned(),
            ));
        }
        Ok(probability.clamp(0.0, 1.0))
    }

    /// Decide whether the turn is complete. `audio` is the speech so far.
    pub fn evaluate(
        &mut self,
        speech_ms: u64,
        silence_ms: u64,
        audio: &[f32],
    ) -> Result<TurnDecision, VoiceError> {
        if speech_ms >= self.config.max_turn_ms {
            return Ok(TurnDecision::MaxReached);
        }
        if silence_ms < self.config.base_silence_ms {
            return Ok(TurnDecision::Continue);
        }
        let probability = self.completion_probability(audio)?;
        if probability >= self.config.model_threshold {
            return Ok(TurnDecision::Finished);
        }
        if silence_ms >= self.config.thinking_pause_ms {
            return Ok(TurnDecision::Finished);
        }
        Ok(TurnDecision::Continue)
    }

    fn features(&self, audio: &[f32]) -> Vec<f32> {
        let mut samples = vec![0.0_f32; CHUNK_SAMPLES];
        if audio.len() >= CHUNK_SAMPLES {
            samples.copy_from_slice(&audio[audio.len() - CHUNK_SAMPLES..]);
        } else {
            samples[CHUNK_SAMPLES - audio.len()..].copy_from_slice(audio);
        }
        // WhisperFeatureExtractor(do_normalize=True) normalizes the raw
        // waveform before computing log-mel features.
        let mean = samples.iter().sum::<f32>() / CHUNK_SAMPLES as f32;
        let variance = samples
            .iter()
            .map(|value| {
                let delta = value - mean;
                delta * delta
            })
            .sum::<f32>()
            / CHUNK_SAMPLES as f32;
        let scale = (variance + 1e-7_f32).sqrt();
        for sample in &mut samples {
            *sample = (*sample - mean) / scale;
        }

        // Reflect-pad by N_FFT / 2 like scipy/numpy stft center=True.
        let pad = N_FFT / 2;
        let mut padded = vec![0.0_f32; samples.len() + 2 * pad];
        padded[pad..pad + samples.len()].copy_from_slice(&samples);
        for index in 0..pad {
            padded[pad - 1 - index] = samples[index + 1];
            padded[pad + samples.len() + index] = samples[samples.len() - 2 - index];
        }

        let mut planner = FftPlanner::<f32>::new();
        let fft = planner.plan_fft_forward(N_FFT);
        let frames = 1 + (padded.len() - N_FFT) / HOP;
        let mut log_mel = vec![vec![0.0_f32; N_FRAMES]; N_MELS];
        let mut buffer = vec![Complex::new(0.0_f32, 0.0_f32); N_FFT];
        let mut power = vec![0.0_f32; N_BINS];
        for (frame_index, mel_column) in log_mel.iter_mut().enumerate().take(frames.min(N_FRAMES)) {
            let start = frame_index * HOP;
            for index in 0..N_FFT {
                buffer[index] = Complex::new(padded[start + index] * self.window[index], 0.0);
            }
            fft.process(&mut buffer);
            for (bin, value) in buffer.iter().take(N_BINS).enumerate() {
                power[bin] = value.re * value.re + value.im * value.im;
            }
            for mel in 0..N_MELS {
                let row = &self.mel_filters[mel * N_BINS..(mel + 1) * N_BINS];
                let energy = row
                    .iter()
                    .zip(&power)
                    .map(|(weight, value)| weight * value)
                    .sum::<f32>()
                    .max(1e-10);
                mel_column[frame_index] = energy.log10();
            }
        }
        let mut max_value = f32::MIN;
        for mel in &log_mel {
            for value in mel {
                max_value = max_value.max(*value);
            }
        }
        let floor = max_value - 8.0;
        let mut features = Vec::with_capacity(N_MELS * N_FRAMES);
        for mel in &log_mel {
            for value in mel {
                features.push((value.max(floor) + 4.0) / 4.0);
            }
        }
        features
    }
}

fn slaney_mel_filters() -> Vec<f32> {
    let hertz_to_mel = |hertz: f32| -> f32 {
        if hertz >= 1_000.0 {
            15.0 + (hertz / 1_000.0).ln() * 27.0 / 6.4_f32.ln()
        } else {
            3.0 * hertz / 200.0
        }
    };
    let mel_to_hertz = |mel: f32| -> f32 {
        if mel >= 15.0 {
            1_000.0 * ((mel - 15.0) * 6.4_f32.ln() / 27.0).exp()
        } else {
            mel * 200.0 / 3.0
        }
    };
    let mel_min = hertz_to_mel(0.0);
    let mel_max = hertz_to_mel(8_000.0);
    let mut filter_freqs = Vec::with_capacity(N_MELS + 2);
    for index in 0..N_MELS + 2 {
        let fraction = index as f32 / (N_MELS + 1) as f32;
        filter_freqs.push(mel_to_hertz(mel_min + (mel_max - mel_min) * fraction));
    }
    let fft_freqs: Vec<f32> = (0..N_BINS)
        .map(|index| index as f32 * 8_000.0 / (N_BINS - 1) as f32)
        .collect();
    let mut filters = vec![0.0_f32; N_MELS * N_BINS];
    for mel in 0..N_MELS {
        let lower = filter_freqs[mel];
        let center = filter_freqs[mel + 1];
        let upper = filter_freqs[mel + 2];
        let enorm = 2.0 / (upper - lower);
        for bin in 0..N_BINS {
            let frequency = fft_freqs[bin];
            let down = (frequency - lower) / (center - lower);
            let up = (upper - frequency) / (upper - center);
            let weight = down.min(up).max(0.0) * enorm;
            filters[mel * N_BINS + bin] = weight;
        }
    }
    filters
}
