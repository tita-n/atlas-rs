//! openWakeWord-style feature extractor and small classifier.
//!
//! The backbone is Google's pre-trained speech_embedding model (Apache-2.0)
//! plus openWakeWord's melspectrogram model (Apache-2.0). A small linear
//! classifier is trained on top of the frozen embeddings.

use std::collections::VecDeque;
use std::path::Path;

use ort::session::Session;
use ort::value::Tensor;
use serde::{Deserialize, Serialize};

use crate::audio::AudioBuffer;
use crate::models::VoiceModelPaths;
use crate::turn::ort_environment;
use crate::{VoiceError, WakeEvent};

const SAMPLE_RATE: usize = 16_000;
const BLOCK_SAMPLES: usize = 1_280; // 80 ms
const MEL_CONTEXT: usize = BLOCK_SAMPLES + 480;
const MEL_BINS: usize = 32;
const EMB_WINDOW: usize = 76;
const EMB_STEP: usize = 8;
pub const EMB_DIM: usize = 96;
pub const DEFAULT_HISTORY: usize = 16;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct OwwClassifier {
    pub history: usize,
    pub hidden: usize,
    /// Hidden layer, row-major: hidden x (history * 96).
    pub w1: Vec<f32>,
    pub b1: Vec<f32>,
    /// Output layer: hidden weights and bias.
    pub w2: Vec<f32>,
    pub bias: f32,
    /// Optional second small classifier; scores are averaged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alt: Option<Box<OwwClassifier>>,
}

impl OwwClassifier {
    pub fn score(&self, history: &[Vec<f32>]) -> f32 {
        match &self.alt {
            Some(alt) => (self.score_single(history) + alt.score(history)) * 0.5,
            None => self.score_single(history),
        }
    }

    fn score_single(&self, history: &[Vec<f32>]) -> f32 {
        let input_dim = self.history * EMB_DIM;
        let mut features = vec![0.0_f32; input_dim];
        let start = history.len().saturating_sub(self.history);
        let pad = self.history - (history.len() - start);
        for (offset, vector) in history[start..].iter().enumerate() {
            let base = (pad + offset) * EMB_DIM;
            let take = vector.len().min(EMB_DIM);
            let norm = vector[..take]
                .iter()
                .map(|value| value * value)
                .sum::<f32>()
                .sqrt()
                .max(1e-6);
            for (out, value) in features[base..base + take].iter_mut().zip(&vector[..take]) {
                *out = value / norm;
            }
        }
        let mut logit = self.bias;
        for unit in 0..self.hidden {
            let row = &self.w1[unit * input_dim..(unit + 1) * input_dim];
            let mut sum = self.b1[unit];
            for (weight, value) in row.iter().zip(&features) {
                sum += weight * value;
            }
            if sum > 0.0 {
                logit += self.w2[unit] * sum;
            }
        }
        1.0 / (1.0 + (-logit).exp())
    }

    pub fn validate(&self) -> Result<(), VoiceError> {
        if self.history == 0 || self.history > 64 {
            return Err(VoiceError::InvalidWakeModel(
                "OWW history must be between 1 and 64".to_owned(),
            ));
        }
        if self.hidden == 0 || self.hidden > 128 {
            return Err(VoiceError::InvalidWakeModel(
                "OWW hidden size must be between 1 and 128".to_owned(),
            ));
        }
        let input_dim = self.history * EMB_DIM;
        if self.w1.len() != self.hidden * input_dim
            || self.b1.len() != self.hidden
            || self.w2.len() != self.hidden
        {
            return Err(VoiceError::InvalidWakeModel(
                "OWW classifier weight dimensions do not match".to_owned(),
            ));
        }
        if !self.bias.is_finite()
            || self
                .w1
                .iter()
                .chain(&self.b1)
                .chain(&self.w2)
                .any(|value| !value.is_finite())
        {
            return Err(VoiceError::InvalidWakeModel(
                "OWW classifier contains a non-finite value".to_owned(),
            ));
        }
        if let Some(alt) = &self.alt {
            alt.validate()?;
        }
        Ok(())
    }
}

pub struct OwwBackbone {
    mel: Session,
    embedding: Session,
    pub silence_mel: Vec<f32>,
    pub silence_embedding: Vec<f32>,
}

impl OwwBackbone {
    pub fn from_models(models: &VoiceModelPaths) -> Result<Self, VoiceError> {
        let mel_path = models.oww_melspectrogram()?;
        let emb_path = models.oww_embedding()?;
        let runtime = models.onnxruntime()?;
        Self::from_paths(&mel_path, &emb_path, &runtime)
    }

    pub fn from_paths(
        mel_path: &Path,
        embedding_path: &Path,
        runtime_path: &Path,
    ) -> Result<Self, VoiceError> {
        let environment = ort_environment(runtime_path)?;
        let mut mel = Session::builder(environment)
            .and_then(|mut builder| builder.commit_from_file(mel_path))
            .map_err(|error| VoiceError::Model(format!("could not load OWW mel model: {error}")))?;
        let mut embedding = Session::builder(environment)
            .and_then(|mut builder| builder.commit_from_file(embedding_path))
            .map_err(|error| {
                VoiceError::Model(format!("could not load OWW embedding model: {error}"))
            })?;
        // Prime silence frames from an all-zero mel context.
        let zero_pcm = vec![0.0_f32; MEL_CONTEXT];
        let mel_frames = run_mel(&mut mel, &zero_pcm)?;
        if mel_frames.is_empty() {
            return Err(VoiceError::Model(
                "OWW mel model returned no frames".to_owned(),
            ));
        }
        let silence_mel = mel_frames[0].clone();
        let mut silence_window = Vec::with_capacity(EMB_WINDOW * MEL_BINS);
        for _ in 0..EMB_WINDOW {
            silence_window.extend_from_slice(&silence_mel);
        }
        let batch = run_embeddings(&mut embedding, &[silence_window])?;
        let silence_embedding = batch
            .into_iter()
            .next()
            .ok_or_else(|| VoiceError::Model("OWW embedding model returned no rows".to_owned()))?;
        Ok(Self {
            mel,
            embedding,
            silence_mel: silence_mel.to_vec(),
            silence_embedding,
        })
    }

    /// Streaming embeddings for one 80 ms block. Returns one 96-dim embedding.
    pub fn stream_embedding(
        &mut self,
        raw_context: &[f32],
        mel_buffer: &mut VecDeque<Vec<f32>>,
    ) -> Result<Option<Vec<f32>>, VoiceError> {
        if raw_context.len() < MEL_CONTEXT {
            return Err(VoiceError::Model("OWW mel context is too short".to_owned()));
        }
        let frames = run_mel(
            &mut self.mel,
            &raw_context[raw_context.len() - MEL_CONTEXT..],
        )?;
        for frame in frames {
            mel_buffer.push_back(frame);
            while mel_buffer.len() > EMB_WINDOW {
                mel_buffer.pop_front();
            }
        }
        if mel_buffer.len() < EMB_WINDOW {
            return Ok(None);
        }
        let mut window = Vec::with_capacity(EMB_WINDOW * MEL_BINS);
        for frame in mel_buffer.iter() {
            window.extend_from_slice(frame);
        }
        let mut rows = run_embeddings(&mut self.embedding, &[window])?;
        Ok(rows.pop())
    }

    /// Embedding for the latest full 76-frame window, matching the offline framing.
    pub fn latest_embedding(&mut self, raw: &[f32]) -> Result<Option<Vec<f32>>, VoiceError> {
        if raw.len() < MEL_CONTEXT {
            return Ok(None);
        }
        let frames = run_mel(&mut self.mel, raw)?;
        let limit = (EMB_WINDOW - 1) + frames.len();
        if limit < EMB_WINDOW {
            return Ok(None);
        }
        let start = ((limit - EMB_WINDOW) / EMB_STEP) * EMB_STEP;
        let mut window = Vec::with_capacity(EMB_WINDOW * MEL_BINS);
        for index in start..start + EMB_WINDOW {
            let frame = if index < EMB_WINDOW - 1 {
                &self.silence_mel
            } else {
                &frames[index - (EMB_WINDOW - 1)]
            };
            window.extend_from_slice(frame);
        }
        let mut rows = run_embeddings(&mut self.embedding, &[window])?;
        Ok(rows.pop())
    }

    /// Embeddings for a full clip, matching the streaming framing.
    pub fn clip_embeddings(&mut self, audio: &AudioBuffer) -> Result<Vec<Vec<f32>>, VoiceError> {
        self.clip_embeddings_inner(audio, true)
    }

    /// Embeddings for the audio seen so far, without future silence padding.
    pub fn clip_embeddings_live(
        &mut self,
        audio: &AudioBuffer,
    ) -> Result<Vec<Vec<f32>>, VoiceError> {
        self.clip_embeddings_inner(audio, false)
    }

    fn clip_embeddings_inner(
        &mut self,
        audio: &AudioBuffer,
        pad_trailing: bool,
    ) -> Result<Vec<Vec<f32>>, VoiceError> {
        if audio.sample_rate != SAMPLE_RATE as u32 {
            return Err(VoiceError::Model("OWW audio must be 16 kHz".to_owned()));
        }
        let mut pcm: Vec<f32> = audio.samples.iter().map(|s| s.clamp(-1.0, 1.0)).collect();
        if pad_trailing {
            // Trailing silence lets a phrase near the end finish its window.
            pcm.resize(pcm.len() + MEL_CONTEXT, 0.0);
        }
        if pcm.len() < MEL_CONTEXT {
            pcm.resize(MEL_CONTEXT, 0.0);
        }
        let frames = run_mel(&mut self.mel, &pcm)?;
        // Prepending 75 silence frames matches the streaming initial buffer.
        let mut mel_frames: Vec<Vec<f32>> = Vec::with_capacity(frames.len() + EMB_WINDOW);
        for _ in 0..(EMB_WINDOW - 1) {
            mel_frames.push(self.silence_mel.clone());
        }
        mel_frames.extend(frames);
        if mel_frames.len() < EMB_WINDOW {
            return Ok(Vec::new());
        }
        let mut windows = Vec::new();
        let mut start = 0_usize;
        while start + EMB_WINDOW <= mel_frames.len() {
            let mut flat = Vec::with_capacity(EMB_WINDOW * MEL_BINS);
            for frame in &mel_frames[start..start + EMB_WINDOW] {
                flat.extend_from_slice(frame);
            }
            windows.push(flat);
            start += EMB_STEP;
        }
        let mut embeddings = Vec::with_capacity(windows.len());
        for chunk in windows.chunks(256) {
            embeddings.extend(run_embeddings(&mut self.embedding, chunk)?);
        }
        Ok(embeddings)
    }
}

fn run_mel(session: &mut Session, pcm: &[f32]) -> Result<Vec<Vec<f32>>, VoiceError> {
    let scaled: Vec<f32> = pcm.iter().map(|value| (value * 32767.0).round()).collect();
    let tensor = Tensor::from_array((vec![1_i64, scaled.len() as i64], scaled))
        .map_err(|error| VoiceError::Model(format!("OWW mel input failed: {error}")))?;
    let outputs = session
        .run(ort::inputs![tensor])
        .map_err(|error| VoiceError::Model(format!("OWW mel inference failed: {error}")))?;
    let (shape, data) = outputs[0_usize]
        .try_extract_tensor::<f32>()
        .map_err(|error| VoiceError::Model(format!("OWW mel output failed: {error}")))?;
    let dims: Vec<usize> = shape.iter().map(|d| *d as usize).collect();
    if std::env::var_os("ATLAS_OWW_DEBUG").is_some() {
        eprintln!(
            "OWW mel input={} output_shape={:?} len={}",
            pcm.len(),
            dims,
            data.len()
        );
    }
    let frames = if dims.len() >= 2 {
        dims[dims.len() - 2]
    } else {
        return Err(VoiceError::Model(
            "OWW mel output shape is invalid".to_owned(),
        ));
    };
    if data.len() < frames * MEL_BINS {
        return Err(VoiceError::Model("OWW mel output is too short".to_owned()));
    }
    // openWakeWord transforms the mel spectrogram with x / 10 + 2.
    let mut out = Vec::with_capacity(frames);
    for frame in 0..frames {
        let values = &data[frame * MEL_BINS..(frame + 1) * MEL_BINS];
        out.push(values.iter().map(|value| value / 10.0 + 2.0).collect());
    }
    Ok(out)
}

fn run_embeddings(
    session: &mut Session,
    windows: &[Vec<f32>],
) -> Result<Vec<Vec<f32>>, VoiceError> {
    let mut input = Vec::with_capacity(windows.len() * EMB_WINDOW * MEL_BINS);
    for window in windows {
        input.extend_from_slice(window);
    }
    let tensor = Tensor::from_array((
        vec![
            windows.len() as i64,
            EMB_WINDOW as i64,
            MEL_BINS as i64,
            1_i64,
        ],
        input,
    ))
    .map_err(|error| VoiceError::Model(format!("OWW embedding input failed: {error}")))?;
    let outputs = session
        .run(ort::inputs![tensor])
        .map_err(|error| VoiceError::Model(format!("OWW embedding inference failed: {error}")))?;
    let (shape, data) = outputs[0_usize]
        .try_extract_tensor::<f32>()
        .map_err(|error| VoiceError::Model(format!("OWW embedding output failed: {error}")))?;
    if std::env::var_os("ATLAS_OWW_DEBUG").is_some() {
        let dims: Vec<usize> = shape.iter().map(|d| *d as usize).collect();
        eprintln!(
            "OWW emb batch={} output_shape={:?} len={}",
            windows.len(),
            dims,
            data.len()
        );
    }
    if data.len() < windows.len() * EMB_DIM {
        return Err(VoiceError::Model(
            "OWW embedding output is too short".to_owned(),
        ));
    }
    let mut rows = Vec::with_capacity(windows.len());
    for index in 0..windows.len() {
        rows.push(data[index * EMB_DIM..(index + 1) * EMB_DIM].to_vec());
    }
    Ok(rows)
}

pub struct OwwRuntime {
    backbone: OwwBackbone,
    raw: Vec<f32>,
    pending: Vec<f32>,
    history: VecDeque<Vec<f32>>,
    hits: usize,
    cooldown_until_ms: u64,
    last_score: f32,
}

impl OwwRuntime {
    pub fn new(backbone: OwwBackbone, history_len: usize) -> Self {
        let mut history = VecDeque::with_capacity(history_len);
        for _ in 0..history_len {
            history.push_back(backbone.silence_embedding.clone());
        }
        Self {
            raw: Vec::new(),
            pending: Vec::new(),
            history,
            backbone,
            hits: 0,
            cooldown_until_ms: 0,
            last_score: 0.0,
        }
    }

    pub fn last_score(&self) -> f32 {
        self.last_score
    }

    pub fn reset(&mut self) {
        self.raw.clear();
        self.pending.clear();
        let len = self.history.len();
        self.history.clear();
        for _ in 0..len {
            self.history
                .push_back(self.backbone.silence_embedding.clone());
        }
        self.hits = 0;
        self.cooldown_until_ms = 0;
        self.last_score = 0.0;
    }

    #[allow(clippy::too_many_arguments)]
    pub fn push(
        &mut self,
        samples: &[f32],
        block_start_ms: u64,
        phrase: &str,
        classifier: &OwwClassifier,
        threshold: f32,
        required_hits: usize,
        cooldown_ms: u64,
    ) -> Vec<WakeEvent> {
        self.pending.extend_from_slice(samples);
        let block_end_ms = block_start_ms + (samples.len() as u64 * 1000) / 16_000;
        let mut events = Vec::new();
        self.last_score = 0.0;
        let max_raw = BLOCK_SAMPLES * 12;
        while self.pending.len() >= BLOCK_SAMPLES {
            let block: Vec<f32> = self.pending.drain(..BLOCK_SAMPLES).collect();
            self.raw.extend_from_slice(&block);
            while self.raw.len() > max_raw {
                self.raw.drain(..BLOCK_SAMPLES * 4);
            }
            match self.backbone.latest_embedding(&self.raw) {
                Ok(Some(embedding)) => {
                    self.history.push_back(embedding);
                    while self.history.len() > classifier.history {
                        self.history.pop_front();
                    }
                    let history: Vec<Vec<f32>> = self.history.iter().cloned().collect();
                    let score = classifier.score(&history);
                    self.last_score = self.last_score.max(score);
                    if score >= threshold {
                        self.hits += 1;
                    } else {
                        self.hits = 0;
                    }
                    if self.hits >= required_hits.max(1) && block_end_ms >= self.cooldown_until_ms {
                        events.push(WakeEvent {
                            phrase: phrase.to_owned(),
                            score,
                            at_ms: block_end_ms,
                        });
                        self.hits = 0;
                        self.cooldown_until_ms = block_end_ms + cooldown_ms;
                    }
                }
                Ok(None) => {}
                Err(error) => {
                    eprintln!("openWakeWord feature error: {error}");
                }
            }
        }
        events
    }
}
