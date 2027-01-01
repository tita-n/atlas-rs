//! Train an openWakeWord-style classifier over frozen speech embeddings.

use std::error::Error;
use std::fs::{self, File};
use std::io::{BufReader, Read};
use std::path::{Path, PathBuf};
use std::time::Instant;

use atlas_voice::{
    AudioBuffer, FeatureConfig, OwwBackbone, OwwClassifier, VoiceModelPaths, WakeModel,
    DEFAULT_OWW_HISTORY, EMB_DIM,
};

#[derive(Clone)]
struct Spec {
    dir: PathBuf,
    prefix: String,
}

#[derive(Clone)]
struct EmbeddingClip {
    embeddings: Vec<Vec<f32>>,
    label: bool,
    is_val: bool,
    duration: f64,
}

struct WindowRef {
    clip: usize,
    end: usize,
}

struct Args {
    phrase: String,
    output: PathBuf,
    pos: Vec<Spec>,
    neg: Vec<Spec>,
    test_pos: Vec<Spec>,
    test_neg: Vec<Spec>,
    pos_caches: Vec<PathBuf>,
    neg_caches: Vec<PathBuf>,
    test_pos_caches: Vec<PathBuf>,
    test_neg_caches: Vec<PathBuf>,
    history: usize,
    epochs: usize,
    threshold: Option<f32>,
}

fn parse_spec(value: &str) -> Result<Spec, String> {
    let (dir, prefix) = value
        .split_once(':')
        .ok_or_else(|| format!("expected DIR:PREFIX, got {value:?}"))?;
    Ok(Spec {
        dir: PathBuf::from(dir),
        prefix: prefix.to_owned(),
    })
}

fn parse_args() -> Result<Args, String> {
    let mut args = Args {
        phrase: "Hey Atlas".to_owned(),
        output: PathBuf::from("oww.wake.json"),
        pos: Vec::new(),
        neg: Vec::new(),
        test_pos: Vec::new(),
        test_neg: Vec::new(),
        pos_caches: Vec::new(),
        neg_caches: Vec::new(),
        test_pos_caches: Vec::new(),
        test_neg_caches: Vec::new(),
        history: DEFAULT_OWW_HISTORY,
        epochs: 24,
        threshold: None,
    };
    let raw: Vec<String> = std::env::args().skip(1).collect();
    let mut index = 0_usize;
    while index < raw.len() {
        let key = &raw[index];
        let next = |index: &mut usize| -> Result<String, String> {
            *index += 1;
            raw.get(*index)
                .cloned()
                .ok_or_else(|| format!("missing value for {key}"))
        };
        match key.as_str() {
            "--phrase" => args.phrase = next(&mut index)?,
            "--output" => args.output = PathBuf::from(next(&mut index)?),
            "--history" => {
                args.history = next(&mut index)?
                    .parse()
                    .map_err(|_| "bad --history".to_owned())?;
            }
            "--epochs" => {
                args.epochs = next(&mut index)?
                    .parse()
                    .map_err(|_| "bad --epochs".to_owned())?;
            }
            "--threshold" => {
                args.threshold = Some(
                    next(&mut index)?
                        .parse()
                        .map_err(|_| "bad --threshold".to_owned())?,
                );
            }
            "--pos" => args.pos.push(parse_spec(&next(&mut index)?)?),
            "--neg" => args.neg.push(parse_spec(&next(&mut index)?)?),
            "--test-pos" => args.test_pos.push(parse_spec(&next(&mut index)?)?),
            "--test-neg" => args.test_neg.push(parse_spec(&next(&mut index)?)?),
            "--pos-cache" => args.pos_caches.push(PathBuf::from(next(&mut index)?)),
            "--neg-cache" => args.neg_caches.push(PathBuf::from(next(&mut index)?)),
            "--test-pos-cache" => args.test_pos_caches.push(PathBuf::from(next(&mut index)?)),
            "--test-neg-cache" => args.test_neg_caches.push(PathBuf::from(next(&mut index)?)),
            other => return Err(format!("unknown argument {other}")),
        }
        index += 1;
    }
    if (args.pos.is_empty() && args.pos_caches.is_empty())
        || (args.neg.is_empty() && args.neg_caches.is_empty())
    {
        return Err("need positive and negative data".to_owned());
    }
    Ok(args)
}

fn collect(dir: &Path, prefix: &str, out: &mut Vec<PathBuf>) -> Result<(), Box<dyn Error>> {
    let mut entries: Vec<_> = fs::read_dir(dir)?.collect::<Result<Vec<_>, _>>()?;
    entries.sort_by_key(|entry| entry.path());
    for entry in entries {
        let path = entry.path();
        if path.is_dir() {
            collect(&path, prefix, out)?;
        } else if path.extension().and_then(|ext| ext.to_str()) == Some("wav") {
            let name = path
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap_or_default();
            if name.starts_with(prefix) {
                out.push(path);
            }
        }
    }
    Ok(())
}

fn collect_all(specs: &[Spec]) -> Result<Vec<PathBuf>, Box<dyn Error>> {
    let mut paths = Vec::new();
    for spec in specs {
        collect(&spec.dir, &spec.prefix, &mut paths)?;
    }
    paths.sort();
    paths.dedup();
    Ok(paths)
}

fn read_cache_file(path: &Path, out: &mut Vec<EmbeddingClip>) -> Result<(), Box<dyn Error>> {
    let file = File::open(path)?;
    let mut reader = BufReader::new(file);
    let mut magic = [0_u8; 8];
    reader.read_exact(&mut magic)?;
    if &magic != b"OWWCACHE" {
        return Err(format!("bad cache magic in {}", path.display()).into());
    }
    let mut u32_bytes = [0_u8; 4];
    reader.read_exact(&mut u32_bytes)?;
    let count = u32::from_le_bytes(u32_bytes) as usize;
    for _ in 0..count {
        let mut meta = [0_u8; 8];
        reader.read_exact(&mut meta)?;
        let label = meta[0] != 0;
        let is_val = meta[1] != 0;
        let duration = f32::from_le_bytes([meta[4], meta[5], meta[6], meta[7]]) as f64;
        reader.read_exact(&mut u32_bytes)?;
        let n_emb = u32::from_le_bytes(u32_bytes) as usize;
        let mut embeddings = Vec::with_capacity(n_emb);
        for _ in 0..n_emb {
            let mut vector = Vec::with_capacity(EMB_DIM);
            for _ in 0..EMB_DIM {
                let mut value = [0_u8; 4];
                reader.read_exact(&mut value)?;
                vector.push(f32::from_le_bytes(value));
            }
            embeddings.push(vector);
        }
        out.push(EmbeddingClip {
            embeddings,
            label,
            is_val,
            duration,
        });
    }
    Ok(())
}

fn load_caches(paths: &[PathBuf]) -> Result<Vec<EmbeddingClip>, Box<dyn Error>> {
    let mut clips = Vec::new();
    for path in paths {
        read_cache_file(path, &mut clips)?;
    }
    Ok(clips)
}

fn load_clips(
    backbone: &mut OwwBackbone,
    specs: &[Spec],
    label: bool,
    validation_every: Option<usize>,
    cap_seconds: Option<f32>,
    name: &str,
) -> Result<Vec<EmbeddingClip>, Box<dyn Error>> {
    let paths = collect_all(specs)?;
    let started = Instant::now();
    let mut clips = Vec::with_capacity(paths.len());
    for (index, path) in paths.iter().enumerate() {
        let mut audio = AudioBuffer::read_wav_file(path)?;
        if let Some(cap) = cap_seconds {
            let limit = (cap * 16_000.0) as usize;
            if audio.samples.len() > limit {
                audio.samples.truncate(limit);
            }
        }
        let duration = audio.samples.len() as f64 / 16_000.0;
        let embeddings = backbone.clip_embeddings(&audio)?;
        if embeddings.is_empty() {
            continue;
        }
        let is_val = validation_every
            .map(|every| every > 0 && index % every == 0)
            .unwrap_or(false);
        clips.push(EmbeddingClip {
            embeddings,
            label,
            is_val,
            duration,
        });
        if (index + 1) % 100 == 0 {
            eprintln!(
                "{name}: {}/{} clips, {:.1}s elapsed",
                index + 1,
                paths.len(),
                started.elapsed().as_secs_f32()
            );
        }
    }
    eprintln!(
        "{name}: loaded {} clips ({:.1} h) in {:.1}s",
        clips.len(),
        clips.iter().map(|c| c.duration).sum::<f64>() / 3600.0,
        started.elapsed().as_secs_f32()
    );
    Ok(clips)
}

fn window_features(
    clip: &EmbeddingClip,
    end: usize,
    history: usize,
    silence: &[f32],
    noise: u64,
) -> Vec<f32> {
    let mut features = vec![0.0_f32; history * EMB_DIM];
    let len = end + 1;
    let start = len.saturating_sub(history);
    let pad = history - (len - start);
    for slot in 0..pad {
        copy_noisy(
            &silence[..EMB_DIM],
            &mut features[slot * EMB_DIM..(slot + 1) * EMB_DIM],
            noise,
        );
    }
    for (offset, index) in (start..len).enumerate() {
        let target = pad + offset;
        copy_noisy(
            &clip.embeddings[index],
            &mut features[target * EMB_DIM..(target + 1) * EMB_DIM],
            noise.wrapping_add(index as u64 * 131),
        );
    }
    features
}

fn copy_noisy(source: &[f32], target: &mut [f32], noise: u64) {
    let mut state = noise.wrapping_mul(0x9E3779B97F4A7C15) | 1;
    let mut sum = 0.0_f32;
    let take = source.len().min(EMB_DIM);
    for index in 0..take {
        let mut value = source[index];
        if noise != 0 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            let unit = (state & 0xFFFF) as f32 / 65535.0;
            value += (unit * 2.0 - 1.0) * 0.02;
        }
        target[index] = value;
        sum += value * value;
    }
    let norm = sum.sqrt().max(1e-6);
    for value in target.iter_mut().take(take) {
        *value /= norm;
    }
}

#[derive(Clone)]
struct Mlp {
    hidden: usize,
    input_dim: usize,
    w1: Vec<f32>,
    b1: Vec<f32>,
    w2: Vec<f32>,
    bias: f32,
}

impl Mlp {
    fn zeros(hidden: usize, input_dim: usize) -> Self {
        Self {
            hidden,
            input_dim,
            w1: vec![0.0; hidden * input_dim],
            b1: vec![0.0; hidden],
            w2: vec![0.0; hidden],
            bias: 0.0,
        }
    }

    fn forward(&self, features: &[f32]) -> (f32, Vec<f32>) {
        let mut activations = vec![0.0_f32; self.hidden];
        let mut logit = self.bias;
        for unit in 0..self.hidden {
            let row = &self.w1[unit * self.input_dim..(unit + 1) * self.input_dim];
            let mut sum = self.b1[unit];
            for (weight, value) in row.iter().zip(features) {
                sum += weight * value;
            }
            let activation = sum.max(0.0);
            activations[unit] = activation;
            logit += self.w2[unit] * activation;
        }
        let score = 1.0 / (1.0 + (-logit).exp());
        (score, activations)
    }

    fn predict(&self, features: &[f32]) -> f32 {
        self.forward(features).0
    }
}

struct Ensemble {
    models: Vec<Mlp>,
}

impl Ensemble {
    fn predict(&self, features: &[f32]) -> f32 {
        if self.models.is_empty() {
            return 0.0;
        }
        let sum: f32 = self
            .models
            .iter()
            .map(|model| model.predict(features))
            .sum();
        sum / self.models.len() as f32
    }
}

fn clip_max_score(model: &Ensemble, clip: &EmbeddingClip, history: usize, silence: &[f32]) -> f32 {
    let mut best = 0.0_f32;
    for end in 0..clip.embeddings.len() {
        let features = window_features(clip, end, history, silence, 0);
        best = best.max(model.predict(&features));
    }
    best
}

struct Sample {
    clip: usize,
    end: usize,
    label: f32,
    weight: f32,
    noise: u64,
}

#[allow(clippy::too_many_arguments)]
fn train(
    clips: &[EmbeddingClip],
    samples: &[Sample],
    history: usize,
    silence: &[f32],
    epochs: usize,
    hidden: usize,
    seed: u64,
    l2: f32,
) -> Mlp {
    let dim = history * EMB_DIM;
    let mut model = Mlp::zeros(hidden, dim);
    let mut state = seed | 1;
    let mut next_random = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    let scale = 1.0 / (dim as f32).sqrt();
    for weight in &mut model.w1 {
        let value = (next_random() % 2_000_001) as f32 / 1_000_000.0 - 1.0;
        *weight = value * scale;
    }
    for weight in &mut model.w2 {
        let value = (next_random() % 2_000_001) as f32 / 1_000_000.0 - 1.0;
        *weight = value * 0.05;
    }
    model.bias = 0.0;

    let mut adam_w1 = vec![0.0_f32; dim * hidden];
    let mut vel_w1 = vec![0.0_f32; dim * hidden];
    let mut adam_b1 = vec![0.0_f32; hidden];
    let mut vel_b1 = vec![0.0_f32; hidden];
    let mut adam_w2 = vec![0.0_f32; hidden];
    let mut vel_w2 = vec![0.0_f32; hidden];
    let mut adam_b = 0.0_f32;
    let mut vel_b = 0.0_f32;
    let lr = 0.003_f32;
    let beta1 = 0.9_f32;
    let beta2 = 0.999_f32;
    let eps = 1e-8_f32;
    let batch_size = 64_usize;
    let mut order: Vec<usize> = (0..samples.len()).collect();
    let mut step = 0_usize;
    for epoch in 0..epochs {
        for index in (1..order.len()).rev() {
            let swap = (next_random() % (index as u64 + 1)) as usize;
            order.swap(index, swap);
        }
        let mut loss = 0.0_f32;
        let mut correct = 0_usize;
        for chunk in order.chunks(batch_size) {
            let mut grad_w1 = vec![0.0_f32; dim * hidden];
            let mut grad_b1 = vec![0.0_f32; hidden];
            let mut grad_w2 = vec![0.0_f32; hidden];
            let mut grad_b = 0.0_f32;
            for &sample_index in chunk {
                let sample = &samples[sample_index];
                let features = window_features(
                    &clips[sample.clip],
                    sample.end,
                    history,
                    silence,
                    sample.noise,
                );
                let (predicted, activations) = model.forward(&features);
                let error = (predicted - sample.label) * sample.weight / chunk.len() as f32;
                loss += -(sample.label * predicted.max(1e-6).ln()
                    + (1.0 - sample.label) * (1.0 - predicted).max(1e-6).ln())
                    * sample.weight;
                if (predicted >= 0.5) == (sample.label >= 0.5) {
                    correct += 1;
                }
                grad_b += error;
                for unit in 0..hidden {
                    let activation = activations[unit];
                    grad_w2[unit] += error * activation;
                    if activation <= 0.0 {
                        continue;
                    }
                    let delta = error * model.w2[unit];
                    grad_b1[unit] += delta;
                    let row = &mut grad_w1[unit * dim..(unit + 1) * dim];
                    for (gradient, feature) in row.iter_mut().zip(&features) {
                        *gradient += delta * feature;
                    }
                }
            }
            step += 1;
            let bias1_corr = 1.0 - beta1.powi(step as i32);
            let bias2_corr = 1.0 - beta2.powi(step as i32);
            let lr_t = lr * bias2_corr.sqrt() / bias1_corr;
            for index in 0..dim * hidden {
                let grad = grad_w1[index] + l2 * model.w1[index];
                adam_w1[index] = beta1 * adam_w1[index] + (1.0 - beta1) * grad;
                vel_w1[index] = beta2 * vel_w1[index] + (1.0 - beta2) * grad * grad;
                model.w1[index] -= lr_t * adam_w1[index] / (vel_w1[index].sqrt() + eps);
            }
            for index in 0..hidden {
                let grad = grad_b1[index] + l2 * model.b1[index];
                adam_b1[index] = beta1 * adam_b1[index] + (1.0 - beta1) * grad;
                vel_b1[index] = beta2 * vel_b1[index] + (1.0 - beta2) * grad * grad;
                model.b1[index] -= lr_t * adam_b1[index] / (vel_b1[index].sqrt() + eps);
                let grad = grad_w2[index] + l2 * model.w2[index];
                adam_w2[index] = beta1 * adam_w2[index] + (1.0 - beta1) * grad;
                vel_w2[index] = beta2 * vel_w2[index] + (1.0 - beta2) * grad * grad;
                model.w2[index] -= lr_t * adam_w2[index] / (vel_w2[index].sqrt() + eps);
            }
            grad_b += l2 * model.bias;
            adam_b = beta1 * adam_b + (1.0 - beta1) * grad_b;
            vel_b = beta2 * vel_b + (1.0 - beta2) * grad_b * grad_b;
            model.bias -= lr_t * adam_b / (vel_b.sqrt() + eps);
        }
        if epoch % 2 == 0 || epoch + 1 == epochs {
            eprintln!(
                "epoch {} loss {:.4} accuracy {:.3}",
                epoch + 1,
                loss / samples.len() as f32,
                correct as f32 / samples.len() as f32
            );
        }
    }
    model
}

fn clip_scores(
    model: &Ensemble,
    clip: &EmbeddingClip,
    history: usize,
    silence: &[f32],
) -> Vec<f32> {
    let mut scores = Vec::with_capacity(clip.embeddings.len());
    for end in 0..clip.embeddings.len() {
        let features = window_features(clip, end, history, silence, 0);
        scores.push(model.predict(&features));
    }
    scores
}

fn evaluate_clips(
    clips: &[EmbeddingClip],
    model: &Ensemble,
    history: usize,
    silence: &[f32],
    threshold: f32,
) -> (usize, usize, f64, usize, f64) {
    let mut pos_total = 0_usize;
    let mut pos_missed = 0_usize;
    let mut neg_hours = 0.0_f64;
    let mut neg_false = 0_usize;
    for clip in clips {
        let scores = clip_scores(model, clip, history, silence);
        let max = scores.iter().copied().fold(0.0_f32, f32::max);
        if clip.label {
            pos_total += 1;
            if max < threshold {
                pos_missed += 1;
            }
        } else {
            neg_hours += clip.duration / 3600.0;
            // Count activations: at least 2 consecutive frames above threshold,
            // with runs closer than 1.6 s merged.
            let mut active_run = 0_usize;
            let mut active_max = 0.0_f32;
            let mut last_activation: Option<usize> = None;
            for (index, score) in scores.iter().enumerate() {
                if *score >= threshold {
                    active_run += 1;
                    active_max = active_max.max(*score);
                    if active_run >= 3 {
                        if last_activation
                            .map(|last| index.saturating_sub(last) > 20)
                            .unwrap_or(true)
                        {
                            neg_false += 1;
                        }
                        last_activation = Some(index);
                    }
                } else {
                    active_run = 0;
                    active_max = 0.0;
                }
            }
        }
    }
    let rate = if neg_hours > 0.0 {
        neg_false as f64 / neg_hours
    } else {
        0.0
    };
    (pos_total, pos_missed, neg_hours, neg_false, rate)
}

fn main() -> Result<(), Box<dyn Error>> {
    let args = parse_args().map_err(|error| -> Box<dyn Error> { error.into() })?;
    let models = VoiceModelPaths::resolve();
    let mut backbone = OwwBackbone::from_models(&models)?;
    let silence = backbone.silence_embedding.clone();
    let history = args.history;

    let train_pos = if args.pos_caches.is_empty() {
        load_clips(
            &mut backbone,
            &args.pos,
            true,
            Some(5),
            Some(4.0),
            "train_pos",
        )?
    } else {
        load_caches(&args.pos_caches)?
    };
    let train_neg = if args.neg_caches.is_empty() {
        load_clips(
            &mut backbone,
            &args.neg,
            false,
            Some(5),
            Some(4.0),
            "train_neg",
        )?
    } else {
        load_caches(&args.neg_caches)?
    };
    let mut clips = Vec::new();
    clips.extend(train_pos.iter().map(clone_clip));
    let _neg_offset = clips.len();
    clips.extend(train_neg.iter().map(clone_clip));

    let mut train_samples = Vec::new();
    let mut val_pos = Vec::new();
    let mut val_neg = Vec::new();
    let mut tune_neg_windows = Vec::new();
    for (clip_index, clip) in clips.iter().enumerate() {
        if clip.is_val {
            if clip.label {
                val_pos.push(clip_index);
            } else {
                val_neg.push(clip_index);
            }
            continue;
        }
        for end in 0..clip.embeddings.len() {
            if clip.label && end + 8 < clip.embeddings.len() {
                continue;
            }
            if !clip.label {
                let stride = (clip.embeddings.len() / 20).max(1);
                if end % stride != 0 {
                    continue;
                }
            }
            if clip.label {
                for copy in 0..1_u64 {
                    train_samples.push(Sample {
                        clip: clip_index,
                        end,
                        label: 1.0,
                        weight: 1.0,
                        noise: if copy == 0 {
                            0
                        } else {
                            copy.wrapping_mul(0x9E3779B9)
                                .wrapping_add(end as u64 * 7919 + clip_index as u64 + 1)
                        },
                    });
                }
            } else {
                train_samples.push(Sample {
                    clip: clip_index,
                    end,
                    label: 0.0,
                    weight: 1.0,
                    noise: 0,
                });
            }
            if !clip.label {
                tune_neg_windows.push(WindowRef {
                    clip: clip_index,
                    end,
                });
            }
        }
    }
    // Balance positive and negative sample counts so short positives are not drowned out.
    let positives = train_samples.iter().filter(|s| s.label > 0.5).count() as f32;
    let negatives = train_samples.len() as f32 - positives;
    let neg_weight = if negatives > 0.0 {
        (positives / negatives).clamp(1.0, 4.0)
    } else {
        1.0
    };
    for sample in &mut train_samples {
        if sample.label < 0.5 {
            sample.weight = neg_weight;
        }
    }
    eprintln!(
        "training windows={} positives={} negatives={} validation_pos_clips={} validation_neg_clips={}",
        train_samples.len(),
        positives,
        negatives,
        val_pos.len(),
        val_neg.len()
    );

    let hidden = 16_usize;
    let model = train(
        &clips,
        &train_samples,
        history,
        &silence,
        args.epochs / 2,
        hidden,
        0x5eed,
        2e-4,
    );
    // Hard-negative pass: take the highest-scoring windows from the training negatives.
    let mut scored: Vec<(f32, WindowRef)> = tune_neg_windows
        .iter()
        .map(|window| {
            let features = window_features(&clips[window.clip], window.end, history, &silence, 0);
            (
                model.predict(&features),
                WindowRef {
                    clip: window.clip,
                    end: window.end,
                },
            )
        })
        .collect();
    scored.sort_by(|a, b| b.0.total_cmp(&a.0));
    let hard_count = 2_000.min(scored.len());
    for (score, window) in scored.iter().take(hard_count) {
        if *score < 0.05 {
            break;
        }
        train_samples.push(Sample {
            clip: window.clip,
            end: window.end,
            label: 0.0,
            weight: neg_weight * 4.0,
            noise: 0,
        });
    }
    eprintln!(
        "hard-negative windows added={hard_count} top_score={:.3}",
        scored.first().map(|s| s.0).unwrap_or(0.0)
    );
    let final_a = train(
        &clips,
        &train_samples,
        history,
        &silence,
        args.epochs - args.epochs / 2,
        hidden,
        0x5678,
        1e-4,
    );
    let ensemble = Ensemble {
        models: vec![final_a.clone()],
    };

    // Threshold selection uses only the validation split of the training clips.
    let threshold = if let Some(fixed) = args.threshold {
        fixed
    } else {
        let pos_scores: Vec<f32> = val_pos
            .iter()
            .map(|&index| clip_max_score(&ensemble, &clips[index], history, &silence))
            .collect();
        let neg_scores: Vec<(f32, f64)> = val_neg
            .iter()
            .map(|&index| {
                let clip = &clips[index];
                (
                    clip_max_score(&ensemble, clip, history, &silence),
                    clip.duration / 3600.0,
                )
            })
            .collect();
        let hours: f64 = neg_scores.iter().map(|(_, duration)| *duration).sum();
        let mut best = 0.99_f32;
        let mut best_rate = f64::INFINITY;
        let mut best_miss = 1.0_f64;
        let mut best_under_target: Option<(f32, f64, f64)> = None;
        for step in 0..=400 {
            let candidate = 0.60_f32 + step as f32 * 0.001_f32;
            let misses = pos_scores
                .iter()
                .filter(|score| **score < candidate)
                .count();
            let miss_rate = if pos_scores.is_empty() {
                0.0
            } else {
                misses as f64 / pos_scores.len() as f64
            };
            let false_clips = neg_scores
                .iter()
                .filter(|(score, _)| *score >= candidate)
                .count();
            let rate = if hours > 0.0 {
                false_clips as f64 / hours
            } else {
                0.0
            };
            if miss_rate <= 0.02 {
                if rate <= 0.5 {
                    best_under_target = Some((candidate, rate, miss_rate));
                }
                if rate < best_rate || (rate == best_rate && miss_rate <= best_miss) {
                    best_rate = rate;
                    best_miss = miss_rate;
                    best = candidate;
                }
            }
        }
        if let Some((candidate, _, _)) = best_under_target {
            candidate
        } else {
            best
        }
    };
    let (vp, vm, vh, vf, vr) = evaluate_clips(
        &clips
            .iter()
            .filter(|c| c.is_val)
            .cloned()
            .collect::<Vec<_>>(),
        &ensemble,
        history,
        &silence,
        threshold,
    );
    println!(
        "OWW_VAL threshold={threshold:.3} positives={vp} missed={vm} negative_hours={vh:.3} false_clips={vf} false_per_hour={vr:.3}"
    );

    if !args.test_pos.is_empty()
        || !args.test_neg.is_empty()
        || !args.test_pos_caches.is_empty()
        || !args.test_neg_caches.is_empty()
    {
        let test_pos = if args.test_pos_caches.is_empty() {
            load_clips(&mut backbone, &args.test_pos, true, None, None, "test_pos")?
        } else {
            load_caches(&args.test_pos_caches)?
        };
        let test_neg = if args.test_neg_caches.is_empty() {
            load_clips(&mut backbone, &args.test_neg, false, None, None, "test_neg")?
        } else {
            load_caches(&args.test_neg_caches)?
        };
        let mut all_test = test_pos;
        all_test.extend(test_neg);
        let (tp, tm, th, tf, tr) =
            evaluate_clips(&all_test, &ensemble, history, &silence, threshold);
        let miss_rate = if tp > 0 { tm as f64 / tp as f64 } else { 0.0 };
        println!(
            "OWW_TEST threshold={threshold:.3} positives={tp} missed={tm} miss_rate={miss_rate:.4} negative_hours={th:.3} false_clips={tf} false_per_hour={tr:.3}"
        );
        if miss_rate > 0.05 || tr > 0.5 {
            println!("OWW_TEST_TARGET=FAIL");
        } else {
            println!("OWW_TEST_TARGET=PASS");
        }
    }

    let classifier = OwwClassifier {
        history,
        hidden,
        w1: final_a.w1,
        b1: final_a.b1,
        w2: final_a.w2,
        bias: final_a.bias,
        alt: None,
    };
    let model = WakeModel {
        phrase: args.phrase,
        threshold,
        feature: FeatureConfig {
            mel_bins: 32,
            ..FeatureConfig::default()
        },
        context_frames: 160,
        input_dim: 32 * 160,
        hidden_dim: 1,
        w1: Vec::new(),
        b1: Vec::new(),
        w2: Vec::new(),
        b2: 0.0,
        conv: None,
        oww: Some(classifier),
    };
    model.validate()?;
    if let Some(parent) = args.output.parent() {
        fs::create_dir_all(parent)?;
    }
    model.save(&args.output)?;
    println!("OWW_MODEL_SAVED {}", args.output.display());
    Ok(())
}

fn clone_clip(clip: &EmbeddingClip) -> EmbeddingClip {
    EmbeddingClip {
        embeddings: clip.embeddings.clone(),
        label: clip.label,
        is_val: clip.is_val,
        duration: clip.duration,
    }
}
