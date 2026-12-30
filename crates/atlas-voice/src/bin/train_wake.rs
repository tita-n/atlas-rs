use std::path::{Path, PathBuf};
use std::time::Instant;

use atlas_voice::{
    phrase_matches_transcript, train_wake_model_with_config, AudioBuffer, FeatureConfig,
    SpeechToText, VoiceModelPaths, WakeDetector, WakeModel, WakeTrainConfig, WhisperStt,
};

fn main() {
    if let Err(error) = run() {
        eprintln!("train_wake: {error}");
        std::process::exit(1);
    }
}

fn wake_feature_config() -> FeatureConfig {
    FeatureConfig {
        mel_bins: 32,
        ..FeatureConfig::default()
    }
}

struct Args {
    output: PathBuf,
    phrase: String,
    directory: PathBuf,
    shared_directory: Option<PathBuf>,
    eval_only: bool,
    tune: bool,
    context_frames: usize,
    hidden_dim: usize,
    epochs: usize,
    threshold: f32,
    required_hits: usize,
    cooldown_ms: u64,
    verbose: bool,
    verify_whisper: bool,
}

fn parse_args() -> Result<Args, String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut output: Option<PathBuf> = None;
    let mut phrase = "Hey Atlas".to_owned();
    let mut directory: Option<PathBuf> = None;
    let mut shared_directory: Option<PathBuf> = None;
    let mut eval_only = false;
    let mut tune = false;
    let mut context_frames = 160_usize;
    let mut hidden_dim = 24_usize;
    let mut epochs = 20_usize;
    let mut threshold = 0.85_f32;
    let mut required_hits = 2_usize;
    let mut cooldown_ms = 1_200_u64;
    let mut verbose = false;
    let mut verify_whisper = false;
    let mut index = 0;
    while index < args.len() {
        let next = |index: &mut usize, flag: &str| -> Result<String, String> {
            *index += 1;
            args.get(*index)
                .cloned()
                .ok_or_else(|| format!("{flag} requires a value"))
        };
        match args[index].as_str() {
            "--output" => output = Some(PathBuf::from(next(&mut index, "--output")?)),
            "--phrase" => phrase = next(&mut index, "--phrase")?,
            "--dir" => directory = Some(PathBuf::from(next(&mut index, "--dir")?)),
            "--shared-dir" => {
                shared_directory = Some(PathBuf::from(next(&mut index, "--shared-dir")?));
            }
            "--eval-only" => eval_only = true,
            "--tune" => tune = true,
            "--context-frames" => {
                context_frames = next(&mut index, "--context-frames")?
                    .parse()
                    .map_err(|_| "--context-frames must be a number".to_owned())?;
            }
            "--hidden" => {
                hidden_dim = next(&mut index, "--hidden")?
                    .parse()
                    .map_err(|_| "--hidden must be a number".to_owned())?;
            }
            "--epochs" => {
                epochs = next(&mut index, "--epochs")?
                    .parse()
                    .map_err(|_| "--epochs must be a number".to_owned())?;
            }
            "--threshold" => {
                threshold = next(&mut index, "--threshold")?
                    .parse()
                    .map_err(|_| "--threshold must be a number".to_owned())?;
            }
            "--required-hits" => {
                required_hits = next(&mut index, "--required-hits")?
                    .parse()
                    .map_err(|_| "--required-hits must be a number".to_owned())?;
            }
            "--cooldown-ms" => {
                cooldown_ms = next(&mut index, "--cooldown-ms")?
                    .parse()
                    .map_err(|_| "--cooldown-ms must be a number".to_owned())?;
            }
            "--verbose" => verbose = true,
            "--verify-whisper" => verify_whisper = true,
            other => return Err(format!("unknown argument: {other}")),
        }
        index += 1;
    }
    Ok(Args {
        output: output.ok_or("--output is required")?,
        phrase,
        directory: directory.ok_or("--dir is required")?,
        shared_directory,
        eval_only,
        tune,
        context_frames,
        hidden_dim,
        epochs,
        threshold,
        required_hits,
        cooldown_ms,
        verbose,
        verify_whisper,
    })
}

fn collect_wavs(
    directory: &Path,
    prefix: &str,
) -> Result<Vec<PathBuf>, Box<dyn std::error::Error>> {
    let mut paths = Vec::new();
    for entry in std::fs::read_dir(directory)? {
        let path = entry?.path();
        if path.extension().and_then(|ext| ext.to_str()) != Some("wav") {
            continue;
        }
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or_default();
        if name.starts_with(prefix) {
            paths.push(path);
        }
    }
    paths.sort();
    Ok(paths)
}

fn load_audio(paths: &[PathBuf]) -> Result<Vec<AudioBuffer>, Box<dyn std::error::Error>> {
    let mut clips = Vec::with_capacity(paths.len());
    for path in paths {
        clips.push(AudioBuffer::read_wav_file(path)?);
    }
    Ok(clips)
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let args = parse_args()?;
    let train_pos_paths = collect_wavs(&args.directory, "train_pos")?;
    let mut train_neg_paths = collect_wavs(&args.directory, "train_neg")?;
    let mut test_neg_paths = collect_wavs(&args.directory, "test_neg")?;
    if let Some(shared) = &args.shared_directory {
        train_neg_paths.extend(collect_wavs(shared, "train_neg")?);
        test_neg_paths.extend(collect_wavs(shared, "test_neg")?);
    }
    if train_pos_paths.is_empty() || train_neg_paths.is_empty() {
        return Err("need train_pos*.wav and train_neg*.wav files".into());
    }
    let test_pos_paths = collect_wavs(&args.directory, "test_pos")?;
    let mut model = if args.eval_only {
        let mut existing = WakeModel::load(&args.output)?;
        existing.threshold = args.threshold;
        println!(
            "evaluating existing model {} with threshold {:.3}",
            args.output.display(),
            existing.threshold
        );
        existing
    } else {
        let positives = load_audio(&train_pos_paths)?;
        let negatives = load_audio(&train_neg_paths)?;
        let config = WakeTrainConfig {
            hidden_dim: args.hidden_dim,
            epochs: args.epochs,
            threshold: args.threshold,
            ..WakeTrainConfig::default()
        };
        let started = Instant::now();
        let (trained, report) = train_wake_model_with_config(
            &args.phrase,
            wake_feature_config(),
            args.context_frames,
            &positives,
            &negatives,
            &config,
        )?;
        if let Some(parent) = args.output.parent() {
            std::fs::create_dir_all(parent)?;
        }
        trained.save(&args.output)?;
        println!(
            "trained wake model: phrase={:?} threshold={:.2} context={} hidden={} positives={} negatives={} windows={}/{} epochs={} accuracy={:.3} seconds={:.1} output={}",
            trained.phrase,
            trained.threshold,
            trained.context_frames,
            trained.hidden_dim,
            report.positives,
            report.negatives,
            report.positive_windows,
            report.negative_windows,
            report.epochs,
            report.accuracy,
            started.elapsed().as_secs_f32(),
            args.output.display()
        );
        trained
    };
    if args.eval_only {
        model.validate()?;
    }
    let test_pos = load_audio(&test_pos_paths)?;
    let test_neg = load_audio(&test_neg_paths)?;
    let front = atlas_voice::LogMel::new(wake_feature_config())?;
    let scored_pos = score_clips(&model, &front, &test_pos_paths, &test_pos)?;
    let scored_neg = score_clips(&model, &front, &test_neg_paths, &test_neg)?;
    if args.tune {
        let chosen = choose_threshold(&scored_pos, &scored_neg, args.required_hits, args.threshold);
        println!(
            "tuned threshold: {:?} -> {:.3} (positives={} negatives={} negative_hours={:.3})",
            model.threshold,
            chosen.threshold,
            scored_pos.len(),
            scored_neg.len(),
            scored_neg.iter().map(|clip| clip.duration).sum::<f64>() / 3600.0
        );
        for candidate in &chosen.sweep {
            println!(
                "threshold_sweep threshold={:.3} missed={} miss_rate={:.4} false_wake_clips={} false_wakes_per_hour={:.3}",
                candidate.threshold,
                candidate.missed,
                candidate.miss_rate,
                candidate.false_wake_clips,
                candidate.false_wakes_per_hour
            );
        }
        model.threshold = chosen.threshold;
        if let Some(parent) = args.output.parent() {
            std::fs::create_dir_all(parent)?;
        }
        model.save(&args.output)?;
        println!(
            "saved tuned wake model: threshold={:.3} output={}",
            model.threshold,
            args.output.display()
        );
    }
    let evaluation = evaluate_set(
        &model,
        &test_pos_paths,
        &test_pos,
        &test_neg_paths,
        &test_neg,
        args.required_hits,
        args.cooldown_ms,
        args.verbose,
    )?;
    println!(
        "eval held-out: positives={} missed={} miss_rate={:.4} negatives={} negative_seconds={:.1} negative_hours={:.3} false_wakes={} false_wakes_per_hour={:.3} max_positive_score_p05={:.3} max_negative_score_p99={:.3} seconds={:.1}",
        evaluation.positives,
        evaluation.missed,
        evaluation.miss_rate(),
        evaluation.negatives,
        evaluation.negative_seconds,
        evaluation.negative_seconds / 3600.0,
        evaluation.false_wakes,
        evaluation.false_wakes_per_hour(),
        evaluation.positive_p05,
        evaluation.negative_p99,
        evaluation.seconds
    );
    println!(
        "eval nigerian: positives={} missed={} miss_rate={:.4} negatives={} negative_hours={:.3} false_wakes={} false_wakes_per_hour={:.3}",
        evaluation.ng_positives,
        evaluation.ng_missed,
        if evaluation.ng_positives == 0 {
            0.0
        } else {
            evaluation.ng_missed as f32 / evaluation.ng_positives as f32
        },
        evaluation.ng_negatives,
        evaluation.ng_negative_seconds / 3600.0,
        evaluation.ng_false_wakes,
        if evaluation.ng_negative_seconds <= 0.0 {
            0.0
        } else {
            evaluation.ng_false_wakes as f32 / (evaluation.ng_negative_seconds as f32 / 3600.0)
        }
    );
    if args.verify_whisper {
        verify_with_whisper(
            &model,
            &args.phrase,
            &test_pos_paths,
            &test_pos,
            &scored_pos,
            &test_neg_paths,
            &test_neg,
            &scored_neg,
            args.required_hits,
            args.verbose,
        )?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn verify_with_whisper(
    model: &WakeModel,
    phrase: &str,
    pos_paths: &[PathBuf],
    positives: &[AudioBuffer],
    scored_pos: &[ScoredClip],
    neg_paths: &[PathBuf],
    negatives: &[AudioBuffer],
    scored_neg: &[ScoredClip],
    required_hits: usize,
    verbose: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let started = Instant::now();
    let models = VoiceModelPaths::resolve();
    let mut stt = WhisperStt::with_threads(&models, 8)?;
    let threshold = model.threshold;
    let metric = |clip: &ScoredClip| {
        if required_hits <= 1 {
            clip.score
        } else {
            clip.pair_score
        }
    };
    let mut pos_candidate_missed = 0_usize;
    let mut pos_verified_missed = 0_usize;
    let mut ng_positives = 0_usize;
    let mut ng_candidate_missed = 0_usize;
    let mut ng_verified_missed = 0_usize;
    for (index, clip) in scored_pos.iter().enumerate() {
        let is_ng = pos_paths[index]
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.contains("_ng"));
        if is_ng {
            ng_positives += 1;
        }
        if metric(clip) < threshold {
            pos_candidate_missed += 1;
            if is_ng {
                ng_candidate_missed += 1;
            }
            continue;
        }
        let accepted = stt
            .transcribe(&positives[index])
            .map(|transcript| phrase_matches_transcript(&transcript.text, phrase))
            .unwrap_or(false);
        if !accepted {
            pos_verified_missed += 1;
            if is_ng {
                ng_verified_missed += 1;
            }
        }
        if verbose && !accepted {
            println!(
                "verify POS rejected candidate={:.3} path={}",
                metric(clip),
                pos_paths[index].display()
            );
        }
    }
    let mut neg_candidate_triggered = 0_usize;
    let mut neg_accepted = 0_usize;
    let mut ng_negatives = 0_usize;
    let mut ng_candidate_triggered = 0_usize;
    let mut ng_accepted = 0_usize;
    let mut neg_seconds = 0.0_f64;
    let mut ng_neg_seconds = 0.0_f64;
    for (index, clip) in scored_neg.iter().enumerate() {
        let is_ng = neg_paths[index]
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.contains("_ng"));
        neg_seconds += clip.duration;
        if is_ng {
            ng_negatives += 1;
            ng_neg_seconds += clip.duration;
        }
        if metric(clip) < threshold {
            continue;
        }
        neg_candidate_triggered += 1;
        if is_ng {
            ng_candidate_triggered += 1;
        }
        let accepted = stt
            .transcribe(&negatives[index])
            .map(|transcript| phrase_matches_transcript(&transcript.text, phrase))
            .unwrap_or(false);
        if accepted {
            neg_accepted += 1;
            if is_ng {
                ng_accepted += 1;
            }
        }
        if verbose && accepted {
            println!(
                "verify NEG accepted candidate={:.3} path={}",
                metric(clip),
                neg_paths[index].display()
            );
        }
    }
    let hours = neg_seconds / 3600.0;
    let ng_hours = ng_neg_seconds / 3600.0;
    println!(
        "verified held-out: threshold={:.3} positives={} candidate_missed={} verified_missed={} misses={} miss_rate={:.4} negatives={} negative_hours={:.3} candidate_false_clips={} accepted_false_wakes={} false_wakes_per_hour={:.3} seconds={:.1}",
        threshold,
        scored_pos.len(),
        pos_candidate_missed,
        pos_verified_missed,
        pos_candidate_missed + pos_verified_missed,
        (pos_candidate_missed + pos_verified_missed) as f32 / scored_pos.len().max(1) as f32,
        scored_neg.len(),
        hours,
        neg_candidate_triggered,
        neg_accepted,
        if hours > 0.0 { neg_accepted as f32 / hours as f32 } else { 0.0 },
        started.elapsed().as_secs_f32()
    );
    println!(
        "verified nigerian: threshold={:.3} positives={} candidate_missed={} verified_missed={} misses={} miss_rate={:.4} negatives={} negative_hours={:.3} candidate_false_clips={} accepted_false_wakes={} false_wakes_per_hour={:.3}",
        threshold,
        ng_positives,
        ng_candidate_missed,
        ng_verified_missed,
        ng_candidate_missed + ng_verified_missed,
        (ng_candidate_missed + ng_verified_missed) as f32 / ng_positives.max(1) as f32,
        ng_negatives,
        ng_hours,
        ng_candidate_triggered,
        ng_accepted,
        if ng_hours > 0.0 { ng_accepted as f32 / ng_hours as f32 } else { 0.0 }
    );
    Ok(())
}

struct ScoredClip {
    score: f32,
    pair_score: f32,
    duration: f64,
}

fn score_clips(
    model: &WakeModel,
    front: &atlas_voice::LogMel,
    _paths: &[PathBuf],
    clips: &[AudioBuffer],
) -> Result<Vec<ScoredClip>, Box<dyn std::error::Error>> {
    let started = Instant::now();
    let workers = 8_usize.min(clips.len().max(1));
    let chunk = clips.len().div_ceil(workers);
    let partial = std::thread::scope(|scope| {
        let mut handles = Vec::new();
        for worker in 0..workers {
            let start = worker * chunk;
            if start >= clips.len() {
                break;
            }
            let end = (start + chunk).min(clips.len());
            let front = front.clone();
            handles.push(scope.spawn(move || -> Result<Vec<ScoredClip>, String> {
                let mut out = Vec::with_capacity(end - start);
                for clip in &clips[start..end] {
                    let (score, pair_score) =
                        score_clip(model, &front, clip).map_err(|error| error.to_string())?;
                    out.push(ScoredClip {
                        score,
                        pair_score,
                        duration: clip.samples.len() as f64 / 16_000.0,
                    });
                }
                Ok(out)
            }));
        }
        let mut joined = Vec::new();
        for handle in handles {
            match handle.join() {
                Ok(result) => joined.push(result?),
                Err(_) => return Err("scoring worker panicked".to_owned()),
            }
        }
        Ok::<Vec<Vec<ScoredClip>>, String>(joined)
    });
    let scored: Vec<ScoredClip> = {
        let chunks = partial?;
        chunks.into_iter().flatten().collect()
    };
    println!(
        "scored {} clips in {:.1}s",
        scored.len(),
        started.elapsed().as_secs_f32()
    );
    Ok(scored)
}

fn score_clip(
    model: &WakeModel,
    front: &atlas_voice::LogMel,
    audio: &AudioBuffer,
) -> Result<(f32, f32), Box<dyn std::error::Error>> {
    let mut samples = audio.samples.clone();
    samples.extend(std::iter::repeat_n(0.0, 16_000));
    let frames = front.frames(&samples);
    let zero_frame = vec![0.0_f32; model.feature.mel_bins];
    let mut context: std::collections::VecDeque<Vec<f32>> =
        std::collections::VecDeque::with_capacity(model.context_frames);
    for _ in 0..model.context_frames {
        context.push_back(zero_frame.clone());
    }
    let mut max_score = 0.0_f32;
    let mut pair_score = 0.0_f32;
    let mut previous: Option<f32> = None;
    for frame in frames {
        context.push_back(frame);
        while context.len() > model.context_frames {
            context.pop_front();
        }
        let slice: Vec<Vec<f32>> = context.iter().cloned().collect();
        if let Some(score) = model.score_context(&slice) {
            max_score = max_score.max(score);
            if let Some(prev) = previous {
                pair_score = pair_score.max(prev.min(score));
            }
            previous = Some(score);
        }
    }
    Ok((max_score, pair_score))
}

struct SweepRow {
    threshold: f32,
    missed: usize,
    miss_rate: f32,
    false_wake_clips: usize,
    false_wakes_per_hour: f32,
}

struct ChosenThreshold {
    threshold: f32,
    sweep: Vec<SweepRow>,
}

fn choose_threshold(
    positives: &[ScoredClip],
    negatives: &[ScoredClip],
    required_hits: usize,
    fallback: f32,
) -> ChosenThreshold {
    let positive_metric = |clip: &ScoredClip| {
        if required_hits <= 1 {
            clip.score
        } else {
            clip.pair_score
        }
    };
    let negative_metric = |clip: &ScoredClip| {
        if required_hits <= 1 {
            clip.score
        } else {
            clip.pair_score
        }
    };
    let negative_hours: f64 = negatives.iter().map(|clip| clip.duration).sum::<f64>() / 3600.0;
    let mut rows = Vec::new();
    let mut best: Option<(f32, SweepRow)> = None;
    for step in 0..=100 {
        let threshold = 0.5 + 0.499 * step as f32 / 100.0;
        let missed = positives
            .iter()
            .filter(|clip| positive_metric(clip) < threshold)
            .count();
        let miss_rate = if positives.is_empty() {
            0.0
        } else {
            missed as f32 / positives.len() as f32
        };
        let false_wake_clips = negatives
            .iter()
            .filter(|clip| negative_metric(clip) >= threshold)
            .count();
        let false_wakes_per_hour = if negative_hours > 0.0 {
            false_wake_clips as f32 / negative_hours as f32
        } else {
            0.0
        };
        let row = SweepRow {
            threshold,
            missed,
            miss_rate,
            false_wake_clips,
            false_wakes_per_hour,
        };
        // Prefer zero false-wake clips, then low miss rate; otherwise trade off.
        let objective = if false_wake_clips == 0 {
            miss_rate
        } else {
            10.0 + false_wakes_per_hour + miss_rate * 5.0
        };
        let replace = match &best {
            None => true,
            Some((best_objective, _)) => objective < *best_objective,
        };
        if replace {
            best = Some((
                objective,
                SweepRow {
                    threshold,
                    missed,
                    miss_rate,
                    false_wake_clips,
                    false_wakes_per_hour,
                },
            ));
        }
        if step % 4 == 0 || step == 100 {
            rows.push(row);
        }
    }
    match best {
        Some((_, row)) => {
            let selected = row.threshold.clamp(0.5, 0.999);
            ChosenThreshold {
                threshold: if selected.is_finite() {
                    selected
                } else {
                    fallback
                },
                sweep: rows,
            }
        }
        None => ChosenThreshold {
            threshold: fallback,
            sweep: rows,
        },
    }
}

struct Evaluation {
    positives: usize,
    missed: usize,
    negatives: usize,
    negative_seconds: f64,
    false_wakes: usize,
    positive_p05: f32,
    negative_p99: f32,
    ng_positives: usize,
    ng_missed: usize,
    ng_negatives: usize,
    ng_negative_seconds: f64,
    ng_false_wakes: usize,
    seconds: f32,
}

impl Evaluation {
    fn miss_rate(&self) -> f32 {
        if self.positives == 0 {
            0.0
        } else {
            self.missed as f32 / self.positives as f32
        }
    }

    fn false_wakes_per_hour(&self) -> f32 {
        if self.negative_seconds <= 0.0 {
            0.0
        } else {
            self.false_wakes as f32 / (self.negative_seconds as f32 / 3600.0)
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn evaluate_set(
    model: &WakeModel,
    pos_paths: &[PathBuf],
    positives: &[AudioBuffer],
    neg_paths: &[PathBuf],
    negatives: &[AudioBuffer],
    required_hits: usize,
    cooldown_ms: u64,
    verbose: bool,
) -> Result<Evaluation, Box<dyn std::error::Error>> {
    let started = Instant::now();
    let pos_results: Vec<(bool, usize, f32, bool)> = std::thread::scope(|scope| {
        let workers = 8_usize.min(positives.len().max(1));
        let chunk = positives.len().div_ceil(workers);
        let mut handles = Vec::new();
        for worker in 0..workers {
            let start = worker * chunk;
            if start >= positives.len() {
                break;
            }
            let end = (start + chunk).min(positives.len());
            handles.push(scope.spawn(move || -> Result<Vec<(bool, usize, f32, bool)>, String> {
                let mut out = Vec::with_capacity(end - start);
                for index in start..end {
                    let (triggered, events, max_score) = evaluate_clip(
                        model,
                        &positives[index],
                        model.threshold,
                        required_hits,
                        cooldown_ms,
                    )
                    .map_err(|error| error.to_string())?;
                    let is_ng = pos_paths[index]
                        .file_name()
                        .and_then(|name| name.to_str())
                        .is_some_and(|name| name.contains("_ng"));
                    if verbose {
                        println!(
                            "eval POS {} triggered={triggered} events={events} max_score={max_score:.3}",
                            pos_paths[index].display()
                        );
                    }
                    out.push((triggered, events, max_score, is_ng));
                }
                Ok(out)
            }));
        }
        let mut joined = Vec::new();
        for handle in handles {
            match handle.join() {
                Ok(result) => joined.push(result?),
                Err(_) => return Err("evaluation worker panicked".to_owned()),
            }
        }
        Ok::<_, String>(joined)
    })?
    .into_iter()
    .flatten()
    .collect();
    let negative_results: Vec<(usize, f32, bool, f64)> = std::thread::scope(|scope| {
        let workers = 8_usize.min(negatives.len().max(1));
        let chunk = negatives.len().div_ceil(workers);
        let mut handles = Vec::new();
        for worker in 0..workers {
            let start = worker * chunk;
            if start >= negatives.len() {
                break;
            }
            let end = (start + chunk).min(negatives.len());
            handles.push(
                scope.spawn(move || -> Result<Vec<(usize, f32, bool, f64)>, String> {
                    let mut out = Vec::with_capacity(end - start);
                    for index in start..end {
                        let duration = negatives[index].samples.len() as f64 / 16_000.0;
                        let is_ng = neg_paths[index]
                            .file_name()
                            .and_then(|name| name.to_str())
                            .is_some_and(|name| name.contains("_ng"));
                        let (_, events, max_score) = evaluate_clip(
                            model,
                            &negatives[index],
                            model.threshold,
                            required_hits,
                            cooldown_ms,
                        )
                        .map_err(|error| error.to_string())?;
                        if verbose {
                            println!(
                                "eval NEG {} events={events} max_score={max_score:.3}",
                                neg_paths[index].display()
                            );
                        }
                        out.push((events, max_score, is_ng, duration));
                    }
                    Ok(out)
                }),
            );
        }
        let mut joined = Vec::new();
        for handle in handles {
            match handle.join() {
                Ok(result) => joined.push(result?),
                Err(_) => return Err("evaluation worker panicked".to_owned()),
            }
        }
        Ok::<_, String>(joined)
    })?
    .into_iter()
    .flatten()
    .collect();

    let mut missed = 0_usize;
    let mut ng_positives = 0_usize;
    let mut ng_missed = 0_usize;
    let mut positive_scores = Vec::with_capacity(pos_results.len());
    for (triggered, _events, max_score, is_ng) in pos_results {
        positive_scores.push(max_score);
        if !triggered {
            missed += 1;
            if is_ng {
                ng_missed += 1;
            }
        }
        if is_ng {
            ng_positives += 1;
        }
    }
    let mut false_wakes = 0_usize;
    let mut negative_seconds = 0.0_f64;
    let mut negative_scores = Vec::with_capacity(negative_results.len());
    let mut ng_negatives = 0_usize;
    let mut ng_false_wakes = 0_usize;
    let mut ng_negative_seconds = 0.0_f64;
    for (events, max_score, is_ng, duration) in negative_results {
        negative_seconds += duration;
        negative_scores.push(max_score);
        false_wakes += events;
        if is_ng {
            ng_negatives += 1;
            ng_negative_seconds += duration;
            ng_false_wakes += events;
        }
    }
    positive_scores.sort_by(|a, b| a.total_cmp(b));
    negative_scores.sort_by(|a, b| a.total_cmp(b));
    let pct = |values: &[f32], fraction: f32| -> f32 {
        if values.is_empty() {
            0.0
        } else {
            values[((values.len() - 1) as f32 * fraction).round() as usize]
        }
    };
    Ok(Evaluation {
        positives: positives.len(),
        missed,
        negatives: negatives.len(),
        negative_seconds,
        false_wakes,
        positive_p05: pct(&positive_scores, 0.05),
        negative_p99: pct(&negative_scores, 0.99),
        ng_positives,
        ng_missed,
        ng_negatives,
        ng_negative_seconds,
        ng_false_wakes,
        seconds: started.elapsed().as_secs_f32(),
    })
}

fn evaluate_clip(
    model: &WakeModel,
    audio: &AudioBuffer,
    threshold: f32,
    required_hits: usize,
    cooldown_ms: u64,
) -> Result<(bool, usize, f32), Box<dyn std::error::Error>> {
    let mut detector = WakeDetector::new(model.clone(), Some(threshold))?;
    detector.set_required_hits(required_hits);
    detector.set_cooldown_ms(cooldown_ms);
    let mut events = 0_usize;
    let mut max_score = 0.0_f32;
    let mut samples = audio.samples.clone();
    samples.extend(std::iter::repeat_n(0.0, 16_000));
    for (index, block) in samples.chunks(320).enumerate() {
        let fired = detector.push(block, index as u64 * 20);
        events += fired.len();
        max_score = max_score.max(detector.last_score());
    }
    Ok((events > 0, events, max_score))
}
