use std::path::PathBuf;

use atlas_voice::{train_wake_model, AudioBuffer, FeatureConfig, LogMel, WakeDetector};

fn main() {
    if let Err(error) = run() {
        eprintln!("train_wake: {error}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut output: Option<PathBuf> = None;
    let mut phrase = "Hey Atlas".to_owned();
    let mut directory: Option<PathBuf> = None;
    let mut context_frames = 64_usize;
    let mut verbose = false;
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
            "--context-frames" => {
                context_frames = next(&mut index, "--context-frames")?.parse()?;
            }
            "--verbose" => verbose = true,
            other => return Err(format!("unknown argument: {other}").into()),
        }
        index += 1;
    }
    let output = output.ok_or("--output is required")?;
    let directory = directory.ok_or("--dir is required")?;
    let mut positives = Vec::new();
    let mut negatives = Vec::new();
    for entry in std::fs::read_dir(&directory)? {
        let entry = entry?;
        let path = entry.path();
        if path.extension().and_then(|ext| ext.to_str()) != Some("wav") {
            continue;
        }
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or_default();
        if name.starts_with("train_pos") {
            positives.push(AudioBuffer::read_wav_file(&path)?);
        } else if name.starts_with("train_neg") {
            negatives.push(AudioBuffer::read_wav_file(&path)?);
        }
    }
    if positives.is_empty() || negatives.is_empty() {
        return Err("need train_pos*.wav and train_neg*.wav files".into());
    }
    let (model, report) = train_wake_model(
        &phrase,
        FeatureConfig::default(),
        context_frames,
        &positives,
        &negatives,
    )?;
    if let Some(parent) = output.parent() {
        std::fs::create_dir_all(parent)?;
    }
    model.save(&output)?;
    println!(
        "trained wake model: phrase={:?} threshold={:.2} positives={} negatives={} windows={}/{} epochs={} accuracy={:.3} output={}",
        model.phrase,
        model.threshold,
        report.positives,
        report.negatives,
        report.positive_windows,
        report.negative_windows,
        report.epochs,
        report.accuracy,
        output.display()
    );
    let mut test_pos = Vec::new();
    let mut test_neg = Vec::new();
    for entry in std::fs::read_dir(&directory)? {
        let entry = entry?;
        let path = entry.path();
        if path.extension().and_then(|ext| ext.to_str()) != Some("wav") {
            continue;
        }
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or_default();
        if name.starts_with("test_pos") {
            test_pos.push(path);
        } else if name.starts_with("test_neg") {
            test_neg.push(path);
        }
    }
    test_pos.sort();
    test_neg.sort();
    let front = LogMel::new(FeatureConfig::default())?;
    let mut missed = 0;
    for path in &test_pos {
        let audio = AudioBuffer::read_wav_file(path)?;
        let (triggered, max_score) = evaluate_clip(&model, &front, &audio)?;
        if !triggered {
            missed += 1;
        }
        if verbose {
            println!(
                "eval POS {} triggered={triggered} max_score={max_score:.3}",
                path.display()
            );
        }
    }
    let mut false_wakes = 0;
    for path in &test_neg {
        let audio = AudioBuffer::read_wav_file(path)?;
        let (triggered, max_score) = evaluate_clip(&model, &front, &audio)?;
        if triggered {
            false_wakes += 1;
        }
        if verbose {
            println!(
                "eval NEG {} triggered={triggered} max_score={max_score:.3}",
                path.display()
            );
        }
    }
    println!(
        "eval held-out: positives={} missed={} miss_rate={:.3} negatives={} false_wakes={}",
        test_pos.len(),
        missed,
        if test_pos.is_empty() {
            0.0
        } else {
            missed as f32 / test_pos.len() as f32
        },
        test_neg.len(),
        false_wakes
    );
    Ok(())
}

fn evaluate_clip(
    model: &atlas_voice::WakeModel,
    front: &LogMel,
    audio: &AudioBuffer,
) -> Result<(bool, f32), Box<dyn std::error::Error>> {
    let frames = front.frames(&audio.samples);
    let mut max_score = 0.0_f32;
    let context = model.context_frames;
    if frames.len() >= context {
        for start in 0..=frames.len() - context {
            if let Some(score) = model.score_context(&frames[start..start + context]) {
                max_score = max_score.max(score);
            }
        }
    }
    let mut detector = WakeDetector::new(model.clone(), None)?;
    let mut triggered = false;
    for (index, block) in audio.samples.chunks(320).enumerate() {
        if !detector.push(block, index as u64 * 20).is_empty() {
            triggered = true;
        }
    }
    Ok((triggered, max_score))
}
