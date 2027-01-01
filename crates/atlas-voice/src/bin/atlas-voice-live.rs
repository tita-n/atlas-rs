//! Live-microphone onboarding and full-loop runner for Atlas voice.
//!
//! `onboard` records the owner's voice from the real microphone, tests the
//! microphone, enrols a WeSpeaker profile, verifies the owner, and writes the
//! profile plus a JSON result. `loop` runs the full voice pipeline against the
//! live microphone and speakers for a bounded time and records every event.

use std::io::Write;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use atlas_keep::KnownSecrets;
use atlas_voice::{
    measure_speech_sample, AgentChunk, AudioBuffer, AudioSource, CloudStt, CloudTts,
    CommandAudioOutput, EnrolledSpeaker, KokoroTts, MicrophoneSource, NoopDucker, VadConfig,
    VoiceActivityDetector, VoiceAgent, VoiceConfig, VoiceEngines, VoiceError, VoiceEvent,
    VoiceEventKind, VoiceModelPaths, VoicePipeline, VoiceProfile, WakeDetector, WakeModel,
    WeSpeakerEmbedder, WhisperStt,
};

fn main() {
    if let Err(error) = run() {
        eprintln!("atlas-voice-live: {error}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let command = args.first().map(String::as_str).unwrap_or("");
    match command {
        "onboard" => onboard(&args[1..]),
        "score" => score(&args[1..]),
        "loop" => run_loop(&args[1..]),
        _ => Err("usage: atlas-voice-live <onboard|score|loop> [options]".into()),
    }
}

fn default_profile_path() -> PathBuf {
    if let Some(data) = std::env::var_os("XDG_DATA_HOME") {
        if !data.is_empty() {
            return PathBuf::from(data)
                .join("atlas")
                .join("voice")
                .join("profile.json");
        }
    }
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    home.join(".local")
        .join("share")
        .join("atlas")
        .join("voice")
        .join("profile.json")
}

struct OnboardArgs {
    profile: PathBuf,
    result: PathBuf,
    record_dir: Option<PathBuf>,
    accent: String,
    threshold: f32,
    samples: usize,
    seconds: f32,
    timeout: f32,
    auto: bool,
    mic_target: Option<String>,
}

fn parse_target(value: &str) -> Option<String> {
    let trimmed = value.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("default") {
        None
    } else {
        Some(trimmed.to_owned())
    }
}

fn parse_onboard(args: &[String]) -> Result<OnboardArgs, String> {
    let profile = default_profile_path();
    let mut parsed = OnboardArgs {
        result: profile.with_extension("onboarding.json"),
        profile,
        record_dir: None,
        accent: "English".to_owned(),
        threshold: 0.45,
        samples: 3,
        seconds: 3.0,
        timeout: 10.0,
        auto: false,
        mic_target: None,
    };
    let mut index = 0;
    while index < args.len() {
        let next = |index: &mut usize, flag: &str| -> Result<String, String> {
            *index += 1;
            args.get(*index)
                .cloned()
                .ok_or_else(|| format!("{flag} requires a value"))
        };
        match args[index].as_str() {
            "--profile" => parsed.profile = PathBuf::from(next(&mut index, "--profile")?),
            "--result" => parsed.result = PathBuf::from(next(&mut index, "--result")?),
            "--record-dir" => {
                parsed.record_dir = Some(PathBuf::from(next(&mut index, "--record-dir")?));
            }
            "--accent" => parsed.accent = next(&mut index, "--accent")?,
            "--threshold" => {
                parsed.threshold = next(&mut index, "--threshold")?
                    .parse()
                    .map_err(|_| "--threshold must be a number".to_owned())?;
            }
            "--samples" => {
                parsed.samples = next(&mut index, "--samples")?
                    .parse()
                    .map_err(|_| "--samples must be a number".to_owned())?;
            }
            "--seconds" => {
                parsed.seconds = next(&mut index, "--seconds")?
                    .parse()
                    .map_err(|_| "--seconds must be a number".to_owned())?;
            }
            "--timeout" => {
                parsed.timeout = next(&mut index, "--timeout")?
                    .parse()
                    .map_err(|_| "--timeout must be a number".to_owned())?;
            }
            "--auto" => parsed.auto = true,
            "--mic-target" => parsed.mic_target = Some(next(&mut index, "--mic-target")?),
            other => return Err(format!("unknown argument: {other}")),
        }
        index += 1;
    }
    if parsed.samples < 3 || parsed.samples > 10 {
        return Err("--samples must be between 3 and 10".to_owned());
    }
    if !(0.5..=20.0).contains(&parsed.seconds) {
        return Err("--seconds must be between 0.5 and 20".to_owned());
    }
    if !(1.0..=60.0).contains(&parsed.timeout) {
        return Err("--timeout must be between 1 and 60".to_owned());
    }
    Ok(parsed)
}

fn meter_bar(rms: f32) -> String {
    let db = 20.0 * rms.max(1e-6).log10();
    let filled = (((db + 60.0) / 60.0).clamp(0.0, 1.0) * 20.0).round() as usize;
    format!("[{}{}]", "#".repeat(filled), ".".repeat(20 - filled))
}

struct Capture {
    audio: AudioBuffer,
    timed_out: bool,
}

fn capture_with_meter(
    source: &mut dyn AudioSource,
    seconds: f32,
    timeout: f32,
    label: &str,
    show_meter: bool,
) -> Result<Capture, VoiceError> {
    let target = (seconds * 16_000.0) as usize;
    let mut out = Vec::with_capacity(target);
    let mut block = vec![0.0_f32; 320];
    let started = Instant::now();
    let deadline = started + Duration::from_secs_f32(timeout);
    let mut timed_out = false;
    let mut last_meter = started;
    let mut window_sum_sq = 0.0_f32;
    let mut window_samples = 0_usize;
    let mut window_peak = 0.0_f32;
    let mut printed_meter = false;
    while out.len() < target {
        if Instant::now() >= deadline {
            timed_out = true;
            break;
        }
        let read = source.read_block(&mut block)?;
        if read == 0 {
            break;
        }
        out.extend_from_slice(&block[..read]);
        for sample in &block[..read] {
            window_sum_sq += sample * sample;
            window_samples += 1;
            window_peak = window_peak.max(sample.abs());
        }
        if show_meter && (last_meter.elapsed() >= Duration::from_millis(100) || out.len() >= target)
        {
            let meter_rms = (window_sum_sq / window_samples.max(1) as f32).sqrt();
            let meter_peak = window_peak;
            window_sum_sq = 0.0;
            window_samples = 0;
            window_peak = 0.0;
            last_meter = Instant::now();
            printed_meter = true;
            let elapsed = started.elapsed().as_secs_f32().min(seconds);
            print!(
                "\rONBOARD_LEVEL {} rms={:.4} peak={:.4} {} {:.1}/{:.1}s",
                label,
                meter_rms,
                meter_peak,
                meter_bar(meter_rms),
                elapsed,
                seconds
            );
            let _ = std::io::stdout().flush();
        }
    }
    if printed_meter {
        println!();
    }
    let audio = if show_meter {
        AudioBuffer::new_16k(out)
    } else {
        trim_silence(&AudioBuffer::new_16k(out))
    };
    Ok(Capture { audio, timed_out })
}

fn trim_silence(audio: &AudioBuffer) -> AudioBuffer {
    let threshold = (audio.peak() * 0.05).max(0.005);
    let first = audio
        .samples
        .iter()
        .position(|sample| sample.abs() >= threshold);
    let last = audio
        .samples
        .iter()
        .rposition(|sample| sample.abs() >= threshold);
    match (first, last) {
        (Some(first), Some(last)) if last > first => {
            let start = first.saturating_sub(800);
            let end = (last + 800).min(audio.samples.len());
            AudioBuffer::new_16k(audio.samples[start..end].to_vec())
        }
        _ => audio.clone(),
    }
}

fn onboard(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let parsed = parse_onboard(args)?;
    let models = VoiceModelPaths::resolve();
    let embedder =
        WeSpeakerEmbedder::from_model(&models.speaker().map_err(|error| error.to_string())?)?;
    let vad_model = models.silero_vad().map_err(|error| error.to_string())?;
    let mut vad = VoiceActivityDetector::new(VadConfig::default(), &vad_model)?;
    let mut source = match &parsed.mic_target {
        Some(target) => MicrophoneSource::open_target(parse_target(target))?,
        None => MicrophoneSource::open()?,
    };
    let input_label = source.target_label();
    println!(
        "ONBOARD_INPUT target={} format=16000Hz mono s16 (override with ATLAS_VOICE_MIC_TARGET or --mic-target)",
        input_label
    );
    let _ = std::io::stdout().flush();
    let prompts = [
        "Please say: Atlas, this is my voice.",
        "Please say: Remember my voice for tomorrow morning.",
        "Please say: Please turn on the kitchen light.",
        "Please say: Remind me to call my sister at six.",
        "Please say: The weather is nice today.",
    ];
    if let Some(dir) = &parsed.record_dir {
        std::fs::create_dir_all(dir)?;
    }
    let _ = capture_with_meter(&mut source, 0.4, parsed.timeout, "warmup", false);
    let mut samples = Vec::with_capacity(parsed.samples);
    let mut rms_values = Vec::new();
    let mut peak_values = Vec::new();
    let mut sample_reports = Vec::new();
    for index in 0..parsed.samples {
        let prompt = prompts[index % prompts.len()];
        println!("ONBOARD_PROMPT sample={} text=\"{}\"", index + 1, prompt);
        if !parsed.auto {
            println!(
                "ONBOARD_LISTEN sample={} speak now for {:.1}s input={}",
                index + 1,
                parsed.seconds,
                input_label
            );
        }
        let _ = std::io::stdout().flush();
        if parsed.auto {
            std::thread::sleep(Duration::from_millis(120));
        }
        let label = format!("sample={}", index + 1);
        let captured = capture_with_meter(
            &mut source,
            parsed.seconds,
            parsed.timeout,
            &label,
            !parsed.auto,
        )?;
        if captured.timed_out {
            let received = captured.audio.duration_ms();
            println!(
                "ONBOARD_TIMEOUT sample={} input={} waited={:.1}s received={}ms of {}ms; check the microphone link and speak again",
                index + 1,
                input_label,
                parsed.timeout,
                received,
                (parsed.seconds * 1000.0) as u64
            );
            return Err(format!(
                "onboarding timed out waiting for sample {} from input {} after {:.1}s",
                index + 1,
                input_label,
                parsed.timeout
            )
            .into());
        }
        let overall_rms = captured.audio.rms();
        let overall_peak = captured.audio.peak();
        let captured_ms = captured.audio.duration_ms();
        let sample = if parsed.auto {
            captured.audio
        } else {
            trim_silence(&captured.audio)
        };
        let report = measure_speech_sample(&sample, &mut vad);
        println!(
            "ONBOARD_SAMPLE sample={} overall_rms={:.4} overall_peak={:.4} captured_ms={} speech_rms={:.4} speech_peak={:.4} duration_ms={} speech_ms={} accepted={}",
            index + 1,
            overall_rms,
            overall_peak,
            captured_ms,
            report.rms,
            report.peak,
            report.duration_ms,
            report.speech_ms,
            report.accepts()
        );
        println!(
            "ONBOARD_HEARD sample={}: recorded {:.1}s and detected {:.1}s of speech; overall level {:.4}, peak {:.4}.",
            index + 1,
            captured_ms as f32 / 1000.0,
            report.speech_ms as f32 / 1000.0,
            overall_rms,
            overall_peak
        );
        if let Some(reason) = report.rejection_reason() {
            println!(
                "ONBOARD_REJECT sample={} input={} reason=\"{}\" rms={:.4} peak={:.4} duration_ms={} speech_ms={}",
                index + 1,
                input_label,
                reason,
                overall_rms,
                overall_peak,
                captured_ms,
                report.speech_ms
            );
            println!(
                "ONBOARD_HEARD sample={}: rejected because {}. Silence and room noise cannot enrol a voice.",
                index + 1,
                reason
            );
            if !parsed.auto {
                println!(
                    "ONBOARD_TIMEOUT sample={} input={} no usable speech within {:.1}s: {}",
                    index + 1,
                    input_label,
                    parsed.seconds,
                    reason
                );
            }
            return Err(format!("sample {} rejected: {}", index + 1, reason).into());
        }
        rms_values.push(report.rms);
        peak_values.push(report.peak);
        sample_reports.push(serde_json::json!({
            "rms": report.rms,
            "peak": report.peak,
            "duration_ms": report.duration_ms,
            "speech_ms": report.speech_ms,
            "overall_rms": overall_rms,
            "overall_peak": overall_peak,
            "captured_ms": captured_ms,
            "accepted": report.accepts(),
        }));
        if let Some(dir) = &parsed.record_dir {
            sample.write_wav_file(&dir.join(format!("onboard_sample_{:02}.wav", index + 1)))?;
        }
        samples.push(sample);
    }
    let loudest_rms = rms_values.iter().cloned().fold(0.0_f32, f32::max);
    let loudest_peak = peak_values.iter().cloned().fold(0.0_f32, f32::max);
    let mic_passed = loudest_rms >= 0.01 && loudest_peak >= 0.03;
    println!(
        "MIC_TEST passed={} rms={:.4} peak={:.4}",
        mic_passed, loudest_rms, loudest_peak
    );
    if !mic_passed {
        return Err("microphone test failed; check the input device".into());
    }
    let mic_test = atlas_voice::MicrophoneTestResult {
        passed: mic_passed,
        rms: loudest_rms,
        peak: loudest_peak,
        samples: samples.iter().map(|sample| sample.samples.len()).sum(),
    };
    let profile = VoiceProfile::enroll(&embedder, &samples, &parsed.accent, parsed.threshold)?;
    let mut owner_similarities = Vec::new();
    for (index, sample) in samples.iter().enumerate() {
        let similarity = profile.similarity(&embedder, sample)?;
        println!(
            "ONBOARD_OWNER_SCORE sample={} similarity={:.4}",
            index + 1,
            similarity
        );
        owner_similarities.push(similarity);
    }
    if let Some(parent) = parsed.profile.parent() {
        std::fs::create_dir_all(parent)?;
    }
    profile.save(&parsed.profile)?;
    let enrolled = EnrolledSpeaker::new(
        std::sync::Arc::new(WeSpeakerEmbedder::from_model(&models.speaker()?)?),
        profile.clone(),
    )?;
    println!("ONBOARD_VERIFY_PROMPT text=\"Please say: This is my own voice speaking.\"");
    if !parsed.auto {
        println!(
            "ONBOARD_LISTEN sample=verify speak now for {:.1}s input={}",
            parsed.seconds, input_label
        );
    }
    let _ = std::io::stdout().flush();
    if parsed.auto {
        std::thread::sleep(Duration::from_millis(120));
    }
    let captured_verify = capture_with_meter(
        &mut source,
        parsed.seconds,
        parsed.timeout,
        "verify",
        !parsed.auto,
    )?;
    if captured_verify.timed_out {
        println!(
            "ONBOARD_TIMEOUT sample=verify input={} waited={:.1}s received={}ms of {}ms; check the microphone link and speak again",
            input_label,
            parsed.timeout,
            captured_verify.audio.duration_ms(),
            (parsed.seconds * 1000.0) as u64
        );
        return Err(format!(
            "onboarding timed out waiting for the verify sample from input {} after {:.1}s",
            input_label, parsed.timeout
        )
        .into());
    }
    let verify_overall_rms = captured_verify.audio.rms();
    let verify_overall_peak = captured_verify.audio.peak();
    let verify_captured_ms = captured_verify.audio.duration_ms();
    let verify_sample = if parsed.auto {
        captured_verify.audio
    } else {
        trim_silence(&captured_verify.audio)
    };
    let verify_report = measure_speech_sample(&verify_sample, &mut vad);
    println!(
        "ONBOARD_SAMPLE sample=verify overall_rms={:.4} overall_peak={:.4} captured_ms={} speech_rms={:.4} speech_peak={:.4} duration_ms={} speech_ms={} accepted={}",
        verify_overall_rms,
        verify_overall_peak,
        verify_captured_ms,
        verify_report.rms,
        verify_report.peak,
        verify_report.duration_ms,
        verify_report.speech_ms,
        verify_report.accepts()
    );
    println!(
        "ONBOARD_HEARD sample=verify: recorded {:.1}s and detected {:.1}s of speech; overall level {:.4}, peak {:.4}.",
        verify_captured_ms as f32 / 1000.0,
        verify_report.speech_ms as f32 / 1000.0,
        verify_overall_rms,
        verify_overall_peak
    );
    if let Some(reason) = verify_report.rejection_reason() {
        println!(
            "ONBOARD_REJECT sample=verify input={} reason=\"{}\" rms={:.4} peak={:.4} duration_ms={} speech_ms={}",
            input_label,
            reason,
            verify_overall_rms,
            verify_overall_peak,
            verify_captured_ms,
            verify_report.speech_ms
        );
        println!(
            "ONBOARD_HEARD sample=verify: rejected because {}. Silence and room noise cannot verify a voice.",
            reason
        );
        if !parsed.auto {
            println!(
                "ONBOARD_TIMEOUT sample=verify input={} no usable speech within {:.1}s: {}",
                input_label, parsed.seconds, reason
            );
        }
        return Err(format!("verify sample rejected: {}", reason).into());
    }
    if let Some(dir) = &parsed.record_dir {
        verify_sample.write_wav_file(&dir.join("onboard_verify.wav"))?;
    }
    let verification = enrolled.check(&verify_sample)?;
    let similarity = profile.similarity(&embedder, &verify_sample)?;
    let verdict = if verification.is_owner() {
        format!(
            "accepted as the owner: similarity {:.3} is at or above the {:.2} threshold",
            similarity,
            profile.threshold()
        )
    } else {
        format!(
            "rejected because similarity {:.3} is below the {:.2} threshold",
            similarity,
            profile.threshold()
        )
    };
    println!("ONBOARD_HEARD sample=verify: {verdict}.");
    if let Some(dir) = &parsed.record_dir {
        // Save the recorded microphone samples and the result next to each other.
        verify_sample.write_wav_file(&dir.join("onboard_verify.wav"))?;
    }
    let result = serde_json::json!({
        "ok": verification.is_owner(),
        "profile": parsed.profile.display().to_string(),
        "accent": profile.accent(),
        "threshold": profile.threshold(),
        "embedding_model": profile.embedding_model(),
        "owner_samples": profile.owner_samples(),
        "microphone": {
            "passed": mic_test.passed,
            "rms": mic_test.rms,
            "peak": mic_test.peak,
            "samples": mic_test.samples,
        },
        "rms": rms_values,
        "peak": peak_values,
        "samples": sample_reports,
        "owner_similarities": owner_similarities,
        "verify_sample": {
            "rms": verify_report.rms,
            "peak": verify_report.peak,
            "duration_ms": verify_report.duration_ms,
            "speech_ms": verify_report.speech_ms,
            "overall_rms": verify_overall_rms,
            "overall_peak": verify_overall_peak,
            "captured_ms": verify_captured_ms,
            "accepted": verify_report.accepts(),
        },
        "verify_similarity": similarity,
        "verify_owner": verification.is_owner(),
    });
    if let Some(parent) = parsed.result.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(&parsed.result, serde_json::to_string_pretty(&result)?)?;
    println!(
        "ONBOARD_RESULT ok={} similarity={:.3} threshold={:.2} profile={} result={}",
        verification.is_owner(),
        similarity,
        profile.threshold(),
        parsed.profile.display(),
        parsed.result.display()
    );
    if !verification.is_owner() {
        return Err(
            "live owner verification failed; try again in a quieter place or with more samples"
                .into(),
        );
    }
    Ok(())
}

fn score(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let mut profile_path = default_profile_path();
    let mut wavs = Vec::new();
    let mut index = 0;
    while index < args.len() {
        match args[index].as_str() {
            "--profile" => {
                index += 1;
                profile_path = PathBuf::from(
                    args.get(index)
                        .ok_or_else(|| "--profile requires a value".to_owned())?,
                );
            }
            other => wavs.push(PathBuf::from(other)),
        }
        index += 1;
    }
    if wavs.is_empty() {
        return Err("usage: atlas-voice-live score --profile <profile.json> <wav>...".into());
    }
    let models = VoiceModelPaths::resolve();
    let embedder =
        WeSpeakerEmbedder::from_model(&models.speaker().map_err(|error| error.to_string())?)?;
    let profile = VoiceProfile::load(&profile_path)?;
    for wav in wavs {
        let audio = AudioBuffer::read_wav_file(&wav)?;
        let similarity = profile.similarity(&embedder, &audio)?;
        let verdict = if similarity >= profile.threshold() {
            "owner"
        } else {
            "rejected"
        };
        println!(
            "SPEAKER_SCORE wav={} similarity={:.4} threshold={:.2} verdict={}",
            wav.display(),
            similarity,
            profile.threshold(),
            verdict
        );
    }
    Ok(())
}

struct LoopArgs {
    profile: PathBuf,
    result: PathBuf,
    record_dir: Option<PathBuf>,
    seconds: u64,
    mic_target: Option<String>,
    speaker_target: Option<String>,
    auto_agent: bool,
}

fn parse_loop(args: &[String]) -> Result<LoopArgs, String> {
    let profile = default_profile_path();
    let mut parsed = LoopArgs {
        result: profile.with_extension("live-loop.json"),
        profile,
        record_dir: None,
        seconds: 30,
        mic_target: None,
        speaker_target: None,
        auto_agent: true,
    };
    let mut index = 0;
    while index < args.len() {
        let next = |index: &mut usize, flag: &str| -> Result<String, String> {
            *index += 1;
            args.get(*index)
                .cloned()
                .ok_or_else(|| format!("{flag} requires a value"))
        };
        match args[index].as_str() {
            "--profile" => parsed.profile = PathBuf::from(next(&mut index, "--profile")?),
            "--result" => parsed.result = PathBuf::from(next(&mut index, "--result")?),
            "--record-dir" => {
                parsed.record_dir = Some(PathBuf::from(next(&mut index, "--record-dir")?));
            }
            "--seconds" => {
                parsed.seconds = next(&mut index, "--seconds")?
                    .parse()
                    .map_err(|_| "--seconds must be a number".to_owned())?;
            }
            "--mic-target" => parsed.mic_target = Some(next(&mut index, "--mic-target")?),
            "--speaker-target" => {
                parsed.speaker_target = Some(next(&mut index, "--speaker-target")?);
            }
            "--no-local-agent" => parsed.auto_agent = false,
            other => return Err(format!("unknown argument: {other}")),
        }
        index += 1;
    }
    Ok(parsed)
}

struct LocalAgent {
    chunks: std::collections::VecDeque<AgentChunk>,
    cancelled: bool,
}

impl LocalAgent {
    fn new() -> Self {
        Self {
            chunks: std::collections::VecDeque::new(),
            cancelled: false,
        }
    }
}

impl VoiceAgent for LocalAgent {
    fn start(&mut self, prompt: &str) -> Result<(), VoiceError> {
        self.chunks.clear();
        self.cancelled = false;
        let lower = prompt.to_ascii_lowercase();
        let answer = if lower.contains("hello") || lower == "hi" || lower.contains("hey atlas") {
            "Hello. I am Atlas, and I heard you on the live microphone.".to_owned()
        } else {
            format!("I heard you say: {prompt}.")
        };
        self.chunks.push_back(AgentChunk::Text(answer));
        self.chunks.push_back(AgentChunk::Done);
        Ok(())
    }

    fn poll(&mut self) -> Result<Option<AgentChunk>, VoiceError> {
        if self.cancelled {
            return Ok(None);
        }
        Ok(self.chunks.pop_front())
    }

    fn cancel(&mut self) {
        self.cancelled = true;
        self.chunks.clear();
    }
}

fn event_json(event: &VoiceEvent) -> serde_json::Value {
    let kind = match &event.kind {
        VoiceEventKind::Wake { score } => serde_json::json!({"kind":"wake","score":score}),
        VoiceEventKind::WakeRejected => serde_json::json!({"kind":"wake_rejected"}),
        VoiceEventKind::SpeakerRejected => serde_json::json!({"kind":"speaker_rejected"}),
        VoiceEventKind::Transcript { text } => serde_json::json!({"kind":"transcript","text":text}),
        VoiceEventKind::BargeIn => serde_json::json!({"kind":"barge_in"}),
        VoiceEventKind::AgentCancelled => serde_json::json!({"kind":"agent_cancelled"}),
        VoiceEventKind::Stop => serde_json::json!({"kind":"stop"}),
        VoiceEventKind::SentenceSpoken { text } => {
            serde_json::json!({"kind":"sentence_spoken","text":text})
        }
        VoiceEventKind::SpeechFinished { sentence_count } => {
            serde_json::json!({"kind":"speech_finished","sentence_count":sentence_count})
        }
        VoiceEventKind::StateChanged { state } => {
            serde_json::json!({"kind":"state","state":format!("{state:?}")})
        }
        VoiceEventKind::Muted { indicator } => {
            serde_json::json!({"kind":"muted","indicator":indicator})
        }
        VoiceEventKind::UnrecognizedSpeech => serde_json::json!({"kind":"unrecognized_speech"}),
        VoiceEventKind::RawAudioRetained { path } => {
            serde_json::json!({"kind":"raw_audio_retained","path":path.display().to_string()})
        }
    };
    serde_json::json!({"at_ms": event.at_ms, "event": kind})
}

fn run_loop(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let parsed = parse_loop(args)?;
    let models = VoiceModelPaths::resolve();
    let profile = VoiceProfile::load(&parsed.profile)?;
    let embedder = std::sync::Arc::new(WeSpeakerEmbedder::from_model(&models.speaker()?)?);
    let speaker = EnrolledSpeaker::new(embedder, profile.clone())?;
    let wake_model = WakeModel::load(&models.wake_model()?)?;
    let wake = WakeDetector::new(wake_model, None)?;
    let local_stt = WhisperStt::new(&models)?;
    let local_tts = KokoroTts::new(&models)?;
    let cloud_stt = CloudStt::new("http://127.0.0.1:9/stt", "not-configured", "whisper-1")?;
    let cloud_tts = CloudTts::new("http://127.0.0.1:9/tts", "not-configured", "tts-1", "alloy")?;
    let engines = VoiceEngines {
        local_stt: Box::new(local_stt),
        cloud_stt: Box::new(cloud_stt),
        local_tts: Box::new(local_tts),
        cloud_tts: Box::new(cloud_tts),
    };
    let output: Box<dyn atlas_voice::AudioOutput> = match &parsed.speaker_target {
        Some(target) => Box::new(CommandAudioOutput::with_target(parse_target(target))),
        None => Box::new(CommandAudioOutput::new()),
    };
    let config = VoiceConfig {
        models_dir: models.root().to_path_buf(),
        retain_raw_audio: parsed.record_dir.is_some(),
        raw_audio_dir: parsed.record_dir.clone(),
        max_session_ms: parsed.seconds * 1_000,
        duck_audio: false,
        ..VoiceConfig::default()
    };
    let mut pipeline = VoicePipeline::new(
        config,
        wake,
        speaker,
        engines,
        output,
        Box::new(NoopDucker),
        KnownSecrets::new(),
    )?;
    let mut source = match &parsed.mic_target {
        Some(target) => MicrophoneSource::open_target(parse_target(target))?,
        None => MicrophoneSource::open()?,
    };
    let mut agent = LocalAgent::new();
    let mut events = Vec::new();
    let report = pipeline.run_session_observed(&mut source, &mut agent, &mut |event| {
        let value = event_json(event);
        println!("LIVE_EVENT {}", value);
        let _ = std::io::stdout().flush();
        events.push(value);
    })?;
    let result = serde_json::json!({
        "events": events,
        "transcripts": report.transcripts,
        "spoken_sentences": report.spoken_sentences,
        "states_seen": report.states_seen.iter().map(|state| format!("{state:?}")).collect::<Vec<_>>(),
        "duck_events": report.duck_events,
        "barge_in_count": report.barge_in_count,
        "stop_count": report.stop_count,
        "output_played_samples": report.output_played_samples,
        "raw_audio_saved": report.raw_audio_saved.as_ref().map(|path| path.display().to_string()),
    });
    if let Some(parent) = parsed.result.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(&parsed.result, serde_json::to_string_pretty(&result)?)?;
    println!(
        "LIVE_LOOP_RESULT events={} transcripts={} spoken={} played_samples={} result={}",
        result["events"]
            .as_array()
            .map(|events| events.len())
            .unwrap_or(0),
        report.transcripts.len(),
        report.spoken_sentences.len(),
        report.output_played_samples,
        parsed.result.display()
    );
    Ok(())
}
