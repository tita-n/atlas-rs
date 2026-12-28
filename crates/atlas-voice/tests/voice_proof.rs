//! Phase 6 recorded-audio proof: drives WAV fixtures through the full voice
//! loop and prints measured metrics before `PHASE6_VOICE_PROOF_PASS`.

use std::path::{Path, PathBuf};

use atlas_core::state::AssistantState;
use atlas_keep::KnownSecrets;
use atlas_voice::{
    AgentChunk, AudioBuffer, BufferSource, CloudStt, CloudTts, EspeakTts, LatencyAccuracy,
    RecordingDucker, ScriptedAgent, TemplateStt, VirtualOutput, VoiceConfig, VoiceEngines,
    VoiceEventKind, VoicePipeline, VoiceProfile, WakeDetector, WakeModel,
};

const HOLD_OUT_POSITIVES: [&str; 4] = [
    "test_pos_hey_atlas_01",
    "test_pos_hey_atlas_02",
    "test_pos_hey_atlas_03",
    "test_pos_hey_atlas_04",
];

const HOLD_OUT_NEGATIVES: [&str; 11] = [
    "test_neg_a_glass",
    "test_neg_atlas_shrugged",
    "test_neg_hey_at_last",
    "test_neg_hey_what_time",
    "test_neg_noise",
    "test_neg_silence",
    "test_neg_small_talk",
    "barge_background",
    "command_what_time",
    "command_turn_on_lights",
    "command_hello",
];

fn fixture_path(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/audio")
        .join(format!("{name}.wav"))
}

fn fixture(name: &str) -> AudioBuffer {
    AudioBuffer::read_wav_file(&fixture_path(name)).expect("proof fixture wav")
}

fn duration_ms(audio: &AudioBuffer) -> u64 {
    audio.samples.len() as u64 * 1000 / audio.sample_rate as u64
}

fn wake_model() -> WakeModel {
    WakeModel::from_json(include_str!("../models/hey-atlas.wake.json")).expect("wake model")
}

fn sensed_wake(model: &WakeModel, audio: &AudioBuffer) -> bool {
    let mut detector = WakeDetector::new(model.clone(), None).expect("wake detector");
    let mut at_ms = 0_u64;
    for chunk in audio.samples.chunks(320) {
        let mut block = chunk.to_vec();
        if block.len() < 320 {
            block.resize(320, 0.0);
        }
        if !detector.push(&block, at_ms).is_empty() {
            return true;
        }
        at_ms += 20;
    }
    false
}

fn local_stt() -> TemplateStt {
    let mut stt = TemplateStt::new().expect("template stt");
    for (name, text) in [
        ("template_what_time", "what time is it"),
        ("template_turn_on_lights", "turn on the lights"),
        ("template_hello", "hello atlas"),
        ("template_stop", "atlas stop"),
    ] {
        stt.add_template(text, &fixture(name)).expect("template");
    }
    stt
}

fn enrolled_profile() -> VoiceProfile {
    VoiceProfile::enroll(
        &[
            fixture("enroll_owner_01"),
            fixture("enroll_owner_02"),
            fixture("enroll_owner_03"),
        ],
        "American",
        0.45,
    )
    .expect("voice profile")
}

fn make_pipeline(agent_chunks: Vec<AgentChunk>) -> (VoicePipeline, RecordingDucker, ScriptedAgent) {
    let wake = WakeDetector::new(wake_model(), None).expect("wake detector");
    let profile = enrolled_profile();
    let cloud_stt =
        CloudStt::new("http://127.0.0.1:9/stt", "sk-proof", "whisper-1").expect("cloud stt");
    let cloud_tts =
        CloudTts::new("http://127.0.0.1:9/tts", "sk-proof", "tts-1", "alloy").expect("cloud tts");
    let engines = VoiceEngines {
        local_stt: Box::new(local_stt()),
        cloud_stt: Box::new(cloud_stt),
        local_tts: Box::new(EspeakTts::new()),
        cloud_tts: Box::new(cloud_tts),
    };
    let ducker = RecordingDucker::new();
    let ducker_clone = ducker.clone();
    let pipeline = VoicePipeline::new(
        VoiceConfig {
            muted: false,
            duck_audio: true,
            retain_raw_audio: false,
            engine_setting: LatencyAccuracy::PreferLatency,
            ..VoiceConfig::default()
        },
        wake,
        profile,
        engines,
        Box::new(VirtualOutput::new()),
        Box::new(ducker),
        KnownSecrets::new(),
    )
    .expect("pipeline");
    (pipeline, ducker_clone, ScriptedAgent::new(agent_chunks))
}

fn session_parts(parts: &[(&str, u64)]) -> (AudioBuffer, Vec<(String, u64)>) {
    let mut all = AudioBuffer::silence(300).samples;
    let mut starts = Vec::new();
    for (name, gap_after) in parts {
        let audio = fixture(name);
        starts.push(((*name).to_owned(), all.len() as u64 * 1000 / 16_000));
        all.extend_from_slice(&audio.samples);
        let silence = AudioBuffer::silence(*gap_after);
        all.extend_from_slice(&silence.samples);
    }
    (AudioBuffer::new_16k(all), starts)
}

#[test]
fn recorded_wav_voice_proof_metrics() {
    let model = wake_model();
    let mut missed = 0_usize;
    for name in HOLD_OUT_POSITIVES {
        let audio = fixture(name);
        if !sensed_wake(&model, &audio) {
            missed += 1;
            println!("PHASE6_WAKE_MISS={name}");
        }
    }
    let positive_count = HOLD_OUT_POSITIVES.len();
    let miss_rate = missed as f64 / positive_count as f64;

    let mut false_wakes = 0_usize;
    let mut negative_ms = 0_u64;
    for name in HOLD_OUT_NEGATIVES {
        let audio = fixture(name);
        negative_ms += duration_ms(&audio);
        if sensed_wake(&model, &audio) {
            false_wakes += 1;
            println!("PHASE6_FALSE_WAKE={name}");
        }
    }
    let negative_hours = negative_ms as f64 / 3_600_000.0;
    let false_wakes_per_hour = if negative_hours > 0.0 {
        false_wakes as f64 / negative_hours
    } else {
        0.0
    };
    println!(
        "PHASE6_WAKE_PHRASE=\"{}\" THRESHOLD={:.2} CONTEXT_FRAMES={}",
        model.phrase, model.threshold, model.context_frames
    );
    println!("PHASE6_WAKE_POSITIVES={positive_count} MISSED={missed} MISS_RATE={miss_rate:.3}");
    println!(
        "PHASE6_WAKE_NEGATIVES={} DURATION_S={:.2} FALSE_WAKES={false_wakes} FALSE_WAKES_PER_HOUR={false_wakes_per_hour:.3}",
        HOLD_OUT_NEGATIVES.len(),
        negative_ms as f64 / 1000.0
    );
    assert_eq!(missed, 0, "held-out wake positives must not be missed");
    assert_eq!(
        false_wakes, 0,
        "held-out negatives must not wake the device"
    );

    // Full loop: recorded wake word, recorded owner command, streamed agent
    // chunks, narration-only sentence TTS, local playback drain.
    let (mut pipeline, ducker, mut agent) = make_pipeline(vec![
        AgentChunk::Text("The time is ten o'clock. ".to_owned()),
        AgentChunk::Reasoning("hidden chain of thought".to_owned()),
        AgentChunk::ToolCall("get_time()".to_owned()),
        AgentChunk::Text("It is a sunny day. ".to_owned()),
        AgentChunk::Done,
    ]);
    let (session, _starts) = session_parts(&[("wake_owner", 700), ("command_what_time", 1600)]);
    let mut source = BufferSource::new(session).expect("source");
    let report = pipeline
        .run_session(&mut source, &mut agent)
        .expect("full loop");
    let eos_ms = report
        .eos_to_first_spoken_ms
        .expect("EOS to first spoken sentence must be measured");
    println!("PHASE6_TRANSCRIPT={:?}", report.transcripts);
    println!("PHASE6_SPOKEN_SENTENCES={:?}", report.spoken_sentences);
    println!("PHASE6_DUCK_EVENTS={:?}", ducker.calls());
    println!("PHASE6_EOS_TO_FIRST_SPOKEN_MS={eos_ms}");
    assert_eq!(report.transcripts, vec!["what time is it".to_owned()]);
    assert_eq!(
        report.spoken_sentences,
        vec!["The time is ten o'clock.", "It is a sunny day."]
    );
    assert!(report.raw_audio_saved.is_none());
    assert!(report.output_played_samples > 0);
    assert_eq!(ducker.calls(), vec![true, false]);
    assert!(report.states_seen.contains(&AssistantState::Speaking));
    assert_eq!(report.states_seen.last(), Some(&AssistantState::Idle));
    assert!(
        eos_ms < 1_000,
        "EOS to first spoken word must stay under 1 s"
    );

    // Impostor wake is rejected before listening starts.
    let (mut guard_pipeline, _guard_ducker, mut guard_agent) =
        make_pipeline(vec![AgentChunk::Done]);
    let (impostor_session, _) =
        session_parts(&[("wake_impostor", 700), ("command_impostor", 1600)]);
    let mut source = BufferSource::new(impostor_session).expect("source");
    let guard_report = guard_pipeline
        .run_session(&mut source, &mut guard_agent)
        .expect("impostor session");
    assert!(guard_report.transcripts.is_empty());
    assert!(guard_report
        .events
        .iter()
        .any(|event| matches!(event.kind, VoiceEventKind::SpeakerRejected)));
    println!("PHASE6_IMPOSTOR_REJECTED=true");

    // Barge-in: background talk and a cough are rejected; the owner saying
    // "Atlas, stop" stops playback and cancels the agent.
    let (mut barge_pipeline, _barge_ducker, mut barge_agent) = make_pipeline(vec![
        AgentChunk::Text(
            "The time is ten o'clock. Today is Monday and the weather is clear. ".to_owned(),
        ),
        AgentChunk::Text(
            "Your first meeting starts at nine. Your second meeting starts at eleven. ".to_owned(),
        ),
        AgentChunk::Text(
            "There are no urgent messages. I will remind you before lunch. ".to_owned(),
        ),
        AgentChunk::Text("Have a good day and drive safely. ".to_owned()),
        AgentChunk::Done,
    ]);
    let (barge_session, starts) = session_parts(&[
        ("wake_owner", 700),
        ("command_what_time", 800),
        ("barge_background", 100),
        ("barge_cough", 200),
        ("barge_owner_stop", 1600),
    ]);
    let stop_onset_ms = starts
        .iter()
        .find(|(name, _)| name == "barge_owner_stop")
        .map(|(_, start)| *start)
        .expect("stop start");
    let mut source = BufferSource::new(barge_session).expect("source");
    let barge_report = barge_pipeline
        .run_session(&mut source, &mut barge_agent)
        .expect("barge session");
    let barge_at = barge_report
        .events
        .iter()
        .find(|event| matches!(event.kind, VoiceEventKind::BargeIn))
        .map(|event| event.at_ms)
        .expect("barge-in event");
    let stop_at = barge_report
        .events
        .iter()
        .find(|event| matches!(event.kind, VoiceEventKind::Stop))
        .map(|event| event.at_ms)
        .expect("stop event");
    let barge_latency_ms = barge_at.saturating_sub(stop_onset_ms);
    let stop_latency_ms = stop_at.saturating_sub(stop_onset_ms);
    println!("PHASE6_BARGE_IN_COUNT={}", barge_report.barge_in_count);
    println!("PHASE6_STOP_COUNT={}", barge_report.stop_count);
    println!("PHASE6_AGENT_CANCELLED={}", barge_report.agent_cancelled);
    println!("PHASE6_BARGE_IN_STOP_LATENCY_MS={barge_latency_ms}");
    println!("PHASE6_STOP_EVENT_LATENCY_MS={stop_latency_ms}");
    assert_eq!(barge_report.barge_in_count, 1);
    assert_eq!(barge_report.stop_count, 1);
    assert!(barge_report.agent_cancelled);
    assert!(barge_report.spoken_sentences.len() < 4);
    assert!(barge_latency_ms > 0);

    println!("PHASE6_VOICE_PROOF_PASS");
}
