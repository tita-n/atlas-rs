use std::sync::{Arc, Mutex};
use std::thread;

use atlas_guard::dangerous_approval::{VoiceVerification, VoiceVerifier};
use atlas_keep::KnownSecrets;
mod common;

use atlas_voice::{
    measure_speech_sample, onboard, test_microphone, AgentChunk, AudioBuffer, AudioSource,
    BufferSource, CloudStt, CloudTts, EngineKind, EnrolledSpeaker, FeatureConfig, KokoroTts,
    LatencyAccuracy, LogMel, NarrationFilter, RecordingDucker, ScriptedAgent, SentenceStreamer,
    SmartTurn, SpeakerVerification, SpeechSynthesizer, SpeechToText, TurnConfig, TurnDecision,
    VadConfig, VirtualOutput, VoiceActivityDetector, VoiceAgent, VoiceConfig, VoiceEngines,
    VoiceEventKind, VoicePipeline, VoiceProfile, WakeDetector, WakeModel,
};
use common::{embedder, enrolled_speaker, fixture, local_stt, local_tts, models};
use std::io::{Read, Write};
use std::net::TcpListener;

fn wake_model() -> WakeModel {
    WakeModel::from_json(include_str!("../models/hey-atlas.wake.json")).expect("wake model")
}

fn cloud_stub_engines() -> (CloudStt, CloudTts) {
    let stt = CloudStt::new("http://127.0.0.1:9/stt", "sk-test", "whisper-1").expect("cloud stt");
    let tts =
        CloudTts::new("http://127.0.0.1:9/tts", "sk-test", "tts-1", "alloy").expect("cloud tts");
    (stt, tts)
}

fn session_parts(parts: &[(&str, u64)]) -> AudioBuffer {
    let mut all = AudioBuffer::silence(300).samples;
    for (name, gap_after) in parts {
        let audio = fixture(name);
        all.extend_from_slice(&audio.samples);
        let silence = AudioBuffer::silence(*gap_after);
        all.extend_from_slice(&silence.samples);
    }
    AudioBuffer::new_16k(all)
}

fn make_pipeline(
    config: VoiceConfig,
    agent_chunks: Vec<AgentChunk>,
) -> (VoicePipeline, RecordingDucker, ScriptedAgent) {
    let wake = WakeDetector::new(wake_model(), None).expect("wake detector");
    let speaker = enrolled_speaker();
    let (cloud_stt, cloud_tts) = cloud_stub_engines();
    let engines = VoiceEngines {
        local_stt: Box::new(local_stt()),
        cloud_stt: Box::new(cloud_stt),
        local_tts: local_tts(),
        cloud_tts: Box::new(cloud_tts),
    };
    let ducker = RecordingDucker::new();
    let ducker_clone = ducker.clone();
    let pipeline = VoicePipeline::new(
        config,
        wake,
        speaker,
        engines,
        Box::new(VirtualOutput::new()),
        Box::new(ducker),
        KnownSecrets::new(),
    )
    .expect("pipeline");
    (pipeline, ducker_clone, ScriptedAgent::new(agent_chunks))
}

#[test]
fn wav_fixtures_are_16k_mono_and_round_trip() {
    let audio = fixture("test_pos_hey_atlas_01");
    assert_eq!(audio.sample_rate, 16_000);
    assert!(audio.duration_ms() > 500);
    let bytes = audio.encode_wav().expect("encode wav");
    let round_trip = AudioBuffer::read_wav_bytes(&bytes).expect("decode wav");
    assert_eq!(round_trip.samples.len(), audio.samples.len());
    assert!((round_trip.rms() - audio.rms()).abs() < 0.01);
    let resampled = fixture("enroll_owner_01")
        .resample(22_050)
        .expect("resample");
    let back = resampled.resample(16_000).expect("resample back");
    assert_eq!(back.sample_rate, 16_000);
    assert!(back.duration_ms() > 900);
}

#[test]
fn frontend_reduces_echo_and_noise_and_vad_separates_speech() {
    let mut audio = atlas_voice::AudioFrontEnd::new();
    let mut echo_canceller = atlas_voice::EchoCanceller::new(256, 0.8);
    let reference: Vec<f32> = (0..8_000)
        .map(|index| (2.0 * std::f32::consts::PI * 220.0 * index as f32 / 16_000.0).sin() * 0.3)
        .collect();
    let mut echo_input = Vec::new();
    let mut echo_output = Vec::new();
    for (index, far) in reference.iter().enumerate() {
        let near = (far * 0.6) + if index % 80 == 0 { 0.05 } else { 0.0 };
        echo_input.push(near);
        echo_output.push(echo_canceller.process(near, *far));
    }
    let input_energy: f32 = echo_input.iter().map(|sample| sample * sample).sum();
    let output_energy: f32 = echo_output.iter().map(|sample| sample * sample).sum();
    assert!(
        output_energy < input_energy * 0.25,
        "echo energy {output_energy} should be much lower than {input_energy}"
    );

    let noise = AudioBuffer::new_16k(
        (0..16_000)
            .map(|index| {
                let phase = index as f32 * 12.9898;
                (phase.sin() * 43_758.547).fract() * 0.04
            })
            .collect(),
    );
    let cleaned = audio.process_block(&noise.samples, &[]);
    let noise_after = AudioBuffer::new_16k(cleaned).rms();
    assert!(noise_after < noise.rms());

    let speech = fixture("command_what_time");
    let silero = models().silero_vad().expect("Silero VAD model");
    let mut vad = VoiceActivityDetector::new(VadConfig::default(), &silero).expect("VAD");
    let mut started = false;
    let mut ended = false;
    let mut block = vec![0.0_f32; 320];
    let mut source = BufferSource::new(
        AudioBuffer::concat(
            &[
                &AudioBuffer::silence(300),
                &speech,
                &AudioBuffer::silence(500),
            ],
            0,
        )
        .expect("session"),
    )
    .expect("source");
    loop {
        let read = source.read_block(&mut block).expect("read");
        if read == 0 {
            break;
        }
        let result = vad.process(&block[..read]);
        started |= result.started;
        ended |= result.ended;
    }
    assert!(started, "speech start should be detected");
    assert!(ended, "speech end should be detected");
}

#[test]
fn wake_model_meets_held_out_thresholds_and_is_configurable() {
    let model = wake_model();
    assert!(model.phrase.contains("Atlas"));
    let mut detector = WakeDetector::new(model.clone(), None).expect("detector");
    let positive = fixture("test_pos_hey_atlas_03");
    let mut triggered = false;
    for (index, block) in positive.samples.chunks(320).enumerate() {
        if !detector.push(block, index as u64 * 20).is_empty() {
            triggered = true;
        }
    }
    assert!(triggered, "held-out positive should wake");
    let strict = WakeDetector::new(model.clone(), Some(1.0)).expect("strict detector");
    let mut strict_triggered = false;
    let mut strict = strict;
    for (index, block) in positive.samples.chunks(320).enumerate() {
        if !strict.push(block, index as u64 * 20).is_empty() {
            strict_triggered = true;
        }
    }
    assert!(!strict_triggered, "higher threshold should block this clip");
    let mut renamed = model.clone();
    renamed.phrase = "Atlas".to_owned();
    let renamed = WakeDetector::new(renamed, None).expect("renamed detector");
    assert_eq!(renamed.phrase(), "Atlas");
}

#[test]
fn speaker_enrolment_verifies_owner_and_rejects_impostor_with_corrections() {
    let speaker = enrolled_speaker();
    let profile = speaker.profile();
    assert_eq!(profile.accent(), "American");
    assert_eq!(profile.owner_samples(), 3);
    let owner = speaker
        .check(&fixture("command_what_time"))
        .expect("owner check");
    let impostor = speaker
        .check(&fixture("command_kokoro_impostor"))
        .expect("impostor check");
    println!("speaker sim owner={owner:?} impostor={impostor:?}");
    assert!(owner.is_owner(), "owner should verify");
    assert!(!impostor.is_owner(), "impostor should be rejected");
    let guard_verification =
        speaker.verify(&fixture("command_what_time").encode_wav().expect("wav"));
    assert_eq!(guard_verification, VoiceVerification::VerifiedOwner);
    assert_eq!(speaker.verify(b"not a wav"), VoiceVerification::Unavailable);

    let mut corrected = speaker.clone();
    let impostor_audio = fixture("command_kokoro_impostor");
    let outcome = corrected
        .apply_correction(&impostor_audio, true)
        .expect("owner correction");
    assert!(!outcome.before.is_owner());
    assert!(
        outcome.after.is_owner(),
        "owner correction should update the profile"
    );
    let mut negative = speaker.clone();
    let outcome = negative
        .apply_correction(&fixture("command_what_time"), false)
        .expect("negative correction");
    assert!(outcome.before.is_owner());
    assert!(
        !outcome.after.is_owner(),
        "negative correction should reject the sample"
    );
}

#[test]
fn turn_detection_waits_through_thinking_pauses_and_enforces_maximum() {
    let smart_turn = models().smart_turn().expect("Smart Turn model");
    let mut turn = SmartTurn::new(
        TurnConfig {
            base_silence_ms: 700,
            thinking_pause_ms: 1_500,
            max_turn_ms: 30_000,
            model_threshold: 0.5,
        },
        &smart_turn,
    )
    .expect("turn");
    let audio = fixture("command_what_time");
    assert_eq!(
        turn.evaluate(1_000, 699, &audio.samples)
            .expect("turn evaluation"),
        TurnDecision::Continue
    );
    assert_eq!(
        turn.evaluate(1_000, 1_500, &audio.samples)
            .expect("turn evaluation"),
        TurnDecision::Finished
    );
    assert_eq!(
        turn.evaluate(30_000, 0, &audio.samples)
            .expect("turn evaluation"),
        TurnDecision::MaxReached
    );
}

#[test]
fn narration_streams_sentences_and_skips_reasoning_code_and_secrets() {
    let mut streamer = SentenceStreamer::new();
    let first = streamer.push("The time is ten. It is sunny! ", false);
    assert_eq!(first, vec!["The time is ten.", "It is sunny!"]);
    let tail = streamer.push("Done", true);
    assert_eq!(tail, vec!["Done"]);
    let filter = NarrationFilter::default();
    let mut known = KnownSecrets::new();
    known.add("KEEP-SECRET-42");
    assert!(filter.speakable("The time is ten.", &known).is_some());
    assert!(filter.speakable("```fn main() {}```", &known).is_none());
    assert!(filter.speakable("tool call: read_file", &known).is_none());
    assert!(filter
        .speakable("reasoning: checking files", &known)
        .is_none());
    assert!(filter
        .speakable("The key is KEEP-SECRET-42", &known)
        .is_none());
    assert!(filter.speakable("1313 1313 1313 1313", &known).is_none());
}

#[test]
fn onboarding_sets_safe_word_and_password_tests_microphone_and_enrols_voice() {
    struct FakeSink {
        calls: usize,
        lengths: Vec<usize>,
    }
    impl atlas_voice::SudoPasswordSink for FakeSink {
        fn store_sudo_password(
            &mut self,
            password: &atlas_guard::sudo_password::SudoPassword,
        ) -> Result<(), String> {
            self.calls += 1;
            self.lengths.push(password.byte_len());
            Ok(())
        }
    }
    let samples = vec![
        fixture("enroll_owner_01"),
        fixture("enroll_owner_02"),
        fixture("enroll_owner_03"),
    ];
    let mut sink = FakeSink {
        calls: 0,
        lengths: Vec::new(),
    };
    let mut microphone = BufferSource::new(fixture("enroll_owner_01")).expect("source");
    let speaker_model = embedder();
    let result = onboard(
        speaker_model.as_ref(),
        &samples,
        "American",
        "red fox",
        "correct horse battery staple",
        &mut sink,
        &mut microphone,
    )
    .expect("onboard");
    assert!(result.safe_word_set);
    assert!(result.sudo_password_set);
    assert!(result.microphone.passed);
    let enrolled = EnrolledSpeaker::new(speaker_model, result.profile.clone()).expect("speaker");
    assert!(enrolled
        .check(&fixture("command_what_time"))
        .expect("check")
        .is_owner());
    assert_eq!(sink.calls, 1);
    assert_eq!(sink.lengths, vec!["correct horse battery staple".len()]);
    let debug = format!("{result:?}");
    assert!(!debug.contains("correct horse battery staple"));
    assert!(!debug.contains("red fox"));

    let mut silence = BufferSource::new(AudioBuffer::silence(1_200)).expect("silence");
    let mic = test_microphone(&mut silence).expect("mic test");
    assert!(!mic.passed);
    let mut sink = FakeSink {
        calls: 0,
        lengths: Vec::new(),
    };
    let mut silence = BufferSource::new(AudioBuffer::silence(1_200)).expect("silence");
    let second_model = embedder();
    assert!(onboard(
        second_model.as_ref(),
        &samples,
        "American",
        "red fox",
        "correct horse battery staple",
        &mut sink,
        &mut silence,
    )
    .is_err());
}

#[test]
fn local_template_stt_recognizes_recorded_commands_and_rejects_noise() {
    let mut stt = local_stt();
    let what = stt
        .transcribe(&fixture("command_what_time"))
        .expect("what time");
    println!("stt what={what:?}");
    assert_eq!(what.text, "what time is it");
    let lights = stt
        .transcribe(&fixture("command_turn_on_lights"))
        .expect("lights");
    println!("stt lights={lights:?}");
    assert_eq!(lights.text, "turn on the lights");
    let stop = stt.transcribe(&fixture("barge_owner_stop")).expect("stop");
    println!("stt stop={stop:?}");
    assert_eq!(stop.text, "atlas stop");
    assert!(stt.transcribe(&fixture("test_neg_noise")).is_err());
    assert!(stt.transcribe(&fixture("test_neg_silence")).is_err());
}

#[test]
fn kokoro_tts_produces_playable_16k_audio() {
    let mut tts = KokoroTts::new(&models()).expect("Kokoro TTS");
    let audio = tts.synthesize("The time is ten o'clock.").expect("tts");
    assert_eq!(audio.sample_rate, 16_000);
    assert!(audio.duration_ms() > 300);
    assert!(audio.rms() > 0.005);
    assert_eq!(tts.engine_id(), "local-kokoro");
}

fn spawn_http_mock(
    response_body: Vec<u8>,
    content_type: &str,
) -> (String, Arc<Mutex<Vec<String>>>, thread::JoinHandle<()>) {
    let content_type = content_type.to_owned();
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let captured = Arc::new(Mutex::new(Vec::new()));
    let captured_for_thread = Arc::clone(&captured);
    let handle = thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept");
        let mut request = Vec::new();
        let mut buffer = [0_u8; 4096];
        let header_end;
        loop {
            let read = stream.read(&mut buffer).expect("read");
            if read == 0 {
                return;
            }
            request.extend_from_slice(&buffer[..read]);
            if let Some(index) = request.windows(4).position(|window| window == b"\r\n\r\n") {
                header_end = index + 4;
                break;
            }
        }
        let headers = String::from_utf8_lossy(&request[..header_end]).to_string();
        let content_length: usize = headers
            .lines()
            .find_map(|line| {
                let lower = line.to_ascii_lowercase();
                lower
                    .strip_prefix("content-length:")
                    .map(|value| value.trim().parse().unwrap_or(0))
            })
            .unwrap_or(0);
        while request.len() < header_end + content_length {
            let read = stream.read(&mut buffer).expect("read body");
            if read == 0 {
                break;
            }
            request.extend_from_slice(&buffer[..read]);
        }
        captured_for_thread.lock().expect("lock").push(headers);
        let reply = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            response_body.len()
        );
        stream.write_all(reply.as_bytes()).expect("reply headers");
        stream.write_all(&response_body).expect("reply body");
    });
    (format!("http://{addr}/v1/audio"), captured, handle)
}

#[test]
fn cloud_engines_use_http_and_redact_keys() {
    let (endpoint, headers, handle) =
        spawn_http_mock(b"{\"text\":\"hello atlas\"}".to_vec(), "application/json");
    let mut stt = CloudStt::new(endpoint, "sk-secret-stt", "whisper-1").expect("cloud stt");
    let transcript = stt
        .transcribe(&fixture("command_hello"))
        .expect("cloud transcript");
    assert_eq!(transcript.text, "hello atlas");
    handle.join().expect("server");
    let headers = headers.lock().expect("headers").join("\n");
    assert!(headers
        .to_ascii_lowercase()
        .contains("authorization: bearer sk-secret-stt"));
    assert!(format!("{stt:?}").contains("REDACTED"));
    assert!(!format!("{stt:?}").contains("sk-secret-stt"));

    let audio = AudioBuffer::new_16k(vec![0.1; 1600]);
    let wav = audio.encode_wav().expect("wav");
    let (endpoint, headers, handle) = spawn_http_mock(wav, "audio/wav");
    let mut tts = CloudTts::new(endpoint, "sk-secret-tts", "tts-1", "alloy").expect("cloud tts");
    let spoken = tts.synthesize("hello").expect("cloud tts audio");
    assert_eq!(spoken.sample_rate, 16_000);
    assert!(spoken.duration_ms() >= 100);
    handle.join().expect("server");
    let headers = headers.lock().expect("headers").join("\n");
    assert!(headers
        .to_ascii_lowercase()
        .contains("authorization: bearer sk-secret-tts"));
    assert!(format!("{tts:?}").contains("REDACTED"));
    assert!(!format!("{tts:?}").contains("sk-secret-tts"));
}

#[test]
fn engine_latency_accuracy_setting_selects_local_or_cloud() {
    assert_eq!(
        LatencyAccuracy::PreferLatency.choose(true, true),
        Some(EngineKind::Local)
    );
    assert_eq!(
        LatencyAccuracy::Balanced.choose(false, true),
        Some(EngineKind::Cloud)
    );
    assert_eq!(
        LatencyAccuracy::PreferAccuracy.choose(true, true),
        Some(EngineKind::Cloud)
    );
    assert_eq!(LatencyAccuracy::PreferLatency.choose(false, false), None);
}

#[test]
fn pipeline_runs_recorded_wake_command_agent_and_streamed_sentences() {
    let config = VoiceConfig {
        muted: false,
        duck_audio: true,
        retain_raw_audio: false,
        ..VoiceConfig::default()
    };
    let (mut pipeline, ducker, mut agent) = make_pipeline(
        config,
        vec![
            AgentChunk::Text("The time is ten o'clock. ".to_owned()),
            AgentChunk::Reasoning("hidden chain of thought".to_owned()),
            AgentChunk::ToolCall("get_time()".to_owned()),
            AgentChunk::Text("It is a sunny day. ".to_owned()),
            AgentChunk::Done,
        ],
    );
    let session = session_parts(&[("wake_owner", 700), ("command_what_time", 1600)]);
    let mut source = BufferSource::new(session).expect("source");
    let report = pipeline
        .run_session(&mut source, &mut agent)
        .expect("session");
    println!("pipeline report={report:?}");
    assert_eq!(report.transcripts, vec!["what time is it".to_owned()]);
    assert_eq!(agent.prompts(), &["what time is it".to_owned()]);
    assert_eq!(
        report.spoken_sentences,
        vec!["The time is ten o'clock.", "It is a sunny day."]
    );
    assert!(report
        .events
        .iter()
        .any(|event| matches!(event.kind, VoiceEventKind::SentenceSpoken { .. })));
    assert!(report.eos_to_first_spoken_ms.is_some());
    assert!(report.output_played_samples > 0);
    assert!(report
        .states_seen
        .contains(&atlas_core::state::AssistantState::Listening));
    assert!(report
        .states_seen
        .contains(&atlas_core::state::AssistantState::Thinking));
    assert!(report
        .states_seen
        .contains(&atlas_core::state::AssistantState::Speaking));
    assert_eq!(
        report.states_seen.last(),
        Some(&atlas_core::state::AssistantState::Idle)
    );
    assert_eq!(report.duck_events, vec![true, false]);
    assert_eq!(ducker.calls(), vec![true, false]);
    assert!(report.raw_audio_saved.is_none());
}

#[test]
fn pipeline_rejects_non_owner_voice_and_handles_barge_in_and_stop() {
    let config = VoiceConfig::default();
    let (mut pipeline, _ducker, mut agent) = make_pipeline(config.clone(), vec![AgentChunk::Done]);
    let impostor_session = session_parts(&[("wake_owner", 700), ("command_kokoro_impostor", 1600)]);
    let mut source = BufferSource::new(impostor_session).expect("source");
    let report = pipeline
        .run_session(&mut source, &mut agent)
        .expect("impostor session");
    assert!(report.transcripts.is_empty());
    assert!(
        agent.prompts().is_empty(),
        "impostor command must not reach the agent"
    );
    assert!(report
        .events
        .iter()
        .any(|event| matches!(event.kind, VoiceEventKind::SpeakerRejected)));
    assert!(!report
        .events
        .iter()
        .any(|event| matches!(event.kind, VoiceEventKind::Transcript { .. })));

    let chunks = vec![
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
    ];
    let (mut pipeline, _ducker, mut agent) = make_pipeline(config, chunks);
    let session = session_parts(&[
        ("wake_owner", 700),
        ("command_what_time", 800),
        ("barge_owner_stop", 1600),
    ]);
    let mut source = BufferSource::new(session).expect("source");
    let report = pipeline
        .run_session(&mut source, &mut agent)
        .expect("barge session");
    println!("barge report={report:?}");
    assert_eq!(report.barge_in_count, 1);
    assert_eq!(report.stop_count, 1);
    assert!(report.agent_cancelled);
    assert!(agent.was_cancelled());
    assert!(report
        .events
        .iter()
        .any(|event| matches!(event.kind, VoiceEventKind::BargeIn)));
    assert!(report
        .events
        .iter()
        .any(|event| matches!(event.kind, VoiceEventKind::Stop)));
    assert!(report
        .events
        .iter()
        .any(|event| matches!(event.kind, VoiceEventKind::AgentCancelled)));
    assert!(report.spoken_sentences.len() < 4);
    assert_eq!(
        report.states_seen.last(),
        Some(&atlas_core::state::AssistantState::Idle)
    );
}

#[test]
fn pipeline_mute_retention_and_visible_indicator() {
    let config = VoiceConfig {
        muted: true,
        ..VoiceConfig::default()
    };
    let (mut pipeline, ducker, mut agent) = make_pipeline(
        config,
        vec![AgentChunk::Text("hello.".to_owned()), AgentChunk::Done],
    );
    assert_eq!(pipeline.mute_indicator(), Some("MUTED"));
    let session = session_parts(&[("wake_owner", 700), ("command_what_time", 1200)]);
    let mut source = BufferSource::new(session).expect("source");
    let report = pipeline
        .run_session(&mut source, &mut agent)
        .expect("muted session");
    assert!(report.transcripts.is_empty());
    assert!(report.spoken_sentences.is_empty());
    assert_eq!(
        report.states_seen,
        vec![atlas_core::state::AssistantState::Muted]
    );
    assert!(report.duck_events.is_empty());
    assert!(ducker.calls().is_empty());
    assert!(matches!(
        report.events.first().map(|event| &event.kind),
        Some(VoiceEventKind::Muted { indicator }) if indicator == "MUTED"
    ));

    let dir = tempfile::tempdir().expect("temp dir");
    let config = VoiceConfig {
        retain_raw_audio: true,
        raw_audio_dir: Some(dir.path().join("raw")),
        ..VoiceConfig::default()
    };
    let (mut pipeline, _ducker, mut agent) = make_pipeline(config, vec![AgentChunk::Done]);
    let session = session_parts(&[("wake_owner", 700), ("command_what_time", 1200)]);
    let mut source = BufferSource::new(session.clone()).expect("source");
    let report = pipeline
        .run_session(&mut source, &mut agent)
        .expect("retain session");
    let saved = report.raw_audio_saved.expect("raw audio path");
    let retained = AudioBuffer::read_wav_file(&saved).expect("retained wav");
    assert_eq!(retained.sample_rate, 16_000);
    assert_eq!(retained.samples.len(), session.samples.len());
}

#[test]
fn scripted_agent_reports_cancel_and_prompt() {
    let mut agent =
        ScriptedAgent::new(vec![AgentChunk::Text("hello".to_owned()), AgentChunk::Done]);
    assert!(agent.poll().is_ok());
    agent.start("prompt").expect("start");
    assert_eq!(agent.prompts(), &["prompt".to_owned()]);
    agent.cancel();
    assert!(agent.was_cancelled());
    assert_eq!(agent.cancel_calls(), 1);
    assert!(agent.poll().expect("poll").is_none());
}

#[test]
fn log_mel_is_finite_and_normalized() {
    let front = LogMel::new(FeatureConfig::default()).expect("log mel");
    let frames = front.frames(&fixture("test_pos_hey_atlas_01").samples);
    assert!(frames.len() > 50);
    assert!(frames[0].iter().all(|value| value.is_finite()));
    assert_eq!(frames[0].len(), 16);
}

#[test]
fn silence_and_room_noise_cannot_enrol_or_verify() {
    let vad_model = models().silero_vad().expect("silero vad");
    let mut vad = VoiceActivityDetector::new(VadConfig::default(), &vad_model).expect("vad");
    let embed = embedder();
    let owner_samples = vec![
        fixture("enroll_owner_01"),
        fixture("enroll_owner_02"),
        fixture("enroll_owner_03"),
    ];
    let owner_profile = VoiceProfile::enroll(embed.as_ref(), &owner_samples, "English", 0.35)
        .expect("owner profile");
    let mut state = 0x1234_5678_u32;
    let quiet_noise: Vec<f32> = (0..32_000)
        .map(|_| {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            ((state >> 8) as f32 / 8_388_608.0 - 1.0) * 0.0018
        })
        .collect();
    let cases = [
        ("silence", AudioBuffer::silence(2_000)),
        ("room_noise", fixture("test_neg_noise")),
        ("quiet_room_noise", AudioBuffer::new_16k(quiet_noise)),
    ];
    for (name, audio) in cases {
        let report = measure_speech_sample(&audio, &mut vad);
        println!(
            "SPEECH_GATE {name} rms={:.4} peak={:.4} duration_ms={} speech_ms={} accepted={} reason={:?}",
            report.rms,
            report.peak,
            report.duration_ms,
            report.speech_ms,
            report.accepts(),
            report.rejection_reason()
        );
        assert!(!report.accepts(), "{name} must fail the speech gate");
        assert!(
            report.rejection_reason().is_some(),
            "{name} must explain why it was rejected"
        );
        let samples = vec![audio.clone(), audio.clone(), audio.clone()];
        assert!(
            VoiceProfile::enroll(embed.as_ref(), &samples, "English", 0.35).is_err(),
            "{name} must not enrol"
        );
        assert!(
            matches!(
                owner_profile.check(embed.as_ref(), &audio),
                Err(_) | Ok(SpeakerVerification::Rejected { .. })
            ),
            "{name} must not verify as the owner"
        );
    }
}

#[test]
fn speaker_threshold_has_measured_owner_and_non_owner_scores() {
    let embed = embedder();
    let owner_samples = vec![
        fixture("enroll_owner_01"),
        fixture("enroll_owner_02"),
        fixture("enroll_owner_03"),
    ];
    let threshold = 0.35_f32;
    let profile = VoiceProfile::enroll(embed.as_ref(), &owner_samples, "English", threshold)
        .expect("profile");
    let mut owner_scores = Vec::new();
    for name in [
        "command_what_time",
        "command_turn_on_lights",
        "command_hello",
        "wake_owner",
        "barge_owner_stop",
    ] {
        let score = profile
            .similarity(embed.as_ref(), &fixture(name))
            .expect("owner score");
        println!("SPEAKER_OWNER_SCORE {name} similarity={score:.4}");
        owner_scores.push(score);
    }
    let mut non_owner_scores = Vec::new();
    for name in [
        "command_kokoro_impostor",
        "barge_cough",
        "test_neg_noise",
        "wake_impostor",
        "command_impostor",
        "barge_background",
    ] {
        let score = profile
            .similarity(embed.as_ref(), &fixture(name))
            .expect("non-owner score");
        println!("SPEAKER_NON_OWNER_SCORE {name} similarity={score:.4}");
        non_owner_scores.push((name, score));
    }
    assert!(
        owner_scores.iter().all(|score| *score >= threshold),
        "every owner command must pass threshold {threshold}: {owner_scores:?}"
    );
    for name in ["command_kokoro_impostor", "barge_cough", "test_neg_noise"] {
        let score = non_owner_scores
            .iter()
            .find(|(candidate, _)| *candidate == name)
            .expect("score")
            .1;
        assert!(
            score < threshold,
            "{name} must stay below threshold {threshold}: {score}"
        );
    }
}
