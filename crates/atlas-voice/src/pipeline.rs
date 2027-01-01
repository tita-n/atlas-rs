//! End-to-end voice pipeline state machine.
//!
//! The pipeline processes 16 kHz mono blocks with a deterministic simulated
//! audio clock. That lets recorded WAV files drive the full loop, including
//! overlapping speech during TTS playback, in tests and the proof.

use std::collections::VecDeque;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

use atlas_core::state::{AssistantState, AssistantStateMachine};
use atlas_keep::KnownSecrets;

use crate::audio::{AudioBuffer, AudioDucker, AudioOutput, AudioSource};
use crate::models::VoiceModelPaths;
use crate::narration::{NarrationFilter, SentenceStreamer};
use crate::speaker::{EnrolledSpeaker, SpeakerVerification};
use crate::stt::{SpeechToText, Transcript};
use crate::tts::SpeechSynthesizer;
use crate::turn::{SmartTurn, TurnConfig, TurnDecision};
use crate::vad::{VadConfig, VoiceActivityDetector};
use crate::wake::{phrase_matches_transcript, WakeDetector, WakeModel};
use crate::VoiceError;

const BLOCK_SAMPLES: usize = 320;
const BLOCK_MS: u64 = 20;
const RING_SAMPLES: usize = 25_600;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LatencyAccuracy {
    PreferLatency,
    Balanced,
    PreferAccuracy,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EngineKind {
    Local,
    Cloud,
}

impl LatencyAccuracy {
    pub fn choose(self, local_available: bool, cloud_available: bool) -> Option<EngineKind> {
        match self {
            Self::PreferLatency => {
                if local_available {
                    Some(EngineKind::Local)
                } else if cloud_available {
                    Some(EngineKind::Cloud)
                } else {
                    None
                }
            }
            Self::Balanced => {
                if local_available {
                    Some(EngineKind::Local)
                } else if cloud_available {
                    Some(EngineKind::Cloud)
                } else {
                    None
                }
            }
            Self::PreferAccuracy => {
                if cloud_available {
                    Some(EngineKind::Cloud)
                } else if local_available {
                    Some(EngineKind::Local)
                } else {
                    None
                }
            }
        }
    }

    fn for_engines(self) -> EngineKind {
        match self {
            Self::PreferAccuracy => EngineKind::Cloud,
            Self::PreferLatency | Self::Balanced => EngineKind::Local,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum AgentChunk {
    Text(String),
    Reasoning(String),
    ToolCall(String),
    Done,
}

pub trait VoiceAgent {
    fn start(&mut self, prompt: &str) -> Result<(), VoiceError>;
    fn poll(&mut self) -> Result<Option<AgentChunk>, VoiceError>;
    fn cancel(&mut self);
}

/// Scripted streaming agent for tests and recorded-audio proofs.
pub struct ScriptedAgent {
    chunks: Vec<AgentChunk>,
    cursor: usize,
    prompts: Vec<String>,
    cancelled: bool,
    cancel_calls: usize,
}

impl ScriptedAgent {
    pub fn new(chunks: Vec<AgentChunk>) -> Self {
        Self {
            chunks,
            cursor: 0,
            prompts: Vec::new(),
            cancelled: false,
            cancel_calls: 0,
        }
    }

    pub fn prompts(&self) -> &[String] {
        &self.prompts
    }

    pub fn was_cancelled(&self) -> bool {
        self.cancelled
    }

    pub fn cancel_calls(&self) -> usize {
        self.cancel_calls
    }
}

impl VoiceAgent for ScriptedAgent {
    fn start(&mut self, prompt: &str) -> Result<(), VoiceError> {
        self.prompts.push(prompt.to_owned());
        self.cursor = 0;
        self.cancelled = false;
        Ok(())
    }

    fn poll(&mut self) -> Result<Option<AgentChunk>, VoiceError> {
        if self.cancelled || self.cursor >= self.chunks.len() {
            return Ok(None);
        }
        let chunk = self.chunks[self.cursor].clone();
        self.cursor += 1;
        Ok(Some(chunk))
    }

    fn cancel(&mut self) {
        self.cancelled = true;
        self.cancel_calls += 1;
        self.cursor = self.chunks.len();
    }
}

pub struct VoiceEngines {
    pub local_stt: Box<dyn SpeechToText>,
    pub cloud_stt: Box<dyn SpeechToText>,
    pub local_tts: Box<dyn SpeechSynthesizer>,
    pub cloud_tts: Box<dyn SpeechSynthesizer>,
}

#[derive(Debug, Clone)]
pub struct VoiceConfig {
    pub turn: TurnConfig,
    pub engine_setting: LatencyAccuracy,
    pub muted: bool,
    pub duck_audio: bool,
    pub retain_raw_audio: bool,
    pub raw_audio_dir: Option<PathBuf>,
    pub max_session_ms: u64,
    pub models_dir: PathBuf,
    pub confirm_wake_with_stt: bool,
}

impl Default for VoiceConfig {
    fn default() -> Self {
        Self {
            turn: TurnConfig::default(),
            engine_setting: LatencyAccuracy::PreferLatency,
            muted: false,
            duck_audio: true,
            retain_raw_audio: false,
            raw_audio_dir: None,
            max_session_ms: 120_000,
            models_dir: VoiceModelPaths::resolve().root().to_path_buf(),
            confirm_wake_with_stt: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum VoiceEventKind {
    Wake { score: f32 },
    WakeRejected,
    SpeakerRejected,
    Transcript { text: String },
    BargeIn,
    AgentCancelled,
    Stop,
    SentenceSpoken { text: String },
    SpeechFinished { sentence_count: usize },
    StateChanged { state: AssistantState },
    Muted { indicator: String },
    UnrecognizedSpeech,
    RawAudioRetained { path: PathBuf },
}

#[derive(Debug, Clone, PartialEq)]
pub struct VoiceEvent {
    pub at_ms: u64,
    pub kind: VoiceEventKind,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct SessionReport {
    pub events: Vec<VoiceEvent>,
    pub transcripts: Vec<String>,
    pub spoken_sentences: Vec<String>,
    pub states_seen: Vec<AssistantState>,
    pub duck_events: Vec<bool>,
    pub eos_to_first_spoken_ms: Option<u64>,
    pub first_spoken_at_ms: Option<u64>,
    pub barge_in_count: usize,
    pub stop_count: usize,
    pub agent_cancelled: bool,
    pub raw_audio_saved: Option<PathBuf>,
    pub output_played_samples: usize,
}

struct QueuedSentence {
    text: String,
    audio: AudioBuffer,
}

struct ActiveAgent {
    done: bool,
    streamer: SentenceStreamer,
    spoken_count: usize,
}

struct ListeningState {
    vad: VoiceActivityDetector,
    audio: Vec<f32>,
    speech_ms: u64,
    silence_ms: u64,
    had_speech: bool,
}

enum ListeningOutcome {
    Continue,
    Finished {
        transcript: Option<Transcript>,
        audio: AudioBuffer,
    },
}

impl ListeningState {
    fn new(vad_model: &Path) -> Result<Self, VoiceError> {
        Ok(Self {
            vad: VoiceActivityDetector::new(VadConfig::default(), vad_model)?,
            audio: Vec::new(),
            speech_ms: 0,
            silence_ms: 0,
            had_speech: false,
        })
    }

    fn from_barge(vad_model: &Path, audio: Vec<f32>, speech_ms: u64) -> Result<Self, VoiceError> {
        Ok(Self {
            vad: VoiceActivityDetector::new(VadConfig::default(), vad_model)?,
            audio,
            speech_ms,
            silence_ms: 0,
            had_speech: true,
        })
    }

    fn step(
        &mut self,
        clean: &[f32],
        ring_tail: &[f32],
        stt: &mut dyn SpeechToText,
        turn: &mut SmartTurn,
    ) -> Result<ListeningOutcome, VoiceError> {
        let result = self.vad.process(clean);
        if !self.had_speech {
            if result.started || result.speech {
                self.had_speech = true;
                self.audio = ring_tail.to_vec();
                self.speech_ms += BLOCK_MS;
            } else {
                return Ok(ListeningOutcome::Continue);
            }
        } else if result.speech {
            if !result.started {
                self.audio.extend_from_slice(clean);
            }
            self.speech_ms += BLOCK_MS;
            self.silence_ms = 0;
        } else {
            self.silence_ms += BLOCK_MS;
        }
        let config = turn.config();
        if self.speech_ms >= config.max_turn_ms {
            let transcript = stt
                .transcribe(&AudioBuffer::new_16k(self.audio.clone()))
                .ok();
            return Ok(ListeningOutcome::Finished {
                transcript,
                audio: AudioBuffer::new_16k(self.audio.clone()),
            });
        }
        if self.had_speech && self.silence_ms >= config.base_silence_ms {
            let decision = turn.evaluate(self.speech_ms, self.silence_ms, &self.audio)?;
            if decision != TurnDecision::Continue {
                let transcript = stt
                    .transcribe(&AudioBuffer::new_16k(self.audio.clone()))
                    .ok();
                return Ok(ListeningOutcome::Finished {
                    transcript,
                    audio: AudioBuffer::new_16k(self.audio.clone()),
                });
            }
        }
        Ok(ListeningOutcome::Continue)
    }
}

pub struct VoicePipeline {
    config: VoiceConfig,
    wake: WakeDetector,
    speaker: EnrolledSpeaker,
    engines: VoiceEngines,
    output: Box<dyn AudioOutput>,
    ducker: Box<dyn AudioDucker>,
    known: KnownSecrets,
    narration: NarrationFilter,
    turn: SmartTurn,
    state: AssistantStateMachine,
    vad_model: PathBuf,
    stop: WakeDetector,
    listening: Option<ListeningState>,
    active_agent: Option<ActiveAgent>,
    tts_queue: VecDeque<QueuedSentence>,
    barge_vad: VoiceActivityDetector,
    barge_buffer: Vec<f32>,
    barge_speech_ms: u64,
    barge_next_check_ms: u64,
    ring: VecDeque<f32>,
    ducked: bool,
    eos_at_ms: u64,
    eos_wall: Instant,
    raw_input: Vec<f32>,
    wake_guard_ms: u64,
}

fn trim_silence(audio: AudioBuffer) -> AudioBuffer {
    let samples = &audio.samples;
    let window = 160_usize;
    let threshold = 0.01_f32;
    let window_rms = |start: usize| -> f32 {
        let end = (start + window).min(samples.len());
        if end <= start {
            return 0.0;
        }
        let energy: f32 = samples[start..end]
            .iter()
            .map(|sample| sample * sample)
            .sum();
        (energy / (end - start) as f32).sqrt()
    };
    let mut first = None;
    let mut last = 0_usize;
    let mut start = 0_usize;
    while start < samples.len() {
        if window_rms(start) >= threshold {
            if first.is_none() {
                first = Some(start);
            }
            last = (start + window).min(samples.len());
        }
        start += window;
    }
    match first {
        Some(first) if last > first => {
            let begin = first.saturating_sub(window);
            let end = (last + window).min(samples.len());
            AudioBuffer::new_16k(samples[begin..end].to_vec())
        }
        _ => audio,
    }
}

impl VoicePipeline {
    pub fn new(
        config: VoiceConfig,
        wake: WakeDetector,
        speaker: EnrolledSpeaker,
        engines: VoiceEngines,
        output: Box<dyn AudioOutput>,
        ducker: Box<dyn AudioDucker>,
        known_secrets: KnownSecrets,
    ) -> Result<Self, VoiceError> {
        if config.retain_raw_audio
            && config
                .raw_audio_dir
                .as_ref()
                .map(|dir| dir.as_os_str().is_empty())
                .unwrap_or(true)
        {
            return Err(VoiceError::InvalidConfig(
                "raw audio retention needs a directory",
            ));
        }
        if wake.phrase().trim().is_empty() {
            return Err(VoiceError::InvalidConfig("wake phrase must not be empty"));
        }
        let models = VoiceModelPaths::new(config.models_dir.clone());
        let vad_model = models.silero_vad()?;
        let turn = SmartTurn::new(config.turn, &models.smart_turn()?)?;
        let mut stop = WakeDetector::new(WakeModel::load(&models.stop_model()?)?, Some(0.88))?;
        stop.set_required_hits(1);
        stop.set_cooldown_ms(1_600);
        let barge_vad = VoiceActivityDetector::new(VadConfig::default(), &vad_model)?;
        let mut state = AssistantStateMachine::new(AssistantState::Idle);
        if config.muted {
            state
                .transition(AssistantState::Muted)
                .map_err(|_| VoiceError::InvalidConfig("cannot start muted"))?;
        }
        Ok(Self {
            config,
            wake,
            speaker,
            engines,
            output,
            ducker,
            known: known_secrets,
            narration: NarrationFilter::default(),
            turn,
            state,
            vad_model,
            stop,
            listening: None,
            active_agent: None,
            tts_queue: VecDeque::new(),
            barge_vad,
            barge_buffer: Vec::new(),
            barge_speech_ms: 0,
            barge_next_check_ms: 0,
            ring: VecDeque::new(),
            ducked: false,
            eos_at_ms: 0,
            eos_wall: Instant::now(),
            raw_input: Vec::new(),
            wake_guard_ms: 0,
        })
    }

    pub fn state(&self) -> AssistantState {
        self.state.current()
    }

    /// Visible mute indicator text, present only in the Muted state.
    pub fn mute_indicator(&self) -> Option<&'static str> {
        if self.state.current() == AssistantState::Muted {
            Some("MUTED")
        } else {
            None
        }
    }

    fn choose_tts(&mut self) -> &mut dyn SpeechSynthesizer {
        match self.config.engine_setting.for_engines() {
            EngineKind::Local => self.engines.local_tts.as_mut(),
            EngineKind::Cloud => self.engines.cloud_tts.as_mut(),
        }
    }

    fn push_ring(&mut self, clean: &[f32]) {
        for sample in clean {
            if self.ring.len() >= RING_SAMPLES {
                self.ring.pop_front();
            }
            self.ring.push_back(*sample);
        }
    }

    fn ring_tail(&self, samples: usize) -> Vec<f32> {
        let take = samples.min(self.ring.len());
        self.ring
            .iter()
            .skip(self.ring.len() - take)
            .copied()
            .collect()
    }

    fn transition(
        &mut self,
        next: AssistantState,
        at_ms: u64,
        report: &mut SessionReport,
    ) -> Result<(), VoiceError> {
        if self.state.current() == next {
            return Ok(());
        }
        let state = self
            .state
            .transition(next)
            .map_err(|_| VoiceError::InvalidConfig("illegal assistant state transition"))?;
        report.states_seen.push(state);
        report.events.push(VoiceEvent {
            at_ms,
            kind: VoiceEventKind::StateChanged { state },
        });
        Ok(())
    }

    fn sync_ducker(&mut self, report: &mut SessionReport) -> Result<(), VoiceError> {
        let desired = self.config.duck_audio
            && matches!(
                self.state.current(),
                AssistantState::Listening | AssistantState::Speaking
            );
        if desired != self.ducked {
            self.ducker.set_ducked(desired)?;
            self.ducked = desired;
            report.duck_events.push(desired);
        }
        Ok(())
    }

    fn reset_barge(&mut self) {
        self.barge_vad.reset();
        self.barge_buffer.clear();
        self.barge_speech_ms = 0;
        self.barge_next_check_ms = 0;
    }

    fn start_next_sentence(
        &mut self,
        at_ms: u64,
        report: &mut SessionReport,
    ) -> Result<(), VoiceError> {
        if self.output.is_active() {
            return Ok(());
        }
        let Some(queued) = self.tts_queue.pop_front() else {
            return Ok(());
        };
        self.output.start(queued.audio)?;
        if self.state.current() == AssistantState::Thinking {
            self.transition(AssistantState::Speaking, at_ms, report)?;
        }
        if let Some(active) = self.active_agent.as_mut() {
            active.spoken_count += 1;
        }
        report.spoken_sentences.push(queued.text.clone());
        report.events.push(VoiceEvent {
            at_ms,
            kind: VoiceEventKind::SentenceSpoken { text: queued.text },
        });
        if report.eos_to_first_spoken_ms.is_none() {
            let wall = self.eos_wall.elapsed().as_millis() as u64;
            let virtual_ms = at_ms.saturating_sub(self.eos_at_ms);
            report.eos_to_first_spoken_ms = Some(wall.max(virtual_ms));
            report.first_spoken_at_ms = Some(at_ms);
        }
        Ok(())
    }

    fn poll_agent(
        &mut self,
        agent: &mut dyn VoiceAgent,
        at_ms: u64,
        report: &mut SessionReport,
    ) -> Result<(), VoiceError> {
        if self.active_agent.is_none() {
            return Ok(());
        }
        let mut sentences = Vec::new();
        if let Some(active) = self.active_agent.as_mut() {
            if !active.done {
                match agent.poll()? {
                    Some(AgentChunk::Text(delta)) => {
                        sentences = active.streamer.push(&delta, false);
                    }
                    Some(AgentChunk::Reasoning(_)) | Some(AgentChunk::ToolCall(_)) => {}
                    Some(AgentChunk::Done) => {
                        sentences = active.streamer.push("", true);
                        active.done = true;
                    }
                    None => {}
                }
            }
        }
        for sentence in sentences {
            if let Some(safe) = self.narration.speakable(&sentence, &self.known) {
                let audio = self.choose_tts().synthesize(&safe)?;
                self.tts_queue
                    .push_back(QueuedSentence { text: safe, audio });
            }
        }
        // Allow an immediate first sentence without waiting for another tick.
        self.start_next_sentence(at_ms, report)?;
        Ok(())
    }

    fn finish_turn_if_done(
        &mut self,
        at_ms: u64,
        report: &mut SessionReport,
    ) -> Result<(), VoiceError> {
        let done = self
            .active_agent
            .as_ref()
            .map(|active| active.done)
            .unwrap_or(false);
        if !done || self.output.is_active() || !self.tts_queue.is_empty() {
            return Ok(());
        }
        let sentence_count = self
            .active_agent
            .as_ref()
            .map(|active| active.spoken_count)
            .unwrap_or(0);
        self.active_agent = None;
        if matches!(
            self.state.current(),
            AssistantState::Thinking | AssistantState::Speaking
        ) {
            self.transition(AssistantState::Idle, at_ms, report)?;
        }
        report.events.push(VoiceEvent {
            at_ms,
            kind: VoiceEventKind::SpeechFinished { sentence_count },
        });
        Ok(())
    }

    fn finalize_command(
        &mut self,
        transcript: Option<Transcript>,
        audio: AudioBuffer,
        at_ms: u64,
        agent: &mut dyn VoiceAgent,
        report: &mut SessionReport,
    ) -> Result<(), VoiceError> {
        let Some(transcript) = transcript else {
            report.events.push(VoiceEvent {
                at_ms,
                kind: VoiceEventKind::UnrecognizedSpeech,
            });
            self.transition(AssistantState::Idle, at_ms, report)?;
            return Ok(());
        };
        let owner = matches!(self.speaker.check(&trim_silence(audio.clone())), Ok(verification) if verification.is_owner());
        if !owner {
            report.events.push(VoiceEvent {
                at_ms,
                kind: VoiceEventKind::SpeakerRejected,
            });
            self.transition(AssistantState::Idle, at_ms, report)?;
            return Ok(());
        }
        let text = transcript.text.trim().to_owned();
        if text.is_empty() {
            report.events.push(VoiceEvent {
                at_ms,
                kind: VoiceEventKind::UnrecognizedSpeech,
            });
            self.transition(AssistantState::Idle, at_ms, report)?;
            return Ok(());
        }
        if is_stop_phrase(&text) {
            self.cancel_active_agent(agent, at_ms, report);
            report.stop_count += 1;
            report.events.push(VoiceEvent {
                at_ms,
                kind: VoiceEventKind::Stop,
            });
            self.transition(AssistantState::Idle, at_ms, report)?;
            return Ok(());
        }
        report.transcripts.push(text.clone());
        report.events.push(VoiceEvent {
            at_ms,
            kind: VoiceEventKind::Transcript { text: text.clone() },
        });
        self.transition(AssistantState::Thinking, at_ms, report)?;
        self.eos_at_ms = at_ms;
        self.eos_wall = Instant::now();
        self.tts_queue.clear();
        self.active_agent = Some(ActiveAgent {
            done: false,
            streamer: SentenceStreamer::new(),
            spoken_count: 0,
        });
        agent.start(&text)?;
        self.poll_agent(agent, at_ms, report)?;
        Ok(())
    }

    fn cancel_active_agent(
        &mut self,
        agent: &mut dyn VoiceAgent,
        at_ms: u64,
        report: &mut SessionReport,
    ) {
        if self.active_agent.take().is_some() {
            agent.cancel();
            self.tts_queue.clear();
            report.agent_cancelled = true;
            report.events.push(VoiceEvent {
                at_ms,
                kind: VoiceEventKind::AgentCancelled,
            });
        }
    }

    pub fn run_session<S: AudioSource + ?Sized>(
        &mut self,
        source: &mut S,
        agent: &mut dyn VoiceAgent,
    ) -> Result<SessionReport, VoiceError> {
        self.run_session_inner(source, agent, &mut |_| {})
    }

    /// Runs a session and calls `observer` for each event as it occurs.
    pub fn run_session_observed<S: AudioSource + ?Sized>(
        &mut self,
        source: &mut S,
        agent: &mut dyn VoiceAgent,
        observer: &mut dyn FnMut(&VoiceEvent),
    ) -> Result<SessionReport, VoiceError> {
        self.run_session_inner(source, agent, observer)
    }

    fn run_session_inner<S: AudioSource + ?Sized>(
        &mut self,
        source: &mut S,
        agent: &mut dyn VoiceAgent,
        observer: &mut dyn FnMut(&VoiceEvent),
    ) -> Result<SessionReport, VoiceError> {
        let mut report = SessionReport::default();
        report.states_seen.push(self.state.current());
        if self.state.current() == AssistantState::Muted {
            report.events.push(VoiceEvent {
                at_ms: 0,
                kind: VoiceEventKind::Muted {
                    indicator: "MUTED".to_owned(),
                },
            });
        }
        let mut at_ms = 0_u64;
        let mut source_done = false;
        let mut emitted = 0_usize;
        while at_ms < self.config.max_session_ms {
            for event in &report.events[emitted..] {
                observer(event);
            }
            emitted = report.events.len();
            let current = self.state.current();
            if source_done
                && matches!(
                    current,
                    AssistantState::Idle | AssistantState::Muted | AssistantState::Error
                )
                && self.active_agent.is_none()
                && self.tts_queue.is_empty()
                && !self.output.is_active()
            {
                break;
            }
            if source_done
                && current == AssistantState::Listening
                && self
                    .listening
                    .as_ref()
                    .map(|listening| !listening.had_speech)
                    .unwrap_or(true)
            {
                break;
            }
            let mut mic = vec![0.0_f32; BLOCK_SAMPLES];
            let mut captured = 0_usize;
            if !source_done {
                let read = source.read_block(&mut mic)?;
                if read == 0 {
                    source_done = true;
                    mic.fill(0.0);
                } else {
                    captured = read;
                    if read < BLOCK_SAMPLES {
                        mic[read..].fill(0.0);
                    }
                }
            }
            if self.config.retain_raw_audio && captured > 0 {
                self.raw_input.extend_from_slice(&mic[..captured]);
            }
            if self.state.current() == AssistantState::Muted {
                at_ms += BLOCK_MS;
                continue;
            }
            if self.output.is_active() {
                let _ = self.output.tick_reference(BLOCK_SAMPLES);
            }
            // PipeWire's WebRTC echo-cancel node already removed speaker echo
            // and background noise before the samples reach this block.
            let clean = mic;
            self.push_ring(&clean);
            let state_now = self.state.current();
            let stop_events = self.stop.push(&clean, at_ms);
            if !stop_events.is_empty() && state_now != AssistantState::Offline {
                let stop_audio = AudioBuffer::new_16k(self.ring.iter().copied().collect());
                let owner = matches!(
                    self.speaker.check(&trim_silence(stop_audio.clone())),
                    Ok(verification) if verification.is_owner()
                );
                if owner {
                    self.output.stop()?;
                    self.listening = None;
                    self.reset_barge();
                    self.cancel_active_agent(agent, at_ms, &mut report);
                    self.tts_queue.clear();
                    report.stop_count += 1;
                    report.events.push(VoiceEvent {
                        at_ms,
                        kind: VoiceEventKind::Stop,
                    });
                    // Keep the rest of the stop phrase from immediately waking.
                    self.wake.reset();
                    self.wake_guard_ms = 1_000;
                    self.transition(AssistantState::Idle, at_ms, &mut report)?;
                    self.sync_ducker(&mut report)?;
                    at_ms += BLOCK_MS;
                    continue;
                }
            }
            match state_now {
                AssistantState::Idle => {
                    if at_ms > 0 && at_ms % 1600 == 0 && self.wake_guard_ms == 0 && !source_done {
                        let sample_audio = AudioBuffer::new_16k(self.ring_tail(24_000));
                        let energy = sample_audio
                            .samples
                            .iter()
                            .map(|sample| sample * sample)
                            .sum::<f32>()
                            / sample_audio.samples.len().max(1) as f32;
                        if energy > 1e-6 {
                            if let Ok(verification) =
                                self.speaker.check(&trim_silence(sample_audio))
                            {
                                let rejected = match verification {
                                    SpeakerVerification::Rejected { .. } => true,
                                    SpeakerVerification::VerifiedOwner { similarity } => {
                                        similarity < 0.60
                                    }
                                };
                                if rejected {
                                    report.events.push(VoiceEvent {
                                        at_ms,
                                        kind: VoiceEventKind::SpeakerRejected,
                                    });
                                }
                            }
                        }
                    }
                    if self.wake_guard_ms > 0 {
                        self.wake_guard_ms = self.wake_guard_ms.saturating_sub(BLOCK_MS);
                        at_ms += BLOCK_MS;
                        continue;
                    }
                    let events = self.wake.push(&clean, at_ms);
                    if let Some(event) = events.into_iter().next() {
                        let wake_audio = AudioBuffer::new_16k(self.ring.iter().copied().collect());
                        if self.config.confirm_wake_with_stt {
                            let phrase = self.wake.phrase().to_owned();
                            let confirmed = self
                                .engines
                                .local_stt
                                .transcribe(&wake_audio)
                                .map(|transcript| {
                                    phrase_matches_transcript(&transcript.text, &phrase)
                                })
                                .unwrap_or(false);
                            if confirmed {
                                report.events.push(VoiceEvent {
                                    at_ms,
                                    kind: VoiceEventKind::Wake { score: event.score },
                                });
                                self.ring.clear();
                                self.wake_guard_ms = 400;
                                self.transition(AssistantState::Listening, at_ms, &mut report)?;
                                self.listening = Some(ListeningState::new(&self.vad_model)?);
                            } else {
                                report.events.push(VoiceEvent {
                                    at_ms,
                                    kind: VoiceEventKind::WakeRejected,
                                });
                            }
                        } else {
                            report.events.push(VoiceEvent {
                                at_ms,
                                kind: VoiceEventKind::Wake { score: event.score },
                            });
                            self.ring.clear();
                            self.wake_guard_ms = 400;
                            self.transition(AssistantState::Listening, at_ms, &mut report)?;
                            self.listening = Some(ListeningState::new(&self.vad_model)?);
                        }
                    }
                }
                AssistantState::Listening => {
                    if self.wake_guard_ms > 0 {
                        self.wake_guard_ms = self.wake_guard_ms.saturating_sub(BLOCK_MS);
                        at_ms += BLOCK_MS;
                        continue;
                    }
                    let Some(mut listening) = self.listening.take() else {
                        continue;
                    };
                    let tail = self.ring_tail(9_600);
                    let outcome = {
                        let VoicePipeline {
                            config,
                            engines,
                            turn,
                            ..
                        } = self;
                        let stt: &mut dyn SpeechToText = match config.engine_setting.for_engines() {
                            EngineKind::Local => engines.local_stt.as_mut(),
                            EngineKind::Cloud => engines.cloud_stt.as_mut(),
                        };
                        listening.step(&clean, &tail, stt, turn)?
                    };
                    match outcome {
                        ListeningOutcome::Continue => {
                            self.listening = Some(listening);
                        }
                        ListeningOutcome::Finished { transcript, audio } => {
                            self.finalize_command(transcript, audio, at_ms, agent, &mut report)?;
                        }
                    }
                }
                AssistantState::Thinking | AssistantState::Speaking => {
                    let vad_result = self.barge_vad.process(&clean);
                    if vad_result.speech {
                        if vad_result.started {
                            self.barge_buffer = self.ring_tail(2_400);
                            self.barge_speech_ms = 60;
                            self.barge_next_check_ms = 250;
                        } else {
                            self.barge_buffer.extend_from_slice(&clean);
                            self.barge_speech_ms += BLOCK_MS;
                        }
                        const BARGE_WINDOW_SAMPLES: usize = 32_000;
                        if self.barge_buffer.len() > BARGE_WINDOW_SAMPLES {
                            let drop = self.barge_buffer.len() - BARGE_WINDOW_SAMPLES;
                            self.barge_buffer.drain(..drop);
                        }
                        if self.barge_speech_ms > self.barge_next_check_ms {
                            self.barge_next_check_ms = self.barge_speech_ms + 300;
                            let start = self.barge_buffer.len().saturating_sub(16_000);
                            let audio = AudioBuffer::new_16k(self.barge_buffer[start..].to_vec());
                            let checked = self.speaker.check(&trim_silence(audio.clone()));
                            let owner = matches!(
                                checked,
                                Ok(SpeakerVerification::VerifiedOwner { similarity })
                                    if similarity >= 0.726
                            );
                            if owner {
                                self.output.stop()?;
                                let barge_audio = std::mem::take(&mut self.barge_buffer);
                                let barge_speech = self.barge_speech_ms;
                                self.reset_barge();
                                self.cancel_active_agent(agent, at_ms, &mut report);
                                report.barge_in_count += 1;
                                report.events.push(VoiceEvent {
                                    at_ms,
                                    kind: VoiceEventKind::BargeIn,
                                });
                                self.transition(AssistantState::Listening, at_ms, &mut report)?;
                                self.listening = Some(ListeningState::from_barge(
                                    &self.vad_model,
                                    barge_audio,
                                    barge_speech,
                                )?);
                            }
                        }
                    } else if vad_result.ended {
                        self.reset_barge();
                    }
                }
                _ => {}
            }
            if matches!(
                self.state.current(),
                AssistantState::Thinking | AssistantState::Speaking
            ) {
                self.poll_agent(agent, at_ms, &mut report)?;
                self.start_next_sentence(at_ms, &mut report)?;
                self.finish_turn_if_done(at_ms, &mut report)?;
            }
            self.sync_ducker(&mut report)?;
            at_ms += BLOCK_MS;
            if source_done
                && matches!(
                    self.state.current(),
                    AssistantState::Idle | AssistantState::Muted | AssistantState::Error
                )
                && self.active_agent.is_none()
                && self.tts_queue.is_empty()
                && !self.output.is_active()
            {
                break;
            }
        }
        if self.config.retain_raw_audio {
            if let Some(dir) = &self.config.raw_audio_dir {
                fs::create_dir_all(dir)?;
                let path = dir.join("session-input.wav");
                AudioBuffer::new_16k(self.raw_input.clone()).write_wav_file(&path)?;
                report.raw_audio_saved = Some(path.clone());
                report.events.push(VoiceEvent {
                    at_ms,
                    kind: VoiceEventKind::RawAudioRetained { path },
                });
            }
        }
        for event in &report.events[emitted..] {
            observer(event);
        }
        report.output_played_samples = self.output.played_samples();
        Ok(report)
    }
}

fn is_stop_phrase(text: &str) -> bool {
    let words: Vec<String> = text
        .split(|character: char| !character.is_alphanumeric())
        .filter(|word| !word.is_empty())
        .map(str::to_ascii_lowercase)
        .collect();
    if words == ["stop"] {
        return true;
    }
    if words.len() >= 2 && words[words.len() - 2] == "atlas" && words[words.len() - 1] == "stop" {
        return true;
    }
    words == ["hey", "atlas", "stop"]
}
