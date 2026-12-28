//! End-to-end voice pipeline state machine.
//!
//! The pipeline processes 16 kHz mono blocks with a deterministic simulated
//! audio clock. That lets recorded WAV files drive the full loop, including
//! overlapping speech during TTS playback, in tests and the proof.

use std::collections::VecDeque;
use std::fs;
use std::path::PathBuf;
use std::time::Instant;

use atlas_core::state::{AssistantState, AssistantStateMachine};
use atlas_keep::KnownSecrets;

use crate::audio::{AudioBuffer, AudioDucker, AudioOutput, AudioSource};
use crate::frontend::AudioFrontEnd;
use crate::narration::{NarrationFilter, SentenceStreamer};
use crate::speaker::EnrolledSpeaker;
use crate::stt::{SpeechToText, Transcript};
use crate::tts::SpeechSynthesizer;
use crate::turn::{SmartTurn, TurnConfig, TurnDecision};
use crate::vad::{VadConfig, VoiceActivityDetector};
use crate::wake::WakeDetector;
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
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum VoiceEventKind {
    Wake { score: f32 },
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
    evaluated: bool,
    transcript: Option<Transcript>,
}

enum ListeningOutcome {
    Continue,
    Finished {
        transcript: Option<Transcript>,
        audio: AudioBuffer,
    },
}

impl ListeningState {
    fn new() -> Self {
        Self {
            vad: VoiceActivityDetector::new(VadConfig::default()),
            audio: Vec::new(),
            speech_ms: 0,
            silence_ms: 0,
            had_speech: false,
            evaluated: false,
            transcript: None,
        }
    }

    fn from_barge(vad: VoiceActivityDetector, audio: Vec<f32>, speech_ms: u64) -> Self {
        Self {
            vad,
            audio,
            speech_ms,
            silence_ms: 0,
            had_speech: true,
            evaluated: false,
            transcript: None,
        }
    }

    fn step(
        &mut self,
        clean: &[f32],
        ring_tail: &[f32],
        stt: &mut dyn SpeechToText,
        turn: SmartTurn,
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
            if self.evaluated {
                self.evaluated = false;
                self.transcript = None;
            }
        } else {
            self.silence_ms += BLOCK_MS;
        }
        let config = turn.config();
        if self.speech_ms >= config.max_turn_ms {
            let transcript = self.ensure_transcript(stt);
            return Ok(ListeningOutcome::Finished {
                transcript,
                audio: AudioBuffer::new_16k(self.audio.clone()),
            });
        }
        if self.had_speech && self.silence_ms >= config.base_silence_ms {
            if !self.evaluated {
                self.transcript = stt
                    .transcribe(&AudioBuffer::new_16k(self.audio.clone()))
                    .ok();
                self.evaluated = true;
            }
            let decision = turn.evaluate(
                self.speech_ms,
                self.silence_ms,
                self.transcript.as_ref().map(|item| item.text.as_str()),
            );
            if decision != TurnDecision::Continue {
                let transcript = self.ensure_transcript(stt);
                return Ok(ListeningOutcome::Finished {
                    transcript,
                    audio: AudioBuffer::new_16k(self.audio.clone()),
                });
            }
        }
        Ok(ListeningOutcome::Continue)
    }

    fn ensure_transcript(&self, stt: &mut dyn SpeechToText) -> Option<Transcript> {
        if let Some(transcript) = &self.transcript {
            return Some(transcript.clone());
        }
        stt.transcribe(&AudioBuffer::new_16k(self.audio.clone()))
            .ok()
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
    frontend: AudioFrontEnd,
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
        let turn = SmartTurn::new(config.turn)?;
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
            frontend: AudioFrontEnd::new(),
            listening: None,
            active_agent: None,
            tts_queue: VecDeque::new(),
            barge_vad: VoiceActivityDetector::default(),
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

    fn choose_stt(&mut self) -> &mut dyn SpeechToText {
        match self.config.engine_setting.for_engines() {
            EngineKind::Local => self.engines.local_stt.as_mut(),
            EngineKind::Cloud => self.engines.cloud_stt.as_mut(),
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
        self.barge_vad = VoiceActivityDetector::default();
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
        let owner =
            matches!(self.speaker.check(&audio), Ok(verification) if verification.is_owner());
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
        while at_ms < self.config.max_session_ms {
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
            let reference = if self.output.is_active() {
                self.output.tick_reference(BLOCK_SAMPLES)
            } else {
                vec![0.0_f32; BLOCK_SAMPLES]
            };
            let clean = self.frontend.process_block(&mic, &reference);
            self.push_ring(&clean);
            let state_now = self.state.current();
            match state_now {
                AssistantState::Idle => {
                    let events = self.wake.push(&clean, at_ms);
                    if let Some(event) = events.into_iter().next() {
                        let wake_audio = AudioBuffer::new_16k(self.ring.iter().copied().collect());
                        let owner = matches!(
                            self.speaker.check(&wake_audio),
                            Ok(verification) if verification.is_owner()
                        );
                        if owner {
                            report.events.push(VoiceEvent {
                                at_ms,
                                kind: VoiceEventKind::Wake { score: event.score },
                            });
                            self.ring.clear();
                            self.wake_guard_ms = 600;
                            self.transition(AssistantState::Listening, at_ms, &mut report)?;
                            self.listening = Some(ListeningState::new());
                        } else {
                            report.events.push(VoiceEvent {
                                at_ms,
                                kind: VoiceEventKind::SpeakerRejected,
                            });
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
                    let tail = self.ring_tail(4_800);
                    let turn = self.turn;
                    let outcome = {
                        let stt = self.choose_stt();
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
                        const BARGE_WINDOW_SAMPLES: usize = 8_000;
                        if self.barge_buffer.len() > BARGE_WINDOW_SAMPLES {
                            let drop = self.barge_buffer.len() - BARGE_WINDOW_SAMPLES;
                            self.barge_buffer.drain(..drop);
                        }
                        if self.barge_speech_ms >= self.barge_next_check_ms {
                            self.barge_next_check_ms = self.barge_speech_ms + 300;
                            let audio = AudioBuffer::new_16k(self.barge_buffer.clone());
                            let owner = matches!(
                                self.speaker.check(&audio),
                                Ok(verification) if verification.is_owner()
                            );
                            if owner {
                                self.output.stop()?;
                                let barge_vad = std::mem::take(&mut self.barge_vad);
                                let barge_audio = std::mem::take(&mut self.barge_buffer);
                                let barge_speech = self.barge_speech_ms;
                                self.barge_speech_ms = 0;
                                self.barge_next_check_ms = 0;
                                self.cancel_active_agent(agent, at_ms, &mut report);
                                report.barge_in_count += 1;
                                report.events.push(VoiceEvent {
                                    at_ms,
                                    kind: VoiceEventKind::BargeIn,
                                });
                                self.transition(AssistantState::Listening, at_ms, &mut report)?;
                                self.listening = Some(ListeningState::from_barge(
                                    barge_vad,
                                    barge_audio,
                                    barge_speech,
                                ));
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
