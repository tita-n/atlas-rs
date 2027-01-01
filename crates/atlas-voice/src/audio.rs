//! 16 kHz mono audio buffers, WAV I/O, microphone input, output, and ducking.

use std::collections::VecDeque;
use std::fs;
use std::io::{Read, Write};
use std::path::Path;
use std::process::{Child, ChildStdout, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};

use crate::VoiceError;

/// The one audio format used by the voice pipeline.
pub const VOICE_SAMPLE_RATE: u32 = 16_000;

#[derive(Debug, Clone, PartialEq)]
pub struct AudioBuffer {
    pub samples: Vec<f32>,
    pub sample_rate: u32,
}

impl AudioBuffer {
    pub fn new_16k(samples: Vec<f32>) -> Self {
        Self {
            samples,
            sample_rate: VOICE_SAMPLE_RATE,
        }
    }

    pub fn silence(ms: u64) -> Self {
        let count = (VOICE_SAMPLE_RATE as u64 * ms / 1000) as usize;
        Self::new_16k(vec![0.0; count])
    }

    pub fn duration_ms(&self) -> u64 {
        if self.sample_rate == 0 {
            return 0;
        }
        (self.samples.len() as u64 * 1000) / self.sample_rate as u64
    }

    pub fn rms(&self) -> f32 {
        if self.samples.is_empty() {
            return 0.0;
        }
        let sum: f32 = self.samples.iter().map(|sample| sample * sample).sum();
        (sum / self.samples.len() as f32).sqrt()
    }

    pub fn peak(&self) -> f32 {
        self.samples
            .iter()
            .fold(0.0_f32, |max, sample| max.max(sample.abs()))
    }

    pub fn resample(&self, target_rate: u32) -> Result<Self, VoiceError> {
        if self.sample_rate == 0 || target_rate == 0 {
            return Err(VoiceError::InvalidAudio("sample rate must be positive"));
        }
        if self.samples.is_empty() || self.sample_rate == target_rate {
            return Ok(Self {
                samples: self.samples.clone(),
                sample_rate: target_rate,
            });
        }
        let ratio = self.sample_rate as f64 / target_rate as f64;
        let out_len = ((self.samples.len() as f64) / ratio).round().max(1.0) as usize;
        let mut out = Vec::with_capacity(out_len);
        for index in 0..out_len {
            let position = index as f64 * ratio;
            let left = position.floor() as usize;
            let fraction = (position - left as f64) as f32;
            let a = self.samples.get(left).copied().unwrap_or(0.0);
            let b = self.samples.get(left + 1).copied().unwrap_or(a);
            out.push(a + (b - a) * fraction);
        }
        Ok(Self {
            samples: out,
            sample_rate: target_rate,
        })
    }

    pub fn to_16k_mono(&self) -> Result<Self, VoiceError> {
        if self.sample_rate == 0 {
            return Err(VoiceError::InvalidAudio("sample rate must be positive"));
        }
        self.resample(VOICE_SAMPLE_RATE)
    }

    pub fn concat(parts: &[&AudioBuffer], gap_ms: u64) -> Result<Self, VoiceError> {
        let mut samples = Vec::new();
        let gap = (VOICE_SAMPLE_RATE as u64 * gap_ms / 1000) as usize;
        for (index, part) in parts.iter().enumerate() {
            if part.sample_rate != VOICE_SAMPLE_RATE {
                return Err(VoiceError::InvalidAudio("all session audio must be 16 kHz"));
            }
            if index > 0 && gap > 0 {
                samples.extend(std::iter::repeat_n(0.0, gap));
            }
            samples.extend_from_slice(&part.samples);
        }
        Ok(Self::new_16k(samples))
    }

    /// Encodes 16-bit PCM WAV. This is used for direct microphone/cloud
    /// transfer and for explicit raw-audio retention only.
    pub fn encode_wav(&self) -> Result<Vec<u8>, VoiceError> {
        let channels: u16 = 1;
        let bits: u16 = 16;
        let block_align = channels * (bits / 8);
        let byte_rate = self.sample_rate * block_align as u32;
        let data_len = (self.samples.len() * 2) as u32;
        let mut out = Vec::with_capacity(44 + data_len as usize);
        out.extend_from_slice(b"RIFF");
        out.extend_from_slice(&(36 + data_len).to_le_bytes());
        out.extend_from_slice(b"WAVE");
        out.extend_from_slice(b"fmt ");
        out.extend_from_slice(&16_u32.to_le_bytes());
        out.extend_from_slice(&1_u16.to_le_bytes());
        out.extend_from_slice(&channels.to_le_bytes());
        out.extend_from_slice(&self.sample_rate.to_le_bytes());
        out.extend_from_slice(&byte_rate.to_le_bytes());
        out.extend_from_slice(&block_align.to_le_bytes());
        out.extend_from_slice(&bits.to_le_bytes());
        out.extend_from_slice(b"data");
        out.extend_from_slice(&data_len.to_le_bytes());
        for sample in &self.samples {
            let value = (sample.clamp(-1.0, 1.0) * i16::MAX as f32).round() as i16;
            out.extend_from_slice(&value.to_le_bytes());
        }
        Ok(out)
    }

    /// Parses PCM16 or IEEE-float WAV and returns 16 kHz mono audio.
    pub fn read_wav_bytes(bytes: &[u8]) -> Result<Self, VoiceError> {
        if bytes.len() < 12 || &bytes[0..4] != b"RIFF" || &bytes[8..12] != b"WAVE" {
            return Err(VoiceError::InvalidAudio("not a RIFF/WAVE file"));
        }
        let mut offset = 12_usize;
        let mut format: Option<(u16, u16, u32, u16)> = None;
        let mut data: Option<&[u8]> = None;
        while offset + 8 <= bytes.len() {
            let id = &bytes[offset..offset + 4];
            let size = u32::from_le_bytes([
                bytes[offset + 4],
                bytes[offset + 5],
                bytes[offset + 6],
                bytes[offset + 7],
            ]) as usize;
            let start = offset + 8;
            let end = start
                .checked_add(size)
                .ok_or(VoiceError::InvalidAudio("WAV chunk size overflow"))?;
            match id {
                b"fmt " => {
                    if end > bytes.len() {
                        return Err(VoiceError::InvalidAudio("truncated WAV chunk"));
                    }
                    if size < 16 {
                        return Err(VoiceError::InvalidAudio("short WAV fmt chunk"));
                    }
                    let kind = u16::from_le_bytes([bytes[start], bytes[start + 1]]);
                    let channels = u16::from_le_bytes([bytes[start + 2], bytes[start + 3]]);
                    let rate = u32::from_le_bytes([
                        bytes[start + 4],
                        bytes[start + 5],
                        bytes[start + 6],
                        bytes[start + 7],
                    ]);
                    let bits = u16::from_le_bytes([bytes[start + 14], bytes[start + 15]]);
                    format = Some((kind, channels, rate, bits));
                }
                b"data" => {
                    if end > bytes.len() {
                        // Streaming encoders such as espeak-ng write a
                        // placeholder data size when piping WAV to stdout.
                        // Treat the remaining bytes as the data payload.
                        data = Some(&bytes[start..]);
                        break;
                    }
                    data = Some(&bytes[start..end]);
                }
                _ => {
                    if end > bytes.len() {
                        return Err(VoiceError::InvalidAudio("truncated WAV chunk"));
                    }
                }
            }
            offset = end + (size & 1);
        }
        let (kind, channels, rate, bits) =
            format.ok_or(VoiceError::InvalidAudio("WAV has no fmt chunk"))?;
        let data = data.ok_or(VoiceError::InvalidAudio("WAV has no data chunk"))?;
        if channels == 0 || rate == 0 {
            return Err(VoiceError::InvalidAudio("WAV has invalid channel/rate"));
        }
        let mut mono = Vec::new();
        match (kind, bits) {
            (1, 16) => {
                let frame_bytes = channels as usize * 2;
                if data.len() < frame_bytes {
                    return Err(VoiceError::InvalidAudio("WAV data is empty"));
                }
                for frame in data.chunks_exact(frame_bytes) {
                    let mut sum = 0.0_f32;
                    for channel in 0..channels as usize {
                        let at = channel * 2;
                        let value = i16::from_le_bytes([frame[at], frame[at + 1]]);
                        sum += value as f32 / 32768.0;
                    }
                    mono.push(sum / channels as f32);
                }
            }
            (3, 32) => {
                let frame_bytes = channels as usize * 4;
                if data.len() < frame_bytes {
                    return Err(VoiceError::InvalidAudio("WAV data is empty"));
                }
                for frame in data.chunks_exact(frame_bytes) {
                    let mut sum = 0.0_f32;
                    for channel in 0..channels as usize {
                        let at = channel * 4;
                        let value = f32::from_le_bytes([
                            frame[at],
                            frame[at + 1],
                            frame[at + 2],
                            frame[at + 3],
                        ]);
                        sum += value;
                    }
                    mono.push(sum / channels as f32);
                }
            }
            _ => return Err(VoiceError::InvalidAudio("WAV must be PCM16 or float32")),
        }
        let buffer = Self {
            samples: mono,
            sample_rate: rate,
        };
        buffer.resample(VOICE_SAMPLE_RATE)
    }

    pub fn read_wav_file(path: &Path) -> Result<Self, VoiceError> {
        let bytes = fs::read(path)?;
        Self::read_wav_bytes(&bytes)
    }

    pub fn write_wav_file(&self, path: &Path) -> Result<(), VoiceError> {
        fs::write(path, self.encode_wav()?)?;
        Ok(())
    }
}

pub trait AudioSource {
    /// Fills up to `out.len()` 16 kHz mono samples. Returns 0 at end of stream.
    fn read_block(&mut self, out: &mut [f32]) -> Result<usize, VoiceError>;
}

pub struct BufferSource {
    buffer: AudioBuffer,
    cursor: usize,
}

impl BufferSource {
    pub fn new(buffer: AudioBuffer) -> Result<Self, VoiceError> {
        if buffer.sample_rate != VOICE_SAMPLE_RATE {
            return Err(VoiceError::InvalidAudio(
                "recorded audio must be 16 kHz mono",
            ));
        }
        Ok(Self { buffer, cursor: 0 })
    }
}

impl AudioSource for BufferSource {
    fn read_block(&mut self, out: &mut [f32]) -> Result<usize, VoiceError> {
        let remaining = self.buffer.samples.len().saturating_sub(self.cursor);
        let take = remaining.min(out.len());
        if take == 0 {
            return Ok(0);
        }
        out[..take].copy_from_slice(&self.buffer.samples[self.cursor..self.cursor + take]);
        self.cursor += take;
        Ok(take)
    }
}

pub struct WavSource {
    source: BufferSource,
}

impl WavSource {
    pub fn open(path: &Path) -> Result<Self, VoiceError> {
        let buffer = AudioBuffer::read_wav_file(path)?;
        Ok(Self {
            source: BufferSource::new(buffer)?,
        })
    }
}

impl AudioSource for WavSource {
    fn read_block(&mut self, out: &mut [f32]) -> Result<usize, VoiceError> {
        self.source.read_block(out)
    }
}

/// Captures 16 kHz mono PCM16 from a PipeWire source. By default it uses the
/// `atlas_voice.mic` node (real microphone + WebRTC echo cancellation and
/// noise suppression). Set `ATLAS_VOICE_MIC_TARGET` to override the target or
/// to `default` to use the system default source.
pub struct MicrophoneSource {
    child: Child,
    stdout: ChildStdout,
    target: Option<String>,
}

fn pipewire_target(env_name: &str, default: &str) -> Option<String> {
    match std::env::var(env_name) {
        Ok(value) if value.trim().eq_ignore_ascii_case("default") || value.trim().is_empty() => {
            None
        }
        Ok(value) => Some(value.trim().to_owned()),
        Err(_) => Some(default.to_owned()),
    }
}

impl MicrophoneSource {
    pub fn open() -> Result<Self, VoiceError> {
        Self::open_target(pipewire_target("ATLAS_VOICE_MIC_TARGET", "atlas_voice.mic"))
    }

    pub fn open_target(target: Option<String>) -> Result<Self, VoiceError> {
        let mut command = Command::new("/usr/bin/pw-record");
        if let Some(ref target) = target {
            command.arg("--target").arg(target);
        }
        let mut child = command
            .args([
                "--raw",
                "--latency",
                "20ms",
                "--rate",
                "16000",
                "--channels",
                "1",
                "--channel-map",
                "MONO",
                "--format",
                "s16",
                "-",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|error| VoiceError::Microphone(error.to_string()))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| VoiceError::Microphone("microphone pipe is unavailable".to_owned()))?;
        Ok(Self {
            child,
            stdout,
            target,
        })
    }

    /// Returns the PipeWire source target passed to `pw-record`, or
    /// "system default" when no target was requested.
    pub fn target_label(&self) -> String {
        self.target
            .clone()
            .unwrap_or_else(|| "system default".to_owned())
    }
}

impl AudioSource for MicrophoneSource {
    fn read_block(&mut self, out: &mut [f32]) -> Result<usize, VoiceError> {
        let mut bytes = vec![0_u8; out.len() * 2];
        let mut filled = 0;
        while filled < bytes.len() {
            let read = self
                .stdout
                .read(&mut bytes[filled..])
                .map_err(|error| VoiceError::Microphone(error.to_string()))?;
            if read == 0 {
                break;
            }
            filled += read;
        }
        let samples = filled / 2;
        for (index, chunk) in bytes[..samples * 2].chunks_exact(2).enumerate() {
            let value = i16::from_le_bytes([chunk[0], chunk[1]]);
            out[index] = value as f32 / 32768.0;
        }
        if samples == 0 && filled > 0 {
            return Err(VoiceError::Microphone(
                "odd microphone byte count".to_owned(),
            ));
        }
        Ok(samples)
    }
}

impl Drop for MicrophoneSource {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

pub trait AudioOutput {
    /// Starts playing a sentence. Must return without waiting for playback.
    fn start(&mut self, audio: AudioBuffer) -> Result<(), VoiceError>;
    /// Stops playback at once and clears any queued samples.
    fn stop(&mut self) -> Result<(), VoiceError>;
    fn is_active(&mut self) -> bool;
    /// Advances the playback clock by `samples` and returns the played
    /// reference block for echo cancellation.
    fn tick_reference(&mut self, samples: usize) -> Vec<f32>;
    fn played_samples(&self) -> usize;
}

/// Deterministic in-memory output used by recorded-audio proofs.
pub struct VirtualOutput {
    current: Option<AudioBuffer>,
    position: usize,
    played: usize,
}

impl VirtualOutput {
    pub fn new() -> Self {
        Self {
            current: None,
            position: 0,
            played: 0,
        }
    }
}

impl Default for VirtualOutput {
    fn default() -> Self {
        Self::new()
    }
}

impl AudioOutput for VirtualOutput {
    fn start(&mut self, audio: AudioBuffer) -> Result<(), VoiceError> {
        self.current = Some(audio);
        self.position = 0;
        Ok(())
    }

    fn stop(&mut self) -> Result<(), VoiceError> {
        self.current = None;
        self.position = 0;
        Ok(())
    }

    fn is_active(&mut self) -> bool {
        self.current
            .as_ref()
            .map(|audio| self.position < audio.samples.len())
            .unwrap_or(false)
    }

    fn tick_reference(&mut self, samples: usize) -> Vec<f32> {
        let mut out = vec![0.0; samples];
        let Some(audio) = self.current.as_ref() else {
            return out;
        };
        let remaining = audio.samples.len().saturating_sub(self.position);
        let take = remaining.min(samples);
        out[..take].copy_from_slice(&audio.samples[self.position..self.position + take]);
        self.position += take;
        self.played += take;
        if self.position >= audio.samples.len() {
            self.current = None;
            self.position = 0;
        }
        out
    }

    fn played_samples(&self) -> usize {
        self.played
    }
}

struct CommandOutputShared {
    stop: AtomicBool,
    active: AtomicBool,
    reference: Mutex<VecDeque<f32>>,
    child: Mutex<Option<Child>>,
    played: Mutex<usize>,
}

/// Plays TTS audio through `pw-play` (PipeWire) on a background thread and
/// feeds the written samples into the echo-cancellation reference ring. By
/// default it targets `atlas_voice.speaker`, the echo-cancel sink that feeds
/// the real speakers. `ATLAS_VOICE_SPK_TARGET` overrides the target, or
/// `default` selects the system default sink.
pub struct CommandAudioOutput {
    shared: Arc<CommandOutputShared>,
    worker: Option<JoinHandle<()>>,
    target: Option<Option<String>>,
}

impl CommandAudioOutput {
    pub fn new() -> Self {
        Self {
            shared: Arc::new(CommandOutputShared {
                stop: AtomicBool::new(false),
                active: AtomicBool::new(false),
                reference: Mutex::new(VecDeque::new()),
                child: Mutex::new(None),
                played: Mutex::new(0),
            }),
            worker: None,
            target: None,
        }
    }

    /// Overrides the PipeWire sink target. `None` selects the system default sink.
    pub fn with_target(target: Option<String>) -> Self {
        let mut output = Self::new();
        output.target = Some(target);
        output
    }

    fn join_worker(&mut self) {
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

impl Default for CommandAudioOutput {
    fn default() -> Self {
        Self::new()
    }
}

impl AudioOutput for CommandAudioOutput {
    fn start(&mut self, audio: AudioBuffer) -> Result<(), VoiceError> {
        self.stop()?;
        self.join_worker();
        self.shared.stop.store(false, Ordering::SeqCst);
        self.shared.active.store(true, Ordering::SeqCst);
        if let Ok(mut reference) = self.shared.reference.lock() {
            reference.clear();
        }
        let shared = Arc::clone(&self.shared);
        let target = self
            .target
            .clone()
            .unwrap_or_else(|| pipewire_target("ATLAS_VOICE_SPK_TARGET", "atlas_voice.speaker"));
        let worker = thread::spawn(move || {
            let mut command = Command::new("/usr/bin/pw-play");
            if let Some(target) = target {
                command.arg("--target").arg(target);
            }
            let mut child = match command
                .args([
                    "--raw",
                    "--latency",
                    "20ms",
                    "--rate",
                    "16000",
                    "--channels",
                    "1",
                    "--channel-map",
                    "MONO",
                    "--format",
                    "s16",
                    "-",
                ])
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
            {
                Ok(child) => child,
                Err(_) => {
                    shared.active.store(false, Ordering::SeqCst);
                    return;
                }
            };
            let stdin = child.stdin.take();
            if let Ok(mut slot) = shared.child.lock() {
                *slot = Some(child);
            }
            if let Some(mut stdin) = stdin {
                let mut position = 0;
                while position < audio.samples.len() {
                    if shared.stop.load(Ordering::SeqCst) {
                        break;
                    }
                    let end = (position + 320).min(audio.samples.len());
                    let mut bytes = Vec::with_capacity((end - position) * 2);
                    for sample in &audio.samples[position..end] {
                        let value = (sample.clamp(-1.0, 1.0) * i16::MAX as f32).round() as i16;
                        bytes.extend_from_slice(&value.to_le_bytes());
                    }
                    if stdin.write_all(&bytes).is_err() {
                        break;
                    }
                    let _ = stdin.flush();
                    if let Ok(mut reference) = shared.reference.lock() {
                        for sample in &audio.samples[position..end] {
                            if reference.len() >= VOICE_SAMPLE_RATE as usize * 2 {
                                reference.pop_front();
                            }
                            reference.push_back(*sample);
                        }
                    }
                    if let Ok(mut played) = shared.played.lock() {
                        *played += end - position;
                    }
                    position = end;
                }
            }
            if let Ok(mut slot) = shared.child.lock() {
                if let Some(child) = slot.as_mut() {
                    let _ = child.kill();
                    let _ = child.wait();
                }
                *slot = None;
            }
            shared.active.store(false, Ordering::SeqCst);
        });
        self.worker = Some(worker);
        Ok(())
    }

    fn stop(&mut self) -> Result<(), VoiceError> {
        self.shared.stop.store(true, Ordering::SeqCst);
        if let Ok(mut slot) = self.shared.child.lock() {
            if let Some(child) = slot.as_mut() {
                let _ = child.kill();
            }
        }
        self.shared.active.store(false, Ordering::SeqCst);
        Ok(())
    }

    fn is_active(&mut self) -> bool {
        self.shared.active.load(Ordering::SeqCst)
    }

    fn tick_reference(&mut self, samples: usize) -> Vec<f32> {
        let mut out = vec![0.0; samples];
        if let Ok(mut reference) = self.shared.reference.lock() {
            for slot in &mut out {
                if let Some(sample) = reference.pop_front() {
                    *slot = sample;
                }
            }
        }
        out
    }

    fn played_samples(&self) -> usize {
        self.shared.played.lock().map(|played| *played).unwrap_or(0)
    }
}

impl Drop for CommandAudioOutput {
    fn drop(&mut self) {
        let _ = self.stop();
        self.join_worker();
    }
}

pub trait AudioDucker {
    fn set_ducked(&mut self, ducked: bool) -> Result<(), VoiceError>;
}

pub struct NoopDucker;

impl AudioDucker for NoopDucker {
    fn set_ducked(&mut self, _ducked: bool) -> Result<(), VoiceError> {
        Ok(())
    }
}

/// Ducker that records transitions for tests and recorded-audio proofs.
#[derive(Clone, Default)]
pub struct RecordingDucker {
    calls: Arc<Mutex<Vec<bool>>>,
}

impl RecordingDucker {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn calls(&self) -> Vec<bool> {
        self.calls
            .lock()
            .map(|calls| calls.clone())
            .unwrap_or_default()
    }
}

impl AudioDucker for RecordingDucker {
    fn set_ducked(&mut self, ducked: bool) -> Result<(), VoiceError> {
        if let Ok(mut calls) = self.calls.lock() {
            calls.push(ducked);
        }
        Ok(())
    }
}
