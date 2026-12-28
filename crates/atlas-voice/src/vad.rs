//! Energy-based voice activity detection with an adaptive noise floor.

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct VadConfig {
    pub min_speech_frames: usize,
    pub silence_frames_to_end: usize,
    pub start_margin: f32,
    pub min_rms: f32,
}

impl Default for VadConfig {
    fn default() -> Self {
        Self {
            min_speech_frames: 3,
            silence_frames_to_end: 10,
            start_margin: 2.2,
            min_rms: 0.006,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct VadResult {
    pub speech: bool,
    pub started: bool,
    pub ended: bool,
    pub rms: f32,
}

pub struct VoiceActivityDetector {
    config: VadConfig,
    noise_floor: f32,
    speech: bool,
    speech_candidate_frames: usize,
    silence_frames: usize,
    frames_seen: usize,
}

impl VoiceActivityDetector {
    pub fn new(config: VadConfig) -> Self {
        Self {
            config,
            noise_floor: 0.004,
            speech: false,
            speech_candidate_frames: 0,
            silence_frames: 0,
            frames_seen: 0,
        }
    }

    pub fn reset(&mut self) {
        self.speech = false;
        self.speech_candidate_frames = 0;
        self.silence_frames = 0;
    }

    pub fn is_speech(&self) -> bool {
        self.speech
    }

    pub fn process(&mut self, block: &[f32]) -> VadResult {
        let rms = if block.is_empty() {
            0.0
        } else {
            (block.iter().map(|sample| sample * sample).sum::<f32>() / block.len() as f32).sqrt()
        };
        let threshold = (self.noise_floor * self.config.start_margin).max(self.config.min_rms);
        self.frames_seen += 1;
        if !self.speech {
            if rms >= threshold {
                self.speech_candidate_frames += 1;
                if self.speech_candidate_frames >= self.config.min_speech_frames {
                    self.speech = true;
                    self.silence_frames = 0;
                    return VadResult {
                        speech: true,
                        started: true,
                        ended: false,
                        rms,
                    };
                }
            } else {
                self.speech_candidate_frames = 0;
                self.track_noise(rms);
            }
            VadResult {
                speech: false,
                started: false,
                ended: false,
                rms,
            }
        } else if rms < (self.noise_floor * 1.5).max(self.config.min_rms * 0.6) {
            self.silence_frames += 1;
            if self.silence_frames >= self.config.silence_frames_to_end {
                self.speech = false;
                self.speech_candidate_frames = 0;
                return VadResult {
                    speech: false,
                    started: false,
                    ended: true,
                    rms,
                };
            }
            VadResult {
                speech: true,
                started: false,
                ended: false,
                rms,
            }
        } else {
            self.silence_frames = 0;
            VadResult {
                speech: true,
                started: false,
                ended: false,
                rms,
            }
        }
    }

    fn track_noise(&mut self, rms: f32) {
        if self.frames_seen < 8 {
            self.noise_floor = (self.noise_floor * 3.0 + rms) / 4.0;
        } else {
            self.noise_floor = 0.98 * self.noise_floor + 0.02 * rms;
        }
        self.noise_floor = self.noise_floor.clamp(0.0005, 0.2);
    }
}

impl Default for VoiceActivityDetector {
    fn default() -> Self {
        Self::new(VadConfig::default())
    }
}
