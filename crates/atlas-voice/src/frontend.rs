//! Echo cancellation and noise suppression for 16 kHz mono microphone audio.

/// Stateful NLMS adaptive echo canceller. Feed the clean/near-end sample and
/// the far-end (playback) reference sample for each sample in time order.
pub struct EchoCanceller {
    weights: Vec<f32>,
    history: Vec<f32>,
    head: usize,
    mu: f32,
}

impl EchoCanceller {
    pub fn new(taps: usize, mu: f32) -> Self {
        let taps = taps.max(1);
        Self {
            weights: vec![0.0; taps],
            history: vec![0.0; taps],
            head: 0,
            mu: mu.clamp(0.0, 1.0),
        }
    }

    pub fn process(&mut self, near: f32, far: f32) -> f32 {
        let taps = self.weights.len();
        self.history[self.head] = far;
        let mut estimate = 0.0_f32;
        let mut norm = 0.0_f32;
        for delay in 0..taps {
            let index = (self.head + taps - delay) % taps;
            let reference = self.history[index];
            estimate += self.weights[delay] * reference;
            norm += reference * reference;
        }
        let error = near - estimate;
        let gain = self.mu * error / (norm + 1e-4);
        for delay in 0..taps {
            let index = (self.head + taps - delay) % taps;
            self.weights[delay] += gain * self.history[index];
        }
        self.head = (self.head + 1) % taps;
        error
    }

    pub fn reset(&mut self) {
        self.weights.fill(0.0);
        self.history.fill(0.0);
        self.head = 0;
    }
}

/// Stationary-noise suppressor: high-pass filter plus a smoothed noise-floor
/// gate that preserves speech bursts and attenuates quiet background frames.
pub struct NoiseSuppressor {
    previous_input: f32,
    previous_output: f32,
    noise_floor: f32,
    gain: f32,
}

impl NoiseSuppressor {
    pub fn new() -> Self {
        Self {
            previous_input: 0.0,
            previous_output: 0.0,
            noise_floor: 0.02,
            gain: 1.0,
        }
    }

    pub fn reset(&mut self) {
        self.previous_input = 0.0;
        self.previous_output = 0.0;
        self.noise_floor = 0.02;
        self.gain = 1.0;
    }

    pub fn process_block(&mut self, block: &[f32]) -> Vec<f32> {
        if block.is_empty() {
            return Vec::new();
        }
        let mut filtered = Vec::with_capacity(block.len());
        for sample in block {
            // One-pole high-pass at roughly 80 Hz removes DC and rumble.
            let highpass = 0.969 * (self.previous_output + *sample - self.previous_input);
            self.previous_input = *sample;
            self.previous_output = highpass;
            filtered.push(highpass);
        }
        let rms = (filtered.iter().map(|sample| sample * sample).sum::<f32>()
            / filtered.len() as f32)
            .sqrt();
        let noise_only = rms < self.noise_floor * 2.5;
        if noise_only {
            self.noise_floor = 0.95 * self.noise_floor + 0.05 * rms.max(1e-4);
        } else {
            self.noise_floor = 0.999 * self.noise_floor + 0.001 * rms.max(1e-4);
        }
        let target_gain = if noise_only { 0.25 } else { 1.0 };
        self.gain = 0.8 * self.gain + 0.2 * target_gain;
        let floor = self.noise_floor.max(1e-4);
        for sample in &mut filtered {
            let magnitude = sample.abs();
            let soft_gate = if magnitude < floor { 0.35 } else { 1.0 };
            *sample *= self.gain * soft_gate;
        }
        filtered
    }
}

impl Default for NoiseSuppressor {
    fn default() -> Self {
        Self::new()
    }
}

/// Front-end for microphone capture: echo cancellation followed by noise
/// suppression.
pub struct AudioFrontEnd {
    echo: EchoCanceller,
    noise: NoiseSuppressor,
}

impl AudioFrontEnd {
    pub fn new() -> Self {
        Self {
            echo: EchoCanceller::new(256, 0.6),
            noise: NoiseSuppressor::new(),
        }
    }

    /// Process one microphone block with the matching playback reference.
    /// `far` may be shorter than `near`; missing reference samples are zeros.
    pub fn process_block(&mut self, near: &[f32], far: &[f32]) -> Vec<f32> {
        let mut cancelled = Vec::with_capacity(near.len());
        for (index, sample) in near.iter().enumerate() {
            let reference = far.get(index).copied().unwrap_or(0.0);
            cancelled.push(self.echo.process(*sample, reference));
        }
        self.noise.process_block(&cancelled)
    }

    pub fn reset(&mut self) {
        self.echo.reset();
        self.noise.reset();
    }
}

impl Default for AudioFrontEnd {
    fn default() -> Self {
        Self::new()
    }
}
