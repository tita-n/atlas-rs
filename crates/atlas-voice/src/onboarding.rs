//! Voice onboarding: enrol voice and accent, set safe word and sudo password,
//! and test the microphone.

use atlas_guard::dangerous_approval::SafeWord;
use atlas_guard::sudo_password::{SudoPassword, SudoPasswordStore};

use crate::audio::{AudioBuffer, AudioSource};
use crate::speaker::{SpeakerEmbedder, VoiceProfile};
use crate::VoiceError;

pub trait SudoPasswordSink {
    fn store_sudo_password(&mut self, password: &SudoPassword) -> Result<(), String>;
}

impl SudoPasswordSink for SudoPasswordStore {
    fn store_sudo_password(&mut self, password: &SudoPassword) -> Result<(), String> {
        self.store(password).map_err(|error| error.to_string())
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct MicrophoneTestResult {
    pub passed: bool,
    pub rms: f32,
    pub peak: f32,
    pub samples: usize,
}

#[derive(Debug, Clone)]
pub struct OnboardingResult {
    pub profile: VoiceProfile,
    pub safe_word_set: bool,
    pub sudo_password_set: bool,
    pub microphone: MicrophoneTestResult,
}

pub fn test_microphone(source: &mut dyn AudioSource) -> Result<MicrophoneTestResult, VoiceError> {
    let mut samples = Vec::new();
    let mut block = vec![0.0_f32; 320];
    for _ in 0..50 {
        let read = source.read_block(&mut block)?;
        if read == 0 {
            break;
        }
        samples.extend_from_slice(&block[..read]);
    }
    if samples.is_empty() {
        return Ok(MicrophoneTestResult {
            passed: false,
            rms: 0.0,
            peak: 0.0,
            samples: 0,
        });
    }
    let audio = AudioBuffer::new_16k(samples);
    let rms = audio.rms();
    let peak = audio.peak();
    Ok(MicrophoneTestResult {
        passed: audio.samples.len() >= 3_200 && rms >= 0.01 && peak >= 0.03,
        rms,
        peak,
        samples: audio.samples.len(),
    })
}

pub fn onboard(
    embedder: &dyn SpeakerEmbedder,
    samples: &[AudioBuffer],
    accent: &str,
    safe_word: &str,
    sudo_password: &str,
    store: &mut dyn SudoPasswordSink,
    microphone: &mut dyn AudioSource,
) -> Result<OnboardingResult, VoiceError> {
    let _safe_word =
        SafeWord::new(safe_word).map_err(|error| VoiceError::Onboarding(error.to_string()))?;
    let password = SudoPassword::new(sudo_password)
        .map_err(|error| VoiceError::Onboarding(error.to_string()))?;
    let profile = VoiceProfile::enroll(embedder, samples, accent, 0.45)?;
    store
        .store_sudo_password(&password)
        .map_err(VoiceError::Onboarding)?;
    let microphone = test_microphone(microphone)?;
    if !microphone.passed {
        return Err(VoiceError::Onboarding(
            "microphone test failed; check the input device".to_owned(),
        ));
    }
    // Keep the safe word alive through validation without placing it in the
    // result or any debug output.
    Ok(OnboardingResult {
        profile,
        safe_word_set: true,
        sudo_password_set: true,
        microphone,
    })
}
