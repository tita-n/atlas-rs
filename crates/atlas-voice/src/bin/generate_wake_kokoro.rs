//! Generates synthetic wake-word and negative speech data with local Kokoro TTS.
//!
//! Output layout (all 16 kHz mono WAV):
//!   <root>/<model>/train_pos_*.wav, test_pos_*.wav
//!   <root>/<model>/train_neg_*.wav, test_neg_*.wav      (model-specific confusables)
//!   <root>/shared/train_neg_*.wav, test_neg_*.wav       (shared general negatives)

use std::path::{Path, PathBuf};
use std::time::Instant;

use atlas_voice::{AudioBuffer, KokoroTts, VoiceModelPaths};

const SIMPLE_SENTENCES: &[&str] = &[
    "Please turn on the kitchen light.",
    "Remind me to call my sister at six.",
    "What is the weather like tomorrow morning?",
    "Play some quiet music for dinner.",
    "Set a timer for twenty minutes.",
    "Add milk, bread and eggs to my shopping list.",
    "How far is the train station from here?",
    "Read the latest news headlines for me.",
    "Open the calendar and check my meetings.",
    "Take a note: buy new batteries for the remote.",
    "What time does the pharmacy close today?",
    "Please lower the volume a little bit.",
    "Send a message to my brother that I am on my way.",
    "Tell me a short story about a clever fox.",
    "How many cups are in one litre of water?",
    "Cancel my alarm for Saturday morning.",
    "What is the capital city of Kenya?",
    "Please check the traffic on my usual route.",
    "Start the coffee maker in five minutes.",
    "Where did I put my keys last night?",
];

const HELD_OUT_SENTENCES: &[&str] = &[
    "The library closes early on public holidays.",
    "Could you explain the instructions one more time?",
    "We should leave before the rain starts again.",
    "My laptop needs a software update this evening.",
    "The children are playing football in the yard.",
    "Please pass the salt and pepper to your aunt.",
    "I forgot to water the plants on the balcony.",
    "The meeting moved to Thursday afternoon at three.",
    "Let us cook rice and beans for supper tonight.",
    "Traffic was very slow on the bridge this morning.",
    "She asked whether the package had arrived yet.",
    "Remember to bring your umbrella and warm jacket.",
    "The doctor will call you with the test results.",
    "Our neighbour is planting tomatoes behind the fence.",
    "Turn down the radio while I answer the phone.",
    "The bus leaves the station every fifteen minutes.",
];

const HEY_CONFUSABLES: &[&str] = &[
    "Hey at last, you made it.",
    "Hey, add glass to the table.",
    "Hey, what time is it?",
    "Atlas is a map of the world.",
    "A glass of water please.",
    "Hey, that is a lot of noise.",
    "They add last week's numbers.",
    "Okay, let us ask the team.",
    "Atlas shrugged when I asked.",
    "Hey, after lunch we should walk.",
];

const STOP_CONFUSABLES: &[&str] = &[
    "Atlas, start the timer.",
    "Atlas is a large book of maps.",
    "Please stop the music for a moment.",
    "Stop the timer when it rings.",
    "The last stop on this line is Central.",
    "Atlas, don't you remember my name?",
    "Atlas shop opens at nine o'clock.",
    "Stop by the market on your way home.",
    "The atlas top shelf is dusty.",
    "Hey Atlas, what is the plan?",
];

struct Rng(u32);

impl Rng {
    fn new(seed: u32) -> Self {
        Self(seed | 1)
    }

    fn next_u32(&mut self) -> u32 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 17;
        self.0 ^= self.0 << 5;
        self.0
    }

    fn unit(&mut self) -> f32 {
        (self.next_u32() as f32) / (u32::MAX as f32)
    }

    fn range(&mut self, low: f32, high: f32) -> f32 {
        low + (high - low) * self.unit()
    }

    fn index(&mut self, len: usize) -> usize {
        if len == 0 {
            0
        } else {
            (self.next_u32() as usize) % len
        }
    }
}

fn augment(audio: &AudioBuffer, rng: &mut Rng, noisy: bool) -> AudioBuffer {
    let speech_rms = audio.rms().max(1e-4);
    let mut samples = audio.samples.clone();
    if noisy {
        let mode = rng.index(3);
        let snr_db = rng.range(6.0, 22.0);
        let noise_level = speech_rms * 10.0_f32.powf(-snr_db / 20.0);
        let mut low = 0.0_f32;
        let mut phase = rng.range(0.0, std::f32::consts::TAU);
        let step = rng.range(0.03, 0.12);
        for sample in &mut samples {
            let noise = match mode {
                0 => (rng.next_u32() as f32 / u32::MAX as f32) * 2.0 - 1.0,
                1 => {
                    let white = (rng.next_u32() as f32 / u32::MAX as f32) * 2.0 - 1.0;
                    low = 0.98 * low + 0.02 * white;
                    low * 3.5
                }
                _ => {
                    phase += step;
                    phase.sin() * 0.6 + (rng.next_u32() as f32 / u32::MAX as f32 - 0.5) * 0.25
                }
            };
            *sample += noise * noise_level;
        }
    }
    let gain = rng.range(0.55, 1.0);
    let leading_silence = (rng.range(0.02, 0.28) * 16_000.0) as usize;
    let trailing_silence = (rng.range(0.04, 0.40) * 16_000.0) as usize;
    let mut padded = Vec::with_capacity(leading_silence + samples.len() + trailing_silence);
    padded.extend(std::iter::repeat_n(0.0, leading_silence));
    padded.extend(
        samples
            .into_iter()
            .map(|sample| (sample * gain).clamp(-0.98, 0.98)),
    );
    padded.extend(std::iter::repeat_n(0.0, trailing_silence));
    AudioBuffer::new_16k(padded)
}

fn save(
    directory: &Path,
    name: &str,
    audio: &AudioBuffer,
) -> Result<(), Box<dyn std::error::Error>> {
    std::fs::create_dir_all(directory)?;
    let path = directory.join(format!("{name}.wav"));
    audio.write_wav_file(&path)?;
    Ok(())
}

struct Args {
    root: PathBuf,
    task: String,
    max_voices: Option<usize>,
}

fn parse_args() -> Result<Args, String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut root: Option<PathBuf> = None;
    let mut task: Option<String> = None;
    let mut max_voices = None;
    let mut index = 0;
    while index < args.len() {
        let next = |index: &mut usize, flag: &str| -> Result<String, String> {
            *index += 1;
            args.get(*index)
                .cloned()
                .ok_or_else(|| format!("{flag} requires a value"))
        };
        match args[index].as_str() {
            "--root" => root = Some(PathBuf::from(next(&mut index, "--root")?)),
            "--task" => task = Some(next(&mut index, "--task")?),
            "--max-voices" => {
                max_voices = Some(
                    next(&mut index, "--max-voices")?
                        .parse()
                        .map_err(|_| "--max-voices must be a number".to_owned())?,
                );
            }
            other => return Err(format!("unknown argument: {other}")),
        }
        index += 1;
    }
    Ok(Args {
        root: root.ok_or("--root is required")?,
        task: task.ok_or("--task is required")?,
        max_voices,
    })
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let args = parse_args()?;
    let models = VoiceModelPaths::resolve();
    let mut tts = KokoroTts::new(&models)?;
    let speakers = tts.speaker_count().max(1);
    let train_split = (speakers * 3 / 4).max(1);
    let mut rng = Rng::new(0x51a7_c0de);
    let started = Instant::now();
    let mut written = 0_usize;
    let mut synthesised = 0_usize;

    let task = args.task.as_str();
    if task == "pos-hey" || task == "pos-stop" {
        let model = if task == "pos-hey" { "hey" } else { "stop" };
        let phrases: &[&str] = if task == "pos-hey" {
            &["Hey Atlas", "Hey, Atlas", "Hey Atlas!", "Hey, Atlas?"]
        } else {
            &["Atlas, stop", "Atlas stop", "Atlas stop!", "Atlas, stop."]
        };
        let directory = args.root.join(model);
        for (is_test, voices) in [(false, 0..train_split), (true, train_split..speakers)] {
            for (count, sid) in voices.clone().enumerate() {
                if args.max_voices.is_some_and(|max| count >= max) {
                    break;
                }
                tts.set_speaker(sid)?;
                let speeds = if is_test {
                    vec![0.85_f32, 0.95, 1.05, 1.15]
                } else {
                    vec![0.9_f32, 1.0, 1.1]
                };
                let mut base_index = 0_usize;
                for (phrase_index, phrase) in phrases.iter().enumerate() {
                    let speed = speeds[(phrase_index + sid as usize) % speeds.len()];
                    let audio = tts.synthesize_with_speed(phrase, speed)?;
                    synthesised += 1;
                    let variants = if is_test { 4 } else { 3 };
                    for variant in 0..variants {
                        let noisy = variant == 0 || rng.unit() < 0.5;
                        let augmented = augment(&audio, &mut rng, noisy);
                        let split = if is_test { "test" } else { "train" };
                        let name = format!("{split}_pos_kokoro_s{sid:02}_{base_index:03}");
                        save(&directory, &name, &augmented)?;
                        written += 1;
                        base_index += 1;
                    }
                }
            }
        }
    } else if task == "neg-shared" {
        let directory = args.root.join("shared");
        for (is_test, voices, sentences) in [
            (false, 0..train_split, SIMPLE_SENTENCES),
            (true, train_split..speakers, HELD_OUT_SENTENCES),
        ] {
            for (voice_count, sid) in voices.enumerate() {
                if args.max_voices.is_some_and(|max| voice_count >= max) {
                    break;
                }
                tts.set_speaker(sid)?;
                let mut clip_index = 0_usize;
                for step in 0..6 {
                    let phrase = sentences[(sid as usize * 3 + step * 5) % sentences.len()];
                    let speed = [0.9_f32, 1.0, 1.1][(sid as usize + step) % 3];
                    let audio = tts.synthesize_with_speed(phrase, speed)?;
                    synthesised += 1;
                    for variant in 0..2 {
                        let noisy = variant == 1 || rng.unit() < 0.4;
                        let augmented = augment(&audio, &mut rng, noisy);
                        let split = if is_test { "test" } else { "train" };
                        let name = format!("{split}_neg_kokoro_s{sid:02}_{clip_index:03}");
                        save(&directory, &name, &augmented)?;
                        written += 1;
                        clip_index += 1;
                    }
                }
            }
        }
    } else if task == "neg-hey" || task == "neg-stop" {
        let (model, confusables) = if task == "neg-hey" {
            ("hey", HEY_CONFUSABLES)
        } else {
            ("stop", STOP_CONFUSABLES)
        };
        let directory = args.root.join(model);
        for (is_test, voices) in [(false, 0..train_split), (true, train_split..speakers)] {
            for (voice_count, sid) in voices.enumerate() {
                if args.max_voices.is_some_and(|max| voice_count >= max) {
                    break;
                }
                tts.set_speaker(sid)?;
                for step in 0..4_usize {
                    let phrase = confusables[(sid as usize + step * 3) % confusables.len()];
                    let speed = [0.9_f32, 1.0, 1.1][(sid as usize + step) % 3];
                    let audio = tts.synthesize_with_speed(phrase, speed)?;
                    synthesised += 1;
                    let noisy = step % 2 == 1;
                    let augmented = augment(&audio, &mut rng, noisy);
                    let split = if is_test { "test" } else { "train" };
                    let name = format!("{split}_neg_confusable_s{sid:02}_{step:03}");
                    save(&directory, &name, &augmented)?;
                    written += 1;
                }
            }
        }
    } else {
        return Err(format!("unknown task: {task}").into());
    }
    println!(
        "task={task} wrote={written} synthesised={synthesised} seconds={:.1} root={}",
        started.elapsed().as_secs_f32(),
        args.root.display()
    );
    Ok(())
}

fn main() {
    if let Err(error) = run() {
        eprintln!("generate_wake_kokoro: {error}");
        std::process::exit(1);
    }
}
