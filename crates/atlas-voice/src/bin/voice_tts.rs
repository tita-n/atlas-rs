//! Small helper that synthesizes text with the local Kokoro model to a WAV file.
//!
//! Used by live proof scripts and manual testing; not part of the daemon path.

use std::path::PathBuf;

use atlas_voice::{KokoroTts, VoiceModelPaths};

fn main() {
    if let Err(error) = run() {
        eprintln!("voice_tts: {error}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut text = String::new();
    let mut output: Option<PathBuf> = None;
    let mut speaker = 0_i32;
    let mut speed = 1.0_f32;
    let mut index = 0;
    while index < args.len() {
        let next = |index: &mut usize, flag: &str| -> Result<String, String> {
            *index += 1;
            args.get(*index)
                .cloned()
                .ok_or_else(|| format!("{flag} requires a value"))
        };
        match args[index].as_str() {
            "--text" => text = next(&mut index, "--text")?,
            "--output" => output = Some(PathBuf::from(next(&mut index, "--output")?)),
            "--speaker" => {
                speaker = next(&mut index, "--speaker")?
                    .parse()
                    .map_err(|_| "--speaker must be an integer".to_owned())?;
            }
            "--speed" => {
                speed = next(&mut index, "--speed")?
                    .parse()
                    .map_err(|_| "--speed must be a number".to_owned())?;
            }
            other => return Err(format!("unknown argument: {other}").into()),
        }
        index += 1;
    }
    let output = output.ok_or("--output is required")?;
    if text.trim().is_empty() {
        return Err("--text is required".into());
    }
    let models = VoiceModelPaths::resolve();
    let mut tts = KokoroTts::with_speaker(&models, speaker)?;
    let audio = tts.synthesize_with_speed(&text, speed)?;
    if let Some(parent) = output.parent() {
        std::fs::create_dir_all(parent)?;
    }
    audio.write_wav_file(&output)?;
    println!(
        "synth output={} speaker={} speed={} ms={} rms={:.4}",
        output.display(),
        speaker,
        speed,
        audio.duration_ms(),
        audio.rms()
    );
    Ok(())
}
