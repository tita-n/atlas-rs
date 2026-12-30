use std::path::PathBuf;
use std::time::Instant;

use atlas_voice::SpeakerEmbedder;
use atlas_voice::{
    AudioBuffer, KokoroTts, SmartTurn, SpeechSynthesizer, SpeechToText, TurnConfig, VadConfig,
    VoiceActivityDetector, VoiceModelPaths, VoiceProfile, WeSpeakerEmbedder, WhisperStt,
};

fn main() {
    if let Err(error) = run() {
        eprintln!("probe failed: {error}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let models = VoiceModelPaths::resolve();
    println!("models: {}", models.root().display());

    println!("loading Whisper...");
    let t0 = Instant::now();
    let mut stt = WhisperStt::new(&models)?;
    println!("Whisper ready in {:?}", t0.elapsed());
    if let Some(wav) = std::env::args().nth(1) {
        let loaded = AudioBuffer::read_wav_file(std::path::Path::new(&wav))?;
        let transcript = stt.transcribe(&loaded)?;
        println!("TRANSCRIPT {wav}: {}", transcript.text);
        return Ok(());
    }

    println!("loading Kokoro...");
    let t1 = Instant::now();
    let mut tts = KokoroTts::new(&models)?;
    println!("Kokoro ready in {:?}", t1.elapsed());

    let sentence = "Please remind me to buy milk and bread tomorrow morning.";
    let t2 = Instant::now();
    let audio = tts.synthesize(sentence)?;
    println!(
        "Kokoro synth: {} ms, {} ms audio, rms {:.4}, rate {}",
        t2.elapsed().as_millis(),
        audio.duration_ms(),
        audio.rms(),
        audio.sample_rate
    );
    let wav_path = PathBuf::from("/tmp/probe_kokoro.wav");
    audio.write_wav_file(&wav_path)?;

    let t3 = Instant::now();
    let transcript = stt.transcribe(&audio)?;
    println!(
        "Whisper transcript ({} ms): {:?}",
        t3.elapsed().as_millis(),
        transcript
    );

    // Verify file roundtrip as STT input.
    let loaded = AudioBuffer::read_wav_file(&wav_path)?;
    let t4 = Instant::now();
    let transcript2 = stt.transcribe(&loaded)?;
    println!(
        "Whisper from wav ({} ms): {:?}",
        t4.elapsed().as_millis(),
        transcript2
    );

    println!("loading WeSpeaker...");
    let embedder = WeSpeakerEmbedder::from_model(&models.speaker()?)?;
    let emb = embedder.embed(&audio)?;
    println!(
        "speaker dim {} first {:?}",
        emb.len(),
        &emb[..3.min(emb.len())]
    );

    let audio2 = tts.synthesize("The quick brown fox jumps over the lazy dog.")?;
    let emb2 = embedder.embed(&audio2)?;
    let dot: f32 = emb.iter().zip(&emb2).map(|(a, b)| a * b).sum();
    println!("same-voice raw dot {dot:.3}");
    let owner_samples = vec![
        tts.synthesize("This is my voice sample number one for enrolment.")?,
        tts.synthesize("This is my voice sample number two for enrolment.")?,
        tts.synthesize("Atlas, only my voice is the owner.")?,
    ];
    let profile = VoiceProfile::enroll(&embedder, &owner_samples, "American", 0.45)?;
    let owner_new = tts.synthesize("What time is it right now?")?;
    println!(
        "owner similarity {:.3} check {:?}",
        profile.similarity(&embedder, &owner_new)?,
        profile.check(&embedder, &owner_new)?
    );
    for speaker in [5_i32, 12, 25, 40] {
        tts.set_speaker(speaker)?;
        let impostor = tts.synthesize("What time is it right now?")?;
        println!(
            "impostor speaker {speaker} similarity {:.3} check {:?}",
            profile.similarity(&embedder, &impostor)?,
            profile.check(&embedder, &impostor)?
        );
    }

    println!("loading Smart Turn...");
    let mut turn = SmartTurn::new(TurnConfig::default(), &models.smart_turn()?)?;
    for text in [
        "Hello.",
        "The weather is nice today.",
        "Please remind me to buy milk and bread tomorrow morning.",
    ] {
        let spoken = tts.synthesize(text)?;
        let t5 = Instant::now();
        let prob = turn.completion_probability(&spoken.samples)?;
        println!(
            "Smart Turn complete {text:?} prob {:.3} in {:?}",
            prob,
            t5.elapsed()
        );
        for fraction in [0.35_f32, 0.5, 0.7, 0.9] {
            let cut = ((spoken.samples.len() as f32 * fraction) as usize).max(1);
            let partial = AudioBuffer::new_16k(spoken.samples[..cut].to_vec());
            let prob_partial = turn.completion_probability(&partial.samples)?;
            println!("  cut {fraction:.2} prob {prob_partial:.3}");
        }
    }
    let silence = vec![0.0_f32; 16_000];
    println!(
        "Smart Turn silence prob {:.3}",
        turn.completion_probability(&silence)?
    );
    let noise: Vec<f32> = (0..16_000)
        .map(|i| ((i as f32) * 0.1).sin() * 0.1)
        .collect();
    println!(
        "Smart Turn tone prob {:.3}",
        turn.completion_probability(&noise)?
    );

    println!("loading VAD...");
    let mut vad = VoiceActivityDetector::new(VadConfig::default(), &models.silero_vad()?)?;
    let mut speech_blocks = 0;
    let mut total_blocks = 0;
    for chunk in audio.samples.chunks(320) {
        let result = vad.process(chunk);
        total_blocks += 1;
        if result.speech {
            speech_blocks += 1;
        }
    }
    println!("VAD speech blocks {speech_blocks}/{total_blocks}");
    Ok(())
}
