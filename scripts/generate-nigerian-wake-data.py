#!/usr/bin/env python3
"""Adds Nigerian English wake-word samples to an existing wake data root.

Sources:
  * Two Nigerian-accented English VITS models (male and female) for wake and
    confusable phrases.
  * The Nigerian Accented English Speech Data 1.0 dataset (Common Voice
    derived, 3402 speakers, ~11 h) for non-wake negatives. Train and
    validation/test speakers are kept separate.

Usage: generate-nigerian-wake-data.py --root DIR --voices-dir DIR [--data-dir DIR]
"""
import argparse
import io
import json
import math
import os
from pathlib import Path

import numpy as np
import pyarrow.parquet as pq
import soundfile as sf
import torch
from transformers import AutoTokenizer, VitsModel

ROOT = Path("/home/titan/.local/share/atlas/models/voice")
HEY_POS = ["Hey Atlas", "Hey, Atlas", "Hey Atlas!", "Hey, Atlas?"]
STOP_POS = ["Atlas, stop", "Atlas stop", "Atlas stop!", "Atlas, stop."]
HEY_CONF = [
    "Hey at last, you made it.",
    "Hey, what time is it?",
    "Atlas is a map of the world.",
    "A glass of water please.",
    "Hey, that is a lot of noise.",
]
STOP_CONF = [
    "Atlas, start the timer.",
    "Atlas is a large book of maps.",
    "Stop the timer when it rings.",
    "The last stop on this line is Central.",
    "Hey Atlas, what is the plan?",
]
GENERAL = [
    "Please turn on the kitchen light.",
    "Remind me to call my sister at six.",
    "What is the weather like tomorrow morning?",
    "Set a timer for twenty minutes.",
    "Add milk, bread and eggs to my shopping list.",
    "Please lower the volume a little bit.",
    "The children are playing football in the yard.",
    "We should leave before the rain starts again.",
    "Could you explain the instructions one more time?",
    "Turn down the radio while I answer the phone.",
]


def augment(samples, sr, rng, noisy=True):
    samples = np.asarray(samples, dtype=np.float32).copy()
    rms = float(np.sqrt(np.mean(samples * samples) + 1e-12))
    if noisy:
        snr_db = rng.uniform(6.0, 22.0)
        mode = int(rng.integers(0, 3))
        level = rms * (10.0 ** (-snr_db / 20.0))
        if mode == 0:
            noise = rng.uniform(-1.0, 1.0, len(samples)).astype(np.float32)
        elif mode == 1:
            white = rng.uniform(-1.0, 1.0, len(samples)).astype(np.float32)
            noise = np.zeros_like(white)
            acc = 0.0
            for i, value in enumerate(white):
                acc = 0.98 * acc + 0.02 * value
                noise[i] = acc * 3.5
        else:
            t = np.arange(len(samples), dtype=np.float32) / sr
            freq = rng.uniform(50.0, 180.0)
            noise = (np.sin(2.0 * math.pi * freq * t) * 0.6
                     + rng.uniform(-0.5, 0.5, len(samples)).astype(np.float32) * 0.25)
        samples = samples + noise * level
    gain = rng.uniform(0.55, 1.0)
    lead = int(rng.uniform(0.02, 0.28) * sr)
    tail = int(rng.uniform(0.04, 0.40) * sr)
    out = np.concatenate([np.zeros(lead, dtype=np.float32),
                          np.clip(samples * gain, -0.98, 0.98),
                          np.zeros(tail, dtype=np.float32)])
    return out


def save_wav(path, samples, sr=16000):
    path.parent.mkdir(parents=True, exist_ok=True)
    sf.write(str(path), samples, sr, subtype="PCM_16")


def synthesize_voice(model_dir, texts, speeds, rng, max_clips=None):
    model = VitsModel.from_pretrained(str(model_dir))
    tokenizer = AutoTokenizer.from_pretrained(str(model_dir))
    model.eval()
    out = []
    for text in texts:
        for speed in speeds:
            inputs = tokenizer(text, return_tensors="pt")
            with torch.no_grad():
                waveform = model(**inputs, speaking_rate=speed).waveform[0].cpu().numpy().astype(np.float32)
            out.append((text, speed, waveform, model.config.sampling_rate))
            if max_clips and len(out) >= max_clips:
                return out
    return out


def generate_tts_clips(voices_dir, root, seed=20261229):
    rng = np.random.default_rng(seed)
    male_dir = voices_dir / "ng_tts_male"
    female_dir = voices_dir / "ng_tts_female"
    specs = [
        ("hey", "train_pos", [male_dir, female_dir], HEY_POS, [0.9, 1.0, 1.1], 2),
        ("hey", "test_pos", [male_dir, female_dir], HEY_POS, [0.85, 0.95, 1.05, 1.15], 3),
        ("stop", "train_pos", [male_dir, female_dir], STOP_POS, [0.9, 1.0, 1.1], 2),
        ("stop", "test_pos", [male_dir, female_dir], STOP_POS, [0.85, 0.95, 1.05, 1.15], 3),
    ]
    counts = {}
    for model_name, split, dirs, texts, speeds, variants in specs:
        target = root / model_name
        for dir_index, model_dir in enumerate(dirs):
            voice = dir_index  # 0 male, 1 female
            clips = synthesize_voice(model_dir, texts, speeds, rng)
            for ci, (_, _, waveform, sr) in enumerate(clips):
                for variant in range(variants):
                    noisy = variant > 0 or rng.uniform() < 0.5
                    aug = augment(waveform, sr, rng, noisy)
                    name = f"{split}_ng_tts{voice}_{ci:03}_{variant}"
                    save_wav(target / f"{name}.wav", aug)
                    counts[split] = counts.get(split, 0) + 1
        print(f"tts {model_name}/{split}: clips={sum(1 for _ in target.glob(split + '_ng_tts*.wav'))}")
    for model_name, conf, prefix in [("hey", HEY_CONF, "hey"), ("stop", STOP_CONF, "stop")]:
        target = root / model_name
        for model_dir, split in [(male_dir, "train"), (female_dir, "test")]:
            clips = synthesize_voice(model_dir, conf, [0.95, 1.05], rng)
            for ci, (_, _, waveform, sr) in enumerate(clips):
                aug = augment(waveform, sr, rng, noisy=(ci % 2 == 1))
                save_wav(target / f"{split}_neg_ng_tts_{prefix}_{ci:03}.wav", aug)
        print(f"tts confusables {model_name}: train/test added")


def decode_slice(waveform):
    return np.asarray(waveform, dtype=np.float32)


def pack_real_negatives(data_dir, root, chunk_seconds=24.0, sr=16000):
    shared = root / "shared"
    rng = np.random.default_rng(77123)
    stats = {}
    for split, out_split in [("train", "train"), ("validation", "test"), ("test", "test")]:
        table = pq.read_table(str(data_dir / f"{split}.parquet"))
        data = table.to_pydict()
        order = list(range(len(data["audio"])))
        rng.shuffle(order)
        chunk_samples = int(chunk_seconds * sr)
        gap = np.zeros(int(0.35 * sr), dtype=np.float32)
        buffer = []
        buffered = 0
        chunk_index = 0
        total_samples = 0
        used_clips = 0
        split_tag = "train" if split == "train" else f"{split}"
        for idx in order:
            blob = data["audio"][idx]["bytes"]
            try:
                waveform, sample_rate = sf.read(io.BytesIO(blob), dtype="float32")
            except Exception:
                continue
            if waveform.ndim > 1:
                waveform = waveform[:, 0]
            if sample_rate != sr:
                # Linear resample (only a safety net; dataset is 16 kHz).
                count = int(round(len(waveform) * sr / sample_rate))
                positions = np.linspace(0, len(waveform) - 1, count)
                waveform = np.interp(positions, np.arange(len(waveform)), waveform).astype(np.float32)
            if len(waveform) < int(0.4 * sr):
                continue
            peak = float(np.max(np.abs(waveform)))
            if peak > 0.99:
                waveform = waveform / peak * 0.98
            buffer.append(waveform)
            buffer.append(gap)
            buffered += len(waveform) + len(gap)
            total_samples += len(waveform)
            used_clips += 1
            if buffered >= chunk_samples:
                audio = np.concatenate(buffer)
                name = f"{out_split}_neg_ng_real_{split_tag}_{chunk_index:04d}"
                save_wav(shared / f"{name}.wav", audio, sr)
                chunk_index += 1
                buffer = []
                buffered = 0
        if buffer:
            audio = np.concatenate(buffer)
            if len(audio) >= int(1.0 * sr):
                name = f"{out_split}_neg_ng_real_{split_tag}_{chunk_index:04d}"
                save_wav(shared / f"{name}.wav", audio, sr)
                chunk_index += 1
        stats[split] = {
            "clips": used_clips,
            "seconds": round(total_samples / sr, 1),
            "chunks": chunk_index,
        }
        print(f"real negatives {split}: {stats[split]}")
    (root / "ng_real_stats.json").write_text(json.dumps(stats, indent=2))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", required=True)
    parser.add_argument("--voices-dir", default=str(ROOT))
    parser.add_argument("--data-dir", default=str(ROOT / "ng_data"))
    parser.add_argument("--skip-tts", action="store_true")
    parser.add_argument("--skip-real", action="store_true")
    args = parser.parse_args()
    root = Path(args.root)
    root.mkdir(parents=True, exist_ok=True)
    if not args.skip_tts:
        generate_tts_clips(Path(args.voices_dir), root)
    if not args.skip_real:
        pack_real_negatives(Path(args.data_dir), root)


if __name__ == "__main__":
    main()
