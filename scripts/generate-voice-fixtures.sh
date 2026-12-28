#!/usr/bin/env bash
# Regenerates the recorded-audio fixtures for the atlas-voice tests.
# Requires espeak-ng and ffmpeg. Output is 16 kHz mono PCM16 WAV.
set -euo pipefail

REPO="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
OUT="$REPO/crates/atlas-voice/tests/fixtures/audio"
mkdir -p "$OUT"
rm -f "$OUT"/*.wav

say() {
    local name="$1" voice="$2" speed="$3" pitch="$4" text="$5"
    local raw
    raw="$(mktemp "${TMPDIR:-/tmp}/atlas-voice-fixture.XXXXXX.wav")"
    espeak-ng --stdout -v "$voice" -s "$speed" -p "$pitch" "$text" >"$raw"
    ffmpeg -v error -y -i "$raw" -ac 1 -ar 16000 -c:a pcm_s16le "$OUT/$name.wav"
    rm -f "$raw"
}

# Wake-word training positives: owner and other accents say "Hey Atlas".
say train_pos_hey_atlas_01 en-us 140 40 "Hey Atlas"
say train_pos_hey_atlas_02 en-us 160 50 "Hey Atlas"
say train_pos_hey_atlas_03 en-gb 150 45 "Hey, Atlas"
say train_pos_hey_atlas_04 en-gb-x-rp 170 55 "Hey Atlas"
say train_pos_hey_atlas_05 en-us 130 35 "Hey Atlas!"
say train_pos_hey_atlas_06 en-us 180 60 "Hey Atlas"
say train_pos_hey_atlas_07 en-us 125 45 "Hey Atlas"
say train_pos_hey_atlas_08 en-gb-x-rp 180 60 "Hey, Atlas"
say train_pos_hey_atlas_09 en-gb-scotland 160 55 "Hey Atlas"
say train_pos_hey_atlas_10 en-gb 145 50 "Hey Atlas"

# Wake-word held-out positives (voices and rates not used in training).
say test_pos_hey_atlas_01 en-us 175 65 "Hey Atlas"
say test_pos_hey_atlas_02 en-gb-x-rp 135 38 "Hey Atlas"
say test_pos_hey_atlas_03 en-gb-scotland 155 50 "Hey Atlas"
say test_pos_hey_atlas_04 en-us 125 42 "Hey, Atlas"

# Wake-word training negatives: near misses and ordinary speech.
say train_neg_hey_at_last en-us 150 45 "Hey at last"
say train_neg_hey_at_last_02 en-gb 165 48 "Hey at last"
say train_neg_hey_at_last_03 en-gb-x-rp 175 52 "Hey at last"
say train_neg_hey_at_last_04 en-us 160 55 "Hey at last"
say train_neg_a_glass en-us 155 48 "A glass of water"
say train_neg_atlas_only en-us 145 44 "Atlas"
say train_neg_hey_add_plus en-us 165 52 "Hey add plus"
say train_neg_hello_there en-gb 150 50 "Hello there, how are you?"
say train_neg_what_time en-us 170 46 "What time is it?"
say train_neg_hey_question en-gb 160 52 "Hey, what time is it?"
say train_neg_hey_how en-us 150 45 "Hey, how are you?"
say train_neg_hey_late en-us 170 55 "Hey, it is late"
say train_neg_wait_atlas en-gb-x-rp 155 50 "Wait, Atlas is here"

# Wake-word held-out negatives and background audio.
say test_neg_hey_at_last en-gb 170 50 "Hey at last"
say test_neg_a_glass en-us 160 55 "A glass of water"
say test_neg_atlas_shrugged en-gb-x-rp 160 48 "Atlas shrugged"
say test_neg_hey_what_time en-us 150 45 "Hey, what time is it?"
say test_neg_small_talk en-gb-scotland 165 52 "The weather looks nice today"

# Owner voice enrolment and command recordings.
say enroll_owner_01 en-us 150 45 "This is my voice sample one"
say enroll_owner_02 en-us 150 45 "This is my voice sample two"
say enroll_owner_03 en-us 150 45 "Atlas, my voice is the only owner"
say template_what_time en-us 145 45 "what time is it"
say template_turn_on_lights en-us 145 45 "turn on the lights"
say template_hello en-us 145 45 "hello atlas"
say template_stop en-us 145 45 "atlas stop"
say command_what_time en-us 155 42 "what time is it"
say command_turn_on_lights en-us 153 43 "turn on the lights"
say command_hello en-us 148 44 "hello"
say barge_owner_stop en-us 150 45 "Atlas, stop"
say wake_owner en-us 150 45 "Hey Atlas"

# Impostor voice and background talk.
say enroll_impostor_01 en-gb 190 75 "This is my voice sample one"
say enroll_impostor_02 en-gb 190 75 "This is my voice sample two"
say wake_impostor en-gb 190 75 "Hey Atlas"
say command_impostor en-gb 190 75 "what time is it"
say barge_background en-gb 190 75 "Hello, can I ask you something?"

# Synthetic non-speech sounds (cough burst, steady noise, silence).
python3 - "$OUT" <<'PY'
import math
import random
import struct
import sys
import wave

out = sys.argv[1]
rate = 16000

def write(name, samples):
    with wave.open(f"{out}/{name}.wav", "wb") as handle:
        handle.setnchannels(1)
        handle.setsampwidth(2)
        handle.setframerate(rate)
        handle.writeframes(b"".join(struct.pack("<h", max(-32767, min(32767, int(x * 32767)))) for x in samples))

def noise(seconds, amp, seed):
    rng = random.Random(seed)
    return [rng.uniform(-amp, amp) for _ in range(int(rate * seconds))]

rng = random.Random(7)
write("train_neg_noise", [rng.uniform(-0.10, 0.10) for _ in range(rate * 2)])
write("train_neg_silence", [0.0] * (rate * 2))
write("test_neg_noise", [rng.uniform(-0.10, 0.10) for _ in range(rate * 2)])
write("test_neg_silence", [0.0] * (rate * 2))

cough = []
for i in range(int(rate * 0.35)):
    t = i / rate
    env = math.exp(-((t - 0.06) ** 2) / 0.0012) + 0.5 * math.exp(-((t - 0.20) ** 2) / 0.004)
    mix = 0.7 * math.sin(2 * math.pi * 110 * t) + 0.5 * rng.uniform(-1, 1)
    cough.append(0.45 * env * mix)
write("barge_cough", cough)
PY

echo "generated $(find "$OUT" -name '*.wav' | wc -l) WAV fixtures in $OUT"
