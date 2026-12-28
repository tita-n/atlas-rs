#!/usr/bin/env bash
# Runs the Phase 6 recorded-WAV voice proof and requires its PASS marker.
set -euo pipefail

REPO="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO"

LOG="$(mktemp "${TMPDIR:-/tmp}/atlas-phase6-voice-proof.XXXXXX.log")"
trap 'rm -f "$LOG"' EXIT

cargo test -p atlas-voice --test voice_proof -- --nocapture 2>&1 | tee "$LOG"
if ! grep -q '^PHASE6_VOICE_PROOF_PASS$' "$LOG"; then
    echo "PHASE6_VOICE_PROOF_FAIL" >&2
    exit 1
fi
echo "phase6 voice proof passed"
