#!/usr/bin/env bash
# One-command Phase 6 live onboarding and full-loop proof with real audio.
# Usage:
#   scripts/run-phase6-live-proof.sh --interactive      # speak with your own voice
#   scripts/run-phase6-live-proof.sh --simulate-voice   # unattended loopback proof
set -euo pipefail
REPO="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
exec python3 "$REPO/scripts/phase6_live_proof.py" "$@"
