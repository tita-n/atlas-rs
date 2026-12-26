#!/usr/bin/env bash
# KEEP-07 throwaway bubblewrap proof runner.
#
# Builds the adversarial marker test and the Keep daemon, then runs the test
# inside a disposable bubblewrap container: the host filesystem is read-only,
# /tmp and the scratch workspace are private, and all Keep state, browser
# profile, logs and temp files live under the scratch dir. After the test the
# script sweeps every writable location inside the container for each unique
# marker the test printed; one hit fails the run.
set -euo pipefail

if [[ "$(id -u)" -eq 0 ]]; then
    echo "refusing to run as root; run as the normal project user" >&2
    exit 1
fi

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO"

if [[ ! -x /usr/bin/bwrap ]]; then
    echo "bubblewrap (/usr/bin/bwrap) is required" >&2
    exit 1
fi

echo "building atlas-keepd and the adversarial test"
cargo build -p atlas-keep --bin atlas-keepd
TEST_BIN="$(cargo test -p atlas-keep --test adversarial --no-run --message-format=json 2>/dev/null \
    | python3 -c '
import json, sys
path = None
for line in sys.stdin:
    try:
        msg = json.loads(line)
    except json.JSONDecodeError:
        continue
    if msg.get("reason") == "compiler-artifact":
        target = msg.get("target") or {}
        if target.get("name") == "adversarial" and msg.get("executable"):
            path = msg["executable"]
if not path:
    sys.exit("adversarial test binary not found in cargo output")
print(path)
')"

SCRATCH="$(mktemp -d "${TMPDIR:-/tmp}/keep07-container.XXXXXX")"
trap 'rm -rf "$SCRATCH"' EXIT
mkdir -p "$SCRATCH/t" "$SCRATCH/h" "$SCRATCH/r"
chmod 700 "$SCRATCH"

echo "running KEEP-07 proof inside throwaway bubblewrap container"
echo "  repo (read-only): $REPO"
echo "  scratch:          $SCRATCH"

/usr/bin/bwrap \
    --die-with-parent \
    --unshare-user \
    --unshare-pid \
    --unshare-ipc \
    --unshare-uts \
    --unshare-cgroup-try \
    --new-session \
    --ro-bind / / \
    --dev /dev \
    --proc /proc \
    --bind "$SCRATCH" /tmp \
    --chdir "$REPO" \
    --clearenv \
    --setenv PATH /usr/bin:/bin \
    --setenv HOME /tmp/h \
    --setenv TMPDIR /tmp/t \
    --setenv XDG_CONFIG_HOME /tmp/h/.config \
    --setenv XDG_CACHE_HOME /tmp/h/.cache \
    --setenv XDG_RUNTIME_DIR /tmp/r \
    --setenv LANG C.UTF-8 \
    -- /bin/bash -euo pipefail -c '
        test_bin="$1"
        set +e
        "$test_bin" --nocapture --test-threads=1 > /tmp/run.log 2>&1
        status=$?
        set -e
        cat /tmp/run.log
        if [[ "$status" -ne 0 ]]; then
            echo "KEEP-07 test binary failed with status $status" >&2
            exit "$status"
        fi
        mapfile -t markers < <(
            sed -n "s/.*keep07-marker: [^=]*=//p" /tmp/run.log
        )
        if [[ "${#markers[@]}" -lt 9 ]]; then
            echo "expected at least 9 markers in test output, got ${#markers[@]}" >&2
            exit 1
        fi
        hits=0
        scanned=0
        while IFS= read -r -d "" file; do
            scanned=$((scanned + 1))
            for marker in "${markers[@]}"; do
                if grep -aFq -- "$marker" "$file"; then
                    echo "CONTAINER SWEEP HIT: $file contains marker $marker" >&2
                    hits=$((hits + 1))
                    break
                fi
            done
        done < <(find /tmp /dev/shm -type f ! -path /tmp/run.log -print0 2>/dev/null)
        if [[ "$hits" -ne 0 ]]; then
            echo "KEEP-07 container sweep failed: $hits file(s) contained markers" >&2
            exit 1
        fi
        echo "keep07-container-sweep: markers=${#markers[@]} files=$scanned marker_hits=0"
    ' _ "$TEST_BIN"

echo "KEEP-07 proof passed inside throwaway bubblewrap container"
