#!/usr/bin/env python3
"""One-command live onboarding and full-loop proof for Phase 6.

Runs onboarding against the real microphone, installs the current binaries,
starts the user daemon, plays the wake phrase and a command through the real
speaker, and checks the daemon's reply on the speaker monitor. Results are
written to <out>/live-proof.json and the command prints PHASE6_LIVE_PROOF_PASS
only when every check passes.

Default mode is interactive: the operator speaks the onboarding prompts.
Use --simulate-voice for an unattended acoustic loopback proof that uses a
synthetic owner voice through the same real microphone and speaker path.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import time
import wave
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_OUT = Path.home() / "atlas-data" / "phase6-live"
MODELS = Path.home() / ".local" / "share" / "atlas" / "models" / "voice"
PROFILE = Path.home() / ".local" / "share" / "atlas" / "voice" / "profile.json"
CONFIG = Path.home() / ".config" / "atlas" / "config.toml"
SIM_SPEAKER = 7


def log(message: str) -> None:
    print(f"[phase6-live] {message}", flush=True)


def run(args: list[str], **kwargs) -> subprocess.CompletedProcess[str]:
    return subprocess.run(args, text=True, capture_output=True, **kwargs)


def run_checked(args: list[str], **kwargs) -> subprocess.CompletedProcess[str]:
    result = run(args, **kwargs)
    if result.returncode != 0:
        raise RuntimeError(
            f"command failed ({result.returncode}): {' '.join(args)}\n"
            f"{result.stdout[-2000:]}\n{result.stderr[-2000:]}"
        )
    return result


def build_and_install() -> None:
    log("building release binaries")
    run_checked(["cargo", "build", "--release", "--workspace", "--bins"], cwd=ROOT)
    run(["systemctl", "--user", "stop", "atlas-daemon"])
    bin_dir = Path.home() / ".local" / "bin"
    bin_dir.mkdir(parents=True, exist_ok=True)
    for name in ("atlas", "atlas-daemon", "atlas-broker"):
        source = ROOT / "target" / "release" / name
        if source.is_file():
            temporary = bin_dir / f".{name}.new"
            shutil.copy2(source, temporary)
            temporary.chmod(0o755)
            os.replace(temporary, bin_dir / name)
    models_dir = MODELS
    models_dir.mkdir(parents=True, exist_ok=True)
    bundled = ROOT / "crates" / "atlas-voice" / "models"
    for name in ("hey-atlas.wake.json", "hey-atlas-stop.wake.json"):
        source = bundled / name
        if not source.is_file():
            raise RuntimeError(f"missing bundled model: {source}")
        shutil.copy2(source, models_dir / name)
    for binary in ("atlas-voice-live", "voice_tts", "voice_model_probe"):
        source = ROOT / "target" / "release" / binary
        if not source.is_file():
            raise RuntimeError(f"missing release binary: {binary}")
    log("release binaries and voice models installed")


def synth(tts: Path, text: str, output: Path, speaker: int = SIM_SPEAKER) -> None:
    output.parent.mkdir(parents=True, exist_ok=True)
    run_checked(
        [
            str(tts),
            "--text",
            text,
            "--output",
            str(output),
            "--speaker",
            str(speaker),
        ]
    )


def play_wav(path: Path) -> subprocess.Popen[str]:
    return subprocess.Popen(
        ["pw-play", str(path)],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        text=True,
    )


def onboard(
    out_dir: Path,
    profile: Path,
    interactive: bool,
) -> dict:
    live = ROOT / "target" / "release" / "atlas-voice-live"
    tts = ROOT / "target" / "release" / "voice_tts"
    record_dir = out_dir / "owner"
    result_path = out_dir / "onboard" / "onboard.json"
    record_dir.mkdir(parents=True, exist_ok=True)
    result_path.parent.mkdir(parents=True, exist_ok=True)
    args = [
        str(live),
        "onboard",
        "--profile",
        str(profile),
        "--result",
        str(result_path),
        "--record-dir",
        str(record_dir),
        "--threshold",
        "0.35",
        "--samples",
        "3",
        "--seconds",
        "3.0",
    ]
    if not interactive:
        phrases = [
            "Atlas, this is my voice.",
            "Remember my voice for tomorrow morning.",
            "Please turn on the kitchen light.",
        ]
        samples = []
        for index, text in enumerate(phrases, start=1):
            path = out_dir / "sim" / f"onboard_{index}.wav"
            synth(tts, text, path)
            samples.append(path)
        verify = out_dir / "sim" / "onboard_verify.wav"
        synth(tts, "This is my own voice speaking.", verify)
        args.append("--auto")
        log("running acoustic-loopback onboarding through real microphone and speaker")
        process = subprocess.Popen(
            args,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            bufsize=1,
        )
        assert process.stdout is not None
        for line in process.stdout:
            print(line, end="", flush=True)
            match = re.search(r"ONBOARD_PROMPT sample=(\d+)", line)
            if match:
                index = int(match.group(1))
                if 1 <= index <= len(samples):
                    ran = play_wav(samples[index - 1])
                    ran.wait(timeout=20)
            elif "ONBOARD_VERIFY_PROMPT" in line:
                ran = play_wav(verify)
                ran.wait(timeout=20)
        code = process.wait(timeout=60)
    else:
        log("speak each onboarding prompt into the real microphone")
        code = subprocess.call(args)
    if code != 0:
        raise RuntimeError(f"onboarding failed with exit code {code}")
    data = json.loads(result_path.read_text())
    if not data.get("ok"):
        raise RuntimeError("onboarding did not verify the owner voice")
    return data


def ensure_audio_links() -> list[str]:
    result = run(["pw-link", "-l"])
    links = result.stdout.splitlines()
    text = "\n".join(links)
    mic_linked = "atlas_voice.capture" in text and "alsa_input" in text
    speaker_linked = "atlas_voice.playback" in text and "alsa_output" in text
    if not mic_linked or not speaker_linked:
        raise RuntimeError(
            "PipeWire AEC nodes are not linked to the real microphone and speaker; "
            "check ~/.config/pipewire/pipewire.conf.d/60-atlas-voice.conf "
            "and restart PipeWire and WirePlumber"
        )
    return links


def write_voice_config(profile: Path) -> Path | None:
    CONFIG.parent.mkdir(parents=True, exist_ok=True)
    backup = None
    if CONFIG.exists():
        stamp = time.strftime("%Y%m%d-%H%M%S")
        backup = CONFIG.with_name(f"config.toml.bak.{stamp}")
        shutil.copy2(CONFIG, backup)
    text = (
        "[voice]\n"
        "enabled = true\n"
        f'models_dir = "{MODELS}"\n'
        f'profile_path = "{profile}"\n'
    )
    CONFIG.write_text(text)
    CONFIG.chmod(0o600)
    return backup


def artifact_events(since: str) -> list[dict]:
    result = run(
        [
            "journalctl",
            "--user",
            "-u",
            "atlas-daemon",
            "--since",
            since,
            "-o",
            "cat",
            "--no-pager",
        ]
    )
    raw = []
    for line in result.stdout.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            continue
        fields = record.get("fields") or {}
        if fields.get("message") in ("VOICE_WORKER_STARTED", "VOICE_EVENT"):
            raw.append(
                {
                    "message": fields.get("message"),
                    "kind": fields.get("kind"),
                    "ms": fields.get("ms"),
                    "score": fields.get("score"),
                    "text": fields.get("text"),
                    "chars": fields.get("chars"),
                    "mic": fields.get("mic"),
                    "speaker": fields.get("speaker"),
                }
            )
    return raw


def has_kind(events: list[dict], kind: str) -> bool:
    return any(event.get("kind") == kind for event in events)


def first_text(events: list[dict], kind: str) -> str | None:
    for event in events:
        if event.get("kind") == kind and isinstance(event.get("text"), str):
            return event["text"]
    return None


def read_transcript(wav: Path) -> str:
    probe = ROOT / "target" / "release" / "voice_model_probe"
    result = run_checked([str(probe), str(wav)])
    match = re.search(r"TRANSCRIPT .*?: (.*)", result.stdout)
    if not match:
        raise RuntimeError(f"probe returned no transcript: {result.stdout[-500:]}")
    return match.group(1).strip()


def speaker_score(profile: Path, wav: Path) -> float:
    live = ROOT / "target" / "release" / "atlas-voice-live"
    result = run_checked(
        [str(live), "score", "--profile", str(profile), str(wav)]
    )
    match = re.search(r"SPEAKER_SCORE .*similarity=([0-9.]+)", result.stdout)
    if not match:
        raise RuntimeError(f"speaker score returned no score: {result.stdout[-500:]}")
    return float(match.group(1))


def wait_for_events(
    since: str,
    baseline: int,
    timeout: float,
    predicate,
) -> tuple[list[dict], list[dict]]:
    deadline = time.monotonic() + timeout
    events: list[dict] = []
    while time.monotonic() < deadline:
        events = artifact_events(since)
        fresh = events[baseline:]
        if predicate(fresh):
            return events, fresh
        time.sleep(0.1)
    events = artifact_events(since)
    return events, events[baseline:]


def plain_event(event: dict) -> str | None:
    kind = event.get("kind")
    text = event.get("text")
    score = event.get("score")
    if kind == "wake":
        if isinstance(score, (int, float)):
            return f"Heard the wake phrase (wake score {score:.3f})."
        return "Heard the wake phrase."
    if kind == "wake_rejected":
        return "Heard a possible wake phrase, but speech recognition rejected it."
    if kind == "speaker_rejected":
        return "Heard speech, but rejected it because the voice did not match the enrolled owner."
    if kind == "transcript":
        return f'Heard the command: "{text}".'
    if kind == "sentence_spoken":
        return f'Atlas started speaking: "{text}".'
    if kind == "speech_finished":
        return "Atlas finished speaking."
    if kind == "stop":
        return "Heard the stop phrase. Playback stopped and the task was cancelled."
    if kind == "barge_in":
        return "Heard the owner interrupt, so Atlas stopped speaking."
    if kind == "unrecognized_speech":
        return "Heard speech, but speech recognition could not make a command from it."
    return None


def log_event_words(events: list[dict]) -> None:
    seen: set[tuple] = set()
    for event in events:
        key = (event.get("kind"), event.get("text"), event.get("ms"))
        if key in seen:
            continue
        seen.add(key)
        sentence = plain_event(event)
        if sentence:
            log(sentence)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
    parser.add_argument("--profile", type=Path, default=PROFILE)
    parser.add_argument(
        "--interactive",
        action="store_true",
        help="speak the onboarding prompts with your own voice",
    )
    parser.add_argument(
        "--simulate-voice",
        action="store_true",
        help="play a synthetic owner voice through the real microphone/speaker",
    )
    args = parser.parse_args()
    if args.interactive and args.simulate_voice:
        parser.error("choose only one of --interactive and --simulate-voice")
    interactive = args.interactive or not args.simulate_voice
    out_dir: Path = args.out
    out_dir.mkdir(parents=True, exist_ok=True)
    tts = ROOT / "target" / "release" / "voice_tts"
    result: dict = {"interactive": interactive, "out_dir": str(out_dir)}

    build_and_install()
    links = ensure_audio_links()
    result["pipewire_links"] = links

    for command in (
        ["wpctl", "set-mute", "@DEFAULT_AUDIO_SOURCE@", "0"],
        ["wpctl", "set-mute", "@DEFAULT_AUDIO_SINK@", "0"],
    ):
        subprocess.run(command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    onboarding = onboard(out_dir, args.profile, interactive)
    result["onboarding"] = onboarding
    log(f"onboarding verified owner similarity={onboarding.get('verify_similarity', 0):.3f}")

    backup = write_voice_config(args.profile)
    result["config_backup"] = str(backup) if backup else None
    run(["systemctl", "--user", "set-environment", "ATLAS_VOICE_LOG_TRANSCRIPTS=1"])
    run_checked(["systemctl", "--user", "daemon-reload"])
    run_checked(["systemctl", "--user", "enable", "atlas-daemon"])
    since = time.strftime("%Y-%m-%d %H:%M:%S")
    run_checked(["systemctl", "--user", "restart", "atlas-daemon"])
    log("waiting for daemon voice worker to use the real microphone and speaker")
    deadline = time.monotonic() + 90
    worker = None
    while time.monotonic() < deadline:
        status = run(["systemctl", "--user", "is-active", "atlas-daemon"]).stdout.strip()
        events = artifact_events(since)
        worker = next(
            (event for event in events if event.get("message") == "VOICE_WORKER_STARTED"),
            None,
        )
        if status == "active" and worker:
            break
        time.sleep(0.5)
    if not worker:
        tail = run(["journalctl", "--user", "-u", "atlas-daemon", "-n", "40", "--no-pager"])
        raise RuntimeError(f"daemon voice worker did not start\n{tail.stdout}\n{tail.stderr}")
    result["voice_worker"] = worker
    result["daemon_active"] = (
        run(["systemctl", "--user", "is-active", "atlas-daemon"]).stdout.strip()
    )
    log(
        "daemon voice worker started "
        f"mic={worker.get('mic')} speaker={worker.get('speaker')}"
    )

    wake_wav = out_dir / "sim" / "live_wake.wav"
    command_wav = out_dir / "sim" / "live_command.wav"
    stop_wav = out_dir / "sim" / "live_stop.wav"
    synth(tts, "Hey Atlas.", wake_wav)
    synth(
        tts,
        "What time is it? Please tell me a long story about the morning, the kitchen, the weather, and the road ahead.",
        command_wav,
    )
    synth(tts, "Atlas, stop.", stop_wav)

    threshold = float(onboarding.get("threshold", 0.35))
    speaker_threshold_justified = True
    if interactive:
        owner_wav = out_dir / "owner" / "onboard_verify.wav"
        owner_score = (
            speaker_score(args.profile, owner_wav)
            if owner_wav.is_file()
            else float(onboarding.get("verify_similarity", 0.0))
        )
        synthetic_score = speaker_score(args.profile, command_wav)
        log(
            "speaker threshold check: measured owner similarity "
            f"{owner_score:.3f}, synthetic non-owner similarity {synthetic_score:.3f}, "
            f"threshold {threshold:.2f}"
        )
        result["speaker_threshold"] = {
            "owner_similarity": owner_score,
            "synthetic_non_owner_similarity": synthetic_score,
            "threshold": threshold,
            "justified": owner_score >= threshold and synthetic_score < threshold,
        }
        if owner_score < threshold:
            raise RuntimeError(
                f"Measured owner similarity {owner_score:.3f} is below threshold {threshold:.2f}; "
                "the threshold is too high for your microphone."
            )
        if synthetic_score >= threshold:
            raise RuntimeError(
                f"Measured synthetic non-owner similarity {synthetic_score:.3f} is not below "
                f"threshold {threshold:.2f}; the threshold is too low."
            )
        speaker_threshold_justified = True

    monitor_wav = out_dir / "daemon-monitor.wav"
    monitor = subprocess.Popen(
        [
            "pw-record",
            "--target",
            "atlas_voice.speaker.monitor",
            "--rate",
            "16000",
            "--channels",
            "1",
            "--channel-map",
            "MONO",
            "--format",
            "s16",
            str(monitor_wav),
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        text=True,
    )
    events: list[dict] = []
    stop_latency = None
    synthetic_rejected = False
    synthetic_no_command = False
    quiet_ok = False
    user_wake = False
    try:
        time.sleep(0.8)
        if monitor.poll() is not None:
            raise RuntimeError(
                f"speaker monitor failed to start: {monitor.stderr.read() if monitor.stderr else ''}"
            )
        if interactive:
            log("checking that a synthetic voice is rejected by the enrolled owner check")
            baseline = len(artifact_events(since))
            ran = play_wav(wake_wav)
            ran.wait(timeout=20)
            time.sleep(0.4)
            ran = play_wav(command_wav)
            ran.wait(timeout=20)
            events, fresh = wait_for_events(
                since, baseline, 4.0, lambda items: has_kind(items, "speaker_rejected")
            )
            log_event_words(fresh)
            synthetic_rejected = has_kind(fresh, "speaker_rejected")
            synthetic_no_command = not has_kind(fresh, "transcript") and not has_kind(
                fresh, "sentence_spoken"
            )
            if not synthetic_rejected:
                raise RuntimeError(
                    "synthetic voice check failed: the synthetic voice was not rejected"
                )
            if not synthetic_no_command:
                raise RuntimeError(
                    "synthetic voice check failed: the synthetic voice started a command"
                )
            log(
                "Heard the synthetic voice. Rejected it because it is not your enrolled voice; "
                "no command ran."
            )
            time.sleep(1.0)

            baseline = len(artifact_events(since))
            log('PROMPT: say "Hey Atlas." now')
            events, fresh = wait_for_events(
                since,
                baseline,
                12.0,
                lambda items: has_kind(items, "wake") or has_kind(items, "wake_rejected"),
            )
            log_event_words(fresh)
            if not has_kind(fresh, "wake"):
                raise RuntimeError(
                    "Did not hear the wake phrase before the timeout. Say it again clearly."
                )
            user_wake = True
            time.sleep(0.8)

            baseline = len(artifact_events(since))
            log('PROMPT: say "What time is it?" now')
            events, fresh = wait_for_events(
                since,
                baseline,
                20.0,
                lambda items: has_kind(items, "transcript")
                or has_kind(items, "speaker_rejected"),
            )
            log_event_words(fresh)
            if has_kind(fresh, "speaker_rejected") and not has_kind(fresh, "transcript"):
                raise RuntimeError(
                    "Heard your speech, but rejected it because the voice did not match the "
                    "enrolled owner; no command ran."
                )
            if not has_kind(fresh, "transcript"):
                raise RuntimeError(
                    "Did not hear a command before the timeout. Say the command again clearly."
                )
            baseline = len(artifact_events(since))
            events, fresh = wait_for_events(
                since,
                baseline,
                20.0,
                lambda items: has_kind(items, "sentence_spoken")
                or has_kind(items, "speaker_rejected"),
            )
            log_event_words(fresh)
            if has_kind(fresh, "speaker_rejected") and not has_kind(fresh, "sentence_spoken"):
                raise RuntimeError(
                    "Heard your command, but rejected it because the voice did not match the "
                    "enrolled owner; the reply did not start."
                )
            if not has_kind(fresh, "sentence_spoken"):
                raise RuntimeError(
                    "Heard the command, but the reply did not start speaking before the timeout."
                )
            time.sleep(0.6)

            baseline = len(artifact_events(since))
            log('PROMPT: say "Atlas, stop." now')
            events, fresh = wait_for_events(
                since, baseline, 10.0, lambda items: has_kind(items, "stop")
            )
            log_event_words(fresh)
            if not has_kind(fresh, "stop"):
                raise RuntimeError(
                    "Did not hear the stop phrase before the timeout. Say it again clearly."
                )
            log("Interactive mode does not measure stop latency from phrase end; stop was heard.")
            time.sleep(0.8)

            baseline = len(artifact_events(since))
            log("PROMPT: stay quiet or talk about other things for 5 seconds")
            time.sleep(5.0)
            events = artifact_events(since)
            fresh = events[baseline:]
            log_event_words(fresh)
            bad = [
                event
                for event in fresh
                if event.get("kind") in ("wake", "transcript", "stop")
            ]
            if bad:
                raise RuntimeError(
                    "Quiet/other talk check failed: heard a wake word, command, or stop that "
                    "should not have been accepted."
                )
            quiet_ok = True
            log("Quiet/other talk check: no wake word, command, or stop was accepted.")
        else:
            log("playing wake phrase through the real speaker")
            ran = play_wav(wake_wav)
            ran.wait(timeout=20)
            deadline = time.monotonic() + 12
            while time.monotonic() < deadline:
                events = artifact_events(since)
                if has_kind(events, "wake") or has_kind(events, "wake_rejected"):
                    break
                time.sleep(0.25)
            if not has_kind(events, "wake"):
                raise RuntimeError(f"wake event not observed; events={events}")
            log("wake event observed; playing command through the real speaker")
            time.sleep(0.7)
            ran = play_wav(command_wav)
            ran.wait(timeout=20)
            deadline = time.monotonic() + 25
            while time.monotonic() < deadline:
                events = artifact_events(since)
                if has_kind(events, "transcript") and has_kind(events, "sentence_spoken"):
                    break
                time.sleep(0.25)
            if not has_kind(events, "sentence_spoken"):
                raise RuntimeError(f"reply did not start speaking; events={events}")
            time.sleep(0.6)
            log("reply is speaking; playing the stop phrase through the real speaker")
            stop_play = play_wav(stop_wav)
            stop_play.wait(timeout=20)
            stop_play_end = time.monotonic()
            stop_deadline = stop_play_end + 4.0
            while time.monotonic() < stop_deadline:
                events = artifact_events(since)
                if has_kind(events, "stop"):
                    stop_latency = time.monotonic() - stop_play_end
                    break
                time.sleep(0.05)
            result["stop_latency_seconds_after_phrase_end"] = stop_latency
            log(f"stop latency after phrase end: {stop_latency}")
            time.sleep(0.8)
    finally:
        if monitor.poll() is None:
            monitor.send_signal(signal.SIGINT)
            try:
                monitor.wait(timeout=5)
            except subprocess.TimeoutExpired:
                monitor.kill()
                monitor.wait(timeout=5)

    events = artifact_events(since)
    result["daemon_events"] = events
    if not has_kind(events, "wake"):
        raise RuntimeError(f"wake event missing; events={events}")
    transcript = first_text(events, "transcript")
    spoken = first_text(events, "sentence_spoken")
    if not transcript or "time" not in transcript.lower():
        raise RuntimeError(
            f"command transcript did not contain 'time': {transcript!r}; events={events}"
        )
    if not spoken:
        raise RuntimeError(f"no spoken sentence in daemon events: {events}")
    result["transcript"] = transcript
    result["spoken_sentence"] = spoken
    log(f'Heard and recognized the command: "{transcript}".')
    log(f'Atlas replied: "{spoken}".')
    if not monitor_wav.is_file() or monitor_wav.stat().st_size < 4096:
        raise RuntimeError("speaker monitor recording is missing or empty")
    monitor_transcript = read_transcript(monitor_wav)
    result["monitor_transcript"] = monitor_transcript
    lower = monitor_transcript.lower()
    if not any(word in lower for word in ("heard", "time", "atlas")):
        raise RuntimeError(
            f"speaker monitor transcript did not contain the reply: {monitor_transcript!r}"
        )
    if interactive:
        result["stop_latency_seconds_after_phrase_end"] = None
        result["checks"] = {
            "onboarding_ok": bool(onboarding.get("ok")),
            "mic_test_passed": bool(onboarding.get("microphone", {}).get("passed")),
            "pipewire_mic_and_speaker_linked": True,
            "daemon_active": result["daemon_active"] == "active",
            "voice_worker_started": bool(worker),
            "speaker_threshold_justified": speaker_threshold_justified,
            "synthetic_voice_rejected": synthetic_rejected,
            "synthetic_voice_ran_no_command": synthetic_no_command,
            "wake_observed": user_wake,
            "transcript_contains_time": "time" in transcript.lower(),
            "reply_spoken_by_daemon": bool(spoken),
            "reply_heard_on_speaker_monitor": True,
            "stop_observed": has_kind(events, "stop"),
            "quiet_period_clean": quiet_ok,
        }
    else:
        result["checks"] = {
            "onboarding_ok": bool(onboarding.get("ok")),
            "mic_test_passed": bool(onboarding.get("microphone", {}).get("passed")),
            "pipewire_mic_and_speaker_linked": True,
            "daemon_active": result["daemon_active"] == "active",
            "voice_worker_started": bool(worker),
            "wake_observed": has_kind(events, "wake"),
            "transcript_contains_time": "time" in transcript.lower(),
            "reply_spoken_by_daemon": bool(spoken),
            "reply_heard_on_speaker_monitor": True,
            "stop_observed": has_kind(events, "stop"),
            "stop_latency_under_half_second": stop_latency is not None and stop_latency < 0.5,
        }
    result["passed"] = all(result["checks"].values())
    proof_path = out_dir / "live-proof.json"
    proof_path.write_text(json.dumps(result, indent=2))
    log(f"result written to {proof_path}")
    if not result["passed"]:
        print("PHASE6_LIVE_PROOF_FAIL")
        return 1
    print("PHASE6_LIVE_PROOF_PASS")
    return 0

if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as error:  # noqa: BLE001
        print(f"phase6_live_proof: {error}", file=sys.stderr)
        raise SystemExit(1)
