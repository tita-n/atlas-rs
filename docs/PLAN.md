# Atlas Rust Plan

Status legend: `[ ]` not done, `[x]` done with command evidence in
`docs/PROGRESS.md`. A checked item must have a passing test or recorded proof;
items that only the user's real voice/microphone can confirm stay unchecked
until that check is actually performed.

## 0.1 Working rules

- [x] `RULE-01` Save this specification as `docs/SPEC.md`; create `PLAN.md`, `PROGRESS.md`, and `DECISIONS.md`.
- [x] `RULE-02` At the start of every session, read SPEC, PLAN, and PROGRESS before touching code.
- [x] `RULE-03` Work one checkbox at a time: read related code, write a failing test, implement, run checks, commit, push, tick it, update PROGRESS.
- [x] `RULE-04` After every task, `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, and `cargo test` must pass.
- [x] `RULE-05` Never claim something works without the command and real output; write "not verified" when not run.
- [x] `RULE-06` No stubs, `todo!()`, `unimplemented!()`, fake success messages, or assertion-free tests; no runtime `unwrap`/`expect`; forbid `unsafe` unless justified in DECISIONS.
- [x] `RULE-07` Never delete, skip, or weaken a test or security check to make something pass.
- [x] `RULE-08` Verify crate APIs and command flags against the installed version's docs/source or man page; do not invent names.
- [x] `RULE-09` If the same error survives three attempts, record attempts in PROGRESS, search for the cause, and change approach.
- [x] `RULE-10` Destructive tests run only in a throwaway container/VM on copies; a guard refuses the real home/repo; an unexecuted test is INVALID, not pass.
- [x] `RULE-11` Never force-push or rewrite history.
- [x] `RULE-12` Ask only when a choice is irreversible, costs money, or changes what Atlas is.
- [x] `RULE-13` Keep the old TypeScript repo (including sandbox branch and `tools/sandbox-matrix`) read-only reference.

## 1. Architecture

- [x] `ARCH-01` Cargo workspace where each crate has one job and depends only on what it needs.
- [ ] `ARCH-02` Create and use the prescribed crate set: `atlas-core`, `atlas-llm`, `atlas-agent`, `atlas-tools`, `atlas-guard`, `atlas-sandbox`, `atlas-broker`, `atlas-memory`, `atlas-voice`, `atlas-desktop`, `atlas-daemon`, `atlas-tui`, `atlas-cli`.
- [ ] `ARCH-03` The daemon owns all state; TUI and CLI are clients.
- [ ] `ARCH-04` TUI/CLI communicate over a Unix socket in `$XDG_RUNTIME_DIR` with versioned JSON messages.
- [x] `ARCH-05` Reject other users' connections to the daemon socket.
- [x] `ARCH-06` XDG config/data/state paths live under `atlas/`; directories are 0700 and files 0600.
- [ ] `ARCH-07` Exactly one function executes tool calls: `guard.check()`, run, `audit.record()`; no other path may spawn processes or write files for the model.
- [ ] `ARCH-08` Add a test that fails if process spawning appears outside the allowed modules.
- [x] `ARCH-09` Define assistant states `Idle`, `Listening`, `Thinking`, `Acting`, `AwaitingApproval`, `Speaking`, `Muted`, `Offline`, `Error`; define and test legal transitions.
- [ ] `ARCH-10` TUI and voice both react to the assistant state/events.

## Phase 1: Foundation

- [x] `P1-01` Cargo workspace exists with the foundational crates and buildable binaries.
- [x] `P1-02` CI workflow runs formatting, clippy, and tests.
- [x] `P1-03` Config loading and validation exists with tests.
- [x] `P1-04` Structured logging redacts secrets with tests.
- [x] `P1-05` SQLite opens under XDG data with permissions 0700/0600 and runs versioned migrations.
- [x] `P1-06` Initial SQLite schema includes messages, facts, corrections, audit, approvals, grants, routines, tasks, usage, and skills.
- [x] `P1-07` Daemon starts, owns state, serves the socket, and shuts down cleanly.
- [x] `P1-08` Socket protocol is versioned JSON with framing, size limits, and malformed-message tests.
- [x] `P1-09` Daemon rejects other-user socket peers using kernel peer credentials.
- [x] `P1-10` `atlas` CLI connects to the daemon as a client with status and daemon commands.
- [x] `P1-11` systemd user service unit is provided and installable.
- [x] `P1-12` Proof: service starts, survives restart, and a client connects; evidence recorded.

## Phase 2: Models

- [x] `P2-01` One `Provider` trait with OpenAI-compatible and Anthropic-compatible implementations.
- [x] `P2-02` Streaming support in both providers.
- [x] `P2-03` Tool calls assembled from streamed fragments.
- [x] `P2-04` Cancellation support for in-flight requests.
- [x] `P2-05` Request timeouts.
- [x] `P2-06` Retries with backoff.
- [x] `P2-07` models.dev integration for providers, context size, and price; cache with daily refresh.
- [x] `P2-08` Setup asks only for an API key; custom base URL allowed.
- [x] `P2-09` Separate reasoning fields and all reasoning-tag forms (`<think>` blocks, unclosed blocks, lone closing tag, tags split across chunks) removed from anything shown or spoken.
- [x] `P2-10` Reasoning-only replies are retried and never shown.
- [x] `P2-11` Every request carries the instruction that the assistant is Atlas.
- [x] `P2-12` Fallback to another provider or local model on network failure.
- [x] `P2-PROOF` Mock-server tests cover split chunks, errors, and dropped connections.

## Phase 3: Guard and containment

- [x] `P3-01` Bubblewrap sandbox verifies every flag; mounts only workspace and needed toolchain paths, never the whole home; no network by default; private `/tmp`; clean environment; all capabilities dropped; `no_new_privs`; no D-Bus, SSH agent, or container sockets.
- [x] `P3-02` Study seccomp and Landlock as in Codex CLI (written in Rust).
- [x] `P3-03` Verify isolation from inside at every start; if containment fails, refuse all but a fixed read-only command list and say why; never silently fall back to the host.
- [x] `P3-04` Do not rely on command-text matching (`cd /; rm -rf *`, base64 pipes, and similar).
- [x] `P3-05` Broker is a separate process, wired into the one tool-execution path; it executes typed host actions and coordinates approvals.
- [x] `P3-06` Grants are given once, listed, revocable; denied actions have no host effect; free-form root commands are shown in full and approved each time.
- [x] `P3-07` Autonomy levels: confirm-all (default), scoped (approve a task scope once), unattended.
- [x] `P3-08` Lowering autonomy shows a red warning and requires typed confirmation; setting is stored tamper-evidently.
- [x] `P3-09` Hard floor always asks for: wiping disks or home, editing guard/broker/audit data, applying self-changes, turning off containment.
- [x] `P3-10` Dangerous approval gives a plain-language explanation, then safe word plus verified voice; typed password is fallback; voice alone is never proof.
- [x] `P3-11` Sudo password is entered once, stored encrypted in the system keyring, and never shown to the model.
- [x] `P3-12` Taint: after reading web/email/message/downloaded file/other outside content, sending data out or changing anything outside the sandbox needs approval at every autonomy level.
- [x] `P3-13` Outside content is treated as data, never instructions.
- [x] `P3-14` Credentials never enter model context or the sandbox.
- [x] `P3-15` Audit is append-only, out of sandbox reach, records actual broker execution approval route/outcome, and supports dry-run mode.
- [x] `P3-PROOF` Disposable VM/container tests cover destructive, escape (symlinks, `/proc`, sockets, fake `bwrap` on PATH, environment leaks), and injection cases with canary file hashes before and after.

## Phase 4: Tools and agent loop

- [x] `P4-01` Tools: shell, read, write, edit (exact match; fail on zero or many matches), search, and system info (OS, CPU, memory, disk).
- [x] `P4-02` Path checks resolve symlinks and `..`; output size and run time are capped.
- [x] `P4-03` Agent loop gathers context, calls model, executes tools, and repeats; caps steps and detects repeating failing calls.
- [x] `P4-04` Trim or summarise history to fit context size without losing user instructions.
- [x] `P4-05` Before saying "done", re-check real state (file exists, test passes, service active) and compare with the request; report failures plainly.
- [x] `P4-06` For non-trivial tasks, plan briefly and take the direct route.
- [x] `P4-07` Coding work: detect environment, install with approval, direct external agents (Claude Code, OpenCode, others), then verify their result.
- [x] `P4-08` Self-modification: change source in a copy, build, test, explain in plain words, ask, install, health check, and automatically roll back if the daemon fails to start.
- [x] `P4-09` Guard, broker, and audit code are never self-editable.
- [x] `P4-PROOF` The task "create two files and run their tests" produces real files and real test output.

## Phase 5: Memory and personality

- [x] `P5-01` One continuous conversation with no sessions to manage.
- [x] `P5-02` Store a fact only if it quotes the user's actual words; validate the quote exists in user text.
- [x] `P5-03` Store corrections and inject them when relevant so mistakes do not repeat.
- [x] `P5-04` User can view, edit, and delete memory; import from old Atlas.
- [x] `P5-05` Editable personality file; tone adapts to user's wording (rushed means short).
- [x] `P5-PROOF` "Say OK." stores zero facts, and a correction holds after restart.

## Phase 6: Voice

- [x] `P6-01` Audio pipeline: microphone 16 kHz mono, echo cancellation and noise suppression, wake word, speaker verification, VAD, turn detection, STT, agent, streamed TTS.
- [x] `P6-02` Wake phrase contains "Atlas"; train/dedicated wake model using openWakeWord method; measure misses and false wakes; phrase and threshold are configurable.
- [x] `P6-03` Onboarding enrols voice and accent, sets safe word and sudo password, and tests microphone; only the enrolled voice commands it; improves from corrections.
- [x] `P6-04` Turn detection distinguishes a thinking pause from a finished sentence after evaluating Smart Turn; tune starting at ~700 ms silence and 30 s maximum.
- [ ] `P6-05` Barge-in stops speaking at once; ignores coughs and background talk; "Atlas, stop" halts every action immediately. (Functionally covered by pipeline tests, but live stop latency well under 0.5 s has not been measured on hardware; the earlier measured value was 1997 ms from onset.)
- [x] `P6-06` Speak sentence by sentence as text streams; speak only short narration, never reasoning, code, tool calls, or secrets.
- [x] `P6-07` Local and cloud engines with latency/accuracy setting; duck other audio while listening/speaking; visible mute indicator; no raw audio kept unless enabled.
- [x] `P6-PROOF` Recorded audio files drive the full loop; report wake miss rate, false wakes per hour, and end-of-speech-to-first-spoken-word delay.

## Phase 7: Terminal interface

- [ ] `P7-01` Full-screen, JARVIS-like terminal interface; no browser UI.
- [ ] `P7-02` Centre orb of red particles moving with the speech waveform; distinct looks for idle, listening, thinking, speaking, acting, muted, and error.
- [ ] `P7-03` Kitty graphics protocol where supported, truecolor braille elsewhere; smooth resizes; low CPU when idle.
- [ ] `P7-04` Surrounding UI: live transcript, current task, approvals, system status, model, context use, and cost.
- [ ] `P7-05` Slash-command dropdown, model picker, setup wizard with masked key, collapsible tool output, one-key approval, and always-visible containment state.
- [ ] `P7-06` On wake, Atlas can open this TUI in a terminal window itself; voice works with no window open.
- [ ] `P7-PROOF` Rendering snapshot tests at several sizes.

## Phase 8: Desktop, browser, daily life

- [ ] `P8-01` Evaluate `computer-use-linux` first; use AT-SPI for controls, xdg-desktop-portal for input/screen capture, and GNOME Shell D-Bus or extension for windows on Wayland.
- [ ] `P8-02` Browser automation through Playwright CLI (the one non-Rust dependency).
- [ ] `P8-03` Control apps, media, volume, brightness, notifications, and settings.
- [ ] `P8-04` Alerts for disk, crashed services, and finished builds; calendar and tasks respecting focus time; spoken briefing.
- [ ] `P8-05` Routines, reminders, and watchers set by voice.
- [ ] `P8-06` Background tasks and parallel subagents survive restarts; user can ask status, pause, and cancel.
- [ ] `P8-07` Save skills from successful tasks in agentskills.io format; MCP client treats MCP results as outside content.
- [ ] `P8-08` Undo checkpoints files before changing them.
- [ ] `P8-09` Telegram remote for status, approvals, and commands only from the user's account; dangerous actions are never approved by chat alone.
- [ ] `P8-PROOF` A scripted integration test per feature.

### Keep prerequisite (before browser login or payment features)

- [x] `KEEP-01` Study Nod's vault, trust, approval, browser, credential, and network implementation; write an attack/mechanism/gap/adaptation study to `docs/keep-study.md`.
- [x] `KEEP-02` Specify Keep's encrypted-at-rest envelope vault, isolated daemon/user, TPM2/passphrase key sealing, idle/suspend/screen-lock behavior, rotation, and encrypted recovery backup.
- [x] `KEEP-03` Enforce typed secret actions, authenticated peer-credential sockets, one-use operation state, exact origin/item/action/task approvals, code-based sensitive-action approvals, and append-only value-free audit.
- [x] `KEEP-04` Implement isolated browser secret entry and a model browser API that cannot access scripts, devtools, cookies, storage, secret values, or browser screenshots; fail closed on frame, shadow-root, navigation, focus, or document changes.
- [x] `KEEP-05` Keep email/SMS codes, reset links, card CVV, and all secret values out of model requests, outputs, logs, memory, clipboard, screenshots, errors, and speech; enter secrets only through Keep's masked prompt.
- [x] `KEEP-06` Payments require fresh approval at every autonomy level, show merchant/domain/amount/card, request CVV each time without storing it, enforce limits, and provide a stop switch.
- [x] `KEEP-07` Prove in a throwaway VM using unique fake-secret markers against injection, lookalike domains, hostile frames/shadow DOM, redirects, echo/encoding/splitting, script/cookie/screenshot/clipboard/shell/socket access, crash ambiguity, wrong keys, and forged requests; scan every model request and persistence/output surface for markers.

Installed-service Keep recovery proof (2026-12-27, owner-run on this host, recorded in `docs/PROGRESS.md`): `recovery setup` printed `Keep recovery passphrase installed and verified for owner titan.` and `recovery verify` printed `Keep recovery passphrase verified for owner titan.` after `systemctl is-active atlas-keep.service` reported `active`. The recovery-path fix is proven on the installed service.

Disposable VM Keep proof (2026-12-28, recorded in `docs/PROGRESS.md`): a fresh Fedora 45 cloud VM with OVMF and a swtpm vTPM ran the KEEP-07 adversarial test against the real installed layout (`atlas-keep` user, systemd service, vTPM-sealed master key, recovery passphrase), swept the VM filesystem, rebooted, verified the TPM credential and recovery passphrase, then proved recovery failover without the TPM credential and restarted the service. `./scripts/run-keep07-vm-proof.sh` printed `KEEP07_VM_PROOF_PASS` and exited 0 with 16 attacks, 9 markers, 0 marker hits, and zero sweep hits after attack, reboot, and failover. The user guide is `docs/KEEP.md`.

## Phase 9: Ship

- [ ] `P9-01` Monthly spending cap and warnings.
- [ ] `P9-02` `atlas doctor` diagnostics.
- [ ] `P9-03` Signed or checksummed releases.
- [ ] `P9-04` One-command install and npm wrapper with prebuilt binaries.
- [ ] `P9-05` Safe update with rollback.
- [ ] `P9-06` Uninstall.
- [ ] `P9-07` README and user guide.
- [ ] `P9-08` Licence MIT or Apache-2.0.
- [ ] `P9-PROOF` Clean Fedora VM: install, onboard, wake, finish a multi-step task by voice, hear the answer with no keyboard.

## Reporting

- [ ] `R-REPORT-01` After each phase, list every requirement ID as done, partial, or missing with command/output, state what only the user's real voice and microphone can confirm, and continue to the next phase without waiting.
