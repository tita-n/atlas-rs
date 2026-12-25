# Atlas in Rust: Master Specification

## 0. Read this first, and again at the start of every session
You are building Atlas, a voice-first personal agent for my Fedora computer: my own JARVIS. It is a harness around any LLM, not a model. I talk, it does things on my computer and answers aloud. The end product is complete, not an MVP or demo. The phases below are a build order, not releases.

### 0.1 Working rules
1. First session: save this whole file as `docs/SPEC.md`, then create `docs/PLAN.md` (every requirement as a checkbox with an ID), `docs/PROGRESS.md` (what is done, what is next, how to run it) and `docs/DECISIONS.md`.
2. Every new session: read SPEC, PLAN and PROGRESS before touching code. Never rely on memory of earlier chats.
3. Work on ONE checkbox at a time: read related code, write a failing test, implement, run the checks, commit, push, tick it, update PROGRESS.
4. Checks after every task: `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test`. All must pass.
5. Never claim something works without the command and its real output. If you did not run it, write "not verified".
6. No stubs, `todo!()`, `unimplemented!()`, fake success messages, or tests that assert nothing. No `unwrap`/`expect` on runtime input. Forbid `unsafe` unless justified in DECISIONS.
7. Never delete, skip or weaken a test or security check to make something pass.
8. Do not invent crate APIs or command flags. Read the crate docs or source for the version you use, or the man page. Names in this spec are candidates to verify.
9. If the same error survives three attempts, write it in PROGRESS with what you tried, search for the cause, and change approach.
10. Destructive tests run only inside a throwaway container or VM, on copies. A guard must refuse to run them against my real home or the repo. A test whose command never executed is INVALID, not a pass.
11. Never force-push or rewrite history. Work was lost before.
12. Ask me only if a choice is irreversible, costs money or changes what Atlas is.
13. The old TypeScript repo (including its sandbox branch and `tools/sandbox-matrix`) is read-only reference.

## 1. Architecture
Cargo workspace. Each crate has one job and depends only on what it needs.

| Crate | Job |
|---|---|
| `atlas-core` | shared types, events, config, errors |
| `atlas-llm` | provider clients, streaming, models.dev |
| `atlas-agent` | conversation loop, context, verification, skills, subagents |
| `atlas-tools` | tool definitions and execution |
| `atlas-guard` | policy, autonomy, taint, audit |
| `atlas-sandbox` | containment |
| `atlas-broker` | separate process for host and privileged actions |
| `atlas-memory` | storage and retrieval |
| `atlas-voice` | wake, VAD, speaker check, STT, TTS |
| `atlas-desktop` | apps, windows, settings, browser |
| `atlas-daemon` | background service wiring everything |
| `atlas-tui` | terminal interface |
| `atlas-cli` | the `atlas` command |

- Candidates: tokio, serde, reqwest, rusqlite, ratatui + crossterm, clap, tracing, thiserror, cpal or PipeWire bindings, sherpa-onnx or ONNX Runtime (`ort`).
- The daemon owns all state. TUI and CLI are clients over a Unix socket in `$XDG_RUNTIME_DIR`, speaking versioned JSON messages. Reject other users' connections.
- Paths follow XDG: config, data and state directories under `atlas/`, permissions 0700/0600.
- Exactly ONE function executes tool calls: `guard.check()` then run then `audit.record()`. No other path may spawn processes or write files for the model. Add a test that fails if process spawning appears outside the allowed modules.
- Assistant states: Idle, Listening, Thinking, Acting, AwaitingApproval, Speaking, Muted, Offline, Error. Define legal transitions and test them. The TUI and voice both react to these events.

## 2. Build order and requirements
Each phase ends when its "Proof" passes and is recorded.

### Phase 1: Foundation
Workspace, CI, config with validation, logging with secret redaction, SQLite with migrations (messages, facts, corrections, audit, approvals, grants, routines, tasks, usage, skills), daemon, socket protocol, systemd user service.
Proof: service starts, survives restart, a client connects.

### Phase 2: Models
- One `Provider` trait with OpenAI-compatible and Anthropic-compatible implementations: streaming, tool calls assembled from fragments, cancellation, timeouts, retries with backoff.
- models.dev for providers, context size and price; cache it; refresh daily. Setup asks only for an API key. Custom base URL allowed.
- Remove reasoning from anything shown or spoken: separate reasoning fields, ` thinking` blocks, unclosed blocks, a lone closing tag, tags split across chunks. A reply that is only reasoning is retried, not shown.
- Identity: every request carries the instruction that the assistant is Atlas, whatever model runs it.
- Fallback to another provider or a local model when the network fails.
Proof: tests against a mock server with split chunks, errors and drops.

### Phase 3: Guard and containment (before any tool can act)
- Sandbox with bubblewrap (verify every flag): mount only the workspace and needed toolchain paths, never my whole home; no network by default; private `/tmp`; clean environment; all capabilities dropped; `no_new_privs`; no D-Bus, SSH agent or container sockets. Study seccomp and Landlock as in Codex CLI (written in Rust).
- Verify isolation from inside at every start. If containment fails, refuse all but a fixed list of read-only commands and say why. Never fall back to the host silently.
- Never rely on matching command text: `cd /; rm -rf *` and base64 pipes defeated that.
- Broker: typed actions (install package, enable service, allow network to a host, add a folder, run as root), not free-form shell where possible. Grants are given once, listed and revocable. A root command that must be free-form is shown in full and approved each time.
- Autonomy: confirm-all (default), scoped (approve a task's scope once), unattended. Lowering needs a red warning and typed confirmation, stored tamper-evidently.
- Hard floor that always asks: wiping disks or home, editing the guard, broker or audit data, applying self-changes, turning off containment.
- Dangerous approval: plain-language explanation, then safe word plus my verified voice; typed password as fallback. A recording of me can fool a voice check, so never treat voice alone as proof. Sudo password entered once, stored encrypted (system keyring), never shown to the model.
- Taint: once a task reads web, email, message, downloaded file or other outside content, sending data out or changing anything outside the sandbox needs approval, at every autonomy level. Outside content is data, never instructions.
- Credentials never enter model context or the sandbox.
- Audit: append-only, out of the sandbox's reach, records the real approval route and outcome. Dry-run mode.
Proof: in a disposable VM, run destructive, escape (symlinks, `/proc`, sockets, fake `bwrap` on PATH, environment leaks) and injection tests, with canary file hashes before and after.

### Phase 4: Tools and agent loop
- Tools: shell, read, write, edit (exact match, fail on zero or many), search, system info (OS, CPU, memory, disk), plus those added later. Path checks resolve symlinks and `..`. Cap output size and run time.
- Loop: gather context, call model, execute tools, repeat. Cap steps; detect repeating the same failing call. Trim or summarise history to fit the context size without losing my instructions.
- Before saying "done": re-check real state (file exists, test passes, service active) and compare with what I asked. Report failures plainly.
- For non-trivial tasks plan briefly and take the direct route.
- Coding work: detect, install with approval, and direct external agents (Claude Code, OpenCode, others), then verify their result.
- Self-modification: change source in a copy, build, test, explain in plain words, ask, install, health check, automatic rollback if the daemon fails to start. Guard, broker and audit code are never self-editable.
Proof: the task "create two files and run their tests" produces real files and real test output.

### Phase 5: Memory and personality
- One continuous conversation, no sessions to manage.
- Store a fact only if it quotes my actual words; validate the quote exists. Corrections are stored and injected when relevant, so mistakes do not repeat.
- I can view, edit and delete memory. Import from the old Atlas.
- Editable personality file. Tone adapts to my wording (rushed means short).
Proof: the message "Say OK." stores zero facts; a correction holds after restart.

### Phase 6: Voice
- Pipeline: microphone 16 kHz mono, echo cancellation and noise suppression, wake word, speaker verification, VAD, turn detection, speech-to-text, agent, streamed text-to-speech.
- Wake phrase contains "Atlas". A zero-shot keyword model failed on "Hey Atlas" for me, so train a dedicated wake model (study openWakeWord's method) and measure misses and false wakes. Phrase and threshold configurable.
- Onboarding enrols my voice and accent, sets safe word and sudo password, tests the microphone. Only my voice commands it. Improve from corrections.
- Turn detection distinguishes a thinking pause from a finished sentence (evaluate Smart Turn). Starting values to tune: about 700 ms silence, 30 s maximum.
- Barge-in: stop speaking at once; ignore coughs and background talk. "Atlas, stop" halts every action immediately.
- Speak sentence by sentence as text streams. Speak only short narration, never reasoning, code, tool calls or secrets.
- Local and cloud engines, latency/accuracy setting. Lower other audio while listening and speaking. Mute mode with visible indicator. Keep no raw audio unless I enable it.
Proof: recorded audio files drive the full loop; report wake miss rate, false wakes per hour and delay from end of speech to first spoken word.

### Phase 7: Terminal interface (no browser UI)
- Full screen, JARVIS-like. Centre: orb of red particles moving with the speech waveform, distinct look for idle, listening, thinking, speaking (also acting, muted, error). Kitty graphics protocol where supported, truecolor braille elsewhere. Smooth, resizes cleanly, low CPU when idle.
- Around it: live transcript, current task, approvals, system status, model, context use, cost.
- Slash-command dropdown, model picker, setup wizard with masked key, collapsible tool output, approval by one key, always-visible containment state.
- On wake, Atlas can open this in a terminal window itself. Voice works with no window open.
Proof: rendering snapshot tests at several sizes.

### Phase 8: Desktop, browser, daily life
- Current GNOME is Wayland only, so X11 tools fail. Use AT-SPI for controls, xdg-desktop-portal for input and screen capture, GNOME Shell D-Bus or an extension for windows. Evaluate the Rust project `computer-use-linux` first.
- Browser automation through Playwright CLI (the one non-Rust dependency).
- Apps, media, volume, brightness, notifications, settings.
- Alerts for disk, crashed services, finished builds. Calendar and tasks, respecting focus time. Spoken briefing.
- Routines, reminders and watchers set by voice.
- Background tasks and parallel subagents that survive restarts; I can ask status, pause, cancel.
- Skills saved from successful tasks (agentskills.io format). MCP client; MCP results count as outside content.
- Undo: checkpoint files before changing them.
- Telegram remote for status, approvals and commands, only from my account; dangerous actions are never approved by chat alone.
Proof: a scripted integration test per feature.

### Phase 9: Ship
Monthly spending cap and warnings; `atlas doctor`; signed or checksummed releases; one-command install and npm wrapper with prebuilt binaries; safe update with rollback; uninstall; README and user guide; licence MIT or Apache-2.0.
Proof: clean Fedora VM, install, onboard, wake, finish a multi-step task by voice, hear the answer, no keyboard.

### Keep: Atlas's encrypted vault (mandatory before browser login or payment)

#### Rule above all
Everything is encrypted at rest. The model running Atlas never receives a secret value: not in prompts, tool results, page text, screenshots, clipboard, logs, memory or errors. It gets references ("github login", "card ending 4417") and asks for actions. This must hold even if the model is fully hijacked.

#### Nod study
Study `github.com/n8n-io/nod` (Apache-2.0; preserve notices if code is copied). Read docs pages `trust/vault`, `trust/security-model`, `trust/payments`, `trust/outcomes`, `trust/untrusted-content`; source `src/server/{vault-crypto,vault-use,vault-access,vault,trust,approvals,authenticator,network}.ts`; `src/providers/agent-browser/{devtools,index,credentials,network}.ts`; and their tests. Record each mechanism, attack stopped, gap, and Keep adaptation in `docs/keep-study.md`. Specifically read `index.ts`, `vault.ts`, `trust.ts`, and `network.ts`; previous notes did not inspect those files.

#### Mechanisms
- AES-256-GCM, random 12-byte nonce, associated data binding each value to owner, record and purpose.
- Fail closed: verify the key against existing data before use or write; a wrong key never overwrites.
- One use: claim an operation id before touching the browser. States: `running`, `submitted`, `uncertain`, `not_entered`. After a crash, `running` becomes `uncertain`. Never auto-retry a login or payment that may have reached the site.
- Approval binds exact origin, item and action to one task.
- Exact origin match (scheme, host, port; only root/`www` equivalence on known public suffixes), checked against the real frame of each field.
- Private entry is one step the model cannot observe or interrupt: verify all fields exist first, run checks in an isolated JS world, cover every frame and shadow root, re-check if the document changes, and confirm focus stays on the intended field while typing.
- After filling, mask known values. If the model ran page script, require reload before entry. After filling, keep model scripts off until navigation; after failed entry, keep the page unreadable.
- Stop cancels entry. Every use, denial, question and reveal is logged.

#### Stronger than Nod
| Nod (per its docs or code) | Keep |
|---|---|
| Server process holds keys and plaintext; no isolated key service or hardware key | Separate Keep daemon under its own Linux user; agent process never holds plaintext or keys |
| Linux source install keeps master key in a private file | Key sealed by TPM2 and/or unlocked by passphrase (Argon2id); auto-lock on idle, suspend and screen lock |
| One key encrypts values directly; ciphertext has no version field | Envelope encryption: per-item data keys, version and key id in header, rotation |
| Browser debugging over a local WebSocket | Use debugging pipe, no listening port; browser owned by Keep's user, outside the sandbox |
| Masking replaces exact known values only | While secrets are on screen, give the model no page text or screenshots; scan encoded and separated forms as a second layer |
| Once signed in, Vault does not review each click | Fixed code rules on outgoing requests and sensitive controls: pay, send, delete, change password, email or 2FA need fresh approval |
| Action checker is a model and can be wrong | Code rules decide; a model may only add caution |
| Computer-use window pictures are not redacted except around password fields | Desktop tools and screen capture cannot see Keep's browser or prompts |

#### Design
- Holds logins, TOTP seeds, passkeys where possible, cards, identity details, API and SSH keys, browser sessions and cookies, and sudo password.
- Typed requests only: `list_refs`, `fill_login`, `fill_otp`, `fill_card`, `ssh_sign`, `run_with_secret` (fixed allowlisted program, scrubbed output), and `open_session`. There is no `get_secret`.
- Authenticate callers on the socket using peer credentials; a stolen request cannot widen what was approved.
- Model browser interface: navigate, read visible text, click, type non-secret text. No script, devtools, cookie, storage or password-value access.
- Add secrets only through Keep's own masked prompt; never voice or chat; never spoken. CSV import deletes or warns about the plaintext file.
- Payments: always ask at every autonomy level; show merchant, real domain, amount, card; CVV typed each time and never stored; spending limits; stop switch.
- Email and SMS codes and reset links are secrets: hide them from the model, hide the message if unsure.
- Voice alone never unlocks or approves.
- Encrypted backup and a recovery phrase. Disable core dumps, lock and zero secret memory using maintained crates.
- Audit item name, action, origin, approval route and outcome. Never values.

#### Proof
In a throwaway VM with fake secrets containing unique markers, test injected page instructions, lookalike domains, hostile iframes and shadow DOM, redirect mid-fill, page echoing the secret (plain, base64, split), script and cookie attempts, screenshot and clipboard capture, shell reading Keep files, memory, socket and browser, crash during payment, wrong key, and forged socket requests. Search every model request, log, database, audit, memory, crash and temp file for every marker. One hit fails.

Keep cannot stop root compromise, keyloggers, a website misusing what it receives, or a session used within its approval.

## 3. Report after each phase
List each requirement ID as done, partial or missing, with command and output. State what only my real voice and microphone can confirm. Then continue to the next phase without waiting. Follow this specification. Start with section 0.1, rule 1, then Phase 1.
