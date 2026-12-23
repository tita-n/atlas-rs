# Atlas Rust Progress

## Current state

- Phase 1: complete; all P1 checkboxes and ARCH-05/06/09 are ticked.
- Next: Phase 2 (Models) per SPEC/PLAN.
- Session start: read `docs/SPEC.md`, `docs/PLAN.md`, and `docs/PROGRESS.md` before touching code.
- New Rust workspace: `/home/titan/atlas-rust` (separate from the read-only TypeScript repo).
- Toolchain: rustc 1.100.1 (20ddd0171 2026-11-25), cargo 1.100.1 (3acc79c0f 2026-11-05).
- Rust was installed through the official `rustup` installer because `rustc` and `cargo` were not present.
- Installed service on this host: `atlas-daemon.service` is enabled and active as a systemd user unit; binaries are in `~/.local/bin`.

## Done

- Read the supplied master specification and saved it as `docs/SPEC.md`.
- Created the requirement plan in `docs/PLAN.md`.
- Created this progress log and `docs/DECISIONS.md`.
- `RULE-01`, `RULE-02`: docs created and read at session start.
- `P1-01`: Cargo workspace with `atlas-core`, `atlas-memory`, `atlas-daemon`, and `atlas-cli` crates; `cargo build --bins` builds `atlas` and `atlas-daemon`. Workspace forbids `unsafe` via lints; Cargo.lock committed.
- `P1-03`: TOML config in `atlas-core::config`: defaults for missing file, `[logging].level` and `[protocol].max_message_bytes`, strict unknown-field rejection, case-insensitive levels, bounds 256..=1048576 bytes. 9 passing tests in `crates/atlas-core/tests/config.rs`.
- `P1-04`: JSON structured logging via tracing-subscriber to stderr, with line-buffered secret redaction in `atlas-core::logging` (JSON fields, key/value pairs, Authorization/Bearer, URL credentials, token prefixes). 4 integration tests plus a rule-compilation unit test pass.
- `P1-05`: XDG path resolver in `atlas-core::paths` (config/data/state/runtime under `atlas/`, reject relative paths, symlink/non-directory refusal, 0700 dirs, 0600 files) and `atlas_memory::Database` using bundled SQLite with `PRAGMA user_version` migrations, foreign keys, busy timeout, atomic rollback on migration failure. 7 path tests and 6 memory tests pass.
- `P1-06`: migration `0001_initial.sql` creates `messages`, `facts`, `corrections`, `audit` (append-only triggers), `approvals`, `grants`, `routines`, `tasks`, `usage`, and `skills` with constraints/indexes; integration test verifies tables and enforcement.
- `ARCH-09`: `atlas-core::state` defines all nine assistant states, JSON names, full 9×9 transition table, `AssistantStateMachine`; 3 tests pass.
- Protocol types added in `atlas-core::protocol`: versioned `Request`/`Response`, `Method` (ping/status/shutdown), `StatusInfo`, `ErrorCode`/`ErrorPayload`, strict unknown-field rejection, response invariants; 5 protocol tests including `LinesCodec` split-frame and oversize-limit tests pass.
- `P1-07`, `P1-08`, `P1-09`: `atlas-daemon::Daemon` validates config, opens private SQLite under XDG data, binds `$XDG_RUNTIME_DIR/atlas/daemon.sock` with mode 0600, replaces stale sockets but refuses live daemons, regular files, and symlinks; serves versioned JSON lines with configurable max size, malformed/unknown/version errors, clean shutdown on request or SIGINT/SIGTERM, offline transition, connection drain, and socket removal. Kernel peer credentials (`SO_PEERCRED` via Tokio `peer_cred()`) are compared with `geteuid()`; same-UID integration plus kernel-credential/unit-policy tests pass (`cargo test -p atlas-daemon --test daemon`: 3 passed; daemon unit tests: 2 passed). Real cross-UID rejection was then executed with `scripts/verify-peer-uid.sh` (see below).
- `P1-10`: `atlas-cli` `Client` speaks framed versioned JSON over the Unix socket; `atlas ping`, `atlas status`, `atlas daemon status`, and `atlas daemon stop` work with config-loaded size limits, strict response validation/id matching, and daemon error propagation. 3 tests in `crates/atlas-cli/tests/cli.rs` pass, including spawning the real `atlas` binary against a live daemon, invalid config rejection, clean stop, and connection failure after shutdown.
- `P1-02`: `.github/workflows/ci.yml` runs `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, and `cargo test` on Rust 1.100.1 after checked-out v7 checkout action, toolchain, and Cargo cache. YAML parsed with Python/PyYAML and command list asserted; local equivalents pass. GitHub Actions run 51212928798 completed with conclusion `success`.
- `P1-11`: `packaging/systemd/atlas-daemon.service` (Type=simple, `ExecStart=%h/.local/bin/atlas-daemon`, `Restart=on-failure`, `RestartSec=2`, `TimeoutStopSec=10`, `UMask=0077`, `NoNewPrivileges=yes`, `WantedBy=default.target`) and `scripts/install-systemd-user.sh` (release build, install `atlas`/`atlas-daemon`, install unit, daemon-reload, enable, restart, wait for `atlas ping` readiness). Staged install into a temporary `ATLAS_INSTALL_ROOT` produced mode 0700 bin dir, 0755 binaries, 0644 unit, and substituted ExecStart. Full install ran and `systemd-analyze --user verify` exited 0.
- `P1-12`: Real installed service proof on this host:
  - `scripts/install-systemd-user.sh`: `Active: active (running)`, `Main PID: 38276`, `Starting atlas daemon`, `daemon listening`, then `atlas ping` -> `pong`.
  - `systemctl --user restart atlas-daemon.service`: before PID 38276, after PID 38330; `atlas ping` -> `pong`; `atlas daemon status` -> `daemon_version: 0.1.0`, `protocol_version: 1`, `pid: 38330`, `state: idle`, `schema_version: 1`.
  - Crash/restart recovery: `kill -KILL` of PID 37988; systemd counted NRestarts=1, launched PID 38101, stale socket was replaced; after ready, `atlas ping` -> `pong` and `atlas status` reported pid 38101, idle, schema 1.
  - Path permissions observed: config/data/state/runtime dirs 700, `atlas.db` 600, `daemon.sock` 600.
  - `systemctl --user is-enabled atlas-daemon.service` -> `enabled`; `is-active` -> `active`; `systemd-analyze --user verify ...` exit 0.
- Cross-UID rejection proof (`scripts/verify-peer-uid.sh`): daemon ran in a throwaway temp root whose socket/dirs were widened there only; a real client process in a user namespace as host UID 524288 (distinct from daemon UID 1000) connected and was rejected: client exit 1 `failed to read response from daemon: Connection reset by peer`, daemon log `WARN rejected socket peer from another user {"peer_uid":524288,"daemon_uid":1000}`; same-UID client ping -> `pong`; `daemon stop` removed socket. This is an executed cross-UID denial, not merely a unit test.
- Researched current crate versions: tokio 1.55.0, tokio-util 0.7.20, rusqlite 0.44.0, serde 1.0.230, serde_json 1.0.157, toml 1.2.3+spec-1.1.0, tracing 0.1.45, tracing-subscriber 0.3.24, regex 1.13.2, thiserror 2.0.21, clap 4.6.10, nix 0.32.0, reqwest 0.13.5, async-trait 0.1.92.
- `P2-01`: added workspace member `atlas-llm` with `Provider` trait (`id`, async `complete`), `OpenAiProvider` (`POST {base_url}/chat/completions`, Bearer auth), `AnthropicProvider` (`POST {base_url}/messages`, `x-api-key` plus `anthropic-version: 2023-06-01`), shared request/response/tool types, structured `ProviderError`, base URL validation, HTTP error mapping, and Anthropic `thinking` block exclusion. Tests in `crates/atlas-llm/tests/providers.rs` (5 passed): exact OpenAI and Anthropic request headers/body/path against local mock HTTP servers, response parsing, trait-object use of both providers, and HTTP 429 mapping. Full workspace checks passed.
- `P2-02`: `Provider::stream` returning `ProviderStream` plus `StreamEvent::TextDelta`/`Done`; both providers send `stream: true`, consume chunked HTTP SSE bodies with an incremental UTF-8-safe SSE decoder (handles boundaries inside UTF-8, CRLF, multi-line data, comments), ignore Anthropic `thinking_delta`, map HTTP failures to `ProviderError::Api`, and fail if a stream ends without `[DONE]`/`message_stop`. Tests: 3 SSE unit tests; `tests/streaming.rs` 3 passed (split-chunk OpenAI and Anthropic streams over HTTP, HTTP 500 error). Full workspace checks passed.
- `P2-03`: `StreamEvent::ToolCallDelta` and `StreamAssembler` / `collect_stream` collect indexed tool-call fragments, concatenate `id`/`name`/argument JSON across interleaved indexes, parse arguments at completion (empty args -> `{}`), and return `InvalidToolArguments` on malformed JSON. OpenAI parses `delta.tool_calls` (including multiple/indexed entries); Anthropic parses `tool_use` content blocks and `input_json_delta.partial_json`. `tests/streaming.rs` now 6 passed, including interleaved OpenAI and Anthropic tool-call assembly and invalid-arguments rejection. Full workspace checks passed.
- `P2-04`: added `CancellationToken` support via `Provider::complete_with_cancel` and `Provider::stream_with_cancel` (default `complete`/`stream` wrap fresh tokens), `ProviderError::Cancelled`, pre-cancel checks, `tokio::select!` around request send/body and each stream read. `tests/cancellation.rs` (3 passed): hanging-server completion cancellation for both OpenAI and Anthropic, stalled-stream cancellation for both after one delivered delta, and pre-cancelled immediate return. Full workspace checks passed.
- `P2-05`: provider-level `request_timeout` (default 120 s) configurable via `with_timeout` for both providers; `ProviderError::Timeout { provider }`. Completion applies timeout over send + body read; streaming applies it to stream start and each chunk read. `tests/timeouts.rs` (3 passed): hanging completions timeout for both providers, hanging stream starts timeout for both, stalled streams after a partial delta timeout for both. Full workspace checks passed.
- `P2-06`: `RetryPolicy` (max total attempts, exponential backoff with cap) and `RetryingProvider<P: Provider>` wrapping any provider. Retries transient HTTP statuses (408/429/5xx), transport errors, and timeouts; does not retry 4xx client errors or cancellation; honors cancellation during in-flight attempts and backoff; retries stream-start failures before returning a stream while leaving mid-stream errors untouched. `tests/retry.rs` (5 passed): transient retry to success for both providers, max-attempts stop returning last error, no retry on 400, cancellation during backoff, and stream start retry with `stream:true` preserved. Full workspace checks passed (68 tests).

## Phase 1 report

- Done with evidence: RULE-01..13; ARCH-01, ARCH-05, ARCH-06, ARCH-09; P1-01..P1-12 (including CI success run 51212928798 and live systemd proof above).
- Partial: ARCH-02 (only Phase 1 crates exist; others are added with their phases), ARCH-03 and ARCH-04 (daemon + CLI client/socket are done; TUI is not built yet).
- Missing until later phases: ARCH-07/08/10 and all Phase 2+ items.
- Only the user's real voice and microphone can confirm: no Phase 1 requirement depends on them; that begins with Phase 6.

## Next

1. Phase 2: continuing `atlas-llm` — mock-server streaming, tool-call assembly, cancellation, timeouts, retries/backoff, models.dev catalog/cache, setup key flow, reasoning stripping, reasoning-only retry, identity injection, fallback; mock-server proof.

## How to run

From `/home/titan/atlas-rust`:

```sh
export PATH="$HOME/.cargo/bin:$PATH"
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
scripts/install-systemd-user.sh
scripts/verify-peer-uid.sh
```

## Notes

- Workspace is private GitHub `tita-n/atlas-rust`; docs baseline is commit `cccf430`.
- The old TypeScript repository has not been modified for this Rust build.
- `P2-07`: added `atlas-core` XDG cache base (`XDG_CACHE_HOME` or `HOME/.cache/atlas`, included in private-dir creation) and `ModelCatalogClient` in `atlas-llm` fetching models.dev JSON, parsing providers, API base URLs, env vars, model context/output limits, and per-million-token input/output/cache prices. Catalog cache is a private 0600 file under `AtlasPaths::model_catalog_file()`, refuses symlinks, is reused while younger than 24 hours, refreshes when stale, recovers from corrupt cache by refetching, and falls back to a valid stale cache if refresh fails. `tests/catalog.rs` (5 passed): fixture parsing, daily cache/refresh behavior, stale fallback, error/corruption recovery, symlink refusal. Also validated parsing against a live models.dev snapshot (11k+ models) with a temporary test (removed; not part of repo). Full workspace checks passed (73 tests).
- `P2-08`: `Config` now has an optional `[provider]` section (`kind = "openai" | "anthropic"`, `api_key`, optional `base_url`) with validation (non-empty/control-free key, http/https host URL without query/fragment), private `Config::save` (0600 via shared path guard) and symlink-rejecting `Config::load`. Added `atlas setup` with `--provider` (optional; `sk-ant-` keys infer Anthropic, otherwise defaults to OpenAI) and `--base-url` (optional custom endpoint). Only interactive prompt is `API key:`; terminal input uses rpassword masking, piped stdin supported for scripting. Existing config fields are preserved on save. `atlas-core` config tests 12 passed (including 3 new provider/save/symlink tests); `atlas-cli` setup tests 4 passed (only API-key prompt, key not echoed in output, 0600 file, custom base URL, Anthropic inference, preserved existing config, rejects empty key/invalid URL/symlinked config). Full workspace checks passed (80 tests).
- `P2-09`: added `atlas-llm::ReasoningFilter` with a separate reasoning lane and `ReasoningLane`/`ReasoningDelta`; handles complete, unclosed, lone-closing, nested, case/whitespace/namespaced inline reasoning tags, unrelated tags, and tags split at any chunk boundary. `CompletionResponse` now carries a separate `reasoning` field and `StreamEvent::ReasoningDelta` exposes the reasoning lane without mixing it into `TextDelta`. OpenAI parses `reasoning_content`/`reasoning` fields and filters inline tags; Anthropic parses `thinking` blocks/`thinking_delta` events and filters inline text. `tests/reasoning.rs` (6 passed): chunk-size invariance across all tag forms, OpenAI/Anthropic non-stream separation, stream split-tag and separate reasoning fields. Updated streaming test to assert Anthropic thinking stays on the reasoning lane. Full workspace checks passed (86 tests).
- `P2-10`: added `ProviderError::ReasoningOnly`; raw OpenAI/Anthropic completions and streams return it when visible content is empty/whitespace, no tool calls exist, and reasoning is non-empty (inline or separate). `RetryingProvider` treats reasoning-only replies as retryable, applies the same capped exponential backoff and cancellation semantics, and for streams buffers reasoning/whitespace events until visible text or tool calls arrive so a failed reasoning-only attempt exposes no events, retries transparently, and keeps only the successful attempt's reasoning lane. `tests/reasoning_only.rs` (6 passed): raw completion rejection for both providers, reasoning alongside tool calls remains valid, completion retry/backoff for both providers, max-attempt failure, and streaming retry without exposing failed reasoning for both providers. Full workspace checks passed (92 tests).
