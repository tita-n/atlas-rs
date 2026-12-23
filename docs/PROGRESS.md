# Atlas Rust Progress

## Current state

- Phase 1: implementing foundation.
- Session start: read `docs/SPEC.md`, `docs/PLAN.md`, and `docs/PROGRESS.md` before touching code.
- New Rust workspace: `/home/titan/atlas-rust` (separate from the read-only TypeScript repo).
- Toolchain: rustc 1.100.1 (20ddd0171 2026-11-25), cargo 1.100.1 (3acc79c0f 2026-11-05).
- Rust was installed through the official `rustup` installer because `rustc` and `cargo` were not present.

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
- `P1-07`, `P1-08`, `P1-09`: `atlas-daemon::Daemon` validates config, opens private SQLite under XDG data, binds `$XDG_RUNTIME_DIR/atlas/daemon.sock` with mode 0600, replaces stale sockets but refuses live daemons, regular files, and symlinks; serves versioned JSON lines with configurable max size, malformed/unknown/version errors, clean shutdown on request or SIGINT/SIGTERM, offline transition, connection drain, and socket removal. Kernel peer credentials (`SO_PEERCRED` via Tokio `peer_cred()`) are compared with `geteuid()`; same-UID integration plus kernel-credential/unit-policy tests pass (`cargo test -p atlas-daemon --test daemon`: 3 passed; daemon unit tests: 2 passed). Cross-UID live rejection could not be executed as this non-root host has only one usable UID; the policy and credential retrieval are tested, end-to-end cross-UID denial is not verified.
- `P1-10`: `atlas-cli` `Client` speaks framed versioned JSON over the Unix socket; `atlas ping`, `atlas status`, `atlas daemon status`, and `atlas daemon stop` work with config-loaded size limits, strict response validation/id matching, and daemon error propagation. 3 tests in `crates/atlas-cli/tests/cli.rs` pass, including spawning the real `atlas` binary against a live daemon, invalid config rejection, clean stop, and connection failure after shutdown.
- `P1-02`: `.github/workflows/ci.yml` runs `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, and `cargo test` on Rust 1.100.1 after checked-out v7 checkout action, toolchain, and Cargo cache. YAML parsed with Python/PyYAML and command list asserted; local equivalents pass.
- Researched current crate versions: tokio 1.55.0, tokio-util 0.7.20, rusqlite 0.44.0, serde 1.0.230, serde_json 1.0.157, toml 1.2.3+spec-1.1.0, tracing 0.1.45, tracing-subscriber 0.3.24, regex 1.13.2, thiserror 2.0.21, clap 4.6.10, nix 0.32.0.

## Next

1. P1-11 systemd user unit/installer, P1-12 Phase 1 proof with real service start/restart/client connection.
2. Report Phase 1, then begin Phase 2 models crate.

## How to run

From `/home/titan/atlas-rust`:

```sh
export PATH="$HOME/.cargo/bin:$PATH"
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

## Notes

- Workspace is private GitHub `tita-n/atlas-rust`; docs baseline is commit `cccf430`.
- The old TypeScript repository has not been modified for this Rust build.
