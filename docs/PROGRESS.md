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
- Researched current crate versions: tokio 1.55.0, tokio-util 0.7.20, rusqlite 0.44.0, serde 1.0.230, serde_json 1.0.157, toml 1.2.3+spec-1.1.0, tracing 0.1.45, tracing-subscriber 0.3.24, regex 1.13.2, thiserror 2.0.21, clap 4.6.10, nix 0.32.0.

## Next

1. Create the Cargo workspace and foundational crates (`atlas-core`, `atlas-memory`, `atlas-daemon`, `atlas-cli`).
2. Implement config validation, logging redaction, XDG path handling, SQLite migrations, versioned socket protocol, daemon lifecycle, CLI client, CI, and systemd unit, in that order, with tests and checks after each item.
3. Run the Phase 1 proof: start the service, restart it, and connect with a client.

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
