# Atlas Rust Progress

## Current state

- Phase 1: in progress. Specification, plan, progress, and decision logs are being captured before implementation.
- New Rust workspace: `/home/titan/atlas-rust` (separate from the read-only TypeScript repo).
- Toolchain: rustc 1.100.1 (20ddd0171 2026-11-25), cargo 1.100.1 (3acc79c0f 2026-11-05).
- Rust was installed through the official `rustup` installer because `rustc` and `cargo` were not present.

## Done

- Read the supplied master specification and saved it as `docs/SPEC.md`.
- Created the requirement plan in `docs/PLAN.md`.
- Created this progress log and `docs/DECISIONS.md`.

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

- No Phase 1 requirements have been checked off yet; implementation has not started.
- The old TypeScript repository has not been modified for this Rust build.
