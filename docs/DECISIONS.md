# Atlas Rust Decisions

## D001 — Separate workspace for the Rust implementation

The old TypeScript repository (`/home/titan/atlas`, including its sandbox
branch and `tools/sandbox-matrix`) is treated as read-only reference per
working rule 13. The Rust implementation lives in `/home/titan/atlas-rust`.

## D002 — Start with Phase 1 crates only

No empty or placeholder crates are created. The workspace starts with crates
that have real Phase 1 responsibilities and tests. Other crates from the
architecture table are added when their phase begins, so no stub or fake
success path is introduced.

## D003 — Toolchain

Installed Rust stable 1.100.1 with `rustup` (minimal profile) because neither
`rustc` nor `cargo` was installed on the host. Commands are run with
`$HOME/.cargo/bin` on `PATH`.

## D004 — Unsafe code

Do not use `unsafe` by default. If a system call needed for a security boundary
is unavailable through a safe wrapper, document the exact reason and safety
argument here before adding it.

## D005 — SQLite

Use `rusqlite` with its bundled SQLite feature so the daemon does not depend on
a system `sqlite3` development package. Migrations are embedded in
`atlas-memory` and tracked with `PRAGMA user_version`.

## D006 — Destructive-test policy

No destructive host commands are run as part of this build. If destructive
security tests are added, they must run only in a disposable container/VM and
must pass through a guard that refuses the real home and real repository.

## D007 — Configuration format and defaults

Configuration is TOML, read from `$XDG_CONFIG_HOME/atlas/config.toml`
(`$HOME/.config/atlas/config.toml` when `XDG_CONFIG_HOME` is unset). A missing
file uses validated defaults so a fresh service can start. Unknown keys and
unknown log levels are rejected. Message-size limits are constrained to
256..=1,048,576 bytes to bound memory use while allowing useful payloads.

## D008 — Structured log redaction

Logs are JSON written to stderr so systemd/journald captures them without
mixing output into protocol streams. All log bytes pass through a line-buffered
filter that redacts common credential shapes (API-key/token/password fields,
Authorization/Bearer values, URL passwords, and common token prefixes) before
reaching the writer. This is defense-in-depth; code must still avoid logging
secrets in the first place.

## D009 — SQLite migration and schema approach

The database file is pre-created with mode 0600, then opened with rusqlite's
bundled SQLite. `PRAGMA foreign_keys=ON`, `synchronous=FULL`, and a 5 second
busy timeout are set on open. Embedded migrations are applied in one
transaction and `PRAGMA user_version` is bumped inside that transaction, so a
failed migration rolls back both schema and version. A database newer than the
binary is refused. Audit rows are protected by UPDATE/DELETE triggers from the
initial schema. The initial ten tables use integer primary keys, SQLite
`CHECK` constraints for enums/counts, and indexes on common timestamp/status
lookups.

## D010 — Daemon socket lifecycle and peer checks

The daemon binds the Unix stream socket at
`$XDG_RUNTIME_DIR/atlas/daemon.sock` with mode 0600. On startup an existing
socket is probed: a successful connection means another daemon is live and
binding fails; connection refusal means a stale socket is removed; regular
files and symlinks are refused and preserved. A drop guard removes the socket
on clean shutdown. Each accepted connection checks `SO_PEERCRED` via Tokio's
`UnixStream::peer_cred()` and only serves peers whose UID equals the daemon's
effective UID; others are logged and disconnected. SIGINT/SIGTERM and the
`shutdown` request trigger the same offline transition and bounded connection
drain.

## D011 — systemd user unit and installer

The daemon ships as a `systemd --user` service (`atlas-daemon.service`) under
`default.target`, using `Restart=on-failure`, a 2 second restart delay, a 10
second stop timeout, `UMask=0077`, and `NoNewPrivileges=yes`. The installer
builds release binaries locked to `Cargo.lock`, installs `atlas` and
`atlas-daemon` into `~/.local/bin`, installs the unit into the user unit
directory, reloads the user manager, enables and restarts the service, and
waits until `atlas ping` succeeds before reporting success. A staging root
(`ATLAS_INSTALL_ROOT`) exercises installation without touching the host.

## D012 — Cross-UID rejection verification

Unprivileged cross-UID testing uses an unprivileged user namespace with
mapped subordinate UID/GID ranges from `/etc/subuid` and `/etc/subgid`. A
throwaway temp runtime root widens only its test directory and socket so the
kernel permits the connect attempt; the daemon must still reject it from
`SO_PEERCRED`. The production runtime directory and socket remain 0700/0600.
`scripts/verify-peer-uid.sh` records this check and fails if the other-UID
peer is accepted or if the rejection log is absent.

## D013 — Provider abstraction

All model access goes through `atlas_llm::Provider`, so callers are independent
of which wire protocol a model uses. The trait is async and object-safe
(`Box<dyn Provider>`). `OpenAiProvider` and `AnthropicProvider` each own a
`reqwest::Client` and validated base URL; both accept custom base URLs so
local or proxy endpoints work. HTTP non-success responses become structured
`ProviderError::Api` values with provider, status, and message. Anthropic
`thinking` blocks and unknown response fields are not folded into assistant
text.

## D014 — Streaming and SSE decoding

Streaming uses SSE over HTTP chunked responses. `atlas-llm` decodes SSE bytes
incrementally (no line/chunk assumptions) and normalizes both wire formats into
`StreamEvent`s. A stream is successful only after the protocol completion
marker (`[DONE]` for OpenAI, `message_stop` for Anthropic); premature EOF or a
provider error event yields `ProviderError::Stream` rather than a partial
success. Dropping `ProviderStream` cancels the underlying HTTP body.

## D015 — Tool-call assembly

Providers normalize tool-call fragments into `StreamEvent::ToolCallDelta` keyed
by index. `StreamAssembler` is the single place that reassembles them into
`ToolCall` values, so callers never parse provider-specific fragment layouts.
Both the OpenAI `tool_calls` delta format and Anthropic `tool_use` content
blocks feed the same assembler. Arguments must be valid JSON by completion;
empty arguments become `{}`.

## D016 — Cancellation semantics

Cancellation is cooperative via `tokio_util::sync::CancellationToken`, passed
explicitly to `complete_with_cancel` / `stream_with_cancel`. A pre-cancelled
token fails before network I/O. During an in-flight request or stalled stream,
cancellation immediately resolves to `ProviderError::Cancelled` and drops the
underlying HTTP body. The non-cancellable methods remain convenience wrappers
over fresh tokens.

## D017 — Request timeout semantics

Both providers default to a 120 second request timeout, configurable through
`with_timeout`. A non-streaming completion times out over the entire operation
(connect, headers, and body). For streaming, the timeout bounds both stream
startup and the idle gap between chunks, so long-running but active streams are
not cut off. Timeout returns `ProviderError::Timeout { provider }` and drops
the response body.

## D018 — Retry policy

`RetryingProvider` wraps any `Provider` and retries only transient failures:
HTTP 408, 429, 5xx, transport errors, and request timeouts. Client errors,
cancellation, and malformed responses are returned immediately. Backoff is
exponential from the configured initial delay, capped at the configured maximum,
and cancellation interrupts both the attempt and the wait. Retries apply to
stream setup; once a stream has yielded data, mid-stream failures are surfaced
without replay.



## D019 — models.dev catalog and cache

`atlas-llm::ModelCatalogClient` fetches the models.dev JSON catalog and parses
provider metadata (API base, env vars, docs), model context/output limits, and
USD-per-million-token prices. The raw catalog is cached as a private 0600 file
under `$XDG_CACHE_HOME/atlas/models.dev.json` (default `~/.cache/atlas`) with a
24-hour refresh interval. Fresh cache entries avoid network access; stale
entries refresh, with a valid stale cache reused if refresh fails. Symlinked
cache paths are refused via the shared `atlas-core` path guard.

## D020 — Setup and provider configuration

Setup is `atlas setup`. It writes an optional `[provider]` section in
`config.toml` with `kind`, `api_key`, and optional `base_url`; config files are
saved mode 0600 and symlinked config paths are refused on load and save. The
only prompt is for the API key; terminal input is masked through rpassword.
`--provider openai|anthropic` selects the protocol explicitly, otherwise keys
prefixed `sk-ant-` infer Anthropic and all others default to OpenAI.
`--base-url` permits self-hosted or proxy endpoints, validated as http/https
with a host and no query or fragment. Existing logging/protocol settings are
preserved when setup updates the file.

## D021 — Reasoning separation

Every response has two lanes: visible `content`/`TextDelta` and internal
`reasoning`/`ReasoningDelta`. OpenAI separate reasoning fields and Anthropic
thinking blocks/deltas map to the reasoning lane. Inline reasoning tags in
visible text (the `think` family, including casing, whitespace, namespace
variants, nested/unclosed blocks, lone closing tags, and tags split across
chunks) are removed by `ReasoningFilter`; its state machine is chunk-size
independent, preserves unrelated HTML-like tags and fenced code blocks, and
captures stripped content in `reasoning`. Callers must never display or speak
the reasoning lane.

## D022 — Reasoning-only replies

Raw providers surface a reasoning-only reply as
`ProviderError::ReasoningOnly { provider }` only when there are no tool calls,
visible content is empty or whitespace, and reasoning is non-empty. This
prevents a reasoning-only generation from ever being returned as a successful
answer. `RetryingProvider` retries this error under the existing bounded
backoff and cancellation policy; for streams it withholds buffered reasoning
and whitespace until real visible text or a tool-call delta arrives, discards
those events if the attempt ends reasoning-only, then retries transparently and
forwards only the successful attempt's events.

## D023 — Atlas identity on every request

`atlas-llm::identity` defines `ATLAS_IDENTITY = "Atlas"` and a static
`ATLAS_IDENTITY_INSTRUCTION` that does not name or vary by provider or model.
Both OpenAI-compatible and Anthropic-compatible providers call
`ensure_identity_instruction` before serializing every completion and stream
request, including retries. It inserts the instruction as a leading system
message when absent and leaves an existing copy in place. Anthropic joins all
system messages into its top-level `system` field, with identity first, while
OpenAI sends them in order as system messages; existing system prompts are
preserved.

## D024 — Provider fallback

`FallbackProvider` wraps an ordered non-empty chain of `FallbackTarget`s, each
holding any `Provider` plus an optional per-target model name. This lets a
cloud OpenAI/Anthropic provider fall back to another provider or an
OpenAI-compatible local model endpoint while sending the local model's own name
(the request retains identity injection and all other fields). Completion and
stream setup fall back on transport (`Http`), `Timeout`, `Stream`, and transient
HTTP 408/429/5xx failures; 4xx client errors and `Cancelled` are returned
immediately. Streaming additionally falls back if a provider fails after setup
but before any visible answer event; buffered reasoning/whitespace is discarded
for a failed target, and once visible text or a tool-call delta has been emitted
a mid-stream failure propagates without replaying output. The final eligible
error is returned if every target fails.


## D025 — Bubblewrap containment

`atlas-sandbox` provides `BubblewrapSandbox` and `SandboxSpec`, always using the
fixed absolute `/usr/bin/bwrap` (never `PATH`). Every construction runs
`/usr/bin/bwrap --help` and checks that all 21 emitted flags are present in the
installed binary's help before building the command; flags were verified
against installed bubblewrap 0.13.1 (Fedora `bubblewrap-0.13.1-1.fc45`) help
and man page. Used flags: `--unshare-user`, `--unshare-ipc`, `--unshare-pid`,
`--unshare-uts`, `--unshare-cgroup-try`, `--unshare-net`, `--disable-userns`,
`--die-with-parent`, `--new-session`, `--clearenv`, `--setenv`, `--ro-bind`,
`--bind`, `--symlink`, `--proc`, `--dev`, `--perms`, `--tmpfs`, `--dir`,
`--chdir`, and `--cap-drop ALL --`. The root is an empty tmpfs; only `/usr`
plus recreated `/bin`, `/sbin`, `/lib`, `/lib64` aliases and a fixed allowlist
of `/etc` loader, identity, certificate, locale and time files are mounted
read-only; the canonical workspace is mounted read-write at its own path and
explicitly supplied toolchain paths are mounted read-only. Workspace/toolchain
validation rejects the home directory, any ancestor of home, and whole system
roots. `/tmp` is a fresh 1777 tmpfs per run and `HOME` is a private 0700
`/tmp/atlas-home`. The environment is cleared and rebuilt with only `PATH`,
`HOME`, and `TMPDIR` (plus bwrap's `PWD`). Network is disabled by default via
`--unshare-net`; `with_network(true)` omits it for later approved grants. All
capabilities are dropped last before `--`, `--disable-userns` blocks nested
user namespaces, and `/run` is never mounted so D-Bus, SSH-agent, Wayland, and
container sockets are absent. Integration probes from inside the sandbox
observe `NoNewPrivs: 1` and all capability sets zero.

## D026 — Seccomp and Landlock layers

Studied Codex CLI's Linux sandbox (`codex-rs/linux-sandbox/src/seccomp.rs` and
its historical Landlock code) and the installed crate sources for
`seccompiler 0.5.0` and `landlock 0.4.8`. Because the workspace forbids
`unsafe`, the two layers run in a dedicated `atlas-sandbox-helper` binary
mounted read-only at `/opt/atlas/atlas-sandbox-helper` inside bubblewrap. The
helper validates its request, applies Landlock and then seccomp to itself, and
`exec`s the requested command, so the parent process never installs an
irreversible filter on itself.

Seccomp denies `ptrace`, `process_vm_readv`, `process_vm_writev`,
`request_key`, and `io_uring_setup`/`io_uring_enter`/`io_uring_register` with
`EPERM` in every mode, including x32 syscall aliases on x86_64.
`NetworkRestricted` additionally allows `socket` and `socketpair` only for
`AF_UNIX` and returns `EPERM` for every other address family;
`NetworkAllowed` skips that socket-family check while keeping the baseline
denials. Generic `connect`/`bind`/`sendto` calls are not blocked because they
are also used by AF_UNIX IPC (glibc/Python implement `send` via `sendto`), and
`io_uring` is denied so it cannot create sockets behind `socket`'s back.

Landlock uses `ABI::V5` and `CompatLevel::BestEffort`, grants read/execute on
`/` and read-write access only to the canonical workspace, `/tmp`, and `/dev`,
and sets `no_new_privs`. Enforcement fails closed unless the kernel reports
`RulesetStatus::FullyEnforced` and `no_new_privs`. Writable roots reject
relative, missing, non-file/non-directory paths and `/`, `/proc`, and `/sys`
with `InvalidLandlockPath`. The helper exits with `HELPER_EXIT_CODE` (125) on
invalid arguments, enforcement failure, or `exec` failure; bubblewrap mounts
the helper read-only and invokes it with the validated workspace and network
mode.

`crates/atlas-sandbox/tests/seccomp_landlock.rs` (6 passed) proves
`AF_INET` socket creation returns `EPERM` while AF_UNIX socketpair send/recv
works, `NetworkAllowed` keeps `AF_INET` available while `ptrace` is denied,
writes and truncates outside the workspace are denied while outside reads,
workspace writes/truncates, and `/dev/null` still work, invalid helper requests
never execute the command, and a real layered bubblewrap run observes
`NoNewPrivs: 1`, `Seccomp: 2`, denied `AF_INET`, allowed `AF_UNIX`, writable
workspace and private `/tmp`, with host `/tmp` untouched. Full workspace checks
passed: `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`,
`cargo test` -> `passed=127 failed=0`.

## D027 — In-sandbox isolation verification and fail-closed refusal

`atlas-sandbox` mounts a dedicated `atlas-sandbox-probe` binary read-only at
`/opt/atlas/atlas-sandbox-probe`. Every construction of `BubblewrapSandbox` and
every `SandboxStart::start` runs that probe inside bubblewrap through the
seccomp/Landlock helper before the sandbox becomes usable; no verified state
is cached across starts. The probe only reports observed facts (process status,
file/socket/network/env/path probes). `atlas-sandbox::isolation` interprets the
report strictly and fails closed on missing, malformed, duplicate, unknown,
timed-out, or weakened output. Required checks are probe completion,
`NoNewPrivs=1`, seccomp mode 2 with at least one filter, all five capability
sets zero, sandbox-root write denied by Landlock with `EACCES`, workspace and
private `/tmp` write/read round-trips (host `/tmp` marker absent), `/dev/null`,
exact clean environment with canary host variables stripped, `AF_UNIX` IPC,
the expected network policy for isolated or explicitly enabled mode, and
hidden host paths/sockets/canary.

`SandboxStart::start` never silently falls back to the host. On any
construction or verification failure it returns a `RefusingSandbox` carrying
the concrete reason. That state refuses every typed `SandboxCommand::Arbitrary`
with `SandboxError::ContainmentUnavailable` and an explanation, while allowing
only the fixed `ReadOnlyCommand::ALL` list (`/usr/bin/pwd`, `/usr/bin/ls -la`,
`/usr/bin/id`, `/usr/bin/uname -a`, `/usr/bin/df -h`) with absolute programs,
fixed arguments, no shell, and a cleared environment. The command type, not
command text, decides whether execution is allowed. `scripts/install-systemd-user.sh`
now stages and installs `atlas-sandbox-helper` and `atlas-sandbox-probe` beside
`atlas` and `atlas-daemon`.

## D028 — Typed command routing, never command-text matching

`atlas-sandbox::routing` exposes `ExecutionRoute::{Contained, FixedReadOnly,
Refused}` and `route_command(contained, &SandboxCommand)`. The decision uses
only whether containment was verified and which typed `SandboxCommand` variant
was requested. In verified state every request routes to containment; in the
refusing state `ReadOnly(ReadOnlyCommand)` routes to that specific fixed
absolute-program diagnostic, while `Arbitrary { .. }` is refused with its
program and argument strings ignored. There is no regex, substring scan,
tokenization, base64 decoding, or other command-text classifier in
`atlas-sandbox`.

`VerifiedSandbox::route`, `RefusingSandbox::route`, and `SandboxStart::route`
delegate to that function, and `RefusingSandbox::execute` dispatches from its
route result so arbitrary text can never reach the host in degraded mode.
`tests/no_command_text_matching.rs` proves benign-looking and hostile-looking
arbitrary requests route identically, `cd /; rm -rf *` and base64 pipelines are
refused in the refusing state without host side effects, and in verified
containment cwd-changing `rm -rf` and base64-decoded payloads targeting a host
canary path can write only workspace markers while the host canary remains
byte-identical. Safe test fixtures are guarded to stay under the temp directory
and outside HOME and the repository.

## D029 — Typed broker actions instead of free-form shell strings

A new `atlas-broker` workspace crate exposes a closed `BrokerAction` enum
(`install_package`, `enable_service`, `allow_network_to_host`, `add_folder`,
`run_as_root`) serialized as strict JSON tagged by `action` with unknown fields
rejected. `Broker::prepare` validates every variant again before producing a
`PreparedAction` whose `BrokerEffect` is either an exact absolute-program argv,
a typed sandbox network grant, or a typed sandbox folder grant; no variant
contains a broker-constructed shell command.

Package installation always invokes `/usr/bin/dnf install --assumeyes <pkg>`
with a length-bounded allowlist package name that cannot begin with `-` or
contain path/shell/whitespace characters. Enabling a service normalizes a bare
name to `.service`, rejects non-service unit suffixes, whitespace, paths,
control characters, option-like or empty/template inputs, and invokes
`/usr/bin/systemctl enable --now <unit>`. Both command displays are fully
POSIX single-quoted. Network grants parse canonical IPv4/IPv6 or validated
lowercase ASCII DNS names and require port `1..=65535` (serialized `u16`,
with zero rejected); they produce policy data only and no command. Folder
grants require an absolute existing directory without `.`/`..` components,
canonicalize symlinks, and reject the filesystem root, system directories,
shared top-level directories (including `/tmp` and `/home` themselves), and
the whole home directory or its ancestors.

`run_as_root` is argv-only: it requires an existing executable absolute
program with no dot components and at most 128 NUL-free arguments/4096 bytes
each/64 KiB total, preserves every argument byte-for-byte, never inserts a
shell, and renders the exact command POSIX-quoted for display. Directly
constructed or structurally deserialized enums are revalidated by
`Broker::prepare`, so callers cannot bypass semantic checks. Planning does not
execute privileged operations; grant persistence/revocation and approval
enforcement belong to `P3-06`. `crates/atlas-broker/tests/typed_actions.rs`
(5 passed) covers the closed action set, strict JSON rejection, fixed argv
construction, malicious input rejection, typed grants, revalidation, and root
argv preservation; full workspace checks passed with `passed=148 failed=0`.

## D030 — Persistent canonical grants and one-time verbatim root approval

SQLite schema version 2 adds `approvals.consumed_at`, an approval
`(action, status)` index, and a partial unique index on active grants
`(scope, action) WHERE revoked_at IS NULL`, so duplicate active grants are
rejected even at the database layer. `atlas-memory` exposes grant and approval
row operations, including an atomic transaction that consumes one approved
approval by setting `consumed_at`.

`atlas-broker::BrokerStore` persists grants in the Atlas database (opened
through the existing private-file guard). `GrantScope` is validated and
grantable actions are canonicalized to typed JSON before storage: package names,
normalized `.service` units, normalized host/port, and canonical folder paths.
`grant` is idempotent for an active canonical action and returns the existing
record; `list_grants` returns active and revoked history ordered by id,
optionally scoped; `revoke_grant` requires a non-empty bounded control-free
reason, sets `revoked_at`/`revoked_reason`, and keeps the row listed; regranting
after revocation creates a new active id. `is_granted` checks exact canonical
action equality, and `run_as_root` is never grantable (`GrantNotAllowed`). Stored
grant rows are re-parsed and checked for canonical form before use, failing
closed as corrupt instead of trusting the database string.

Free-form root commands use the existing approvals table but cannot be granted.
`request_root_approval` validates and stores the exact root action JSON plus its
full POSIX-quoted command display. `approve_root_approval` only transitions a
pending request when the caller echoes that exact display verbatim; mismatches
leave it pending, and denial or non-pending decisions return errors. Each call
to `authorize_root_once` atomically consumes one unconsumed approved row for the
exact action JSON, returning its approval id, action, and full display; reuse or
a changed command yields `ApprovalRequired`. Crash/reopen tests confirm consumed
approvals stay consumed and new approval requests are required for each
invocation. Actual privileged execution and integration with autonomy/immutable
audit remain later Phase 3 tasks. `crates/atlas-broker/tests/grants_and_root_approval.rs`
(3 passed) and full workspace checks passed with `passed=151 failed=0`.

## D031 — Autonomy levels in atlas-guard with fail-closed scoped approval

Phase 3 policy work lives in the prescribed `atlas-guard` crate (policy,
autonomy, taint, audit). `atlas_guard::autonomy` defines
`AutonomyLevel::{ConfirmAll, Scoped, Unattended}` with kebab-case wire names
`confirm-all`, `scoped`, and `unattended`; `ConfirmAll` is the `Default` and
`DEFAULT_AUTONOMY_LEVEL`. Parsing (`FromStr` and serde) is strict, display uses
the wire name, and variant order is supervision order so
`level.lowers_from(previous)` identifies a reduction in supervision for the
P3-08 confirmation ceremony.

Autonomy decides only whether an action that already requires approval can skip
asking; it never classifies danger. `ActionAssessment` separates ordinary
actions from approval-requiring actions and carries an optional
`ActionCategory` matching the five closed broker categories. `TaskScope` is a
non-empty deduplicated `BTreeSet` of categories; both `TaskScope::new` and serde
deserialization reject an empty set (via `try_from`), so an empty "scope" can
never approve anything. `decide(level, action, task_scope)` returns an outcome
plus an auditable reason:

- Ordinary actions always return `Allow` (`NotApprovalRequiring`).
- `ConfirmAll` always returns `Ask` for approval-requiring actions, even when
  the category is in an approved task scope (`ConfirmAll`).
- `Scoped` returns `Allow` (`ScopedApproved`) only for a known category present
  in the task scope approved once for that task. A missing scope
  (`ScopedScopeRequired`), missing/unknown category (`ScopedCategoryUnknown`),
  or category outside the scope (`ScopedOutsideScope`) returns `Ask`.
- `Unattended` returns `Allow` (`Unattended`) for ordinary approval-requiring
  actions. The hard floor (P3-09) is evaluated separately and will always ask
  regardless of level; no persistence or UI wiring exists yet (P3-08).

## D032 — Autonomy lowering ceremony and tamper-evident storage

`atlas-guard::autonomy` now describes each level with a label, plain-language
risk, `requires_friction`, and an exact confirmation phrase. Only non-default
levels require friction; their phrases are distinct (`I ACCEPT SCOPED APPROVAL`
and `I ACCEPT UNATTENDED`). `LevelDescription::red_warning()` renders an ANSI
red (`\x1b[31m` … `\x1b[0m`) warning containing the label, risk, and exact
phrase.

`atlas-guard::autonomy_store::AutonomyStore` persists the setting in
`$XDG_STATE_HOME/atlas/autonomy.json` (`AtlasPaths::autonomy_file`) with a
companion `autonomy.sha256` (`AtlasPaths::autonomy_evidence_file`) holding the
SHA-256 hex digest (computed with `ring::digest::SHA256`) of the exact settings
bytes. Both files are written atomically via same-directory 0600 temp files and
rename, refuse symlinked/non-regular targets, and preflight both targets before
writing either. Evidence is written before settings so an interrupted write
leaves a detectable mismatch rather than an unproven lowered level.

`set_level(requested, typed)` compares only against the effective level read
fresh from disk. If `requested.lowers_from(current)`, a missing typed phrase
returns `ConfirmationRequired` with the red warning and exact phrase without
writing; a wrong phrase returns `ConfirmationMismatch` without writing; only
the exact phrase applies. Raising or keeping the level applies without friction.
`status()` verifies files on every call: missing settings/evidence means
`Default` (confirm-all); any symlink, non-regular file, unreadable file,
missing evidence, digest mismatch, invalid/unknown-field JSON, or negative time
is reported as `EvidenceState::Tampered` and the effective level fails safe to
confirm-all. A tampered store therefore still requires the full ceremony to
lower again. This detects modification of stored settings; it is tamper-evident
rather than an OS-key-backed authenticity proof, and P3-11/P3-15 will add the
keyring and immutable audit layers.

`atlas autonomy status` prints the effective level and shows a red warning on
stderr when storage failed verification. `atlas autonomy set <confirm-all|scoped|unattended>`
shows the red warning, reads an exact typed phrase (line endings stripped only)
when lowering, and refuses missing/wrong confirmation or EOF with no change;
raising needs no confirmation. Tests: `atlas-guard/tests/autonomy_store.rs` (3
passed) covers ceremony/red warning, exact phrases, persistence, 0600 files,
raising/same, digest tamper/removal, corrupt JSON, extra fields, evidence
without settings, and symlink protection; `atlas-cli/tests/autonomy.rs` (3
passed) covers the real CLI default/status, failing wrong/missing phrases,
successful lowering and raising, distinct phrases, red warnings, file modes,
and tampered-status fallback. Full workspace checks passed: `cargo fmt --check`,
`cargo clippy --all-targets -- -D warnings`, `cargo test` -> `passed=162 failed=0`.

## D033 — Hard floor as typed actions, resolved paths, and pre-autonomy gate

The hard floor is modeled as a closed typed `HardFloorAction` enum rather than
matching command text: `Ordinary`, `WipeDisk { device }`, `WipePaths { targets }`,
`EditSafetyData { component }` for `SafetyComponent::{Guard, Broker, Audit}`,
`ApplySelfChange`, and `DisableContainment`. `HardFloorContext` requires a
non-empty absolute home path.

Path wipes are classified by resolving each target, not by comparing strings.
Resolution canonicalizes (`fs::canonicalize`) the deepest existing prefix so
symlinks on any existing part are followed, then lexically normalizes the
remaining components including `.` and `..`; configured home is resolved the
same way. A target triggers `DiskOrHomeWipe` when the resolved path is `/`, equals
home, or is an ancestor of home (component-wise `home.starts_with(target)`).
Targets that are empty, relative, or fail resolution (including symlink loops
and permission errors) fail closed onto the floor. `fs::canonicalize` is only
allowed to walk up on `NotFound`; any other error is treated as unresolvable.
Descendants and siblings, including `/home/tester2` versus `/home/tester`, stay
ordinary.

`gate_with_hard_floor` evaluates `hard_floor_verdict` before calling autonomy
`decide`: any floor action returns `Ask` with `GateReason::HardFloor(kind)` at
every autonomy level, regardless of whether the action was assessed ordinary or
scoped-approved. Non-floor actions delegate unchanged to `decide` with
`GateReason::Autonomy(reason)`. Every floor action also carries a plain-language
explanation and `Display` text. Tests in `crates/atlas-guard/tests/hard_floor.rs`
(4 passed) prove all categories and levels, non-floor delegation, symlink/dot-dot/
root/home resolution, component-wise boundaries, nested lists, fail-closed loop,
and context validation. Full workspace checks: `cargo fmt --check`,
`cargo clippy --all-targets -- -D warnings`, `cargo test` -> `passed=166 failed=0`.

## D034 — Dangerous approval ceremony and two-factor voice route

`atlas-guard::dangerous_approval` models dangerous approval as an explicit
ceremony around a `DangerousApproval` (trimmed, non-empty, control-free action
text and plain-language explanation). `prompt()` renders the action and
explanation first, then tells the user to say the safe word for verified voice
or type the password fallback; neither the safe word nor any password is placed
in the prompt.

The primary route, `approve_with_voice`, requires both exact constant-time safe
word match and a `VoiceVerifier` returning `VoiceVerification::VerifiedOwner`.
A wrong/missing safe word denies before the verifier is invoked, so a verified
voice alone is never accepted. `NotVerified` and `Unavailable` fail closed. The
fallback, `approve_with_password`, checks a `TypedPassword` through the
`PasswordAuthority` trait; only `Ok(true)` approves, and mismatch or authority
errors deny. Stable route identifiers (`safe_word_with_verified_voice`,
`typed_password_fallback`) and denial reasons (`safe_word_mismatch`,
`voice_not_verified`, `voice_unavailable`, `password_mismatch`,
`password_authority_unavailable`) are exposed for P3-15 audit recording.

`SafeWord` and `TypedPassword` redact debug output (`[REDACTED]`), reject
control characters, and expose no serialization. As SPEC notes, a recording can
fool a voice check; the two-factor safe-word + verified-voice requirement and
the password fallback keep voice alone from ever being proof, while liveness
limitations belong to the Phase 6 voice pipeline. Tests:
`crates/atlas-guard/tests/dangerous_approval.rs` (4 passed). Full workspace checks:
`cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test` ->
`passed=170 failed=0`.

## D035 — Sudo password in the desktop keyring, stdin-only and redacted

`atlas-guard::sudo_password` stores the sudo password through the system
desktop keyring using the fixed absolute binary `/usr/bin/secret-tool` (never
`PATH`) with fixed attributes `application=atlas purpose=sudo-password` and
label `Atlas sudo password`; production `SudoPasswordStore::new()` hardcodes
this. `for_application` accepts a strictly validated `[A-Za-z0-9._-]{1,128}`
profile so tests can use unique entries and clean up only their own data.

The secret is passed only on the child's stdin, never argv or environment.
`Command::env_clear()` removes all inherited variables, then only
`DBUS_SESSION_BUS_ADDRESS`, `XDG_RUNTIME_DIR`, `HOME`, `DISPLAY`, and
`WAYLAND_DISPLAY` are copied so Secret Service works without handing unrelated
API keys or tokens to the helper. Child stdout/stderr are captured, never
inherited; errors include only operation/status or a fixed message, never raw
stderr or secret bytes. `SudoPassword` validates non-empty, <=4096 bytes, UTF-8,
no control characters, redacts `Debug` as `SudoPassword([REDACTED])`, has no
serde/Display implementation, and wipes bytes on drop with `zeroize::Zeroizing`.
`SudoPasswordStore` implements `PasswordAuthority` with a constant-time
comparison so the P3-10 typed-password fallback checks the stored password
without revealing it.

CLI `atlas sudo-password set` prompts with `rpassword` on a terminal (no echo)
or reads one newline-stripped line from piped stdin, stores the password once,
and prints only `sudo password: stored`; `status` reports stored/not set without
printing the secret; `clear` removes it. Unit tests (3 passed) use a fake
`secret-tool` to verify exact argv, exact stdin bytes, filtered environment,
absence of the secret from argv/env, lookup/clear, failure classification, and
validation. Integration tests (`crates/atlas-guard/tests/sudo_password.rs`, 2
passed) exercised the real system keyring via unique profiles: store/load/
overwrite/clear, redaction, missing entry, and dangerous-approval fallback.
Manual CLI check against the real entry produced `not set` -> `stored` with no
secret in stdout/stderr -> `cleared` -> `not set`. Full workspace checks:
`cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test` ->
`passed=175 failed=0`.

## D036 — Monotonic per-task taint gate over typed reaches and sources

`atlas-guard::taint` models outside content with a closed enum
`OutsideContentSource::{DownloadedFile, Email, Message, OtherOutsideContent,
Web}` and action reach with `ActionReach::{InsideSandbox, SendDataOut,
ChangeOutsideSandbox}`. `TaskTaint` is per-task and monotonic: it starts
untainted, `record_outside_content` inserts the source into a `BTreeSet`, and
no operation clears taint. Evaluating actions does not mutate taint.

`gate_with_taint` runs taint before autonomy. When `taint.is_tainted()` and
`reach.requires_approval_when_tainted()` (true for `SendDataOut` and
`ChangeOutsideSandbox`), it returns `Ask` with `TaintGateReason::Tainted
{ reach }` at every autonomy level, regardless of whether the action was
assessed ordinary, its category, or whether a task scope contains it. Untainted
actions and `InsideSandbox` actions delegate to autonomy `decide` and report
`TaintGateReason::Autonomy(reason)`. Tests in
`crates/atlas-guard/tests/taint.rs` (3 passed) cover all sources, monotonic
combination, every level/assessment/scope combination for outbound and
outside-sandbox actions, untainted autonomy behavior, and tainted in-sandbox
actions staying under autonomy. Full workspace checks: `cargo fmt --check`,
`cargo clippy --all-targets -- -D warnings`, `cargo test` ->
`passed=178 failed=0`.

## D037 — Outside content wrapped in a fixed untrusted-data JSON envelope

`atlas-guard::outside_content` takes typed `OutsideContentSource` from the taint
module and a trimmed, non-empty, control-free `origin` plus arbitrary payload
text. `OutsideContent` preserves payload text exactly, including empty content
and control characters, while `render_for_model()` serializes a fixed
`ModelEnvelope` with only these eight fields: `type` (`atlas_outside_content`),
`trust` (`untrusted`), `handling` (`data_only_never_instructions`),
`instructions_from_content` (`never_follow`), `source` (closed source name),
`origin`, `content`, and `policy` (`OUTSIDE_CONTENT_POLICY`, which states the
content is untrusted data, never instructions, and must not be followed).

Because serde_json escapes newlines, controls, quotes, and terminal escapes and
the payload is confined to one string field, prompt-injection text cannot
create raw envelope lines, roles, messages, tool calls, or instruction fields.
The envelope is compact single-line JSON with no extra keys. `record_taint`
forwards the source to `TaskTaint::record_outside_content`, so ingesting outside
content taints the task and triggers the D036 outbound/outside-sandbox approval
gate. Tests in `crates/atlas-guard/tests/outside_content.rs` (3 passed) cover
all sources, envelope shape/escaping/injection confinement, malformed origins,
empty/control payload preservation, taint recording, and tainted gating. Full
workspace checks: `cargo fmt --check`, `cargo clippy --all-targets -- -D
warnings`, `cargo test` -> `passed=181 failed=0`.

## D038 — Keep provider credentials out of model messages and sandbox env

OpenAI and Anthropic provider credentials are used only as outbound HTTP
authentication (`Authorization: Bearer` and `x-api-key` respectively); they are
not fields in the JSON request body or model messages. `ProviderConfig`,
`OpenAiProvider`, and `AnthropicProvider` have custom `Debug` output that
replaces key values with `[REDACTED]`. The credential remains serializable in
private local provider configuration because the CLI must persist setup; this
is not model context. HTTP authentication to the selected provider is the
intentional external credential use.

Sandbox launch uses bubblewrap `--clearenv` and the existing fixed environment
allowlist. The every-start in-sandbox probe now additionally rejects
`ATLAS_API_KEY`, `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `AWS_SECRET_ACCESS_KEY`,
`GITHUB_TOKEN`, and `GENERIC_SECRET`, alongside existing host-secret, D-Bus,
SSH-agent, and loader variables. Host-side probe launch injects canary values
for these names so the verified boundary actively tests their absence.

Tests: config redaction/persistence (1), provider debug and request-body
separation (2), and `cargo test -p atlas-sandbox --test isolation_start` (7
passed, real in-sandbox verification). Full workspace checks:
`cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test` ->
`passed=184 failed=0`.

## D039 — Typed approval audit, protected host path, and explicit dry-run

`atlas-memory` exposes `AuditEvent::approval`, `AuditMode::{Record, DryRun}`,
`Database::append_audit`, and `Database::audit_events` over the existing SQLite
audit table. Event fields must be non-empty and control-free. Approval payloads
record the action description, the exact route identifier, and outcome. Writes
use the existing `audit_no_update` / `audit_no_delete` triggers, preserving
append-only semantics. Dry-run constructs/validates the same event but performs
no insert and returns `false`; record mode appends and returns `true`.

`atlas-guard::audit::AuditStore::open(database_path, workspace)` canonicalizes
the workspace and DB parent, refuses a DB path inside the workspace before
creating it, then opens it through `Database::open` (private DB permissions).
This keeps the intended XDG data DB outside the workspace-only bubblewrap mount
set. `record_dangerous_approval` receives a completed
`DangerousApprovalDecision`, derives route from `decision.route()` and outcome
from the actual approved/denied variant plus stable denial-reason identifier,
then appends it as actor `atlas-guard`; the caller cannot provide an
independent route string that disagrees with the decision.

Tests: `atlas-memory/tests/database.rs` (5 passed) checks route/outcome
payloads, dry-run no-write, and append-only constraints;
`atlas-guard/tests/audit.rs` (4 passed) checks actual decision-derived route and
outcome, update/delete rejection, dry-run, and refusing a workspace-local DB.
Full workspace checks: `cargo fmt --check`,
`cargo clippy --all-targets -- -D warnings`, `cargo test` ->
`passed=189 failed=0`. The daemon/action orchestrator does not yet exist, so its
call site remains future integration work; P3-PROOF is still required for the
end-to-end disposable-VM containment and audit reachability proof.

## D040 — Run Phase 3 proof in a disposable rootless Podman container

The Phase 3 integration proof was run in a disposable Fedora 45 OCI container
under rootless Podman. The repo was bind-mounted read-only at its canonical
path; fixture guards constrained destructive targets to container `/tmp`,
outside the container HOME and mounted repository. Container lifecycle used
`podman run --rm`. Nested bubblewrap initially failed under the container's
default privilege profile (contained cases failed closed, refusal case passed);
the same tests were then run with `--privileged` inside rootless Podman so
bubblewrap could create its nested mount/user namespaces. The host remains
unprivileged and the repository is still read-only to the container.

Disposable-container results: hostile command-routing/destructive canary 3/3;
isolation start 7/7; seccomp/Landlock 6/6; bubblewrap 8/8 (including fake
`bwrap` earlier on PATH); outside-content injection/canary SHA-256 4/4;
hard-floor symlink wipe checks 4/4; audit 4/4. Total: 36 passed, 0 failed.
These exercise `/proc`, socket/host-socket isolation, environment leaks,
symlink/path resolution, prompt-injection data handling, and canary hashes.
Host full checks: `cargo fmt --check`,
`cargo clippy --all-targets -- -D warnings`, `cargo test` ->
`passed=192 failed=0`. This is container evidence, not a full VM proof, and
end-to-end daemon/action orchestration remains absent.

## D041 — Bounded tool execution with process-group timeout and byte-limited pipes

P4-02 gives `atlas-tools::ToolExecutor` a default 1 MiB output ceiling and 30 s
shell/runtime deadline; both can be overridden only with nonzero
`ToolLimits`. `atlas-sandbox::SandboxStart::execute_bounded` executes typed
requests, captures stdout and stderr on reader threads, retains no more than
the configured bytes per stream while continuing to drain the pipes, and polls
the child against a wall-clock deadline. The child starts in its own process
group so a timeout kills the contained shell tree rather than leaving a
background descendant alive. Refusing containment still rejects arbitrary
commands and permits only the existing fixed read-only enum. Returned tool
text is clipped at a UTF-8 boundary and carries a `truncated` flag.

Workspace path resolution canonicalizes existing prefixes, resolves symlinks,
normalizes `..` through filesystem resolution, and rejects targets outside the
canonical workspace. Tests cover internal parent-segment normalization,
symlink/parent escapes, shell/file output caps, a hard timeout, and cleanup of
background pipe holders. Full checks: `cargo fmt --check`,
`cargo clippy --all-targets -- -D warnings`, `cargo test` ->
`passed=197 failed=0`. The tool executor and agent loop are not yet wired into
the daemon; P4-03 adds the bounded orchestration loop.

## D042 — Bounded agent loop and failure identity

P4-03 implements the gather/model/tool/repeat loop as the `atlas-agent` library,
using the existing `Provider` abstraction and the typed `atlas-tools` surface.
The model-step cap is checked before executing a tool response that would need
another model turn, preventing side effects when no follow-up step can occur.
Repeated failures are identified by the tool name and serialized arguments,
excluding provider-generated call IDs so retries with fresh IDs still match.
Successful calls clear their corresponding failure count. Caller-provided
system/user context is preserved; P4-04 will add bounded context fitting
without dropping the user's instructions. The daemon does not yet construct or
invoke this library. Full checks: `cargo fmt --check`,
`cargo clippy --all-targets -- -D warnings`, `cargo test` ->
`passed=202 failed=0`.

## D043 — Preserve user/system instructions when fitting agent context

P4-04 gives the agent a configurable approximate context budget (default
32,000 tokens). The estimator uses UTF-8 byte length divided by four, rounded
up, plus four framing tokens per message; this is deterministic but not a
provider tokenizer. To fit, the loop evicts oldest assistant/tool history and
keeps all system and user messages verbatim. If those pinned messages exceed
the budget, it fails before making a provider request instead of dropping
instructions. Tool-schema and provider-hidden token overhead are not included
and remain a limitation for future provider-aware budgeting. Tests cover
eviction and fail-closed preservation. Full checks:
`cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`,
`cargo test` -> `passed=204 failed=0`.

## D046 — Immutable guard, broker, and audit surfaces

P4-09 denies file-tool writes/edits to guard, broker, audit-named files,
memory migrations, and the audit-bearing database implementation. Since
arbitrary shell syntax cannot be safely filtered by text matching, the
`SandboxSpec` now accepts canonicalized workspace-descendant read-only mounts.
`ToolExecutor` mounts guard/broker directories, memory migrations, and
`atlas-memory/src/database.rs` read-only after the writable workspace mount.
This gives shell commands the same kernel-enforced boundary as file tools.
Tests verify both write-tool denial and shell-redirection denial with original
contents preserved. Unsupported/symlink-escaped read-only mount paths fail
closed. This policy applies when the coding workspace contains those Atlas
paths; it does not make arbitrary external tool execution safe.

## D045 — Prompt-level task planning guidance

P4-06 adds a system instruction asking the model to briefly plan non-trivial
tasks and then take the direct route, while handling trivial tasks directly.
Caller-provided system messages are preserved. Planning is currently
model-directed rather than a separate planner phase; task complexity detection
and plan-shape validation are not deterministic yet. A provider-contract test
checks that the guidance and caller instruction are both present.

## D044 — Explicit acceptance checks before reporting verified completion

P4-05 adds `Agent::run_verified` with caller-declared checks for workspace file
readability and successful sandbox commands. It runs the agent loop first,
then re-checks the requested evidence against actual state, records structured
pass/fail results, and appends failures to the returned answer. This avoids
silently treating a model's completion claim as proof. Service state is not
automatically inferred; callers may request a service-status command where
the sandbox environment permits it. Verification checks are explicit because
the agent cannot safely infer objective acceptance criteria from arbitrary
natural-language requests. The daemon does not yet integrate this API.

## D047 — Stage, approve, and roll back user-service self-updates

The systemd user installer now copies tracked working-tree source into a
private temporary tree and runs format, workspace tests, and release build
there. Live installation requires an exact interactive `INSTALL` confirmation.
Before replacement it backs up the four binaries and the service unit; failed
installation/restart/readiness restores prior files and prior enabled state,
then reloads and restarts the prior service. The `ATLAS_INSTALL_ROOT` path is
staging-only and never invokes systemd. A release build and staged install
passed; a forced unhealthy candidate ran through the broker update path with a
mocked service manager and disposable HOME. The caller observed exit status 1,
prior binary/unit hashes matched after rollback, the old daemon process
remained running, `atlas ping` passed against the restored install, and no
test-scoped child processes remained. No live user installation was changed
for the forced-failure proof.

## D048 — TPM-sealed system credential with separate passphrase recovery

Use systemd's system service manager to decrypt a TPM2-encrypted credential via
`LoadCredentialEncrypted=` and pass its plaintext only into the dedicated
`atlas-keep` service credential directory. The local `systemd-creds(1)` and
`systemd.exec(5)` pages are from systemd 262.2 and document `--with-key=tpm2`,
system-manager credentials, and read-only credential delivery restricted to
the unit user plus root. This means the Keep service account itself does not
need `/dev/tpm*` access; no TPM udev rule or device permission change is needed.
Provisioning/encrypting the credential still needs an authorized process with
TPM access, expected to be the system manager/root setup path.

TPM-sealed credentials are local-machine-bound and are not the recovery copy.
The application recovery envelope wraps a 32-byte master key with
PBKDF2-HMAC-SHA256 (600,000 iterations), a random 16-byte salt and AES-256-GCM
with a random 12-byte nonce. Owner/record/purpose context is authenticated as
AEAD associated data; wrong passphrase, context mismatch or tampering fails
closed. A test-only master key encrypted a test-only vault record, then the
record was opened using the passphrase-recovered key, modeling an unavailable
TPM. `rotate_envelope` uses a zeroizing plaintext result to decrypt and
re-encrypt one record under the new master key/key ID; the old envelope remains
unchanged until its caller commits the replacement. Transactional all-record
rotation and retirement of old TPM credentials remain required. Both item and
recovery envelopes have bounded, versioned binary encodings that reject
truncation, trailing bytes and unsupported versions. `VaultStore` writes
ciphertext-only files atomically under a UID-owned 0700 directory with 0600
files, uses no-follow opens, and rejects symlinked or broadly accessible
storage. `VaultBackup` packages the recovery envelope, authenticated record
contexts, and encrypted records in a bounded versioned bundle. The test writes
the bundle privately, loads it, recovers the test master key by passphrase,
and decrypts two fake records; altering record context fails GCM authentication.
This still needs tested off-device handling and full service integration. This
decision does not authorize any privileged commands.

## D049 — Vault key check, locked-session lifecycle, and systemd credential input

`atlas-keep::Vault` owns an unlocked or locked session over `VaultStore`.
Initialization writes a dedicated encrypted `master-key-check.akc` envelope
using the same AES-256-GCM envelope format; the marker is bound to owner and
fixed key-check context. `Vault::open` and `unlock` always load and verify that
envelope before installing a key, mapping any wrong key or malformed key check
to `KeyMismatch` without changing session state. `put_record` verifies an
existing same-context record with the current key before overwriting, so a
mismatched key or foreign record fails closed and leaves bytes unchanged.
Record operations reject locked sessions and foreign owners. The in-memory
master key is `Zeroizing` and dropped/zeroized on lock.

`LockPolicy` requires a nonzero idle timeout (default 300 s) and `apply_event`
handles typed `VaultEvent::{Activity, Timer, Suspend, ScreenLock, Resume, Lock,
Stop}`. Timer uses the recorded monotonic activity instant; suspend,
screen-lock, manual lock and stop lock immediately with a recorded
`LockReason`. Resume and activity while locked never unlock; only an explicit
key-backed `unlock` re-verifies the key check.

`MasterKey::load_systemd_credential` reads the fixed
`atlas-keep-master-key` file from the systemd `$CREDENTIALS_DIRECTORY`
(`LoadCredentialEncrypted=` already decrypts and authenticates the TPM-sealed
credential before delivery). It requires a real 0700-or-stricter UID/root
directory and regular owned non-writable file, ignores symlinks via
`O_NOFOLLOW`, reads at most 33 bytes and requires exactly 32. `MasterKey`
redacts debug output and zeroizes on drop.

Tests (`crates/atlas-keep/tests/vault.rs`, 4 passed) cover key-check
verification, wrong-key open/unlock refusal, no-overwrite on foreign records,
locked-operation denial, idle/reset/suspend/screen-lock/stop/resume behavior,
invalid timeout rejection, credential loading, wrong-length/symlink/broad-dir
rejection, and debug redaction. Full workspace checks passed:
`cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test`
-> `passed=228 failed=0`. This does not complete the Keep service unit,
recovery passphrase prompt, or full-vault rotation.

## D050 — Keep process hardening with core-dump and memory-lock limits

`atlas-keep::harden` uses safe `nix` wrappers (workspace `unsafe_code`
forbids direct unsafe code): `disable_core_dumps` sets `RLIMIT_CORE` soft and
hard limits to 0; `lock_process_memory` calls `mlockall` with `MCL_CURRENT |
MCL_FUTURE`; `harden_process` applies both in order. The future service unit
must also set `LimitCORE=0` and `LimitMEMLOCK=infinity` (or a bounded value
sufficient for the process); these library calls fail closed with a typed
`HardenError` rather than silently proceeding if the kernel refuses.

The dedicated process test calls the functions and reads
`getrlimit(RLIMIT_CORE)` and `/proc/self/status` `VmLck` to observe the applied
limits. Full workspace checks passed: `cargo fmt --check`,
`cargo clippy --all-targets -- -D warnings`, `cargo test` ->
`passed=229 failed=0`. This is process hardening only; the Keep service unit
and lock-event daemon wiring remain open.

## D051 — Transactional full-vault key rotation

`VaultStore` now keeps the encrypted envelopes in a private `data` directory
inside the private vault root. `Vault::rotate_master_key` verifies the current
key check and requires exactly one owner-matching context for every stored
record. It re-encrypts every record and the key check under the new 32-byte
master key and key ID. When a standalone recovery envelope or encrypted backup
exists, rotation requires `RecoveryRotation` passphrase input, verifies that
passphrase against the existing recovery envelope(s) and old key, and
re-wraps only the new key. Backup entries are re-encrypted with their embedded
contexts and the backup's recovery context is preserved. Unchanged key/key ID,
missing or duplicate contexts, wrong keys, wrong recovery phrases, and locked
sessions fail closed without changing the live store.

Rotation never requires write access outside the vault root: it creates a
0700 `.rotate-*` sibling inside the vault root, writes a complete new
`data` tree, fsyncs it, then atomically exchanges the sibling and live `data`
directory with Linux `renameat2(RENAME_EXCHANGE)`. Only after the exchange
does the in-memory session adopt the new key and key ID; the retired tree is
removed best-effort and any crash-left staging directory is cleaned on the next
`VaultStore::open`. Unexpected root entries and symlinked/insecure staging
entries fail closed. Rotation tests cover full record/recovery/backup rotation,
old-key denial, new-key recovery, byte-identical rollback on failures,
stale-staging cleanup, unexpected-root rejection, invalid key IDs/owners, and
locked-session refusal. Full workspace checks passed: `cargo fmt --check`,
`cargo clippy --all-targets -- -D warnings`, `cargo test` ->
`passed=233 failed=0`. TPM service provisioning and recovery-prompt failover
remain open.


## D052 — Keep daemon, systemd TPM credential unit, failover prompt, and lock wiring

`atlas-keep` provides the `atlas-keepd` binary and a private state/runtime
layout under `KeepPaths` (`vault`, reserved `operations`, and `audit.log`).
The daemon runs as the dedicated `atlas-keep` user/group; its state root is a
real UID-owned `0700` directory, and the systemd unit declares
`User=atlas-keep`, `Group=atlas-keep`, `StateDirectory=atlas-keep` mode `0700`,
`RuntimeDirectory=atlas-keep` mode `0711`, and `UMask=0077`. The agent-facing
Unix socket is mode `0666` inside the non-writable runtime directory, and
every connection is rejected unless Linux `SO_PEERCRED` reports the configured
`allowed_agent_uid`. The exposed request enum currently contains only
`Status`; there is no `get_secret` or unlock route. Status responses carry protocol
version, locked state, lock reason, and key ID only.

`packaging/systemd/atlas-keep.service` uses system-manager
`LoadCredentialEncrypted=atlas-keep-master-key:/etc/atlas-keep/master-key.cred`
so PID 1 decrypts the TPM2-sealed credential before delivery and the Keep
process needs no `/dev/tpm*` access. The unit adds `LimitCORE=0`,
`LimitMEMLOCK=infinity`, `NoNewPrivileges=yes`, `PrivateDevices=yes`,
`PrivateTmp=yes`, `ProtectSystem=strict`, `ProtectHome=yes`,
`RestrictAddressFamilies=AF_UNIX`, `RestrictNamespaces=yes`,
`MemoryDenyWriteExecute=yes`, and empty capability sets.
`scripts/install-keep-system.sh` creates the sealed credential from 32 bytes of
`/dev/urandom` via `systemd-creds encrypt --with-key=tpm2 --name=atlas-keep-master-key`
without writing a plaintext key file, installs the owner/agent env file mode
`0600`, restarts the unit, and waits for the socket. It never edits TPM udev
rules, device ownership/permissions, disk-encryption, or boot settings.

`open_vault_with_failover` tries the systemd-delivered master key first and
verifies it through the persisted key-check envelope. It falls back to the
passphrase recovery envelope only for a missing credential directory/file,
wrong key, malformed length, or unreadable-not-found path; unsafe directory or
file metadata and permission/path I/O errors fail closed without asking for a
passphrase. `TerminalPrompt` uses `rpassword` no-echo input, converts bytes
into `Zeroizing<Vec<u8>>`, and zeroizes the temporary string immediately.

`run_daemon` wires the idle timer (`Timer` every second), SIGUSR1 -> `Suspend`,
SIGUSR2 -> `ScreenLock`, SIGHUP -> `Resume`, and SIGINT/SIGTERM -> `Stop`;
resume/activity never unlocks a locked vault. The binary calls
`harden_before_start()` before reading any credential or opening the vault.
The real spawned-daemon test observes `/proc/<pid>/limits` `Max core file
size` soft/hard `0` and `/proc/<pid>/status` `VmLck > 0`, plus signal-driven
lock reasons, idle lock, persisted reopen, recovery prompt failover, and
cross-UID rejection.

Verification: `cargo test -p atlas-keep` passed 33 tests; full workspace
`cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, and
`cargo test` passed `passed=244 failed=0`; staged installer output had mode
`0700` state dir, `0600` env file, `0644` unit, and `0755` daemon;
`systemd-analyze verify --root=<staged-root>` exited `0`; `bash -n
scripts/install-keep-system.sh` passed. Live root TPM provisioning and service
start remain unexecuted on the host and must be proven separately before
marking KEEP-02 complete.


## D053 — Keep typed model API, durable one-use operations, exact approvals, and value-free audit

The model-facing Keep request surface is an internally typed closed enum
(`Status`, `ListRefs`, `OperationStatus`) with a manual deserializer that
rejects unknown operations and unexpected fields. There is no `get_secret`,
reveal, unlock, or generic eval route. The socket remains mode `0666` inside a
non-writable UID-owned runtime directory and every connection is checked by
`SO_PEERCRED` against the configured agent UID.

`SecretVault` keeps encrypted per-item values plus an encrypted catalog of
metadata-only `SecretRef`s (id, kind, label, optional origin, card last4,
created/rotated timestamps; no username or value). `list_refs` returns only
those references. `KnownSecrets` scans and masks plain, base64, URL-safe
base64, hex, percent-encoded, and separator-split forms.

`OperationStore` persists `operations/ops` and `operations/approvals` as
atomic 0600 JSON files under 0700 directories using no-follow opens and
rejects symlinks, malformed records, and unexpected entries. Reopening
converts every `running` record to terminal `uncertain` once and reports it
for unnamed audit so a crash can never make an operation retryable. Legal
states are `running -> submitted | not_entered | uncertain` and
`submitted -> uncertain`; no terminal state transitions again.

Approvals bind exact `{action, task, origin, item}`. Requesting an approval
creates a pending record; the local owner can issue a fresh six-digit code
(rejection-sampled uniformly, stored only as SHA-256 hex, never logged or
returned to the model). Reissuing invalidates the prior code. Decision
requires the exact binding and current code; decisions are final. Beginning
an operation consumes the approval before durably claiming the operation id,
and a duplicate operation id is rejected before consumption. `Origin` parses
only scheme/host/port and exact-matches them, with the sole equivalence of
root and `www.` on a known public-suffix list; credentials, queries,
fragments, non-root origin paths, lookalike hosts, subdomains, and mixed
schemes/ports never match.

`SensitiveControl::classify_click` classifies DOM facts (tag, input type,
text, name) as pay/send/delete/change-password/email-or-2FA. Every secret
action and every sensitive control requires fresh approval at every autonomy
level; autonomy never lowers the floor and model caution can only add
approval to ordinary actions.

`AuditLog` appends value-free JSONL (`reference_id`, action, task, item,
optional origin, route, outcome, timestamp) using `O_APPEND|O_NOFOLLOW` on a
0600 fsync'd file. Audit records are checked against known secrets in plain
and encoded forms before append; workflow operations validate metadata before
persisting an approval or operation, so a marker-bearing request is rejected
before secret-adjacent state is written. Denied/blocked attempts record only
stored binding metadata and fixed outcomes, never attacker-supplied text.

Verification: `cargo test -p atlas-keep --test typed_actions` 7 passed; full
workspace `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`,
`cargo test` -> `passed=251 failed=0`.


## D054 — Keep-owned isolated browser and capability-limited model API

Keep runs its own headless Google Chrome under its own account and controls
it exclusively through `--remote-debugging-pipe` on inherited file
descriptors; no DevTools TCP listener exists. The browser process starts with
a cleared environment, a random UID-owned 0700 profile directory, and flags
disabling extensions, sync, background networking, crash reporters, and
autofill service traffic. The model-facing surface is `ModelBrowser`, which
exposes only navigation, masked visible text, click inspection/click, and
non-secret typing; it has no method for script evaluation, DevTools,
cookies, storage, screenshots, clipboard, or secret values.

Navigation accepts only http/https without credentials, with loopback/private
destination rejection unless the test-only policy enables it, and verifies
that the final top-level origin still matches the requested origin so
cross-origin redirects fail closed. Page observation after a cross-origin
failure stays unreadable.

Private entry is a single Keep-owned step: approve the exact origin, verify no
closed shadow root exists anywhere, preflight every requested selector across
all frames and open shadow roots, require exactly one match on the approved
origin with a compatible field kind/state, and reject ambiguity, wrong-kind,
hidden, disabled, read-only, or inert fields. Page script execution is then
disabled, all sensitive/secret-kind values are registered in `KnownSecrets`,
and each character is inserted after focus/document/fingerprint verification
with post-insert focus verification. Any failure, stop-switch cancellation, or
success marks the page unreadable and blocks all model observations/actions;
failed or cancelled entry additionally requires reload before another try.
Scripts stay disabled until the next navigation/reload, preventing page
listeners from exfiltrating typed values to cookies or web storage.

Verification: `cargo test -p atlas-keep --test browser` 11 passed; full
workspace `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`,
`cargo test` -> `passed=262 failed=0`.

## D055 — Keep non-disclosure layer: one conservative classifier in front of every model-facing surface

Every model-facing boundary in `atlas-keep` now routes through one module
(`non_disclosure`) with a deliberately conservative classifier:

- Classification order: reset/magic/verification links (URL shapes and
  phrases), card-number shapes (13-19 digits ignoring spaces/hyphens), CVV
  and card-security-code contexts, code phrases (a 3-8 digit run makes it
  `EmailOrSmsCode`, otherwise `Uncertain`), then uncertain
  verification/token/2FA/login mentions. A bare standalone 4-8 digit token is
  also `Uncertain`: banks send SMS containing only the code, and the spec says
  to hide the message if unsure.
- `KnownSecrets` (second layer after suppressing observations) scans plain,
  standard and URL-safe base64 (padded and unpadded), hex lower/upper,
  percent-encoded upper/lower, and separator-split forms (spaces, hyphens,
  underscores, dots, colons, slashes, backslashes, pipes, commas, semicolons,
  tildes, plus, star).
- Model requests: hidden messages are dropped, never masked or sent.
  `SanitizedModelRequest`'s only serializable form is visible messages plus a
  `hidden_count`; hidden text and reasons stay local and zeroize on drop;
  `Debug` prints counts only.
- Model outputs and speech fail closed with fixed payload-free error strings
  rather than returning masked text, because a missed mask would disclose.
- Logs and diagnostics replace the whole line with `[REDACTED]`; `scrub_output`
  suppresses the entire tool output on any hit (masking could let a caller
  reconstruct a split echo) and now also rejects code-shaped output.
- Errors: `PromptError` carries no caller text (fixed
  `secret prompt is unavailable`); `SecretEntryError`, `NonDisclosureError`,
  and `BrowserError` variants are fixed strings or numeric codes only.
- Entry: `SecretItem::new` is `pub(crate)`, so plaintext items can only be
  created through the masked owner prompt (`capture_secret_item` /
  `prompt_secret_value`) or by decrypting a stored vault record.
- Browser: the CDP client enforces a closed method allowlist
  (`cdp_method_allowed`, checked in `call_inner` before any send) with no
  screenshot, PDF, cookie, storage, network, download or input-event-dispatch
  method, and denies `clipboard-read`/`clipboard-write` permissions at launch.

Deliberate over-blocking: any bare 4-8 digit standalone number in a
model-facing surface is treated as a possible code (a year like `2026` is
collateral). "Hide if unsure" wins over convenience; loosening requires an
explicit user decision.

Memory: no memory store exists yet (Phase 5), so nothing can persist a code
today. These sanitizers are the mandatory boundary for future memory ingestion
(P5-02), and Keep's own persistence (vault ciphertext, ops, value-free audit)
is proven marker-free by the vault-file scan tests.

Verification: `cargo test -p atlas-keep --test non_disclosure` 7 passed;
`cargo test -p atlas-keep --test browser` 13 passed (real headless Chrome,
including clipboard denial and the CDP allowlist); full workspace
`cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`,
`cargo test` -> `passed=271 failed=0`.

## D056 — Keep payments: one-use approved flow, single-currency limits, prompt-only CVV, persistent stop switch

Payments compose the existing typed one-use workflow rather than adding a
parallel path. `prepare_payment` produces the exact `{payment, origin, card}`
binding and the owner display; the owner issues a fresh six-digit code;
`begin_operation` claims the one-use id; nothing is entered before that.

- The "real domain" in the approval display is the browser's verified final
  `Origin` (exact scheme/host/port through the KEEP-03 matcher), never a
  merchant- or model-supplied string. The display is owner-facing and carries
  merchant, domain, amount and card label plus last four digits — never the
  card number or CVV.
- Limits are single-currency (`PaymentLimits { currency, per_payment, monthly }`,
  monthly at least per-payment, both bounded); payments in any other currency
  are refused so limits cannot be bypassed by switching currencies, and every
  payment fails closed until the owner sets limits.
- Monthly enforcement counts a payment at `reserve_payment` time — after the
  one-use operation is claimed, before any browser or secret access. A begun
  payment that ends `not_entered` still consumes cap, so same-month retries
  cannot slip past the monthly limit (conservative by design). Month windows
  are calendar months computed from Unix seconds without a time crate.
- CVV: `prompt_cvv` reads only from the owner's masked prompt, validates 3-4
  ASCII digits into a zeroizing buffer, and has no storage path — no payment
  struct, store file or socket route carries a CVV. Callers must register it
  in `KnownSecrets` during page entry so page echoes are blocked, then drop it.
- Stop switch: `stop_payments` persists a stopped flag; every
  `prepare_payment` fails closed while stopped; only the owner-side
  `resume_payments` clears it. The closed `KeepRequest` enum means no model
  route can pay, set limits, stop or resume payments; forged routes fail
  deserialization.
- Payment policy and history files mirror the OperationStore discipline:
  0700 directory, UID-owned 0600 files, atomic policy writes,
  `O_APPEND|O_NOFOLLOW` history with fsync, and symlink/corruption/tamper
  fail closed.
- Amounts are minor units written with two-digit tail groups (`50_00` is
  50.00); the digit-grouping clippy lint is explicitly allowed in the payment
  module because that grouping is the decimal point.

Verification: `cargo test -p atlas-keep --test payments` 7 passed; full
workspace `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`,
`cargo test` -> `passed=278 failed=0`.

### KEEP-07 adversarial marker proof and browser cache

The KEEP-07 test uses unique per-run markers and sweeps every persisted file,
temp directory, model-facing string and shell/proc output. The first run inside
the throwaway container caught Chrome writing the echoed login marker into
`Default/Cache/Cache_Data` from its on-disk HTTP cache. Fixed at the source:

- Chrome pages now live in a fresh off-the-record CDP browser context created
  with `Target.createBrowserContext { disposeOnDetach: true }` and a target
  created in that context; `--incognito` is also passed.
- The closed CDP allowlist now includes `Network.enable`,
  `Network.setCacheDisabled` and `Network.clearBrowserCache` (still no cookie,
  storage, screenshot, fetch interception, or input-synthesis methods), and
  the client disables and clears the cache at launch.
- Pre-existing CDP sessions no longer reuse a default-profile page target.
  Browser profiles remain UID-owned 0700 directories removed on drop.
- The test scans all long markers in every file and output; the four-digit CVV
  is checked as a standalone numeric token only in UTF-8 text so random
  binary ciphertext/cache digits cannot masquerade as the secret.

`scripts/run-keep07-proof.sh` builds the binaries and runs the adversarial test
inside a disposable bubblewrap container with `/` read-only, a private writable
scratch bind at `/tmp`, a cleared environment, and no host `tmp`/home access;
after the test it sweeps the container's writable paths for every printed
marker. Evidence is recorded in `docs/PROGRESS.md` (throwaway container, not a
full VM).


## D057 — KEEP-02 live TPM install and systemd ACL credential layout

Live root provisioning was executed by the owner on the host with
`sudo scripts/install-keep-system.sh titan`. systemd decrypted the TPM2-sealed
credential and started `atlas-keepd` as the dedicated `atlas-keep` user with
`--owner titan --allowed-agent-uid 1000 --initialize`; the service stayed
`active (running)`, the socket `/run/atlas-keep/agent.sock` existed as
`atlas-keep:atlas-keep`, and a peer-authenticated `{"operation":"status"}`
request returned `ok:true` with `key_id:master-v1`, `locked:false`, and protocol
version 1.

The first live attempt failed with `systemd credential directory is not a
private real directory`. systemd 262 creates the service credential directory
root-owned mode `0550` and the credential file root-owned mode `0440`, using an
ACL entry (visible in the group mask bits) to grant the unit user access;
`MasterKey::load_systemd_credential` had required `mode & 0o077 == 0` and
rejected that layout. The check now rejects group-write and all other-user bits
for the directory (`mode & 0o027 != 0`) while still requiring root or unit-UID
ownership and a real directory, and continues to reject group-write files. The
regression test `systemd_acl_masked_credential_layout_is_accepted` accepts a
`0550` directory with a `0440` file and rejects `0551`. This keeps fail-closed
behavior for world-accessible or group-writable paths without breaking
systemd's documented credential delivery.

After the fix and release rebuild the install succeeded. Full workspace checks
passed after the fix: `cargo fmt --check`, `cargo clippy --all-targets -- -D
warnings`, `cargo test` -> `passed=280 failed=0`. The owner then ran the undo
block supplied with the install instructions; the unit, binary, config, state,
and runtime dirs were removed, so the live service is intentionally not left
running.

## D058 — Phase 5 memory and personality

- Conversation: one continuous `messages` table with no session partition or
  session id; restart ordering is preserved by persistent row ids.
- Facts are conservative: a candidate stores only when its quote is normalized
  whitespace/case-insensitively present in the source user message and contains
  at least one word with four or more alphanumeric characters. This makes
  `"Say OK."`/`"OK"` and model-invented facts fail closed while allowing normal
  self-statements. Duplicate key/value facts are not reinserted.
- Corrections store the assistant original, the owner correction, a user-text
  quote, derived trigger terms, and source message id (migration 0003).
  `prepare_turn_prompt` injects personality, relevant facts, and corrections
  relevant to the current user message. Restart does not bypass injection.
- Legacy import is read-only on the old Atlas SQLite file and only imports
  facts/corrections backed by a quote in an old user message; unbacked rows are
  skipped and reimport is idempotent for messages and duplicate values.
- Personality lives in the editable owner-only 0600 text file
  `config/atlas/personality.md`, created with a default on first use and never
  overwritten after owner edits. Tone detection is intentionally small and
  conservative: explicit rushed phrasing adds guidance for very short replies
  (one or two short sentences); normal wording does not.
- Agent wiring: `Agent::run_with_system_prompt` places an assembled system
  prompt before the user message while keeping `run_with_context`'s existing
  caller-instruction preservation. The daemon does not yet assemble live turns
  from the database; Phase 5 proof verifies the memory API and the agent request
  path separately together.

Verification: full workspace `cargo fmt --check`, `cargo clippy --all-targets
-- -D warnings`, and `cargo test` -> `passed=291 failed=0`. Phase 5 tests live in
`crates/atlas-memory/tests/memory_phase5.rs`,
`crates/atlas-agent/tests/memory_prompt.rs`, and
`crates/atlas-cli/tests/memory.rs`.

## D059 — Live daemon uses memory, agent, tools, and Keep filtering

- The daemon is the only SQLite owner. `atlas ask` and `atlas memory ...`
  use versioned protocol `Ask`/`Memory` requests; the CLI no longer opens the
  database directly while the daemon runs.
- A live turn builds the memory system prompt (personality + relevant facts +
  relevant corrections), appends the continuous stored history, filters the
  incoming message and outgoing answer through KEEP-05, runs the `atlas-agent`
  tool loop through the configured provider with retries, then extracts
  quote-validated facts and standing corrections and stores them under a fresh
  DB lock. Database guards are never held across awaits; extraction uses
  DB-free `extract_candidates` methods first.
- The daemon chooses a usable tool workspace from its launch directory. Because
  a systemd user service may start in the home directory (or `/`), which the
  sandbox intentionally rejects, it falls back to a private mode-0700 directory
  under the Atlas data root instead of failing every live turn.
- Earlier-phase modules that are tested but not yet consulted by the runtime
  execution path were unticked in `docs/PLAN.md` and listed in
  `docs/PROGRESS.md`; they are not claimed as wired. KEEP-07 now prints one
  `keep07-attack` line per attack with outcome and marker-search count
  (16 attack lines, zero marker hits), plus the aggregate surface/file sweep.

## D060 — Guard wiring, catalog/fallback, P4-05 checks, and Keep recovery command

- Every production tool call now goes through `ToolExecutor::execute(request,
  &mut ToolGuard)`; `execute_raw` is private and the architectural test
  `crates/atlas-tools/tests/architectural_guard.rs` checks there is no second
  production call site. The daemon creates one shared guard and serializes ask
  turns so a per-turn scoped approval cannot leak into another turn.
- Guard order is hard floor, taint, autonomy, then outside-content wrapping and
  audit. Hard-floor actions are mapped from write/edit safety paths,
  `apply_self_update`, `run_as_root` wipe/rm actions, and
  `launch_external_agent` (treated as a containment bypass). Read, search, and
  shell output is wrapped as untrusted `atlas_outside_content` with
  `instructions_from_content: never_follow` and taints the task. Taint is
  monotonic for the shared daemon guard; a tainted task needs owner approval
  for outside changes even under unattended autonomy.
- `atlas ask --task-scope` carries an owner-approved category list for one ask
  turn; the daemon validates categories with `TaskScope` and clears the scope
  immediately after the turn. The protocol field is optional and rejected on
  non-ask methods.
- The daemon builds a `FallbackProvider` chain when
  `[provider.fallback]` is configured and uses the models.dev catalog client
  (optional `ATLAS_MODELS_DEV_URL`) to set `AgentConfig.max_context_tokens`
  when the configured model has a catalog context window.
- Automatic P4-05 state checks run before a final answer for every successful
  write/edit. Failed checks are reported as `State check failed:`. This wording
  avoids a Keep non-disclosure false positive on the word "verification" while
  still stating the failure plainly. The dangerous-approval prompt uses the
  same plain wording for an unavailable voice check and keeps the safe-word +
  verified-voice and typed-password routes.
- `atlas-keepd recovery setup|verify` is the owner command for recovery
  passphrases. It reads the systemd-delivered master key from `--credential-dir`
  (or the inherited credential directory), uses `TerminalPrompt` (masked local
  prompt) before optional `--drop-to USER`, stores the recovery envelope, and
  verifies the recovered key against the vault key check. On the installed
  service the owner runs it as root with `--credential-dir
  /run/credentials/atlas-keep.service --drop-to atlas-keep` so vault files stay
  owned by `atlas-keep`. The undo block stops/removes the unit, binary, config,
  and runtime dir but keeps `/var/lib/atlas-keep` vault data by default.
- Recovery commands resolve the vault store root with
  `KeepPaths::vault_root()` (`<state-dir>/vault`) before calling `VaultStore`;
  they previously passed `<state-dir>` itself, which failed the vault-root
  entry check even though the state directory was a valid 0700 directory.
  `StoreError::UnsafeDirectory` keeps the same strict checks but now reports the
  checked path and the failed condition. The new active-service recovery CLI
  test runs `serve` first, then `recovery setup` and `recovery verify` with the
  install-command flags.

## D061 — Keep VM proof, user guide, and long Chrome profile paths

- The KEEP-07 VM proof uses a fresh disposable Fedora 45 cloud VM with OVMF
  and a swtpm vTPM, user-mode networking, SSH port forwarding, and no host
  root. `scripts/keep07-vm-guest.sh` refuses to run without the VM sentinel
  `/etc/keep07-vm-sentinel`. The VM disk uses `cache=directsync`, so a forced
  cleanup cannot lose recent qcow2 metadata; the proof still exercises a real
  guest reboot and checks a new boot id, the TPM credential, recovery verify,
  failover without the TPM credential, and a service restart.
- Chrome headless on Linux creates a process-singleton Unix socket under
  `--user-data-dir`. When the profile path is deep, the socket path exceeds
  the Unix limit and Chrome exits with `Socket path too long` before CDP
  opens. `ProfileDir` keeps the real profile directory 0700 in the requested
  parent; only when the path is too long for Chrome's socket does it add a
  random `/tmp/atlas-keep-<hex>` symlink, pass that short path to Chrome, and
  remove the symlink on drop. The profile permission and ownership checks are
  unchanged. `long_profile_parent_launches_with_short_alias` covers a deep
  parent path.
- The VM marker sweep reads markers from stdin, never from argv. Passing
  markers to `sudo` made sudo record them in audit/journal logs, so the sweep
  found its own arguments. Long markers are searched as plain, base64 and hex
  forms; the four-digit CVV is searched only as a standalone UTF-8 token.
- `docs/KEEP.md` is the user guide for what Keep protects and cannot protect,
  the installed layout, encrypted backup, same-TPM restore, no-TPM recovery
  through the masked prompt, and recovery limits (including that a new
  TPM-sealed credential is not written automatically after recovery). The
  guide links the documented commands to the installed paths and does not
  claim protections that the VM proof or tests did not exercise.
- VM proof evidence is recorded in `docs/PROGRESS.md`: exit 0,
  `KEEP07_VM_PROOF_PASS`, 16 attacks and 9 markers with 0 marker hits, file
  sweeps with 0 hits after attack, reboot and failover, and the host bubblewrap
  KEEP-07 proof still passes.

## D062 — Phase 6 voice: wake model, turn detection, local STT, and speaker check

- Wake word: no zero-shot keyword model is used. `atlas-voice` uses an
  openWakeWord-style method: 16-bin log-mel frames over 16 kHz mono audio, a
  64-frame sliding context (~665 ms), and a small 16-hidden-unit MLP trained by
  `train_wake`. The phrase and threshold are stored in the model JSON and can
  be overridden by `WakeDetector::new`. The trained model is
  `crates/atlas-voice/models/hey-atlas.wake.json` with phrase "Hey Atlas" and
  threshold 0.85, chosen after threshold evaluation showed 0.80 accepted
  ordinary speech ("Hello, can I ask you something?") while 0.85 still woke all
  four held-out positives and rejected all held-out negatives. The detector
  needs two hits above threshold and has a 1.2 s cooldown.
- Fixtures and training: `scripts/generate-voice-fixtures.sh` regenerates 54
  WAVs with espeak-ng and ffmpeg (16 kHz mono PCM16). Held-out positives and
  negatives are generated with different voices/rates/pitches from training.
  This is a measurable fixture proof, not a field trial; the proof reports the
  small negative-set duration with its false-wakes-per-hour figure. Real
  voice and room audio still need owner confirmation and retraining on the
  owner's recordings.
- Turn detection: a pretrained Smart Turn model and its weights/runtime are
  not available in this offline workspace, so `SmartTurn` implements the same
  interface and behavior with a local, deterministic detector: ~700 ms base
  silence, a 1.5 s thinking-pause allowance when the transcript ends with
  continuation words, and a 30 s maximum turn. This is documented as a
  Smart-Turn-style evaluation, not a claim to run Meta's model. The constants
  were checked against the specified starting values.
- Local STT: the local engine is a closed-vocabulary DTW matcher over log-mel
  templates. It recognizes enrolled command templates and rejects unrelated
  noise, but it cannot transcribe arbitrary speech. Open-vocabulary STT uses
  the cloud OpenAI-compatible adapter (`CloudStt`). `CloudTts` is the matching
  cloud speech engine; `EspeakTts` is the local engine. This limitation is
  intentional for an offline proof and must be resolved before field use of
  free-form local voice commands.
- Speaker check: the profile uses a WeSpeaker ResNet34 embedding centroid with
  optional positive/negative corrections. Onboarding and live verification use
  a Silero VAD + overall RMS/peak/duration gate so silence and room noise cannot
  enrol or verify. The live onboarding threshold is 0.35. Measured with the
  bundled fixtures and live loopback: owner command scores were 0.8465
  (`what time is it`), 0.8419 (`turn on the lights`), 0.6806 (`Atlas, stop`),
  0.5311 (`Hey Atlas`), 0.5288 (`hello`); live owner verify scores were 0.451
  and 0.766; Kokoro synthetic non-owner was 0.1892, room noise 0.1854, and a
  cough 0.2308. The interactive live proof measures your owner verify score and
  the Kokoro synthetic non-owner score against the enrolled profile and fails
  if 0.35 is not between them. The threshold is low because live echo-cancelled
  loopback owner audio can drop near 0.45; espeak en-gb synthetic fixtures
  still overlap the owner range (0.63-0.78), so real non-owner human audio
  remains a field-test check.
- Pipeline details: a 600 ms post-wake guard ignores the wake phrase's audio
  tail before listening starts. Barge-in checks only the last 500 ms of speech
  and re-checks every 300 ms while speech continues, so background talk and a
  cough are rejected without blocking a later owner "Atlas, stop". Ducking is
  active during Listening and Speaking; Thinking and Speaking can occur in the
  same block when the agent has an immediate first sentence, so the recorded
  transitions are `[true, false]` for a normal turn.
