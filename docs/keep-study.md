# Nod study for Keep

## Scope and source snapshot

Studied the public `n8n-io/nod` repository at commit
`06ac45b156f514ab4f60ff5d8f19924de22c90ce` (tree API, `main`, accessed
2026-12-25). Nod is Apache-2.0; preserve its license and notices if any code is
ever copied. This is a mechanism and threat study, not a claim that Nod's
browser path or vault is safe enough for Atlas as-is.

Read the trust pages `trust/vault`, `trust/security-model`, `trust/payments`,
`trust/outcomes`, and `trust/untrusted-content`; source modules
`src/server/{vault-crypto,vault-use,vault-access,vault,trust,approvals,authenticator,network}.ts`
and `src/providers/agent-browser/{devtools,index,credentials,network}.ts`; and
tests `tests/{vault,browser-sign-in,browser,approvals}.test.ts`. The test files
are broad integration suites covering vault UI/API, browser sign-in,
redaction/network/browser behavior, and approval policy; individual test names
should be used as pointers when re-reading the upstream suite, not as a
replacement for Keep's own adversarial tests.

The four specifically requested files were fetched directly at the pinned
commit: browser `index.ts` (2,895 lines), server `vault.ts`, `trust.ts`, and
`network.ts`. Their relevant mechanisms and gaps are distinguished in the
table below. These are large modules: re-read the exact function before
implementing its corresponding Keep integration. Nod's password/card reveal
routes are particularly important as a non-adaptation: Keep must never make
such a route model-reachable.

## Mechanisms, threats, and Keep adaptations

| Nod mechanism observed | Threat addressed | Gap or boundary | Keep adaptation |
|---|---|---|---|
| `vault-crypto.ts` provides authenticated encryption for vault values; `vault.ts` owns vault records and `vault-access.ts` mediates access. | At-rest disclosure and accidental use outside the vault API. | Nod's server process is the trust boundary and can hold key/plaintext; its storage/key model is not the isolated hardware-backed boundary requested for Keep. | Separate daemon under a dedicated Linux user. Envelope encryption with per-item data keys, versioned headers and key IDs; TPM2-sealed or Argon2id/passphrase-unlocked wrapping key. Verify an existing record before any write, and fail closed on wrong keys. |
| `vault-use.ts` separates a use/claim from raw vault storage and records use outcomes. `vault.ts` checks the running turn, item owner/origin, last use and prior automatic-use records before calling the browser injector. | Duplicate or ambiguous execution, especially after interrupted use; stale or cross-task item use. | A normal service-level state machine cannot prove whether a remote site received a request when the process crashes. Nod also has explicit owner reveal routes that return password/card-number values to the owner-facing application. | Persist operation IDs and one-use states (`running`, `submitted`, `uncertain`, `not_entered`) before browser interaction. Convert recovered `running` to `uncertain`; never retry a possibly submitted login/payment automatically. Keep has no model-visible reveal route, even if the human can use a masked private prompt. |
| `trust.ts` builds a review request from recent owner words, standing rules, task and schedule context, then accepts a structured trust basis. It rechecks action arguments and current rule permissions after the model review; scheduled/event actions fail closed when the review cannot decide. | Prompt injection, stale approvals, and actions not covered by user words/rules. | The trust verdict is still produced by a model. It cannot be the authority for Keep sensitive actions and cannot guarantee the model's interpretation is correct. | Code-enforced rules decide secret entry and sensitive controls. Bind approval to exact origin, item, action and task; payments and sensitive controls always require fresh human approval, regardless of autonomy. A model may only add caution. |
| `authenticator.ts` derives time-based OTP values from a parsed key, HMAC, time-step counter, truncation and configured digit count. | Correct generation of time-based one-time codes. | A correctly generated code is still a secret; returning it through a model-facing result leaks it. | Keep computes and enters OTP only within a private operation. No code value in tool results, requests, logs, audit, clipboard, screenshots, memory, errors or speech. |
| `server/network.ts` validates the service port, bind host, canonical public origin, HTTPS requirement for non-loopback exposure, and minimum bearer-token shape for non-local access. | Accidental exposure of the local service over an unsafe bind or URL. | Configuration validation does not itself authenticate Unix-socket peers or defend browser requests from SSRF/redirect tricks. | Keep uses a private Unix socket with peer-credential authentication and file permissions. Keep's browser network proxy separately validates/pins destinations and rechecks redirects. |
| `agent-browser/network.ts` resolves and classifies addresses, including IPv4/IPv6 and NAT64 cases, and the browser proxy mediates browser network access. | SSRF to loopback, link-local, private, or otherwise non-public destinations and DNS tricks. | Address classification alone is not sufficient if a later connection re-resolves or redirects; browser and proxy must use the same checked destination. | Resolve and pin the actual connection address, revalidate redirects and every request, reject mixed unsafe resolution, and bind approvals to the final exact origin. Test IPv4, IPv6, NAT64, DNS rebinding and redirects in a disposable VM. |
| `agent-browser/index.ts` serializes each browser session through a per-session queue, tracks private-entry state and secret values, blocks observations while injecting, masks screenshots where known values are present, redacts text and URLs, and tracks session/browser lifecycle. It also disables WebAuthn/passkey APIs in an init script and limits saved state/diagnostics. | Concurrent control during credential entry, known-value echoes, stale browser sessions and accidental browser-side passkey prompts. | Redaction is defense in depth and exact/known-value based; this module runs in the process that controls the browser and stores plaintext in memory. A page can still transform a value or use another output channel. | Keep's isolated service is the only process with plaintext/browser control. Expose no page text or screenshot while any secret is present, instead of relying on redaction. Lock every model/browser observation route for the whole private-entry transaction; disable process core dumps and minimize secret lifetime. |
| `agent-browser/credentials.ts` selects username/password/OTP values and maps OTP characters to distinct element selectors; `devtools.ts` inspects focused controls, frames, shadow roots and page state. `index.ts` uses these during a serialized private-entry flow and checks document identity and field origin. | Entering credentials into the wrong field or missing nested controls. | DevTools is powerful and gives the owning process visibility/control; selector/focus validation does not by itself isolate the model from screenshots, script execution, or later document changes. | Browser belongs to Keep's user, communicates through a debugging pipe (no listening port), and is outside the sandbox. Model API has no scripts, devtools, cookies, storage, secret values or secret-bearing screenshots. Preflight all fields, then enter in one non-interruptible private step; check every frame and shadow root and continuously bind focus/document identity. Stop on navigation, frame, shadow-root, focus or document changes. |
| `server/network.ts` validates port, host address syntax, public URL shape, HTTPS for non-loopback and a sufficiently long bearer token when exposed beyond localhost. `agent-browser/network.ts` has separate browser-proxy destination checks for public IPs, including IPv6/NAT64 handling. | Accidental service exposure and browser-side SSRF to non-public destinations. | Server origin validation and destination address screening are separate layers; origin config checks alone do not prevent redirects or DNS rebinding. | Keep's IPC is a private Unix socket authenticated with peer credentials. Browser navigation and request destinations require strict origin validation, pinned/checked resolution, and revalidation at redirects and each connection. Test DNS rebinding and address-family edge cases. |
| Browser code watches navigation and browser lifecycle and has error/redaction utilities. | Stale page state and obvious secret echoes in visible output. | Exact-value masking does not catch transformations, encoding, splitting, screenshots or exfiltration through other channels. | After entry, keep page scripts off until navigation; reload before entry if model-controlled page script ran. Add encoded/split-marker scans as defense in depth, never as the primary boundary. After failed entry keep the page unreadable. |
| Approval and vault tests exercise storage, access, browser sign-in and policy paths; `browser.test.ts` and `browser-sign-in.test.ts` cover a large real-browser surface. | Regression in encryption/access policy and browser interaction. | Passing upstream tests does not establish Keep's stronger non-disclosure invariant, dedicated-user separation, recovery/TPM behavior, or crash ambiguity policy. | Write independent Rust tests and a throwaway-VM proof. Put unique canaries in every secret and scan every model request, persistence/output/log/audit/memory/temp/crash surface. Include forged IPC, wrong keys, redirects, hostile frames and shadow DOM, script/cookie/screenshot/clipboard/shell/socket attempts, echo/encoding/splitting, stop and crash-at-submit. Any marker hit fails. |

## Keep security contract

1. The model never receives secret values, even when fully hijacked. References
   such as an item label or card suffix are the maximum disclosure.
2. There is no `get_secret` API. Typed operations only: list references, fill
   login/OTP/card, sign SSH, run a secret with a fixed allowlisted program and
   scrubbed output, and open a session.
3. Keep's daemon owns decrypted values and browser control; the agent process
   does not hold vault keys or plaintext. The model-facing browser surface can
   navigate, read allowed visible text, click and type non-secret text only.
4. Every sensitive operation has a durable one-use operation ID and exact
   origin/item/action/task approval. Payment approval displays merchant, real
   domain, amount and card, asks for CVV each time without storing it, enforces
   limits, and has a stop switch.
5. Add secrets only in Keep's masked prompt. Voice/chat cannot add secrets,
   unlock Keep, or approve dangerous actions. Email/SMS codes and reset links
   are secrets; hide the message if classification is uncertain.
6. Audit references, action, origin, approval route and outcome only—never
   values. Lock on idle, suspend and screen lock; disable core dumps and use
   maintained zeroization/locked-memory crates where supported. Recovery backup
   is encrypted and requires a recovery phrase.
7. Keep cannot protect against a compromised host root, keylogger, malicious
   destination after it receives a secret, or misuse within an approved
   session. These limits must be stated in user-facing docs.

## Build order

Complete KEEP-01 study (this document), then implement KEEP-02 vault/key
lifecycle and KEEP-03 typed authenticated daemon boundary before any browser
login/payment feature. KEEP-04 browser entry and KEEP-05 non-disclosure
protections follow that boundary; KEEP-06 payments remain gated on all prior
Keep work. KEEP-07 is the release-blocking adversarial VM proof. No browser
login or payment feature should begin before Keep is built and its proof passes.
