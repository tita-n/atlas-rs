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

## Mechanisms, threats, and Keep adaptations

| Nod mechanism observed | Threat addressed | Gap or boundary | Keep adaptation |
|---|---|---|---|
| `vault-crypto.ts` provides authenticated encryption for vault values; `vault.ts` owns vault records and `vault-access.ts` mediates access. | At-rest disclosure and accidental use outside the vault API. | Nod's server process is the trust boundary and can hold key/plaintext; its storage/key model is not the isolated hardware-backed boundary requested for Keep. | Separate daemon under a dedicated Linux user. Envelope encryption with per-item data keys, versioned headers and key IDs; TPM2-sealed or Argon2id/passphrase-unlocked wrapping key. Verify an existing record before any write, and fail closed on wrong keys. |
| `vault-use.ts` separates a use/claim from raw vault storage and records use outcomes. | Duplicate or ambiguous execution, especially after interrupted use. | A normal service-level state machine cannot prove whether a remote site received a request when the process crashes. | Persist operation IDs and one-use states (`running`, `submitted`, `uncertain`, `not_entered`) before browser interaction. Convert recovered `running` to `uncertain`; never retry a possibly submitted login/payment automatically. |
| `trust.ts` and `approvals.ts` classify trust and request approvals; Nod documents user approval and untrusted-content boundaries. | Prompt injection and actions outside an approved task. | A model-based checker can be manipulated or mistaken; user approval semantics must not rely on model judgment. | Code-enforced rules decide sensitive actions. Bind approval to exact origin, item, action and task; payments and sensitive controls always require fresh human approval, regardless of autonomy. A model may only add caution. |
| `authenticator.ts` derives time-based OTP values from a parsed key, HMAC, time-step counter, truncation and configured digit count. | Correct generation of time-based one-time codes. | A correctly generated code is still a secret; returning it through a model-facing result leaks it. | Keep computes and enters OTP only within a private operation. No code value in tool results, requests, logs, audit, clipboard, screenshots, memory, errors or speech. |
| `server/network.ts` validates the bind/public URL and constrains non-local public origins to HTTPS. | Accidental exposure of the local service over an unsafe bind or URL. | Origin URL validation is distinct from safe outbound navigation and DNS/IP rebinding defense. | Keep's IPC is a private Unix socket authenticated with peer credentials. Browser navigation and request destinations require strict origin validation and network controls, independently of socket authentication. |
| `agent-browser/network.ts` resolves and classifies addresses, including IPv4/IPv6 and NAT64 cases, and the browser proxy mediates browser network access. | SSRF to loopback, link-local, private, or otherwise non-public destinations and DNS tricks. | Address classification alone is not sufficient if a later connection re-resolves or redirects; browser and proxy must use the same checked destination. | Resolve and pin the actual connection address, revalidate redirects and every request, reject mixed unsafe resolution, and bind approvals to the final exact origin. Test IPv4, IPv6, NAT64, DNS rebinding and redirects in a disposable VM. |
| `agent-browser/credentials.ts` selects username/password/OTP values and maps OTP characters to distinct element selectors; `devtools.ts` inspects focused controls, frames, shadow roots and page state. | Entering credentials into the wrong field or missing nested controls. | DevTools is powerful and gives the owning process visibility/control; selector/focus validation does not by itself isolate the model from screenshots, script execution, or later document changes. | Browser belongs to Keep's user, communicates through a debugging pipe (no listening port), and is outside the sandbox. Model API has no scripts, devtools, cookies, storage, secret values or secret-bearing screenshots. Preflight all fields, then enter in one non-interruptible private step; check every frame and shadow root and continuously bind focus/document identity. Stop on navigation, frame, shadow-root, focus or document changes. |
| Browser code watches navigation and browser lifecycle and has error/redaction utilities. | Stale page state and obvious secret echoes in visible output. | Exact-value masking does not catch transformations, encoding, splitting, screenshots or exfiltration through other channels. | While a secret is present, expose no page text or screenshot to the model. After entry, keep page scripts off until navigation; reload before entry if model-controlled page script ran. Add encoded/split-marker scans as defense in depth, never as the primary boundary. After failed entry keep the page unreadable. |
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
