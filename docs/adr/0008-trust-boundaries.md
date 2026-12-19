# ADR-008: Trust boundaries — inputs, file access, output sanitisation and network egress

| | |
|---|---|
| **Status** | Accepted |
| **Date** | 2026-12-19 |
| **Decided by** | Project owner (adopted from the P1.7 review) |
| **Plan step** | P1.7 |
| **Requirements** | NFR-PRIV-001, NFR-PRIV-002, NFR-SELF-001, FR-SEC-003, FR-REP-005, FR-AI-003 … FR-AI-005, FR-AI-008, FR-SUP-004, AC-4 |
| **Review findings** | F-1, F-4, F-5, F-7, F-8, F-10, F-11 (budget part) — [review](../reviews/2026-12-19-codex-design-review.md) |

## Context

Tameng promises three things:

- no project data leaves the machine, except through opt-in AI (NFR-PRIV-001);
- secrets are never shown (FR-SEC-003);
- scanned projects are untrusted (NFR-SELF-001).

ADR-003 to ADR-007 each protect one part of these promises. The independent review (P1.7) showed that this leaves gaps *between* modules:

- a secret can leak through a code snippet, a path or an error message, not only through the secret finding itself (F-1);
- file access has no shared boundary (F-4);
- an AI send is not bound to what the user approved (F-5);
- privacy is not tested at the boundary (F-7);
- a project can ship suppressions that hide findings (F-8);
- report links and terminal output are not neutralised (F-10).

Promises that cut across every module need one shared design. This ADR defines it. Every module design document (R-6) must state how it complies.

## Decisions

### D1 — Trust zones

| Zone | Contents | Trust |
|---|---|---|
| **User** | CLI flags; the user configuration file (`$XDG_CONFIG_HOME/tameng/config.toml` on Linux/WSL, `~/Library/Application Support/tameng/config.toml` on macOS); `OPENROUTER_API_KEY`; standard proxy variables | Trusted |
| **Tameng** | The binary, its embedded templates, rules and lists | Trusted |
| **Project** | Everything under the scan root, including Tameng's own suppression file inside the project | **Untrusted** |
| **Local caches** | `~/.m2/repository`, `~/.m2/settings.xml`, Git object stores | **Untrusted** (read only where authorised, D2) |
| **Downloaded** | Vulnerability data (ADR-004), imported graphs (ADR-005 D4) | **Untrusted** |
| **Model output** | Every AI response | **Untrusted** |

Consequences:

- v1 has **no project-level Tameng configuration file**. Nothing inside a scanned project can change Tameng's behaviour, enable AI, change network destinations, widen file access or relax limits.
- The only project file Tameng interprets as instructions is the suppression file, and only under D7.

### D2 — One bounded file reader

All file access goes through a single reader in `tameng-core`. No crate opens project files directly.

- **Read roots.**
  - The scan root is always a read root.
  - The local Maven repository is added only for dependency resolution (ADR-005).
  - The repository's Git directory is added only for history scanning, and only when it lies inside the scan root, or the user passes it explicitly.
- **Confinement at open time.**
  - Every path is resolved and opened, and the opened file is checked to lie inside an authorised root.
  - Symlinks that lead outside the roots are not followed.
  - Non-regular files (FIFOs, devices, sockets) are rejected without reading.
- **Limits.** Each file and each scan has a size budget (D3). An oversized file is skipped and reported as a scan limitation, never read partially without saying so.
- Tests cover escape attempts (symlinks, `..` paths, special files) and a path that changes between check and open.

### D3 — Scan budget

- Each scan has a budget for bytes read, number of files, Git objects decompressed, recursion depth (POM chains, BOM imports, interpolation, data-flow), and number of findings. Initial values are set in the `tameng-core` design document.
- When a budget runs out, the affected check stops. The result is marked **partial**, with the reason, in every output. A partial result is never presented as complete.

### D4 — One output sanitiser

Every string that originates from the project or from downloaded data passes through one sanitiser before it reaches any sink: terminal, log, error message, HTML, Markdown, PDF, JSON, SARIF, or an AI request.

1. **Secret redaction, independent of the secrets detector.**
   - Snippets and evidence are redacted using the secret rules on **every** run, including single-detector runs (FR-GEN-002), so redaction does not depend on which detectors ran.
   - Values found by the secrets detector anywhere in the scan are also redacted wherever they appear.
   - Redacted values become complete placeholders such as `[REDACTED:aws-access-key]`. **No partial previews** (no leading or trailing characters).
   - If redaction cannot be applied to a snippet, for example because the content is binary or could not be decoded, the snippet is **omitted**, and the output says that it was omitted.
2. **Terminal safety.** Control characters and ANSI escape sequences from project data are neutralised before terminal output.
3. **Format escaping** follows ADR-007: HTML auto-escaping, Markdown escaping and fences, data-as-JSON for Typst, and inert links (ADR-007 amendment).
4. **Paths** are shown relative to the scan root. Absolute paths of the user's machine are not written to reports.
5. **Errors** never include raw file content.

**Fingerprints.**

- Suppression matching for secret findings uses a keyed hash (HMAC-SHA256). The key is random and stored in the project's suppression file, so team members can share suppressions.
- A fingerprint therefore reveals nothing beyond what the repository already contains.
- Fingerprints never appear in reports, terminal output or AI requests.

**Canary tests.** The test suite plants synthetic secret canaries in fixtures and asserts that they never appear in any output, in any run mode, including single-detector runs, failures and partial results.

### D5 — Network egress matrix

| Operation | Allowed destinations | Payload |
|---|---|---|
| Scan (any detector), report rendering, `deps compare`, suppression handling, AI disabled | **None** | — |
| Opening a generated HTML report | **None**: no external resources, CSP `default-src 'none'` | — |
| `tameng db update` | Only the source URLs compiled into Tameng (ADR-004) | No project data |
| AI preflight (ADR-003) | The OpenRouter endpoint list | None |
| AI send | OpenRouter's chat-completions endpoint only | Exactly the previewed bytes (D6) |

Enforcement:

- Only `tameng-vulndb` (updates) and `tameng-ai` may depend on an HTTP or TLS crate. A CI check verifies this from the dependency tree (`cargo tree`), so a network client cannot appear in a scanning crate unnoticed.
- No destination can be configured from the project. Standard proxy variables from the user's environment are honoured.
- No telemetry and no update checks exist in any form (NFR-PRIV-002).

Verification (AC-4, P6.2):

- On Linux, scan and report commands run in a network-less namespace, and under syscall tracing, which asserts **zero connection attempts**.
- Update commands are captured against a local test server, which asserts that requests contain no project-derived data, using canary strings in the fixtures.
- An AI send that was declined or failed preflight is verified to produce no request at all.

### D6 — AI send binding and model-output handling

- **Enablement** comes only from the user zone: a flag or the user configuration (FR-AI-003, FR-AI-008).
- **What the user approves is what is sent.**
  - The preview shows the exact request body and the destination.
  - On confirmation, those **same bytes** are sent, to that destination only. Nothing is re-serialised after approval.
  - Redirects are not followed for AI requests.
  - A failed send is never retried with different content or a different endpoint without a new confirmation.
- **Prompt injection.**
  - Project content in a context pack is delimited as data. The system prompt states that it is untrusted and that instructions inside it must not be followed.
  - Model output is untrusted. It is rendered through the sanitiser (D4) and never executed or used as a path.
- **`NEED_CONTEXT`.** A model request for more context can only select from a fixed menu of context types that Tameng defines, for example the enclosing method, the callers of a method or the class fields, and only within the read roots (D2). It can never name arbitrary files. Every follow-up shows a fresh preview, needs a fresh confirmation, and counts against the per-run limit (ADR-003 D6).

### D7 — Suppression trust

- A suppression file inside a project is **untrusted** until the user trusts it.
- `tameng suppress trust` records the file's hash in the user data directory.
- If the file changes, its suppressions are not applied, and Tameng shows what changed, until the user trusts it again.
- Every output shows the number of suppressed findings and their reasons (FR-SUP-003), including terminal, JSON and SARIF (SARIF `suppressions`).
- `--no-suppress` shows every finding, with suppressions listed but not applied.

## Consequences

- `tameng-core` gains three shared components: the bounded reader (D2), the budget (D3) and the sanitiser (D4). These are built in P2, before any detector, and every detector uses them.
- The secrets rule set is needed by the sanitiser even when the secrets detector does not run, so it lives in a place both can use. Its location is decided in the `tameng-core` design document.
- Partial previews of secrets (the earlier `AKIA****MPLE` idea) are dropped. The learning note is corrected.
- The egress tests in D5 make AC-4 verifiable, but they rely on Linux facilities (network namespaces, syscall tracing). On macOS, egress is verified by the dependency rule and the capture tests only.
- Every module design document has a mandatory section on compliance with D1–D7.
