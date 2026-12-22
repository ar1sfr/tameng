# Tameng — Implementation Plan, v1

| | |
|---|---|
| **Status** | **Approved — v1.5** (v1.0 2026-12-17; v1.1 adds R-6, 2026-12-18; v1.2 applies the P1.7 review, 2026-12-19; v1.3 changes the P2 execution order, 2026-12-21; v1.4 assigns the findings of the [progress review](../reviews/2026-12-22-codex-progress-review-triage.md), 2026-12-22; v1.5 follows spec v1.2 and moves `--format` to P5.3, 2026-12-22) |
| **Date** | 2026-12-22 |
| **Implements** | [Requirements Specification v1](../spec/tameng-v1-spec.md) |
| **Language** | Rust — [ADR-001](../adr/0001-implementation-language-rust.md) |

## 1. Purpose and rules

This plan turns the approved specification into an ordered list of work. Its job is to keep implementation **inside** the agreed scope.

- **R-1 — No work outside the plan.** Every change to code or docs maps to a step ID in this plan (e.g. `P4.2`). Code changes also map to the requirement IDs they implement (e.g. `FR-SEC-001`). Document-only steps map to the documents or decisions they produce.
- **R-2 — Plan before code.** When something new comes up during implementation, this plan (and the spec, if requirements change) is updated and approved first. Code changes only after that.
- **R-3 — Owner approval per step.** A step starts only when the owner says so, and is closed only after the owner has reviewed it.
- **R-4 — One v1.** v1 is built as a whole, following the full scope of the spec. The steps below give an order of work, not separate releases. There is no deadline; depth of understanding comes before speed (spec §2.2).
- **R-5 — Decisions are recorded.** Every significant technical decision is written as an ADR in `docs/adr/` before it is implemented.
- **R-6 — Design before code, per module.** Before a module (crate) is implemented, its technical design document is written in `docs/design/` and approved by the owner (resolves OQ-P1, 2026-12-18). ADRs record *why* a choice was made; the design document records *how* the module will be built.

### Design document contents (R-6)

One file per module, `docs/design/<crate-name>.md`, containing:

1. Purpose and the requirement IDs it covers.
2. Public API: main types, traits and functions, with signatures in outline.
3. Data flow: inputs, processing steps, outputs, and how it connects to other crates.
4. Security considerations: untrusted input, resource limits, what could go wrong (a short threat model).
5. Error handling: which errors exist and how they surface.
6. Test strategy: unit tests, fixtures, snapshot tests, validation against reference tools.
7. Rust concepts introduced in this module (to be covered in `docs/learning/rust/`).
8. Compliance with [ADR-008](../adr/0008-trust-boundaries.md): trust zones, use of the bounded reader, budget and sanitiser, and network access (if any).
9. Open points for the owner.

Some design documents must also settle specific topics raised by the P1.7 review:

| Design document | Mandatory topics |
|---|---|
| `tameng-core` (P2.2) | The **ranking contract**: deterministic ordering across categories; severity normalisation; the roles of KEV, EPSS, scope and confidence; unknown values and ties; the difference between "not in KEV" and "no CVE to look up" (F-16). Initial budget values (ADR-008 D3). |
| `tameng-deps` (P4.2) | Package identity, alias de-duplication, OSV range evaluation, one shared Maven version comparator, nearest-fix selection across multiple ranges, the controlling dependency or BOM, and how a major-version upgrade is classified, with an "unknown" class (F-15). |
| `tameng-deps` (P4.3) | Which effective Maven inputs are inspected; a user-owned allowlist of trusted repositories; versioned typosquatting rules with accepted and rejected name pairs; treatment of private namespaces (F-14). |
| `tameng-secrets` (P4.4) | Git scope: refs (default: all local branches and tags), shallow clones, submodules, commit messages, binary and large blobs; reporting of skipped content; commit-aware locations (F-11). Spec v1.2: the list of secret kinds and how each is recognised (fixed shape, name of the setting, or randomness); what separates a real value from a reference or placeholder; `.env` files that are tracked or not ignored; fixtures in more than one language. |
| `tameng-sast` (P4.5, P4.6) | The analysis contract per rule: supported Java syntax (JDK 21 and 25) and framework APIs; when Tameng reports a pattern, a verified flow or a limitation; name and type resolution; sources, sinks and sanitisers; how far analysis goes across methods and files (F-17). |

The progress review of 2026-12-22 ([triage](../reviews/2026-12-22-codex-progress-review-triage.md)) adds these:

| Before or in step | Mandatory topics |
|---|---|
| P2.6 | Handle-based confinement and non-blocking opens; what the budget counts; which project text may be shown at all; "discovery incomplete", "no supported project" and "no usable graph" as separate statuses (G-2 to G-7) |
| P3.1 | Redirect policy, first-update floors, storage and display terms per feed; owner of the version comparator before P3.2 (G-14) |
| P4.1 | Node IDs scoped to a graph; imported graphs with several parents; ecosystem identifiers and NFR-EXT-001 (G-10, G-11) |
| P4.2 | Severity source on the finding; EPSS without KEV (G-12) |
| P5.2 | Where the fingerprint key lives; approval bound to a project and to exact bytes (G-15) |
| P5.3 | Trusted link destinations; success separate from coverage; safe report writes (G-16) |
| P5.4 | Consent bound to the account; sources the AI may read; absolute quality floors (G-17) |
| First office run | Isolated inputs without credentials, and the exact offline commands (G-18) |

A design document may be updated during implementation, but under R-2: the change is approved before the code follows it.

### Feasibility checkpoints (F-19)

v1 remains one release (R-4). Inside it there are three **checkpoints**. They are review moments, not milestones or deadlines:

| ID | When | Question |
|---|---|---|
| CP-1 | After P2.4, when the first end-to-end slice works: one secret rule finds a planted secret in a P2.5 fixture, and the terminal shows it redacted (G-19). Full reports come in P5.3. | Do the foundations hold? Is the pace sustainable for learning? — *Owner, 2026-12-22: **continue** with P2.7; no change of depth or plan.* |
| CP-2 | After the Maven resolver (P4.1) | Does resolution match Maven closely enough (ADR-006 V-4)? |
| CP-3 | After the first stage-2 data-flow rule (P4.6) | Is the analysis depth promised in spec §5.5 achievable? |

- **No binding timeboxes** (owner, 2026-12-19). Hours spent per step are recorded in a simple log, `docs/progress/work-log.md`, and reviewed at each checkpoint.
- At each checkpoint the owner chooses: continue, reduce the promised depth, or revise the plan. Reducing depth is a spec change under R-2.
- Hours over the estimate are a topic for discussion, never an automatic reason to cut scope.

### Definition of ready (every implementation step)

The step's ADRs are Accepted, and the design document of **every crate the step changes** is approved (R-5, R-6). Document-only steps and spikes need no design document. Detection steps (P4.x) also need their ADR-1xx.

### Definition of done (every implementation step)

1. The requirement IDs it covers are implemented and listed in the step's change description.
2. Tests pass, including the hostile-input and canary tests of the crates touched (ADR-008). `cargo clippy` and `rustfmt` are clean. `cargo audit` and `cargo deny` report no issues, or each remaining issue has an **exception approved by the owner**, recorded with a reason and an expiry date (at most 90 days).
3. Learning notes are written: security notes for detection modules in `docs/learning/security/`, Rust notes for each crate in `docs/learning/rust/` (spec §8).
4. Documentation is in English (NFR-DOC-001).
5. The owner has reviewed the step.

## 2. Rust design (proposal — locked through ADRs)

### 2.1 Workspace layout

One Cargo workspace, with one crate per responsibility. Boundaries stay clear, and each crate is small enough to study on its own.

```
tameng/
├── Cargo.toml                 workspace
├── crates/
│   ├── tameng-cli/            binary: commands, arguments, output selection
│   ├── tameng-core/           finding model, severity & priority, config,
│   │                          suppression, Ecosystem and Detector traits,
│   │                          bounded reader, budget, sanitiser (ADR-008)
│   ├── tameng-vulndb/         download, store and query the local vulnerability DB
│   ├── tameng-java/           pom.xml parsing, Maven dependency graph
│   ├── tameng-deps/           category (a) CVEs and (b) malicious packages / repo config
│   ├── tameng-secrets/        category (c) secrets, including git history
│   ├── tameng-sast/           category (d) Java source analysis
│   ├── tameng-report/         HTML, Markdown, PDF, JSON, SARIF; ID/EN text
│   ├── tameng-ai/             OpenRouter client, redaction, request preview
│   └── tameng-fixtures/       test-only: fixtures, answer key, canaries (P2.5)
├── fixtures/                  synthetic, intentionally vulnerable Java projects
└── docs/                      spec, plan, adr, design, learning
```

**Extension point (NFR-EXT-001).** `tameng-core` defines two traits:

- `Ecosystem` — detects a project type and yields its dependency graph. Java/Maven is the first implementation.
- `Detector` — runs one check and returns findings.

Adding Node.js, Go or Rust support later means adding an `Ecosystem` implementation without changing the core.

### 2.2 Candidate crates (final choices in the ADR listed)

| Need | Candidate | Why | ADR |
|---|---|---|---|
| CLI | `clap` | Standard, derive-based | — |
| Serialisation (JSON, SARIF) | `serde`, `serde_json` | De facto standard | — |
| `pom.xml` parsing | `quick-xml` | Does not process DTDs, so it is not exposed to XXE | ADR-005 |
| Java source parsing | `tree-sitter`, `tree-sitter-java` | Fast, error-tolerant parser with native Rust bindings | ADR-1xx (d) |
| Git history | `gix` (gitoxide) | Pure Rust, no libgit2/C dependency | ADR-1xx (c) |
| Pattern matching | `regex` | Linear-time engine, no catastrophic backtracking | ADR-1xx (c) |
| HTTP (DB updates, AI) | `ureq` + `rustls` | Synchronous and simple; no OpenSSL | ADR-003, ADR-004 |
| Local DB storage | `rusqlite` (bundled) | Single-file DB, compiled in | ADR-004 |
| Report templates | `minijinja` | Templates kept separate from code; HTML auto-escaping | ADR-007 |
| PDF output | `typst` + `typst-pdf` | Embedded typesetting engine; data passed as JSON | ADR-007 |
| Bilingual text | `fluent-bundle` | Mozilla Fluent; key-completeness test | ADR-007 |
| Errors | `thiserror` (libraries), `anyhow` (CLI) | Common, idiomatic pairing | — |
| Parallelism | `rayon` (only if needed) | Data parallelism without async | — |
| Snapshot tests | `insta` | Report output review | — |

### 2.3 Engineering principles

- `#![forbid(unsafe_code)]` in every Tameng crate.
- Prefer pure-Rust dependencies, so static binaries are easy to build; keep dependencies minimal (NFR-SELF-001).
- **Synchronous design first**, with no async runtime. This keeps the code easier to learn; async is introduced only if a measured need appears (NFR-PERF-001).
- All scanned input is untrusted: no code execution from scanned projects, bounded file sizes, and safe parsers (NFR-SELF-001).
- Trust boundaries follow [ADR-008](../adr/0008-trust-boundaries.md): one bounded file reader, one scan budget and one output sanitiser in `tameng-core`. Secrets are redacted by the sanitiser before any output or AI request, in every run mode (FR-SEC-003, FR-AI-005).
- Some dependencies compile C code (bundled SQLite, the tree-sitter Java grammar). Static builds for both targets are therefore proven early, in the P2.1 spike, not at release time.

### 2.4 Build and release

| Target | Platform | Built on |
|---|---|---|
| `x86_64-unknown-linux-musl` | Linux / WSL2, static binary | GitHub Actions Linux runner |
| `aarch64-apple-darwin` | macOS Apple Silicon | GitHub Actions macOS runner |

Releases are published on GitHub with SHA-256 checksums (NFR-DIST-001, NFR-DIST-002, NFR-PLAT-001).

### 2.5 Learning approach for Rust (PG-3)

- Each Rust concept is explained when it first appears in the code (ownership, borrowing, traits, error handling, iterators, lifetimes, …).
- Every concept gets a short note in `docs/learning/rust/`, with a comparison to Go where it helps.
- Code stays simple at first: cloning is acceptable, and lifetime-heavy designs are avoided until they are needed.

## 3. Steps

### P0 — Finalise documents

| ID | Step | Covers |
|---|---|---|
| P0.1 | Set the spec status to **Approved (v1.0)** — *done 2026-12-17* | — |
| P0.2 | Owner reviews and approves this plan — *done 2026-12-17* | — |
| P0.3 | Write **ADR-001**: Rust chosen, with the Go comparison and the reasoning — *done 2026-12-17* | NFR-TECH-001 |

### P1 — Architecture decisions (documents; the owner decides)

| ID | Step | Covers |
|---|---|---|
| P1.1 | ADR-002 — open-source licence: **Apache-2.0** ([ADR-002](../adr/0002-licence-apache-2.0.md)) — *done 2026-12-18* | §2.4 of spec |
| P1.2 | ADR-003 — AI model choice and data policy on OpenRouter, including verification of the ZDR mechanism ([ADR-003](../adr/0003-ai-models-and-data-policy.md)) — *done 2026-12-18* | FR-AI-001, FR-AI-002 |
| P1.3 | ADR-004 — vulnerability data sources, exploitation signals, local storage and update mechanism ([ADR-004](../adr/0004-vulnerability-data-sources-and-local-db.md)) — *done 2026-12-18* | FR-DB-*, FR-GEN-005 |
| P1.4 | ADR-005 — how the Maven dependency graph is resolved ([ADR-005](../adr/0005-maven-dependency-resolution.md)) — *done 2026-12-19* | FR-DEP-001 |
| P1.5 | ADR-006 — reference tools and the triage method for validation ([ADR-006](../adr/0006-validation-plan.md)) — *done 2026-12-19* | AC-2, OQ-13 |
| P1.6 | ADR-007 — report rendering (HTML/PDF) and the bilingual text approach ([ADR-007](../adr/0007-report-rendering-and-i18n.md)) — *done 2026-12-19* | FR-REP-001, FR-REP-002 |
| P1.7 | Independent review of all documents (spec, plan, ADRs, learning notes) by Codex, run read-only; findings triaged with the owner, accepted ones applied to the documents before P2 (R-2) ([review](../reviews/2026-12-19-codex-design-review.md), [triage](../reviews/2026-12-19-codex-review-triage.md); ADR-008; spec v1.1; plan v1.2) — *done 2026-12-19* | All |

### P2 — Foundation

**Execution order** (owner, 2026-12-21; [tameng-core design](../design/tameng-core.md) O-8): **P2.1 → P2.2 → P2.3 → P2.5 → P2.6 → P2.4 → P2.7.** The trust-boundary foundations (P2.6) come before the CLI (P2.4), because even file names are untrusted and must pass through the sanitiser before any terminal output. Step IDs are unchanged.

| ID | Step | Covers |
|---|---|---|
| P2.1 | Workspace, crate skeletons, CI checks (build, test, clippy, fmt, audit, deny, HTTP-crate confinement per ADR-008 D5); `LICENSE` and licence policy per ADR-002. Includes a **release-build spike**: a throwaway binary linking bundled SQLite, tree-sitter-java, rustls and Typst with embedded fonts, producing a real PDF; built for both targets, run on Linux/WSL2 and on macOS Apple Silicon; static linkage checked; binary size and build time recorded (F-18) — *done 2026-12-19 ([spike results](../design/spike-results.md))* | NFR-SELF-001, NFR-PRIV-002, NFR-DIST-001, NFR-PLAT-001 |
| P2.2 | Finding model, severity, priority (with the **ranking contract**, F-16) and user configuration in `tameng-core` ([design](../design/tameng-core.md), approved 2026-12-21) — *done 2026-12-21* | FR-GEN-004, FR-GEN-005 |
| P2.3 | `Ecosystem` and `Detector` traits; project detection ([design](../design/tameng-core.md) §15, approved 2026-12-21) — *done 2026-12-22* | NFR-EXT-001, FR-GEN-003 |
| P2.4 | CLI: scan the whole project, run a single detector. Includes the **first end-to-end slice** (G-19): one simple secret rule, shared with the sanitiser of P2.6, with terminal output. The full secrets module stays in P4.4. *Design ([CLI](../design/tameng-cli.md), [secrets](../design/tameng-secrets.md)), approved 2026-12-22 — done, closed by the owner 2026-12-22.* Selecting output formats moved to P5.3 (CL-6). | FR-GEN-001, FR-GEN-002, part of FR-SEC-001 |
| P2.5 | Synthetic vulnerable Java/Maven fixture projects (no office data), with a machine-readable answer key, false-positive traps (ADR-006 D2), secret canaries and hostile inputs (ADR-008) ([design](../design/fixtures.md), approved 2026-12-22) — *done 2026-12-22*. Starts from an approved answer-key schema (G-1) and covers the cases of G-2 to G-7 | NFR-REPO-001, AC-2 |
| P2.6 | Trust-boundary foundations in `tameng-core` ([design §16](../design/tameng-core.md), approved 2026-12-22 — *done, closed by the owner 2026-12-22*; ADR-008): trust zones in configuration loading, bounded file reader, scan budget, output sanitiser with secret redaction, canary-test harness, egress test harness. Also **corrects P2.2 and P2.3**: G-2 to G-9, duplicate findings (G-12), CI targets and audit exceptions (G-13) | NFR-PRIV-001, NFR-SELF-001, FR-SEC-003, FR-GEN-003 |
| P2.7 | **SAST feasibility spike** (throwaway code): one stage-1 pattern rule and one stage-2 source-to-sink flow on synthetic fixtures, using tree-sitter-java, on JDK 21 and JDK 25 syntax. The findings feed the `tameng-sast` design document and its ADR-1xx (F-17) ([results](../design/sast-spike-results.md)) — *done, closed by the owner 2026-12-22* | FR-CODE-001 |

### P3 — Local vulnerability database

| ID | Step | Covers |
|---|---|---|
| P3.1 | Download and update public data, inbound only; plausibility checks, publisher dates, lock and interruption tests (ADR-004 amendment); verify the Gradle advisory terms | FR-DB-001, FR-DB-004 |
| P3.2 | Local storage and query | FR-DB-002 |
| P3.3 | Database age display and staleness warning; checks that need the database are marked unavailable when it is missing | FR-DB-003, FR-DB-005 |

### P4 — Detection modules

Each module starts with its ADR-1xx (build-own vs integrate) and its design document (R-6), and ends with validation against the reference tools chosen in ADR-006, plus its learning notes.

| ID | Step | Covers |
|---|---|---|
| P4.1 | Java/Maven `Ecosystem`: `pom.xml` parsing, offline resolver, resolution status, graph import and compare (ADR-005 and its amendment) | FR-DEP-001, FR-DEP-003, FR-DEP-007 |
| P4.2 | (a) Dependency vulnerabilities: matching, dependency path, medium-depth explanation, nearest fix | FR-DEP-002 … FR-DEP-006 |
| P4.3 | (b) Known-malicious packages, typosquatting heuristic (popular-package list generated from deps.dev, ADR-004 D5), insecure repository configuration | FR-MAL-001 … FR-MAL-004 |
| P4.4 | (c) Secrets in current files and git history, masking, guidance. Many kinds of secrets in any language, hardcoded values, environment files and their ignore status | FR-SEC-001 … FR-SEC-007 |
| P4.5 | (d) Stage 1, pattern-based: weak crypto/TLS, XXE, insecure deserialization | FR-CODE-001 … FR-CODE-004 |
| P4.6 | (d) Stage 2, data-flow: SQL/JPQL injection, command injection, path traversal, SSRF | FR-CODE-001 … FR-CODE-004 |

### P5 — Cross-cutting features

| ID | Step | Covers |
|---|---|---|
| P5.1 | Ranking across all findings, implementing the contract approved in P2.2 | FR-GEN-005 |
| P5.2 | Suppression file: false positive / accepted risk, with reasons; suppression trust and `--no-suppress` (ADR-008 D7) | FR-SUP-001 … FR-SUP-004, UC-5 |
| P5.3 | Reports: HTML, Markdown, PDF, plus optional JSON and SARIF; Indonesian and English; inert links, SARIF mapping and the AC-3 checklist (ADR-007 amendment) | FR-REP-001 … FR-REP-006, AC-3 |
| P5.4 | AI assistance: opt-in from the user zone only, account-prerequisite check, per-send eligibility on exact endpoints, previewed-bytes binding, context packs; then the model evaluation (ADR-003 D7) and the ADR-003 amendment with the default model | FR-AI-001 … FR-AI-008 |

### P6 — Distribution and acceptance

| ID | Step | Covers |
|---|---|---|
| P6.1 | Release pipeline for both targets, checksums, install instructions; refresh the popular-package list; **notices gate** (ADR-004 amendment A3); run the release artifacts on Linux/WSL2 and on macOS Apple Silicon | NFR-DIST-*, NFR-PLAT-001, AC-6 |
| P6.2 | Privacy verification with the egress tests of ADR-008 D5, on the release artifact | NFR-PRIV-001, NFR-PRIV-002, AC-4 |
| P6.3 | Acceptance run on the owner's office projects (locally; Tier-2 results stay local, ADR-006 amendment A3); record a performance baseline (runtime, peak memory) on a named fixture; inventory of learning notes; owner signs off the list of accepted limitations | AC-1, AC-2, AC-3, AC-5, NFR-PERF-001, NFR-DOC-002 |

## 4. Open questions

None at the moment.

### 4.1 Resolved

| ID | Question | Resolution |
|---|---|---|
| OQ-P1 | Should each module also get a short technical design document before implementation, or are ADRs enough? | Yes, every module gets one (rule R-6). Owner, 2026-12-18. |
