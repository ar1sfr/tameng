# Tameng — Requirements Specification, v1

| | |
|---|---|
| **Status** | **Approved — v1.2** (v1.0 approved 2026-12-17; v1.1 applies the P1.7 review, approved 2026-12-19 ; v1.2 clarifies secret detection, approved 2026-12-22 — see §13) |
| **Date** | 2026-12-22 |
| **Process** | Spec-Driven Development: no implementation starts until this spec is approved |

### Requirement status legend

Every requirement is labelled by its origin, so nothing assumed is mistaken for something decided.

| Status | Meaning |
|---|---|
| **Confirmed** | Stated explicitly by the project owner during requirements gathering |
| **Derived** | Follows from a confirmed answer, but the wording was not explicitly confirmed |
| **Proposed** | Suggested during discussion and not yet accepted |

The **Source** column points to the discussion round in which a requirement came up, e.g. `R3.3` means round 3, question 3. `K1`–`K5` are clarifications raised after round 4. `OQ-n` refers to the owner's answer to open question *n* (§11).

---

## 1. Background and problem statement

Security threats (CVEs, malware, ransomware and others) are emerging and evolving very quickly, and they directly affect the projects we build. They come from two directions:

- **Internal**: weaknesses in our own source code and configuration.
- **External**: third-party packages and tools that are vulnerable or malicious.

The owner's office already has a security team and a review process. Because the threat landscape changes so fast, though, nobody can be sure at any given moment which weaknesses in a project are open and exposed. *(R1.1, R1.3)*

## 2. Goals

### 2.1 Product goals

| ID | Goal | Source |
|---|---|---|
| G-1 | Detect security weaknesses, internal and external, **as early as possible**. | R1.2 |
| G-2 | Give developers **clear mitigation steps**, both short-term and long-term (defined in §2.3). | R1.2, R3.3 |
| G-3 | Protect a project across its **whole lifecycle**, from creation through development to release and after. This is the long-term direction; v1 covers the development stage only (§4). | R1.6 |
| G-4 | Produce results that help the team and the security team **discuss and strengthen** a project's security. | R2.2, R2.5, R5.2 |

### 2.2 Personal goals of the owner (primary)

| ID | Goal | Source |
|---|---|---|
| PG-1 | Strengthen software-engineering fundamentals in security: understand how each detection works and the standard way to resolve issues end to end. | R1.4, R3.5 |
| PG-2 | Learn red, blue and purple team practices. This happens **outside** Tameng (see §4.3). | R2.6 |
| PG-3 | Refresh and learn Go or Rust (choice in ADR-001). | R4.5 |

Depth of understanding takes priority over delivery speed. *(R5.3)*

### 2.3 Definitions of mitigation *(R3.3)*

- **Short-term mitigation**: an immediate fix, e.g. upgrading a package to a recommended version, or fixing the code that creates the weakness.
- **Long-term mitigation**: a structural change, e.g. upgrading the runtime/engine (Node.js v20 → v26), or replacing a package that is affected too often by critical, high or medium issues.

### 2.4 Product direction

Personal tool → tool used at the owner's office → possibly a commercial service for security audits and for helping developers and companies strengthen their security. *(R1.5)*

The source code is public and open source under Apache-2.0 from the start ([ADR-002](../adr/0002-licence-apache-2.0.md), R5.6).

## 3. Users and use cases

### 3.1 Personas

| ID | Persona | Relationship to Tameng | Source |
|---|---|---|---|
| PS-1 | **Owner**, developer and reviewer | Runs Tameng on projects | R2.1 |
| PS-2 | **Fellow developers and tech lead** | Receive findings through team discussion; later adopt the tool | R2.2 |
| PS-3 | **Security team** | Uses findings to prepare handling scenarios. Tameng complements their existing tools and does not replace them. | R2.5 |
| PS-4 | **AI agents** used by each person | Consume reports as input | R3.6 |

### 3.2 Use cases

| ID | Use case | Status | Source |
|---|---|---|---|
| UC-1 | When a package or dependency has a problem, Tameng examines it so the developer learns **the cause** and **what to do** to fix or close the weakness. | Confirmed | R2.3 |
| UC-2 | The owner generates a full report from a scan and brings it to a team discussion. | Confirmed | R2.2, R2.4, R5.2 |
| UC-3 | A user hands a report to their own AI agent for further work. | Confirmed | R3.6 |
| UC-4 | While developing or reviewing, the owner scans the project for all v1 categories before the change moves on. | Derived | R2.1, R1.6 |
| UC-5 | The owner marks a finding as a false positive or accepted risk, with a reason, so it does not reappear in later reports. | Confirmed | Round 5 note 4, OQ-12 |

## 4. Scope

### 4.1 In scope for v1

| Area | Detail | Source |
|---|---|---|
| Detection categories | **(a)** dependency vulnerabilities (CVE) · **(b)** malicious/suspicious packages (supply chain) · **(c)** leaked secrets · **(d)** weaknesses in own source code | R5.1 |
| Ecosystem | **Java with Maven**. Gradle comes later. | K5, R4.4, OQ-1 |
| Analysis depth | **Medium**: identify the issue, explain the vulnerability type and how the attack works, and state whether it is known to be exploited in the wild. To be reviewed for effectiveness before going deeper. | R3.2, decision after round 5 |
| Where it runs | Developer's machine only | R4.6 |
| AI assistance | Explaining findings and drafting mitigations, opt-in (§5.9) | OQ-8 |

### 4.2 Later phases (not v1)

| Item | Source |
|---|---|
| (e) Insecure configuration (framework, Docker, infrastructure) | R3.1, R5.1 |
| (f) Package licence compliance | R3.1, R5.1 |
| (g) Runtime/engine end-of-life detection with a target-version recommendation | Round 4 answer |
| (h) Package security-health history, as a basis for replacement advice | Round 4 answer |
| **Deep analysis**: whether the code actually reaches the vulnerable part, and the impact on the application | R3.2 |
| Continuous post-release monitoring: alerting on new CVEs without a manual scan | R3.4 |
| Real-time notifications | R2.4 |
| Other ecosystems: Node.js, Go, Rust, and others | R4.4, K5 |
| Gradle support for Java projects | OQ-1 |
| Long-term mitigation for dependencies (builds on g and h) | OQ-3 |
| CI/CD integration | R4.6 |
| Paid data sources or services, if Tameng proves valuable | R4.7 |

### 4.3 Out of scope

| Item | Source |
|---|---|
| Red, blue and purple team activities. These are the owner's learning activities outside Tameng. | R2.6 |
| Replacing tools already used by security teams | R2.5 |
| Native Windows support (Windows users work through WSL) | K3 |

## 5. Functional requirements

### 5.1 General (GEN)

| ID | Requirement | Status | Source |
|---|---|---|---|
| FR-GEN-001 | Tameng scans a local project directory and runs all v1 detectors (a–d). | Derived | R2.1, R5.1 |
| FR-GEN-002 | The user can run a single detector on its own. | Confirmed | OQ-12 |
| FR-GEN-003 | Tameng detects the project's ecosystem. For an unsupported project it says clearly what is not supported, instead of reporting "no issues". | Derived | K5 |
| FR-GEN-004 | Every finding contains: category, severity, location (file and line, or the dependency path), description, evidence, short-term mitigation, long-term mitigation where applicable, and references (e.g. CVE, CWE, OWASP). | Derived | R2.3, R3.3 |
| FR-GEN-005 | Findings are ranked so the most urgent appear first. Ranking combines **severity** (critical, high, medium, low) with **real-world impact**, i.e. evidence that the issue is exploited in the wild. The exact signals and data sources are defined in ADR-004. | Confirmed | R1.2, OQ-2 |

### 5.2 (a) Dependency vulnerabilities (DEP)

| ID | Requirement | Status | Source |
|---|---|---|---|
| FR-DEP-001 | Resolve the dependency graph of a Java project, **including transitive dependencies** ([ADR-005](../adr/0005-maven-dependency-resolution.md)). Every result is labelled **complete**, **partial** (with every unresolved dependency or unknown profile input listed), or **imported** (FR-DEP-007). A partial result is never presented as complete. | Derived | R2.3, P1.7 F-6 |
| FR-DEP-002 | Match dependencies against the **local** vulnerability database (see DB). No dependency list leaves the machine. | Confirmed | K1 |
| FR-DEP-003 | Show **how** a vulnerable dependency entered the project: direct, or the chain from a direct dependency. | Derived | R2.3 ("the cause") |
| FR-DEP-004 | Medium-depth explanation: weakness type (CWE), how the attack works, severity, and known-exploited-in-the-wild status. | Confirmed | R3.2 + medium-depth decision |
| FR-DEP-005 | Short-term mitigation: recommend the nearest version that fixes the issue, and flag when that requires a major-version upgrade. | Derived | R3.3 |
| FR-DEP-006 | v1 provides **short-term** mitigation for dependencies only. Long-term mitigation comes with (g) and (h) in later phases. | Confirmed | OQ-3 |
| FR-DEP-007 | The user can supply a dependency graph they generated themselves (`mvn dependency:tree` JSON or CycloneDX SBOM). Tameng uses it in place of its own resolution only when explicitly given, records its provenance, validates it, and can compare it with its own resolution. Tameng never generates the file itself. | Confirmed | ADR-005 D4, P1.7 F-20 |

### 5.3 (b) Malicious and suspicious packages (MAL)

| ID | Requirement | Status | Source |
|---|---|---|---|
| FR-MAL-001 | Detect dependencies that appear in **known-malicious package** advisories in the local database. | Derived | R3.1(b) |
| FR-MAL-002 | Heuristically flag **suspicious** packages, e.g. names deceptively similar to popular packages (typosquatting). Marked as lower confidence than FR-MAL-001. | Derived | R3.1(b) |
| FR-MAL-003 | Flag **insecure dependency-source configuration** in `pom.xml` and Maven settings: repositories over plain HTTP, disabled checksum verification, and untrusted extra repositories. This check is fully offline. | Confirmed | OQ-4 (owner adopted the recommendation) |
| FR-MAL-004 | Deferred past v1: **dependency confusion** checks (they require querying public registries with internal package names, which conflicts with NFR-PRIV-001) and **artifact signature (PGP) verification**. | Confirmed | OQ-4 |

### 5.4 (c) Leaked secrets (SEC)

| ID | Requirement | Status | Source |
|---|---|---|---|
| FR-SEC-001 | Detect secrets (API keys, tokens, passwords, private keys, connection strings) in project files. | Derived | R3.1(c) |
| FR-SEC-002 | Cover the places where secrets are commonly left: configuration files (e.g. `application.properties`, `application.yml`), environment files (`.env` and its variants), key files, and values **hardcoded in source code**. | Confirmed | K5, owner 2026-12-22 |
| FR-SEC-003 | Secret values **never appear** in any output: terminal, logs, error messages, every report format, and AI requests. This holds in every run mode, including single-detector runs, failures and partial results. Redacted values are replaced by complete placeholders, with no partial previews ([ADR-008](../adr/0008-trust-boundaries.md) D4). | Derived | R4.2, R4.8, P1.7 F-1 |
| FR-SEC-004 | Mitigation guidance: revoke and rotate the exposed secret, and move it to proper secret management. | Derived | R3.3 |
| FR-SEC-005 | Secret detection also scans **git history**, because a secret deleted from current files can still be exposed there. | Confirmed | OQ-5 |
| FR-SEC-006 | Secret detection is **independent of language and ecosystem**. It covers many kinds of secrets, not one provider, and also runs in a project whose ecosystem Tameng does not support. | Confirmed | Owner 2026-12-22 |
| FR-SEC-007 | For a file that normally holds credentials, such as `.env`, report whether Git **tracks** it, or would add it because **no ignore rule** covers it. | Confirmed | Owner 2026-12-22 |

### 5.5 (d) Weaknesses in own source code (CODE)

| ID | Requirement | Status | Source |
|---|---|---|---|
| FR-CODE-001 | Statically analyse Java source code for the initial vulnerability classes below, to be extended over time. | Confirmed | Round 5 note 2, OQ-6 (owner adopted the recommendation) |
| FR-CODE-002 | Map every finding to its CWE and OWASP Top 10 category. | Derived | R3.2 |
| FR-CODE-003 | Explain why the code is considered vulnerable, e.g. untrusted input reaching a dangerous operation, with file and line. | Confirmed | R3.2 + medium-depth decision |
| FR-CODE-004 | Short-term mitigation: show the secure coding pattern that fixes the issue. | Derived | R3.3 |

**Initial vulnerability classes for v1 (OQ-6).** They are implemented in this order, which is also a learning path: pattern recognition first, then data-flow (taint) analysis.

| Stage | # | Class | CWE | Typical Java form |
|---|---|---|---|---|
| 1 — pattern-based | 1 | Weak cryptography and insecure TLS | CWE-327, 328, 330, 295 | MD5/SHA-1 for passwords, `java.util.Random` for tokens, disabled certificate or hostname validation |
| 1 — pattern-based | 2 | XML External Entity (XXE) | CWE-611 | XML parsers (`DocumentBuilderFactory`, `SAXParserFactory`, ...) without secure processing |
| 1 — pattern-based | 3 | Insecure deserialization | CWE-502 | `ObjectInputStream` on untrusted data, Jackson default typing, unsafe SnakeYAML constructors |
| 2 — data-flow | 4 | SQL / JPQL injection | CWE-89 | Queries built by string concatenation (JDBC, `JdbcTemplate`, `createQuery`, native queries) |
| 2 — data-flow | 5 | OS command injection | CWE-78 | Untrusted input reaching `Runtime.exec` or `ProcessBuilder` |
| 2 — data-flow | 6 | Path traversal | CWE-22 | Request or upload file names used to build file paths |
| 2 — data-flow | 7 | Server-side request forgery (SSRF) | CWE-918 | User-supplied URLs used by `RestTemplate`, `WebClient` or `HttpClient` |

**Candidates after v1:** expression (SpEL) injection (CWE-917), log injection (CWE-117), cross-site scripting for server-rendered templates (CWE-79), open redirect (CWE-601), LDAP injection (CWE-90).

**Not targeted by static analysis:** broken access control and IDOR, the most common real-world finding class (OWASP Top 10 A01). These are business-logic flaws that static analysis cannot judge reliably. They are better found through code review and red-team practice (PG-2, outside Tameng). Security misconfiguration is covered by category (e) in a later phase.

### 5.6 Suppression (SUP)

| ID | Requirement | Status | Source |
|---|---|---|---|
| FR-SUP-001 | A user can mark a finding as **false positive** or **accepted risk**. A reason is mandatory. | Confirmed | OQ-12 |
| FR-SUP-002 | Suppressions are stored in a file inside the project, so they are versioned and reviewable by the team. | Confirmed | OQ-12 |
| FR-SUP-003 | Suppressed findings are left out of the main results but counted and listed, with reasons, in every output (terminal, reports, JSON, SARIF). | Confirmed | OQ-12, P1.7 F-8 |
| FR-SUP-004 | A suppression file inside a project is applied only after the user has explicitly trusted it, and again after every change. The user can always show all findings with suppressions not applied ([ADR-008](../adr/0008-trust-boundaries.md) D7). | Derived | P1.7 F-8 |

### 5.7 Reports (REP)

| ID | Requirement | Status | Source |
|---|---|---|---|
| FR-REP-001 | Generate reports in **HTML, PDF and Markdown**. | Confirmed | R3.6 |
| FR-REP-002 | Report language is selectable: **Indonesian or English**. | Confirmed | R3.6 |
| FR-REP-003 | Reports are structured consistently so **AI agents can reuse them**. Machine-readable formats are covered by FR-REP-006. | Confirmed | R3.6, OQ-7 |
| FR-REP-004 | Reports are suitable for team discussion: an executive summary, findings ordered by priority, and a mitigation plan. | Derived | R2.2, R5.2 |
| FR-REP-005 | Reports never contain secret values (see FR-SEC-003). | Derived | R4.2 |
| FR-REP-006 | **JSON** and **SARIF** are available as optional output formats. The user chooses which formats to generate. | Confirmed | OQ-7 |

### 5.8 Vulnerability database (DB)

| ID | Requirement | Status | Source |
|---|---|---|---|
| FR-DB-001 | Tameng downloads public vulnerability data to local storage. Traffic is **inbound only**: no project information is sent in update requests. | Confirmed | K1 |
| FR-DB-002 | All matching happens locally. | Confirmed | K1 |
| FR-DB-003 | Show the database's age, and warn when it is older than a defined threshold (value set during design). | Confirmed | OQ-12 |
| FR-DB-004 | Data sources must be free in v1. Which sources are used is decided in ADR-004. | Confirmed | R4.7 |
| FR-DB-005 | When the database is missing or unusable, only the checks that need it are unavailable (dependency vulnerabilities and known-malicious packages). All other checks still run, and every output states which checks were unavailable and why. | Derived | P1.7 F-13 |

### 5.9 AI assistance (AI)

AI assistance is **part of v1** (OQ-8). ADR-003 must be decided before it is implemented.

| ID | Requirement | Status | Source |
|---|---|---|---|
| FR-AI-001 | Uses models through **OpenRouter**. The model choice is decided in ADR-003. | Confirmed | K2 |
| FR-AI-002 | **Zero Data Retention** and **no training on data**: Tameng enforces them on every request through routing restrictions it can verify, and refuses to send when eligibility cannot be verified. Controls that only the OpenRouter account can set (ZDR-only, prompt logging off, training opt-out) are documented prerequisites. The residual retention that OpenRouter's own policy allows is stated in [ADR-003](../adr/0003-ai-models-and-data-policy.md). | Derived | K2, P1.7 F-3 |
| FR-AI-003 | AI is **off by default** and must be enabled explicitly. | Confirmed | OQ-12 |
| FR-AI-004 | Before sending, Tameng shows exactly what data will be sent. | Confirmed | OQ-12 |
| FR-AI-005 | Secrets are masked before anything is sent. | Derived | R4.2 |
| FR-AI-006 | Purpose: explain findings and help draft mitigations. | Confirmed | R4.8 |
| FR-AI-007 | Every feature of Tameng works without AI. | Confirmed | OQ-12 |
| FR-AI-008 | AI can be enabled and configured only from the user's own settings or flags, never from files in a scanned project. The exact previewed bytes are what is sent. Model output is treated as untrusted ([ADR-008](../adr/0008-trust-boundaries.md) D6). | Derived | P1.7 F-5 |

## 6. Non-functional requirements

| ID | Requirement | Status | Source |
|---|---|---|---|
| NFR-PRIV-001 | No source code, project data or dependency lists leave the machine. The only exception is the opt-in AI feature, under §5.9. | Confirmed | R4.2, K1 |
| NFR-PRIV-002 | No telemetry or usage tracking. | Derived | R4.2 |
| NFR-PLAT-001 | Runs on **Linux x86-64 (including WSL2)** and **macOS on Apple Silicon (arm64)**. macOS on Intel is not required. | Confirmed | K3, OQ-9 |
| NFR-DIST-001 | Distributed as a **single ready-to-use binary**. Tameng itself needs no runtime installed. | Confirmed | R4.5 |
| NFR-DIST-002 | Installable from GitHub releases. | Confirmed | Initial discussion |
| NFR-TECH-001 | Implemented in **Go or Rust**, decided in ADR-001. | Confirmed | R4.5, K4 |
| NFR-EXT-001 | The architecture allows new ecosystems and languages to be added without changing the core. | Confirmed | R4.4, K5 |
| NFR-ACC-001 | The detection trade-off favours **recall over precision**: a false positive is preferred over a missed issue. This is balanced by suppression (§5.6). | Confirmed | R5.4 |
| NFR-PERF-001 | No performance targets in v1. Performance is measured, then tuned and optimised over time. | Confirmed | OQ-10 |
| NFR-SELF-001 | Tameng treats every scanned file as untrusted input. Tameng's own dependencies are kept minimal and are audited. | Confirmed | OQ-12 |
| NFR-REPO-001 | The public repository never contains office code or data: no fixtures, examples or screenshots from it. All test data is synthetic. | Confirmed | Round 5 note 5, OQ-12 |
| NFR-DOC-001 | Repository documentation is in **English**. | Confirmed | Decision after round 5 |
| NFR-DOC-002 | Every module ships with learning notes (§8). | Confirmed | R5.5 |

## 7. Report content outline (draft)

1. Summary: project, scan date, database age, counts by category and priority.
2. Priority findings, most urgent first.
3. Per finding: the fields in FR-GEN-004.
4. Mitigation plan, split into short-term and long-term.
5. Suppressed findings (count and reasons).
6. Scan limitations: resolution status (complete, partial or imported), unresolved dependencies, unknown profile inputs, unsupported or skipped files, exhausted budgets, unavailable checks (e.g. no database), and database age per source.
7. Data-source attributions.

## 8. Learning documentation plan *(R5.5)*

Each **detection module** gets a security learning note in `docs/learning/security/`. Each **crate** gets a Rust learning note in `docs/learning/rust/` for the Rust concepts it introduces (NFR-DOC-002). A security note covers:

- How the detection works, from first principles.
- The relevant standards and references (e.g. OWASP Top 10, CWE, CVSS).
- How an issue of this kind is resolved end to end: detect, analyse, mitigate, verify.
- Known limitations of the module (false positive and false negative sources).

## 9. Acceptance criteria for v1 *(R5.2)*

| ID | Criterion | Source |
|---|---|---|
| AC-1 | Tameng runs on the owner's office Java/Maven projects (Spring on JDK 21 and Micronaut on JDK 25) in WSL. | R5.2, R4.1 |
| AC-2 | It produces **valid** findings in categories a–d. A finding is valid when it is confirmed by at least one of: (1) a matching finding from a comparable reference tool, confirmed on triage; (2) the answer key of a synthetic fixture; (3) a documented manual confirmation during triage. The gates are defined in [ADR-006](../adr/0006-validation-plan.md) (§9.1). | R5.2, OQ-11, P1.7 F-9 |
| AC-3 | It produces a report in HTML, PDF and Markdown, in Indonesian and English, that is fit to bring to a team discussion, verified for all six format–language combinations with the checklist in [ADR-007](../adr/0007-report-rendering-and-i18n.md). | R5.2, R3.6, P1.7 F-23 |
| AC-4 | It can be shown that no project data leaves the machine: zero network connections during scan and report commands with AI disabled; update requests carry no project data; nothing is sent after a declined or failed AI preflight. Verified by the egress tests in [ADR-008](../adr/0008-trust-boundaries.md) D5. | R4.2, P1.7 F-7 |
| AC-5 | Each v1 module has its learning note. | R5.5 |
| AC-6 | The binary also runs on macOS (Apple Silicon). | K3, OQ-9 |

### 9.1 Validation approach *(OQ-11)*

- Each v1 category is compared against at least one established reference tool, run locally on the same project. Reference tools are used **for validation only**; they are not part of Tameng. The tools are chosen in the validation plan, [ADR-006](../adr/0006-validation-plan.md).
- *(Derived)* Differences are triaged by hand in both directions. A finding only Tameng reports is checked for a false positive, and a finding only the reference tool reports is checked for a miss. Reference tools have false positives too, so a match alone is not treated as proof.

### 9.2 Verification map for non-functional requirements *(P1.7 F-24)*

| Requirement | How it is verified | Plan step |
|---|---|---|
| NFR-PRIV-001 | Egress tests ([ADR-008](../adr/0008-trust-boundaries.md) D5) | P2.6, P6.2 |
| NFR-PRIV-002 | CI check that only `tameng-vulndb` and `tameng-ai` depend on HTTP/TLS crates; egress tests | P2.1, P6.2 |
| NFR-PLAT-001, AC-6 | Release artifacts are run on Linux/WSL2 and on macOS Apple Silicon | P2.1 (spike), P6.1 |
| NFR-DIST-001 | Release artifacts start on a clean machine without any runtime installed | P2.1 (spike), P6.1 |
| NFR-SELF-001 | Hostile-input tests in every module; `cargo audit` / `cargo deny` | Every step (definition of done) |
| NFR-PERF-001 | Baseline runtime and peak memory recorded on a named fixture | P6.3 |
| NFR-DOC-001 | English-language check in the review checklist | Every step (definition of done) |
| NFR-DOC-002, AC-5 | Inventory of learning notes per detection module and per crate | P6.3 |

## 10. Architecture Decision Records

| ADR | Decision | Status |
|---|---|---|
| ADR-001 | Implementation language: **Rust** — [docs/adr/0001](../adr/0001-implementation-language-rust.md) | Accepted |
| ADR-002 | Open-source licence: **Apache-2.0** — [docs/adr/0002](../adr/0002-licence-apache-2.0.md) | Accepted |
| ADR-003 | AI model selection and data policy on OpenRouter: **open-weight models**, three-layer ZDR enforcement, context packs — [docs/adr/0003](../adr/0003-ai-models-and-data-policy.md) (default model pending the P5.4 evaluation) | Accepted |
| ADR-004 | Vulnerability data sources and the local update mechanism: **OSV.dev (Maven), CISA KEV, EPSS**; SQLite; explicit atomic updates — [docs/adr/0004](../adr/0004-vulnerability-data-sources-and-local-db.md) | Accepted |
| ADR-005 | How to resolve the Java dependency graph: **own offline resolver** (never runs Maven, never fetches), plus optional import of a user-generated graph — [docs/adr/0005](../adr/0005-maven-dependency-resolution.md) | Accepted |
| ADR-006 | Validation plan: reference tools per category and the triage method (OQ-11, OQ-13) — [docs/adr/0006](../adr/0006-validation-plan.md) | Accepted |
| ADR-007 | Report rendering and bilingual text: one report model; Typst (PDF), minijinja (HTML/MD), Fluent (ID/EN) — [docs/adr/0007](../adr/0007-report-rendering-and-i18n.md) | Accepted |
| ADR-008 | Trust boundaries: trust zones, bounded file reader, scan budget, output sanitiser, network egress matrix, AI send binding, suppression trust — [docs/adr/0008](../adr/0008-trust-boundaries.md) | Accepted |
| ADR-1xx | Build-own vs integrate, one per detection module | Planned (P4) |

## 11. Open questions

None at the moment.

### 11.1 Resolved

| ID | Question | Answer |
|---|---|---|
| OQ-1 | Gradle in v1? | Maven only; Gradle later |
| OQ-2 | Prioritisation signals | Severity (critical–low) plus real-world exploitation |
| OQ-3 | Long-term mitigation for dependencies in v1 | Short-term only in v1 |
| OQ-4 | Extra supply-chain signals | Recommendation adopted: insecure repository configuration in v1; dependency confusion and signature verification deferred |
| OQ-5 | Scan git history for secrets? | Yes |
| OQ-7 | Machine-readable output? | JSON and SARIF as optional, user-selected formats |
| OQ-8 | AI in v1? | Yes |
| OQ-9 | macOS Intel? | Apple Silicon only |
| OQ-10 | Performance targets? | None for now; tune over time |
| OQ-11 | Validating findings | A finding must be confirmed by a comparable tool on triage, by a fixture answer key, or by documented manual confirmation (AC-2, revised in v1.1) |
| OQ-12 | Pending proposals | All accepted |
| OQ-6 | Initial vulnerability classes for (d) | Recommendation adopted: 7 classes in two stages (§5.5) |
| OQ-13 | Reference tools for validation (AC-2) | Per category, run locally in offline/no-telemetry mode; CodeQL on public code only; two-tier method — see [ADR-006](../adr/0006-validation-plan.md) |

## 12. Glossary

| Term | Meaning |
|---|---|
| CVE | Common Vulnerabilities and Exposures: a public identifier for a known vulnerability |
| CWE | Common Weakness Enumeration: a catalogue of weakness types, e.g. CWE-89 for SQL injection |
| CVSS | Common Vulnerability Scoring System: a 0–10 severity score |
| OWASP Top 10 | The most critical web application security risk categories |
| Transitive dependency | A dependency pulled in by another dependency, not declared directly |
| Typosquatting | Publishing a malicious package under a name similar to a popular one |
| ZDR | Zero Data Retention: the provider does not store request data |
| ADR | Architecture Decision Record: a short document recording one decision and its reasoning |
| SDD | Spec-Driven Development: an agreed spec precedes implementation |

## 13. Change history

| Version | Date | Change |
|---|---|---|
| 1.0 | 2026-12-17 | Approved by the owner |
| 1.1 | 2026-12-19 | Applied the P1.7 independent review ([review](../reviews/2026-12-19-codex-design-review.md), [triage](../reviews/2026-12-19-codex-review-triage.md)): FR-DEP-001 resolution status, FR-DEP-007 graph import, FR-SEC-003 scope, FR-SUP-003/004 suppression visibility and trust, FR-DB-005 missing database, FR-AI-002 wording, FR-AI-008 AI trust, §2.4 open-source status, §7 limitations, §8 note scope, AC-2/3/4 wording, §9.2 verification map, ADR-008 |
| 1.1 (correction) | 2026-12-22 | §11.1 OQ-11 wording aligned with AC-2 as revised in v1.1 (progress review G-1). No requirement changed. |
| 1.2 | 2026-12-22 | Owner's clarification of category (c): secrets of many kinds, in any language, including hardcoded values and environment files that are not ignored. FR-SEC-002 widened; FR-SEC-006 and FR-SEC-007 added. |
