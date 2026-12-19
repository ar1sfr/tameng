# Independent design review by Codex (P1.7)

| | |
|---|---|
| **Date** | 2026-12-19 |
| **Reviewer** | Codex CLI 0.174.0, read-only sandbox, run in `docs/` |
| **Scope** | spec v1.0, plan v1.1, ADR-001 … ADR-007, `learning/rust/00-architecture.md` |
| **Prompt** | Independent review; reviewer was given the documents and review areas only, not the authors' conclusions |
| **Triage** | [2026-12-19-codex-review-triage.md](2026-12-19-codex-review-triage.md) |

The review below is reproduced verbatim.

---

## Review text

### High severity

**F-1 · high · security — Secret masking stops at the finding type**  
**Location.** Spec FR-SEC-003, FR-REP-005, FR-AI-005. Plan §2.3, P4.4. Learning note `00-architecture.md` §9. ADR-003 D4–D5. ADR-007 D1.  
**Problem.** `MaskedSecret` protects one field. Other detectors can still put raw values into snippets, paths, repository URLs, dependency coordinates, or parser errors. AI context collection can reread source independently, including when the secrets detector was skipped. Partial previews and a plain hash also expose information about short or guessable secrets if published.  
**Suggested fix.** Define a shared sanitization boundary for terminal output, errors, reports, and AI payloads. Omit raw excerpts when redaction cannot be established, use complete placeholders for sensitive values, and keep any keyed suppression identifiers local. Specify what the masking guarantee covers and test synthetic secret canaries through every output, including single-detector and failure paths.

**F-2 · high · security — Office validation can send project data or execute project code**  
**Location.** ADR-006 D1, D3. ADR-005 Research, D2, D4. Spec NFR-PRIV-001, NFR-SELF-001. Plan P6.3.  
**Problem.** ADR-006 prescribes OSV-Scanner’s offline vulnerability matching flag for office projects. That flag still permits networked Maven resolution. The validation plan also calls for Maven on office checkouts, and ADR-005 tells users to build or run `dependency:go-offline` after incomplete scans. Maven can load project extensions or plugins, and local execution alone provides neither network nor filesystem isolation.  
**Suggested fix.** Require a network-denied validation environment with no office credentials. Prefetch public databases and tools separately. Prefer graphs and compiled classes from a trusted build. Document Maven execution as a separate operation on a trusted checkout or in an isolated environment, and pin each reference tool’s flags and permitted inputs. [OSV-Scanner offline-mode documentation](https://google.github.io/osv-scanner/usage/offline-mode/)

**F-3 · high · security — OpenRouter routing controls cover only part of the retention promise**  
**Location.** Spec FR-AI-002, NFR-PRIV-002, §12 “ZDR”. ADR-003 D2, D5, Consequences. Plan P5.4.  
**Problem.** ADR-003 treats a session-time check of public endpoint metadata as enforcement on every request. Eligibility can change between requests, and a base provider slug can match multiple endpoints. Provider routing also leaves separate OpenRouter workspace controls for prompt logging, product-improvement use, and trace forwarding. OpenRouter documents request metadata retention and a content-retention exception even for ZDR traffic.  
**Suggested fix.** State the precise gateway and provider guarantees separately. Require a verified workspace policy, recheck eligibility for each send, use a verified exact-endpoint allowlist, and fail closed on unknown policy or routing behavior. Gate project-content sends on synthetic integration tests and scope the spec to retention properties Tameng can verify. [OpenRouter provider routing](https://openrouter.ai/docs/guides/routing/provider-selection) · [Workspace data controls](https://learn.openrouter.ai/courses/what-is-openrouter/manage-your-data) · [ZDR policy](https://openrouter.ai/docs/guides/features/zdr)

**F-4 · high · security — The scan root is an incomplete filesystem boundary**  
**Location.** Spec NFR-SELF-001. Plan §2.3, P4.1, P4.4–P4.6. ADR-005 D1, D5. Learning note `00-architecture.md` §§1, 6–7.  
**Problem.** ADR-005 confines certain POM paths, while file collection and Git history have no equivalent policy. The design leaves open how to handle symlinks, special files, Git directories and object stores outside the checkout, or path changes between validation and opening. That can expand the scan to unrelated local data or cause it to hang.  
**Suggested fix.** Define a shared bounded reader and an explicit set of trusted read roots. Authorize the Maven cache and external Git metadata separately. Reject special files, enforce confinement when opening files, and test escape attempts and concurrent path changes.

**F-5 · high · security — Approved AI data is not bound to the actual send**  
**Location.** Spec FR-AI-003–005, NFR-PRIV-001. ADR-003 D1–D5. Plan P5.4.  
**Problem.** The preview covers the body, but the design leaves configuration precedence, destination binding, redirects, retries, and follow-up selection unspecified. A malicious project can place instructions in comments or evidence. A model’s `NEED_CONTEXT` response can then influence which local material Tameng offers to read and send.  
**Suggested fix.** Accept AI enablement and routing only from trusted user settings. Bind explicit confirmation to immutable, redacted request bytes and the verified destination. Block redirects for authenticated AI requests. Restrict follow-up requests to bounded, user-selected context inside approved roots and show a fresh preview before any additional send.

**F-6 · high · inconsistency — The offline resolver cannot promise a complete Maven graph**  
**Location.** Spec FR-DEP-001. ADR-005 Context, D1–D4, Consequences. ADR-006 D5 V-4. Plan P4.1.  
**Problem.** The spec requires the full graph, but offline resolution lacks missing POMs and repository metadata and deliberately diverges from Maven’s environment handling. D1 also infers JDK profile activation from the compiler target. Maven uses the JDK running Maven, which can differ from the compiler target and select a different graph.  
**Suggested fix.** Define when a result is complete, partial, or imported. Accept the Maven invocation environment explicitly, surface unknown profile inputs, and compare against graphs generated with equivalent settings. Specify and verify what an imported graph must contain before it can satisfy FR-DEP-001. [Maven build profiles](https://maven.apache.org/guides/introduction/introduction-to-profiles.html)

**F-7 · high · gap — AC-4 does not exercise the privacy boundary**  
**Location.** Spec FR-DB-001, NFR-PRIV-001–002, AC-4. Plan P6.2–P6.3. ADR-004 D7–D8. ADR-007 D3–D5.  
**Problem.** P6.2 checks a scan with AI disabled. It gives no verification method and leaves update requests, individual detectors, imported graphs, report opening, and failed or declined AI sends uncovered. The design also does not establish whether project configuration can alter update destinations or other network settings.  
**Suggested fix.** Define an egress matrix before P2. Test zero connection attempts from scan paths with AI disabled, project-independent requests for explicit updates, and zero project payloads after declined or failed AI preflight. Use synthetic canaries and capture DNS, connections, and requests at the relevant boundaries.

**F-8 · high · security — Project-controlled suppressions can hide findings from the main results**  
**Location.** Spec FR-SUP-001–003, NFR-SELF-001. Plan P5.2. Learning note `00-architecture.md` §§1, 9.  
**Problem.** The project supplies the suppression file, but no decision says when its contents become trusted. A checkout under review can ship suppressions, and the plan leaves fingerprint matching and the visibility of suppressed findings outside the report summary unspecified.  
**Suggested fix.** Require explicit user trust before applying project suppressions to an untrusted checkout. Define narrow, stable matching and show suppression counts and reasons in terminal and structured output. Provide a way to review all findings with suppressions disabled.

### Medium severity

**F-9 · medium · inconsistency — Validation has competing definitions of a valid finding**  
**Location.** Spec AC-2, §9.1, OQ-11. ADR-006 D1–D5.  
**Problem.** AC-2 requires a comparable-tool match. ADR-006 accepts manually confirmed Tameng-only findings and uses synthetic ground truth for repository configuration and typosquatting. Conversely, V-1 can pass while a detector reports every negative fixture as a finding, and V-3 sets no bound on misses accepted as limitations.  
**Suggested fix.** Revise AC-2 to accept synthetic ground truth or documented manual confirmation. Define positive and negative fixture gates by detector, matching tolerances, and how an acknowledged limitation affects release acceptance.

**F-10 · medium · security — Report escaping leaves links and terminal controls undefined**  
**Location.** Spec FR-GEN-004, FR-REP-003, NFR-PRIV-001, NFR-SELF-001. ADR-007 D2–D5. Plan P2.4, P5.3.  
**Problem.** HTML escaping and Markdown fences address markup syntax. They do not define how to handle untrusted link destinations, renderer auto-linking, SARIF artifact URIs, or terminal control characters in file names and evidence. Those fields can make local output interactive or misleading.  
**Suggested fix.** Render project-derived URLs as inert text, restrict clickable references to validated public URLs, and emit project-relative SARIF artifact URIs. Neutralize terminal controls and test the outputs in representative viewers as well as against schemas.

**F-11 · medium · gap — Git history coverage and resource limits are undefined**  
**Location.** Spec FR-SEC-001–002, FR-SEC-005, NFR-SELF-001. Plan P4.4. ADR-005 D5.  
**Problem.** “Scans git history” gives no scope for branches, tags, shallow history, submodules, commit messages, or large and binary blobs. Per-POM and per-file caps also leave aggregate work unbounded across Git decompression, dependency traversal, SAST, and rendering.  
**Suggested fix.** Define the default Git ref and object scope, skipped-content reporting, and a per-scan budget for bytes, objects, recursion, and findings. Return an explicit partial result on exhaustion. Give history findings commit-aware locations.

**F-12 · medium · security — A successful update can publish an incomplete database**  
**Location.** ADR-004 D6–D8. Spec FR-DB-003, FR-DB-004, NFR-SELF-001. Plan P3.1–P3.3.  
**Problem.** Records that fail parsing are skipped, but there is no rejection threshold for a malformed or unexpectedly empty feed. The database can be replaced and shown as fresh even when much of the data was lost or an upstream snapshot was already stale. A hash taken after download records what arrived and supplies no independent publisher authentication.  
**Suggested fix.** Check source schema, coverage and plausible counts before publication. Preserve the last good snapshot on material failures, distinguish publisher freshness from download time, and define concurrent-update and interruption tests.

**F-13 · medium · inconsistency — Missing database behavior blocks independent detectors**  
**Location.** Spec FR-GEN-002, FR-MAL-003, FR-SEC-001, FR-CODE-001. ADR-004 D7. Plan P2.4, P3.3.  
**Problem.** D7 says the scan stops with no database. Read literally, that also blocks secrets, own-code analysis, and offline repository checks even though they need no advisory data.  
**Suggested fix.** Declare database prerequisites by check. Allow independent detectors to run and explicitly mark database-backed checks unavailable in a full scan.

**F-14 · medium · gap — Local repository trust has no decision rule**  
**Location.** Spec FR-MAL-002–003. ADR-004 D5. ADR-005 D1. Plan P4.3.  
**Problem.** “Untrusted extra repository” has no baseline for approved internal repositories, mirrors, profile-specific settings, or effective checksum policies. The typosquatting check likewise has no comparison rules, thresholds, or treatment of private namespaces. Results cannot be reproduced from the current text.  
**Suggested fix.** Specify the effective Maven inputs to inspect, a user-owned allowlist, and how unresolved settings affect confidence. Define versioned typosquatting rules with representative accepted and rejected package-name pairs.

**F-15 · medium · gap — Dependency remediation and advisory normalization lack deterministic rules**  
**Location.** Spec FR-DEP-002, FR-DEP-004–005. ADR-004 D1–D2, D6, Consequences. ADR-005 D1. Plan P4.2.  
**Problem.** A fixed event for one OSV range is insufficient to select the nearest usable upgrade. Multiple ranges, advisory aliases, Maven qualifiers, missing fixes, and transitive dependencies managed by a parent or BOM change the answer. “Major-version upgrade” is also ambiguous for packages without a reliable major-version convention.  
**Suggested fix.** Define and test package identity, alias deduplication, and OSV range handling. Share one Maven version comparator. Label recommendations as advisory-backed candidates, identify the controlling dependency or BOM where known, and expose unknown fix or version classifications. [OSV schema and range evaluation](https://ossf.github.io/osv-schema/)

**F-16 · medium · gap — Ranking lacks a contract across categories**  
**Location.** Spec FR-GEN-004–005, FR-DEP-004. ADR-004 D2. ADR-005 D3. Plan P2.2, P5.1.  
**Problem.** The architecture introduces priority in P2.2, but P5.1 leaves the ordering unresolved. KEV listing, EPSS probability, severity, scope, and heuristic confidence serve different purposes. An absent KEV listing and an absent CVE alias also have different meanings.  
**Suggested fix.** Approve a deterministic ordering before defining core finding fields. Specify unknown values, ties, severity normalization, and the role of scope and confidence. Test mixed-category ordering and distinguish confirmed exploitation, absence from KEV, and unavailable evidence.

**F-17 · medium · risk — The SAST scope exceeds what the parser and plan establish**  
**Location.** Spec §5.5, FR-CODE-001–004, AC-1. Plan P4.5–P4.6. Learning note `00-architecture.md` §10. ADR-003 D4.  
**Problem.** Tree-sitter supplies syntax. Stage 1 already depends on context such as API identity and configuration. Stage 2 leaves name and type resolution, framework sources, sanitizers, interprocedural propagation, and Java 21/25 syntax coverage undefined. ADR-003 assumes full cross-file paths that P4.6 does not explicitly deliver.  
**Suggested fix.** Choose a bounded analysis contract for each rule, including supported Java syntax and framework APIs. Define when to report a pattern, a verified flow, or a limitation. Prototype one pattern and one end-to-end flow on synthetic fixtures before committing to the full rule set.

**F-18 · medium · risk — Native builds and PDF integration are verified late**  
**Location.** Plan §§2.2–2.4, P2.1, P5.3, P6.1. ADR-001 Option B. ADR-004 D6. ADR-007 D2, Consequences. Learning note `00-architecture.md` §§9–10.  
**Problem.** A single binary can include native code. Bundled SQLite and the Java grammar involve compiled C, and the TLS dependency graph may also include native code. `forbid(unsafe_code)` applies to Tameng’s crates. Typst and fonts add an unmeasured build and artifact cost, while the full target build is scheduled near release.  
**Suggested fix.** Add an early release-build spike for both targets with the selected features, native toolchain, bundled fonts, and a real PDF. Check Linux linkage, run both artifacts on their target platforms, and record build time, binary size, and minimum supported OS or runtime assumptions. [Java grammar build script](https://github.com/tree-sitter/tree-sitter-java/blob/master/bindings/rust/build.rs) · [rusqlite documentation](https://docs.rs/crate/rusqlite/latest) · [ureq TLS features](https://github.com/algesten/ureq/blob/main/README.md#tls-https)

**F-19 · medium · risk — The schedule concentrates feasibility decisions after substantial setup**  
**Location.** Spec §2.2, §§4.1 and 9. Plan R-3–R-6, P2.1–P2.5, P4.1–P4.6, P5.3–P5.4.  
**Problem.** For one developer at two to three hours per day, custom Maven parity, Java taint analysis, five report formats, bilingual content, and AI evaluation create several large critical-path tasks. The nine-crate setup and approval gates precede evidence that those pieces can be integrated at the intended depth.  
**Suggested fix.** Add owner-approved timeboxes and checkpoints for a narrow end-to-end slice, Maven parity, and a Java flow rule. Decide at each checkpoint whether to keep the approach, reduce the promised depth, or revise the plan. Keep these as internal milestones within v1.

**F-20 · medium · gap — Graph import has no coverage or provenance contract**  
**Location.** ADR-005 D4–D5. Plan P4.1. Spec FR-DEP-001, FR-DEP-003, §7.  
**Problem.** The import and `tameng deps compare` are authorized by the ADR, but the spec only indirectly traces them to graph resolution and path reporting. An imported SBOM can omit modules, scopes, or edges, or describe a different revision. D4 does not say when import replaces resolver output, and D5 provides mainly POM-specific limits.  
**Suggested fix.** Add an explicit import requirement or narrow the feature to validation use. Define graph provenance, precedence, root/module identity, format-specific limits, validation of references, and how unknown or missing scope is reported.

**F-21 · medium · inconsistency — AI model and context rules disagree with their evaluation**  
**Location.** ADR-003 D1, D3–D4, D6–D7. Spec FR-AI-001, FR-AI-005–007, §4.2. Plan P5.4.  
**Problem.** D1 says open-weight models and also permits any OpenRouter model. D4 says never whole files, while D7 sends whole synthetic files and D4 can include almost an entire small source file. Dependency call-site collection and cross-file flows also add analysis work absent from the detector plan. The evaluation scores several dimensions but gates the context pack on verdict accuracy alone.  
**Suggested fix.** Define eligible models and distinguish synthetic evaluation from production sends. Set explicit context limits and fallbacks for unavailable evidence. Add pass criteria for explanation accuracy, mitigation correctness, and unsupported claims, plus a rule for counting follow-up requests against the run budget.

**F-22 · medium · inconsistency — The validation publication policy permits derived office data**  
**Location.** Spec NFR-REPO-001, NFR-PRIV-001. ADR-006 D3–D4. Plan P6.3.  
**Problem.** The spec prohibits office data in the public repository. ADR-006 directs the maintainer to commit office-derived counts and anonymized descriptions of weaknesses. Small counts and distinctive descriptions can still disclose internal security information.  
**Suggested fix.** Keep Tier 2 results local under the current spec. If publication is required, establish an explicit owner- and office-approved policy for derived data before committing any results.

**F-23 · medium · ambiguity — Report equivalence and bilingual acceptance are underspecified**  
**Location.** Spec FR-REP-002–006, FR-SUP-003, §7, AC-3. ADR-007 D1, D5–D6. Plan P5.3, P6.3.  
**Problem.** One model does not guarantee equivalent output. SARIF needs an explicit mapping for scan limitations, scope, and suppressions. Fluent key parity does not verify understandable mitigations, and D6 intentionally leaves upstream advisory content in its original language. AC-3’s “fit to bring to a team discussion” supplies no acceptance checklist.  
**Suggested fix.** Specify required fields per format, including how SARIF represents scan status and omissions. Add fixture-based acceptance for all six human-format and language combinations, with an explicit allowance for labeled upstream text.

**F-24 · medium · gap — Several requirements are absent from step-level verification**  
**Location.** Spec NFR-PRIV-002, NFR-PERF-001, NFR-DOC-001, AC-5–AC-6. Plan §1 Definition of done, P2.1, P6.1–P6.3.  
**Problem.** No step explicitly verifies no telemetry, measures performance, or checks the language of repository documentation. P6.3 maps AC-1 through AC-6 to an office run, but that run does not by itself verify Apple Silicon execution or the presence of every module’s learning notes.  
**Suggested fix.** Attach each requirement to a concrete verification step. Record baseline runtime and peak memory on a named fixture, add English documentation to the review checklist, inventory notes for AC-5, and run the release artifact on Apple Silicon for AC-6.

**F-25 · medium · ambiguity — Readiness and “no issues” can block work without a resolution path**  
**Location.** Plan R-1–R-6, Definition of ready and Definition of done, P2.1, P4 preamble, P5.4. Spec §10.  
**Problem.** Every change needs a step and requirement mapping, while document-only work has blank mappings. Readiness assumes a module design and accepted ADR for every implementation step, including cross-cutting work, and “no issues” gives no handling rule for upstream advisories or audit warnings that cannot immediately be resolved.  
**Suggested fix.** Clarify readiness for document-only and cross-crate steps, assign the pending detector ADRs to steps, and define which audit results block closure and how the owner records a time-bounded exception.

**F-26 · medium · risk · uncertain — The downloaded data and release notices may have incomplete terms coverage**  
**Location.** ADR-002 Consequences. ADR-004 Research, D4–D5. ADR-007 D2. Plan P6.1.  
**Problem.** ADR-004 inventories Gradle advisories, but omits their terms and attribution in D4. It treats avoiding dataset redistribution as resolving the EPSS question while reports can still convey EPSS-derived fields and quote advisory text. The plan does not identify who verifies notices for the final artifact.  
**Suggested fix.** Inventory terms and required notices per source, including feed records quoted in outputs, the bundled package list, and fonts. Gate release on checking how each source is downloaded, stored, displayed, and bundled.

### Low severity

**F-27 · low · inconsistency — Documentation scope and publication status drift**  
**Location.** Spec §2.4, §8, NFR-DOC-002, §10. Plan Definition of done, P1.1. ADR-002 Context, Decision.  
**Problem.** Spec §2.4 treats open source as a possibility, while ADR-002 and P1.1 record a public Apache-2.0 project. Spec §8 specifies notes for detection modules, while NFR-DOC-002 and the plan apply the requirement to every module. Section 10 still labels the ADR register “planned” despite seven accepted entries.  
**Suggested fix.** Update the product direction and ADR register, and define which crates need security notes, Rust notes, or both.

**F-28 · low · inconsistency — The Rust examples overstate what the language and tools enforce**  
**Location.** Learning note `00-architecture.md` §§2, 4–8, 10. ADR-007 D5. Plan §2.3.  
**Problem.** Cargo rejects crate cycles, but does not enforce the suggested dependency direction by itself. The borrowing example calls `scan_file`, which the illustrated `Detector` trait does not define. `Serialize` derives JSON serialization support, while SARIF requires the mapping in ADR-007. Async functions can be called from synchronous code to construct a future, and the release flags do not guarantee a faster binary.  
**Suggested fix.** Make the examples internally consistent, distinguish compiler guarantees from project conventions, and describe the release flags as options to measure.

### Fix first

1. Design the shared filesystem and output boundaries, then test secret masking across every output before implementing detectors. **F-1, F-4**
2. Make office validation network-denied and require verified workspace, routing, and consent controls before sending AI context. **F-2, F-3, F-5, F-7**
3. Rewrite the Maven and validation acceptance criteria around measurable coverage, then test the resolver and SAST assumptions early. **F-6, F-9, F-17**