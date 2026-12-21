# ADR-006: Validation plan — reference tools, ground-truth data and triage

| | |
|---|---|
| **Status** | Accepted; amended 2026-12-19 (P1.7 review) and 2026-12-22 (progress review) |
| **Date** | 2026-12-19 |
| **Decided by** | Project owner |
| **Plan step** | P1.5 |
| **Requirements** | AC-2, spec §9.1, OQ-11, OQ-13 (resolved here), NFR-ACC-001, NFR-PRIV-001, NFR-REPO-001 |

## Context

AC-2 requires valid findings in categories (a)–(d). A finding is valid when it matches, and can be confirmed by, comparable tools run on the same project (OQ-11). Spec §9.1 adds that:

- reference tools are used for validation only, never inside Tameng;
- differences are triaged by hand in both directions.

OQ-13 asks which tools are used. Two constraints shape the answer:

- the owner's office code must not leave the machine, including through the reference tools;
- every tool must be licensed for the code it is run on.

### Research (2026-12-18/19)

| Tool / dataset | Relevant facts |
|---|---|
| **CodeQL** | Free on public repositories. Private code requires a GitHub Code Security / Advanced Security licence. ([docs](https://docs.github.com/en/code-security/concepts/code-scanning/codeql/codeql-cli)) |
| **Semgrep CE** | Engine LGPL-2.1. Registry rules are under the *Semgrep Rules License v1.0* (internal use; restricted in competing products). Using registry configs sends pseudonymous metrics unless `--metrics=off` is set; local rule files do not enable metrics. ([rules licence](https://semgrep.dev/legal/rules-license), [FAQ](https://semgrep.dev/docs/faq/overview)) |
| **SpotBugs + FindSecBugs** | Bytecode analysis that runs locally and needs compiled classes. Covers XXE, deserialization, SSRF, weak crypto, injection and path traversal. |
| **TruffleHog** | AGPL-3.0. By default it *verifies* detected secrets against the real provider APIs. `--no-verification` disables this. |
| **Gitleaks** | MIT; runs locally. |
| **OSV-Scanner** | Supports offline matching (`--offline-vulnerabilities`). Online transitive Maven resolution fetches from Maven Central or deps.dev. |
| **Trivy** | Resolves POMs from the project and `~/.m2`, then remote repositories. |
| **OWASP Dependency-Check** | Downloads NVD data (an API key is practically required). Traffic is inbound only. |
| **OWASP Benchmark for Java v1.2** | About 2,700 servlet test cases, each a true or false positive with an expected-results CSV and automated scorecards. Categories: SQLi, command injection, path traversal, LDAP, XPath, XSS, weak crypto, weak hash, weak random, trust boundary, secure cookie. Licence **GPL-2.0**. Does not cover XXE, deserialization or SSRF. ([project](https://owasp.org/www-project-benchmark/)) |

## Decisions

### D1 — Reference tools per category (resolves OQ-13)

| Category | Reference tools | Run on |
|---|---|---|
| Dependency resolution (ADR-005) | `mvn dependency:tree -DoutputType=json`, as the answer key | Fixtures and office projects |
| (a) Dependency vulnerabilities | OSV-Scanner, Trivy, both in fully offline mode as set out in amendment A1 | Fixtures and office projects |
| (b) Known-malicious packages | OSV-Scanner (`MAL-*` records) | Fixtures and office projects |
| (b) Typosquatting, repository configuration | No standard tool. Synthetic test cases with an answer key are used instead. | Fixtures (repository configuration also on office projects) |
| (c) Secrets | Gitleaks, TruffleHog (`--no-verification` is mandatory) | Fixtures and office projects |
| (d) Own-code weaknesses | Semgrep CE (local rule files, metrics off), SpotBugs + FindSecBugs | Fixtures and office projects |
| (d) Own-code weaknesses | CodeQL | **Fixtures and public datasets only, never office code** |

Rules for reference tools:

- Every tool runs **locally**, in its offline or no-telemetry mode, with the flags above. If a tool cannot run without sending project data, it is not used on office code.
- Reference tools are installed on the owner's machine for validation only. They are never dependencies, bundled components or runtime requirements of Tameng.
- No reference tool's rules, signatures or data are copied into Tameng. This applies in particular to Semgrep registry rules (licence) and to CodeQL queries.
- The exact tool versions and flags used are recorded with each validation run.

### D2 — Tier 1: ground-truth validation

Used for measured recall and precision.

1. **Tameng's synthetic fixtures** (P2.5):
   - Every planted issue is listed in a machine-readable answer key with category, file, line, CWE and expected severity.
   - The fixtures also contain **deliberate false-positive traps**, i.e. safe code that looks dangerous, so precision is measured too.
   - Fixtures cover what the OWASP Benchmark does not: XXE, deserialization, SSRF, all of (a)–(c), and the resolver rules in ADR-005.
2. **OWASP Benchmark for Java v1.2**:
   - It is downloaded and run locally, and **never copied into the Tameng repository** (GPL-2.0 vs Apache-2.0).
   - It is scored with the project's own scorecard tooling, next to Semgrep CE, FindSecBugs and CodeQL.
3. Tier-1 results, including per-category true positives, false positives, false negatives, precision and recall, are committed under `docs/validation/` (see D4).

### D3 — Tier 2: office projects (local, no answer key)

1. Tameng and the reference tools run on the same commit of an office project, on the owner's machine.
2. Findings are matched by category, location (file and line, or dependency coordinates) and identifier (CVE, CWE, rule type).
3. **Every difference is triaged by hand, in both directions** (spec §9.1):
   - *Tameng only*: a true finding the other tools missed, or a false positive. If it is a false positive, the cause is recorded.
   - *Reference only*: a miss by Tameng, or a false positive by the reference tool. If it is a miss, the cause is recorded.
4. A match alone is not treated as proof. Matched findings are sampled and checked too, because reference tools have false positives as well.
5. The triage log is kept **locally, outside the repository**, because it contains office file names, package names and code.

### D4 — What is recorded in the repository

- `docs/validation/` holds:
  - Tier-1 results;
  - Tier-2 **aggregates only**: counts per category and per triage outcome, plus a short, anonymised description of each fixed miss or known limitation.
- No office file names, package or class names, code, secrets or internal coordinates are committed (NFR-REPO-001).

### D5 — Acceptance criteria for AC-2 (initial values)

| # | Criterion |
|---|---|
| V-1 | **100% of the planted issues in the fixtures are detected**, in every category (a)–(d) |
| V-2 | The OWASP Benchmark score is recorded and compared with Semgrep CE, FindSecBugs and CodeQL. In v1 it is **for learning, not a pass/fail gate.** |
| V-3 | On office projects, **every difference is triaged**. Every confirmed miss is fixed, or documented as a known limitation with a reason. |
| V-4 | Resolver output is **identical** to `mvn dependency:tree` on the fixtures, and every difference on office projects is explained |

These values are initial (owner, 2026-12-19). They are reviewed when validation actually runs (P4 modules, P6.3).

### D6 — When validation runs

- Each P4 module closes with its Tier-1 validation (plan §3, P4 preamble).
- Tier 2 runs as part of P6.3 (acceptance on office projects). It may also run earlier, per module, when the owner chooses.
- After a confirmed miss is fixed, the case is added to the fixtures as a regression test. It is re-created synthetically, never copied from office code.

## Consequences

- Fixtures become a significant deliverable. P2.5 must produce an answer key and false-positive traps, not only vulnerable code.
- Validation requires installing Java tooling (JDK, Maven, SpotBugs/FindSecBugs) and the scanners on the owner's machine. This is a validation-environment cost, not a Tameng runtime requirement.
- CodeQL results are available only for public code. For office code, (d) is validated with Semgrep CE and FindSecBugs.
- The OWASP Benchmark cannot be part of the repository's automated tests, because of its GPL licence. It stays a local, manual benchmark.
- OQ-13 is resolved.

## Amendment 1 — 2026-12-19 (P1.7 review: F-2, F-9, F-22)

Source: [review](../reviews/2026-12-19-codex-design-review.md). Approved by the owner.

**A1 — Tier 2 runs without network access (F-2).**

The review pointed out that OSV-Scanner's `--offline-vulnerabilities` flag still resolves Maven dependencies over the network, which would send internal coordinates outward. It is therefore **not** used on office code. Instead:

- Public databases and tool updates are downloaded beforehand, separately from any office code.
- Reference tools run on office code **with network access disabled** (for example in a network-less namespace on Linux/WSL2), and with no office credentials available.
- OSV-Scanner runs with `--offline` on a CycloneDX SBOM produced by the owner's trusted build, so it does no resolution of its own. Trivy runs with its offline options, against a pre-downloaded database and a populated `~/.m2`.
- Maven itself (`dependency:tree`, SBOM generation, builds for SpotBugs) runs only on checkouts the owner trusts, i.e. their own office projects. It runs with the same JDK, profiles and settings that are given to Tameng (ADR-005 amendment A1).

**A2 — Validity and gates (F-9).**

- AC-2 has been revised in spec v1.1: a finding is valid if it is confirmed by a reference tool on triage, by a fixture answer key, or by documented manual confirmation.
- **V-1 is replaced:**
  - 100% of the planted *positive* cases are detected;
  - on the *negative* cases (false-positive traps), each detector flags at most **20%** (initial value; recall is still preferred over precision, NFR-ACC-001).
- **Matching tolerances:** same file and a line within ±2, or the same dependency coordinates plus a matching advisory ID or alias.
- **V-3 is tightened:** every miss accepted as a known limitation needs the owner's approval. The list of accepted limitations is part of the P6.3 sign-off.

**A3 — Tier 2 results stay local (F-22).**

The owner decided on 2026-12-19 that office-derived results stay **as local as possible**. This replaces D4 for Tier 2:

- **Nothing derived from office projects is committed**: no counts, no descriptions, no anonymised summaries.
- `docs/validation/` holds Tier-1 results only.
- A fixed miss becomes a new synthetic fixture (D6). The fixture is written from the general weakness pattern, not from the office case.

## Amendment 2 — 2026-12-22 (progress review: G-1)

Source: [review](../reviews/2026-12-22-codex-progress-review.md). Approved by the owner. Details: [fixtures design](../design/fixtures.md) §4.

- **Schema.** The answer key is a versioned TOML file. Each case has a stable ID, an explicit `finding` or `no-finding` expectation, a detector, a class, a severity, an optional CWE, and a location that is a file line, a dependency or a Git commit.
- **One-to-one matching.** One finding satisfies at most one case, and one case uses at most one finding. An exact line is preferred within the ±2 tolerance of A2.
- **Unexpected findings.** A finding that matches no case fails the test until it is added to the key or fixed.
- **Status gate.** The key records the status each detector must report. The recall and false-positive gates count only when it matches, so a check that did not run cannot score well by staying silent.
- **Fake secrets** are placeholders in the repository. Reference tools run on a written-out copy of a fixture.
