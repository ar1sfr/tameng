# Design: `tameng-core` — finding model, severity, ranking contract and user configuration

| | |
|---|---|
| **Status** | §1–§14: **Approved** by the owner on 2026-12-21, including the recommendations for O-1 … O-8. §15 (P2.3 update): **Approved** by the owner on 2026-12-21, including the recommendations for O-9 … O-11. |
| **Date** | 2026-12-21 |
| **Plan step** | P2.2 (§1–§14), P2.3 (§15). The trust-boundary parts of the crate are outlined here and detailed in an update for P2.6. |
| **Covers** | FR-GEN-004, FR-GEN-005, review finding F-16 (ranking contract), ADR-008 D1 (configuration from the user zone only) and D3 (initial budget values) |

## 1. Purpose

`tameng-core` is the crate every other Tameng crate depends on, and it depends on no other Tameng crate. It holds the vocabulary that the detectors, reports and CLI share:

| Part | Step | In this document |
|---|---|---|
| Finding model: what one finding contains (FR-GEN-004) | P2.2 | **Detailed** (§3) |
| Severity, exploitation evidence, confidence, scope | P2.2 | **Detailed** (§4) |
| Ranking contract: one deterministic order across all categories (FR-GEN-005, F-16) | P2.2 contract and function; P5.1 uses it with real data | **Detailed** (§5) |
| User configuration (ADR-008 D1) | P2.2 | **Detailed** (§6) |
| Scan budget: initial values (ADR-008 D3) | values P2.2; enforcement P2.6 | **Values only** (§7) |
| `Ecosystem` and `Detector` traits, project detection, scan runner | P2.3 | **Detailed** (§15) |
| Bounded reader, sanitiser, canary harness (ADR-008 D2, D4) | P2.6 | Outline only (§10); this document is updated before P2.6 under R-2 |
| Suppression model (FR-SUP, ADR-008 D7) | P5.2 | Not covered; designed in P5.2 |

## 2. Principles

1. **Types carry the rules.** Where a rule can be expressed in a type, it is. Examples: a path that is always relative to the scan root, and a project-derived string that cannot be printed without the sanitiser.
2. **Deterministic.** The same findings always produce the same order, on every platform and every run. No floating-point numbers are used in ordering.
3. **Unknown is not good news.** Missing data never makes a finding look safer than it might be, and every output says when data was missing.
4. **Core is pure.** It performs no network access, no detection, and no rendering. Reading the user configuration file is its only file access in P2.2.

## 3. Finding model (FR-GEN-004)

### 3.1 Fields

| FR-GEN-004 field | Rust field | Type (outline) |
|---|---|---|
| Category | `category` | `Category` |
| Severity | `severity` | `Severity` (§4.1) |
| Location | `location` | `Location` |
| Description | `title`, `description` | `Text` |
| Evidence | `evidence` | `Evidence` |
| Short-term mitigation | `mitigation.short_term` | `Text` |
| Long-term mitigation (where applicable) | `mitigation.long_term` | `Option<Text>` |
| References | `references` | `Vec<Reference>` |
| *(ranking inputs, §4)* | `exploitation`, `confidence`, `scope` | `Exploitation`, `Confidence`, `Scope` |
| *(identity)* | `rule`, `key` | `RuleId`, `FindingKey` |

```rust
pub struct Finding {
    pub rule: RuleId,                 // e.g. "deps.vulnerable-dependency", "secrets.aws-access-key"
    pub key: FindingKey,              // stable identity of this finding (§3.5)
    pub category: Category,
    pub severity: Severity,
    pub exploitation: Exploitation,
    pub confidence: Confidence,
    pub scope: Scope,
    pub location: Location,
    pub title: Text,
    pub description: Text,
    pub evidence: Evidence,
    pub mitigation: Mitigation,
    pub references: Vec<Reference>,
}

#[non_exhaustive]                     // new categories can be added later (NFR-EXT-001)
pub enum Category {
    MaliciousPackage,                 // (b) FR-MAL-001, FR-MAL-002
    VulnerableDependency,             // (a) FR-DEP-*
    DependencySource,                 // (b) FR-MAL-003 insecure repository configuration
    Secret,                           // (c) FR-SEC-*
    Code,                             // (d) FR-CODE-*
}
```

### 3.2 Text: who wrote it decides how it is handled

Every piece of text in a finding is one of two kinds:

```rust
pub enum Text {
    /// Written by Tameng. Rendered through Fluent in the report language (ADR-007).
    Message { id: MessageId, args: Vec<(ArgName, ArgValue)> },
    /// Came from the project or from downloaded data (e.g. an OSV advisory summary).
    Untrusted(UntrustedText),
}

/// A string from an untrusted zone (ADR-008 D1).
/// It deliberately has no `Display` implementation: the only way to turn it into
/// output is the sanitiser (ADR-008 D4, P2.6). `Debug` prints a placeholder, not the content.
pub struct UntrustedText(String);
```

- Tameng-authored text is stored as a **message ID** and its arguments, not as English text. The report crate renders it in Indonesian or English.
- Untrusted text is labelled as source text in reports (ADR-007 D6) and is never translated in v1.
- Because `UntrustedText` cannot be formatted with `{}`, a developer cannot print project data by accident. The compiler refuses. This makes ADR-008 D4 a **compile-time rule**.

### 3.3 Location

```rust
#[non_exhaustive]
pub enum Location {
    /// A file in the working tree.
    File { path: ProjectPath, span: Option<LineSpan> },
    /// A dependency, with the chain from a direct dependency (FR-DEP-003).
    Dependency { chain: Vec<PackageRef>, declared_in: Option<ProjectPath> },
    /// Content found in Git history (detailed in the tameng-secrets design, P4.4).
    GitHistory { commit: CommitId, path: ProjectPath, span: Option<LineSpan> },
}

/// A path relative to the scan root, normalised to `/` separators.
/// Constructed only from a path that is confirmed to be inside the scan root, so
/// absolute paths of the user's machine cannot reach a report (ADR-008 D4.5).
/// File names come from the project, so they are untrusted too: the sanitiser
/// neutralises control characters in them before terminal output.
pub struct ProjectPath(/* private */);

pub struct LineSpan { pub start: u32, pub end: u32 }   // 1-based, inclusive; start <= end
```

`PackageRef` holds an ecosystem-neutral identity (`ecosystem`, `name`, `version`); Maven fills it as `groupId:artifactId` and version. Its full rules belong to the tameng-deps design (P4.2, F-15).

### 3.4 Evidence and references

```rust
pub enum Evidence {
    None,
    Snippet(UntrustedText),           // redacted by the sanitiser before any output
    Omitted(OmitReason),              // e.g. binary content, redaction impossible (ADR-008 D4.1)
}

#[non_exhaustive]
pub enum Reference {
    Cve(CveId),                       // validated format: CVE-YYYY-NNNN+
    Ghsa(GhsaId),                     // validated format: GHSA-xxxx-xxxx-xxxx
    OsvId(OsvId),                     // e.g. MAL-2025-1234 for malicious packages
    Cwe(u32),                         // CWE-89 is stored as 89
    Owasp(OwaspTop10),                // e.g. A05:2025
    Url(UntrustedUrl),                // rendered as inert text (ADR-007 amendment A1)
}
```

### 3.5 Finding identity

`FindingKey` identifies a finding independently of the run, so the same issue gets the same key in every scan. It is built from the rule ID, the location and the subject (for example a package identity or an advisory ID).

- It is the **last tie-breaker** in the ranking (§5.4), which makes the order total.
- Two findings with the same key are the same finding, and are merged before ranking.
- It is **not** the suppression fingerprint. Suppression fingerprints (HMAC for secrets, ADR-008 D4) are designed in P5.2. A secret finding's key contains no secret material: its subject is the rule and the location only.

## 4. Ranking inputs

### 4.1 Severity and its normalisation

```rust
pub enum Severity { Critical, High, Medium, Low, Unknown }
```

Each category has one defined source of severity:

| Category | Severity comes from |
|---|---|
| Vulnerable dependency | The advisory, normalised as below |
| Malicious package (known, FR-MAL-001) | Always `Critical` |
| Suspicious package (heuristic, FR-MAL-002) | Fixed per rule in Tameng's rule catalogue |
| Dependency source, secret, code | Fixed per rule in Tameng's rule catalogue; documented with each rule |

**Normalising advisory severity.** The first available source wins:

1. a CVSS **v4.0** base score;
2. a CVSS **v3.x** base score;
3. the advisory's own qualitative label (GitHub's `CRITICAL`, `HIGH`, `MODERATE`, `LOW`; `MODERATE` becomes `Medium`);
4. otherwise `Unknown`.

Scores are mapped with the qualitative bands that CVSS v3.x and v4.0 share: 9.0–10.0 Critical, 7.0–8.9 High, 4.0–6.9 Medium, 0.1–3.9 Low. A score of 0.0 ("None") becomes `Low`, so it is never hidden.

- The score is stored as an integer number of tenths (`CvssScore(u8)`, 0–100), not as a floating-point number. Comparisons are then exact, and the band edges (3.9/4.0, 6.9/7.0, 8.9/9.0) cannot suffer rounding errors.
- **Computing** a score from a CVSS vector string, which is what OSV usually provides, is not done in core. It is decided in the tameng-vulndb / tameng-deps designs. Core receives the score or the label.
- When several advisories describe the same vulnerability, the highest normalised severity is used, and the report names its source.

### 4.2 Exploitation evidence (the F-16 distinction)

The review asked to keep apart "confirmed exploitation", "not in KEV" and "no evidence available". They are four different facts, and the type makes them impossible to confuse:

```rust
pub enum Exploitation {
    /// Listed in CISA KEV: known to be exploited in the wild.
    KnownExploited { kev_date_added: Date, epss: Option<Epss> },
    /// Has at least one CVE ID, KEV data was available, and none of the CVEs is listed.
    NotListed { epss: Option<Epss> },
    /// A dependency advisory with no CVE alias (e.g. GHSA-only), so KEV and EPSS cannot be consulted.
    NoCveToLookUp,
    /// The KEV/EPSS data was missing or unusable for this scan (FR-DB-005).
    Unavailable { reason: UnavailableReason },
    /// The category has no exploitation data by nature: secrets, code, configuration.
    NotApplicable,
}

/// EPSS values as published (5 decimals), stored as integers in parts per 100,000.
pub struct Epss { pub probability: u32, pub percentile: u32, pub score_date: Date }
```

How each is shown in outputs:

| Value | Report says |
|---|---|
| `KnownExploited` | "Known exploited (CISA KEV, added <date>)" |
| `NotListed` | "Not in CISA KEV" and the EPSS score, if any. It never says "not exploited". |
| `NoCveToLookUp` | "No CVE: exploitation data not available for this advisory" |
| `Unavailable` | "Exploitation data unavailable: <reason>". The summary also lists it (FR-DB-005). |
| `NotApplicable` | Nothing |

### 4.3 Confidence

```rust
pub enum Confidence { High, Medium, Low }
```

| Level | Meaning | Examples |
|---|---|---|
| `High` | The evidence directly establishes the issue | Version inside an advisory's affected range; a package on the OpenSSF malicious list; a secret with a distinctive format; a SAST verified flow |
| `Medium` | A pattern that depends on context Tameng cannot fully see | A SAST stage-1 pattern; a generic high-entropy secret |
| `Low` | A heuristic | Typosquatting (FR-MAL-002) |

Reports show the confidence level with every finding.

### 4.4 Scope

```rust
pub enum Scope { Production, TestOnly, Unknown }
```

- `TestOnly`: a dependency only in Maven `test` scope, or source code under a test source root.
- `Unknown` is **treated as `Production`** for ranking (principle 3). Maven `provided` and `runtime` are `Production`, because the code runs in production.
- Secrets have no test-only exemption: a real credential in a test file is still a real credential. Secret findings always use `Production`.

## 5. Ranking contract (FR-GEN-005, F-16)

The ranking has two parts: a **priority class** that reports group by, and a fixed **order inside each class**.

### 5.1 Priority classes

```rust
pub enum Priority { P1, P2, P3, P4 }    // P1 = fix first
```

The class is computed in four steps, always in this order:

| Step | Rule |
|---|---|
| 1. Base | From severity: Critical → P1, High → P2, Medium → P3, **Unknown → P3**, Low → P4 |
| 2. Exploitation | `KnownExploited` (KEV) → **P1**. Otherwise, EPSS probability ≥ **10%** → one class higher (initial threshold). |
| 3. Malicious package | A known-malicious package (FR-MAL-001) → **P1**, and step 4 does not apply to it |
| 4. Reductions, one class each, never below P4 | `Confidence::Low` → one class lower. `Scope::TestOnly` → one class lower. |

Notes on these rules:

- **KEV outranks EPSS**, following FIRST's guidance (ADR-004 D2). EPSS can raise a finding by one class but never on its own to P1, unless its severity already put it at P2.
- **`Unknown` severity sits at P3**, not P4. Missing data must not push a finding to the bottom (principle 3). Reports display it as "Unknown", not as "Medium".
- **A malicious package is never reduced for test scope.** Test dependencies run on developer machines and CI servers during the build, which is exactly where a malicious package does its damage.
- **`NoCveToLookUp`, `Unavailable` and `NotApplicable` change nothing.** The class comes from severity alone, and outputs state that exploitation data was not used (§4.2).
- A KEV-listed dependency in test scope ends at P2: still high, because KEV is strong evidence, but below the same issue in production code.

### 5.2 Worked examples

| Finding | Severity | Evidence | Confidence | Scope | Class |
|---|---|---|---|---|---|
| `log4j-core` 2.14.1, CVE-2021-44228 | Critical | KEV | High | Production | **P1** |
| A dependency with a High CVE, EPSS 35% | High | NotListed, EPSS ≥ 10% | High | Production | **P1** (P2 raised one) |
| Same CVE in a `test`-scope dependency | High | NotListed, EPSS ≥ 10% | High | TestOnly | **P2** |
| Known-malicious package in `test` scope | Critical | NotApplicable | High | TestOnly | **P1** (not reduced) |
| Typosquatting suspicion, rule severity High | High | NotApplicable | Low | Production | **P3** |
| AWS access key in `application.yml` | Critical (rule) | NotApplicable | High | Production | **P1** |
| SAST SQL injection, verified flow | High (rule) | NotApplicable | High | Production | **P2** |
| SAST pattern in test code | Medium (rule) | NotApplicable | Medium | TestOnly | **P4** |
| GHSA-only advisory, no CVSS | Unknown | NoCveToLookUp | High | Production | **P3** |
| Medium CVE, vulnerability DB missing | Medium | Unavailable | High | Production | **P3**, and the report says exploitation data was unavailable |

These rows become unit tests.

### 5.3 Order inside a class

Within a class, findings are ordered by these keys, in sequence. The first key that differs decides:

1. Exploitation strength: `KnownExploited`, then EPSS ≥ threshold, then everything else.
2. Severity: Critical, High, Medium, **Unknown**, Low.
3. EPSS probability, highest first. Findings without EPSS come after those with EPSS.
4. Confidence: High, Medium, Low.
5. Scope: Production, Unknown, TestOnly.
6. Category, in a fixed order: MaliciousPackage, VulnerableDependency, Secret, Code, DependencySource.
7. Location: path (byte order of the normalised relative path), then line.
8. `FindingKey` (byte order). Keys are unique after merging (§3.5), so the order is **total**.

Every key is an integer or an enum rank, so the result is identical on every platform.

### 5.4 Contract in code

```rust
pub fn priority(f: &Finding) -> Priority;
pub fn rank_key(f: &Finding) -> RankKey;         // RankKey: Ord, built from the keys of §5.1 and §5.3
pub fn rank(findings: &mut [Finding]);           // sorts by RankKey, most urgent first
```

- The enums do **not** derive `Ord` for ranking. A derived `Ord` follows declaration order, which would make ranking depend silently on the order of lines in the source. Each enum has an explicit `rank()` function with a written table, and the tests pin the table.
- P2.2 implements these functions and their tests. P5.1 applies them to real findings from all detectors, validates the order on the fixtures, and adjusts the initial thresholds under R-2.
- The thresholds (EPSS 10%) are **constants in Tameng** (Tameng zone), not user settings, so every user and report ranks the same way. Changing them is a design change.

## 6. User configuration (ADR-008 D1)

### 6.1 Where it comes from

| Source | Zone | Used |
|---|---|---|
| Built-in defaults | Tameng | Always |
| User configuration file | User | If present |
| CLI flags | User | Highest precedence |
| Anything inside the scanned project | Project | **Never** |

The precedence is CLI flag, then configuration file, then default. Tameng reads no environment variables for configuration, except `OPENROUTER_API_KEY` (ADR-003) and the standard proxy variables (ADR-008 D5), which are handled by their own crates.

**File location** (ADR-008 D1):

- Linux/WSL: `$XDG_CONFIG_HOME/tameng/config.toml`, or `~/.config/tameng/config.toml` when `XDG_CONFIG_HOME` is not set.
- macOS: `~/Library/Application Support/tameng/config.toml`.
- `--config <path>` selects another file explicitly. A path inside the scan root is **refused**, because that would let a project supply its own configuration.

### 6.2 Contents in v1 (P2.2 scope)

```toml
# Every key is optional; these are the defaults.
[report]
language = "en"              # "en" or "id" (ADR-007 D6)
formats  = ["html"]          # any of: html, md, pdf, json, sarif (FR-REP-006)

[database]
stale_after_days = 7         # staleness warning (ADR-004 D7)

[budget]                     # §7; raising a limit is allowed, here only
max_file_bytes = 8_388_608
```

- **Format: TOML.** It is the Rust ecosystem's standard configuration format, readable, and supports comments.
- **Unknown keys are an error.** A typo such as `langauge` must not be ignored silently. That matters even more for security-relevant settings later (for example `ai.enabled`).
- **Sections are added by the step that needs them**, through an update of this document (R-2). The `[ai]` section comes with P5.4 and ADR-003. There is no `api_key` setting: the API key comes only from `OPENROUTER_API_KEY` (ADR-003). A config file containing one is rejected, with a message that explains where the key belongs.

### 6.3 Loading rules

- **Missing file**: the defaults are used, and that is not an error.
- **Size limit**: at most 64 KiB. A larger file is an error.
- **Encoding**: UTF-8. Anything else is an error.
- **Permissions** (Unix): if the file is writable by group or others, Tameng refuses to use it (see O-4). Such a file could be changed by another local user to alter what Tameng does, for example to enable AI later.
- **Error messages show the line, the column and the reason, never the line's content.** The TOML parser's default message quotes the offending line. If a user pasted a secret into the file by mistake, quoting it would leak it to the terminal (ADR-008 D4.5).

```rust
pub struct Config { pub report: ReportConfig, pub database: DatabaseConfig, pub budget: BudgetConfig }

pub enum ConfigSource { Default, File(PathBuf), Explicit(PathBuf) }

pub fn load_config(explicit: Option<&Path>, scan_root: &Path) -> Result<(Config, ConfigSource), ConfigError>;
```

## 7. Scan budget: initial values (ADR-008 D3)

The budget is enforced by the bounded reader and the detectors from P2.6 onward. These are **initial values**, reviewed at CP-1 and during validation. They are set high enough for large real projects, and low enough to stop pathological input.

| Limit | Initial value | Protects against |
|---|---|---|
| Size of one file read | 8 MiB | A huge generated or hostile file |
| Total bytes read per scan | 2 GiB | Very large repositories exhausting memory or time |
| Files per scan | 200,000 | Directory bombs |
| Directory depth | 64 | Deeply nested trees |
| Git objects decompressed per scan | 2,000,000 | Huge histories (P4.4 may refine) |
| Size of one Git blob | 8 MiB | Large binary blobs in history |
| POM parent-chain depth | 32 | Cyclic or very long parent chains |
| BOM import depth | 32 | Recursive BOM imports |
| Property interpolation depth | 32 | `${a}` → `${b}` → … loops |
| Length of one interpolated value | 64 KiB | Expansion bombs |
| Dependency graph nodes | 20,000 | Pathological dependency graphs |
| SAST call depth for data flow | 8 | Inter-procedural explosion (finalised after the P2.7 spike) |
| Findings per scan | 50,000 | Output flooding |

- When a limit is reached, the affected check stops and the result is marked **partial**, with the reason, in every output (ADR-008 D3).
- The user may change any limit in the configuration file or with a flag. The project cannot (ADR-008 D1).
- There is no wall-clock limit, because it would make results depend on machine speed (principle 2). This is open point O-6.

## 8. Errors

Core uses `thiserror` for its error types. The CLI turns them into messages with `anyhow` (plan §2.2).

| Error | Cause | Contains |
|---|---|---|
| `ConfigError::TooLarge` | Configuration file over 64 KiB | The path |
| `ConfigError::NotUtf8` | Configuration file is not UTF-8 | The path |
| `ConfigError::Parse` | Invalid TOML | The path, line, column and reason; **never the line's text** |
| `ConfigError::UnknownKey` | Typo or unsupported setting | The path and the key name. A key name longer than 40 characters is not shown, because a pasted secret can also form a valid TOML key |
| `ConfigError::ApiKeyInConfig` | An `api_key`-like key | Where the API key belongs instead |
| `ConfigError::InsecurePermissions` | Group- or world-writable file | The path and the fix (`chmod 600`) |
| `ConfigError::InsideScanRoot` | `--config` points into the project | The path |
| `ConfigError::InvalidValue` | e.g. `language = "fr"` | The key and the allowed values |
| `ValidationError` | Invalid identifiers (CVE, GHSA, CWE), a `LineSpan` with start after end, a path outside the scan root | The kind of problem, not the raw value |

Ranking has no errors: every finding can be ranked.

## 9. Test strategy

| Area | Tests |
|---|---|
| Severity normalisation | Each band edge (0.0, 0.1, 3.9, 4.0, 6.9, 7.0, 8.9, 9.0, 10.0); v4.0 preferred over v3.x; label fallback; `Unknown` |
| Priority classes | Every row of §5.2, plus every step of §5.1 on its own |
| Order inside a class | Each tie-breaker of §5.3 on its own, and a mixed list from all categories |
| Ordering properties | **Property tests**: the order is total and consistent (antisymmetric, transitive), and `rank` gives the same result for any shuffled input (see O-5) |
| F-16 distinctions | The five `Exploitation` values give the expected class and output label |
| Configuration | Defaults; precedence; unknown key; `api_key` rejected; oversized, non-UTF-8 and invalid files; `--config` inside the scan root; group-writable file |
| No leaking in errors | A canary string placed in an invalid config file never appears in the error message |
| Identifiers | Valid and invalid CVE, GHSA and CWE strings |
| `UntrustedText` | A compile-fail test that it cannot be formatted with `{}`; `Debug` shows a placeholder |

## 10. Outline for P2.3 and P2.6 (detailed later)

- **P2.3 traits.** Designed in §15.
- **P2.6 trust foundations.** `BoundedReader` (read roots, confinement at open time, size limits), `Budget` (the counters for §7), `Sanitiser` (redaction, terminal neutralisation, format escaping hooks), and the canary-test harness. Designed in P2.6, through an update of this document.

## 11. Rust concepts introduced

These are covered in `docs/learning/rust/03-core-model.md` when P2.2 is implemented:

- `struct` and `enum`, including **enums that carry data** (`Exploitation`, `Location`), and exhaustive `match`
- **Newtypes** (`ProjectPath`, `CvssScore`, `UntrustedText`) and private fields that enforce invariants
- `derive` (`Debug`, `Clone`, `PartialEq`, `Eq`, `Hash`), and why `Ord` is **not** derived for ranking
- Why `f64` does not implement `Ord`, and fixed-point integers as the alternative
- `Option` ordering: `None` sorts before `Some`, which matters for "missing EPSS"
- Sorting: `sort_by_key`, stable sorting, and total orders
- `#[non_exhaustive]` for extensible enums
- Parsing with the `toml` crate into a generic table, and walking it with `match` (and why not `serde` here)
- Error types with `thiserror`, `Result` and the `?` operator
- Module visibility (`pub`, `pub(crate)`)
- Compile-fail tests: proving that wrong code does not compile

## 12. ADR-008 compliance

| ADR-008 decision | How `tameng-core` complies |
|---|---|
| D1 Trust zones | Configuration comes only from defaults, the user file and CLI flags. `--config` cannot point into the scan root. There is no project configuration. Untrusted strings are a separate type. |
| D2 Bounded reader | Not used in P2.2: the only file read is the user configuration, which is in the user zone, with its own 64 KiB limit. The reader itself is built in P2.6. |
| D3 Budget | Initial values are defined in §7. Enforcement comes in P2.6. |
| D4 Sanitiser | `UntrustedText` and `ProjectPath` cannot reach output without it (compile-time). Configuration errors never echo file content. The sanitiser itself is built in P2.6. |
| D5 Network | None. `tameng-core` has no HTTP or TLS dependency, which `deny.toml` enforces. |
| D6 AI | Not applicable to core. |
| D7 Suppression trust | Not in P2.2; designed in P5.2. |

## 13. New dependencies

| Crate | Purpose | Notes |
|---|---|---|
| `toml` (features `parse`, `std` only) | Parsing the configuration file into a generic table, which Tameng then checks key by key | New; the standard TOML parser of the Rust ecosystem |
| `thiserror` | Error types | Planned (plan §2.2) |
| `proptest` (dev only) | Property tests for the ranking (§9) | New; see O-5 |

`serde` is **not** needed in P2.2. The configuration is read as a generic TOML table and checked by Tameng's own code, so every error message is written by Tameng and can be guaranteed not to echo file content: serde's generated messages quote the offending value (for example `invalid type: string "…"`). `serde` arrives with the JSON output.

The configuration directory is resolved by Tameng's own code (about 20 lines, §6.1), not with a helper crate. That keeps the dependency count low, and the logic is simple to read.

## 14. Open points for the owner

| ID | Question | Recommendation |
|---|---|---|
| O-1 | Where does `Unknown` severity rank? | **P3**, displayed as "Unknown". Missing data must not hide a finding at the bottom, nor be inflated to High. |
| O-2 | EPSS: what raises a finding by one class? | **Probability ≥ 10%** as the initial threshold, reviewed in P5.1 with real data. KEV always outranks EPSS. |
| O-3 | Reductions for test scope and low confidence | **One class each**, never below P4. **No reduction for known-malicious packages**, and none for secrets. |
| O-4 | Configuration file writable by group or others | **Refuse** to use it, with a clear message and the fix. The alternative is a warning only. |
| O-5 | Add `proptest` as a dev-dependency | **Yes**: ordering bugs are subtle, and property tests are a valuable technique to learn. Without it, hand-written shuffles cover less. |
| O-6 | Wall-clock time limit for scans | **None in v1**, for determinism. Revisit at CP-1 if scans are slow. |
| O-7 | Budget initial values (§7) | **Accept them as initial values**, reviewed at CP-1 and during validation. |
| O-8 | **Plan order.** P2.4 (CLI) comes before P2.6 (sanitiser), but even file names are untrusted and need terminal neutralisation. | **Run P2.6 before P2.4**: P2.2 → P2.3 → P2.5 → P2.6 → P2.4 → P2.7. The step IDs stay the same. This is a plan change (R-2), so the plan is updated first, if you agree. |

## 15. P2.3 update: `Ecosystem` and `Detector` traits, project detection

| | |
|---|---|
| **Status** | **Approved** by the owner on 2026-12-21, including the recommendations for O-9 … O-11. §1–§14 are unchanged by this section. |
| **Plan step** | P2.3 |
| **Covers** | NFR-EXT-001 (extension points), FR-GEN-003 (ecosystem detection, unsupported projects), FR-GEN-002 (single detector), FR-DB-005 / review F-13 (missing prerequisites affect only the checks that need them), ADR-005 A2 (resolution status), ADR-008 D2–D3 (file access and budget) |

### 15.1 What a scan looks like

A scan runs in four phases. Each phase has one owner, and only the first touches the file system in P2.3.

```
 1. Detect     core walks the scan root and lists build manifests  → ProjectInventory
 2. Resolve    each Ecosystem turns its manifests into graphs        → Vec<DependencyGraph>
 3. Detect     each selected Detector adds findings to one sink      → findings + RunStatus
    findings
 4. Rank       core sorts the findings with rank() (§5)              → ScanOutcome
```

Phase 2 runs only when a selected detector needs a dependency graph (§15.4). A scan of secrets alone never resolves dependencies.

Where each part lives:

| Part | Crate | Step |
|---|---|---|
| Traits, scan root, inventory, graph type, sink, scan runner | `tameng-core` | P2.3 |
| Maven `Ecosystem` (resolver) | `tameng-java` | P4.1 |
| Detectors | `tameng-deps`, `tameng-secrets`, `tameng-sast` | P3–P4 |
| Choosing which ecosystems and detectors exist (registration) | `tameng-cli` | P2.4 |

The graph type sits in core because `tameng-java` produces it and `tameng-deps` consumes it, and neither may depend on the other (workspace design §5). Core is the shared vocabulary both can see.

### 15.2 Scan root

```rust
/// The directory being scanned: absolute, canonical, and a directory.
pub struct ScanRoot { path: PathBuf }            // private field

impl ScanRoot {
    pub fn open(path: &Path) -> Result<ScanRoot, ScanRootError>;
    pub fn as_path(&self) -> &Path;
}
```

- `open` canonicalises the path once, so every later `ProjectPath` is relative to one fixed directory.
- It fails with `NotFound`, `NotADirectory` or `Io`. Error messages name the problem, not the path content; the CLI shows the path through the sanitiser (P2.6).

### 15.3 Project detection (FR-GEN-003)

**What is detected.** Build manifests, by **file name only**. Detection lists directories and reads file metadata; it **never reads file content**. Each `Ecosystem` declares its manifest names (§15.5). Core also holds a fixed table of manifests that Tameng recognises but does **not** support in v1, so it can say so instead of reporting "no issues":

| Label | Manifest names |
|---|---|
| Gradle | `build.gradle`, `build.gradle.kts`, `settings.gradle`, `settings.gradle.kts` |
| npm (Node.js) | `package.json` |
| Go modules | `go.mod` |
| Cargo (Rust) | `Cargo.toml` |
| Python | `pyproject.toml`, `requirements.txt`, `setup.py`, `Pipfile` |
| Ruby | `Gemfile` |
| Composer (PHP) | `composer.json` |

**How the tree is walked** (O-9, O-11):

- The walk starts at the scan root and descends through subdirectories, because a manifest is often not at the root (for example `backend/pom.xml` in a repository that also holds a frontend). Missing a nested project would silently produce "no issues" for it (principle 3).
- It never follows symbolic links, neither to files nor to directories (O-11). It uses `symlink_metadata`, which describes the link itself rather than its target. Skipped links are counted and reported.
- Only regular files count as manifests. FIFOs, sockets and devices are ignored without being opened.
- It skips these directories by name: `.git`, `target`, `build`, `node_modules`, `.gradle`. They hold version-control data, build output or downloaded dependencies. `target/` in particular can contain copied `pom.xml` files of third-party libraries, which are not the user's project.
- It is bounded by the budget of §7: `max_dir_depth` and `max_files`. When a limit is reached, the walk stops and the inventory is marked **partial**, with the reason.
- Entries in each directory are sorted by name before use, so the result is the same on every platform and file system.

```rust
pub struct ProjectInventory {
    pub manifests: Vec<DetectedManifest>,        // supported: belongs to an Ecosystem
    pub unsupported: Vec<UnsupportedManifest>,   // recognised, not supported in v1
    pub skipped_symlinks: u64,
    pub completeness: Completeness,              // Complete | Partial { limits: Vec<LimitHit> }
}

pub struct DetectedManifest   { pub ecosystem: EcosystemId, pub path: ProjectPath }
pub struct UnsupportedManifest { pub label: &'static str, pub path: ProjectPath }
```

`label` is Tameng's own text (from the table above), so it is trusted. The path is a `ProjectPath`, so it reaches output only through the sanitiser.

**What the user is told:**

| Inventory | Effect |
|---|---|
| Supported manifests found | Dependency detectors run on them. |
| Only unsupported manifests | Dependency detectors are **unavailable** ("Gradle (`build.gradle`) is not supported in v1"). Secrets and code analysis still run: they do not depend on the build tool. |
| No manifests at all | Dependency detectors are **unavailable** ("no supported build file was found"). The other detectors still run. |
| Partial walk | Every output says detection was incomplete and why. |

Grouping manifests into projects (for example, a `pom.xml` listed in a parent's `<modules>` belongs to that parent's build) is ecosystem knowledge, so it is done by the `Ecosystem` in phase 2, not by core.

**Relation to the bounded reader (P2.6).** P2.3 implements the walk with the confinement rules above. P2.6 builds the bounded reader (ADR-008 D2) on top of the same walk, and adds file reading with read roots and size limits. Detection itself never needs to read a file.

### 15.4 `Detector`

```rust
pub trait Detector {
    /// Stable, user-facing name, used to run one detector alone (FR-GEN-002).
    fn id(&self) -> DetectorId;
    /// What the detector needs before it can run.
    fn needs(&self) -> Needs;
    /// Runs the check. Findings go into the sink; the return value says how
    /// complete the run was.
    fn run(&self, ctx: &ScanContext<'_>, sink: &mut FindingSink)
        -> Result<RunStatus, DetectorError>;
}

pub struct Needs { pub dependency_graph: bool }

#[non_exhaustive]
pub enum RunStatus {
    Complete,
    Partial { limits: Vec<LimitHit> },           // a budget stopped it early
    Unavailable { reason: UnavailableCheck },    // a prerequisite is missing
}

#[non_exhaustive]
pub enum UnavailableCheck {
    NoSupportedProject,                          // inventory has no supported manifest
    Database(UnavailableReason),                 // FR-DB-005; type from §4.2
}
```

**Design choices, and why:**

1. **Prerequisites are the detector's own business** (F-13, FR-DB-005). The vulnerability database handle is a type of `tameng-vulndb`, which core cannot name. So the CLI builds each detector with whatever it needs (for example `Option<VulnDb>`), and a detector whose prerequisite is missing returns `Unavailable` with the reason. Every other detector still runs.
2. **A failure stops one detector, never the scan.** `Err(DetectorError)` is recorded as `Failed` for that detector, and the scan continues. A failed or unavailable detector is listed in every output; it never appears as "no findings".
3. **Findings go into a sink, not a returned `Vec`.** The sink enforces the scan-wide finding limit (§7, `max_findings`) while the detector runs, instead of after it has already used the memory.
4. **One context parameter.** Everything a detector may use is reached through `ScanContext`. When P2.6 adds the bounded reader and the budget, they become new fields of the context, and the trait signature does not change.

`DetectorId` is a newtype around `&'static str`, like `RuleId`: lowercase letters and `-` only, checked by a test over all registered detectors. The v1 identifiers follow the finding categories (§3.1) (O-10):

| `DetectorId` | Category | Needs graph | Crate |
|---|---|---|---|
| `dependencies` | (a) VulnerableDependency | yes | `tameng-deps` |
| `malicious` | (b) MaliciousPackage | yes | `tameng-deps` |
| `dependency-sources` | (b) DependencySource | no (reads `pom.xml` and `settings.xml` repository settings) | `tameng-deps` |
| `secrets` | (c) Secret | no | `tameng-secrets` |
| `code` | (d) Code | no | `tameng-sast` |

`DetectorError` follows the rule of §8: no variant carries file content or text from the project.

```rust
#[non_exhaustive]
#[derive(Debug, thiserror::Error)]
pub enum DetectorError {
    #[error("could not read a project file")]
    Io { path: ProjectPath, #[source] source: std::io::Error },
    #[error("internal error in a detector: {0}")]
    Internal(&'static str),                      // Tameng's own text only
}
```

### 15.5 `Ecosystem`

```rust
pub trait Ecosystem {
    fn id(&self) -> EcosystemId;
    /// File names that mark a project of this ecosystem, e.g. ["pom.xml"].
    fn manifest_names(&self) -> &'static [&'static str];
    /// Turns all manifests of this ecosystem into dependency graphs,
    /// one per top-level project.
    fn resolve(&self, env: &ScanEnv<'_>, manifests: &[ProjectPath])
        -> Result<Vec<DependencyGraph>, EcosystemError>;
}
```

- `resolve` receives **all** manifests of its ecosystem at once, because only the ecosystem knows how they group (Maven modules, §15.3).
- Like a detector, a failing ecosystem does not stop the scan. Its detectors that need a graph return `Unavailable` or `Partial`, with the reason.
- **NFR-EXT-001 in practice.** Adding Node.js later means: one new `Ecosystem` implementation in a new crate, one registration line in `tameng-cli`, and one new variant in `EcosystemId` (an identifier only, with no logic). Its row moves from the "unsupported" table to the new crate's `manifest_names`. The traits, the walk, the ranking and the runner do not change.

### 15.6 `DependencyGraph` (skeleton; completed in P4.1)

P2.3 fixes the shape and its invariants. The `tameng-java` design (P4.1) adds the Maven-specific fields through an update of this document (R-2).

```rust
pub struct DependencyGraph {
    ecosystem: EcosystemId,
    root_manifest: ProjectPath,
    nodes: Vec<DependencyNode>,                  // index = NodeId
    status: ResolutionStatus,
}

pub struct NodeId(u32);                          // index into nodes

pub struct DependencyNode {
    pub package: PackageRef,
    pub scope: Scope,                            // ranking scope, §4.4
    pub parent: Option<NodeId>,                  // None = direct dependency
}

#[non_exhaustive]
pub enum ResolutionStatus {
    Complete,
    Partial { gaps: Vec<ResolutionGap> },        // ADR-005 A2
    // `Imported { .. }` is added with the graph import (FR-DEP-007)
}
```

- **A tree, stored in a `Vec`.** After Maven mediation every package appears once, at its nearest position, so the resolved graph is a tree. Each node stores the index of its parent. The chain for FR-DEP-003 is found by following parents to the root, and it becomes `Location::Dependency { chain, .. }` (§3.3).
- **No cycles by construction.** Nodes are added only through `add_direct(package)` and `add_child(parent, package)`, and a parent must already exist. So a parent's index is always smaller than its child's, and following parents always ends. This is principle 1 again: the rule is in the type, not in a comment.
- `Scope` in the node is the ranking scope of §4.4. How Maven's scopes (`compile`, `provided`, `runtime`, `test`, `system`) map onto it is a P4.1 decision.

### 15.7 Context, sink and runner

```rust
/// What every phase may use. P2.6 adds the bounded reader and the budget here.
pub struct ScanEnv<'a> { root: &'a ScanRoot, config: &'a Config }

/// What a detector sees: the environment plus the results of phases 1 and 2.
pub struct ScanContext<'a> {
    env: &'a ScanEnv<'a>,
    inventory: &'a ProjectInventory,
    graphs: &'a [DependencyGraph],
}
```

Fields are private and reached through methods, so new fields can be added later without breaking detector code.

**Sink.** `FindingSink::push(finding) -> ControlFlow<()>`:

- `Continue(())` while the scan is under `max_findings`;
- `Break(())` once it is reached: the finding is dropped, the scan is marked partial, and the detector should stop and return `Partial`;
- a finding whose `FindingKey` was already pushed is ignored and counted, so the same issue never appears twice.

`ControlFlow` is the standard library's type for "keep going or stop", and it works with the `?` operator in loops.

**Runner.** One function in core runs phases 1 to 4:

```rust
pub fn run_scan(
    env: &ScanEnv<'_>,
    ecosystems: &[&dyn Ecosystem],
    detectors: &[&dyn Detector],
    selection: &Selection,                       // All | Only(DetectorId)
) -> Result<ScanOutcome, ScanError>;

pub struct ScanOutcome {
    pub inventory: ProjectInventory,
    pub resolutions: Vec<ResolutionRecord>,      // per ecosystem: graphs or failure
    pub runs: Vec<DetectorRun>,                  // per detector: id + status
    pub findings: Vec<Finding>,                  // ranked with rank() (§5)
    pub duplicates_ignored: u64,
}

pub enum DetectorRunStatus {
    Complete,
    Partial { limits: Vec<LimitHit> },
    Unavailable { reason: UnavailableCheck },
    Failed,                                      // the reason is logged, not shown with content
}
```

- **Deterministic.** Detectors run one after another, ordered by `DetectorId`, not by registration order. The findings are then ranked with `rank()`, so their order does not depend on run order either.
- **Single detector (FR-GEN-002).** `Selection::Only(id)` runs that detector only, and resolves dependencies only if it needs a graph. An unknown id is a `ScanError` that lists the valid ids.
- **Fails visibly.** `ScanError` is returned only for problems with the whole scan: an unknown detector id, or a scan root that cannot be listed at all. (Opening the root is checked earlier, by `ScanRoot::open`.) Everything else is a status inside `ScanOutcome`, which every output shows (principle 3).
- **Panics.** The release profile uses `panic = "abort"` (workspace design), so a panic in a detector stops Tameng with an error instead of producing a report that looks complete. Detectors must not panic; the clippy lints for `unwrap`, `expect` and `panic` (workspace lints) help enforce that.
- The runner is plain, synchronous code (plan §2.3). Running detectors in parallel can come later if measurements show the need; it would add `Send + Sync` to the traits.

### 15.8 Trait objects: why `&dyn Detector`

The CLI holds a list of different detector types: `DependencyDetector`, `SecretsDetector`, and so on. A `Vec` can only hold one type, so the list holds **trait objects**, `&dyn Detector`: a pointer to the value plus a pointer to a table of its methods (a *vtable*). The method to call is chosen at run time (dynamic dispatch).

The alternative, generics (`fn run_scan<D: Detector>(d: &[D])`), is resolved at compile time, but every element would have to be the same type. A handful of calls per scan makes the cost of dynamic dispatch irrelevant here.

A trait can be used as `dyn` only if it is *dyn-compatible*: for example, no generic methods and no `Self` in return types. A compile-time test keeps both traits dyn-compatible:

```rust
fn _assert_dyn_compatible(_: &dyn Detector, _: &dyn Ecosystem) {}
```

### 15.9 Tests

| Area | Tests |
|---|---|
| Scan root | Missing path, a file instead of a directory, a relative path canonicalised |
| Detection | Root `pom.xml`; nested `backend/pom.xml`; multi-module tree; `pom.xml` inside `target/` and `node_modules/` ignored; unsupported manifests labelled; empty directory; sorted output; depth and file limits mark the inventory partial |
| Detection safety (Unix) | A symlink to a directory outside the root and one inside it are not followed and are counted; a symlinked `pom.xml` is not a manifest; a FIFO named `pom.xml` is ignored without blocking |
| Graph | Chains from parent links; `add_child` with an unknown parent is rejected; property test: following parents always ends at a direct dependency |
| Runner (with fake detectors and ecosystems) | Order independent of registration; `Only(id)` runs one detector and skips resolution when not needed; unknown id lists the valid ids; an unavailable or failing detector does not stop the others; the finding limit marks the scan partial; duplicate keys ignored and counted; no supported project makes graph detectors unavailable while the others run |
| Traits | The dyn-compatibility check above |

### 15.10 Rust concepts introduced

To be covered in `docs/learning/rust/04-traits-and-scan.md`:

- Traits: defining shared behaviour, implementing it for several types
- Trait objects (`&dyn Trait`), vtables, dynamic vs static dispatch, dyn compatibility
- Test doubles: fake implementations of a trait in tests
- `&'static [&'static str]` and why constant tables need no allocation
- Index-based trees (an "arena"): why Rust code prefers indices over pointers between nodes
- `std::ops::ControlFlow`
- Walking directories: `read_dir`, `symlink_metadata` vs `metadata`, `FileType`
- Structs with several lifetimes (`ScanContext<'a>`)

Security note `docs/learning/security/02-attack-surface-of-a-scanner.md`: following symbolic links (CWE-59), special files that block a reader, unbounded walks (CWE-400), and "fail visibly" (a silent failure reported as "no issues" is a false negative, CWE-390 / CWE-754).

### 15.11 ADR-008 compliance (P2.3 parts)

| Decision | How |
|---|---|
| D1 Trust zones | Manifest names and paths from the project are untrusted (`ProjectPath`). Labels and ids are Tameng's own text. Nothing found in the project changes which detectors run. |
| D2 Bounded reader | Detection reads no file content. The walk follows no symlinks and opens no special files; the reader built in P2.6 reuses it. |
| D3 Budget | Walk depth, file count and finding count use the §7 limits. Reaching one marks the result partial in every output. |
| D4 Sanitiser | Errors carry no project content. Paths stay `ProjectPath` until the sanitiser (P2.6). |
| D5 Network | None. |

### 15.12 Open points for the owner

| ID | Question | Recommendation |
|---|---|---|
| O-9 | How far does detection look for manifests? | **The whole tree**, bounded by the §7 budget, skipping `.git`, `target`, `build`, `node_modules` and `.gradle`. Root-only detection is simpler, but would miss nested projects and report "no issues" for them. |
| O-10 | User-facing detector ids | **`dependencies`, `malicious`, `dependency-sources`, `secrets`, `code`**, matching the finding categories. Short aliases can be added in the CLI (P2.4) if wanted. |
| O-11 | Symbolic links inside the scan root that point to another place inside it | **Never follow any symlink in v1**, and report how many were skipped. Following links that stay inside the root needs a check on every hop and protection against loops; the benefit is small for Maven projects. |

### 15.13 Refinements made during implementation (2026-12-21)

These refine §15.3–§15.7 without changing their intent. The code is the reference for exact names.

| # | Draft | Implemented | Why |
|---|---|---|---|
| 1 | `LimitHit` | `Incompleteness`, shared by the inventory and the detector statuses: `LimitReached(BudgetLimit)`, `UnreadableDirectories { count }`, `ProjectDetection`, `DependencyResolution`. `BudgetLimit` names each §7 limit. | A directory without read permission also makes detection incomplete, and so does a partial graph for the detectors that use it. One type keeps every "why is this partial" in one place. |
| 2 | `UnavailableCheck`: `NoSupportedProject`, `Database` | Adds `DependencyResolutionFailed` | When every ecosystem fails, a graph detector has nothing to check: that is "unavailable", not "complete". |
| 3 | The runner propagates statuses | A graph detector's status also becomes partial when detection or resolution was incomplete, even if the detector itself reported `Complete` | The detector cannot know what it was never given. |
| 4 | Detector ids checked by a test | Also checked by `run_scan` (invalid or duplicate ids, duplicate ecosystems are a `ScanError`) | A cheap check that also protects detectors from other crates. |
| 5 | `Failed`: "the reason is logged" | `DetectorRunStatus::Failed { error }` keeps the `DetectorError` | Tameng has no log yet. The CLI decides how to show it, and the error carries no project content (§8). |
| 6 | — | Once the finding limit is reached, later detectors are not run and are marked partial with `LimitReached(Findings)` | Every finding they produced would be dropped. |
| 7 | — | When the file limit is reached while directories remain unvisited, the inventory is partial | Otherwise a walk that stopped exactly at the limit would look complete. |
| 8 | `Selection::Only(DetectorId)` | `Selection::Only(&str)` | The name comes from the command line, so it cannot be a `&'static str`. It is only compared, never echoed: the error lists the valid names. |
