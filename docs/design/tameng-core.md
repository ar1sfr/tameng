# Design: `tameng-core` — finding model, severity, ranking contract and user configuration

| | |
|---|---|
| **Status** | **Approved** by the owner on 2026-12-21, including the recommendations for O-1 … O-8 |
| **Date** | 2026-12-21 |
| **Plan step** | P2.2 (this document). The trust-boundary parts of the crate are outlined here and detailed in an update for P2.6. |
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
| `Ecosystem` and `Detector` traits | P2.3 | Outline only |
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

- **P2.3 traits.** `Ecosystem` detects a project type and yields its dependency graph. `Detector` runs one check over a `ScanContext` and returns findings. The signatures are designed in P2.3, through an update of this document.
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
