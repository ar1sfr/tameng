# Design: `tameng-core` — finding model, severity, ranking contract and user configuration

| | |
|---|---|
| **Status** | §1–§14: **Approved** by the owner on 2026-12-21, including the recommendations for O-1 … O-8. §15 (P2.3 update): **Approved** by the owner on 2026-12-21, including the recommendations for O-9 … O-11. §16 (P2.6 update): **Approved** by the owner on 2026-12-22, including the recommendations for O-12 … O-17. |
| **Date** | 2026-12-21 |
| **Plan step** | P2.2 (§1–§14), P2.3 (§15), P2.6 (§16). |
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
- **P2.6 trust foundations.** Designed in §16.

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

---

## 16. P2.6 update: file access, budget, sanitiser and honest statuses

| | |
|---|---|
| **Status** | **Approved** by the owner on 2026-12-22, including the recommendations for O-12 … O-17. |
| **Plan step** | P2.6 |
| **Covers** | ADR-008 D1–D5, NFR-PRIV-001, NFR-SELF-001, FR-SEC-003, FR-GEN-003 |
| **Corrects** | Review findings G-2 to G-9, the duplicate handling of G-12, and the CI targets and audit exceptions of G-13 |
| **Replaces** | Where §3, §6, §7, §8 or §15 say something else, this section applies. |

### 16.1 The problem in one table

| Finding | Today | After P2.6 | Section |
|---|---|---|---|
| G-2 | A directory swapped for a link during the walk leads outside the project (1,458 of 20,000 walks) | Impossible by construction: directories are opened from their parent's handle, never by path | 16.2 |
| G-3 | A configuration that links into the project is accepted; a FIFO hangs; a dangling link means defaults | Rejected; rejected without waiting; an error | 16.4 |
| G-4 | 5,000 empty directories do not count | Every directory entry counts, before it is stored | 16.3 |
| G-5 | A key name or path can carry a secret into an error or `Debug` | Raw types cannot be formatted; only the sanitiser's output can | 16.5 |
| G-6 | "Nothing found" and "could not look" are mixed up | Separate statuses and one overall verdict | 16.6 |
| G-7 | Two different non-UTF-8 names become equal | Paths keep their exact bytes | 16.2 |
| G-8, G-9, G-12, G-13 | Gaps in tests, CI and duplicate handling | Closed | 16.7, 16.8 |

### 16.2 File access by handle

**Why checking a path is not enough.** The current walk asks "is this a directory, not a link?" and then opens it *by name*. Between the two, the name can start to mean something else. This is a TOCTOU race (CWE-367). Checking more often makes the gap smaller but never closes it.

**The rule.** An open directory is a *handle*: it keeps referring to the same directory, whatever happens to its name. So:

1. The scan root is opened once and the handle is kept for the whole scan.
2. Everything below is opened **from the handle of its parent**, one name at a time (`openat`). A name is never `..` and never contains `/`.
3. Every open uses these flags:

| Flag | Effect |
|---|---|
| `O_NOFOLLOW` | Fails if the name is a symbolic link |
| `O_DIRECTORY` (directories) | Fails if it is not a directory |
| `O_NONBLOCK` (files) | A FIFO does not wait for a writer |
| `O_CLOEXEC` | Child programs do not inherit the handle |

4. For a file, the type and size are then read **from the handle** (`fstat`), so the file that was checked is the file that is read. Anything but a regular file is refused.

If a directory is swapped for a link, the open fails and the directory counts as unreadable. The scan is partial, and nothing outside was read.

**Tested before proposing it.** A prototype outside the repository ran 20,000 walks against the swap scene of P2.5, during about 23,000 swaps. It listed an outside file **0** times. The FIFO opened in microseconds and was recognised as not regular.

**Limit of the guarantee.** Hard links and bind mounts are not links in this sense: such a file really is in the project directory. Creating them needs access to the machine, not just a repository, because Git stores neither.

**New dependency: `rustix`** (1.1.6, Apache-2.0 or MIT). The standard library cannot do this on stable Rust: `std::fs::Dir` is still unstable in our pinned 1.100.1.

| Option | Assessment |
|---|---|
| **`rustix`** (recommended) | Safe functions for exactly these system calls. Adds `bitflags` and `linux-raw-sys` on Linux; `bitflags`, `errno` and `libc` on macOS. |
| `cap-std` | A complete replacement for `std::fs` built around handles. More convenient, but more code to trust than we need. |
| Check the path again after opening | No dependency, but the race stays. |
| Call `libc` ourselves | Needs `unsafe`, which the workspace forbids. |

`rustix` contains `unsafe` code itself. That is the point: the unsafe part lives in one widely used library instead of in ours.

**Types.**

```rust
/// The scan root: an open handle, plus the path for the user's own messages.
pub struct ScanRoot { /* private */ }

/// Reads files below the scan root. The only way to get project content (ADR-008 D2).
impl ScanEnv<'_> {
    pub fn read(&self, path: &ProjectPath) -> Result<FileContent, ReadError>;
}

pub struct FileContent { /* private bytes; no Display; Debug prints the length only */ }

pub enum ReadError { TooLarge, NotRegular, Unavailable, BudgetExhausted }
```

- `read` starts at the root handle and opens each component of the path as above, so it is as safe as the walk.
- It reads at most `max_file_bytes + 1` bytes. If the extra byte arrives, the file is `TooLarge`, even if it grew after its size was checked. Nothing partial is returned.
- **A failed read is recorded by the reader itself** and makes the running detector's status partial. A detector cannot forget to report it.
- Other read roots (the local Maven repository in P4.1, the Git directory in P4.4) will use the same code with their own handle. P2.6 builds the scan root only.

**One walk, shared by all.** The walk runs once. It returns the manifests and the list of files, so detectors do not walk again and all see the same project.

**Paths keep their bytes (G-7).** `ProjectPath` stores the exact name instead of a repaired one (`to_string_lossy`). Equality and order use the bytes. It loses `Display`, and `Debug` prints a placeholder.

### 16.3 What the budget counts

| Limit | Counts | Change |
|---|---|---|
| `max_entries` (was `max_files`), 200,000 | **Every** entry read from a directory: files, directories, links and others | Renamed, because the old name was wrong. Nothing has been released, so nobody's configuration breaks. |
| `max_file_bytes`, 8 MiB | One file | Enforced now |
| `max_total_bytes`, 2 GiB | All bytes read in the whole scan, by all detectors together | Enforced now |
| `max_dir_depth`, 64 | Nesting | The walk keeps one handle per level, so this also bounds open handles |
| `max_evidence_bytes`, 64 MiB (new) | Project text kept in findings | `max_findings` limits their number, not their size |

- **Counted before stored.** An entry is charged as it is read. A directory with ten million entries stops at the limit instead of filling the memory first.
- **Still deterministic.** The operating system returns names in no fixed order, so "the first 200,000" would differ between machines. If a directory does not fit in the remaining budget, its listing is **discarded as a whole**. Only the known manifest names (about 20) are then looked up in it directly. The walk stops and is partial.
- That lookup also improves G-6: a `pom.xml` in the root is found even if the root holds a million other files.
- One budget object lives in `ScanEnv` for all phases. It uses `Cell` counters, because the scan runs in one thread.

**Skipped directories.** Today every directory named `target` or `build` is skipped, wherever it is. A Java package `com.example.build` is a normal source directory and would be left out without a word, a false negative. Proposed: skip `target` and `build` **only next to a build manifest**, where they are build output. `.git`, `node_modules` and `.gradle` are always skipped. The inventory counts skipped directories, as it does links.

### 16.4 Configuration file (G-3)

The configuration belongs to the user, so links are allowed: many people keep such files in a dotfiles repository. The file it finally leads to is what counts.

1. Open without waiting (`O_NONBLOCK`), then check type, permissions and size **on the handle**.
2. Resolve the real path and confirm that it is the same file as the handle (device and inode number).
3. If the real path is inside the scan root, refuse it. This now applies to the default file as well as `--config`.
4. "Not found" means defaults only if the name itself does not exist. A dangling link is an error.

**Consequence:** scanning your whole home directory is refused if it contains Tameng's configuration. The message says so and suggests scanning the project directory.

`UnknownKey` no longer repeats the key. It gives the line and the valid settings: *"Unknown setting on line 3. Valid settings in [database]: …"*. That is safe, and more helpful.

### 16.5 The sanitiser (G-5)

**Principle: raw text has no way out.** Types with project data (`UntrustedText`, `UntrustedUrl`, `ProjectPath`, `PackageRef`, `FileContent`) have no `Display`, and their `Debug` prints a placeholder. The only type that can be printed is the sanitiser's result:

```rust
pub struct SafeText(String);                    // Display; created only by Sanitiser

impl Sanitiser {
    pub fn path(&self, path: &ProjectPath) -> SafeText;
    pub fn package(&self, package: &PackageRef) -> SafeText;
    pub fn text(&self, text: &UntrustedText) -> SafeText;
}
```

Printing a raw path becomes a **compile error**, not something a reviewer has to notice. Report crates accept `SafeText` and add their own escaping for HTML, Markdown and so on (ADR-007).

Errors follow the same rule. `DetectorError` and `EcosystemError` keep only the *kind* of an I/O error (such as "permission denied"), not the original error, whose text can contain a path.

**Steps, in this order:**

1. **Redact known values:** every secret a detector found in this scan (at least 8 characters), also in its URL-encoded form. Shorter values are not searched for, because replacing every `test` or `admin` would destroy the output.
2. **Redact by rule:** the shared rules below. The result is `[REDACTED:aws-access-key]`, never a part of the value.
3. **Check for disguise:** remove control and invisible characters and apply steps 1 and 2 again. If something matches only now, the whole text is replaced.
4. **Neutralise:** control characters, escape sequences, text-direction characters and invisible characters are written visibly, for example `\u{1b}`. Bytes that are not UTF-8 become `\xFF`, and a backslash becomes `\\`, so two different names never look the same.
5. **Shorten** to 300 characters. This comes last: shortening first could cut a secret in half, so that no rule recognises the rest.

All findings are collected before anything is printed, so step 1 knows every secret, including one that was found last.

**Shared secret rules.** They live in `tameng_core::secrets`. The sanitiser and the secrets detector (P2.4 and P4.4) use the same list, so what is detected is also redacted.

| Rule | Recognises |
|---|---|
| `aws-access-key` | `AKIA` or `ASIA` and 16 characters |
| `github-token` | `ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_` and `github_pat_` tokens |
| `private-key` | A PEM private key block, or its beginning if the end is missing |
| `url-credentials` | `user:password@` in a URL |

P4.4 extends the list. **New dependency: `regex`** (1.13.2, MIT or Apache-2.0; adds `regex-automata`, `regex-syntax`, `aho-corasick` and `memchr`). It guarantees linear time, so hostile input cannot make a rule run for hours (ReDoS, CWE-1333). It also works on bytes, so files that are not UTF-8 can be searched. P4.4 needs it in any case.

**Which project text may be shown at all?** Rules recognise secrets with a known shape. They cannot recognise that `Summer2026` is a password. So the kind of text decides:

| Kind | Example | Shown? |
|---|---|---|
| Position | Line number, rule, CWE | Yes: Tameng's own data |
| Names | Path, package, version | Yes, sanitised. Without them a finding is useless. |
| Published text | Advisory summary from OSV | Yes, sanitised |
| Source snippets | The line with the finding | **Not in P2.6.** The output says "omitted" and gives file and line. P4.5 may propose a masked form for code findings. |
| Values and free text | Configuration values, commit messages, parser messages | **Never** |

**What remains possible.** A secret without a known shape, used as a file or package name, would still be shown. We accept this and document it. The alternative is a report without locations.

### 16.6 Honest statuses (G-6)

New distinctions:

| Situation | Status |
|---|---|
| Whole tree seen, no supported manifest | `NoSupportedProject` |
| No manifest found, but the walk was incomplete | `DiscoveryIncomplete` (new) |
| Manifests found, but no dependency graph came back | `NoUsableGraph` (new) |
| Some manifests have no graph | Partial: `UnresolvedManifests { count }` (new) |
| The type of an entry could not be read | Partial: `UnreadableEntries { count }` (new; until now silently ignored) |
| Files skipped by the reader | Partial: `SkippedFiles { count }` (new) |

- `Needs` gets two independent flags: `inventory` and `dependency_graph`. A detector that needs only manifests, such as `dependency-sources`, now also becomes partial when discovery was incomplete.
- **One overall verdict.** `ScanOutcome::verdict()` returns `Complete` or `Incomplete`. It is `Complete` only if every selected detector was complete.

An incomplete scan without findings must never say "no issues". It says: **"Review incomplete: no findings so far, but not everything was checked"**, with the reasons. P2.4 gives this its own exit code, so CI scripts can tell the difference.

### 16.7 Duplicates (G-12)

Today the first finding with a key wins, so a weaker duplicate can hide a stronger one. New rule: findings with the same key are **merged**. The one that ranks higher is kept, and it gains the references of the other. The result does not depend on the order in which they arrive. A finding that only improves an existing one is accepted even when `max_findings` is reached.

### 16.8 Tests, CI and egress

**Regression tests (G-2 to G-7).** Each uses its P2.5 scene and must fail on today's code. The race test runs until a fixed number of swaps has happened and checks that swaps really took place. The canary search runs over errors, `Debug` output and sanitised text.

**Corrected old tests (G-9).** The FIFO test uses the P2.5 scene, which fails if there is no FIFO. The unreadable-directory test must create its condition or fail. The stacking test starts at P2. The runner test compares with a written-out order instead of calling `rank()`.

**Egress check (G-8).** `scripts/egress.sh` runs a program under `strace` and fails on **any** `socket` call. That covers DNS and UDP as well, because both need a socket. A small program that sends one UDP packet to the local machine is the **positive control**: if the check does not catch it, the check itself fails. Tried out: the control gives 1 socket, a walk gives 0. P2.6 runs it on an example program that scans a fixture. The CLI follows in P2.4, opening a report in P5.3, and release binaries in P6.2. It runs on Linux only.

**Network guard.** `h2` is added to `deny.toml`. Clippy forbids `std::net` types in every crate, because the dependency list cannot see the standard library. `tameng-vulndb` and `tameng-ai` get an exception when they need one.

**CI targets (G-13).** Linux also builds and tests the musl target. The macOS job checks that it really runs on arm64.

**Audit exceptions (G-13).** Exceptions are written in `deny.toml` only, with an expiry date. `scripts/check.sh` passes them to `cargo audit` and fails when one has expired.

### 16.9 Not in this step

| Topic | Step |
|---|---|
| The secrets detector, terminal output, exit codes | P2.4 |
| Read roots for Maven and Git | P4.1, P4.4 |
| `NodeId` from another graph (G-10), a new ecosystem without changing core (G-11) | P4.1 |
| Severity source, EPSS without KEV (rest of G-12) | P4.2 |
| Escaping for HTML, Markdown, PDF, JSON and SARIF | P5.3 |

### 16.10 Order of work

Each part ends with `scripts/check.sh` passing.

1. Handles, walk and byte-exact paths (G-2, G-7)
2. Budget and reader (G-4)
3. Configuration (G-3)
4. Secret rules, sanitiser and safe errors (G-5)
5. Statuses, verdict and duplicates (G-6, G-12)
6. Old tests, egress check, CI and audit exceptions (G-8, G-9, G-13)
7. Learning notes: `rust/06` (handles and `OwnedFd`, newtypes that forbid printing, `Cell`, `regex`) and `security/04` (TOCTOU, output as an attack surface, redaction and its limits)

### 16.11 ADR-008 compliance

| Decision | How |
|---|---|
| D1 Trust zones | The project cannot supply the configuration, not even through a link |
| D2 Bounded reader | §16.2. For the scan root only; other roots follow with their steps. |
| D3 Budget | §16.3. One budget for all phases. |
| D4 Sanitiser | §16.5. Stricter than required: snippets and free text are omitted. The shared rules live in `tameng-core`, which settles the question ADR-008 left open. |
| D5 Network | §16.8. No network code; now also checked for the standard library. |

### 16.12 Open points for the owner

| ID | Question | Recommendation |
|---|---|---|
| O-12 | How to open files safely? | **`rustix`.** The only option without `unsafe` in our code, without the race, and with few dependencies. |
| O-13 | Which engine for secret rules? | **`regex`**, for its guaranteed linear time. |
| O-14 | Omit project text that cannot be shown safely? | **Yes**, by kind as in §16.5: names are shown, snippets not yet, values and free text never. The cost: you open the file to see the line. |
| O-15 | Add an explicit "review incomplete" result? | **Yes.** The cost: large projects may show it more often, for example because of one file over 8 MiB. |
| O-16 | Skip `target` and `build` only next to a build manifest? | **Yes.** The cost: stray build output elsewhere is scanned too. |
| O-17 | Refuse a configuration inside the scan root, also the default one? | **Yes.** The cost: you cannot scan your whole home directory. |

### 16.13 Refinements made during implementation (2026-12-22)

| # | Design | Implemented | Why |
|---|---|---|---|
| 1 | `Needs` has the flags `inventory` and `dependency_graph` | `manifests` and `dependency_graph`. An incomplete walk makes **every** detector partial. | Every detector works on the files that were found, so none of them may claim to be complete. |
| 2 | Source snippets are not shown | A type of their own, `SourceSnippet`, that the sanitiser does not accept | Showing one by mistake does not compile. |
| 3 | Manifests without a graph are counted | `DependencyGraph::add_module` states which other manifests a graph covers | A Maven module has no graph of its own, but it is not unresolved. |
| 4 | The sanitiser knows the secrets that were found | Detectors call `FindingSink::register_secret`; `ScanOutcome::secrets` goes into `Sanitiser::new` | Works even if the finding itself was dropped at a limit. |
| 5 | — | Private keys are recognised line by line | Output may contain one line of a key block. |
| 6 | — | `FindingKey` is made of bytes | Otherwise two non-UTF-8 names would share a key (G-7). |
| 7 | Configuration errors show the path | The path as the user gave it, never where a link leads, and without control characters | A link can lead to a name that a project chose. |
| 8 | Merging keeps the finding that ranks higher | Equal ranks: the shorter dependency chain, then the remaining fields. References are sorted. | The result must not depend on the order of arrival. |
| 9 | — | Building for a platform that is not Unix is a compile error | File access depends on Unix handles, and native Windows is out of scope. |

**Known limits.** A secret that is Base64-encoded in a name is not redacted. The egress check covers the example scan until the CLI exists (P2.4). The speed was not measured (NFR-PERF-001).

**Tests checked by breaking the code.** 18 protections were removed one at a time in a copy of the repository. Each time at least one test failed.

---

## 17. P2.4 update: three additions for the CLI

| | |
|---|---|
| **Status** | **Approved** by the owner on 2026-12-22, with [tameng-cli](tameng-cli.md) |
| **Plan step** | P2.4 |

| Addition | Why |
|---|---|
| `UnavailableCheck::NotBuiltYet` | A planned detector is listed as "not run" instead of being absent (CL-3). Removed when all five detectors exist. |
| `Incompleteness::LimitedRules` | A detector with only some of its rules must not claim to be complete (CL-3). Removed in P4.4. |
| `Sanitiser::argument(&OsStr) -> SafeText` | A command-line argument can be a file name that the shell took from the project (tameng-cli §7) |

The traits, the walk, the ranking and the runner do not change.

### 17.1 Refinements made during implementation (2026-12-22)

The first real detector showed a weakness in the sanitiser of P2.6 (NFR-SELF-001).

| # | Before | Now | Why |
|---|---|---|---|
| 1 | Known secrets with the same beginning were compared one by one | A sorted map, searched for the nearest entry | 40,000 similar secrets took 6.4 s, and the time grew with the square: one 8 MB file could stall Tameng for about 20 minutes. Now under 2 s for several such files. |
| 2 | Registered secrets had no limit | Together at most `max_evidence_bytes`; beyond that the detector is partial | A hostile project could fill the memory |
| 3 | Only a complete known secret was redacted | Its first 16 bytes or more are enough | A cut-off secret is still a leak; this also bounds the search |
| 4 | Configuration errors cleaned the path of control characters only | They use `Sanitiser::argument`, which also redacts | `--config *` can be a file name from a project |
