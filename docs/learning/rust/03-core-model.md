# 03 — Modelling with types: the `tameng-core` finding model

*Plan step P2.2. Code: `crates/tameng-core/src/`. Design: [tameng-core.md](../../design/tameng-core.md).*

This note walks through the Rust ideas used in `tameng-core`, using its real code, with comparisons to Go. The thread running through all of it is one idea:

> **Make wrong code fail to compile.** Every rule that can be put into a type is a rule nobody has to remember.

## 1. Modules and the public surface

```
src/
├── lib.rs        declares the modules and re-exports the public types
├── text.rs       Text, UntrustedText, MessageId
├── ids.rs        RuleId, FindingKey, CveId, GhsaId, …
├── location.rs   ProjectPath, LineSpan, Location
├── finding.rs    Finding, Category, Evidence, Reference
├── severity.rs   Severity, CvssScore, AdvisorySeverity
├── signals.rs    Exploitation, Epss, Confidence, Scope
├── rank.rs       Priority, priority(), rank_key(), rank()
├── config.rs     Config, load_config()
├── budget.rs     BudgetLimits
├── date.rs, error.rs
└── testutil.rs   test helpers (compiled only for tests)
```

```rust
// lib.rs
mod severity;                                   // private module…
pub use severity::{CvssScore, Severity, …};     // …whose types are public
```

- `mod x;` includes the file `x.rs` as a **private** module.
- `pub use` re-exports chosen items. Users write `tameng_core::Severity`, not `tameng_core::severity::Severity`. The file layout can change without breaking other crates.
- `pub(crate)` means "visible inside this crate only". `BudgetLimits::field_mut` uses it: the config loader needs it, other crates do not.
- `#[cfg(test)] mod testutil;` exists only when compiling tests.

**Go comparison.** Go's visibility is per package, by capitalisation (`Severity` vs `severity`). Rust's is per item, with `pub`, `pub(crate)` and private, and modules nest inside a crate.

## 2. Enums that carry data

Go has no enums. You write `const ( Critical = iota; High; … )`, and any `int` can sneak in. Rust enums are a closed set of variants, and **each variant can carry its own data**:

```rust
pub enum Exploitation {
    KnownExploited { kev_date_added: Date, epss: Option<Epss> },
    NotListed { epss: Option<Epss> },
    NoCveToLookUp,
    Unavailable { reason: UnavailableReason },
    NotApplicable,
}
```

A KEV date exists **only** on `KnownExploited`. It is impossible to build a value that says "not in KEV, added to KEV on 2021-12-10". In Go you would write a struct with `IsKEV bool`, `KEVDate *time.Time` and `Reason string`, and every combination of fields would be representable, including the nonsensical ones.

This is how the design solves review finding F-16 ("absent from KEV" vs "no CVE" vs "no data"). The five facts are five variants, so code cannot confuse them.

### Exhaustive `match`

```rust
pub const fn epss(&self) -> Option<&Epss> {
    match self {
        Self::KnownExploited { epss, .. } | Self::NotListed { epss } => epss.as_ref(),
        Self::NoCveToLookUp | Self::Unavailable { .. } | Self::NotApplicable => None,
    }
}
```

- `match` must cover **every** variant. If a sixth variant is added later, every `match` without a catch-all `_` stops compiling until it is handled. The compiler finds every place that needs a decision.
- That is why the ranking tables (`severity_rank`, `category_rank`, …) list each variant explicitly instead of using `_`.
- `{ epss, .. }` takes one field and ignores the rest. `A | B` matches either pattern.

### `#[non_exhaustive]`

```rust
#[non_exhaustive]
pub enum Category { MaliciousPackage, VulnerableDependency, DependencySource, Secret, Code }
```

Other crates must include a `_ =>` arm when matching on it. Tameng can then add a category later (NFR-EXT-001) without breaking them. Inside `tameng-core` itself, matches stay exhaustive.

## 3. Newtypes: a type for each meaning

A **newtype** is a struct with one field, used to give a value a meaning and rules:

```rust
pub struct CvssScore(u8);            // tenths: 7.5 is 75
pub struct ProjectPath(String);      // relative, inside the scan root
pub struct UntrustedText(String);    // from an untrusted zone
```

The field is **private**. Outside the module, the only way to get a `CvssScore` is a constructor that checks the rules:

```rust
impl CvssScore {
    pub const fn from_tenths(tenths: u8) -> Result<Self, ValidationError> {
        if tenths > 100 {
            return Err(ValidationError::CvssScore);
        }
        Ok(Self(tenths))
    }
}
```

So **every `CvssScore` that exists is valid**. Functions that take a `CvssScore` never re-check it. This principle is often summarised as *"parse, don't validate"*: check once at the boundary, and let the type carry the proof.

The same holds for `Date` (no 30 February), `LineSpan` (start ≤ end, from 1), `CveId`, `GhsaId`, `CommitId`, and `ProjectPath` (no `..`, never absolute).

**Go comparison.** `type ProjectPath string` does not protect anything in Go, because any package can write `ProjectPath("/etc/passwd")`. The Go equivalent needs a struct with an unexported field and a constructor, which is exactly what Rust's private field gives you by default.

## 4. `UntrustedText`: a rule enforced by the compiler

ADR-008 D4 says that project data must never reach output without the sanitiser. In most languages that is a code-review rule. In `tameng-core` it is a **type rule**.

```rust
#[derive(Clone, PartialEq, Eq, Hash)]      // note: no Display, no derived Debug
pub struct UntrustedText(String);

impl fmt::Debug for UntrustedText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "UntrustedText(<{} bytes>)", self.0.len())
    }
}
```

- `println!("{text}")` needs the `Display` trait. `UntrustedText` does not implement it, so **that line does not compile**.
- `{text:?}` needs `Debug`. It is written by hand to print only the length, never the content, which might be a secret.
- There is no public method that returns the inner `String`. In P2.6, the sanitiser, which lives in the same crate, will get `pub(crate)` access.

**The proof is a test.** A doc comment can contain an example marked `compile_fail`. `cargo test` checks that it does **not** compile:

```rust
/// ```compile_fail
/// let text = tameng_core::UntrustedText::new("project data");
/// println!("{text}");
/// ```
```

A `compile_fail` test passes on *any* compile error, including a typo in the example. So there is also a normal example next to it that uses the same type and does compile. Together, the two show that the failure comes from the missing `Display`.

**Go comparison.** In Go, `fmt.Println(x)` prints any value through reflection, including unexported fields. You cannot forbid printing a type. Rust's formatting is opt-in through traits, so leaving a trait out is a real guarantee.

### `Debug` is safe for paths, but not for secrets

`ProjectPath` *does* derive `Debug`. File names are untrusted, and a malicious name could contain an ANSI escape sequence (`\x1b[2J` clears the screen). But Rust's `Debug` for strings escapes control characters, so `{path:?}` prints `\u{1b}[2J`, not the raw byte. The test `debug_escapes_control_characters` checks this. `UntrustedText` hides even that, because its content may be a secret. Escaping is not redaction.

## 5. `derive`, and why `Ord` is not derived for ranking

`#[derive(...)]` asks the compiler to write trait implementations:

| Trait | Gives you | Used for |
|---|---|---|
| `Debug` | `{:?}` | Test failure messages |
| `Clone` | `.clone()` | Copying findings in tests |
| `Copy` | Implicit copy, like an `int` | Small enums like `Severity` |
| `PartialEq`, `Eq` | `==` | Assertions |
| `Hash` | Use as a `HashMap` key | Later: deduplication |
| `PartialOrd`, `Ord` | `<`, `.cmp()`, `.sort()` | Ordering |

A **derived `Ord` on an enum follows the order of the variants in the source code**. If `Severity` derived `Ord`, its order would be `Critical < High < Medium < Low < Unknown`, and anyone reordering the variants, for example alphabetically, would silently change every report's ranking. Worse, the design puts `Unknown` between `Medium` and `Low` (decision O-1), which is not the declaration order anyway.

So the ranking uses **explicit tables**:

```rust
const fn severity_rank(s: Severity) -> u8 {
    match s {
        Severity::Critical => 0,
        Severity::High => 1,
        Severity::Medium => 2,
        Severity::Unknown => 3,
        Severity::Low => 4,
    }
}
```

Deriving `Ord` *is* used where the derived order is exactly what is meant:

- `Date { year, month, day }`: structs compare field by field, from top to bottom. Year first, then month, then day is chronological order.
- `RankKey`: its field order **is** the ranking contract of design §5.3 (§8 below).

## 6. Why integers instead of `f64`

CVSS scores (7.5) and EPSS probabilities (0.94532) look like decimals, but Tameng stores them as integers: `CvssScore(75)`, and EPSS in parts per 100,000 (`94_532`).

1. **`f64` does not implement `Ord`.** `f64::NAN` is not less than, equal to or greater than anything, not even itself, so floats have no total order. `sort()` on a `Vec<f64>` does not compile. You would need `partial_cmp(...).unwrap()`, which can panic.
2. **Exactness at the band edges.** 6.9 is Medium and 7.0 is High. As integers, 69 < 70 is exact. Parsing `"6.9"` into a float yields 6.9000000000000003552713678800500929355621337890625, which is fine here but is the kind of thing nobody should have to think about in a ranking.
3. **Same result on every platform**, which is the determinism principle of the design.

The parsers (`CvssScore::parse`, `Epss::parse_fraction`) read the digits directly and never create a float.

## 7. `Option`, and its surprising order

`Option<T>` is either `Some(value)` or `None`. Rust has no `null`: a value that might be missing **must** be an `Option`, and the compiler forces you to handle the `None` case.

`Option` derives `Ord` with **`None < Some(_)`**. For EPSS, we want the opposite: findings *with* a high score first, and those *without* a score last. Two tools from the standard library fix this:

```rust
epss: Reverse<Option<u32>>,              // in RankKey
```

`std::cmp::Reverse` flips an order. `Reverse(Some(90_000)) < Reverse(Some(50_000)) < Reverse(None)`, so the highest score comes first and a missing score comes last. That is two requirements with one wrapper.

For paths, a missing path should come after any path, but present paths should keep their normal order:

```rust
fn present_first<T>(value: Option<T>) -> (bool, Option<T>) {
    (value.is_none(), value)
}
```

Tuples compare element by element. `false < true`, so every `(false, Some(path))` sorts before `(true, None)`, and paths compare normally among themselves.

`present_first` is a **generic function**: `<T>` means it works for any type. It is used for both `Option<&ProjectPath>` and `Option<u32>`.

**Go comparison.** Go uses zero values (`0`, `""`) or pointers (`*float64`) for "missing". A zero EPSS and a missing EPSS look the same unless you remember to use a pointer and check it for `nil`. `Option` makes the difference part of the type.

## 8. Sorting with a borrowed key, and lifetimes

```rust
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct RankKey<'a> {
    priority: u8,
    exploitation: u8,
    severity: u8,
    epss: Reverse<Option<u32>>,
    confidence: u8,
    scope: u8,
    category: u8,
    path: (bool, Option<&'a ProjectPath>),
    line: (bool, Option<u32>),
    key: &'a FindingKey,
}
```

- The key **borrows** the path and the finding key (`&'a`) instead of copying their strings, so building a key allocates nothing.
- `'a` is a **lifetime parameter**. It tells the compiler that a `RankKey<'a>` must not outlive the `Finding` it borrows from. If code tried to keep a key after its finding was dropped, it would not compile, which is the same use-after-free protection as in note 00, applied to a struct.
- `pub fn rank_key(f: &Finding) -> RankKey<'_>`: here `'_` means "the lifetime of the input". Rust's *lifetime elision* rules fill it in.

Sorting:

```rust
pub fn rank(findings: &mut [Finding]) {
    findings.sort_by(|a, b| rank_key(a).cmp(&rank_key(b)));
}
```

Why not the shorter `findings.sort_by_key(rank_key)`? `sort_by_key`'s signature does not allow the key to borrow from the element it was made from. The compiler rejects it. `sort_by` compares two elements at a time, so the borrowed keys only live for one comparison. Hitting this is a common first encounter with lifetimes.

**Stable sort.** `sort_by` is *stable*: equal elements keep their input order. Because the last field, `FindingKey`, is unique, no two findings are ever equal, and the result does not depend on the input order at all. A property test checks exactly that (§11). Go's `sort.Slice` is not stable; `sort.SliceStable` is.

## 9. Errors: `Result`, `?` and `thiserror`

Fallible functions return `Result<T, E>`: `Ok(value)` or `Err(error)`. There are no exceptions.

```rust
pub fn parse_iso(text: &str) -> Result<Self, ValidationError> {
    …
    let month = u8::try_from(number(5..7)?).map_err(|_| ValidationError::Date)?;
    …
}
```

- `?` means: "if this is an `Err`, return it from the function now; otherwise unwrap the `Ok` value". It plays the role of Go's `if err != nil { return err }`, in one character.
- `map_err` converts one error type into another.
- `u8::try_from(x)` is a **checked conversion**: it fails instead of silently cutting off bits, as `x as u8` would. The cast lints in the workspace flag `as` for this reason.

`thiserror` writes the boilerplate of an error type:

```rust
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("configuration file {} has invalid TOML syntax at line {line}, column {column}", path.display())]
    Parse { path: PathBuf, line: usize, column: usize },
    …
}
```

`#[error("…")]` becomes the `Display` message. `#[source]` marks the underlying cause (for example the `std::io::Error`), so the CLI can print the chain later.

### Errors that cannot leak

`ValidationError` variants carry **no data at all**: `CveId`, `Date`, … They say *what kind* of value was wrong, never the value. The value may come from a hostile file, and ADR-008 D4.5 says errors never contain raw content.

`ConfigError` names the *setting*, never its *value*. It also refuses to repeat a key name longer than 40 characters, because a pasted secret can be a valid TOML key on its own (`sk-or-v1-… = 1`). Tests plant a canary in invalid files and assert it never appears in any message.

## 10. Configuration: walking a parsed tree with `match`

The usual Rust way to read TOML is `serde`: annotate a struct with `#[derive(Deserialize)]` and call `toml::from_str`. Tameng deliberately does **not** do that in P2.2. serde's error messages quote the offending value (`invalid type: string "sk-or-…", expected u16`), and Tameng cannot control those messages.

Instead, the file is parsed into a generic tree (`toml::de::DeTable`), and Tameng walks it:

```rust
for (key, value) in document.iter() {
    match key.get_ref().as_ref() {
        "report" => parse_report(section(value, "report", path)?, &mut config.report, path)?,
        "database" => parse_database(…)?,
        "budget" => parse_budget(…)?,
        other => return Err(unknown_key(path, "top level", None, other)),
    }
}
```

- **Matching on strings** with `match` works like Go's `switch`.
- The `toml` crate is used with `default-features = false, features = ["parse", "std"]`: only the parser, no serde and no TOML writer. **Cargo features** let you leave out parts of a crate you don't need (note 01, §8). Fewer dependencies mean less code to trust.
- `DeTable<'i>` borrows from the input text (`'i`): strings in the tree point into the original file content instead of being copied.

### Reading the file safely

```rust
let file = File::open(path)?;
let metadata = file.metadata()?;            // the opened file, not the path
if !metadata.is_file() { … }                // no directories, FIFOs, devices
check_permissions(&metadata, path)?;        // not writable by group/others
if metadata.len() > MAX_CONFIG_BYTES { … }
file.take(MAX_CONFIG_BYTES + 1).read_to_end(&mut bytes)?;   // never more than the limit
```

- Checks use the **opened file's** metadata. Checking the path and then opening it leaves a gap where the file could be swapped (a *TOCTOU* race: time of check vs time of use). This does not cover everything: see [security note 02](../security/02-attack-surface-of-a-scanner.md) §3.
- `take(n)` wraps the reader so it stops after `n` bytes, even if the file grew after the size check.
- `#[cfg(unix)]` compiles the permission check only on Unix-like systems, which covers both of Tameng's platforms. `mode() & 0o022` tests the group-write and other-write bits.

### Testing without touching the environment

`default_config_path()` reads `XDG_CONFIG_HOME` and `HOME`. Tests must not change environment variables, because tests run in parallel threads and share the environment. So the logic lives in a **pure function** that receives the values as arguments:

```rust
fn config_path_from(xdg_config_home: Option<OsString>, home: Option<OsString>, macos: bool) -> Option<PathBuf>
```

The real function only gathers the inputs. This "pure core, thin shell" split makes code testable without mocks.

## 11. Tests: examples, properties and compile failures

- **Unit tests** live next to the code in `#[cfg(test)] mod tests`. They can see private items, for example `base_priority`.
- **Table tests**: `worked_examples` is the table of design §5.2, row by row. When the design changes, the table changes with it.
- **Property tests** (`proptest`): instead of picking examples, you state a property and let the library generate hundreds of random inputs. When one fails, proptest *shrinks* it to the smallest failing case.

```rust
proptest! {
    #[test]
    fn rank_ignores_input_order(specs in vec(any_spec(), 0..40), seed in any::<u64>()) {
        // sort, shuffle, sort again: the results must be identical
    }

    #[test]
    fn order_is_total(a in any_spec(), b in any_spec(), c in any_spec()) {
        // antisymmetric, never equal, transitive
    }
}
```

These properties are what "deterministic ranking" means. Writing them as tests turns a design sentence into a check that runs on every build.

- **Doc tests**: code in doc comments is compiled and run by `cargo test`, and `compile_fail` examples must fail to compile (§4).

**Go comparison.** Go has table tests built in, and `testing/quick` or fuzzing for properties. Rust has no property testing in the standard library; `proptest` is the common choice.

## 12. Concepts introduced in this step

Modules, `pub use`, `pub(crate)` · enums with data · exhaustive `match`, `|` patterns, `..` · `#[non_exhaustive]` · newtypes with private fields; "parse, don't validate" · opting out of `Display`; hand-written `Debug` · `compile_fail` doc tests · `derive` and the trap of derived `Ord` on enums · why `f64` has no `Ord`; fixed-point integers · `Option`, its order, `Reverse` · tuples as sort keys · generic functions · lifetimes in structs (`RankKey<'a>`), elision (`'_`) · `sort_by` vs `sort_by_key`, stable sorting, total order · `Result`, `?`, `map_err`, `try_from` · `thiserror` · Cargo features to slim a dependency · TOCTOU and `take()` · `#[cfg(unix)]` · pure functions for testability · property tests with `proptest`
