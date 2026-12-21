# Rust learning note 00 — Tameng's architecture and why

> Part of the Rust learning track (plan §2.5, PG-3). This note explains the **proposed** architecture in
> [the implementation plan §2](../../plan/tameng-v1-plan.md). Final choices are locked through ADRs in `docs/adr/`.
> The code snippets illustrate concepts; they are not the implementation.

## 1. The big picture: Tameng as a pipeline

Tameng is a one-way flow of data:

```
 CLI  ->  Configuration  ->  Detect ecosystem (Java/Maven)
                                  |
                                  v
            Collect inputs: dependency graph, files, git history
                                  |
                                  v
            Detectors (a) (b) (c) (d)  ->  list of Findings
                                  |
                                  v
       Suppression -> Prioritisation -> (AI, optional) -> Reports
```

**Why a pipeline?** Each stage has a clear input and output, so it can be tested on its own. Replacing one stage, for example by adding a report format, leaves the other stages untouched.

## 2. A Cargo workspace with several crates

**Rust concepts**

- A **crate** is Rust's unit of compilation, comparable to a Go *module*.
- A **workspace** is a set of crates built together, sharing one `Cargo.lock`.
- Inside a crate, code is organised in **modules** (`mod`), comparable to Go *packages*.

**Why several crates instead of one crate with many modules?**

1. **Clearer boundaries.** Modules inside one crate may depend on each other in a cycle. Between crates, Cargo **rejects** cycles, and every dependency must be declared in `Cargo.toml`, so it is visible. Cargo does *not* know which direction we intend, though. A rule like "`tameng-core` must not depend on `tameng-report`" is a project convention. It is checked by a CI rule over the dependency tree, in the same way as the HTTP-crate rule in ADR-008 D5.
2. **Clear visibility.** Only items marked `pub` are visible to other crates, so each module's internals stay hidden.
3. **Learning in pieces.** Each crate is small enough to understand on its own, and its `Cargo.toml` lists exactly what it depends on.
4. **Faster builds.** Cargo recompiles only the crates that changed.
5. **Reuse.** A crate such as `tameng-sast` could later be published as a standalone library.

**The cost** is more `Cargo.toml` files and a little boilerplate. For a project of Tameng's size it is worth it.

## 3. Dependency direction between crates

```
                        tameng-cli          <- composition root: wires everything together
         ┌──────────┬──────┼───────┬─────────┬─────────┐
         v          v      v       v         v         v
   tameng-java  tameng-  tameng-  tameng-  tameng-  tameng-ai
                deps     secrets  sast     report
         │          │      │       │         │         │
         │          v      │       │         │         │
         │    tameng-vulndb│       │         │         │
         └──────────┴──────┴───┬───┴─────────┴─────────┘
                               v
                          tameng-core       <- the centre; depends on nothing internal
```

**The principle.** Every arrow points towards `tameng-core`, and `tameng-core` knows nothing about Java, reports or AI. This is **dependency inversion**: the core defines *contracts* (traits), and the other crates *fulfil* them.

**Why?** The core stays stable. Adding Node.js support means adding a `tameng-node` crate that fulfils the core's contracts, without touching the core (NFR-EXT-001).

`tameng-cli` is the only place where everything is assembled, much like the wiring done in a Go `main.go`.

## 4. Traits as plugin points

**Rust concept.** A **trait** is similar to a Go *interface*, with one important difference.

```rust
// Rust
pub trait Detector {
    fn id(&self) -> &'static str;
    fn run(&self, ctx: &ScanContext) -> Result<Vec<Finding>, DetectorError>;
}

impl Detector for SecretsDetector {   // the implementation is declared explicitly
    fn id(&self) -> &'static str { "secrets" }
    fn run(&self, ctx: &ScanContext) -> Result<Vec<Finding>, DetectorError> { /* ... */ }
}
```

```go
// Go
type Detector interface {
    ID() string
    Run(ctx *ScanContext) ([]Finding, error)
}
// any type with these methods satisfies the interface automatically
```

**The difference:**

- In Go, interfaces are satisfied **implicitly**.
- In Rust, you must write `impl Detector for X` **explicitly**. The intent is visible, and the compiler reports any missing method immediately.

**Tameng's two core traits:**

- `Ecosystem`: "recognise this project and give me its dependency graph". Java/Maven is the first implementation.
- `Detector`: "run one check and return findings".

**Static vs dynamic dispatch.** This is a key Rust idea. Tameng keeps its detectors in one mixed list:

```rust
let detectors: Vec<Box<dyn Detector>> = vec![
    Box::new(DepsDetector::new(db)),
    Box::new(SecretsDetector::default()),
    Box::new(SastDetector::default()),
];
```

- `dyn Detector` means methods are called through a virtual table at runtime (*dynamic dispatch*). This is how Go interfaces work too.
- `Box` is needed because each detector has a different size, so it is stored on the heap.
- The alternative is *generics* (`fn run<D: Detector>(d: D)`). Calls are faster because they are resolved at compile time, but one list cannot hold different types.

**Why `dyn` here?** We need a mixed list that can be filtered at runtime (FR-GEN-002: run a single detector). The cost of a virtual call is negligible compared with the work each detector does.

## 5. Data model: enums that carry data

This is one of Rust's biggest advantages over Go.

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub enum Severity { Low, Medium, High, Critical }
```

- `derive(Ord)` orders values by declaration order, so `Critical > Low` holds. This orders *severities* only. Findings need their own ordering, and `tameng-core` ended up using explicit rank tables instead (note 03).
- `derive(Serialize)` (serde) implements serde's format-independent interface. A serializer such as `serde_json` then produces the JSON, with no hand-written conversion. SARIF is a different structure, so it still needs a small mapping layer from the report model (ADR-007 D5).

```rust
pub enum Location {
    Source     { file: PathBuf, line: u32 },   // a finding in code or a secret
    Dependency { chain: Vec<String> },          // a finding in a dependency
}

match finding.location {
    Location::Source { file, line } => { /* show file:line */ }
    Location::Dependency { chain }  => { /* show the dependency chain */ }
}   // if a new variant is ever added, the compiler FORCES us to handle it here
```

**Compared with Go.** Go has no *sum types*. The usual workarounds are a struct with many optional fields, or an interface with a type switch, and the compiler checks neither for completeness. In Rust, `match` is **exhaustive**: forgetting a case means the code does not compile.

**No `nil`.** A value that may be absent is an `Option<T>` (`Some(x)` or `None`), so the compiler makes us handle the empty case. Example: `fixed_version: Option<String>`, because not every vulnerability has a fixed version yet.

## 6. Error handling: `Result` and the `?` operator

```rust
fn read_pom(path: &Path) -> Result<Pom, PomError> {
    let text = std::fs::read_to_string(path)?;   // on failure, return the error immediately
    let pom = parse(&text)?;
    Ok(pom)
}
```

The `?` operator is a compact form of the Go pattern you already know:

```go
text, err := os.ReadFile(path)
if err != nil { return nil, err }
```

**Why two error libraries?**

- **`thiserror` in library crates** (`tameng-java`, `tameng-sast`, ...). Errors are explicit `enum`s, so callers can tell error kinds apart and react differently. For example, "pom.xml is missing" is handled differently from "pom.xml is malformed".
- **`anyhow` in `tameng-cli`.** At the top level, an error only needs context before it is shown to the user; it does not need to be distinguished by kind.

This split is an idiomatic pattern in the Rust ecosystem.

## 7. Ownership inside the pipeline

This is Rust's most distinctive idea, and the most challenging one.

**The rules:**

- Every value has **exactly one owner**.
- Others may only **borrow** it: many *readers* (`&T`) **or** one *writer* (`&mut T`), never both at once.

**Applied to Tameng:**

```rust
let content: String = reader.read_to_string(&path)?; // `content` owns the file text
                                                     // (the bounded reader, ADR-008 D2)
findings.extend(check_secrets(&path, &content));     // each check only BORROWS it (&str)
findings.extend(check_xxe(&path, &content));
// the file is read once and shared by all checks without copying
```

**Why it matters:**

- **Efficient.** Large files are not copied again and again.
- **Safe.** A detector cannot secretly modify the file text, because it only borrows it for reading.

**A design decision that keeps learning manageable.** `Finding` **owns** its data (`String`) instead of borrowing it (`&str`). If findings borrowed from the file text, we would need *lifetimes* — annotations stating how long a borrow is valid — in many places. Owning the data costs a little memory and keeps the code much simpler. Lifetimes are introduced only when there is a measured need.

## 8. Synchronous, not async

**The concept:**

- `async` in Rust helps when **waiting on many I/O operations at once**, such as thousands of network connections.
- It needs something that polls the futures, in practice usually a runtime such as tokio, and makes code more complex. Calling an async function from synchronous code only creates a *future*: nothing runs until an executor drives it, and `.await` is only available inside async code. There are also extra rules about lifetimes and `Send`.

**Why Tameng avoids async:**

- Most of Tameng's work is **CPU-bound**: parsing, regex matching and code analysis. Async does not speed this up.
- There is little network access: database updates and AI requests. Synchronous calls are enough.

**When parallelism is needed, use `rayon`:**

```rust
let findings: Vec<Finding> = files
    .par_iter()                           // simply change .iter() to .par_iter()
    .flat_map_iter(|f| check_file(f))      // any function that returns findings
    .collect();
```

**Compared with Go.** Goroutines are very easy to start, but *data races* only show up at runtime (with `-race`). In Rust, the `Send` and `Sync` traits make **data races fail to compile at all**. This is what Rust calls *fearless concurrency*.

## 9. Choices that are also security lessons

| Choice | Security reason | The lesson |
|---|---|---|
| `#![forbid(unsafe_code)]` | `unsafe` switches off part of Rust's memory-safety guarantees. Tameng's own code never uses it. | Around 70% of serious vulnerabilities in C/C++ software come from memory bugs. Rust prevents these at compile time. |
| `rustls` instead of OpenSSL | A TLS implementation written in Rust, with no C code | Heartbleed (CVE-2014-0160) was a memory bug in OpenSSL |
| `quick-xml` for `pom.xml` | It does not process DTDs, so it is **immune to XXE** | XXE is one of the weaknesses Tameng itself detects (FR-CODE). We prevent it in our own code first. |
| The `regex` crate | Its engine runs in linear time, so it avoids catastrophic backtracking (ReDoS, CWE-1333). Total work still grows with input size and number of patterns, so it must be bounded | Tameng scans untrusted files. With a backtracking regex engine, a crafted file could make Tameng hang. |
| Pure-Rust dependencies where possible | Fewer C libraries means a smaller attack surface and easier static builds. Not every dependency is pure Rust: bundled SQLite and the tree-sitter Java grammar compile C code, and the P2.1 spike proves the static build early. | Reduces supply-chain risk in Tameng itself |

**Masking secrets through the type system.** This uses the *newtype* pattern:

```rust
pub struct MaskedSecret { kind: SecretKind, fingerprint: Fingerprint }

impl MaskedSecret {
    pub fn from_raw(raw: &str, kind: SecretKind, key: &FingerprintKey) -> Self {
        // keep only the kind (e.g. AwsAccessKey) and a keyed hash (HMAC)
        // the raw value is never stored in this struct, and no part of it is shown:
        // output is a complete placeholder such as [REDACTED:aws-access-key]
    }
}
```

Because the secret field of a `Finding` can only hold a `MaskedSecret`, the compiler stops a raw secret from being stored *in that field*. The principle is called *make invalid states unrepresentable*.

The type system cannot protect everything, though. A raw secret can still sit in other text, such as a code snippet shown for a different finding, a file path or an error message. That is why ADR-008 adds a second layer: **one output sanitiser** that every string passes through before any output, plus *canary tests* that plant fake secrets and assert they never appear anywhere. Types catch mistakes at compile time; the sanitiser and the tests cover what types cannot.

Two details matter for security:

- **No partial previews.** Showing even the first and last characters (`AKIA****MPLE`) leaks part of the secret and helps an attacker guess it.
- **A keyed hash, not a plain hash.** A plain SHA-256 of a short or predictable secret can be brute-forced. An HMAC with a key makes the fingerprint useless without that key. Fingerprints are used only to match suppressions and never appear in outputs.

## 10. Other technical choices

**tree-sitter for Java code (category d)**

- A regex does not understand code structure. It cannot tell a `"SELECT"` inside a comment from one inside a real query.
- tree-sitter produces a **syntax tree**. It keeps working even when the code is incomplete, and the tree can be searched with pattern-based *queries*.
- Stage 1 (pattern-based) uses tree-sitter queries.
- Stage 2 (data-flow) builds our own analysis layer on top of the tree, tracking *source → propagation → sink*. This is the part that teaches the most about how SAST works.

**Embedded SQLite (`rusqlite`, bundled)**

- The vulnerability database holds hundreds of thousands of entries, and we need to look up "package X, version Y" quickly. SQLite has indexes; a JSON file does not.
- *Bundled* means SQLite is compiled into the Tameng binary. Users install nothing extra, and the single-binary principle holds.

**Testing the Rust way**

- Unit tests live in the same file, inside `#[cfg(test)] mod tests`. Compare Go's separate `_test.go` files.
- Integration tests live in a `tests/` folder and can only use the crate's public API.
- `insta` (*snapshot tests*) stores report output, and every change to that output must be reviewed before it is accepted.

**Static binaries**

- The `musl` target produces a Linux binary that does not depend on the glibc version. It runs on any distribution, including WSL.
- For release builds, options such as `lto = true` and `strip = true` usually make the binary smaller and may make it faster. Their effect is **measured** (P2.1 spike), not assumed.

## 11. Map of Rust concepts you will learn through Tameng

| Rust concept | First appears in |
|---|---|
| Cargo, crates, modules, `pub` visibility | P2.1 workspace |
| `struct`, data-carrying `enum`, `derive`, `Option` | P2.2 finding model |
| Traits, `impl`, `dyn`, `Box` | P2.3 Ecosystem and Detector |
| `Result`, `?`, thiserror/anyhow | P2.4 CLI, P4.1 pom parsing |
| Ownership and borrowing (`&`, `&mut`) | P4.1 to P4.4, reading and scanning files |
| Iterators and closures | Everywhere, especially P4 |
| Newtypes and type-driven design | P4.4 secrets |
| Syntax trees and deep pattern matching | P4.5 and P4.6 SAST |
| `Send`/`Sync` and rayon | If parallelism is needed |
| Lifetimes | Only when there is a measured need |

---

*Revised 2026-12-19 after the P1.7 independent review (finding F-28, and F-1 for the masking section).*
