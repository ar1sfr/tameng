# 05 — Testing with fixtures: test-only crates, `Drop`, serde and threads

*Plan step P2.5. Code: `crates/tameng-fixtures/`. Design: [fixtures.md](../../design/fixtures.md).*

P2.2 and P2.3 tested Tameng with small values made inside each test. P2.5 builds whole projects to test against, so the test code becomes a crate of its own.

## 1. A crate that never ships

Cargo knows three kinds of dependencies:

| Section | Used by | In the released binary |
|---|---|---|
| `[dependencies]` | The crate itself | Yes |
| `[dev-dependencies]` | Its tests and examples | No |
| `[build-dependencies]` | Its build script | No |

`tameng-fixtures` creates links, FIFOs and fake secrets. None of that belongs in a scanner, so other crates may use it only as a dev-dependency. Cargo does not enforce this, so `scripts/check.sh` does: it reads `cargo metadata`, where each dependency has a `kind` (`null`, `"dev"` or `"build"`).

**Compared with Go.** Go puts helpers in `_test.go` files or an `internal/testutil` package, and only what `main` imports is linked. Rust makes the difference explicit in the manifest.

**The judge knows nothing about the judged.** The crate depends on no Tameng crate. It has its own small `Severity` and `Observed` types, and tests convert into them. If it reused `tameng_core::Severity`, a mistake there could be on both sides of the comparison and cancel out.

## 2. `Drop`: cleanup you cannot forget

```rust
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}
```

`drop` runs when the value goes out of scope: at the end of the function, on an early `return`, on `?`, and in a failing test. In Go you must remember `defer os.RemoveAll(dir)` at every call site. In Rust the type remembers. This pattern is called **RAII**: owning the value *is* owning the resource.

Two traps:

- **`let _ = TempDir::new()?;` deletes the directory immediately**, because `_` does not bind the value. `let _dir = …` keeps it until the end of the scope.
- **The owner must live long enough.** `WrittenFixture` therefore contains its `TempDir`. As long as you hold the fixture, its files exist.

`drop` cannot return an error, so `let _ =` says openly that a failure is ignored.

## 3. serde: from text to types

`tameng-core` reads TOML by hand, because its messages must never quote a user's file. The answer key is our own text, so here `serde` does the work:

```rust
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Case {
    pub id: String,
    pub severity: Option<Severity>,   // may be absent
    pub at: Place,
    // …
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum Place {
    File { path: String, line: u32, contains: String },
    Dependency { package: String, version: String, advisories: Vec<String> },
    // …
}
```

- `derive(Deserialize)` generates the parsing code at **compile time**. Go's `encoding/json` does the same job at run time, with reflection.
- `tag = "kind"` picks the enum variant from a field: `{ kind = "file", … }` becomes `Place::File`. An enum with data maps naturally to such a format.
- `deny_unknown_fields` turns a typo into an error. Without it, serde ignores unknown fields, and `sverity = "high"` would silently check nothing.

Rules that types cannot express come after parsing, in `check()`: unique IDs, and "a finding needs a severity, a trap has none".

## 4. Threads: racing on purpose

To test a race, something must change the file system *while* the walk runs:

```rust
let stop = Arc::new(AtomicBool::new(false));
let stopped = Arc::clone(&stop);
let thread = std::thread::spawn(move || {
    while !stopped.load(Ordering::Relaxed) {
        // swap the directory for a link, and back
    }
});
```

- **`Arc`** (atomically reference-counted) lets two threads own one value. `Arc::clone` copies the pointer, not the value.
- **`AtomicBool`** can be changed through a shared reference from several threads. It is the thread-safe relative of `Cell` from note 04. Trying this with `Cell` does not compile, because `Cell` is not `Sync`. That is what "data races are compile errors" means in practice.
- **`move`** gives the closure ownership of what it uses, because the thread may outlive the function that started it.
- **`Drop` stops the thread:** it sets the flag and calls `join()`, so no test leaves a thread behind.

Note what the compiler does *not* prevent. A race in the **file system** is outside the program, so Rust's guarantees do not cover it. In a trial run, 1,458 of 20,000 walks were fooled.

## 5. Matching: a small algorithm

"Each finding belongs to at most one case" sounds trivial until two cases are close together. Cases are on lines 3 and 5, findings on lines 4 and 1, and two lines of distance are allowed:

```
case 3 ── finding 4      finding 4 is near both cases
case 3 ── finding 1      finding 1 is near case 3 only
case 5 ── finding 4
```

If case 3 grabs finding 4 first, case 5 gets nothing. `place_nearby` solves this by asking the holder to move: case 5 wants finding 4, case 3 moves to finding 1, and both are found. This is called an **augmenting path**, the core of *bipartite matching*. Recursion makes it short: "can the current holder be placed elsewhere?" is the same question again.

## 6. Test the tests

A test that cannot fail is worse than none, because it looks like protection. Three habits from this step:

- **A guard against searching for nothing.** `assert_no_canary` panics if the list of canaries is empty.
- **Helpers fail, they do not skip.** If `mkfifo` is missing, the test stops with an error. The first version in P2.3 ignored this, and would have passed without a FIFO.
- **Break it on purpose.** Before this step was reported as done, seven deliberate faults were introduced one at a time (a shifted line, a wrong tolerance, a disabled search, and others), and each one made a test fail. This is **mutation testing**, done by hand.

`#[should_panic(expected = "…")]` marks a test that must panic, with a given text in the message.

## 7. Exercises

1. In `Place`, remove `deny_unknown_fields`. Which test fails?
2. Replace `let written = …` with `let _ = …` in a test that reads files. What happens, and why?
3. Replace `AtomicBool` with `Cell<bool>` in `swap_repeatedly` and read the compiler error.
