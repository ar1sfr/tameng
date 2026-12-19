# 01 — Workspace, toolchain and how a Rust binary is built

*Plan step P2.1. Design: [workspace.md](../../design/workspace.md). Measurements: [spike-results.md](../../design/spike-results.md).*

This note explains the files created in P2.1: what each one does, and why. Comparisons with Go are given where they help.

## 1. `Cargo.toml` and `Cargo.lock`

| File | Role | Go equivalent |
|---|---|---|
| `Cargo.toml` | What you *want*: crate name, dependencies and their allowed version ranges (`ureq = "3"` means any compatible 3.x) | `go.mod` |
| `Cargo.lock` | What you *got*: the exact version of every crate, direct and transitive | `go.sum` plus the selected versions |

**Why Tameng commits `Cargo.lock`.** A *binary* must be reproducible: building the same commit twice should give the same dependencies. Library crates often do not commit it, because their users resolve versions themselves. Every check in `scripts/check.sh` runs with `--locked`, which fails instead of silently updating the lock file. That is a supply-chain safeguard: a dependency changes only when someone updates it on purpose.

## 2. The workspace and inheritance

The root `Cargo.toml` has a `[workspace]` section and no package of its own. Each crate in `crates/` inherits settings from it:

```toml
# crates/tameng-core/Cargo.toml
[package]
name = "tameng-core"
version.workspace = true     # take the version from the workspace
edition.workspace = true
license.workspace = true

[lints]
workspace = true             # take all lint levels from the workspace
```

- `[workspace.package]` holds the shared metadata: version, edition, licence.
- `[workspace.dependencies]` lists every third-party crate **once**, and a crate opts in with `serde.workspace = true`. All crates therefore use the same version of each library.
- `[workspace.lints]` sets lint levels for all crates at once.

**Cargo 1.100 warns about unused dependencies.** That is why the skeletons do not declare their internal dependencies yet. Each one is added when it is first used. The intended *direction* of those dependencies, for example "`tameng-core` depends on no other Tameng crate", is not something Cargo can express. `scripts/check.sh` checks it with `cargo metadata`, and fails if a crate depends on something it should not.

## 3. Editions and the pinned toolchain

- An **edition** (2015, 2018, 2021, 2024) is a set of language rules. Crates of different editions can depend on each other, so Rust can improve the language without breaking old code. Go has nothing quite like this, because it avoids breaking changes altogether.
- `rust-toolchain.toml` pins the compiler (1.100.1) and its components. `rustup` installs that exact version automatically when you build in the directory, so every machine, including CI, compiles with the same compiler.
- `rust-version = "1.100"` in `Cargo.toml` is the **MSRV** (minimum supported Rust version). Cargo refuses to build with an older compiler.

## 4. Lints: rules the compiler enforces for you

```toml
[workspace.lints.rust]
unsafe_code = "forbid"       # no `unsafe` blocks, anywhere
missing_docs = "warn"        # public items need doc comments

[workspace.lints.clippy]
unwrap_used = "warn"         # see below
cast_possible_truncation = "warn"
```

- **`forbid` vs `deny`.** `deny` makes something an error, but code can locally override it with `#[allow(...)]`. `forbid` cannot be overridden. Tameng uses `forbid` for `unsafe_code`. The crates still contain C code from dependencies (§7), but Tameng's own code stays in safe Rust.
- **`unwrap`, `expect` and `panic` as warnings.** `x.unwrap()` means "crash if this is an error or `None`". Tameng reads untrusted files. If a crafted `pom.xml` could make Tameng panic, that is a denial of service against a security tool. Errors must be returned and handled instead (`Result`, `?`). `clippy.toml` allows `unwrap` in tests, where a crash is exactly what should happen when something is wrong.
- **Cast lints.** `x as u8` silently cuts off the high bits of a larger number. These lints flag such casts, so they get replaced by checked conversions (`u8::try_from(x)?`).
- In CI, `cargo clippy -- -D warnings` turns every warning into an error. Locally they stay warnings, so you can experiment.

## 5. Profiles: debug vs release

| Setting | What it does | Measured effect (spike) |
|---|---|---|
| `opt-level = 3` | Maximum optimisation for speed | Baseline |
| `lto = true` | *Link-time optimisation*: optimises across crate boundaries at the end | Smaller (48.8 vs 52.9 MB), but the build is 2.4× slower |
| `codegen-units = 1` | Compiles each crate as one unit: better optimisation, less parallel compilation | Part of the LTO row above |
| `strip = true` | Removes debug symbols from the binary | −7 MB |
| `panic = "abort"` | A panic ends the process immediately, without unwinding the stack | Slightly smaller; matches "never panic on input" |
| `opt-level = "s"` | Optimise for size instead of speed | −17% size; the speed cost still has to be measured |

The lesson from the spike: **measure, don't assume**. The first version of the architecture note claimed these flags make a binary "smaller and faster". The size part is true; the speed part was not measured, so it was not a fact.

## 6. Targets and static linking (musl)

A *target* is the platform a binary runs on, e.g. `x86_64-unknown-linux-gnu`.

- **glibc** (the `-gnu` target) is the standard C library on most Linux systems. A glibc binary is *dynamically linked*: it loads `libc.so.6` at runtime, and it can fail on a system with an older glibc.
- **musl** (the `-musl` target) is a small C library designed for static linking. The whole program, C library included, goes into one file. `ldd` on the spike binary prints `statically linked`, so it runs on any x86-64 Linux, WSL included.
- In Go, `CGO_ENABLED=0` gives this almost for free, because Go does not need libc. Rust uses libc, so it needs a musl target. When C code is involved, it also needs a C compiler that targets musl: `musl-gcc`, from the `musl-tools` package.

## 7. Build scripts: how C code ends up inside a Rust binary

Some crates contain C code: SQLite in `rusqlite` (with the `bundled` feature), the Java grammar in `tree-sitter-java`, and cryptography in `ring` or `aws-lc`. They compile it with a **build script**, `build.rs`. Cargo runs this small Rust program *before* compiling the crate, and it usually calls the `cc` crate to invoke the C compiler.

Three consequences:

1. **`forbid(unsafe_code)` has limits.** It covers Tameng's code, not the C code inside dependencies. Memory-safety bugs in that C code are still possible. The defence is choosing well-maintained dependencies and keeping them updated (`cargo audit`).
2. **Build scripts run code at build time.** A malicious dependency could do harm through `build.rs`, before your program even runs. This is one reason for the supply-chain policy in `deny.toml` (crates.io only, reviewed additions).
3. **"Pure Rust" is a claim to check, not to assume.** The spike found that `ureq`'s default TLS uses **aws-lc**, a large C library. Switching to the `ring` provider removed it.

## 8. Features: optional parts of a crate

Crates can make parts optional with **features**:

```toml
rusqlite = { version = "0.44", features = ["bundled"] }   # compile SQLite in
ureq = { version = "3", default-features = false,
         features = ["rustls-no-provider", "rustls-webpki-roots", "gzip"] }
```

- `default-features = false` switches off whatever the crate enables by default (for `ureq`, the aws-lc TLS backend). You then enable only what you need.
- `cargo tree -e features -i <crate>` explains *why* a crate is in your build. That command is how aws-lc was traced back to `ureq`'s default features.

## 9. `cargo deny`: policy for dependencies

`deny.toml` enforces rules on the whole dependency tree:

- **advisories**: known vulnerabilities (RustSec database);
- **licenses**: only licences compatible with Apache-2.0;
- **sources**: only crates.io;
- **bans**: specific crates are forbidden, except through allowed "wrappers".

Tameng uses bans to enforce [ADR-008](../../adr/0008-trust-boundaries.md) D5: HTTP and TLS crates may only be used by `tameng-vulndb` and `tameng-ai`. The rule was tested by adding `ureq` to `tameng-sast` in a scratch copy. `cargo deny` failed with `error[banned]`. Turning an architecture rule into an automated check means it cannot be broken by accident.

## 10. Concepts introduced in this step

`Cargo.toml` / `Cargo.lock` · `--locked` · workspaces and inheritance · editions · `rust-toolchain.toml` · MSRV · lint levels (`allow`, `warn`, `deny`, `forbid`) · clippy · profiles (LTO, codegen units, strip, panic strategy) · targets · glibc vs musl · static linking · `build.rs` and the `cc` crate · features and `default-features` · `cargo tree` · `cargo deny` · `cargo audit`
