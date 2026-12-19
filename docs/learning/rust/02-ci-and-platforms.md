# 02 — CI with GitHub Actions, and building for Linux and macOS

*Plan step P2.1. Files: `.github/workflows/ci.yml`, `rust-toolchain.toml`, `scripts/check.sh`. Design: [workspace.md](../../design/workspace.md) §6.*

## 1. CI vs CD

- **CI** (*Continuous Integration*) checks every change automatically: formatting, lints, tests and dependency policy. Tameng has this now.
- **CD** (*Continuous Delivery*) builds and publishes release artifacts (binaries, checksums). Tameng does **not** have this yet. The release pipeline is plan step **P6.1**.

## 2. Where CI is configured

GitHub runs every YAML file in `.github/workflows/`. Tameng has one: `ci.yml`.

```yaml
name: ci                      # name shown in the repository's "Actions" tab

on:                           # WHEN the workflow runs
  push:
    branches: [main]          # on every push to main
  pull_request:               # on every pull request

permissions:
  contents: read              # the CI token may only READ the repository
```

**`permissions: contents: read` is a security setting.** The automatic CI token can be given write access. With read-only access, even a compromised CI step cannot change code, create releases or delete branches. This is the principle of *least privilege*: grant only what is needed.

## 3. Jobs, runners and steps

```yaml
jobs:
  check-linux:
    runs-on: ubuntu-latest
    steps:
      # Pinned by commit SHA (v7.0.1), not by tag.
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
        with:
          persist-credentials: false
      - name: Install tools
        run: cargo install --locked cargo-deny cargo-audit
      - name: Checks
        run: scripts/check.sh

  build-macos:
    runs-on: macos-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
        with:
          persist-credentials: false
      - name: Build and test
        run: cargo test --workspace --locked
```

| Concept | Meaning |
|---|---|
| **job** | An independent unit of work. Jobs run **in parallel** on separate machines, unless one declares `needs:` on another. |
| **runner** (`runs-on`) | The machine type. GitHub hosts Ubuntu, macOS and Windows runners, free for public repositories. Each job starts on a fresh machine. |
| **step** | Either `uses:` (run an *action*, a reusable component published by someone else) or `run:` (a shell command) |

**Why the checkout action is pinned to a commit SHA.** A tag such as `@v7` can be moved by whoever controls the action's repository. If their account is compromised, the tag can be pointed at malicious code, and real supply-chain attacks on popular actions have worked this way. A commit SHA identifies exact content and cannot be moved. The comment records which version the SHA is.

**`persist-credentials: false`** stops the checkout action from leaving a git token on the runner, so later steps cannot use it.

**Few third-party actions.** `checkout` is the only one. Rust is preinstalled on GitHub's runners, and the extra tools are built from crates.io with `--locked`. Every third-party action is code from someone else running in your CI, so fewer of them means a smaller attack surface.

**One script, two places.** The Linux job runs `scripts/check.sh`, the same script you run locally. Checks are defined once, so "passes on my machine" and "passes in CI" mean the same thing.

**How the pinned compiler reaches the runner.** When `cargo` first runs inside the repository, `rustup` reads `rust-toolchain.toml` and installs exactly Rust 1.100.1, with `rustfmt` and `clippy`.

## 4. Why the Linux and macOS jobs differ

| | `check-linux` | `build-macos` |
|---|---|---|
| Runs | **All** checks: fmt, clippy, tests, `cargo deny`, `cargo audit`, dependency direction | Build and tests only |
| Reason | Formatting, lints and dependency policy give the same result on every platform, so running them once is enough | What macOS must prove is that the code builds and its tests pass on a Mac. macOS runners are also slower. |

## 5. Platform differences

| Aspect | Linux | macOS |
|---|---|---|
| Release target | `x86_64-unknown-linux-musl` | `aarch64-apple-darwin` (Apple Silicon) |
| Linking | **Fully static** with musl: `ldd` reports "statically linked" | **Dynamic, to system libraries only** (`libSystem`, `libiconv`). Apple does not support fully static binaries, but every Mac has these libraries, so the binary still needs nothing installed (NFR-DIST-001). |
| C compiler for bundled C code (SQLite, tree-sitter, ring) | `musl-gcc` from the `musl-tools` package | Apple's `clang`, preinstalled on the runner |
| Where it can be built | On Linux, including the owner's WSL2 | **On a Mac only.** Cross-compiling to macOS from Linux needs Apple's SDK, which is awkward to obtain and restricted by its licence. That is why a macOS runner is used. |
| Spike result (P2.1) | 37.3 MB, static, all checks ✅ | 30.5 MB, system libraries only, all checks ✅ |

## 6. Known gaps (to be closed in P6.1)

1. The Linux CI job builds the **default glibc target**, not musl. The static musl build has so far been verified only by the P2.1 spike on the owner's machine. Musl builds in CI arrive with the release pipeline.
2. `rust-toolchain.toml` lists the musl target, so the macOS runner also downloads the musl standard library, which it never uses. This costs a few seconds and is tidied up when release targets are configured.
3. A clean macOS release build took about 9.5 minutes in CI. Release builds will need caching.

## 7. Concepts introduced

CI vs CD · workflows, triggers (`on`) · `permissions` and least privilege · jobs, runners, steps · actions (`uses`) and pinning by SHA · `persist-credentials` · one check script for local and CI · `rust-toolchain.toml` in CI · static vs dynamic linking per platform · why macOS binaries must be built on macOS
