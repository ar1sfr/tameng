# Design: workspace, toolchain, CI and the release-build spike

| | |
|---|---|
| **Status** | **Approved** by the owner on 2026-12-19, including the recommendations for O-1 … O-4 |
| **Date** | 2026-12-19 |
| **Plan step** | P2.1 |
| **Covers** | NFR-SELF-001, NFR-PRIV-002, NFR-DIST-001, NFR-PLAT-001, ADR-002 (licence), ADR-008 D5 (HTTP-crate confinement), review finding F-18 |

## 1. Purpose

P2.1 lays the foundation every later step builds on:

- the Cargo workspace with empty crate skeletons;
- the toolchain and lint configuration;
- the supply-chain policy (`cargo deny`);
- local and CI checks;
- licence files;
- a throwaway **release-build spike** that proves early that the hardest dependencies build and run on both targets.

P2.1 contains no Tameng functionality. Each crate's real design comes with the step that fills it (P2.2 onwards).

## 2. Repository layout

```
tameng/
├── Cargo.toml              workspace manifest (members, shared settings, lints, profiles)
├── Cargo.lock              committed: a binary project pins exact versions
├── rust-toolchain.toml     pinned Rust version
├── deny.toml               cargo-deny policy (licences, advisories, bans, sources)
├── LICENSE                 Apache-2.0 full text (ADR-002)
├── NOTICE                  third-party notices; starts minimal (ADR-002, ADR-004 A3)
├── README.md               short description, status "pre-alpha, not usable yet"
├── .gitignore
├── scripts/
│   └── check.sh            runs every local check in one command
├── .github/workflows/
│   └── ci.yml              same checks as scripts/check.sh
├── crates/                 the nine crates from plan §2.1, as skeletons
├── spikes/
│   └── build-spike/        throwaway; NOT a workspace member; deleted after P2.1
├── fixtures/               empty until P2.5
└── docs/                   (already exists)
```

Each crate skeleton contains only:

- a `Cargo.toml` that inherits shared settings from the workspace;
- a `src/lib.rs` (or `src/main.rs` for `tameng-cli`) with a crate-level doc comment.

`#![forbid(unsafe_code)]` is applied through workspace lints (§4), so no crate can override it.

## 3. Toolchain

| Item | Choice | Reason |
|---|---|---|
| Rust version | Pinned in `rust-toolchain.toml` to the current stable version (1.100.1 on 2026-12-19) | Everyone, including CI, builds with the same compiler. Updated deliberately, never implicitly. |
| Edition | 2024 | Current edition |
| Components | `rustfmt`, `clippy` | Required by the definition of done |
| Targets | `x86_64-unknown-linux-musl`, `aarch64-apple-darwin` | Plan §2.4 |
| Extra tools | `cargo-deny`, `cargo-audit` | Definition of done |

## 4. Workspace settings

**Shared package metadata** (`[workspace.package]`): version `0.0.0`, edition, `license = "Apache-2.0"`, `rust-version`, repository URL (once the repository exists).

**Shared dependency versions** (`[workspace.dependencies]`): every third-party crate is declared once at workspace level. Crates refer to it with `dep.workspace = true`, so all crates use the same version of each library.

**Lints** (`[workspace.lints]`), inherited by every crate:

- `unsafe_code = "forbid"`. Combined with the crate-level attribute this cannot be overridden.
- `clippy::all` as errors in CI.
- A small selected set of `clippy::pedantic` lints rather than the whole group. The whole group is noisy for a learner; lints are added deliberately as concepts are learned.
- `missing_docs` as a warning for public items.

**Profiles:**

| Profile | Settings | Note |
|---|---|---|
| `dev` | defaults | Fast builds while learning |
| `release` | `lto = true`, `codegen-units = 1`, `strip = true`, `panic = "abort"`, `opt-level = 3` | Starting values; **the spike measures** their effect on size and build time (learning-note correction F-28) |

## 5. Supply-chain policy (`deny.toml`)

| Section | Policy |
|---|---|
| `advisories` | Every RustSec advisory fails the check, unless it has an owner-approved exception with a reason and expiry, at most 90 days (plan, definition of done) |
| `licenses` | Allow-list compatible with Apache-2.0: Apache-2.0, MIT, BSD-2-Clause, BSD-3-Clause, ISC, Zlib, Unicode-3.0, Unicode-DFS-2016, MPL-2.0, CC0-1.0, OFL-1.1 (fonts). Anything else fails, including GPL and AGPL (ADR-002). |
| `bans` | (1) Duplicate versions of the same crate produce a warning. (2) **HTTP and TLS crates** (`ureq`, `rustls`, `hyper`, `reqwest`, `h2`, `curl`, `native-tls`, `openssl`) may only be used through `tameng-vulndb` and `tameng-ai`, using cargo-deny's `wrappers` feature. This enforces ADR-008 D5 automatically. |
| `sources` | Only crates.io. No git dependencies, no other registries. |

**Internal dependency direction** (learning note §3): `scripts/check.sh` checks with `cargo metadata` that `tameng-core` depends on no other Tameng crate, and that only `tameng-cli` depends on everything. Cargo itself cannot express this rule.

## 6. Checks: one command locally, the same in CI

`scripts/check.sh` runs, in order:

1. `cargo fmt --check`
2. `cargo clippy --workspace --all-targets -- -D warnings`
3. `cargo test --workspace`
4. `cargo deny check`
5. `cargo audit`, with the dated exceptions of `deny.toml` (`scripts/audit-exceptions.py`)
   - on Linux also `scripts/egress.sh`: a scan opens no network socket ([tameng-core §16.8](tameng-core.md); needs `strace`)
6. the internal dependency-direction check (§5)

**CI (GitHub Actions)**, once the repository exists on GitHub (open point O-1):

- the same script on `ubuntu-latest`, the tests on the musl target, and build and tests on `macos-latest` (checked to be arm64);
- `permissions: contents: read` only;
- third-party actions pinned to a full commit SHA, not a tag, because tags can be moved by whoever controls the action;
- no secrets are used in CI.

## 7. Release-build spike (F-18)

A throwaway program in `spikes/build-spike/`. It is not a workspace member, so its dependencies never enter Tameng's `Cargo.lock`.

**It must:**

1. Open an in-memory SQLite database through `rusqlite` with the `bundled` feature (C code).
2. Parse a small Java snippet with `tree-sitter` + `tree-sitter-java` (C code) and print the root node kind.
3. Make one HTTPS request with `ureq` + `rustls` to a public, project-independent URL: the OSV Maven `modified_id.csv` header only (a HEAD request).
4. Compile a short Typst document with an embedded OFL font, and write a real PDF.

**Builds and checks:**

| Target | Built on | Checks |
|---|---|---|
| `x86_64-unknown-linux-musl` | The owner's WSL2 | `file` and `ldd` show a static binary. It runs, and all four steps succeed. |
| `aarch64-apple-darwin` | A macOS machine or CI runner (open point O-2) | It runs on Apple Silicon, and all four steps succeed. |

**Recorded** in `docs/design/spike-results.md`: binary size with and without each release setting, clean build time, the C toolchain needed, and any problems found. These numbers feed the later design documents (`tameng-vulndb`, `tameng-sast`, `tameng-report`).

**Building C code for musl.** The C code needs a C compiler that targets musl. The options are:

- the distribution's `musl-tools` package (`musl-gcc`), which needs `sudo apt install`;
- `cargo-zigbuild` with Zig as the C toolchain, installed without root.

Recommendation: `musl-tools`. It is the conventional path, and the same package is used in CI. See open point O-3.

After the results are recorded, `spikes/build-spike/` is deleted. It stays in Git history as a record.

## 8. Security considerations

- **Supply chain:** `Cargo.lock` committed; registry sources restricted to crates.io; licence and advisory policy enforced; HTTP crates confined (§5).
- **CI hardening:** read-only token, actions pinned by SHA, no secrets, no `pull_request_target`.
- **The spike's network request** goes to a public data URL and carries no project data (ADR-008 D5). The spike reads no project files.
- **Nothing from office projects** enters the repository (NFR-REPO-001).

## 9. Errors and testing

- No functionality yet, so no error types. Each skeleton crate has one trivial test, so `cargo test --workspace` runs end to end.
- The checks in §6 are the tests of this step: P2.1 is done when `scripts/check.sh` passes locally (and in CI, once it exists), and the spike results are recorded.

## 10. Rust concepts introduced (learning note `docs/learning/rust/01-workspace-and-toolchain.md`)

- Cargo workspaces, `Cargo.toml` and `Cargo.lock`, and why a binary commits its lock file
- Workspace inheritance (`workspace = true`) for metadata, dependencies and lints
- Editions, `rust-toolchain.toml` and MSRV
- Crate attributes (`#![forbid(unsafe_code)]`) and lint levels
- Profiles (`dev`, `release`) and what LTO, codegen units, strip and panic strategy do
- Compilation targets, and static linking with musl
- Build scripts (`build.rs`) and the `cc` crate: how C code ends up inside a Rust binary, and why that matters for "pure Rust" claims
- Features (`rusqlite/bundled`)

## 11. Open points for the owner

| ID | Question | Recommendation |
|---|---|---|
| O-1 | When should the GitHub repository be created, under which account and name, and should it be public from the first commit? CI needs it. | Create it at the end of P2.1, public, named `tameng`. Until then, work in a local Git repository and run `scripts/check.sh` locally. I will not create or push anything without your explicit go-ahead. |
| O-2 | How is the macOS (Apple Silicon) build tested? | Through the GitHub Actions macOS runner (free for public repositories). This depends on O-1. Alternatively, a teammate's Mac. |
| O-3 | Install `musl-tools` with `sudo apt install musl-tools` on WSL2? | Yes. You run it yourself, because it needs `sudo`. |
| O-4 | Install `cargo-deny` and `cargo-audit` with `cargo install --locked`? (This builds them from crates.io into `~/.cargo/bin`.) | Yes |
