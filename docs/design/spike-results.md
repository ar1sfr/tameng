# Release-build spike results (P2.1)

| | |
|---|---|
| **Date** | 2026-12-19 |
| **Design** | [workspace.md](workspace.md) §7, review finding F-18 |
| **Code** | `spikes/build-spike/`, `spikes/build-spike-lean/` (throwaway; removed after this record, available in commit `131c78e`) |
| **Status** | **Done.** Linux/WSL2 (musl, static) verified locally; macOS Apple Silicon verified in CI (run 50479399824, 2026-12-19). |

## What was tested

Each spike binary does four things that represent Tameng's hardest dependencies:

1. Opens an in-memory SQLite database (`rusqlite`, bundled: C code).
2. Parses a Java snippet (`tree-sitter` + `tree-sitter-java`: C code).
3. Makes an HTTPS HEAD request to a public OSV data URL (`ureq` + `rustls`). No project data is sent.
4. Compiles a Typst template to a PDF, with the data passed as JSON (ADR-007 D2).

Machine: owner's WSL2, 14 cores, 19 GB RAM. Toolchain: Rust 1.100.1. C toolchain for musl: `musl-tools` (`musl-gcc`).

## Results

| Build | Target | Size | Clean build time | Linkage | All 4 steps |
|---|---|---|---|---|---|
| `build-spike` (aws-lc, all typst-assets fonts) | x86_64 glibc | 48.8 MB | 223 s (peak RAM 2.7 GB) | dynamic (glibc) | ✅ |
| `build-spike` | **x86_64 musl** | 48.7 MB | 195 s | **static** | ✅ |
| `build-spike-lean` (ring, one OFL font) | **x86_64 musl** | **37.3 MB** | 223 s | **static** | ✅ |
| `build-spike-lean` | **aarch64 macOS** (GitHub runner `macos-26-arm64`) | **30.5 MB** | 563 s (CI runner) | system libraries only: `libSystem`, `libiconv` | ✅ |

**Release-setting variants** (`build-spike`, glibc):

| Variant | Size | Build time |
|---|---|---|
| Chosen profile (`lto`, `codegen-units=1`, `strip`, `opt-level=3`, `panic=abort`) | 48.8 MB | 223 s |
| Without LTO (`codegen-units=16`) | 52.9 MB | 92 s |
| Without strip | 55.9 MB | 218 s |
| `opt-level = "s"` | 40.3 MB | 174 s |

**Where the size comes from** (`build-spike-lean`, musl, ELF sections): code `.text` 21.1 MB, read-only data `.rodata` 9.7 MB, other sections about 4 MB.

`cargo bloat` on the first spike puts Typst at the top of the code size: `typst_library` 3.9 MB, layout, a WebAssembly runtime for plugins (`wasmi`), citations (`hayagriva`, `citationberg`), PDF and image decoders (`hayro`, `zune-jpeg`, `image`), SVG (`resvg`) and syntax highlighting (`syntect`). Most of these are parts of Typst that Tameng does not need, but they cannot be switched off.

## Findings

1. **Static musl builds work** with all three C-code dependencies. `ldd` reports "statically linked", and the binary runs without any runtime.
2. **`ureq`'s default TLS backend is aws-lc** (`aws-lc-sys`: a large C library, 1.3 MB of code). With `rustls` + **`ring`** (`default-features = false`, explicit provider), it builds and works on musl. aws-lc disappears from the dependency tree, and the build is simpler. → **Recommendation for the `tameng-vulndb` / `tameng-ai` design: use `ring`.**
3. **The lean build is 11.4 MB smaller.** aws-lc accounts for roughly 1.3 MB of that, so embedding all `typst-assets` fonts costs **about 10 MB**. Tameng will embed only the fonts it uses (ADR-007 D2).
4. **Typst is the dominant size cost.** A Tameng binary with PDF support is expected to be **about 35–40 MB**. This is accepted under ADR-007 ("the binary grows"). If it becomes a problem later, `opt-level = "s"` saves about 17% at some speed cost, which needs measuring on real workloads.
5. **Typst data-as-JSON pattern confirmed.** Hostile strings such as `#panic("injected")` and `#import "/etc/passwd"` were rendered as text. The document compiled normally, and nothing was executed or read (ADR-007 D2).
6. **Build cost.** A clean release build takes 3–4 minutes and up to 2.7 GB of RAM. Debug builds are much faster (about 55 s clean, seconds incremental). This matters for CI time, not for day-to-day learning.
7. **Open point for the `tameng-vulndb` design:** `rustls` with `webpki-roots` trusts a bundled set of public CAs. On an office network with **TLS inspection** (a corporate proxy that re-signs HTTPS), `tameng db update` would fail. The options to decide later are the platform verifier (`rustls-platform-verifier`, which uses the OS trust store) or a user-supplied CA file.

8. **macOS works.** On macOS, binaries always link the system library (`libSystem`), because Apple does not support fully static binaries. That is expected and fine, since every Mac has it. `libiconv` is also a system library. Nothing else is needed at runtime, so NFR-DIST-001 holds on macOS as well.
9. **CI build time on macOS is about 9.5 minutes** for a clean release build. Release builds in CI should use caching (decided in P6.1).

## Closure

All targets are verified. `spikes/` and the temporary `spike-macos` CI job were removed after this record (they remain in Git history, commit `131c78e`).
