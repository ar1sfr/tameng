# ADR-001: Implementation language — Rust

| | |
|---|---|
| **Status** | Accepted |
| **Date** | 2026-12-17 |
| **Decided by** | Project owner |
| **Plan step** | P0.3 |
| **Requirements** | NFR-TECH-001, NFR-DIST-001, NFR-PLAT-001, PG-1, PG-3 |

## Context

The spec requires Tameng to be implemented in Go or Rust (NFR-TECH-001) and distributed as a single ready-to-use binary (NFR-DIST-001). It must run on Linux x86-64 (WSL2) and macOS on Apple Silicon (NFR-PLAT-001).

The project's primary goal is learning (PG-1). The owner also wants to refresh or learn Go or Rust (PG-3). There is no deadline, and depth of understanding comes before speed (spec §2.2).

The owner knows Go better than Rust, and wants to use Tameng as the vehicle for learning Rust.

## Options

### Option A — Go

**For:**

- The owner already knows it, so all effort can go into security.
- Rich security-tool ecosystem written in Go (Trivy, Grype, Gitleaks, TruffleHog, OSV-Scanner), which is useful reading material.
- Trivial cross-compilation, including macOS binaries built from Linux.
- Fast development, with no borrow checker to work through.

**Against:**

- Does not serve the owner's wish to learn Rust.
- The strongest Java parser option (tree-sitter) needs CGO, which complicates single static binaries.
- No sum types or exhaustive matching, which help when modelling syntax trees and findings.

### Option B — Rust

**For:**

- Directly serves PG-3: the owner wants to learn Rust.
- Strong fit for the hardest part of Tameng, own-code analysis (category d). Enums, pattern matching and native tree-sitter bindings suit parser and analyser work, and many modern code-analysis tools are written in Rust.
- Memory safety and data-race freedom are enforced at compile time, which is itself a security lesson.
- Produces single static binaries.

**Against:**

- Steep learning curve: ownership, borrowing, lifetimes and traits.
- Two hard subjects are learned at the same time, security and Rust, and progress may feel slower.
- Building macOS binaries from Linux is harder. This is avoided by using a macOS CI runner.

## Decision

**Rust.**

## Rationale

- Learning is the primary goal, the owner explicitly wants to learn Rust, and there is no deadline.
- Rust's strengths line up with Tameng's hardest module (category d).

## Consequences

The main risk is the double learning load. It is mitigated as follows:

- Each Rust concept is explained when it first appears in the code, and recorded in `docs/learning/rust/` with comparisons to Go.
- The code stays simple at first: cloning is acceptable, there is no async runtime, and lifetimes are used only when they are needed (plan §2.3, §2.5).
- Release builds for macOS run on a GitHub Actions macOS runner (plan §2.4).
- The architecture proposed in plan §2 is explained in `docs/learning/rust/00-architecture.md`. Individual crate choices are still decided in their own ADRs.
