# Working rules for AI assistants on Tameng

Tameng is built **spec-first** (Spec-Driven Development). These rules apply to any AI assistant working in this repository.

## Source of truth

Read these before changing anything. They override assumptions and memory.

- `docs/spec/tameng-v1-spec.md`: what Tameng must do (requirement IDs such as `FR-SEC-003`)
- `docs/plan/tameng-v1-plan.md`: the ordered steps (`P2.2`, …), plan rules R-1 to R-6, definitions of ready and done, checkpoints
- `docs/adr/`: accepted decisions. ADR-008 (trust boundaries) applies to every module.
- `docs/design/`: per-module design documents
- `docs/reviews/`: the independent design review and its triage

## Non-negotiable process rules

1. **No code without an approved spec, plan step and design document.** An agreed idea or name is not approval. Ask.
2. **Every change maps to a plan step** (R-1). If work falls outside the plan, propose a plan/spec change first and wait for approval (R-2).
3. **A step starts only when the owner says so, and closes only after the owner's review** (R-3).
4. **Significant decisions become ADRs before implementation** (R-5). Existing ADRs are amended, not silently contradicted.
5. **Each crate needs an approved `docs/design/<crate>.md` before its code** (R-6), including its ADR-008 compliance section.
6. Present options with a recommendation, and let the owner decide. Research facts (versions, licences, APIs) from primary sources rather than memory, and cite them.

## Engineering rules

- `scripts/check.sh` must pass before a step is reported as done: fmt, clippy with `-D warnings`, tests, `cargo deny`, `cargo audit`, and the internal dependency direction.
- No `unsafe` code. No `unwrap`, `expect` or `panic` outside tests: Tameng reads untrusted input.
- Only `tameng-vulndb` and `tameng-ai` may use network or TLS crates (enforced in `deny.toml`). Scanning must never touch the network.
- All file access goes through the bounded reader, and all output through the sanitiser (ADR-008). Secret values never appear in any output.
- Dependencies come from crates.io only, with licences compatible with Apache-2.0. A new dependency is a decision: justify it.

## Data rules

- **Never** add code, data, file names, package names or screenshots from the owner's office projects to this repository (NFR-REPO-001). Fixtures are synthetic.
- Results of validation runs on office projects stay local. Nothing derived from them is committed (ADR-006 amendment A3).

## Conventions

- Repository documentation, code comments and commit messages are in **English**. Discussion with the owner is in **Indonesian**.
- Commit messages contain **no `Co-Authored-By` or other AI-attribution lines**.
- Commit or push only when the owner asks.
- Every step ends with its learning notes: `docs/learning/rust/` for each crate, and `docs/learning/security/` for each detection module. The owner is learning Rust and security engineering; explain concepts, and compare with Go where it helps.
- Hours per step go into `docs/progress/work-log.md`. These are not deadlines (plan, "Feasibility checkpoints").
