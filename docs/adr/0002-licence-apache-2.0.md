# ADR-002: Open-source licence — Apache-2.0

| | |
|---|---|
| **Status** | Accepted |
| **Date** | 2026-12-18 |
| **Decided by** | Project owner |
| **Plan step** | P1.1 |
| **Requirements** | Spec §2.4 (product direction), R1.5, R5.6 |

## Context

The repository will be public (R5.6). The product direction (spec §2.4) is: personal tool → tool used at the owner's office → possibly open source or a commercial service for security audits and for helping developers and companies.

The licence must therefore:

- not block adoption at the owner's office or at other companies, whose legal teams often restrict which licences may be used;
- leave room for a later commercial path;
- fit the Rust ecosystem, where most crates are permissively licensed.

*This ADR records an engineering decision. It is not legal advice.*

## Options

### Option A — Apache-2.0

Permissive. Anyone may use, modify and redistribute the code, including commercially, provided the licence and notices are kept.

- **For:** widely accepted by corporate legal teams; includes an explicit **patent grant** and patent-retaliation clause; requires modified files to carry change notices; compatible with nearly all Rust dependencies.
- **Against:** others may build a closed or paid product on Tameng without contributing back.

### Option B — MIT OR Apache-2.0 (dual)

The common convention in the Rust ecosystem.

- **For:** maximum compatibility, including with GPL-2.0-only projects.
- **Against:** the MIT path has no patent grant; two licences to explain. Tameng is an end-user tool rather than a library meant to be embedded, so the extra compatibility brings little.

### Option C — AGPL-3.0

Strong copyleft, which also covers software offered as a network service.

- **For:** prevents closed SaaS clones; enables dual licensing as a business model (with a contributor licence agreement).
- **Against:** many companies forbid AGPL software outright, which conflicts with the office-adoption step of the product direction.

### Option D — MPL-2.0

File-level copyleft: only modified Tameng files must stay open.

- **For:** a middle ground between A and C.
- **Against:** less familiar to legal teams than Apache-2.0; gives little real protection for a CLI tool.

## Decision

**Apache-2.0**, single licence.

## Rationale

- Easiest licence for the office (and other companies) to accept, which is the next step in the product direction.
- The patent grant gives users and contributors more protection than MIT.
- The commercial direction in §2.4 is a *service* (security audits, helping companies), which does not depend on a restrictive licence.

## Consequences

- At P2.1 (workspace setup) the repository gets:
  - a `LICENSE` file with the full Apache-2.0 text;
  - `license = "Apache-2.0"` in the workspace `Cargo.toml`, inherited by every crate;
  - a `cargo deny` licence policy that allows only licences compatible with Apache-2.0 for dependencies (e.g. MIT, Apache-2.0, BSD-2/3-Clause, ISC, Unicode, Zlib, MPL-2.0 as an unmodified dependency). Copyleft licences such as GPL/AGPL in dependencies are rejected by default and need a separate decision.
- A `NOTICE` file is added only if a dependency or bundled data source requires one.
- Third-party **data** used by Tameng (vulnerability databases, malicious-package lists, secret rules) has its own terms. These are checked per source in ADR-004 and in the per-module ADR-1xx records, and attribution is included where the source requires it.
- Contributions are accepted under the same licence (inbound = outbound, Apache-2.0 §5). No contributor licence agreement is needed unless the licence strategy changes.
- Changing the licence later is easiest while the owner is the only copyright holder.
