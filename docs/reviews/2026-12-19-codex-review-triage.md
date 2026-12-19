# Triage of the Codex design review (P1.7)

| | |
|---|---|
| **Date** | 2026-12-19 |
| **Review** | [2026-12-19-codex-design-review.md](2026-12-19-codex-design-review.md) |
| **Triage by** | Claude (assessment), project owner (decisions) |
| **Result** | All 28 findings accepted and applied; none rejected |

## Owner decisions

| Topic | Decision |
|---|---|
| Apply work packages W1–W5 | Approved, 2026-12-19 |
| F-22 — office validation results | Keep them **as local as possible**: nothing derived from office projects is committed ([ADR-006](../adr/0006-validation-plan.md) amendment A3) |
| F-19 — feasibility checkpoints inside v1 | Three checkpoints (CP-1 to CP-3) **without binding timeboxes**; hours are logged and reviewed at each checkpoint. Decided 2026-12-19, after the owner asked how this would affect the project and their learning. |

## Findings and where they were applied

| ID | Severity | Assessment | Applied in |
|---|---|---|---|
| F-1 | high | Accepted. Masking must be a shared output boundary, not a property of one field. | ADR-008 D4; spec FR-SEC-003; learning note §9 |
| F-2 | high | Accepted. OSV-Scanner's `--offline-vulnerabilities` still resolves Maven over the network; Maven runs project plugins. | ADR-006 amendment A1; ADR-005 amendment A4 |
| F-3 | high | Accepted. Account-only controls (prompt logging) and residual retention were not covered; eligibility must be checked per send on exact endpoints. | ADR-003 amendment A1–A3; spec FR-AI-002 |
| F-4 | high | Accepted. A shared bounded reader is needed. | ADR-008 D2 |
| F-5 | high | Accepted. Approved bytes must be the sent bytes; `NEED_CONTEXT` is a prompt-injection path. | ADR-008 D6; ADR-003 amendment A4; spec FR-AI-008 |
| F-6 | high | Accepted. ADR-005 wrongly derived the `<jdk>` profile JDK from the compiler target. | ADR-005 D1 corrected, amendment A1–A2; spec FR-DEP-001 |
| F-7 | high | Accepted. AC-4 needed a concrete egress matrix and tests. | ADR-008 D5; spec AC-4; plan P2.6, P6.2 |
| F-8 | high | Accepted. Project-supplied suppressions must be trusted explicitly. | ADR-008 D7; spec FR-SUP-003, FR-SUP-004; plan P5.2 |
| F-9 | medium | Accepted. AC-2 and the validation gates were inconsistent; negative cases were ungated. | Spec AC-2; ADR-006 amendment A2 |
| F-10 | medium | Accepted. | ADR-007 amendment A1; ADR-008 D4 |
| F-11 | medium | Accepted. | Plan: mandatory topics for the `tameng-secrets` design; ADR-008 D3 (budget) |
| F-12 | medium | Accepted. | ADR-004 amendment A1; plan P3.1 |
| F-13 | medium | Accepted. | ADR-004 D7 and amendment A2; spec FR-DB-005; plan P3.3 |
| F-14 | medium | Accepted. | Plan: mandatory topics for the P4.3 design |
| F-15 | medium | Accepted. | Plan: mandatory topics for the P4.2 design |
| F-16 | medium | Accepted. | Plan P2.2 (ranking contract), P5.1 |
| F-17 | medium | Accepted. | Plan P2.7 (SAST feasibility spike); mandatory topics for the `tameng-sast` design |
| F-18 | medium | Accepted. | Plan P2.1 (release-build spike); plan §2.3 |
| F-19 | medium | Accepted, with the owner's decision above. | Plan §1 "Feasibility checkpoints"; `docs/progress/work-log.md` |
| F-20 | medium | Accepted. | Spec FR-DEP-007; ADR-005 amendment A3; plan P4.1 |
| F-21 | medium | Accepted. | ADR-003 amendment A5 |
| F-22 | medium | Accepted, with the owner's decision above. | ADR-006 amendment A3; plan P6.3 |
| F-23 | medium | Accepted. | ADR-007 amendment A2–A3; spec AC-3; plan P5.3 |
| F-24 | medium | Accepted. | Spec §9.2 verification map; plan P6.1–P6.3; definition of done |
| F-25 | medium | Accepted. | Plan R-1, definition of ready, definition of done (audit exceptions) |
| F-26 | medium | Accepted. | ADR-004 amendment A3; plan P3.1, P6.1 |
| F-27 | low | Accepted. | Spec §2.4, §8, §10 heading |
| F-28 | low | Accepted. | Learning note `00-architecture.md` §§2, 5, 7, 8, 9, 10 |

## Resulting document versions

- Spec **v1.1**, plan **v1.2**.
- New: [ADR-008](../adr/0008-trust-boundaries.md).
- Amended: ADR-003, ADR-004, ADR-005, ADR-006, ADR-007 (each has an "Amendment 1" section).
