# Triage of the Codex progress review (after P2.3)

| | |
|---|---|
| **Date** | 2026-12-22 |
| **Review** | [2026-12-22-codex-progress-review.md](2026-12-22-codex-progress-review.md) |
| **Triage by** | Claude (assessment), project owner (decisions) |
| **Result** | All 20 findings accepted, two with a lower severity. Each is assigned to a plan step (plan v1.4). Update: the P2.6 findings are fixed in code (G-2 to G-7, G-9, the P2.6 parts of G-8, G-12 and G-13); the owner closed P2.6 on 2026-12-22. |

The first triage ([2026-12-19](2026-12-19-codex-review-triage.md)) recorded F-1 to F-28 as applied. This review shows that several were applied only in part. The findings below name them.

## How the findings were checked

- **Reproduced:** run against the code of commit `01773ef` with a throwaway program outside the repository.
- **Read:** the cited code or document was read and says what the review claims.
- **Judgement:** an assessment, not a defect that can be proven.

## Owner decisions

| Topic | Decision (2026-12-22) |
|---|---|
| Direction | Save the review and triage, correct the learning notes, assign the findings to plan steps, then continue with P2.5 |
| First visible result (G-19) | P2.4 includes one simple secret-detection rule with terminal output |
| Who writes detection rules (G-19) | The AI assistant, not the owner, so the code stays consistent. The owner learns through explanations, notes and review. |

## Findings

| ID | Severity (review → triage) | Checked | Assessment | Step |
|---|---|---|---|---|
| G-1 | medium | Read | Accepted. The answer key needs a schema, stable IDs, one-to-one matching and expected statuses. | P2.5 |
| G-2 | high | Reproduced (with the P2.5 scenes) | Accepted. While a directory was swapped for a link, 1,458 of 20,000 walks listed a file outside the project. Today only *names* can be collected; the same flaw would expose content once files are read. | P2.6 |
| G-3 | high → medium | Reproduced | Accepted. A default configuration that links into the scanned project is loaded, a FIFO blocks forever, and a dangling link silently means defaults. Lowered because a project cannot create that link itself. | P2.6 |
| G-4 | high → medium | Reproduced | Accepted. 5,000 empty directories with `max_files = 1` are reported as `Complete`. Lowered because the effect is resource use, not disclosure. | P2.6 |
| G-5 | high | Reproduced | Accepted. A 20-character key name shaped like an AWS key is echoed in the error, and `ProjectPath` shows its content in `Debug`. | P2.6 |
| G-6 | medium | Reproduced | Accepted. A resolver that returns no graph gives `Complete`. A walk stopped before `pom.xml` gives "no supported project". This is the silent failure P2.3 was meant to prevent. | P2.6 |
| G-7 | medium | Reproduced | Accepted. Two different non-UTF-8 names become equal `ProjectPath` values. | P2.6 |
| G-8 | medium | Read | Accepted. `h2` is in the workspace design but not in `deny.toml`; opening a report has no egress test. | P2.6; P5.3 (report viewer); P6.2 |
| G-9 | medium | Read | Accepted, with a note: `findings_are_ranked` does fail if the runner skips ranking, but it cannot detect a wrong `rank()`. | P2.6 |
| G-10 | medium | Reproduced | Accepted. An in-range `NodeId` from another graph is accepted, although the documentation promises `None`. | P4.1 |
| G-11 | medium | Read | Accepted. The requirement says "without changing the core", but a new ecosystem needs a new enum variant. | P4.1 |
| G-12 | medium | Read | Accepted. The severity source is lost, EPSS cannot be stored without KEV, and duplicates are dropped rather than merged as designed. | P2.6 (duplicates, before the first detector); P4.2 (the rest); P5.1 (validation) |
| G-13 | medium | Read | Accepted. CI does not build musl or assert arm64, and an exception in `deny.toml` does not reach `cargo audit`. | P2.6 (CI targets, exceptions); P6.1 |
| G-14 | medium | Read | Accepted. ADR-004 and ADR-008 disagree on redirects, first-update floors have no values, and the version comparator is needed before P4.2. | P3.1; comparator owner before P3.2 |
| G-15 | high | Read | Accepted. The HMAC key travels with the fingerprints, so a weak secret can be guessed offline even after it is removed from the repository. | P5.2 |
| G-16 | medium | Read | Accepted. | P5.3 |
| G-17 | high | Read (current provider behaviour not checked) | Accepted. | P5.4 |
| G-18 | high | Read | Accepted. `~/.m2` can hold both the dependency cache and credentials. | Before the first run on an office project, at the latest P6.3 |
| G-19 | medium | Judgement | Accepted, with the owner's decisions above. CP-1 expected a report that no step before P4 could produce. | P2.4 |
| G-20 | medium | Read | Accepted. Applied now to learning notes rust/00, rust/03, rust/04, security/01 and security/02. | Done |

## Questions from the reviewer

| Question | Answer |
|---|---|
| 1. Which part of P2.5 will the owner do? | None: see the decision above. |
| 2. Which result counts as the first end-to-end slice? | One secret rule on the P2.5 fixture, shown in the terminal (P2.4). |
| 3. Omit free-form project text when it cannot be shown safely? | Yes, by kind of text: names are shown sanitised, source snippets not yet, values and free text never ([design §16.5](../design/tameng-core.md), O-14). |
| 4. Is an explicit "review incomplete" result acceptable? | Yes ([design §16.6](../design/tameng-core.md), O-15). |
