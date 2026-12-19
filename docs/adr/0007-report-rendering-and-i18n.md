# ADR-007: Report rendering (HTML, Markdown, PDF, JSON, SARIF) and bilingual text

| | |
|---|---|
| **Status** | Accepted; amended 2026-12-19 (P1.7 review) |
| **Date** | 2026-12-19 |
| **Decided by** | Project owner |
| **Plan step** | P1.6 |
| **Requirements** | FR-REP-001 … FR-REP-006, NFR-DIST-001, NFR-SELF-001, NFR-PRIV-001 |

## Context

Reports are produced in HTML, PDF and Markdown, with optional JSON and SARIF, in Indonesian or English (FR-REP-*). Tameng is a single binary with no runtime prerequisites (NFR-DIST-001).

Report content is partly derived from the scanned project: file names, code snippets, dependency names and masked secrets. That content is **untrusted input** and must not be able to inject markup into any output format (NFR-SELF-001).

### Research (2026-12-19, crates.io)

| Candidate | Version / licence | Notes |
|---|---|---|
| `typst` + `typst-pdf` | 0.15.1 / Apache-2.0 | Full typesetting engine in pure Rust (layout, tables, page breaks, headers and footers). Embeddable as a library. |
| `krilla` | 0.8.2 / MIT OR Apache-2.0 | Low-level PDF graphics only; its own documentation points to Typst for document layout |
| `printpdf` | 0.13.4 / MIT AND BSD-3-Clause | Low level; manual layout |
| `genpdf` / `genpdfi` | 0.2.7 / Apache-2.0 OR MIT | Original crate unmaintained; small fork |
| Headless Chrome (HTML to PDF) | — | Requires an installed browser and runs it, so it breaks NFR-DIST-001 |
| `minijinja` | 3.1.0 / Apache-2.0 | Jinja-style templates with HTML auto-escaping |
| `fluent-bundle` (Project Fluent) | 0.16.0 / Apache-2.0 OR MIT | Mozilla's localisation system used by Firefox; stable, in maintenance mode |
| SARIF | 2.1.0 with Errata 01 (OASIS) | Standard format for static-analysis results |

## Decisions

### D1 — One report model, many renderers

All formats are rendered from a single `ReportModel`, a serde-serialisable Rust structure built once per scan in `tameng-report`. Renderers never query findings themselves, so all formats are guaranteed to show the same content.

```
Findings ─► ReportModel ─┬─► JSON      serde, versioned Tameng schema
                         ├─► SARIF     mapped to SARIF 2.1.0
                         ├─► Markdown  minijinja template + Markdown escaping
                         ├─► HTML      minijinja template + HTML auto-escaping
                         └─► PDF       Typst template + model passed as JSON data
```

The `ReportModel` includes, on top of the findings:

- the scan metadata;
- the database age per source (ADR-004 D7);
- unresolved dependencies (ADR-005 D2);
- the scope of each finding (ADR-005 D3);
- the data-source attributions (ADR-004 D4).

### D2 — PDF: Typst as an embedded library

- `typst` and `typst-pdf` compile a Typst template that is embedded in the binary.
- **Data is never interpolated into Typst markup.** The `ReportModel` is serialised to JSON and provided to the template as a virtual file. The template reads it with Typst's `json()` function, the same separation of code and data as a prepared SQL statement. This removes markup injection by construction.
- Typst compiles in a sandboxed world: only the embedded template, the JSON data and the embedded fonts are visible. There is no file-system access and no package downloads.
- Fonts are embedded and licensed under the SIL Open Font License (e.g. Noto Sans, Noto Sans Mono). The OFL notice is added to `NOTICE` (ADR-002).
- The effect on binary size is measured in P5.3 and recorded in the `tameng-report` design document.

### D3 — HTML: one self-contained, script-free file

- The template is rendered with minijinja, with **HTML auto-escaping always on**. Templates must not use the `safe` filter on any value derived from the scanned project. This is enforced by review and by a test that renders hostile input (`<script>`, quotes, entities) and asserts that it comes out escaped.
- The output is a single file with inline CSS. It has **no JavaScript and no external resources** (fonts, images or links that load automatically), so it can be opened offline, and opening it makes no network request.
- It includes `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:">`.

### D4 — Markdown

- Rendered with minijinja and a Tameng escaping filter for Markdown special characters.
- Code snippets go into fenced blocks. The fence is chosen longer than any backtick run inside the snippet, so the snippet cannot break out of it.
- Raw HTML is never emitted.

### D5 — JSON and SARIF

- **JSON** is a direct serialisation of the `ReportModel`, with a `schema_version` field. The schema is documented, and changes to it follow semantic versioning.
- **SARIF** is mapped to version 2.1.0 (Errata 01). The output is validated against the official OASIS JSON schema in tests. Rules carry CWE and, where they apply, CVE/GHSA identifiers. Secrets appear only in masked form.
- Both formats use the same masking as every other format (FR-SEC-003).

### D6 — Bilingual text with Fluent

- All text written by Tameng (report labels, section titles, summaries, explanations, mitigation guidance and CLI messages) lives in Fluent `.ftl` files, one per language (`id`, `en`). The files are embedded in the binary.
- A test asserts that **every message key exists in both languages** and that the placeholders match.
- The language is chosen with a flag or configuration. The default is English, and Indonesian is selected explicitly.
- **Upstream advisory text** (OSV/GitHub descriptions) stays in its original language, normally English. The report labels it as source text. AI translation of advisory text is **not part of v1**; if added later, it follows ADR-003.

### D7 — Templates are embedded

All templates (minijinja, Typst) and `.ftl` files are compiled into the binary. User-supplied templates are not supported in v1, because a user template could bypass the escaping rules in D3 and D4.

## Consequences

- `tameng-report` depends on Typst, the largest dependency in the project. Its version is pinned and updated deliberately, with snapshot tests (`insta`) on the outputs.
- The model-as-JSON pattern for Typst, and auto-escaping for HTML, become documented security lessons in `docs/learning/security/` (output encoding, injection by construction).
- The binary grows, because of the Typst engine and the embedded fonts. This is accepted for NFR-DIST-001, and the size is recorded.
- Indonesian reports still contain English advisory text. The report makes that explicit.

## Amendment 1 — 2026-12-19 (P1.7 review: F-10, F-23)

Source: [review](../reviews/2026-12-19-codex-design-review.md). Approved by the owner.

**A1 — Links and other active content (F-10).**

- URLs that come from the project (in snippets, configuration or POMs) are rendered as **inert text**, never as links.
- Clickable links are produced only for `https` references taken from advisory data (OSV, KEV, CWE, OWASP). They are rendered as plain anchors and never loaded automatically.
- In Markdown, project-derived text is escaped so renderers cannot auto-link it.
- SARIF artifact locations are **relative to the project root**, using `uriBaseId`.
- Terminal output is neutralised as set out in [ADR-008](0008-trust-boundaries.md) D4.

**A2 — Required content per format (F-23).**

| Format | Must contain |
|---|---|
| HTML, Markdown, PDF | Every §7 section of the spec, and every FR-GEN-004 field per finding |
| JSON | The full `ReportModel` |
| SARIF | Results with rule, CWE/CVE/GHSA, location and masked evidence; scope and confidence as result properties; suppressions as SARIF `suppressions`; scan status, partial results and unavailable checks as `invocations[].executionSuccessful` and `toolExecutionNotifications` |

**A3 — AC-3 checklist.** Each of the six combinations (HTML, Markdown and PDF, each in Indonesian and English) is generated from the same fixture scan and checked as follows:

1. All §7 sections are present, and findings are ordered by priority.
2. No message key is missing (automated test).
3. Upstream advisory text is labelled as source text.
4. The output renders with network access disabled.
5. Hostile fixture input is escaped (automated test).
6. The owner reviews it and confirms it is fit for a team discussion.
