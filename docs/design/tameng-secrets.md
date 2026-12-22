# Design: `tameng-secrets`, first rule

| | |
|---|---|
| **Status** | **Approved** by the owner on 2026-12-22, with [tameng-cli](tameng-cli.md) (CL-3, CL-4) |
| **Date** | 2026-12-22 |
| **Plan step** | P2.4. The full module, with its ADR-1xx and Git history, follows in P4.4. |
| **Covers** | Part of FR-SEC-001, FR-SEC-003 and FR-SEC-004 |

## 1. Purpose

One rule that goes through the whole of Tameng, from file to terminal. It finds AWS access key IDs in the files of a project.

**AWS is the first example, not the scope.** Secrets come in many kinds and occur in every language. The path built here (find files, read, search, register, report) is the same for all of them; P4.4 adds the kinds:

| How a secret is recognised | Examples | Step |
|---|---|---|
| Fixed shape | AWS key ID; GitHub token; private key; password in a URL | AWS: P2.4. Others: redacted already, reported from P4.4 |
| Name of the setting or variable | `spring.datasource.password` in `application.yml`, `DB_PASSWORD` in `.env`, `String password = "…"` in source code | P4.4 |
| Looks random | A token of an unknown provider | P4.4 |
| The file itself is exposed | `.env` that Git tracks or does not ignore (FR-SEC-007) | P4.4 |

This detector never asks which language a project uses, so it also runs without a `pom.xml`.

## 2. What is detected

An AWS access key has [two parts](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_access-keys.html): an access key **ID** and a **secret** access key. Both are needed to sign a request. The ID has a fixed beginning ([AWS list of prefixes](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_identifiers.html)):

| Prefix | Meaning |
|---|---|
| `AKIA` | Access key |
| `ASIA` | Temporary access key; also needs a session token |

The secret part has no fixed beginning, so it cannot be recognised by its shape alone. The ID is a reliable sign that a key was put into a file. The finding says exactly this, and does not claim that the ID alone gives access.

| Field | Value |
|---|---|
| Rule | `secrets.aws-access-key` |
| Severity | High, as in the answer key |
| Confidence | High if the ID stands alone; low if a letter or digit touches it, for example inside a longer code |
| Scope | Production everywhere: a real key in a test file is still a real key (tameng-core §4.4) |
| Reference | CWE-798 |

Low confidence lowers the priority by one class but still reports the match (NFR-ACC-001: recall before precision).

## 3. API and flow

```rust
pub struct SecretsDetector { /* SecretRules */ }

impl SecretsDetector { pub fn new(rules: SecretRules) -> Self; }
impl Detector for SecretsDetector { /* id "secrets", Needs::NOTHING */ }
```

For each file of the inventory:

1. Read it through `ScanEnv::read`. A file that cannot be read is recorded by the reader; continue with the next one.
2. Search it with the **shared** rules of `tameng_core::secrets`.
3. Register **every** match with the sink, of all shared rules, so the sanitiser knows it.
4. Create a finding only for `aws-access-key`, with file and line.

At the end it returns `Partial { LimitedRules }`: most rules do not exist yet (CL-3).

- The finding's key is made of the rule, the path and the line. It contains no part of the secret (tameng-core §3.5). Two keys on one line become one finding.
- The finding carries no evidence text at all, not even a snippet that no output can show. The terminal names the kind of the secret instead.
- The search works on bytes, so a file does not have to be UTF-8.
- When a limit is reached, it still registers the matches of the current file, then stops.

## 4. Security considerations

| Risk | Answer |
|---|---|
| Hostile content makes the search slow | Linear-time engine; file size and total bytes are limited |
| The secret leaks through the finding | It holds no value: only position, rule and kind |
| Very many matches | `max_findings` |

**Known limits until P4.4:** the secret access key itself is not found; files in UTF-16 are not decoded; Git history is not searched; keys split over several strings are missed; the example key from the AWS documentation is reported like a real one.

## 5. Tests

- Against the answer key: SEC-001 is found; the traps SEC-102 (`AKIA-service`) and SEC-104 (commit hash) are not. The other secret cases belong to rules of P4.4 and are listed by ID as not run, so none is forgotten.
- Line numbers with `\n` and `\r\n`, on the first line, and on a last line without a line end.
- Alone versus inside a longer code; two keys on one line; a file that is not UTF-8; an unreadable file and one that is too large.
- **Any language (FR-SEC-006):** the same key is found in `.env`, `application.yml`, a Java, a Python and a JavaScript file, in a project without a `pom.xml`.
- `Debug` of the findings contains no canary.

**ADR-008:** D1 no configuration from the project; D2 and D3 through `ScanEnv`; D4 every match is registered; D5 no network.

**Learning notes:** `docs/learning/security/05` (what makes a string a secret, false positives and negatives, why rotation comes before deletion) and `docs/learning/rust/07`.

Open points: CL-3 and CL-4 in [tameng-cli §13](tameng-cli.md).
