# Design: `tameng-cli`, the first end-to-end slice

| | |
|---|---|
| **Status** | **Approved** by the owner on 2026-12-22, including the recommendations for CL-1 … CL-6 |
| **Date** | 2026-12-22 |
| **Plan step** | P2.4, followed by checkpoint CP-1 |
| **Covers** | FR-GEN-001, FR-GEN-002, FR-GEN-003, part of FR-GEN-004 and FR-SEC-001, FR-SEC-003, AC-4 (scan command). FR-REP-006 moved to P5.3 (CL-6) |
| **Together with** | [tameng-secrets](tameng-secrets.md) (the detector) and [tameng-core §17](tameng-core.md) (three small additions) |

## 1. Purpose

P2.4 makes `tameng` a program that can be used: it scans a project, finds one planted secret and shows it redacted. It connects what P2.2 to P2.6 built. New behaviour is limited to arguments, terminal output and exit codes.

## 2. Commands

```
tameng scan [PATH] [--only <DETECTOR>] [--config <FILE>]
tameng --help | --version
```

| Argument | Meaning |
|---|---|
| `PATH` | Directory to scan; the current directory if left out |
| `--only` | Run one detector: `dependencies`, `malicious`, `dependency-sources`, `secrets` or `code` (FR-GEN-002) |
| `--config` | Another configuration file. Without it, the standard location is used. |

Later commands (`db update`, `deps compare`, `suppress trust`) come with their own steps.

## 3. Flow

```
arguments ─► ScanRoot::open ─► load_config ─► run_scan ─► Sanitiser ─► terminal ─► exit code
                                                 ▲            ▲
                                             detectors   all secrets found
```

Modules: `args` (what the user typed), `registry` (which ecosystems and detectors exist), `messages` (English text), `terminal` (output) and `main` (order of steps and exit code).

- `terminal` writes to any `io::Write`, so tests can check the exact text without starting a program.
- The sanitiser is created **after** the scan, because only then are all secrets known. Nothing from the project is printed before that.

### 3.1 Registry

- **Ecosystem:** a minimal Maven entry that recognises `pom.xml`. The walk needs it to recognise `target/` as build output; otherwise a copied `application.properties` in `target/classes` would be reported twice. It resolves nothing, and no detector in this step asks it to. P4.1 replaces it with `tameng-java`.
- **Detectors:** `secrets` is real. The other four are entered as *not built yet* and report "unavailable".

## 4. Output

Findings first, conclusion last, because the end is what stays visible in a terminal. Example (planned output for the `webshop` fixture):

```
P2  HIGH  AWS access key ID in a project file
    where       shop-web/src/main/resources/application.properties:4
    rule        secrets-aws-access-key    confidence: high    CWE-798
    evidence    [REDACTED:aws-access-key]
    why         An access key ID names an AWS access key. It gives access only
                together with its secret access key, which is often stored nearby.
    fix now     Check whether the secret access key was exposed too. If it may
                have been, deactivate the key in AWS and create a new one.
    fix lasting Load credentials at run time, or use an IAM role without
                long-lived keys.

Checks
  code                 not run: not built yet
  dependencies         not run: not built yet
  dependency-sources   not run: not built yet
  malicious            not run: not built yet
  secrets              partial: only some of the planned rules exist

Not entered: 1 directory (build output, version control or downloaded packages)

Review incomplete: 1 finding, but not everything was checked.
```

| Situation | Last line |
|---|---|
| Everything checked, nothing found | `No issues found. All selected checks were complete.` |
| Everything checked, findings | `N findings. All selected checks were complete.` |
| Not everything checked, nothing found | `Review incomplete: no findings so far, but not everything was checked.` |
| Not everything checked, findings | `Review incomplete: N findings, but not everything was checked.` |

- Skipped links and directories, unsupported manifests (FR-GEN-003) and dropped findings are always listed.
- **No colour and no escape sequences in this step.** The output is then the same in a terminal, a file and a CI log, and a test can require that it contains no escape byte at all.
- Findings go to standard output, errors to standard error.

## 5. Exit codes

| Code | Meaning |
|---|---|
| 0 | Everything selected was checked, and nothing was found |
| 1 | At least one finding, whether or not the review was complete |
| 2 | Tameng could not do the scan: wrong arguments, unusable directory or configuration, or output that could not be written |
| 3 | No findings, but the review is incomplete |

- **0 is the only "all clear".** A CI script that only tests for zero is therefore safe by default.
- Findings win over incompleteness: "1" always means there is something to fix. The text still says that the review was incomplete.
- 2 is also what `clap` uses for wrong arguments (tried out).
- If the reader of a pipe goes away (`tameng scan | head`), Tameng stops writing quietly and keeps the exit code of the scan. `println!` would panic here, so all output uses `write!` and handles the error.

## 6. Unfinished checks are said to be unfinished

Four of the five detectors do not exist yet, and the fifth has one rule. A plain "no issues" would be false. So:

- a detector that is not built returns `Unavailable { NotBuiltYet }`;
- `secrets` returns `Partial { LimitedRules }` until P4.4.

**Consequence:** until P4.4, no real scan ends with exit code 0. That is correct, and it needs no special case: the existing verdict handles it. Code 0 is tested with a test detector.

## 7. Arguments are not always written by the user

Arguments belong to the user zone (ADR-008 D1), but the shell fills in `tameng scan *` with **file names from the project**. An error message that repeats an argument then prints project text without the sanitiser.

Tried out with `clap` 4.6.10:

| Setup | Message for an argument containing a colour escape sequence |
|---|---|
| With the default feature `error-context` | Repeats the argument, **including the raw escape byte** |
| Without that feature | `error: unexpected argument found` |

So `error-context` stays off, and a test passes hostile arguments of every kind and searches the output. The cost: the message does not say which argument was wrong. It shows the usage line instead.

An unusable scan directory is named in the error, but through the sanitiser (`Sanitiser::argument`, tameng-core §17).

## 8. Messages

Findings carry message identifiers, not text. ADR-007 D6 puts all text into Fluent files in two languages, and that comes with the reports in P5.3. Until then, `messages` maps each identifier to English text in one `match`.

- A test checks that every identifier used by a detector has a text.
- If the configuration asks for Indonesian, or lists report formats, Tameng says on standard error that this is not available yet. It never ignores a setting silently.

## 9. Dependencies

| Crate | Version, licence | Decision |
|---|---|---|
| `clap` | 4.6.10, MIT or Apache-2.0 | Features `std`, `derive`, `help`, `usage` only: no colour, no suggestions, no `error-context` |
| `anyhow` | — | **Not used**, although the plan lists it as a candidate. It is made for passing on any error with its full text, and that text may contain a path or project content. A small `enum` with `thiserror` makes us decide for each error what is shown. |

| Option for arguments | New crates | Test program | Assessment |
|---|---|---|---|
| **`clap`, derive** (recommended) | 6 (`clap`, `clap_builder`, `clap_derive`, `clap_lex`, `anstyle`, `heck`; `syn` and `quote` are already used) | 549 KB | Help text and subcommands come from one struct. More commands follow. |
| `lexopt` | 1 | 303 KB | Smallest, but help, usage and checks are written by hand for each command |

## 10. Tests

| Test | Shows |
|---|---|
| Scan of `webshop`, compared with the answer key | SEC-001 is found, and the trap SEC-102 is not |
| Canary search over standard output and error: full scan, `--only secrets`, `--only code`, a failing detector, a partial scan | FR-SEC-003 in every run mode |
| Hostile scenes: escape sequences, secrets and non-UTF-8 bytes in file names | Nothing in the output controls a terminal |
| Hostile arguments | §7 |
| Every exit code, including a closed pipe and output that cannot be written | §5 |
| Exact expected output, written out in the test | The layout does not change by accident |
| `scripts/egress.sh` runs the real `tameng scan` instead of the example | AC-4: a scan opens no socket |

Tests set their own configuration directory, so they never read the developer's configuration.

## 11. ADR-008 compliance

| Decision | How |
|---|---|
| D1 Trust zones | Configuration only from the user zone. Arguments are not repeated (§7). |
| D2 Bounded reader, D3 Budget | Only through `ScanEnv`; the CLI opens no project file |
| D4 Sanitiser | Project text is printed only as `SafeText`. Errors are chosen one by one. |
| D5 Network | None; checked on the real program |

**Rust concepts** (`docs/learning/rust/07`): derive macros, `ExitCode`, writing to `io::Write` and why `println!` can panic, trait objects in a registry, integration tests of a program.

## 12. Refinements made during implementation (2026-12-22)

| # | Design | Implemented | Why |
|---|---|---|---|
| 1 | One line for rule, confidence and CWE | One line each, and a "Project" section with the number of files and build files | Easier to read; shows what was looked at |
| 2 | Rule `secrets-aws-access-key` | `secrets.aws-access-key` | The form that `tameng-core` already defines for rules |
| 3 | — | Dropped findings are shown as "at least N" | A check stops at the limit, so the exact number is unknown |
| 4 | — | The program's own name in help texts is fixed | Whoever starts a program can choose it |
| 5 | The egress check runs the example | It runs `tameng scan`, and requires exit code 1 | A scan that did nothing would also open no socket |

**Known limit.** `formats = ["html"]` in the configuration equals the default, so the note that reports are not available does not appear for it.

**Tests checked by breaking the code.** 16 protections were removed one at a time in a copy of the repository. 15 were caught at once. The other one, passing the secrets of the scan to the sanitiser, had no test; it has one now.

## 13. Open points for the owner

| ID | Question | Recommendation |
|---|---|---|
| CL-1 | Library for arguments? | **`clap`** with derive, without `error-context`. |
| CL-2 | Exit codes as in §5? | **Yes.** The cost: a CI script must decide for itself whether 3 is acceptable. |
| CL-3 | Do unfinished checks make the review incomplete? | **Yes.** The cost: no scan ends with 0 until the checks exist. |
| CL-4 | Which secret rules are reported now? | **Only `aws-access-key`.** The plan asks for one simple rule; AWS is our proposal, because its fixed shape makes it the easiest way to prove the whole path. It is an example, not the scope: P4.4 covers many kinds (spec FR-SEC-006). The other shared rules are still redacted. |
| CL-5 | English text in the CLI until P5.3? | **Yes.** Adding Fluent for a handful of messages would bring in a library before its design exists. |
| CL-6 | Move `--format` from P2.4 to P5.3? This changes the plan (R-2). | **Yes.** No format exists yet, so the option could only fail. FR-REP-006 is then covered by P5.3 alone. |
