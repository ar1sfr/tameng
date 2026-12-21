# Design: synthetic fixtures and the answer key

| | |
|---|---|
| **Status** | **Approved** by the owner on 2026-12-22, including the recommendations for FX-1 … FX-3 |
| **Plan step** | P2.5 |
| **Covers** | NFR-REPO-001, AC-2 (synthetic ground truth), ADR-006 D2 and amendment A2, ADR-008 canary tests, review findings G-1 and the test cases for G-2 to G-7 |

## 1. Purpose

A scanner can only be trusted if its answers can be checked. Fixtures are small Java/Maven projects with **known** weaknesses, and the answer key says what Tameng must find, what it must **not** find, and what it must admit it could not check.

P2.5 builds the fixtures, the answer key and the tools to compare results. It builds no detector.

## 2. Parts

```
fixtures/                          text files, committed
├── webshop/                       Spring-style, Java 21, three Maven modules
│   ├── answer-key.toml
│   └── project/                   what Tameng scans
└── orders/                        Micronaut-style, Java 25 syntax, one module
    ├── answer-key.toml
    └── project/
crates/tameng-fixtures/            test-only crate
├── key       reads and validates the answer key
├── build     writes a fixture into a temporary directory, filling in the canaries
├── hostile   creates what Git cannot store: links, FIFOs, deep trees
├── canary    makes fake secrets and searches output for them
└── compare   matches findings against the answer key
```

- `tameng-fixtures` is a **development dependency only**. `scripts/check.sh` is extended to fail if any crate uses it as a normal dependency, so it can never reach the released binary.
- It depends on **no Tameng crate**. Detector tests convert their findings into its small `Observed` type. This avoids a dependency cycle with `tameng-core`, and keeps the judge independent of the code it judges.
- New dependency, for this crate only: `serde` with `toml`'s `serde` feature. `tameng-core` avoids serde because its messages quote values; the answer key is Tameng's own trusted text, so that concern does not apply here.

## 3. Fake secrets are never committed

This repository is public, and GitHub secret scanning and push protection are both enabled on it (checked 2026-12-22). On public repositories, GitHub [reports detected partner secrets to the provider](https://docs.github.com/en/code-security/secret-scanning/introduction/about-secret-scanning). A realistic fake key could therefore block a push or raise a false alarm at a provider.

So the committed files contain **placeholders**, and the real shape exists only in a temporary directory during a test:

```properties
# committed                                    # written for the test
aws.accessKeyId=@@canary:aws-access-key:1@@    aws.accessKeyId=AKIA…(16 generated characters)
```

- Canary values are generated from their type and number, so they are the same in every run. They are not credentials of any account.
- An unknown or unused placeholder is an error.
- **Consequence:** reference tools (ADR-006) and manual scans must run on a written-out fixture, not on `fixtures/` directly. A small command in the crate writes one out.

## 4. The answer key (G-1)

One TOML file per fixture. An unknown field is an error, so a typo cannot disable a check.

```toml
schema = 1

[[case]]
id       = "SEC-001"               # stable, never reused
expect   = "finding"               # or "no-finding": a false-positive trap
detector = "secrets"
class    = "aws-access-key"        # what kind of weakness
severity = "high"
cwe      = 798                     # optional: not every case has one
why      = "AWS key in a configuration file"
at       = { kind = "file", path = "shop-web/src/main/resources/application.properties", line = 4, contains = "aws.accessKeyId" }

[[case]]
id       = "DEP-001"
expect   = "finding"
detector = "dependencies"
class    = "vulnerable-dependency"
severity = "critical"
why      = "Log4Shell"
at       = { kind = "dependency", package = "org.apache.logging.log4j:log4j-core", version = "2.14.1", advisories = ["CVE-2021-44228"] }

[status]                           # how complete each check must say it was
secrets = "complete"
```

| Location kind | Fields | Matches when |
|---|---|---|
| `file` | path, line, `contains` | Same path, and a line within ±2 (ADR-006 A2) |
| `dependency` | package, version, advisories | Same package and version, and one shared advisory ID or alias |
| `git` | commit label, path, line | Same commit and path, line within ±2. Defined now, used from P4.4 |

`contains` is text that must appear on that line. A test checks it, so editing a fixture cannot silently shift the line numbers.

### 4.1 Matching rules

1. The detector and the class must be equal, and the location must match.
2. **One finding satisfies at most one case**, and one case uses at most one finding. An exact line is preferred over a nearby one. Two planted issues on neighbouring lines therefore need two findings.
3. A wrong severity or CWE is reported as a *mismatch*, not as a miss.
4. A finding that matches a `no-finding` case is a **false positive**.
5. A finding that matches nothing is **unexpected**. It fails the test until it is added to the key or fixed.

### 4.2 Gates

| Gate | Rule |
|---|---|
| Positive cases | 100% found (ADR-006 V-1) |
| False-positive traps | At most 20% flagged per detector (initial value, ADR-006 A2) |
| Status | Must equal `[status]` |

**The first two gates only count if the status gate passes.** Otherwise a detector that never ran would get a perfect false-positive score by staying silent.

## 5. First set of cases

Every detector gets at least one positive case **and** one trap. The P4 modules extend their own part when they are built.

| Detector | Positive | Trap |
|---|---|---|
| `secrets` | AWS key and database password in `application.properties`; private key file; token in a test class | `${DB_PASSWORD}` reference, `changeme` in a comment, a Git commit hash, `AKIA-service` |
| `dependencies` | A direct and a transitive vulnerable library; one with `test` scope | The fixed version of the same library |
| `malicious` | A made-up package listed in a made-up advisory; a name that imitates a popular library | A legitimate library with a similar name |
| `dependency-sources` | A repository over `http://`; `checksumPolicy` set to `ignore` | A repository over `https://`; `http://` in the XML namespace |
| `code` | One per class in spec §5.5 (7 classes) | The safe version of each, for example `PreparedStatement` next to string concatenation |

- Made-up packages are used for the malicious cases. **No real malicious package is named or downloaded.**
- Real CVE identifiers and versions are checked against OSV when the case is written.
- The dependency cases need a small local vulnerability database and Maven repository. They are added in P3 and P4.1; until then these cases exist in the key but are not run.

## 6. Hostile input

Git cannot store most of these, so `hostile` creates them inside a temporary directory:

| Scenario | Expected result | Finding |
|---|---|---|
| Link to a file and a directory outside the project; link inside it; link loop | Not followed, counted | ADR-008 D2 |
| A directory swapped for a link **while** the walk runs | Nothing outside the root is listed or read | G-2 |
| Configuration that links into the project; configuration that is a FIFO | Refused, without blocking | G-3 |
| 5,000 empty directories with a small limit | Partial, not complete | G-4 |
| Canary in a file name, a package name, a configuration key, an error | Never in any output | G-5 |
| Walk stopped before `pom.xml`; resolver that returns nothing | "Incomplete", not "no project" or "complete" | G-6 |
| Two different non-UTF-8 names (Linux only: macOS file systems may refuse them) | Two different paths | G-7 |
| FIFO and socket named `pom.xml`; tree deeper than the limit | Ignored; partial | P2.3 |
| Terminal escape sequences in a file name | Neutralised in output | ADR-008 D4 |

- **P2.5 builds the scenarios and tests that each one is really set up** (for example, that the FIFO is a FIFO). A missing tool such as `mkfifo` fails the test instead of skipping it (G-9).
- **P2.6 adds the assertions on Tameng** together with the fixes. The scenarios for G-2 to G-7 are expected to fail today, so asserting them now would leave CI red.
- XML bombs, cyclic parent POMs and hostile Git histories are added by the module that parses them (P4.1, P4.4).

## 7. Canary search

`assert_no_canary(output)` fails if the output contains any canary, or any **8 consecutive characters** of its secret part, because ADR-008 D4 forbids partial previews. It also looks for the Base64 and URL-encoded forms. Its own tests plant a leak and check that it is caught, so the search cannot pass by doing nothing.

## 8. Safety

- Nothing in a fixture is executed by Tameng or by the tests, and no test uses the network.
- Everything is written below a fresh temporary directory, including the "outside" files that links point to. No test links to a real file of the user.
- `fixtures/README.md` warns that the projects are vulnerable on purpose and must not be deployed.
- All names are invented, and no office code, names or structures are used (NFR-REPO-001).

**ADR-008 compliance:** D1: fixtures are untrusted input for Tameng, and the answer key is trusted. D2: the crate writes files and does not scan them. D3: scenarios set small limits, so tests stay fast. D4: §7. D5: no network dependency. D6 and D7: not applicable yet.

## 9. Tests of the fixtures themselves

- Every key parses, IDs are unique, and every `contains` text is on its line.
- Every detector has a positive case and a trap.
- Matching: neighbouring cases, duplicates, wrong severity, silent detector, unexpected finding.
- The committed files contain placeholders only, never a generated canary.
- Java files are **not compiled** in P2.5. Their syntax is checked by the P2.7 spike, and they are compiled in P4.5, when SpotBugs needs class files.

## 10. Document changes made on approval

- ADR-006, amendment 2: the schema, matching rules and status gate of §4.
- Spec §11.1, OQ-11: replace "Findings must match […] comparable tools" with the AC-2 rule approved in v1.1.
- Plan §2.1 and the dependency table in `scripts/check.sh`: add `tameng-fixtures`.

## 11. Learning notes

- `docs/learning/rust/05-testing-with-fixtures.md`: test-only crates, `Drop` for cleanup, serde derive, testing the tests.
- `docs/learning/security/03-measuring-a-scanner.md`: true and false positives, recall and precision, why silence is not a result, canaries.

## 12. Open points for the owner

| ID | Question | Recommendation |
|---|---|---|
| FX-1 | How are fake secrets stored? | **Placeholders, filled in during the test** (§3). Alternative: commit them and allow-list each one on GitHub, which is easier to read but can still alarm a provider. |
| FX-2 | How much is built now? | **The first set in §5**, extended by each P4 module. Building every case now would mean guessing what the detectors need. |
| FX-3 | Which Maven version is the reference? | **Maven 3.9.x, installed separately when P4.1 starts.** This machine has 3.10.2, but ADR-005 targets 3.9.x. The alternative is to review 3.10 and amend ADR-005. Nothing in P2.5 depends on it. |

## 13. Refinements made during implementation (2026-12-22)

| # | Design | Implemented | Why |
|---|---|---|---|
| 1 | `webshop` has two modules | A third, `shop-extras`, holds the invented packages and the insecure repositories | Those packages do not exist, so their module can never be built. The other two stay buildable for SpotBugs in P4.5. |
| 2 | "An unused placeholder is an error" | Every planted canary must have a positive `secrets` case for its file and kind, and the reverse | This is the mistake that matters: a secret without a case would later look like a false positive. |
| 3 | An exact line is preferred | Exact lines are assigned first, for all cases. Nearby lines follow, planted weaknesses before traps, and a case gives up a finding if that lets another case be found too. | The result does not depend on the order of cases or findings. |
| 4 | Statuses complete, partial, unavailable | Also `failed` | Matches the runner's statuses. |
| 5 | A command writes out a fixture | It refuses a target that exists or lies inside the repository | A filled-in copy must not be committed by accident. |

**First use of the hostile scenes.** Run once against today's `tameng-core`, outside the repository. The scenes for G-2 to G-7 show the reported flaws, and the scenes for links, special files and depth behave as designed. The empty-resolver part of G-6 needs a fake ecosystem, not a scene, and is tested in `tameng-core`. The FIFO configuration was confirmed earlier, during the triage.
