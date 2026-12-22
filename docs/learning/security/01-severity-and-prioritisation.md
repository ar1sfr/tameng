# 01 — Severity, exploitation and prioritisation

*Plan step P2.2. Design: [tameng-core.md](../../design/tameng-core.md) §4–§5. Data sources: [ADR-004](../../adr/0004-vulnerability-data-sources-and-local-db.md).*

A security scanner that reports 300 findings in random order is barely better than none: people fix the first few and stop. This note explains how Tameng decides **what to fix first**, and the security reasoning behind each rule.

## 1. Severity is not risk

### CVSS

The **Common Vulnerability Scoring System**, maintained by FIRST, gives a vulnerability a **base score** from 0.0 to 10.0. It is computed from properties of the vulnerability itself:

- how it is reached (network, adjacent network, local, physical);
- how hard the attack is, and whether privileges or user interaction are needed;
- the impact on confidentiality, integrity and availability.

The score maps to qualitative bands, which are the same in CVSS v3.x and v4.0:

| Score | Rating |
|---|---|
| 0.0 | None |
| 0.1–3.9 | Low |
| 4.0–6.9 | Medium |
| 7.0–8.9 | High |
| 9.0–10.0 | Critical |

**The catch:** the base score describes how bad a vulnerability *could* be, not how likely it is to be used against you. FIRST itself states that the base score is not a measure of risk. Many Critical CVEs are never exploited, while some Medium ones are exploited widely.

### What Tameng does with it

- It prefers **CVSS v4.0**, then v3.x, then the advisory's own label (GitHub's `MODERATE` = Medium), and otherwise reports **Unknown**.
- A score of 0.0 ("None") is shown as **Low**, so a finding is never hidden by its score.
- **Unknown is ranked like Medium**, not like Low. "We don't know" is not "it's fine". This is principle 3 of the design: *unknown is not good news*.

For secrets, code weaknesses and configuration issues there is no CVE and no CVSS. Their severity is fixed per rule in Tameng's rule catalogue. For example, a private key is Critical, because whoever finds it can use it at once. An AWS access key ID is High: it also needs its secret access key, which is often nearby.

## 2. Evidence of exploitation

### CISA KEV

The **Known Exploited Vulnerabilities** catalogue of the US Cybersecurity and Infrastructure Security Agency (CISA) lists CVEs for which there is **reliable evidence of exploitation in the wild**. An entry needs a CVE ID, evidence of active exploitation, and clear remediation guidance. It is the strongest public signal that a vulnerability is not theoretical.

Example: **Log4Shell** (CVE-2021-44228, CVSS 10.0, in `log4j-core`) was added to KEV in December 2021.

### EPSS

The **Exploit Prediction Scoring System**, also by FIRST, publishes a daily score for every CVE: the **probability that exploitation activity will be observed in the next 30 days**, plus the percentile of that score among all CVEs. It is a statistical model, and most CVEs have very low scores.

### How the two relate

| | KEV | EPSS |
|---|---|---|
| Kind | A fact: exploitation has been observed | A prediction: exploitation is likely |
| Values | Listed or not | 0–1 probability |
| Strength | Strong, but slow to list and incomplete | Broad, but uncertain |

Following FIRST's guidance, **a KEV listing outranks any EPSS score**.

### Four different kinds of "no"

The independent review (F-16) pointed out a trap: the absence of a KEV listing can mean four different things. Tameng keeps them apart:

| Situation | What it means | What Tameng says |
|---|---|---|
| The CVE is not in KEV | The CVE is absent from the KEV snapshot Tameng consulted. Nothing more: it is **not** proof that there is no exploitation. | "Not in CISA KEV" (never "not exploited") |
| The advisory has no CVE (e.g. a GHSA-only advisory) | KEV and EPSS cannot even be consulted | "No CVE: exploitation data not available" |
| The database is missing or broken | Tameng could not look | "Exploitation data unavailable", in the summary too |
| A secret or a code weakness | The question does not apply | Nothing |

A tool that reported "not exploited" in the second or third row would be giving **false reassurance**, which is a worse failure for a security tool than a missing feature.

## 3. Confidence and scope

**Confidence** says how sure the detection is:

- **High**: the evidence establishes the issue directly. A version inside an advisory's affected range; a package on the OpenSSF malicious-package list.
- **Medium**: a pattern that depends on context Tameng cannot fully see.
- **Low**: a heuristic. Typosquatting is the example: a package called `log4j-c0re` *looks* suspicious, but similar names can be legitimate.

Low confidence lowers a finding by one class. That reduces alert fatigue without hiding the finding.

**Scope** says whether the issue reaches production:

- A vulnerable library used only by tests (Maven `test` scope) usually cannot be reached by an attacker in production, so it is lowered by one class.
- **Two deliberate exceptions:**
  1. **Malicious packages are never lowered for test scope.** A malicious package does its damage when it *runs*, and test dependencies run on developer laptops and CI servers whenever the tests run. Those machines hold source code, credentials and deployment keys. This is how many supply-chain attacks work: the target is the build, not production.
  2. **Secrets are never lowered for test scope.** A real credential in a test file is still a real credential, and it is just as readable in the repository.
- Unknown scope counts as production: once again, unknown is not good news.

## 4. The ranking, step by step

1. **Base class from severity:** Critical → P1, High → P2, Medium or Unknown → P3, Low → P4.
2. **Exploitation:** in KEV → P1. Otherwise, EPSS ≥ 10% → one class higher.
3. **Known-malicious package** → P1, never reduced.
4. **Reductions:** low confidence → one class lower; test scope → one class lower; never below P4.

Inside a class, the order is: KEV first, then high EPSS, then severity, EPSS value, confidence, scope, category, file and line, and finally the finding's stable identity. That last key makes the order **deterministic**: the same project always gives the same report, so two reports can be compared line by line, and a reordering always means something changed.

**Example.** A High-severity CVE with EPSS 35% in production starts at P2 and moves up to P1. The same CVE in a test-only dependency moves up to P1 and then down to P2. It still ranks above most findings, but below the production one.

## 5. Security lessons from the rest of P2.2

Building the core model also involved several classic weaknesses, each named with its CWE:

| Weakness | Where it could have appeared | Defence in `tameng-core` |
|---|---|---|
| **Sensitive information in error messages** (CWE-209) | A TOML error message quoting the line that contains a pasted API key | Errors give only line and column. Values are never repeated. Long key names are not shown. Canary tests check all of this. |
| **Terminal escape injection** (CWE-150) | A file named `x\x1b[2J.java` clearing or rewriting the user's terminal when its name is printed | File names are untrusted (`ProjectPath` has no `Display`), and the sanitiser (P2.6) neutralises control characters |
| **Trusting configuration from the scanned project** | A malicious repository shipping a config file that enables AI uploads or relaxes limits | Configuration comes only from the user zone. `--config` pointing inside the project is refused (ADR-008 D1). |
| **Incorrect permissions** (CWE-732) | Another local user editing a world-writable config file to change Tameng's behaviour | A config file writable by group or others is refused |
| **Time-of-check / time-of-use race** (CWE-367) | Checking a path, then opening a file that was swapped in between | Checks use the metadata of the already opened file. Reading is capped with `take()`. Known gap: the open can block on a FIFO, and the default path may be a link into the project (review finding G-3, fixed in P2.6). |
| **Uncontrolled resource consumption** (CWE-400) | Huge files, endless POM parent chains, `${a}` → `${b}` → `${a}` loops | A scan budget with explicit limits; a reached limit marks the result **partial**, never silently complete |

The common thread is a **trust boundary**: anything that comes from the scanned project or the internet is data, never instructions, and never printed raw.

## 6. Further reading

- FIRST, *CVSS v4.0 Specification* and *CVSS v3.1 Specification* — https://www.first.org/cvss/
- CISA, *Known Exploited Vulnerabilities Catalog* — https://www.cisa.gov/known-exploited-vulnerabilities-catalog
- FIRST, *EPSS* (model, FAQ, and guidance on combining it with KEV) — https://www.first.org/epss/
- MITRE CWE entries: CWE-209, CWE-150, CWE-732, CWE-367, CWE-400 — https://cwe.mitre.org/
