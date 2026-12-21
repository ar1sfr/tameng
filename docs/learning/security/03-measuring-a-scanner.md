# 03 — Measuring a scanner: how do you know it works?

*Plan step P2.5. Code: `crates/tameng-fixtures/`. Design: [fixtures.md](../../design/fixtures.md). Related: [ADR-006](../../adr/0006-validation-plan.md).*

A scanner that prints "0 issues" may have found that all is well, or may have found nothing because it is broken. The output looks the same. This note is about telling the two apart.

## 1. Four outcomes

| | Really vulnerable | Really safe |
|---|---|---|
| **Reported** | True positive | **False positive**: a false alarm |
| **Not reported** | **False negative**: a miss | True negative |

Two numbers summarise them:

- **Recall** = true positives ÷ all real weaknesses. "How much of what is there did we find?"
- **Precision** = true positives ÷ everything reported. "How much of what we say is right?"

**Example.** A project has 10 weaknesses. The scanner reports 16 things, of which 8 are real. Recall is 8 ÷ 10 = 80%. Precision is 8 ÷ 16 = 50%.

Each is easy to perfect alone. Report every line, and recall is 100%. Report nothing, and there is never a false alarm. A scanner must be measured on **both**.

**Which matters more?** Tameng prefers recall (NFR-ACC-001), because a miss gives false reassurance. But too many false alarms lead to *alert fatigue*: people stop reading, and then real findings are missed as well.

## 2. You need to know the truth

On a real project, nobody knows the complete list of weaknesses, so recall cannot be calculated. That is why fixtures exist: the weaknesses are planted, so the list is known. The answer key is called the **ground truth**.

| Method | Tells you | Does not tell you |
|---|---|---|
| Fixtures with an answer key | Recall and false alarms, exactly | Whether real projects look like the fixtures |
| Comparison with other tools | Differences worth examining | Who is right: other tools make mistakes too |
| Manual review of real findings | Whether reported findings are true | What was missed |

ADR-006 uses all three.

## 3. Traps: safe code that looks dangerous

A key with only real weaknesses rewards a scanner that shouts at everything. So every weakness in the fixtures has a safe twin:

| Dangerous | Safe twin | What the scanner must understand |
|---|---|---|
| `"… name = '" + name + "'"` | `"… name = ?"` with a parameter | Data is bound, not joined into the SQL |
| `new ObjectInputStream(cookie)` | The same, with an allow-list filter | A call earlier in the method changes the meaning |
| `INVOICES.resolve(file)` | Normalised, then checked with `startsWith` | A check protects the later use |
| `password=…` | `password=${DB_PASSWORD}` | A reference is not a value |
| `http://repo.example.com` | `http://maven.apache.org/POM/4.0.0` | An XML namespace is a name, not a download |

A text search flags both columns. The traps show how much a detector really understands.

## 4. Silence is not a result

Suppose the secrets detector crashes at the start. It reports nothing, so it flags no trap, so its false-alarm score is **perfect**.

The answer key therefore also states the **status** each detector must report. If the status is wrong, the other numbers do not count. This is the principle of note 02 ("fail visibly"), now applied to the measurement itself.

The same idea appears in three places:

- a search for leaked secrets fails if there is no secret to search for;
- a hostile scene that could not be set up fails instead of being skipped;
- one finding cannot be counted for two planted weaknesses.

## 5. Canaries: proving that nothing leaks

Miners once took canaries underground: the bird reacted to gas before people did. A **canary** in security is a value planted only to see where it turns up.

Tameng plants fake secrets, runs, and searches **all output** for them. Details that matter:

- **Parts count.** Showing `AKIA3F7K…` still helps an attacker. Eight consecutive characters are treated as a leak.
- **Encoding hides leaks.** A secret in a URL or a Base64 block is still a secret. The search decodes both.
- **Unusual places.** Secrets are also planted in directory names, package names and a configuration key, because errors and logs print those.

## 6. Fake secrets in a public repository

Even a fake key causes trouble when it looks real. GitHub scans public repositories, can block the push, and reports some key types to the provider.

So the repository holds only `@@canary:aws-access-key:1@@`, and the real shape appears in a temporary directory during a test. The general lesson: **a public repository is read by machines as well as people.**

Never use a real key "just for testing", not even an expired one. Git keeps history, so deleting it later does not remove it.

## 7. What fixtures cannot prove

- They contain only weaknesses we thought of.
- They are small and tidy. Real projects are not.
- The same assistant wrote the fixtures and will write the detectors, so both can share a blind spot. The OWASP Benchmark and the reference tools in ADR-006 are the independent check.

100% on the fixtures means "no known mistake", not "no mistakes".

## References

- [ADR-006: validation plan](../../adr/0006-validation-plan.md)
- [GitHub: about secret scanning](https://docs.github.com/en/code-security/secret-scanning/introduction/about-secret-scanning)
- [CWE-59: link following](https://cwe.mitre.org/data/definitions/59.html), [CWE-367: TOCTOU race](https://cwe.mitre.org/data/definitions/367.html), [CWE-798: hard-coded credentials](https://cwe.mitre.org/data/definitions/798.html)
