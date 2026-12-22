# 04 — Races, output as an attack surface, and the limits of redaction

*Plan step P2.6. Design: [§16](../../design/tameng-core.md). Related: [ADR-008](../../adr/0008-trust-boundaries.md), note [02](02-attack-surface-of-a-scanner.md).*

## 1. Check, then use: TOCTOU

```
Tameng                                attacker
──────                                ────────
is "victim" a directory, not a link?
  → yes
                                      replaces "victim" with a link to /home/you/.ssh
open "victim"
  → opens /home/you/.ssh
```

Both steps are correct. The gap between them is the bug: **time of check to time of use** (CWE-367).

**Is it realistic?** We measured it. With the old code, 1,458 of 20,000 walks were fooled.

**What does not help:**

- *Checking faster or twice.* The gap gets smaller, never zero, and an attacker can try thousands of times.
- *Comparing the full path.* The path is text. What it means can change right after the comparison.

**What helps:** do not check a name and then use the name. **Open it, and check what you opened.** An open handle keeps pointing to the same directory. So Tameng opens every step from the handle of its parent, and the operating system refuses links in the same operation. There is no gap left.

You know this pattern from databases: `SELECT` the balance, then `UPDATE` it, is the same bug. The fix is the same as well: one atomic operation.

## 2. Output is an attack surface too

A file name is chosen by whoever wrote the project. It ends up in your terminal, your report and your CI log.

| Name contains | Effect if printed as it is | Weakness |
|---|---|---|
| `ESC[2K` and similar | Deletes or recolours lines: a finding disappears from the screen | CWE-150 |
| A line break | Adds a line that looks like Tameng's own output: `✔ no issues found` | CWE-117 |
| A right-to-left mark | `exe.txt` shown for a file that ends differently ("Trojan Source") | CWE-1007 |
| An access key | The key is now in the CI log, readable by more people than the code | CWE-532 |

The sanitiser writes these characters visibly, for example `\u{1b}`.

**Why not simply delete them?** Then two different files could look the same, and a deletion can *create* something dangerous: removing `X` from `AKXIA` gives `AKIA`. Making things visible loses nothing.

## 3. The order of steps matters

| Wrong order | What goes wrong |
|---|---|
| Shorten, then redact | A key is cut in half. The half no longer matches any rule, and is shown. |
| Neutralise, then redact | An invisible character inside a key becomes `\u{200b}`. The rule no longer matches. |
| Redact while scanning | A password found in the last file was already printed for the first one. |

So: find everything first, then redact, then check for disguise, then neutralise, then shorten.

## 4. What redaction can and cannot do

There are two sources of knowledge:

1. **Shape.** `AKIA` plus 16 characters is an AWS key, wherever it appears.
2. **Context.** `password=Summer2026` tells the detector that this is a password. From then on, that value is known and is removed everywhere.

Neither helps with `Summer2026` in a sentence. **No rule can recognise every secret**, so Tameng does not rely on rules alone. It decides by *kind* of text: names are shown after redaction, source lines are not shown, configuration values never.

This is **defence in depth**: each layer assumes that the one before it failed.

Known gaps, stated openly: a secret without a known shape used as a file name is shown, and so is a Base64-encoded one.

## 5. "Not checked" is a result

| Tool says | You conclude |
|---|---|
| "No issues" although a module was unreadable | "We are safe" — **wrong** |
| "Review incomplete: 1 file skipped" | "I should look at that" — right |

A false "all clear" is worse than no tool, because it stops people from looking. So `verdict()` is `Complete` only if every detector checked everything.

## 6. Proving a negative

"Tameng opens no connection" is a claim about something that does *not* happen. Three layers support it:

1. Network crates are forbidden in the scanning crates (`deny.toml`).
2. The network types of the standard library are forbidden (Clippy).
3. A real scan runs under `strace`, and any `socket` call is a failure.

The third has a **positive control**: a small program that does use the network. If the check does not catch it, the check is broken. Laboratory tests do the same: a test that is always negative tells you nothing.

## References

- [CWE-367: TOCTOU race condition](https://cwe.mitre.org/data/definitions/367.html)
- [CWE-150: escape sequences](https://cwe.mitre.org/data/definitions/150.html), [CWE-117: log injection](https://cwe.mitre.org/data/definitions/117.html), [CWE-532: secrets in logs](https://cwe.mitre.org/data/definitions/532.html), [CWE-1007: visually confusing characters](https://cwe.mitre.org/data/definitions/1007.html), [CWE-1333: ReDoS](https://cwe.mitre.org/data/definitions/1333.html)
