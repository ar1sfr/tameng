# 02 — The attack surface of a scanner

*Plan step P2.3. Code: `crates/tameng-core/src/project.rs`, `scan.rs`. Design: [tameng-core.md](../../design/tameng-core.md) §15. Related: [ADR-008](../../adr/0008-trust-boundaries.md).*

A security scanner is pointed at code it does not trust: a repository just cloned, a dependency, a colleague's branch. So the scanner is itself a target. Whoever controls the scanned project controls the scanner's **input**, and every parser, walk and message is attack surface.

This note covers what P2.3 defends against while it only *walks* a project, before it reads a single file.

## 1. Following symbolic links (CWE-59)

**The attack.** A repository can contain symbolic links. Git stores them as ordinary entries, and `git clone` recreates them:

```
evil-repo/
├── pom.xml
├── docs -> /home/alice/.ssh             # a link to a directory outside the project
└── config.properties -> /etc/passwd     # a link to a file outside the project
```

A scanner that follows links will read `~/.ssh/id_ed25519` or `/etc/passwd` as if they were project files. If it then reports a "secret found in `docs/id_ed25519`", including a snippet, it has **exfiltrated the user's private key** into a report that may be shared, uploaded to CI, or sent to an AI service. This class of bug is CWE-59, *Improper Link Resolution Before File Access* ("link following").

Real-world examples are common. Container image scanners, backup tools and archive extractors have all had link-following bugs, because "read every file under this directory" sounds harmless.

**Tameng's defence (O-11).** Detection never follows symbolic links, neither to files nor to directories, **even when they point inside the project**. It asks for the type of the link itself (`symlink_metadata` / `DirEntry::file_type`), not the type of its target. Skipped links are counted and reported, so the user knows something was not examined.

Why not follow links that stay inside the root? Because checking that is harder than it looks:

- the target must be resolved and compared with the root at the moment of opening, not before (see §3);
- a link can point to another link, and links can form loops (`a -> b`, `b -> a`);
- the benefit is small: Maven projects rarely rely on symlinks.

"Do less, and say what you skipped" is often the most secure design.

## 2. Special files that block the reader (CWE-400)

**The attack.** A FIFO (named pipe) looks like a file in a directory listing:

```sh
mkfifo pom.xml
```

Opening it for reading **blocks until someone writes to it**. A scanner that opens every file named `pom.xml` hangs forever: a cheap denial of service. Device files (`/dev/zero`-style, if they can be created or linked) never end. A Unix socket cannot be read like a file at all.

**Tameng's defence.** Only *regular* files count. Anything else is classified as `Other` from its type and is **never opened**. The test `special_files_named_like_manifests_are_ignored` creates a socket and a FIFO named `pom.xml` and checks that the walk neither hangs nor lists them.

## 3. Check-then-use races (CWE-367, preview of P2.6)

The walk never opens *files*, but it does open *directories*: `read_dir` is an open. So the race below already exists in P2.3, in a smaller form. Between the moment an entry is classified as a directory and the moment it is listed, it can be replaced by a symbolic link, and the walk then lists names outside the project (review finding G-2, fixed in P2.6). When file content is read, the same race becomes serious:

```
1. check:  is config.properties a regular file inside the root?   → yes
2. (the attacker replaces it with a symlink to ~/.ssh/id_ed25519)
3. use:    open("config.properties")                               → reads the key
```

This is a *time-of-check to time-of-use* (TOCTOU) race. **Open first, then check the opened file** makes the checks apply to the object that is actually read. That is necessary, but not sufficient:

- **The open itself can block.** Opening a FIFO waits for a writer before any check can run. The open must be non-blocking.
- **The check does not say how the object was reached.** A regular file with good permissions passes every check, even if a swapped directory led to it. Confinement means opening each path component relative to an already opened directory, and refusing links at every step.

The bounded reader in P2.6 has to solve both.

## 4. Unbounded work (CWE-400, CWE-770)

**The attack.** A project can be made huge on purpose: millions of tiny files, or directories nested thousands deep. A scanner without limits runs out of memory, time or stack.

**Tameng's defence.**

- The walk uses the budget values from P2.2 (`max_files`, `max_dir_depth`). Known gap: only files are counted, so a tree of many empty directories is not limited yet (review finding G-4, fixed in P2.6).
- It uses an explicit heap stack instead of recursion, so a deep tree cannot overflow the call stack.
- It skips directories that are large and never the user's own project: `.git`, `target`, `build`, `node_modules`, `.gradle` (O-9).
- The finding count is capped too (`max_findings`), *while* detectors run, not afterwards.

The important part is what happens at the limit: **the result says it is partial**, and why. A limit that silently truncates turns a denial of service into the next problem, §5.

## 5. Fail visibly: silent failure is a false negative (CWE-390, CWE-754)

This is the most important idea in P2.3.

For most software, a failure is noisy: the program crashes, the user retries. A security scanner has a worse failure mode: it **succeeds with an empty result**. The user reads "0 issues", feels safe, and ships. Some examples a naïve scanner gets wrong:

| Situation | Naïve output | What is true |
|---|---|---|
| Project uses Gradle, scanner supports only Maven | "No vulnerable dependencies" | Dependencies were never examined |
| Vulnerability database not downloaded | "No vulnerabilities" | Nothing was compared |
| A directory could not be read (permissions) | Fewer findings, no remark | Part of the project was not scanned |
| Finding limit reached | Top N findings | The rest were dropped |
| One detector crashed | Findings of the others | One category was not checked |

CWE-390 (*Detection of Error Condition Without Action*) and CWE-754 (*Improper Check for Unusual or Exceptional Conditions*) describe the code-level cause: an error was detected and then swallowed.

**Tameng's defence.** Every detector ends with one of four statuses, and every output shows them:

```
Complete      it checked everything it was meant to
Partial       it, or an input it depends on, is incomplete — reasons listed
Unavailable   a prerequisite is missing — reason listed (FR-DB-005)
Failed        it hit an error — findings found before the error are kept
```

The runner also adds reasons the detector cannot know about. If project detection was incomplete, or a dependency graph is partial, a dependency detector is marked partial *even if it reported complete*. It cannot know about manifests it was never given.

The same principle is why FR-GEN-003 exists: for a Gradle-only project Tameng says "Gradle is not supported in v1", rather than nothing.

## 6. Isolation between checks

One failing check must not take the others down, and one missing prerequisite must not block unrelated checks (review finding F-13):

- no vulnerability database → dependency checks are *unavailable*, while secrets and code analysis run normally;
- one detector fails → it is marked *failed*, and the scan continues.

In a scanner that aborts on the first error, an attacker who can make one parser fail can hide everything the *other* detectors would have found.

## 7. Input from the project never becomes instructions

ADR-008 D1 puts everything under the scan root in the **untrusted** zone. In P2.3 this shows up in small ways:

- Which detectors run is decided by the user and by Tameng, never by files in the project. A project cannot say "skip the secrets check".
- Manifest paths stay `ProjectPath`, which has no `Display`, so they cannot be printed without the sanitiser (P2.6). A file name can contain terminal escape sequences (CWE-150, note 01).
- Labels such as "Gradle" and detector names are Tameng's own compiled-in text, so they are safe to show.
- Error types carry no file content (CWE-209).

## 8. Summary

| Threat | CWE | P2.3 defence |
|---|---|---|
| Symlink to files outside the project | CWE-59 | Never follow links; count and report them |
| FIFO or device named like a manifest | CWE-400 | Only regular files are considered; nothing is opened |
| Race between check and open | CWE-367 | Not solved in P2.3: directories are opened by path (G-2). Handle-based, non-blocking opens in P2.6 |
| Huge or deeply nested trees | CWE-400, CWE-770 | Budget limits, explicit stack, skipped directories |
| Silent failure reported as "no issues" | CWE-390, CWE-754 | Four statuses per detector, shown in every output |
| Unsupported project reported as clean | — (FR-GEN-003) | "Not supported" is reported explicitly |
| One failure hides other results | — (F-13) | Each detector and ecosystem fails on its own |

## References

- MITRE CWE: [CWE-59](https://cwe.mitre.org/data/definitions/59.html), [CWE-367](https://cwe.mitre.org/data/definitions/367.html), [CWE-390](https://cwe.mitre.org/data/definitions/390.html), [CWE-400](https://cwe.mitre.org/data/definitions/400.html), [CWE-754](https://cwe.mitre.org/data/definitions/754.html), [CWE-770](https://cwe.mitre.org/data/definitions/770.html)
- `fifo(7)` and `symlink(7)` Linux manual pages
- Rust documentation: [`std::fs::symlink_metadata`](https://doc.rust-lang.org/std/fs/fn.symlink_metadata.html), [`std::fs::DirEntry::file_type`](https://doc.rust-lang.org/std/fs/struct.DirEntry.html#method.file_type)
