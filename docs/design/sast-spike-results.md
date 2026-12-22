# SAST feasibility spike results (P2.7)

| | |
|---|---|
| **Date** | 2026-12-22 |
| **Plan step** | P2.7, review finding F-17 |
| **Code** | `spikes/sast-spike/` (throwaway, about 200 lines; removed after this record, available in the Git history of the commit "Close P2.7") |
| **Status** | **Done**, closed by the owner on 2026-12-22. The recommendations are decided in the `tameng-sast` design |
| **Feeds** | The `tameng-sast` design document and its ADR-1xx (P4.5, P4.6) |

## Answer

**The analysis promised in spec §5.5 looks feasible with tree-sitter.** One pattern rule (weak cryptography) and one data-flow rule (SQL injection) gave the right result for the matching cases of both P2.5 fixtures. The hard part is not parsing. It is knowing what a name refers to, and recognising checks that make input safe.

The spike does not show how accurate Tameng will be on real projects. The labelled cases were written for the spike by the same author as the engine, and only two of the seven vulnerability classes were tried.

## What was tested

| Question | Method |
|---|---|
| Does the parser know the syntax? | 18 small files (10 for JDK 21, 8 for JDK 25), each first compiled with `javac` 25 and `--release 21` or `25`; plus 17,360 files of public code (Spring Framework `fd5db19`, Micronaut `5b87e6de`, Spring Petclinic `3be767b`), read only |
| Can a pattern rule be exact? | 10 labelled lines |
| Can a flow be followed? | 25 labelled SQL calls: branches, loops, lambdas, builders, helpers, other files, interfaces, records |
| Can code hide from the parser? | 5 files that `javac` compiles and that contain a real MD5 call |
| Do hostile files hurt? | Deep nesting, 8 MB files, call fan-out |

Versions: `tree-sitter` 0.27.3, `tree-sitter-java` 0.23.5 (both MIT, latest on crates.io), Rust 1.100.1, Linux. Nothing was run on macOS.

## 1. Syntax

All 10 JDK 21 files parse. Of the 8 JDK 25 files, 4 do not:

| Syntax | JDK 25 | Effect |
|---|---|---|
| `import module java.sql;` | final | error node |
| Statements before `super(…)` or `this(…)` (2 files) | final | error node |
| `case A(_), B(_) ->` | final | error node |
| `String @Nullable ... args` (not new; found in the public code) | final since Java 8 | error node, in 72 public files |

**An error stays local.** Known vulnerable lines were placed before, inside and after each construct. The pattern rule found all of them, except in the text block case in section 2. Not measured: whether a *flow* is lost when the parameter itself sits in the error node, as with the varargs form.

**A repair is small.** Four changed rules in `grammar.js` fix every construct in the table. All 108 upstream grammar tests still pass, and files with errors in the public code go from 79 to 2. Upstream's last grammar change was in December 2024, so a release that contains such a fix cannot be counted on.

## 2. Code that hides from the parser

Java translates `\uXXXX` before it reads anything else. Tree-sitter does not. A comment can therefore end, for Java, at a place that the parser does not see:

| Trick | Without counter-measure |
|---|---|
| `\u000a` inside a `//` comment | **call missed, no error reported** |
| `\u002a/` closes a `/* */` comment | **call missed, no error reported** |
| `\u0022` closes a string | error node, call still found |
| `\u0044` inside a name | error node, call missed |
| `\n/*` inside a text block (upstream issue 239) | error node, **rest of the file missed** |

Translating the escapes before parsing solves the first four. Only printable ASCII and line breaks should be translated: translating everything put NUL characters in the text and broke 14 public files. The translated text needs a table back to the original positions. The text block case is still open.

## 3. Pattern rule

10 of 10 after two corrections. Both mistakes were about names: a class `Random` in one file hid the import of `java.util.Random` in another, first for any class and then for nested classes. The result was a **missed** finding, not a false one. The rule for names is: declared in this file, then explicit import, then same package, then wildcard or module import.

## 4. Data flow

| Truth | Flow | Pattern | Nothing reported |
|---|---|---|---|
| 15 vulnerable | 14 | 1 | 0 |
| 10 safe | 1 | 1 | 8 |

One more call has no caller, so its truth is unknown; it is reported as a pattern.

The three that are not ideal:

- **Allow-list check** (`if (!COLUMNS.contains(sort)) throw …`): reported as a flow, but safe. This is the false positive to expect most often.
- **Helper only called with a constant**: reported as a pattern, but safe. Callers were not consulted.
- **Value stored in a field, used in another method**: vulnerable, reported only as a pattern.

Each flow carries its source, the calls in between and the sink, with file and line. That is what FR-CODE-003 needs.

## 5. Hostile input and speed

| Input | Result |
|---|---|
| Nesting of 1,000,000 | Parser is fine (0.9 s, 446 MB). **Recursive code crashes the program** at 10,000 levels: a stack overflow cannot be caught in Rust. |
| 200,000 `+` operators | Same: 200,000 levels deep, so a long generated string is enough |
| 8 MB of ordinary Java | 2.7 s, 291 MB |
| 8 MB of random symbols | 2.4 s, 453 MB |
| 10 methods that each call the next 6 times | 2,000,000 steps and stopped. With remembered results per method: 444 steps |
| 17,360 public files | parsed in about 7.5 s of work in total |

## Recommendations for the `tameng-sast` design

| # | Recommendation |
|---|---|
| S-1 | Use `tree-sitter` with the published grammar. An error node becomes a **limitation** in the result, never silence. |
| S-2 | Offer the four grammar repairs upstream (owner decides; it is a public contribution). Shipping our own copy is the alternative, but it adds 2.6 MB of generated C to maintain, and loading it needs `unsafe`, which Tameng forbids. |
| S-3 | Translate Unicode escapes before parsing, with a position table. Keep the files of section 2 as tests. |
| S-4 | Three outcomes: **flow** (High confidence), **pattern** (Medium), **limitation**. This matches tameng-core §5. |
| S-5 | One shared name resolver for all rules, tested on its own. |
| S-6 | No recursion without a depth limit over a syntax tree. The deepest of the 17,360 public files has 44 levels, so a limit of a few hundred leaves room. |
| S-7 | Keep the call depth of 8 as the starting value, with remembered results per method and a step budget. A result that was cut off by the depth limit must not be remembered as complete. |
| S-8 | Recognise simple allow-list checks in the first data-flow rule. |

The depth of spec §5.5 needs no change. CP-3 checks this again after the first real data-flow rule.
