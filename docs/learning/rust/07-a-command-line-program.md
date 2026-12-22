# Rust 07 — A command-line program

Written with plan step P2.4. Code: `crates/tameng-cli`.

## 1. Derive macros: code written from a struct

```rust
#[derive(Parser)]
struct Args { #[command(subcommand)] command: Command }
```

`derive` runs a small program at compile time. It reads the struct and writes the parser, the help text and the checks. In Go, the `flag` package reads names and types while the program runs; here a mistake is a compile error.

The cost is what you do not see. `clap` can repeat a wrong argument in its message, raw control characters included. We only knew after trying it. **Try out the unhappy path of a library before trusting it.** We switched off the feature that does this (`error-context`), and a test keeps it off.

## 2. `println!` can panic

`println!` panics if the output cannot be written. That happens in ordinary use: `tameng scan | head` closes the pipe early. So the program writes with `writeln!(out, …)?`, which returns a `Result`.

| Error | Meaning | Reaction |
|---|---|---|
| `BrokenPipe` | The reader has seen enough | Stop quietly, keep the exit code |
| Anything else, such as a full disk | The result did not arrive | Error, exit code 2 |

In Go, the same mistake is ignoring the error of `fmt.Println`: no panic, but also no notice.

`BufWriter` collects small writes. Its last part is written when it is dropped, **and an error at that moment is lost**. That is why the code calls `flush()` itself.

## 3. Outputs as parameters

```rust
fn run(args: impl Iterator<Item = OsString>, out: &mut dyn Write, err: &mut dyn Write) -> u8
```

`main` passes the real terminal. A test passes a `Vec<u8>`, or a type whose every write fails. Go programs do the same with `io.Writer`.

`OsString` instead of `String`: on Unix, an argument is any sequence of bytes, not always valid UTF-8.

## 4. A list of different types

The checks are different types, but the program wants one list:

```rust
fn detectors(rules: &SecretRules) -> Vec<Box<dyn Detector>>
```

`dyn Detector` means "some type that implements the trait"; the method is looked up at run time, like a Go interface. Such a value has no size known to the compiler, so it lives behind a pointer: `Box`.

## 5. Exit codes

`main` returns `ExitCode`. `std::process::exit` would end the program at once, without running `Drop`, so buffered output could be lost.

## 6. Two kinds of tests

| Where | Sees | Used for |
|---|---|---|
| `src/tests.rs` (unit) | Private functions | Checks that do not exist yet, failing outputs |
| `tests/program.rs` (integration) | Only the finished program | What a user sees: text and exit code |

`env!("CARGO_BIN_EXE_tameng")` is the path of the built program. The tests clear the environment, so your own configuration cannot change their result.

## 7. The right data structure is a security matter

The sanitiser kept known secrets in a list and compared each new one with all others. That is quadratic: twice as many secrets take four times as long.

| Secrets with the same beginning | Time before |
|---|---|
| 10,000 | 0.4 s |
| 20,000 | 1.6 s |
| 40,000 | 6.4 s |

One 8 MB file can hold half a million, which would take about 20 minutes. A sorted `BTreeMap` finds the nearest entry in a few steps. Files of that kind now take less than two seconds. When someone else chooses the input, the worst case is the normal case.
