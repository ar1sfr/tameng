# 06 — Handles, types that refuse to print, `Cell` and `regex`

*Plan step P2.6. Code: `access.rs`, `reader.rs`, `sanitise.rs`, `secrets.rs`, `budget.rs` in `crates/tameng-core/`. Design: [§16](../../design/tameng-core.md).*

## 1. `OwnedFd`: ownership of an open file

An open file is a number that the operating system gives you, a *file descriptor*. In C and Go you must close it yourself. In Rust, `OwnedFd` owns it, and `Drop` closes it:

```rust
pub(crate) struct DirHandle(OwnedFd);

pub(crate) fn open_dir(&self, name: &OsStr) -> io::Result<Self> {
    let fd = openat(&self.0, single_name(name)?, dir_flags(), Mode::empty())?;
    Ok(Self(fd))
}
```

`openat` means "open this name **in that directory**". The walk keeps one handle per level. When a level is popped from the `Vec`, its handle closes. Nobody can forget it, and nobody can use it afterwards.

**Compared with Go.** Go needs `defer f.Close()`. Go 1.24 added `os.Root`, which solves the same security problem in its standard library. Rust's counterpart, `std::fs::Dir`, is not stable yet, so we use `rustix`.

## 2. Types that refuse to print

`{}` works only for types that implement the trait `Display`. So leaving it out is a tool:

| Type | `{}` | `{:?}` |
|---|---|---|
| `ProjectPath`, `UntrustedText` | Does not compile | Length only |
| `SourceSnippet` | Does not compile, and the sanitiser refuses it too | Length only |
| `SafeText` | Works | Works |

The only function that makes a `SafeText` is in the sanitiser, because its field is private. A signature such as `fn print_row(path: &SafeText)` therefore *proves* that the path was sanitised. This is called **"parse, don't validate"**: a check does not return `true`, it returns a new type.

A test can state that something must **not** compile:

````rust
/// ```compile_fail
/// println!("{path}");
/// ```
````

Careful: such a test also passes if the code fails for another reason, such as a typo. Check the real error once by hand.

## 3. `Cell`: counting through a shared reference

`env.read(&path)` takes `&self`, but it must count bytes. Normally `&self` forbids changes. `Cell` allows them:

```rust
bytes: Cell<u64>,
self.bytes.set(self.bytes.get() + count);
```

It is safe because `Cell` never hands out a reference to its content; it only copies values in and out. The price: a type with a `Cell` cannot be shared between threads (it is not `Sync`), and the compiler enforces that. This is **interior mutability**.

`Cell::take()` returns the value and leaves the default. That is how the runner collects "files skipped by *this* detector" and resets the counter in one step.

## 4. Errors that record themselves

A detector may write `let Ok(content) = env.read(path) else { continue };`. That looks like a swallowed error. But the reader has already recorded it, and the runner turns it into `Partial`.

The lesson: if forgetting something is dangerous, do not write a rule asking people to remember it. Make the forgetful version correct.

## 5. `regex` without fear

Many regex engines, including those of Java and Python, try possibilities one after another (*backtracking*). For a pattern like `(a+)+$`, one more character of input can double the time. Attackers use this: **ReDoS**.

Rust's `regex` follows all possibilities at once, like Go's `regexp`. Time grows in proportion to the text, whatever the pattern. The price: no look-ahead and no back-references.

We use `regex::bytes`, because a file may not be valid UTF-8 and a `&str` could not even hold it.

## 6. Small things worth knowing

- **`let … else`** handles the unusual case first and keeps the normal path unindented.
- **`impl Ord` as a return type** (`merge_order`) says "something comparable" without naming a long tuple type.
- **`slice.first_chunk::<8>()`** gives `Option<&[u8; 8]>`: an array with a length known at compile time, or `None`.
- **`text.utf8_chunks()`** splits bytes into valid and invalid parts, so nothing is lost or replaced.
- **Comparing tuples** compares the first field, then the second, and so on.

## 7. Exercises

1. Add `impl std::fmt::Display for ProjectPath`. Which test fails, and why is it a documentation test?
2. Remove `OFlags::NOFOLLOW` in `dir_flags` and run the tests. Read the names of those that fail.
3. Try to send a `ScanEnv` reference to another thread. What does the compiler say about `Cell`?
