# 04 — Traits, trait objects and the scan runner

*Plan step P2.3. Code: `crates/tameng-core/src/scan.rs`, `project.rs`, `graph.rs`. Design: [tameng-core.md](../../design/tameng-core.md) §15.*

P2.2 was about **data**: what a finding is. P2.3 is about **behaviour**: how different pieces of code (a Maven resolver, a secrets scanner, a SAST engine) plug into one scan without the core knowing them. The Rust tool for that is the **trait**.

## 1. A trait is a contract

```rust
pub trait Detector {
    fn id(&self) -> DetectorId;
    fn needs(&self) -> Needs;
    fn run(&self, ctx: &ScanContext<'_>, sink: &mut FindingSink)
        -> Result<RunStatus, DetectorError>;
}
```

A trait lists methods a type must provide. A type opts in explicitly:

```rust
impl Detector for SecretsDetector {
    fn id(&self) -> DetectorId { DetectorId::new("secrets") }
    fn needs(&self) -> Needs { Needs::NOTHING }
    fn run(&self, ctx: &ScanContext<'_>, sink: &mut FindingSink)
        -> Result<RunStatus, DetectorError> { /* … */ }
}
```

**Compared with Go.** A Go interface is satisfied *implicitly*: any type with the right methods fits. A Rust trait is implemented *explicitly*, with `impl Trait for Type`. That is more typing, but:

- you cannot satisfy a trait by accident because a method happens to have the same name;
- the compiler reports a missing method at the `impl`, not at some distant call site;
- a trait can also carry constants, associated types and default methods.

**`&self`, not `&mut self`.** Every method takes `&self`, a shared borrow: a detector is not expected to change while it runs. This is not an absolute guarantee, because a type can opt in to *interior mutability* (§5 shows `Cell`). The scan's mutable state lives elsewhere, in the `FindingSink` passed as `&mut`. Because there is only one `&mut FindingSink` at a time, the borrow checker guarantees that two detectors can never write into it simultaneously.

## 2. Trait objects: `&dyn Detector`

The runner gets a list of detectors of *different* types:

```rust
pub fn run_scan(
    env: &ScanEnv<'_>,
    ecosystems: &[&dyn Ecosystem],
    detectors: &[&dyn Detector],
    selection: Selection<'_>,
) -> Result<ScanOutcome, ScanError>
```

A slice (`[T]`) or `Vec<T>` holds values of **one** type `T`. `&dyn Detector` is that one type: a **fat pointer** made of two words:

```
&dyn Detector  =  ( pointer to the value , pointer to the vtable )
                                            │
                                            ▼
                              vtable for SecretsDetector
                              ┌──────────────────────────┐
                              │ drop, size, alignment    │
                              │ id    → SecretsDetector::id  │
                              │ needs → SecretsDetector::needs│
                              │ run   → SecretsDetector::run  │
                              └──────────────────────────┘
```

Calling `detector.run(…)` looks up `run` in the vtable at run time: **dynamic dispatch**. A Go interface value is built exactly the same way (a type pointer plus a data pointer), so this is familiar territory.

**The alternative: generics.**

```rust
fn run_all<D: Detector>(detectors: &[D]) { … }
```

Here the compiler generates a separate copy of `run_all` for each concrete `D` (**monomorphisation**) and calls methods directly: **static dispatch**, slightly faster and inlinable. But all elements must be the *same* `D`, which does not fit a list of different detectors. With five detectors and one call each per scan, the cost of a vtable lookup is irrelevant. Rule of thumb:

| Use | When |
|---|---|
| Generics `<T: Trait>` | One type per call, hot loops, or you need the concrete type back |
| `dyn Trait` | Mixed types in one collection, plug-ins, smaller binaries |

## 3. Dyn compatibility

Not every trait can become `dyn Trait`. A vtable needs one fixed function pointer per method, so a trait is **dyn-compatible** (formerly "object safe") only if, roughly:

- no method is generic (`fn f<T>(&self, t: T)` would need infinitely many entries);
- no method returns `Self` (the size of `Self` is unknown behind the pointer);
- a method that breaks these rules can still be declared with `where Self: Sized`; it is then left out of the vtable and cannot be called through `dyn`;
- every method has a receiver such as `&self`.

If someone later adds a generic method to `Detector`, the CLI's `Vec<&dyn Detector>` would break, but possibly in a different crate and a different step. So core holds a tiny guard:

```rust
#[allow(dead_code)]
fn assert_dyn_compatible(_: &dyn Detector, _: &dyn Ecosystem) {}
```

It never runs. It only fails to **compile** if either trait stops being dyn-compatible: the same "make wrong code fail to compile" idea as `UntrustedText` in note 03.

## 4. Lifetimes in a context struct

```rust
pub struct ScanContext<'a> {
    env: &'a ScanEnv<'a>,
    inventory: &'a ProjectInventory,
    graphs: &'a [DependencyGraph],
}
```

The context *borrows* everything; it owns nothing. `'a` says: "this context may not outlive the things it points to". The runner creates the inventory and graphs, lends them to the context, runs the detectors, and only then moves them into the `ScanOutcome`. If a detector tried to keep a reference to a graph after the scan, the compiler would refuse.

`&'a ScanEnv<'a>` uses one lifetime for two things: the reference to the environment, and the references *inside* it. Writing two separate lifetimes (`&'a ScanEnv<'b>`) is possible but buys nothing here. Rust lets a longer lifetime shrink to a shorter one, so one name is enough.

**Why fields are private.** Detectors reach the context through methods (`ctx.graphs()`, `ctx.inventory()`). In P2.6, the bounded reader and budget become new fields. Code in other crates that only calls methods keeps compiling; code that built the struct with field syntax would not.

## 5. Test doubles: fakes that count calls

To test the runner without a real Maven resolver, the tests implement the traits with fakes (`testutil.rs`):

```rust
pub struct FakeDetector {
    id: DetectorId,
    needs: Needs,
    keys: Vec<String>,
    outcome: FakeOutcome,
    calls: std::cell::Cell<u32>,
}
```

A test wants to ask "was this detector run?". But `run` takes `&self`, so the fake cannot change an ordinary `u32` field. `Cell<u32>` is **interior mutability**: it allows `set` through a shared reference, for small `Copy` values, by never handing out references to its contents. It is safe and single-threaded (`Cell` is not `Sync`).

```rust
self.calls.set(self.calls.get() + 1);
```

In Go you would just increment a field, because Go has no shared-versus-exclusive distinction. Rust makes you *say* that this one field is mutable behind `&self`. That is a design signal: production detectors have no such field.

## 6. `&'static [&'static str]`: tables without allocation

```rust
fn manifest_names(&self) -> &'static [&'static str];   // e.g. &["pom.xml"]

pub const UNSUPPORTED_MANIFESTS: &[(&str, &[&str])] = &[
    ("Gradle", &["build.gradle", "build.gradle.kts", /* … */]),
    ("npm (Node.js)", &["package.json"]),
];
```

String literals live in the binary itself, so they are valid for the whole program: `'static`. A slice of them is also stored in the binary. These tables cost no heap allocation and can never be freed or changed. They are also **trusted**: they are Tameng's own text, unlike anything read from the project.

## 7. Trees as indices: the arena pattern

In Go or Java, a tree node usually holds pointers to its parent and children. In Rust, a node pointing to its parent, while the parent owns the child, creates shared ownership and cycles. That needs `Rc<RefCell<…>>` and `Weak`, which is verbose and moves borrow checks to run time.

The idiomatic alternative is to put all nodes in one `Vec` and refer to them by **index**:

```rust
pub struct NodeId(u32);                // an index, wrapped so it is not just any number

pub struct DependencyNode {
    pub package: PackageRef,
    pub scope: Scope,
    pub parent: Option<NodeId>,        // None = direct dependency
}

pub struct DependencyGraph { nodes: Vec<DependencyNode>, /* … */ }
```

The invariant is enforced by the only two ways to add a node:

```rust
pub fn add_direct(&mut self, package: PackageRef, scope: Scope) -> Result<NodeId, GraphError>;
pub fn add_child(&mut self, parent: NodeId, package: PackageRef, scope: Scope)
    -> Result<NodeId, GraphError> {
    if parent.index() >= self.nodes.len() {
        return Err(GraphError::UnknownParent);
    }
    self.push(package, scope, Some(parent))
}
```

A new node always gets the next index, and its parent must already exist. So **a parent's index is always smaller than its child's**. Following parents strictly decreases the index, so it must end, and a cycle cannot be built. The property test in `graph.rs` checks exactly that for random trees.

`u32::try_from(self.nodes.len())` is used instead of `len as u32`: a cast would silently truncate past four billion nodes, and the workspace lints (`cast_possible_truncation`) warn about that. `try_from` makes the failure a `GraphError::Full`.

## 8. `ControlFlow`: "keep going" or "stop"

```rust
pub fn push(&mut self, finding: Finding) -> ControlFlow<()> {
    if self.keys.contains(&finding.key) { self.duplicates += 1; return ControlFlow::Continue(()); }
    if self.is_full()                   { self.dropped += 1;    return ControlFlow::Break(()); }
    self.keys.insert(finding.key.clone());
    self.findings.push(finding);
    ControlFlow::Continue(())
}
```

`std::ops::ControlFlow` is the standard library's two-variant enum for exactly this. It is clearer than a `bool` (does `true` mean "full" or "ok"?), and it is `#[must_use]`. A detector reacts like this:

```rust
for key in &self.keys {
    if sink.push(finding(key)).is_break() {
        return Ok(RunStatus::Partial { reasons: vec![/* LimitReached(Findings) */] });
    }
}
```

## 9. Walking directories safely

```rust
for entry in fs::read_dir(dir)? {
    let entry = entry?;
    let kind = match entry.file_type() {
        Ok(t) if t.is_symlink() => Kind::Symlink,
        Ok(t) if t.is_dir()     => Kind::Directory,
        Ok(t) if t.is_file()    => Kind::File,
        _                       => Kind::Other,   // FIFO, socket, device
    };
    …
}
entries.sort_by(|a, b| a.name.cmp(&b.name));
```

Points worth remembering:

- **`metadata` follows symbolic links; `symlink_metadata` does not.** `DirEntry::file_type()` behaves like `symlink_metadata`: a link is reported as a link. Checking `is_symlink()` first means a link is never mistaken for the directory it points to.
- **Match guards** (`Ok(t) if t.is_dir()`) let one `match` handle "succeeded and is a directory". The final `_` covers both errors and unusual file types, so nothing unexpected is ever opened.
- **`read_dir` order is not defined.** It depends on the file system. Sorting by name gives a fixed order for the names the file system returns, which matters for reproducible reports. The names themselves can still differ between systems, for example on a case-insensitive macOS volume.
- **An explicit stack instead of recursion.** The walk uses `Vec<(PathBuf, u64)>` as a stack. Recursion depth would grow with directory depth; a heap-allocated stack cannot overflow the thread's stack, and the depth limit is checked explicitly.

## 10. Smaller syntax you will meet

**Struct update syntax**, used heavily in tests:

```rust
let limits = BudgetLimits { max_dir_depth: 2, ..BudgetLimits::default() };
```

**Destructuring to move fields out** of a struct you are done with:

```rust
let FindingSink { mut findings, duplicates, dropped, .. } = sink;
rank(&mut findings);
```

**`let … else`** for "get this or leave early":

```rust
let Some(name) = name.to_str() else {
    return; // no manifest name is non-UTF-8
};
```

**`if let` chains** (edition 2024): a pattern and a condition in one `if`:

```rust
if let [a, b] = pair && a.id() == b.id() {
    return Err(ScanError::DuplicateDetector(a.id().as_str()));
}
```

**`#[cfg(unix)]` on tests**: symlink, socket and permission tests only compile on Unix, because the APIs (`std::os::unix::fs::symlink`, `UnixListener`) only exist there.

## 11. Exercises

1. Add a generic method `fn describe<W: std::fmt::Write>(&self, w: &mut W)` to `Detector`, and read the compiler error from `assert_dyn_compatible`. Then remove it.
2. Write `run_all<D: Detector>(ds: &[D])` and try to call it with a `FakeDetector` and a second, different fake type in the same slice. Why does it fail?
3. In `graph.rs`, change `add_child` so it skips the parent check. Which test fails, and what would a detector see in production?
4. Replace `ControlFlow<()>` in `FindingSink::push` with `bool`. Read the call sites: is it obvious what `true` means?
