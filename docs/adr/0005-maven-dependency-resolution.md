# ADR-005: Maven dependency graph — own offline resolver, with optional graph import

| | |
|---|---|
| **Status** | Accepted; amended 2026-12-19 (P1.7 review) |
| **Date** | 2026-12-19 |
| **Decided by** | Project owner |
| **Plan step** | P1.4 |
| **Requirements** | FR-DEP-001, FR-DEP-003, FR-DEP-005, FR-MAL-003, FR-MAL-004, NFR-PRIV-001, NFR-SELF-001, NFR-ACC-001, NFR-DIST-001 |

## Context

Tameng must know a project's **complete** dependency set, direct and transitive, with the versions Maven actually uses, and the path to each dependency (FR-DEP-001, FR-DEP-003). A wrong version means a missed or false vulnerability. The owner's projects are Spring Boot (JDK 21) and Micronaut (JDK 25) on Maven, and both lean heavily on parent POMs and BOMs.

Constraints:

- Nothing leaves the machine (NFR-PRIV-001). Internal parent POM coordinates are office information.
- Tameng is a single binary with no runtime prerequisites (NFR-DIST-001).
- Scanned projects are untrusted input. Tameng never executes code from them (NFR-SELF-001).

### Research (2026-12-18)

| Approach | Observed behaviour |
|---|---|
| **OSV-Scanner** | Builds the effective POM and resolves with the deps.dev resolver, fetching missing POMs from Maven Central or deps.dev. Transitive resolution is **disabled in offline mode**. ([blog](https://osv.dev/blog/posts/announcing-transitive-dependency-support-for-maven-pomxml-in-osv-scanner), [offline mode](https://google.github.io/osv-scanner/usage/offline-mode)) |
| **Trivy** | Looks for parents and transitive POMs in the project, `relativePath`, `~/.m2/repository`, then remote repositories. The dependency tree is marked experimental. If a parent cannot be reached, it uses an **empty version** silently. Users have reported wrong transitive versions and wrong property resolution. ([docs](https://trivy.dev/docs/dev/guide/coverage/language/java/)) |
| **Running `mvn dependency:tree`** | Exact, and has had JSON output since maven-dependency-plugin 3.7.0 ([tree mojo](https://maven.apache.org/plugins/maven-dependency-plugin/tree-mojo.html)). But it **executes the project's build extensions and plugins**, requires a JDK and Maven, and may reach internal or public repositories. |
| **Rust libraries** | No mature crate exists. `maven-toolbox` and `maven-rs` are at 0.0.x. A fuller reference implementation exists in Go (`git-pkgs/pom`). |
| **Maven 4** | Still a release candidate (4.0.0-rc-6); 3.9.x is the current stable line. |

## Decision

**Option C, hybrid:**

1. **Default:** Tameng's own resolver, written in Rust (crate `tameng-java`). It works **fully offline** from the project's files and the local Maven repository, and **never runs Maven**.
2. **Optional:** import a dependency graph the user generated themselves: `mvn dependency:tree -DoutputType=json`, or a CycloneDX SBOM that includes its `dependencies` graph. The import serves as an escape hatch for cases the resolver does not support yet, and as a cross-check.

The target semantics are **Maven 3.9.x**. Maven 4 is reviewed when it reaches GA.

### D1 — Resolver scope in v1

| Feature | Behaviour |
|---|---|
| Parent POM inheritance | Resolved through `relativePath` (default `../pom.xml`), then the local repository. Cycles are detected. |
| BOM import (`<type>pom</type><scope>import</scope>`) | Resolved recursively, in declaration order |
| Property interpolation | `${project.*}` and `${pom.*}` (legacy), `<properties>` from the inheritance chain, `${env.*}`, Java system properties supplied by Tameng (`java.version` and similar), and properties from user configuration or flags. **`${env.*}` is not read from the real environment.** It resolves only from explicit configuration, so no environment values leak into reports. |
| `dependencyManagement` | Applied to direct and transitive dependencies, following Maven 3 rules |
| Mediation | Nearest definition wins; at equal depth, the first declaration wins |
| Scopes | `compile`, `runtime`, `provided`, `test`, `system`, with Maven's transitive scope table. `optional` dependencies are not propagated transitively. |
| Exclusions | Including wildcard `*` exclusions |
| Profiles | Activation by `activeByDefault`, JDK (`<jdk>`), OS, property and file existence (only inside the project directory); explicit activation through configuration or flags |
| JDK version for profile activation | *Corrected by amendment A1.* Maven activates `<jdk>` profiles from the JDK **running Maven**, not the compiler target. Tameng takes it from a flag or configuration, then from `$JAVA_HOME/release` (read as a file, never executed). Otherwise it is **unknown**: affected profiles are reported as unknown inputs, and the result is partial. |
| Multi-module projects | `<modules>` are resolved, and inter-module dependencies are linked within the project |
| Version ranges (`[1.0,2.0)`) | Resolved only from `maven-metadata-*.xml` files already in the local repository. Otherwise the dependency is reported as unresolved. |
| Relocation | Followed when the relocated POM is available locally |
| Local repository location | `~/.m2/repository`, or `<localRepository>` from `~/.m2/settings.xml`, or configuration. Mirrors, servers and credentials in `settings.xml` are never used for network access, and credentials are never read into memory beyond what parsing requires. |

The detailed algorithm and data structures belong in the `tameng-java` design document (R-6).

### D2 — Never fetch from the network

- The resolver performs **no network requests**. Fetching a missing POM would reveal project and internal coordinates to a public repository.
- A POM that cannot be found locally makes the dependency **unresolved**. Tameng does not guess and does not leave the version empty:
  - each unresolved dependency is reported explicitly, with its path and the missing coordinates;
  - the report states that results are incomplete;
  - the user is told how to fix it: build the project once, or run `mvn dependency:go-offline`, or import a graph file (D4).
- This follows NFR-ACC-001: users must see a gap rather than a false "no findings".

### D3 — Scopes in findings

- Every scope is reported, `test` and `provided` included.
- Each finding shows its scope.
- `test`-scoped findings get a **lower priority** in ranking (P5.1), because they do not ship to production. They still run on developer machines and in CI, so they are never hidden.

### D4 — Graph import (optional)

- Supported formats in v1:
  - maven-dependency-plugin JSON (`-DoutputType=json`, plugin 3.7.0 or later);
  - a CycloneDX JSON SBOM that contains the `dependencies` graph.
- **Tameng only reads these files. It never generates them itself.**
- When an imported graph is given, Tameng can also compare it with its own resolution and list the differences (`tameng deps compare`). This feeds the resolver validation in ADR-006.
- Imported files are untrusted input, with the same size limits as in D5.

### D5 — Parser safety (NFR-SELF-001)

- XML is parsed with `quick-xml`. **DTDs and external entities are never processed**, so the parser is not exposed to XXE.
- Limits: file size per POM, parent-chain depth, BOM import depth, total POM count per scan, property-interpolation depth, and total expanded string length. These protect against cycles and "billion laughs"-style property expansion.
- Paths taken from POMs (`relativePath`, `<modules>`, file-based profile activation) are confined to the project directory and the local repository. Symlinks that lead outside these directories are not followed.
- Nothing from the project is executed: no plugins, no extensions, no `.mvn/` scripts.

## Consequences

- The resolver is the largest single piece of `tameng-java` and a central Rust learning module (XML parsing, recursion, graphs, interpolation). Its design document (R-6) must include a table of Maven rules with test cases for each.
- Accuracy is not assumed; it is measured. ADR-006 defines how resolver output is compared with `mvn dependency:tree` on the synthetic fixtures, and locally on the owner's office projects.
- Projects that have never been built on the machine produce unresolved dependencies until they are built once. This is the deliberate cost of D2.
- Gradle remains out of scope for v1 (spec §4.2). The import format in D4 is not Maven-specific, so it can serve as a bridge later.
- `.mvn/extensions.xml` and plugins can change resolution in rare setups. Tameng does not emulate them; such projects should use the graph import.

## Amendment 1 — 2026-12-19 (P1.7 review: F-2, F-6, F-20)

Source: [review](../reviews/2026-12-19-codex-design-review.md). Approved by the owner.

**A1 — JDK for profile activation (F-6).** The original D1 row inferred the JDK from compiler settings (`maven.compiler.release`). That was wrong. Maven uses the JDK it runs on, which can differ from the compiler target and select a different set of profiles. The D1 row has been corrected. Validation against `mvn dependency:tree` must use the same JDK, profiles and settings as Tameng (ADR-006 amendment).

**A2 — Resolution status (F-6, FR-DEP-001).**

| Status | Meaning |
|---|---|
| **Complete** | Every POM was found locally, every profile input was known, and no budget was exhausted |
| **Partial** | One or more dependencies are unresolved, a profile input is unknown, or a budget was exhausted. All of these are listed. |
| **Imported** | The graph came from a user-supplied file (A3) |

**A3 — Graph import contract (F-20, FR-DEP-007).**

- *Precedence.* An imported graph replaces Tameng's own resolution only when the user passes it explicitly for that scan.
- *Provenance.* The report records the file's SHA-256, its format, the generating tool and time (if the file contains them), and the root coordinates.
- *Validation.*
  - The root coordinates must match the scanned project, or each module of a multi-module project.
  - Every reference in the graph must point to a declared component.
  - Cycles and duplicates are rejected.
  - A missing scope is recorded as **unknown scope**, ranked like `compile`.
- *Limits.* There are format-specific limits on file size, node count and edge count. An imported file is untrusted input ([ADR-008](0008-trust-boundaries.md) D1).

**A4 — Running Maven is the user's action on a trusted checkout (F-2).** D2 tells users to build a project, or run `mvn dependency:go-offline`, when dependencies are unresolved. The guidance states that Maven runs the project's plugins and extensions, so this should only be done on a checkout the user trusts. Tameng itself still never runs Maven.
