# Fixtures

> **These projects are vulnerable on purpose. Never deploy, run or copy them.**

Small synthetic Java/Maven projects that test Tameng. Design: [fixtures.md](../docs/design/fixtures.md) (plan step P2.5).

| Fixture | Style |
|---|---|
| `webshop/` | Spring, Java 21, several Maven modules |
| `orders/` | Micronaut, Java 25 syntax, one module |

In each fixture, `project/` is what a scanner sees, and `answer-key.toml` says what it must and must not find.

**Fake secrets are placeholders** such as `@@canary:github-token:1@@`, because this repository is public and scanned for secrets. To scan a fixture by hand, write a filled-in copy to a new directory outside the repository:

```sh
cargo run -p tameng-fixtures -- webshop /tmp/webshop
```

Rules:

- Never add code, names or data from real projects, such as office projects (NFR-REPO-001).
- All names are invented. No real malicious package is named.
- After editing a file, update the line numbers in the answer key. A test checks them.
