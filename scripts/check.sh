#!/usr/bin/env bash
# Runs every check of the definition of done (plan §1). CI runs the same script.
# Design: docs/design/workspace.md §6.
set -euo pipefail
cd "$(dirname "$0")/.."

step() { printf '\n== %s\n' "$1"; }

step "format"
cargo fmt --all --check

step "clippy"
cargo clippy --workspace --all-targets --locked -- -D warnings

step "tests"
cargo test --workspace --locked

step "cargo deny (advisories, licences, bans, sources)"
cargo deny --locked check

step "cargo audit"
# Exceptions come from deny.toml, so both tools agree and both expire.
exceptions="$(python3 -I scripts/audit-exceptions.py)"
mapfile -t ignore < <(printf '%s' "$exceptions")
cargo audit "${ignore[@]}"

if [ "$(uname -s)" = Linux ]; then
    step "no network access while scanning"
    scripts/egress.sh
fi

step "internal dependency direction"
cargo metadata --format-version 1 --no-deps --locked | python3 -I -c '
import json, sys
# Allowed internal dependencies (learning note 00-architecture.md section 3).
ALLOWED = {
    "tameng-core": set(),
    "tameng-vulndb": {"tameng-core"},
    "tameng-java": {"tameng-core"},
    "tameng-deps": {"tameng-core", "tameng-vulndb"},
    "tameng-secrets": {"tameng-core"},
    "tameng-sast": {"tameng-core"},
    "tameng-report": {"tameng-core"},
    "tameng-ai": {"tameng-core"},
    "tameng-fixtures": set(),  # test-only; judges the others, so it uses none of them
    "tameng-cli": None,  # composition root: may depend on every crate
}
# Crates that must never reach a released binary: dev-dependencies only.
TEST_ONLY = {"tameng-fixtures"}
meta = json.load(sys.stdin)
names = {p["name"] for p in meta["packages"]}
bad = []
for p in meta["packages"]:
    name = p["name"]
    if name not in ALLOWED:
        bad.append(f"{name}: not listed in the allowed-dependency table")
        continue
    for d in p["dependencies"]:
        if d["name"] in TEST_ONLY and d["kind"] != "dev":
            bad.append(name + " -> " + d["name"] + " must be a dev-dependency")
    internal = {d["name"] for d in p["dependencies"] if d["name"] in names - TEST_ONLY}
    allowed = ALLOWED[name]
    if allowed is not None and not internal <= allowed:
        bad.append(f"{name} -> {sorted(internal - allowed)} is not allowed")
if bad:
    print("\n".join(bad)); sys.exit(1)
print("ok: internal dependencies follow the allowed direction")
'

printf '\nAll checks passed.\n'
