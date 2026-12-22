#!/usr/bin/env bash
# Shows that a scan opens no network connection (ADR-008 D5, G-8). Linux only.
# Design: docs/design/tameng-core.md §16.8, docs/design/tameng-cli.md §10.
#
# Every connection, UDP packet and DNS lookup needs a socket, so any `socket`
# call at all is a failure. A control program that does use the network must be
# caught, otherwise the check itself is broken.
set -euo pipefail
cd "$(dirname "$0")/.."

command -v strace >/dev/null || { echo "strace is missing (apt install strace)"; exit 1; }
cargo build --quiet --locked -p tameng-core --examples -p tameng-cli -p tameng-fixtures --bins
dir="$(cargo metadata --format-version 1 --no-deps --locked |
    python3 -I -c 'import json, sys; print(json.load(sys.stdin)["target_directory"])')/debug"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
trace="$work/trace"

# Runs a program, checks its exit code, and prints how many sockets it and its
# children opened.
sockets() {
    local expected="$1" code=0
    shift
    timeout 60 strace -f -qq -e trace=socket,socketpair -e signal=none -o "$trace" "$@" \
        >"$work/output" || code=$?
    if [ "$code" -ne "$expected" ]; then
        echo "$1 ended with $code instead of $expected" >&2
        return 1
    fi
    awk '/socket(pair)?\(/ { n++ } END { print n + 0 }' "$trace"
}

control="$(sockets 0 "$dir/examples/network_control")"
if [ "$control" -eq 0 ]; then
    echo "the control program was not caught: this check does not work"
    exit 1
fi
"$dir/tameng-fixtures" webshop "$work/webshop" >/dev/null
# 1 means that it found something, so it really read the project.
export HOME="$work" XDG_CONFIG_HOME="$work"
scan="$(sockets 1 "$dir/tameng" scan "$work/webshop")"
if [ "$scan" -ne 0 ]; then
    echo "the scan opened $scan socket(s):"
    cat "$trace"
    exit 1
fi
echo "ok: tameng scan opened no socket (control: $control)"
