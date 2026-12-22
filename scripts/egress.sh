#!/usr/bin/env bash
# Shows that a scan opens no network connection (ADR-008 D5, G-8). Linux only.
# Design: docs/design/tameng-core.md §16.8.
#
# Every connection, UDP packet and DNS lookup needs a socket, so any `socket`
# call at all is a failure. A control program that does use the network must be
# caught, otherwise the check itself is broken.
set -euo pipefail
cd "$(dirname "$0")/.."

command -v strace >/dev/null || { echo "strace is missing (apt install strace)"; exit 1; }
cargo build --quiet --locked -p tameng-core --examples
dir="$(cargo metadata --format-version 1 --no-deps --locked |
    python3 -I -c 'import json, sys; print(json.load(sys.stdin)["target_directory"])')/debug/examples"
trace="$(mktemp)"
trap 'rm -f "$trace"' EXIT

# Runs a program and prints how many sockets it and its children opened.
sockets() {
    timeout 60 strace -f -qq -e trace=socket,socketpair -e signal=none -o "$trace" "$@" >/dev/null
    awk '/socket(pair)?\(/ { n++ } END { print n + 0 }' "$trace"
}

control="$(sockets "$dir/network_control")"
if [ "$control" -eq 0 ]; then
    echo "the control program was not caught: this check does not work"
    exit 1
fi
scan="$(sockets "$dir/scan_fixture")"
if [ "$scan" -ne 0 ]; then
    echo "the scan opened $scan socket(s):"
    cat "$trace"
    exit 1
fi
echo "ok: the scan opened no socket (control: $control)"
