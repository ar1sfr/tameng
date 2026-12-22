"""Prints the `cargo audit` arguments for the exceptions in deny.toml (G-13).

deny.toml is the only place for exceptions. Each one needs a reason that ends
with an expiry date:

    ignore = [{ id = "RUSTSEC-2026-0001", reason = "not reachable; expires 2027-01-31" }]

An exception without a date, or past its date, is an error.
"""

import datetime
import re
import sys
import tomllib


def arguments(config, today):
    result = []
    for entry in config.get("advisories", {}).get("ignore", []):
        if not isinstance(entry, dict) or "id" not in entry:
            sys.exit(f"deny.toml: write the exception {entry!r} with an id and a reason")
        date = re.search(r"expires (\d{4}-\d{2}-\d{2})$", entry.get("reason", ""))
        if not date:
            sys.exit(f"deny.toml: {entry['id']} needs a reason ending in 'expires YYYY-MM-DD'")
        if datetime.date.fromisoformat(date[1]) < today:
            sys.exit(f"deny.toml: the exception {entry['id']} expired on {date[1]}")
        result += ["--ignore", entry["id"]]
    return result


if __name__ == "__main__":
    with open(sys.argv[1] if len(sys.argv) > 1 else "deny.toml", "rb") as file:
        print("\n".join(arguments(tomllib.load(file), datetime.date.today())))
