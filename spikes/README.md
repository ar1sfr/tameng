# Spikes (throwaway)

Short experiments that prove a technical assumption before real code depends on it. They are **not** part of Tameng, are not workspace members, and are deleted once their results are recorded. Git history keeps them as a record.

| Spike | Plan step | Purpose | Results |
|---|---|---|---|
| `build-spike/` | P2.1 | First attempt: default `ureq` TLS (aws-lc) and all `typst-assets` fonts | [spike-results](../docs/design/spike-results.md) |
| `build-spike-lean/` | P2.1 | Closer to Tameng's real setup: `rustls` with `ring`, one embedded OFL font (`templates/LibertinusSerif-OFL.txt`) | [spike-results](../docs/design/spike-results.md) |
