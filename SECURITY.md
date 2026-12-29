# Security

Caltrop is a research prototype, written to measure what cross-family post-quantum handshakes cost. The libraries behind its public-key algorithms have had no independent audit that I know of, and nobody independent has examined its own code, so it must not protect real traffic or real secrets.

## Reporting a Problem

Please write to contact@mshaheerbjunaid.com with a description, the commit you tested and, where possible, a failing test. You will get an acknowledgement within seven days. Problems in the protocol design matter as much as problems in the code, and a flaw in the analysis that changes a claim of the paper is the most valuable report of all.

## What Is in Scope

- The handshake state machines, message decoding, the combiner and the key schedule in `crates/caltrop-core`.
- The quinn integration, packet protection, trust bundles and the field-test tools in `crates/caltrop-quic`.
- Tiltyard's server in `crates/tiltyard`, which is meant to be safe on a shared machine when it is started with `--no-open`.
- The sealed ledgers that carry the measurement results.
- The ProVerif models and the break analysis they check.

Weaknesses inside the upstream algorithm implementations should go to their maintainers first, and a note to me is welcome too.

## How the Code Defends Itself

The protocol's own defences and the code-level hardening are described in [docs/learn.md](docs/learn.md) under "Defence in Depth". The threat model is in [docs/security/threat-model.md](docs/security/threat-model.md), and the project's own security review is in [docs/security/review.md](docs/security/review.md).

## Checking Results You Were Given

Every measurement run ends in a sealed ledger, and `data/tables/seals.csv` lists the head and the seal key of each one that was published. `python3 scripts/verify_ledgers.py data` checks them all, and `cargo run --release -p caltrop-quic --bin caltrop-ledger -- FILE` checks one. A ledger that fails, or that verifies under a different key, should not be trusted.
