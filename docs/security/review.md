# Security Review

This is the project's own review of the code as it stands in this release. Nobody independent has examined it yet, and this document does not replace such an examination.

## Result in Brief

No check found a flaw that changes a claim of the paper, and every test passes. The residual risks at the end are the ones a reader should weigh, above all that none of the post-quantum implementations has had an independent audit.

## What Was Checked

| Area | Check | Result |
|---|---|---|
| Break analysis | 232 drills, one per closed break scenario of each tier, run the real handshake against an attacker holding every key of the broken families | All 232 agree with `Tier::expected`; Tier 4 admits impersonation in 36 scenarios and exposes recorded traffic in 16 |
| Break analysis | The Rust derivation against the ProVerif generator's 1,472 expected outcomes | Identical on every row |
| Attacks | 16 attack tests: chain-binding trap, a server's certificate used as an issuer, downgrade with and without the pin, flipped bytes across every tier's server flight, forged and equivocating landmarks, certified eFrodoKEM keys, Tier 4 under paired breaks | All behave as designed |
| Malformed input | 40,000 decoder mutations, mutated server and client flights for every tier, 420 mutated ClientHellos spread over every server path | No panic; no mutated flight completes a handshake |
| Sizes | Every registry size against its implementation, and measured wire bytes against the registry for every tier | Exact match |
| QUIC | The Initial keys and packets, the ChaCha20 packet and the Retry tag of RFC 9001 Appendix A; every tier over real quinn connections | Byte-for-byte match; all tiers connect and move data |
| Constant time | Finished MAC check, Retry tag check, reset-token HMAC check, Tiltyard token check, X448 zero check | All use constant-time comparison (`hmac::verify_slice` or `subtle`) |
| Memory | Secret types and their debug output | Wiped on drop; every secret type prints as "redacted" |
| Code | `cargo clippy --workspace --all-targets -- -D warnings`, `cargo fmt --check` | Clean |
| Unsafe code | `unsafe_code = "forbid"` across the workspace | No unsafe code in Caltrop's own crates |
| Tiltyard | Requests sent straight to a running instance | Missing or wrong token 401, foreign Host 421, foreign Origin or cross-site fetch 403, other methods 405, path traversal 400 or 404, bodies over 8 MiB 413; every response carries the CSP, nosniff, no-referrer, frame denial, COOP, CORP, COEP and Permissions-Policy headers |
| Ledgers | A sealed ledger verified, then edited by one word | Valid before the edit, rejected after it at the edited line |
| Batch signing | Every member of batches of 2 to 64 verifies; each proof field changed in turn, a proof moved to another handshake, impossible shapes; mutated batched flights for every signing tier; eight simultaneous Tier 4 connections over real QUIC | Every member verifies only with its own transcript; every edit, transplant and impossible shape is refused; no mutated batched flight completes; the eight connections needed two SQIsign-V signatures |
| Results screen | A sealed benchmark run read back, then one number edited in its summary CSV and one in its samples file | Seal, rows and samples all check out before the edits; both edits are flagged while the ledger itself still verifies |
| Loss recovery | Tiers 1 to 3 over the Lossy profile, 180 handshakes before the quinn-proto fix and 900 after; quinn's own traces of the stalls | Before: 5 of 180 failed, four of them at the idle timeout; after: none, the slowest taking 5.4 s |
| Link emulator | Delay, jitter, loss, bandwidth, queue and MTU as arithmetic, through real sockets, and the full self-check of every profile | No reordering; every profile, Lab's 1 Gbit/s included, within its tolerances on the study machine |
| Probe echo | Requests without a cookie, a short hello | Both ignored; an address that has not proved it receives gets nothing beyond the 37-byte cookie that answers a padded hello |
| TLS baselines | The X25519MLKEM768 group's share and secret sizes, malformed shares, real connections for both groups, a client trusting another root | 1,216 and 1,120 bytes and a 64-byte secret as specified; malformed shares refused; both groups connect; the foreign root is refused |
| Page loads | The replay path over Caltrop and TLS without a browser, then a recorded site replayed in Chromium | Exact and nearest matches and misses counted correctly, one handshake per origin; the site replayed with no archive misses |
| Supply chain | The 228 packages in the lock file, checked by cargo-audit 0.23.0 and cargo-deny 0.22.3 against the RustSec advisory database of 28 December 2026 | No advisory applies to a locked version; the ban, licence and source checks pass |
| Licences | Every package's declared licence | All permissive; the least common is the bzip2 licence of vgzzq, which faest pulls in only under `cfg(valgrind = "enabled")` and which is never compiled |

## Hardening in Place

The field server's limits were set with the study in mind. It accepts up to 600 handshakes a minute from one address, which the field client's paced rounds never reach, sends a Retry once 8 handshakes are in flight and refuses beyond 32. Those limits matter because each Tier 4 handshake cost the small server of the campaign about half a second of computing. Inside the server a slow handshake cannot stall the others. quinn runs the handshake synchronously in a tokio task, so every handshake step goes through a lane that hands the worker's queue to another thread and admits one heavy job per core, and a test with a single worker confirms that timers keep firing meanwhile.

Bursts of Tier 4 handshakes are softened further by batch signing, after Aguilar-Melchor et al. (CT-RSA 2024). Handshakes that reach a busy signer share the next signature. A random tree identifier and a random value per leaf keep a client from learning anything about the others in its batch, and a handshake that finds the signer free signs alone with the ordinary CertificateVerify.

On a lossy path, Caltrop's ServerHello of fourteen packets or more reaches a corner of quinn-proto's loss recovery. The vendored copy carries a two-part change for it, explained in `vendor/PATCHES.md`, and a regression test sends eighty handshakes over a lossy link on every test run.

Two smaller measures concern the tools around the handshake. Every response from Tiltyard carries its security headers, refused requests included, because a wrong host, a foreign origin, a wrong method and a missing token all pass through the same header stage. Every crate is marked `publish = false`, which guards against publishing a research artefact to crates.io by accident.

## Residual Risks

### Cryptography

Most of the implementations behind the public-key schemes are young. `hqc-kem` is a release candidate, `x448` a pre-release, and `frodo-kem-rs`, `sqisign-rs`, `quadric-uov` and `faest` are early releases. Each checks its scheme's known-answer tests, but none has had an independent audit that I know of, and their side channels have not been measured. Two of them follow a specification that has since been revised. `faest` implements version 2.0, while version 3.0 has shorter signatures, but FAEST signs only landmark heads and the handshake is unaffected. `hqc-kem` implements HQC as of August 2025, and version 5.1 of November 2026 changes the scheme inside without changing a size on the wire.

SQIsign is not strongly unforgeable, which means that another valid signature on the same message cannot be ruled out. CertificateVerify needs only ordinary unforgeability and is not weakened by this, but anyone who wants to use SQIsign signatures as identifiers should remember it. The batched CertificateVerify lies outside the ProVerif models, which cover the ordinary one. It rests on the published reduction and on tests, fuzzing and real QUIC runs until a model of it is added.

### The Protocol

In the KEM tiers the client sends data before the server's Finished arrives. That data is protected by keys only the real server can derive, which is the KEMTLS argument, so it rests on the server's static KEM keys. An attacker who is active during the session and breaks every static KEM family afterwards can read it, even when an ephemeral family survives. ProVerif confirms exactly this for Tiers 2 and 3. The main payload, sent only after the Finished, is unaffected, and Tier 4 signs the ephemeral exchange before any early data leaves. A client that needs more has to wait for the Finished.

The ClientHello, with the server name and the offered tiers, is readable on the path, as in TLS without Encrypted Client Hello. The diversity pin protects only after a first successful handshake, so a first contact can be downgraded if every family behind the weakest offered tier is broken.

### Running a Server

A Tier 4 handshake that signs alone costs the server about 0.16 s of processor time on the study's laptop. Batch signing caps a burst at one SQIsign-V signature per busy period, and Retry, the limit per address and the ceiling on concurrent handshakes bound the rest. Many clients together could still keep a small server busy with KEM work.

The field server makes a fresh test PKI at each start. Its trust bundle must reach the client by a channel the user trusts, and its fingerprint has to be compared on both ends. The probe echo answers anyone who completes its cookie exchange, within a budget per address, and should run only while a probe needs it.

### Tools and Records

A seal proves that a ledger has not changed since it was sealed. It says nothing about the honesty of the run before that, and publishing the seal's key straight after each run closes only part of the gap.

When Tiltyard opens its window, the session token is on the browser's command line, where other programs of the same user can read it, and on Linux those of other users as well. On a shared machine, start it with `--no-open` and paste the address. `TrafficPair` and `ApplicationSecrets` derive ordinary equality, which is not constant time, but only tests and drills compare them and no protocol path does.

quinn-proto is vendored with the change to loss recovery named above. The change is small and marked, and its second part has been approved upstream. Until a quinn-proto release carries both parts, the copy has to be maintained here.

## How to Repeat It

`cargo test --workspace --release` runs every test named above except the one that needs Chrome, which `cargo test -p caltrop-pageload --test chrome -- --ignored` runs. The CI workflow, with the compiler and the other tools at pinned versions, adds the formatter, clippy with warnings as errors, cargo-audit and cargo-deny, and it regenerates the ProVerif models. Running those models takes a machine of its own for some hours, as [proverif/README.md](../../proverif/README.md) explains.
