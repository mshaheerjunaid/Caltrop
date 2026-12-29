# Vendored Crates

## quinn-proto 0.11.19

`vendor/quinn-proto` is quinn-proto 0.11.19 as published on crates.io (MIT or
Apache-2.0, licences included) without the registry's packaging files, and
with one change in `src/connection/mod.rs`, in two parts marked
`Caltrop patch`. The workspace uses it through `[patch.crates-io]` in the
root `Cargo.toml`.

Building it prints two deprecation warnings from rustls 0.23.49, in code
this change does not touch. Cargo silences warnings in crates.io
dependencies but not in a path dependency such as this one, so they are
expected and harmless.

### What Goes Wrong

On the link emulator's Lossy profile (4% loss in bursts of three datagrams),
5 of 180 Tier 1 to Tier 3 handshakes failed: four stopped dead and ended at
quinn's 20 s idle timeout, and one lost its connection just after it opened,
while the TLS 1.3 baseline never failed.
Traces with quinn's own logging showed two deadlocks in loss recovery, and
both come from a handshake flight spread over many packets in one packet
number space:

1. Caltrop's ServerHello carries every KEM ciphertext, about 16 kB in Tiers 1
   to 3 and 38 kB in Tier 4, so it fills fourteen Initial packets or more,
   where the TLS 1.3 baseline needs two. If one of them is lost, the client
   cannot derive Handshake keys and discards every Handshake packet the server
   sends. Those packets are never acknowledged, so they stay counted in flight
   and keep the congestion window full, and the server's retransmission of the
   lost Initial packet waits behind them. quinn's probe timeout fires for the
   Handshake space, whose packets were sent last, and probes only there, with
   packets the client still cannot read. Nothing ever carries the missing
   Initial data.

2. The same happens one level up when the server has 1-RTT keys before the
   client does. Its early 1-RTT packets fill the window, the client cannot
   read them, and lost Handshake data is queued behind them. With nothing of
   the Handshake space left in flight and the application space excluded
   from probing until the handshake is confirmed (RFC 9002, section 6.2.1),
   no probe timer is armed at all.

### The Change

1. When a probe timer fires in one space while an earlier space has data
   queued for retransmission, one of the probes goes to the earlier space and
   carries that data. Probes are not limited by congestion control, which is
   what breaks the deadlock. RFC 9002, section 6.2.4, allows probe datagrams
   to transmit data from more than one packet number space, and the total
   number of probe datagrams is unchanged.
2. When no space has packets in flight that could arm the probe timer, but
   the Initial or Handshake space has data queued for retransmission, the
   timer is armed for that space, so the probe in part 1 is sent.

Neither part changes behaviour when nothing is queued behind a full window,
which is every handshake on a loss-free path and almost every handshake on
a lossy one.

### Evidence

Before the change, 300 Tier 1 handshakes over the Lossy profile stalled at
attempts 25 and 27 in two runs, and Tier 3 at attempt 14. After it, 300
handshakes each of Tiers 1, 2 and 3 completed with no stall; the slowest
took 5.4 s, the cost of exponential backoff after a burst of losses. The
regression test `handshakes_survive_bursty_loss_without_stalling` in
`crates/caltrop-quic/tests/loopback.rs` repeats the experiment on every
test run.

### Upstream

Any QUIC handshake whose first flight spans several packets can meet the
same problem, including TLS 1.3 with large post-quantum key shares or
certificate chains.

The first deadlock had already been reported to quinn by another developer
on 8 December 2026, as issue #3091 for two-packet X25519MLKEM768
ServerHellos, with a fix proposed in pull request #3092. Caltrop's results
were added to that issue as independent evidence.

The second deadlock was still present on quinn's main branch (d20d5fb) and
was reported on 13 December 2026 (UTC) as issue #3110
(https://github.com/quinn-rs/quinn/issues/3110), with the fix and a
regression test in pull request #3111
(https://github.com/quinn-rs/quinn/pull/3111). A quinn maintainer approved
it on 14 December 2026, and it had not been merged by 28 December. The
vendored copy can be dropped once a quinn release carries equivalent fixes
for both.
