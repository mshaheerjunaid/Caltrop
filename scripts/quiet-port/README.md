# Ports That Fall Quiet

In the field campaign, many TLS 1.3 connections from the home line in Al-Khobar took about half a second longer than the rest. The tiers showed nothing of the kind, and neither did the baseline at the other three vantage points. This folder holds the experiments that explain it and the change to the server that removed it in an emulation of the reordering.

## What Happens on the Path

The baseline has a server port to itself while the six tiers share another, so the shuffled order of a round sometimes leaves the baseline's port unused for more than five seconds. Over the whole campaign, 3,480 of the 8,522 connections that followed such a pause were slow, against 7 of 8,766 made sooner (`campaign_gaps.py`).

To look for the cause without QUIC in the way, I sent plain UDP datagrams over the same path, from a Linux virtual machine on the laptop, and recorded the order in which they arrived, in 5,426 trials. After up to 4.5 quiet seconds every pair keeps its order. After six quiet seconds the first group of datagrams arrives in order, the two datagrams of the second group change places in 1,340 of 2,127 trials, whether that group leaves 20 ms or 2 s after the first, and from the third group on only 5 of 6,090 pairs are swapped.

The swap happens in the 5G router or somewhere past it in the mobile network. The same pattern, sent at the same time to public STUN servers of Google and Cloudflare and to the router's own DNS service, has its second pair answered out of order in 665 of 835, in 604 of 835 and in none of 841 trials (`where.py`), which also clears the laptop itself. The swap is decided flow by flow, because 90 of the 100 flows to the two distant servers were swapped in more than half of their trials and the other ten never. A device that forgets an idle flow after about five seconds, and moves it to a faster path once it has seen it again, would behave like this.

The first trial of every flow starts on a fresh port, and such brand-new flows are spared: in all 210 first trials that sent at most six datagrams ahead of the pair, the pair kept its order, while 7 of the 20 that sent twenty datagrams first were swapped. These counts come from the first trials in `probe.csv.gz`, which `summarise.py` leaves out unless it is given `--first`. The stall therefore needs a flow that the device already knows and that has been quiet for more than five seconds, which confines it to clients that keep their local port from one connection to the next.

## Why the Baseline Stalls and the Tiers Do Not

TLS 1.3 places the client's Finished and its first request in exactly that second group. When the request overtakes the Finished, the server cannot process it yet and quinn discards it, so the client's probe timer has to send it again about half a second later.

The tiers are no better protected in principle. Their server flights are so large that the client acknowledges packets before it can finish, and its last flight therefore leaves in the third group at the earliest, and in about the eighth in Tier 3. With six quiet seconds before every connection, the baseline stalled in 17 of 26 connections and in 9 of 20, and no tier stalled for this reason in 20 connections each, or in 26 more of Tier 3.

## The Remedy

RFC 9001, section 5.7, allows a server to store such packets until the handshake completes. The quinn project added a buffer for this to its development branch on 28 September 2026 (commit ffa809c2), and release 0.11.19, the one Caltrop builds on, does not include it. That buffer keeps packets which the server can already authenticate, and this is enough for TLS 1.3 and for Tiers 0, 0m and 1. In Tiers 2 to 4 the server has no 1-RTT keys until the client's last flight has arrived, so `keep-early-requests.patch` also keeps packets whose keys are still missing, up to 16 per connection. A second buffer that quinn gained on 7 December (commit 3d5ea8ee) does the same for a client, but not for a server.

With the packets swapped on purpose by `swap_proxy.py`, at a round trip of about 116 ms, the median time from connection to first byte is 546 ms for the baseline and 541 ms for Tier 3. With the patch it falls to 118 and 239 ms. The narrower buffer, reproduced in `authenticated-only.patch`, leaves Tier 3 at 518 ms. The campaign's servers ran without either patch, so that every slot measured the same code.

## Files

| File | Purpose |
|---|---|
| `campaign_gaps.py` | Counts the campaign's baseline connections that followed a quiet port and how many of them were slow |
| `patterns.py` | The datagram patterns that the probe sends |
| `send.py`, `receive.py` | The two sides of the probe |
| `summarise.py` | Counts how often the last two datagrams of each pattern changed places, and with `--first` does the same for the first trial of every flow |
| `where.py` | Sends the pattern to the home router and to two public STUN servers at the same time |
| `swap_proxy.py` | A loopback proxy that holds back handshake packets, so that the first request overtakes them |
| `keep-early-requests.patch`, `authenticated-only.patch` | The two buffers, as changes to `vendor/quinn-proto` |

```
python3 receive.py 4433 170 probe.csv            # on the server
python3 send.py SERVER 4433 148 10               # on the client
python3 summarise.py ../../data/field/quiet-port/probe.csv.gz
python3 summarise.py ../../data/field/quiet-port/probe.csv.gz --first
python3 where.py ROUTER_ADDRESS 150 where.csv    # on the client
python3 campaign_gaps.py ../../data/field        # needs the campaign's raw runs
```

To try a patch, apply it at the root of the repository with `patch -p0 < scripts/quiet-port/keep-early-requests.patch`, build `caltrop-server`, and measure through `swap_proxy.py` with a hold of 2 ms.

## Recordings in `data/field/quiet-port`

| Item | Content |
|---|---|
| `1797896317-al-khobar-saudi-arabia.*` | Tier 3 and the baseline, six quiet seconds before each of 26 connections |
| `tiers/` | Every tier and the baseline, six quiet seconds before each of 20 connections, from the virtual machine to the dedicated-core server. Published as tables only, without their ledgers |
| `order.csv` | Arrival order of the client's datagrams in the `tiers/` run, taken at the server. I, H and S mark Initial, Handshake and 1-RTT packets |
| `probe.csv.gz` | Arrival times of the UDP probe, with the patterns of `patterns.py` |
| `probe-first.csv.gz` | An earlier probe with four patterns: the TLS shape after 6 s (1) and after 1.5 s (2), twelve datagrams at once (3) and the TLS shape with six datagrams first (4) |
| `where.csv` | The answers to five runs of `where.py` on 23 December 2026, one line per trial with the order in which they came back |
| `swap/` | Loopback runs on the dedicated-core server as shipped, with `keep-early-requests.patch` (keep) and with `authenticated-only.patch`, in order and swapped |
