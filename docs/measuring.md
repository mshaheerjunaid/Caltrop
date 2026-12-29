# Measuring

This page explains how to repeat the measurements on [the results page](results.md), or to make new ones on other machines and other networks. Every tool writes its results under a dated name and refuses to overwrite an existing file.

## Before You Start

You need Rust 1.95 or newer and a C compiler. Caltrop's own algorithms are pure Rust, and the compiler is for ring, the library behind the TLS 1.3 baselines. On Windows rustup offers the Visual Studio build tools with the "Desktop development with C++" workload, which is all it takes.

Some of the experiments need a little more than that:

- Google Chrome for the page loads. The harness finds it in the usual place, and `--chrome PATH` points it elsewhere.
- Python 3.10 or newer for the analysis scripts, with numpy for the ones that compute intervals and matplotlib for the figure.
- ProVerif 2.05 or newer on your `PATH` for the symbolic models.

Two environment variables put a name on the results. `CALTROP_OPERATOR` is the person or team that runs the measurement and `CALTROP_MACHINE` the model of the computer. Every report and ledger records both, together with the processor and the computer's network name. Without them the account name and the network name stand in.

The commands below are written for any system. On Windows the files in `scripts\windows` run the same ones with a double click, for example `bench.bat`, `field-client.bat` and `pageload-run.bat`, and pass on whatever options you add.

## What Each Tool Writes

| Measurement | Command | Results |
|---|---|---|
| Computing time of every algorithm, every tier and the TLS 1.3 baseline, and the server's capacity | `cargo run --release -p caltrop-bench -- --iterations 1000 --warmup 10 --windows 30` | `data/benchmarks/bench_*` |
| Bytes per flight | `cargo run --release -p caltrop-budget` | `data/benchmarks/budget_*` |
| Every tier over a real path | `cargo run --release -p caltrop-quic --bin caltrop-client -- --server HOST:4433 --count 1000` | `data/field` |
| Every tier over the emulated profiles | `cargo run --release -p caltrop-quic --bin caltrop-client -- --local --profile all --count 200` | `data/emulated` |
| The emulator's check of itself | `cargo run --release -p caltrop-netem -- check` | `data/netem` |
| Your own line as a profile | `cargo run --release -p caltrop-netem -- probe --server HOST:4434` | `data/profiles` |
| A recording of web pages | `cargo run --release -p caltrop-pageload -- record --sites scripts/pageloads/sites.txt` | `data/archives` |
| Page loads in Chrome | `cargo run --release -p caltrop-pageload -- run --archive FILE --screenshots` | `data/pageloads` |
| A flood of handshakes that never finish, on Windows | `scripts\windows\flood.bat` | `data/flood` |

The tools that time something work in rounds. A round visits every arm once, in an order shuffled from a seed that goes into the results, so that a machine that warms up or a path that degrades touches all of them alike. Warm-up rounds stay on file and are not counted. Close other heavy programs first, and keep a laptop on mains power.

## Flooding a Server

`caltrop-flood` sends genuine ClientHellos of one arm from many loopback addresses and throws every reply away, as a sender with a forged address would never see one, so a Retry ends each attempt while a server that skips it computes its first flight and then holds the half-open handshake until it times out. `flood.bat` builds the programs and runs `flood.ps1`, which starts a server held to two logical cores and then, for TLS 1.3, Tier 3 and Tier 4, lets `caltrop-client` make 40 connections on the quiet server and 40 more while the flood runs at 200 hellos a second from 200 addresses. It does this twice, once with the server's default Retry, sent once eight handshakes are running, and once with no Retry at all. The flooder and the client run on cores of their own, every program seals its own ledger, and `phases.csv` records when each phase ran and how much processor time the server used in it. Options set the rate (`-Rate`) and the number of connections (`-Count`).

## Measuring a Real Path

Start the server on a machine with a public address. It answers Caltrop on UDP port 4433 and the TLS 1.3 baseline on 4443, so both have to be open.

```
cargo run --release -p caltrop-quic --bin caltrop-server
```

It makes a fresh test PKI at every start and writes the public half to `trust.bundle`. Copy that file by a channel you trust into the folder from which you run the client, compare the fingerprint that both ends print, and measure.

```
cargo run --release -p caltrop-quic --bin caltrop-client -- --server HOST:4433 --count 1000 --vantage "Your City"
```

A thousand rounds over a long path take well over an hour. If you have to stop early, press Ctrl-C once. The round in progress finishes, so every arm keeps the same number of rounds, and what was measured is saved and sealed. The server seals its own ledger when it stops, whether by Ctrl-C, by SIGTERM or because an SSH session drops.

A home router or an operator's network can stop forwarding one flow while others from the same address still pass. When a connection times out, the client therefore carries on from a new local port. With `--keep-port` it stays on one port for the whole run, as every run of the study's campaign did.

Tier 4's flights are larger than QUIC's usual initial congestion window, and so are most server flights in the other tiers. To see what a larger window recovers, start a second server with `--initial-window 64000` and give the client the same option.

For a campaign of several days, start the server with `--seal-every 24`. It then seals its ledger once a day and carries on in a new file whose first entry holds the head of the previous one. Everything that ran the study's own campaign, from the setup of the machines to the analysis, is in [scripts/campaign](../scripts/campaign/README.md).

## Network Profiles

The study compares the arms under five emulated profiles.

| Profile | Round Trip | Loss per Direction | Bandwidth | Queue |
|---|---|---|---|---|
| Lab | 1 ms | none | 1 Gbit/s | 125,000 B |
| Broadband | 20 ms | 0.1% | 50 Mbit/s | 125,000 B |
| Mobile | 60 ms ± 20 ms | 1% | 10 Mbit/s | 75,000 B |
| Transcontinental | 150 ms | 0.5% | 20 Mbit/s | 375,000 B |
| Lossy | 100 ms | 4% in bursts of three | 5 Mbit/s | 65,536 B |

The emulator is a relay in user space that needs no administrator rights. It carries UDP payloads of up to 1,472 bytes and charges bandwidth for the IP and UDP headers. Each queue holds one bandwidth-delay product with a floor of 64 KiB. Jitter moves the delay of each direction as a whole and is drawn afresh every 10 ms, so packets that travel together keep their spacing and never overtake one another.

The tools call the third profile "Mobile-like", because no emulation of this kind reproduces a real mobile network. Run `caltrop-netem check` on the machine that will run an experiment. It measures every profile against its own settings, reports how late each datagram left and seals the table. A slow machine may not hold the Lab profile's 1 Gbit/s, and a profile that the check marks as off should be reported as measured.

A sixth profile can be your own line. Start `caltrop-netem echo` on the server, open UDP port 4434 and run the probe from the table above. It pings for a minute, sends trains of back-to-back datagrams each way and writes a profile file that any `--profile` option accepts.

## Page Loads

The harness follows the record and replay method of Web Page Replay. `record` loads each site once through Chrome over the real internet and keeps every response exactly as the origin sent it. `run` then loads the pages again from that recording, ten times per arm and profile by default, in an unmodified Chrome whose connections all reach a local front end. The front end opens one connection per origin across the emulated link to a replay server, with the arm under test, so between two arms only the secure transport changes.

Each load starts in a fresh browser context, and the timings are the page's own: time to first byte, first and largest contentful paint, and the load event. `view --archive FILE --tier 4 --profile mobile` opens a visible window for a look at one arm by hand.

## Checking the Claims

Every claim the paper makes about the code has a test that fails when the claim stops being true. `cargo test --workspace --release` runs them all, and `scripts\windows\claims.bat` does the same and keeps the output as a dated log.

| Claim | Command | What It Checks |
|---|---|---|
| Bytes per tier | `cargo test -p caltrop-params` and `cargo test -p caltrop-core --test handshake` | Every size in the registry against its implementation, and the bytes on the wire against the registry |
| Which guarantees survive which breaks | `cargo test -p caltrop-core --release --test drills -- --nocapture` | 232 drills in which an attacker with every key of the broken families attacks the real code |
| The same, symbolically | `python3 proverif/generate.py`, `python3 proverif/run.py`, `python3 proverif/run.py --attack` and `python3 proverif/run.py --reach` | 512 ProVerif models and 74 attack models against `proverif/expected.csv`, and 10 reachability models showing that honest sessions complete |
| Both derivations agree | `cargo test -p caltrop-params proverif_expectations_agree_with_this_crate` | The Rust derivation against all 1,472 expected outcomes |
| Downgrade, tampering and forgery fail | `cargo test -p caltrop-core --test attacks` | 16 targeted attacks, among them a server certifying another's name and Tier 4 under pairs of breaks |
| Mutated input does not complete a handshake | `cargo test -p caltrop-core --release --test fuzz` | Mutated messages and flights for every tier |
| A batch signature proves its own handshake only | `cargo test -p caltrop-core batch` | Every member verifies, and an edited or transplanted proof is refused |
| Caltrop runs inside standard QUIC | `cargo test -p caltrop-quic --release` | The test vectors of RFC 9001, and real connections for every tier and both baselines |
| A new local port gets past a stuck flow | `cargo test -p caltrop-quic --release --test loopback a_new_local_port` | A relay that stops forwarding one client port, with connections before and after the port changes |
| Handshakes finish under bursty loss | `cargo test -p caltrop-quic --release --test loopback handshakes_survive` | Eighty handshakes of Tiers 1 and 3 over the Lossy profile without a stall |
| The emulator does what its profile says | `cargo test -p caltrop-netem` | Delay, jitter, loss, bandwidth, queue and MTU, first as arithmetic and then through real sockets |
| The replay serves the recording over every arm | `cargo test -p caltrop-pageload` | One handshake per origin, with exact matches, nearest matches and misses counted |
| Chrome records and replays a site | `cargo test -p caltrop-pageload --test chrome -- --ignored` | A site with two origins, recorded and replayed through Chrome |
| The Results screen catches edited numbers | `cargo test -p tiltyard` | One changed number in a table or in the samples is flagged |
| No dependency has a known vulnerability | `cargo audit --deny warnings` and `cargo deny check` | The RustSec advisories, licences and sources |
