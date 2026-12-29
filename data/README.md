# The Data

These are the measurements behind the paper, kept as the tools wrote them. Nothing here has been edited, and runs that failed are counted like all the others. The tables that the paper and [docs/results.md](../docs/results.md) quote are in `tables/`, and each of them can be rebuilt from the raw files with a script in this repository.

## Two Copies

The repository carries everything except the bulkiest raw files, which together take about half a gigabyte. Those are in `Caltrop-0.1.0-data.zip`, part of the Zenodo record that accompanies the paper. Unpack that archive over a copy of the repository and every path below exists. `SHA256SUMS.txt` lists the hash of every file in the full set except this page, and from the top folder `sha256sum -c --ignore-missing data/SHA256SUMS.txt` checks the ones you have.

| Path | Contents | In the Repository | In the Archive |
|---|---|:---:|:---:|
| `tables/` | Result tables of the campaign, the server, the quiet ports and the page loads | yes | yes |
| `benchmarks/` | Computing time and capacity on the laptop, the byte budget, and two logs of the claim tests, one from the day the campaign began and one with this source; the TLS 1.3 runs of 29 December are in the repository only | yes | yes |
| `flood/` | The loopback flood of unfinished handshakes, with the server's, the client's and the flooder's ledgers and the trust bundles the client used | yes | |
| `field/campaign/` | 374 runs with quinn's standard initial window of 12,000 bytes | | yes |
| `field/campaign-wide/` | 378 runs with an initial window of 64,000 bytes | | yes |
| `field/campaign-dedicated/` | 12 runs from Helsinki against the copy of the server on dedicated cores | | yes |
| `field/quiet-port/` | The experiments on ports that fall quiet, described in [scripts/quiet-port](../scripts/quiet-port/README.md) | yes | yes |
| `field/1797738395-al-khobar-saudi-arabia.*` | A trial run from Al-Khobar on the morning of 20 December, before the campaign and not part of it | yes | yes |
| `server/` | The servers' own ledgers and the trust bundles their clients used | | yes |
| `emulated/` | 7,000 handshakes over the five emulated network profiles | yes | yes |
| `netem/` | The link emulator's check of itself on the study's laptop | yes | yes |
| `profiles/` | The line from Al-Khobar, measured into a network profile | yes | yes |
| `pageloads/` | 3,500 counted page loads in Chrome, with 350 warm-up loads | yes | yes |
| `archives/` | The ledger of the recording that the page loads replay | yes | yes |

ProVerif's full output, one text file per model, is in the archive too, under `proverif/results/`, while the repository keeps the verdicts alone, apart from the small reachability run, whose output sits beside its verdicts.

The recording itself stays unpublished, and so do the screenshots taken during the page loads, because they contain other people's web pages. Its ledger names the ten sites and holds the SHA3-512 hash of the recording, and `caltrop-pageload record` makes a new one from the same list.

## Reading a Field Run

File names start with the Unix time at which the run began. A run visits every tier and the TLS 1.3 baseline once per round, in an order shuffled from a recorded seed, and the first round is a warm-up that stays on file without being counted.

| Column | Meaning |
|---|---|
| `offered`, `tier` | The arm that was measured and the tier the server chose; `tls` is TLS 1.3 with X25519MLKEM768 |
| `index`, `warmup` | The round, and whether it was the warm-up |
| `ok`, `error` | Whether the connection completed, and quinn's reason if it did not |
| `connect_ms` | From the start until the client could send its request |
| `first_byte_ms` | From the start until the first byte of the answer arrived |
| `total_ms` | From the start until all 4,096 bytes of the answer were there |
| `rtt_ms` | quinn's estimate of the round trip at the end of the connection |
| `tx_bytes`, `rx_bytes`, `tx_datagrams`, `rx_datagrams` | UDP payload and datagrams sent and received by the client |
| `key_confirmed` | Whether the client verified the server's Finished |
| `initial_window` | The initial congestion window in bytes |
| `profile`, `emu_drops` | The emulated network and the datagrams it dropped; both are empty on a real path |

Every path has its own round trip, so compare arms within one vantage point and one window. In the KEM tiers the client sends its request before the server has finished computing, which makes `first_byte_ms` the fair measure between tiers.

## Checking a Ledger

Every tool that measures writes a ledger next to its results. Each entry carries the hash of the entry before it, and the last line is an ML-DSA-87 signature over the end of the chain, so any later edit is found. `tables/seals.csv` lists the head and the seal key of every ledger that was published.

```
cargo run --release -p caltrop-quic --bin caltrop-ledger -- data/benchmarks/bench_20261220-162506Z.ledger
python3 scripts/verify_ledgers.py data
```

The second command checks every ledger it finds and compares it with `tables/seals.csv`. A seal shows that a record has not changed since the run ended. It cannot show that the run was honest, which is why the code that produced it is here as well.

## Rebuilding the Tables

The scripts need Python 3.10 or newer, those marked with an asterisk need numpy as well, and the figure needs matplotlib. All but the last read files that only the archive holds.

| Table | Command |
|---|---|
| `campaign.csv` * | `python3 scripts/campaign/summary.py data/field --csv campaign.csv` |
| `failures.txt` | `python3 scripts/campaign/failures.py data/field` |
| `server.txt` | `python3 scripts/campaign/server.py data/server` |
| `quiet-ports.txt` | `python3 scripts/quiet-port/campaign_gaps.py data/field` |
| The figure in `docs/figures` * | `python3 scripts/campaign/figure.py data/field campaign.png` |
| `page-loads.txt` * | `python3 scripts/pageloads/relative.py data/pageloads/pageloads-20261220-063904Z.csv` |

## When and Where

The campaign ran from 20 December 2026, 16:00 UTC, to 28 December 2026, 16:00 UTC, in 96 slots of two hours. Its server was a virtual machine with two shared cores in Nuremberg, and a copy on dedicated cores ran beside it for the first day. The clients were the study's laptop behind a home 5G router in Al-Khobar, Saudi Arabia, and virtual machines in Helsinki, Ashburn and Singapore. Each of the three cloud machines completed all of its 192 runs. Al-Khobar completed 176, because five runs that lost their path took up to four hours each and the runs that fell due in that time were skipped.

The binaries were built on 20 December 2026 from an earlier state of this source. Their client kept one local port for a whole run, as this one does with `--keep-port`. In Tiers 0, 1 and 2 it would also have accepted a chain of up to four certificates, where this one insists on the two that the study's servers sent. The break analysis in `caltrop-params`, some tests, how strictly a ledger is read, how the link emulator checks its own MTU, the look of Tiltyard, the place of some helper functions and the wording of comments, names, defaults and messages were different too, and none of these changes a handshake or a measurement. The TLS 1.3 timings and the flood of 29 December ran on binaries built that day from this source.
