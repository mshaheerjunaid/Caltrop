<h1 align="center">
<img src="docs/brand/caltrop.png" alt="The Caltrop seal" width="20%" align="left">
<img src="crates/tiltyard/assets/brand/tiltyard-seal-512.png" alt="The seal of Tiltyard, Caltrop's control room" width="20%" align="right">
<br><br>Caltrop<br clear="all">
</h1>
<p align="center"><em>A post-quantum handshake for QUIC that stays standing when one kind of mathematics falls</em></p>

The move to post-quantum TLS trusts a single idea twice. ML-KEM protects the session's secret and ML-DSA is meant to prove who the server is, and both rest on module lattices. The elliptic curves that still run beside them are no help once a large quantum computer exists, so from then on one good attack on module lattices would open recorded traffic and let the attacker pose as the server. Two candidates from NIST's own competition fell to attacks of that kind in 2022. Rainbow, a finalist among the signatures, lost its smallest second-round parameters to a weekend on a laptop, and SIKE's smallest followed five months later in about an hour on a single core.

Caltrop replaces the TLS 1.3 handshake inside QUIC and spreads both jobs across unrelated families of mathematics, so that the connection survives when one of them breaks. It is named after the old iron device with four spikes that always lands with one of them pointing up. How much safety a connection gets is a choice between six tiers, and the question I wanted to answer is what each step up costs on a real network.

This repository holds the code, the protocol specification, the symbolic proofs and the measurements behind the paper *A Tiered Cross-Family Authenticated Key Exchange for Post-Quantum QUIC with Symbolic Security Analysis and Wide-Area Performance Evaluation*. Caltrop is a research prototype and must not protect real traffic.

## The Six Tiers

| Tier | Key Exchange | How the Server Proves Itself | What the Connection Survives |
|---|---|---|---|
| 0 | X448 and ML-KEM-1024 | ML-DSA-87 signature and certificate chain | A quantum computer, while module lattices hold |
| 0m | as Tier 0 | ML-DSA-87 signature, certificate in an ML-DSA-87 landmark | The same, with 11 kB less to send |
| 1 | X448, ML-KEM-1024 and HQC-5 | as Tier 0 | Recorded traffic also survives a break of module lattices |
| 2 | as Tier 1 | static ML-KEM-1024 and HQC-5 keys, ML-DSA-87 chain | No more than Tier 1, since the chain is still lattice-only |
| 3 | as Tier 1 | the same static keys, landmark signed with ML-DSA-87 and SLH-DSA | A quantum computer and a break of any one post-quantum family |
| 4 | adds eFrodoKEM-1344 | SQIsign-V signature and the static keys, landmark signed by five families | A quantum computer and a break of any two, except that plain LWE and codes together open recorded traffic |

Every algorithm runs at its strongest parameter set, so Tier 0 already has the post-quantum algorithms that the CNSA 2.0 profile asks for, and the comparison between tiers stays fair. A landmark is a Merkle tree of certificates whose signed root reaches the client ahead of time, which keeps the largest signatures out of the handshake. Tier 2 is there to show a trap, because two families in the server's keys do not help while the certificate above them rests on one.

## What It Costs

One server in Nuremberg was measured every two hours for eight days in December 2026, from a laptop behind a home 5G router in Al-Khobar and from cloud machines in Helsinki, Ashburn and Singapore. The table gives the median time from opening a connection to the first byte of the answer, in milliseconds, with QUIC's usual initial window. It summarises 261,800 connections, and 264,600 more were made with a wider window.

| | Al-Khobar | Helsinki | Ashburn | Singapore |
|---|---:|---:|---:|---:|
| TLS 1.3 with X25519MLKEM768 | 237 | 52 | 205 | 350 |
| Tier 0 | 456 | 113 | 418 | 712 |
| Tier 0m | 349 | 86 | 316 | 537 |
| Tier 1 | 495 | 139 | 435 | 731 |
| Tier 2 | 633 | 185 | 553 | 924 |
| Tier 3 | 563 | 157 | 485 | 812 |
| Tier 4 | 1,344 | 760 | 1,198 | 1,659 |

<p align="center"><img src="docs/figures/campaign.png" alt="Median time to first byte in every two-hour slot of the campaign, for the TLS 1.3 baseline, Tier 3 and Tier 4 from each of the four places" width="640"><br><em>The same times slot by slot, for the baseline, Tier 3 and Tier 4</em></p>

The comparison that matters is Tier 3 against Tier 0, which has the same strength and trusts one family. Surviving any single break adds between 44 ms, from Helsinki, and 107 ms, from Al-Khobar. On the three long paths most of this comes from QUIC's initial window. When the server may open with 64,000 bytes instead of 12,000, the difference shrinks to 20 ms from Al-Khobar and 26 ms from Ashburn, and from Singapore Tier 3 is even the faster of the two, at 502 against 539 ms. Tier 4 is a different matter, because it kept the campaign's small server busy for about half a second per handshake, mostly with one signature. It suits connections that are few and stay open for long.

[The results page](docs/results.md) has the campaign in full, with its confidence intervals and the 3,311 connections that failed, and goes on to the computing times, the page loads in Chrome and the emulated networks.

## How the Claims Are Checked

What each tier survives follows from an analysis of every combination of breaks, and two separate kinds of test confirm it. The first is symbolic, with 512 ProVerif models and 74 attack models that answer 1,472 questions about secrecy and authentication, all of them as the analysis predicts, and ten more models show an honest session completing in every tier. The second runs 232 drills in which an attacker holds every private key of the broken families and attacks the real code.

The byte counts are compared with each algorithm's own implementation, and the QUIC side runs against the test vectors of RFC 9001. Each measurement ends in a ledger with a chain of hashes and an ML-DSA-87 seal, so a number that was changed afterwards is noticed. [docs/measuring.md](docs/measuring.md) lists the command behind every claim.

## Tiltyard

Tiltyard is the control room, named after the yards in which knights practised the joust. It runs on your own machine, where it carries out real handshakes, breaks families on demand to see which tiers hold, and reads the sealed results back together with their checks.

<p align="center"><img src="docs/screenshots/break-lab.png" alt="The break lab with elliptic curves and module lattices broken, and the drill's verdict for every tier" width="860"></p>

<table>
<tr>
<th width="33%">A handshake, flight by flight</th>
<th width="33%">Benchmarks with their seals</th>
<th width="33%">Page loads over five networks</th>
</tr>
<tr>
<td valign="top"><img src="docs/screenshots/lists.png" alt="The lists, with the bytes of a real Tier 3 handshake"></td>
<td valign="top"><img src="docs/screenshots/results.png" alt="The results screen, with its provenance checks and the server's capacity"></td>
<td valign="top"><img src="docs/screenshots/networks.png" alt="The networks screen, with page loads per profile and tier"></td>
</tr>
</table>

## Getting Started

You need [Rust](https://rustup.rs) 1.95 or newer, a C compiler and a few minutes of patience for the first build.

```
git clone https://github.com/mshaheerjunaid/Caltrop
cd Caltrop
cargo run --release -p tiltyard
```

Tiltyard opens in a browser window, and the first handshake is one click away. On Windows a double click on `scripts\windows\tiltyard.bat` does the same. To run every test, use `cargo test --workspace --release`, and to measure a path of your own, follow [docs/measuring.md](docs/measuring.md).

## Where Things Are

| Path | Contents |
|---|---|
| `crates/caltrop-params` | The algorithms, the tiers and the analysis of what each break costs |
| `crates/caltrop-core` | The handshake itself, with the combiner, the key schedule, landmarks, batch signing and the sealed ledger |
| `crates/caltrop-quic` | Caltrop inside QUIC through quinn, the TLS 1.3 baselines, the server and client of the campaign, and a flood of handshakes that never finish |
| `crates/caltrop-netem`, `crates/caltrop-pageload` | The link emulator, and the harness that replays recorded pages in Chrome |
| `crates/caltrop-bench`, `crates/caltrop-budget` | Computing time and server capacity of every tier and of TLS 1.3, and the bytes of every flight |
| `crates/tiltyard` | The control room |
| `proverif` | [The symbolic models](proverif/README.md), with their generator, the expected outcomes and the results |
| `spec` | [The protocol](spec/draft-junaid-caltrop-00.txt), written in the form of an Internet-Draft, with its kramdown-rfc source |
| `scripts` | [The field campaign](scripts/campaign/README.md), the experiments on [ports that fall quiet](scripts/quiet-port/README.md), the analysis behind every table, and launchers for Windows |
| `data` | The measurements, with [a guide](data/README.md) to their columns and checks |
| `docs` | [An introduction](docs/learn.md) for newcomers, [the design decisions](docs/design.md), [the results](docs/results.md), and the [threat model](docs/security/threat-model.md) with [the project's own review](docs/security/review.md) |
| `vendor` | quinn-proto 0.11.19 with [a change](vendor/PATCHES.md) for lost packets in long first flights |

The bulkiest raw files, the campaign's 764 runs and the server's own records, are too large for this repository. They are in [the data archive on Zenodo](https://doi.org/10.5281/zenodo.25747549) that accompanies the paper, and `data/README.md` explains how the two fit together.

## Limits

The libraries behind the public-key algorithms have had no independent audit that I know of, and nobody independent has examined this code either. The symbolic models treat each algorithm as perfect until it breaks outright, and they leave out batch signing, which rests on a published reduction. The measurements come from one server and four clients over eight days, so another network or a larger server will give other numbers. If you find a flaw, [SECURITY.md](SECURITY.md) says how to reach me.

## Citing Caltrop

Please cite the paper and, if you use the code or the measurements, the Zenodo record as well, at https://doi.org/10.5281/zenodo.25747549. [CITATION.cff](CITATION.cff) holds the details, and GitHub turns it into a reference under "Cite this repository".

## Licence

The code, the documents and the data are released under the [MIT licence](LICENSE). The copy of quinn-proto in `vendor` keeps its own MIT and Apache 2.0 licences, and Tiltyard's typefaces come under the SIL Open Font License.

Muhammad Shaheer Bin Junaid, contact@mshaheerbjunaid.com
