# Results

The numbers on this page come from the files in [`data`](../data/README.md), and each section names the file and the script behind it. Times are medians, and the smaller figures beside them are 95% confidence intervals from 10,000 bootstrap resamples.

## The Field Campaign

A test server in Nuremberg was measured every two hours for eight days, from 20 to 28 December 2026. Four places took turns, so that the server normally faced one of them at a time: a laptop behind a home 5G router in Al-Khobar, Saudi Arabia, and virtual machines in Helsinki, Ashburn and Singapore. In every slot each place opened 100 connections per tier and 100 to a TLS 1.3 baseline with X25519MLKEM768, once with each of two initial congestion windows, and every connection fetched 4,096 bytes. That adds up to 534,800 connections in 764 runs, with a dedicated-core copy of the server on the first day included.

The two tables give the time from opening a connection to the first byte of the answer, in milliseconds. Connections of one run share the state of the path at that hour, so the intervals come from resampling whole runs. They are narrow, since none reaches further than 2.4% from its median, and 95% of the medians of single runs lie within 4.9% of the campaign's. The figure shows the standard window slot by slot. The gaps in the lines from Al-Khobar are runs that fell due while another one was stuck, which a later section explains.

<p align="center"><img src="figures/campaign.png" alt="Median time to first byte in every two-hour slot, for the TLS 1.3 baseline, Tier 3 and Tier 4 from each of the four places" width="640"></p>

**Initial window of 12,000 bytes, quinn's default and the size RFC 9002 recommends**

| Arm | Al-Khobar | Helsinki | Ashburn | Singapore |
|---|---:|---:|---:|---:|
| TLS&nbsp;1.3 | 236.6 <sub>234.6 to 238.5</sub> | 52.0 <sub>51.9 to 52.0</sub> | 204.8 <sub>204.2 to 206.2</sub> | 350.0 <sub>348.2 to 354.2</sub> |
| Tier&nbsp;0 | 455.7 <sub>453.4 to 458.0</sub> | 112.5 <sub>112.3 to 112.7</sub> | 418.4 <sub>415.3 to 425.0</sub> | 712.1 <sub>707.8 to 727.6</sub> |
| Tier&nbsp;0m | 348.7 <sub>347.0 to 350.4</sub> | 85.9 <sub>85.7 to 86.1</sub> | 315.9 <sub>313.2 to 319.8</sub> | 536.8 <sub>533.1 to 546.7</sub> |
| Tier&nbsp;1 | 494.6 <sub>491.6 to 497.6</sub> | 139.3 <sub>139.0 to 139.7</sub> | 435.0 <sub>431.4 to 438.9</sub> | 731.1 <sub>726.4 to 742.8</sub> |
| Tier&nbsp;2 | 632.9 <sub>629.5 to 636.8</sub> | 184.6 <sub>184.1 to 185.1</sub> | 553.2 <sub>548.8 to 558.1</sub> | 924.3 <sub>918.5 to 938.1</sub> |
| Tier&nbsp;3 | 562.8 <sub>559.6 to 565.9</sub> | 156.6 <sub>156.2 to 157.2</sub> | 485.3 <sub>481.6 to 490.1</sub> | 812.0 <sub>806.6 to 823.7</sub> |
| Tier&nbsp;4 | 1,343.7 <sub>1,338.6 to 1,349.0</sub> | 760.4 <sub>757.3 to 763.7</sub> | 1,197.8 <sub>1,193.2 to 1,203.1</sub> | 1,659.0 <sub>1,653.4 to 1,664.7</sub> |

**Initial window of 64,000 bytes, larger than any tier's flight**

| Arm | Al-Khobar | Helsinki | Ashburn | Singapore |
|---|---:|---:|---:|---:|
| TLS&nbsp;1.3 | 232.6 <sub>231.0 to 234.2</sub> | 52.0 <sub>51.9 to 52.0</sub> | 209.7 <sub>204.9 to 210.6</sub> | 349.4 <sub>347.7 to 354.1</sub> |
| Tier&nbsp;0 | 349.3 <sub>347.4 to 351.2</sub> | 88.0 <sub>87.8 to 88.2</sub> | 317.3 <sub>314.9 to 320.4</sub> | 538.6 <sub>533.6 to 549.3</sub> |
| Tier&nbsp;0m | 347.3 <sub>345.0 to 349.3</sub> | 86.0 <sub>85.8 to 86.2</sub> | 315.6 <sub>313.2 to 318.9</sub> | 536.6 <sub>531.8 to 547.3</sub> |
| Tier&nbsp;1 | 387.0 <sub>384.1 to 390.0</sub> | 139.0 <sub>138.7 to 139.3</sub> | 378.3 <sub>376.6 to 380.3</sub> | 600.4 <sub>597.2 to 611.0</sub> |
| Tier&nbsp;2 | 439.7 <sub>436.3 to 442.9</sub> | 165.7 <sub>165.1 to 166.2</sub> | 414.0 <sub>411.9 to 416.2</sub> | 650.9 <sub>646.4 to 657.2</sub> |
| Tier&nbsp;3 | 369.3 <sub>366.9 to 372.1</sub> | 137.9 <sub>137.4 to 138.4</sub> | 343.5 <sub>342.1 to 344.7</sub> | 502.3 <sub>501.1 to 504.0</sub> |
| Tier&nbsp;4 | 1,091.9 <sub>1,087.5 to 1,096.8</sub> | 724.3 <sub>721.2 to 727.3</sub> | 999.5 <sub>995.6 to 1,002.8</sub> | 1,203.1 <sub>1,199.2 to 1,206.7</sub> |

From Al-Khobar the baseline also has a figure for connections whose port had been in use within the last five seconds, 229.4 ms with the standard window and 228.1 ms with the wide one, for reasons that the section on quiet ports explains.

Round trips account for most of the differences, and TLS 1.3 needs two of them before its answer arrives. A Tier 0 server may send no more than three times what it has received until the client's address is validated, and its flight of 21 kB also outgrows the standard window, so on the long paths it needs four. Tier 3's client sends more, which raises that allowance to 28,800 bytes and lets the server's whole flight through, and only the initial window still holds it back. With the wide window Tier 3 therefore answers sooner from Singapore than Tiers 0 and 0m do, although a single lattice break defeats both of those. It is the one column of the two tables in which diversity pays for itself.

Tier 4 waits for its SQIsign-V signature on every path. The server in Nuremberg spent a median of 502 ms computing for a Tier 4 handshake and 25.2 ms for one in Tier 3. The copy on dedicated cores needed 291 and 17.2 ms. On the first day, when Helsinki measured both, those faster cores brought Tier 4's first byte forward from 758 to 552 ms and Tier 3's from 159 to 146 ms. The shared machine never lost measurable processor time to other tenants.

Files: `data/tables/campaign.csv` from `scripts/campaign/summary.py`, `data/tables/server.txt` from `scripts/campaign/server.py`, and the figure from `scripts/campaign/figure.py`.

### Connections That Failed

None of the 411,600 connections from the three cloud machines failed. The home line in Al-Khobar lost 3,311 of its 123,200, and 3,310 of those belong to five runs.

| Run Began (UTC) | Window | Lost by the Tiers | Lost by the Baseline | Length |
|---|---|---:|---:|---:|
| 23 December, 14:00 | wide | 600 of 600 | 1 of 100 | 3 h 26 min |
| 24 December, 14:00 | wide | 600 of 600 | 9 of 100 | 3 h 28 min |
| 25 December, 00:00 | standard | 1 of 600 | 0 of 100 | 11 min |
| 26 December, 12:10 | wide | 600 of 600 | 100 of 100 | 3 h 58 min |
| 27 December, 10:00 | wide | 600 of 600 | 100 of 100 | 3 h 58 min |
| 27 December, 18:00 | wide | 600 of 600 | 100 of 100 | 3 h 58 min |

The five long runs look like a path that did not forward particular flows, in each case from the run's first connection on. Every run of the campaign kept one local port from start to finish, as the client does with `--keep-port`, so the connections that followed went out over the same flow. During the first of them the server's captures show none of the tiers' packets arriving, while datagrams from the same address to another port did arrive. During the third the server saw no packet from the client in 150 seconds, and yet 36 single datagrams that I sent from fresh ports of the same address all came through. The captures stay unpublished, because they show the address of the home line. The other three places reached the same server in those hours without a failure. In the first two runs the baseline recovered after its port had rested for two minutes, and in the last three the same pauses did not help.

I take this for a device at the home end, the router or the operator's network behind it, that keeps a state for every flow. What triggers it is still open, because the evidence points in two directions. All five fell among the 90 runs with the wide window and none among the 86 with the standard one, which would happen by chance in about 3 cases out of 100. Larger bursts cannot be the whole story, though, since in two of the five the connection that failed first was a baseline one, whose packets are the same with either window. Each long run also cost Al-Khobar the runs that fell due while it lasted, which is why it completed 176 of 192.

File: `data/tables/failures.txt` from `scripts/campaign/failures.py`.

### Ports That Fall Quiet

From Al-Khobar, many baseline connections took about half a second longer than the rest. They are the ones that followed a pause of more than five seconds on the baseline's port, and 3,480 of 8,522 such connections were slow, against 7 of 8,766 made sooner. The other three places show 2 slow connections among 21,028 after the same pause. Something at the home end swaps the second pair of datagrams of a flow that has been idle, and TLS 1.3 places the client's Finished and its first request in exactly that pair. When the request overtakes the Finished, the server cannot read it yet and drops it.

The tiers escape this only because their last flight leaves later. With the packets swapped on purpose, every tier stalls as the baseline does. A buffer in the server removed the stall in that emulation, and [scripts/quiet-port](../scripts/quiet-port/README.md) holds the experiments and the patch.

| Median Time from Connection to First Byte, Request Overtaking | TLS 1.3 | Tier 3 |
|---|---:|---:|
| quinn-proto 0.11.19 as vendored here | 546 ms | 541 ms |
| with a buffer for packets the server can authenticate, as on quinn's development branch | 118 ms | 518 ms |
| with `keep-early-requests.patch`, which also keeps packets whose keys are still missing | 118 ms | 239 ms |

Without any swapping the same setup gives 116 ms and 236 ms. The campaign's servers ran with neither buffer, so that every slot measured the same code.

Files: `data/tables/quiet-ports.txt` from `scripts/quiet-port/campaign_gaps.py`, and `data/field/quiet-port/`.

## Computing Time

Measured on an ASUS ROG Strix G16 with an Intel Core i9-14900HX under Windows 11, in 1,000 counted rounds after 10 of warm-up.

| Algorithm | Public Key (B) | Ciphertext or Signature (B) | Key Generation (ms) | Encapsulate or Sign (ms) | Decapsulate or Verify (ms) |
|---|---:|---:|---:|---:|---:|
| X448 | 56 | 56 | 0.25 | 0.50 | 0.25 |
| ML-KEM-1024 | 1,568 | 1,568 | 0.033 | 0.030 | 0.025 |
| HQC-5 | 7,237 | 14,421 | 0.91 | 1.56 | 2.49 |
| eFrodoKEM-1344-SHAKE | 21,520 | 21,632 | 4.29 | 4.50 | 4.44 |
| ML-DSA-87 | 2,592 | 4,627 | 0.20 | 0.35 | 0.14 |
| SLH-DSA-SHA2-256s | 64 | 29,792 | 15.1 | 223 | 0.30 |
| SQIsign-V | 169 | 406 | 47.8 | 151 | 16.1 |
| UOV-V-pkc | 446,992 | 275 | 5.57 | 0.11 | 0.20 |
| FAEST-256s | 48 | 20,696 | 0.002 | 36.4 | 36.2 |

| Tier | Client Sends (B) | Server Sends (B) | Client Computes (ms) | Server Computes (ms) | Server Handshakes per Second |
|---|---:|---:|---:|---:|---:|
| TLS 1.3 | 1,441 | 2,160 | 0.29 | 0.17 | 24,369 |
| 0 | 1,758 | 20,939 | 1.10 | 0.98 | 8,036 |
| 0m | 1,758 | 9,652 | 0.79 | 0.96 | 7,977 |
| 1 | 9,000 | 35,365 | 4.67 | 2.73 | 4,334 |
| 2 | 25,004 | 36,947 | 6.28 | 4.96 | 2,520 |
| 3 | 25,004 | 25,660 | 5.99 | 4.95 | 2,526 |
| 4 | 46,529 | 47,886 | 31.0 | 160 | 54.4 |
| 4, batched | | | | | 136 |

The last column counts handshakes with 64 arriving at once on 32 logical cores. With batch signing those 64 share 17 SQIsign-V signatures.

These figures belong to one machine on one day. A run of the same program sixteen hours earlier, whose report and ledger are kept beside this one, gave tier times between 6 and 15% higher on the server and capacities between 9 and 20% lower, so small gaps such as the one between Tiers 2 and 3 carry no meaning.

The TLS 1.3 row is the baseline of the campaign, X25519MLKEM768 with the same two-certificate ECDSA P-256 chain, measured like the tiers with rustls in its QUIC mode and no transport around it, so its bytes are the handshake messages QUIC carries in CRYPTO frames. It comes from two later runs on 29 December, one for the handshakes and one for capacity, in which every tier figure came within 8% of the ones above. A Tier 3 server thus computes about 30 times as long per handshake as a TLS 1.3 one and completes about a tenth as many per second.

Files: `data/benchmarks/bench_20261220-162506Z.*`, and `bench_20261229-225519Z.*` and `bench_20261229-225925Z.*` for TLS 1.3, written by `caltrop-bench`.

## Handshake Floods

A server on the laptop, held to two logical cores as the campaign server had two, received 200 ClientHellos a second from 200 loopback addresses that threw every reply away, as a sender with a forged address would never see one. A client on other cores made 40 connections to the same arm, first on the quiet server and then during the flood. The table gives the connections that succeeded and their median time to first byte, warm-up connections left out.

| Server | Arm | Quiet | Median (ms) | During the Flood | Median (ms) |
|---|---|---:|---:|---:|---:|
| Retry once 8 handshakes run (default) | TLS 1.3 | 40/40 | 3.0 | 40/40 | 1.9 |
| | Tier 3 | 40/40 | 20.7 | 40/40 | 14.1 |
| | Tier 4 | 40/40 | 211 | 40/40 | 227 |
| No Retry | TLS 1.3 | 40/40 | 2.8 | 0/40 | |
| | Tier 3 | 40/40 | 18.5 | 0/40 | |
| | Tier 4 | 40/40 | 214 | 0/40 | |

With the Retry, a flooder that never sees the server's answer cannot return its token, so its attempts end before any key exchange and the genuine client still got through every time. Without it, the server accepted hellos until the 32 handshakes it allows in flight were all taken by connections that would never finish, and from then on it refused whatever arrived, 44,408 times over the three floods, the genuine client's connections included. The TLS 1.3 baseline fell exactly as the tiers did, so what such a flood exhausts is the limit on open handshakes rather than the processor, and validating the client's address is the defence that matters. The test does not cover a flooder that answers the Retry from addresses it really holds, which the limit per address is there to slow down.

Files: `data/flood/20261229-230311Z`, written by `caltrop-server`, `caltrop-client`, `caltrop-flood` and `scripts/windows/flood.ps1`.

## Page Loads

An unmodified Chrome 159 loaded ten recorded pages ten times for every arm and network profile. All 3,500 loads completed and none of their handshakes failed. Most of the pages ask for slightly different things on every visit, so 6,079 of the 327,969 requests found no answer in the recording, a share that lies between 1.83 and 1.90% in every arm. In each load Chrome also makes one or two requests of its own to Google's servers, which the recording answers in every arm alike. The table gives the change in largest contentful paint against TLS 1.3, as the geometric mean over the ten pages with its interval.

| Tier | Lab | Broadband | Mobile | Transcontinental | Lossy |
|---|---:|---:|---:|---:|---:|
| 0 | 0% <sub>−3 to +3</sub> | +38% <sub>+29 to +42</sub> | +9% <sub>−6 to +41</sub> | +32% <sub>+9 to +49</sub> | +2% <sub>−18 to +43</sub> |
| 0m | −1% <sub>−4 to +3</sub> | +11% <sub>+7 to +25</sub> | +23% <sub>−4 to +44</sub> | +17% <sub>−1 to +40</sub> | +29% <sub>−2 to +74</sub> |
| 1 | +7% <sub>+3 to +10</sub> | +21% <sub>+14 to +26</sub> | +16% <sub>−1 to +44</sub> | +42% <sub>+13 to +62</sub> | +44% <sub>+4 to +80</sub> |
| 2 | +10% <sub>+7 to +14</sub> | +38% <sub>+30 to +46</sub> | +46% <sub>+22 to +71</sub> | +40% <sub>+17 to +66</sub> | +35% <sub>+10 to +73</sub> |
| 3 | +10% <sub>+7 to +14</sub> | +29% <sub>+23 to +34</sub> | +40% <sub>+10 to +68</sub> | +51% <sub>+25 to +74</sub> | +31% <sub>−2 to +70</sub> |
| 4 | +180% <sub>+171 to +192</sub> | +140% <sub>+131 to +150</sub> | +81% <sub>+49 to +107</sub> | +98% <sub>+62 to +131</sub> | +84% <sub>+48 to +130</sub> |

With ten loads per page and arm the intervals are wide, above all on the three slow profiles, and a difference of ten points between two tiers there should not be read as one. On the broadband and transcontinental profiles Tier 0 already adds 38 and 32%, and Tier 0m, which leaves the certificate chain out, only 11 and 17%. This suggests that much of the delay comes with post-quantum certificate chains and would arrive without any diversity at all.

File: `data/tables/page-loads.txt` from `scripts/pageloads/relative.py`, which also gives the time to first byte and the load event.

## Emulated Networks

The same handshakes over the five emulated profiles, 200 connections per cell with client and server on the laptop, all of them completed. Median time to first byte in milliseconds, standard window.

| Arm | Lab | Broadband | Mobile | Transcontinental | Lossy |
|---|---:|---:|---:|---:|---:|
| TLS&nbsp;1.3 | 4.7 | 43.9 | 130.2 | 305.9 | 217.0 |
| Tier&nbsp;0 | 9.6 | 88.2 | 249.9 | 610.9 | 421.7 |
| Tier&nbsp;0m | 8.3 | 67.2 | 198.5 | 460.2 | 323.4 |
| Tier&nbsp;1 | 15.5 | 92.8 | 280.8 | 618.5 | 455.4 |
| Tier&nbsp;2 | 20.5 | 118.4 | 355.8 | 778.7 | 609.3 |
| Tier&nbsp;3 | 19.2 | 107.2 | 319.6 | 692.1 | 524.8 |
| Tier&nbsp;4 | 203.3 | 326.7 | 675.5 | 1,146.0 | 1,056.1 |

The emulator's check of itself, in `data/netem`, found every profile within its tolerances on this machine, and [docs/measuring.md](measuring.md) lists what each profile stands for.

File: `data/emulated/1797733226-this-computer.csv`, written by `caltrop-client --local --profile all`.

## Symbolic Analysis and Drills

| Evidence | Outcome |
|---|---|
| 512 ProVerif models, one per tier, set of broken families and time of the break, with one set for Tiers 0 and 0m | 464 settled, with all 1,216 properties expected to hold proved and 112 expected attacks found |
| 74 attack models for the active scenarios in which an attack is expected | 182 of 206 attacks found, among them all 144 that the full models had left open |
| Together | All 1,472 queries answered as the analysis predicts |
| 10 reachability models, one per tier and time of the break with no family broken | In every one an honest client accepts, an honest server commits, and both do so for the same transcript |
| 232 break drills against the running code | All agree with the analysis |

[proverif/README.md](../proverif/README.md) describes the models and why the three sets are needed. The verdicts are in `proverif/results`, and `cargo test -p caltrop-core --release --test drills -- --nocapture` runs the drills.
