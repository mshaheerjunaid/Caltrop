# Design Decisions

This page explains the choices in Caltrop that a careful reader is likely to question. The measurements behind some of them are on [the results page](results.md).

## Algorithms and Families

### Parameter Sets

Every algorithm runs at the strongest parameter set that its specification defines. That gives ML-KEM-1024, ML-DSA-87, HQC-5, eFrodoKEM-1344-SHAKE, SLH-DSA-SHA2-256s, SQIsign-V, UOV-V-pkc and FAEST-256s, all at NIST security category 5, with X448 as the classical share. The low hexadecimal digit of each post-quantum algorithm code is its category. Tier 0 thereby has the post-quantum algorithms that the CNSA 2.0 profile for TLS 1.3 asks for, which keeps the comparison honest, because even that suite rests both of its jobs on module lattices.

Three of the schemes were still moving in 2026, so the registry names the version of each one that actually runs. SQIsign's round-3 specification of 1 September uses 169-byte keys and 406-byte signatures at level V, with larger primes in answer to Wesolowski's attack (ePrint 2026/1486). For FAEST the `faest` crate implements specification 2.0 from NIST's second round, whose FAEST-256s signatures take 20,696 bytes. Specification 3.0, written for the third round, brings them down to 16,626 bytes, but FAEST signs only landmark heads, which never travel in a handshake, so no handshake byte depends on it. HQC's version 5.1 of 9 November changes the field polynomial and raises the weights of its random vectors by one, while every size on the wire stays as it was. The code here runs the version of 22 August 2025.

### Libraries

ML-KEM, ML-DSA and SLH-DSA come from RustCrypto's pure-Rust crates. HQC comes from the same project's `hqc-kem` release candidate. liboqs was no alternative there, because version 0.13, the one its Rust crate bundles, encodes HQC the way it was before August 2025. Pure Rust has a practical side as well, since it builds on Windows without CMake.

SQIsign and UOV ask for randomness when they sign. Caltrop derives it from SHAKE256 over the message and a secret, a nonce key for SQIsign and the secret seed for UOV, as deterministic ECDSA does. A weak generator at signing time can then no longer leak a key.

### Families and Their Dependency

The registry holds eight families, and Tier 4 combines those that are hardest to break together. Its key exchange gains plain LWE through eFrodoKEM. The server signs the transcript with SQIsign on top of KEM authentication, and its landmark carries signatures from five families, among them multivariate quadratic maps (UOV) and AES as a one-way function (FAEST).

A break of plain LWE is taken to break module lattices too, and never the other way round, because a module instance is a plain instance with added structure. This is less favourable to Caltrop than treating the two as independent. The break scenarios are the closed sets over the families that a tier uses, which are 4 each for Tiers 0 and 0m, 8 each for Tiers 1 and 2, 16 for Tier 3 and 192 for Tier 4, and together they make the 232 drills. The ProVerif models give Tiers 0 to 3 all 16 subsets of their four families.

SHA-3 is treated as an assumption that every tier shares. ML-KEM and HQC already depend on it, and it carries the transcript, the combiner and the landmark trees. SLH-DSA uses its SHA-2 parameter set, so a weakness confined to SHA-2 breaks the hash family and reaches nothing else.

Classic McEliece would have been a natural member of the registry. It is left out because Germany's BSI advised against it for new developments in a note dated 1 October 2026, after marked progress in its cryptanalysis (ePrint 2026/1339 and 2026/1984).

## Protocol

### Bytes and Hashes

Counting only keys, ciphertexts, signatures and proofs, the flights take 1,624 and 20,689 bytes in Tier 0, and 30,381, 48,697 and 15,989 in Tier 4. Under the assumptions of the budget tool, Tier 3 fits QUIC's anti-amplification allowance in one round trip but overflows TCP's ten-segment window. In Tier 4 the 30 kB of key shares raise that allowance past everything the server sends.

The transcript hash, HKDF, the Finished MACs, the combiner and the landmark trees all use SHA3-512, so that collision resistance, at 256 bits, never sits below the public-key layer. Finished messages and the hashes of an inclusion proof are 64 bytes each. The budget for a proof is 1,640 bytes, enough for a tree of about a million certificates with 360 bytes of encoding. The landmarks of the study cover 1,024 certificates, whose proofs need only ten hashes, so the flights on the results page are a little smaller than this budget.

### Application Keys and Packets

In the KEM tiers both application secrets bind the transcript through the client's Finished. The server's Finished would add nothing that the master secret does not already determine, and leaving it out lets a QUIC client install its 1-RTT keys in both directions after one round trip, which is what KEMTLS promises. It remains a key confirmation that the client must verify. In QUIC it travels at the 1-RTT level, because quinn discards a server's Handshake keys as soon as its handshake completes.

Initial packets keep RFC 9001's AES-128-GCM keys, so Caltrop looks like ordinary QUIC until the CRYPTO frames. Later levels use ChaCha20-Poly1305 with ChaCha20 header protection and 256-bit keys, which run in constant time without AES hardware. Both are checked against Appendix A of RFC 9001.

### Batch Signing

A Tier 4 server spends one SQIsign-V signature on every handshake, a median of 151 ms on the study's laptop, which alone limits one core to about 6.6 handshakes per second. Batch signing lifts the cap without touching a quiet server. A handshake that finds a signing slot free signs by itself with the ordinary CertificateVerify, so the byte tables, the ProVerif models and every single-connection latency describe exactly what it sends. Handshakes that arrive while every slot is busy wait, with their lane slot lent to other work, and share the next signature through a BatchCertificateVerify that carries a Merkle inclusion proof.

The construction is the batch signature of Aguilar-Melchor et al. (CT-RSA 2024, ePrint 2023/492), taken over with its random tree identifier, the random value in every leaf and the position tweaks in every hash, because their proofs of unforgeability and weak privacy cover exactly that. Only SQIsign-V is batched, since ML-DSA-87 signs in a median of 0.35 ms. By default no more than half of the cores sign at the same time, so that the others can prepare the handshakes of the next batch.

### What the Analysis Promises

Two guarantees about the server are kept apart. Authentication means that the client accepts only when the honest server took part. Agreement means that it accepts only a transcript, key confirmation included, that the honest server completed too, and this is what the ProVerif query checks. The CertificateVerify of a signed tier covers the whole transcript, so there the two coincide. Tier 4's signature stops at the server's certificate and the client's encapsulations follow it. When every key-exchange family is broken, an attacker who holds the session keys can therefore complete the key confirmation on the honest server's signed flight. The server is still authenticated and agreement fails, in scenarios that have lost their secrecy anyway. ProVerif finds exactly these eight scenarios in Tier 4 and no others.

Early data in the KEM tiers leaves before the server has proved anything. An attacker active during the session can supply the ephemeral half of the exchange, and the data then rests on the server's static KEM keys alone. If every static KEM family falls later, recorded early data opens even though X448 survives. The main payload does not, since the client sends it only after a valid Finished. Tier 4's signature authenticates the ephemeral half before any early data leaves, so its early data needs every key-exchange family broken.

In the symbolic models a broken family is a private key-recovery destructor behind an oracle, and the oracle of a later break starts in phase 1, which keeps phases out of replicated processes. The models describe the ordinary CertificateVerify, as a quiet server sends it. The batched form is argued by reduction instead. A client accepts only a signature over a root that its own transcript leads to, so forging one means forging the inner signature or finding a collision in SHA3-512.

The break drills ask the same questions of the real code. Each one runs the handshake against an attacker who holds every key of the broken families and tries both routes to impersonation as well as the decryption of a recorded session. A tier's honest session is recorded once and attacked under every closed break set.

## Implementation

### Where the Time Goes

At full strength one operation dominates, the server's SQIsign-V signature in Tier 4. It takes a median of 151 ms on the study's Intel Core i9-14900HX and brings Tier 4's server computing to 160 ms, against 4.95 ms for Tier 3 and 0.98 ms for Tier 0. The SQIsign library already picks x86-64 assembly for its field arithmetic at run time, so what is left to gain lies in scheduling, and that is the business of the lane and of batch signing.

The workspace uses thin LTO, after a trial build in which fat LTO with one codegen unit sped FAEST-256s up by about a fifth but slowed eFrodoKEM-1344 key generation by about half and left SQIsign-V within its run-to-run spread. Building for the local processor with `-C target-cpu=native` helps FAEST and HQC a little more. Such binaries crash on older processors, however, so this stays an option for machines that only run what they build.

### The Lane for Heavy Work

quinn calls the handshake synchronously from inside a tokio task, so a SQIsign-V signature would hold a runtime worker for about 150 ms and stall every connection queued behind it. Caltrop runs each handshake step through a lane that first hands the worker's queue to another thread and admits one heavy job per processor core. A burst of Tier 4 handshakes then queues while other connections keep moving. A test with a single worker thread shows that a timer keeps firing while a job blocks.

### Loss Recovery and Timers in quinn

From Tier 1 up, Caltrop's ServerHello spans at least fourteen packets, which reaches two corners of quinn's loss recovery. A lost packet of that flight leaves the client unable to read any Handshake packet, while the unreadable packets fill the congestion window and quinn probes only the space whose timer fired. The same happens one level up with early 1-RTT packets. The workspace therefore vendors quinn-proto 0.11.19 with a two-part change, explained in [vendor/PATCHES.md](../vendor/PATCHES.md), and with it 900 lossy handshakes across Tiers 1 to 3 finish without a stall. Any QUIC handshake whose first flight spans several packets can meet the same problem.

tokio's timers tick in whole milliseconds and follow the system clock's 15.6 ms on Windows by default, so pacing and loss timers would fire late and stretch every emulated round trip. All Caltrop endpoints run quinn with a runtime whose timers live on one thread. That thread waits on a condition variable until shortly before the next deadline and spins for the rest, and how early it stops waiting follows how late its timed waits have actually woken on that machine. Sockets and tasks stay tokio's, and no unsafe code is needed.

## Measurement

### Rounds, Intervals and Seals

The benchmark tool and the field client both measure in rounds. Each round visits every subject once, in an order shuffled from a seed that is written into the results, after warm-up rounds that stay on file and are never counted. Drift on the machine or the path therefore spreads over every tier evenly. Medians come with 95% percentile-bootstrap intervals from 10,000 resamples, drawn from a generator seeded by the run's seed and the series' name, so anyone can recompute them exactly.

Latency alone hides the cost that batching addresses. `caltrop-bench` therefore also has windows in which many handshakes reach one in-memory server at once, through the same lane a QUIC server uses. The worker threads exist before a window's clock starts and wait on a barrier, so the window times handshakes and never thread creation.

Every tool that measures writes a ledger in which each entry commits to the one before it, and closes it with an ML-DSA-87 signature. The second entry names the person who ran it, the machine and its processor. Results files are created new and never overwritten.

### The Field Campaign

One server in Nuremberg was measured every two hours for eight days from four places, chosen for the spread of paths they cover. Al-Khobar is a home 5G line about 114 ms away. Helsinki is a short regional path, on which computing weighs most against the round trip, while Ashburn lies across the Atlantic and Singapore across Asia. The places take turns within each two-hour slot, and eight days of slots spread the daily variation of each path over every tier evenly.

Each slot measures every tier twice, with two initial congestion windows. One is quinn's 12,000 bytes, which follow the ten-datagram recommendation of RFC 9002 and show what a deployment sees today. The other is offered by a twin instance of the server and has 64,000 bytes, more than any tier's flight, so it separates the round trips that the protocol needs from those that come from congestion control. The order of the two alternates from slot to slot.

The field server is a virtual machine with shared cores. It records its own computing for every connection and samples its processor's steal time every minute, so that noise from other tenants would show. On the first day Helsinki also measured a copy of the server on dedicated cores at the same location, between its two runs of every slot, because that short path is where a slow or contended processor shows most.

A run that loses its path is counted like any other and is not repeated. In the campaign every run kept one local port from start to finish, and five runs from Al-Khobar lost most or all of their connections to a flow that was stuck from the beginning. A router or an operator's network can do this to one flow while others from the same address still pass. By default the client therefore takes a new local port after a connection times out, and `--keep-port` holds it to one.

### The TLS 1.3 Baselines

The baseline is quinn with rustls on X25519MLKEM768. rustls offers that group only through aws-lc-rs, which on Windows wants the NASM assembler besides a C compiler, so the group is implemented here from the ML-KEM-768 that Caltrop's ML-KEM crate already provides and ring's X25519, following RFC 10024. The server presents a two-certificate ECDSA P-256 chain made at start-up, and resumption is off on both sides. The baseline's root travels in the trust bundle, so one fingerprint covers both. X25519 alone is available as a second baseline.

From Al-Khobar the baseline is given twice, because it listens on a port of its own while the six tiers share another. Within a shuffled round its port can stay quiet for longer than the tiers' port ever does, and on that line such a pause often delays the next connection by about half a second, for the reasons described in [scripts/quiet-port](../scripts/quiet-port/README.md). The results from there therefore show the baseline over all connections and again over those made within five seconds of the previous one on that port. I set this rule after seeing the data, and every measurement is kept.

## Link Emulator

Kernel shapers differ between systems and need administrator rights, and neither netem nor clumsy reports how faithfully it delayed each packet. Caltrop therefore carries a relay of its own in user space, with delay, jitter, loss, a bandwidth cap behind a drop-tail queue and an MTU limit, and it runs unchanged on Windows and Linux. A dedicated thread releases each datagram, sleeping in halves of the remaining time and spinning through the last stretch, and it records how late every datagram really left. Loss on the Lossy profile comes from a two-state Gilbert channel (Gilbert, Bell System Technical Journal 39(5), 1960).

Jitter needed some thought, because the common shortcut distorts busy flows. It draws a fresh delay for every packet and then forbids reordering, so each packet waits for the slowest draw ahead of it, the flow sits near the top of the jitter range and its bursts are squeezed. Here each direction keeps one offset for 10 ms instead. Packets that travel together then keep their spacing, and separate exchanges still see the full spread.

The emulator's check of itself had a similar trap. A burst sized only to the queue lasts about a millisecond at the Lab profile's 1 Gbit/s, so a release thread woken 60 µs late would move the estimate of the rate by several per cent. Bursts on fast links therefore last at least 20 ms, with the queue widened for that measurement alone, and the rate is the least-squares slope of arrival time against position over the middle 80% of the burst.

`caltrop-netem probe` turns a real path into a profile. It sends a minute of full-size pings to an echo on the server for the round trip, its spread and the loss in each direction, then packet trains each way whose dispersion estimates the bottleneck. The echo answers only addresses that have proved they receive, by returning a cookie that is bound to the address and expires within five minutes, and it keeps every answer within a per-address byte budget, so nobody can use it to reflect traffic at someone else.

## Page Loads

Sites are recorded once through Chrome into an archive that keeps each response exactly as the origin sent it, and are then replayed. Chrome itself is unmodified, but its resolver sends every host to a local front end, which terminates the browser's TLS with a certificate minted for the host from a throwaway authority, whose single leaf key Chrome is told to accept. The front end forwards each request across the emulated link to a replay server, over one QUIC connection per origin, and it starts an origin's handshake the moment Chrome connects to that origin, as the browser's own handshake would start. A page script fixes `Math.random` to a seeded generator and starts `Date` at the recording time, so that pages ask for nearly the same URLs again. HTTP headers cross the link without QPACK compression in every arm alike.

The recorder that stands in for Chrome toward the real origin offers TLS 1.2 and 1.3, as Chrome does, because a number of origins speak TLS 1.2 only. The front end is pinned to TLS 1.3, as are the baselines, so the version an origin happens to speak never reaches anything that is measured.

## Tiltyard

Tiltyard is a web server that listens on the loopback interface only, with its interface compiled into the binary. It opens in an Edge app window on Windows and in the default browser elsewhere, so the same code path runs everywhere and nothing extra is needed to build it. Its defences, a session token, checks of the Host and Origin headers and a strict Content Security Policy, can all be tested from the command line.

The Results screen shows where a run comes from before it shows any figure. It names the machine and the run's settings, and it says whether the ledger's chain and seal verify, whether every summary row is one the seal covers and whether the raw samples still match their sealed hash. The same content leaves as Markdown or as a standalone page with its fonts and data inside.
