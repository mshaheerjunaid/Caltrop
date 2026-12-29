# Learning Caltrop

This guide walks through the project in the order in which the ideas build on each other, from what a handshake has to achieve down to the bytes that quinn puts into a UDP datagram, and it ends with what the measurements showed. Tiltyard, the project's control room, shows the same chapters under Primer.

## What Caltrop Is For

Every HTTPS connection starts with a handshake that does two jobs: it agrees a fresh secret key with the server, and it proves the server is who it claims to be. Today both jobs usually rest on a single family of hard mathematical problems, and after the move to post-quantum cryptography that family is the module lattice behind ML-KEM and ML-DSA. If someone then finds a practical attack on module lattices, both jobs fail at once, and the elliptic curves that hybrids keep beside them are no help against an attacker with a quantum computer.

Caltrop replaces the TLS 1.3 handshake inside QUIC and spreads those two jobs across unrelated families, so that one cryptanalytic break leaves the connection standing. The name comes from the caltrop, the iron device with four spikes that always lands with one of them pointing up. The question behind the project is what this costs in bytes, in round trips and in computing time at both ends, and the answer was measured on real paths from four places.

## Every Scheme at Full Strength

Each algorithm in Caltrop runs at the strongest parameter set its specification defines. For the post-quantum schemes that is NIST security category 5, the level pegged to breaking AES-256, so the project uses ML-KEM-1024, ML-DSA-87, HQC-5, eFrodoKEM-1344, SLH-DSA-SHA2-256s, SQIsign-V, UOV-V and FAEST-256s. The classical share is X448, the stronger of the two curves in RFC 7748. The symmetric side follows suit, so every hash in Caltrop's own handshake, key schedule and landmark trees is SHA3-512, whose 256-bit collision resistance matches the public-key layer, and every packet after QUIC's Initial packets is protected with ChaCha20-Poly1305 under a 256-bit key. The Initial packets keep the SHA-256 and AES-128 keys that RFC 9001 fixes for QUIC version 1; those keys are public by design, so they hide nothing that matters.

Tier 0 alone already matches the public-key choices of the NSA's CNSA 2.0 suite, whose TLS profile asks for ML-KEM-1024 for key establishment and ML-DSA-87 for signatures. This makes the comparison fair, since even the strongest single-family suite that a government profile asks for depends on module lattices for both jobs, and the higher tiers show what removing that dependency costs at the same strength.

Strength has a price, and the registry pins it. Tier 0's client sends 1,624 bytes of key shares and its server about 20,700 bytes of ciphertexts, keys and signatures. Tier 4's client sends 30,381 bytes, its server 48,697, and its client another 15,989 when it encapsulates to the server's static keys. The slowest single operation is a SQIsign-V signature, a median of 151 ms on the study's Intel Core i9-14900HX, and every Tier 4 handshake costs the server one of them. To keep that cost from spreading, Caltrop runs each handshake step inside QUIC through a lane that first hands the async worker's other tasks to another thread and admits one heavy job per processor core, so a signature for one connection does not hold up the packets of the rest.

## How a Handshake Works

The client sends a ClientHello with fresh public keys, one per key-exchange algorithm it offers. The server answers with ciphertexts that encapsulate a shared secret to each of those keys, and from that moment both sides hold a handshake secret that nobody watching the wire can compute. Everything after the ServerHello travels encrypted under keys derived from it.

The server then has to prove who it is. In the classic flow it sends a certificate and a CertificateVerify, a signature over the transcript of every message so far, made with the private key that the certificate names. Both sides finish with a Finished message, a MAC over the transcript, which catches any byte that changed in transit. Caltrop keeps this shape, because decades of analysis of TLS have shown which of its details matter.

## KEMs and the Combiner

A key encapsulation mechanism (KEM) works in three steps: generate a key pair, encapsulate to a public key (producing a ciphertext and a shared secret), and decapsulate a ciphertext with the private key (recovering the same shared secret). X448 is used as a KEM in the way TLS uses its elliptic curves today, and the code refuses the low-order points that would make its output predictable.

When a tier uses several KEMs, Caltrop feeds every component into one combiner:

![Four KEM outputs feeding one SHA3-512 combiner](figures/combiner.png)

The combiner hashes, with SHA3-512, a label, then for each component its algorithm code, shared secret, ciphertext and public key, each with a length prefix. Because the output depends on every shared secret, an attacker must know all of them to learn anything, so the combination is at least as strong as its strongest part. The ciphertexts and public keys are included so that an attacker cannot swap one component's ciphertext for another and keep the output unchanged, a subtle failure that the KEM-combiner literature documents.

## Proving Who the Server Is

There are two ways to make the server prove it holds a private key. It can sign the transcript (the signed tiers), or it can decapsulate (the KEM-authenticated tiers, after the KEMTLS design of Schwabe, Stebila and Wiggers). In the second case the server's certificate carries static KEM public keys, the client encapsulates to them, and the resulting secrets are mixed into the key schedule, so only a server that can decapsulate ends up with the right keys.

Tier 4 uses both at once, which the code calls a dual proof. The server signs the transcript with an isogeny-based SQIsign key and then the KEMTLS exchange runs against its lattice and code-based static keys. The client requires both, so an impersonator has to break the isogeny family and both KEM families.

## Certificates, Chains and Landmarks

A certificate binds a name to keys, and in a chain an intermediate authority signs the server's certificate, a root signs the intermediate, and the client trusts the root in advance. Every signature in the chain travels in every handshake, which is why chains are expensive with post-quantum signatures.

Merkle Tree Certificates replace the chain with an inclusion proof. An authority collects many certificates into a Merkle tree and signs only its root, called a landmark, which clients receive in advance through their update channel. In the handshake the server sends its assertion and a path of hashes from its leaf to the root. With SHA3-512 each hash is 64 bytes, so a tree of a million certificates needs a proof of about 1,300 bytes, still far below a single ML-DSA-87 signature.

![A Merkle tree whose root is co-signed by five families](figures/landmark.png)

Because landmark signatures travel outside the handshake, adding more of them costs nothing on the wire. That is how Tier 4 gets five co-signers from five unrelated families (ML-DSA, SLH-DSA, UOV, FAEST and SQIsign) without a single extra handshake byte. The client checks that an installed landmark carries a signature from every family its tier requires, and it refuses a second, different landmark under an id it already holds, since only a misbehaving authority would sign two.

## Mathematical Families and What a Break Means

Caltrop draws on eight families of hard problems, and only the first of them is known to fall to a large quantum computer.

| Family | Schemes in Caltrop |
|---|---|
| Elliptic curves | X448 |
| Module lattices | ML-KEM, ML-DSA |
| Quasi-cyclic codes | HQC |
| Hash functions | SLH-DSA |
| Plain LWE over unstructured lattices | FrodoKEM |
| Multivariate quadratic maps | UOV |
| Isogenies between supersingular curves, with their quaternion algebras | SQIsign |
| AES as a one-way function | FAEST |

A break of a family, in this project, means an attacker can recover every private key of that family from its public key. Real attacks seldom arrive in that form, since early ones tend to need time or to work for some keys only, so a guarantee that survives this reading also survives weaker attacks of the same kind, which recover fewer keys or take longer, though not failures of another kind, such as a KEM that binds its shared secret too loosely to its keys and ciphertext.

One dependency between families is modelled on purpose. Any algorithm that solves plain LWE would also solve module LWE, because a module instance is a plain instance with structure added, so a break of plain LWE is treated as breaking module lattices too. The converse does not follow, and this asymmetry is what makes FrodoKEM worth its bytes, because it protects against attacks that exploit the algebraic structure inside ML-KEM. Treating the dependency this way can only make the claims about survival weaker, which is the safe direction.

Classic McEliece is absent on purpose, because Germany's BSI advised against it for new developments in a note dated 1 October 2026, after marked progress in its cryptanalysis that year.

## The Six Tiers

| Tier | Key Exchange | Server Proof | Binding | What It Buys |
|---|---|---|---|---|
| 0 | X448, ML-KEM-1024 | ML-DSA-87 signature | ML-DSA-87 chain | survives a quantum computer while lattices hold |
| 0m | as Tier 0 | ML-DSA-87 signature | ML-DSA-87 landmark | as Tier 0, with a far smaller certificate |
| 1 | adds HQC-5 | ML-DSA-87 signature | ML-DSA-87 chain | recorded traffic stays secret if lattices fall |
| 2 | X448, ML-KEM-1024, HQC-5 | static ML-KEM-1024 and HQC-5 | ML-DSA-87 chain | no gain for authentication, because a lattice break forges the chain |
| 3 | as Tier 2 | static ML-KEM-1024 and HQC-5 | landmark signed by ML-DSA-87 and SLH-DSA-SHA2-256s | survives any single family break |
| 4 | adds eFrodoKEM-1344 | SQIsign-V signature and static ML-KEM-1024 and HQC-5 | landmark signed by five families | authentication survives any pair of breaks |

Tier 2 is in the table on purpose. It shows the trap that motivated the landmark design: KEM authentication with code-based keys does not help while the certificate chain is lattice-only, because an attacker who breaks lattices simply certifies keys of its own.

With a quantum computer assumed, Tier 4 keeps every guarantee in all 23 scenarios that break up to two more families, counting a plain-LWE break as a module-lattice break too, and in 23 of the 25 that break three. One exception is module lattices, plain LWE and codes falling together, which exposes recorded traffic because every key-exchange family is then gone, although impersonation still fails there. The other is module lattices, codes and isogenies together, where an active attacker can use the server's own keys while recorded traffic stays safe.

## The Key Schedule

Caltrop's key schedule has the shape of TLS 1.3 with HKDF over SHA3-512 and labels that start with "caltrop ". Every secret in it is 64 bytes long, and the Finished MACs are HMAC-SHA3-512. The combiner output over the ephemeral components seeds the handshake secret, from which the two handshake traffic secrets come. In the KEM tiers the combiner output over the static components is mixed in next, giving an authenticated handshake secret and then the master secret.

One detail differs from KEMTLS as first published. In the KEM tiers both application traffic secrets are derived from the transcript through the client's Finished, so the client can install keys in both directions after one round trip and send its first request immediately. The server's Finished, which follows, is a key confirmation the client still checks. Data the server sends before it is already safe, because only a server that decapsulated can have derived the keys that protect it.

## Quinn and QUIC

QUIC (RFC 9000) is the transport under HTTP/3. It runs over UDP and protects its packets at four levels, Initial, 0-RTT, Handshake and 1-RTT, of which all but 0-RTT carry handshake bytes in CRYPTO frames. Ordinarily TLS 1.3 produces those bytes and the keys for each level, as RFC 9001 describes.

Quinn is a pure-Rust implementation of QUIC that keeps the cryptographic handshake behind a small set of traits in `quinn_proto::crypto`: a `Session` that reads and writes handshake bytes and hands back keys as each level opens, plus `PacketKey` and `HeaderKey` for packet protection. Caltrop implements those traits, so quinn keeps doing what it is good at (packets, acknowledgements, loss recovery, congestion control and flow control) while the handshake is Caltrop's.

![Where Caltrop plugs into quinn](figures/quinn.png)

The core state machine reports its progress as an ordered list of events: bytes to send at a level, handshake secrets, application secrets and completion. The quinn session queues those events in the order quinn needs them, which is the subtle part. Bytes written before a key change go at the old level; the server's key confirmation in the KEM tiers goes out at the 1-RTT level, because quinn discards a server's handshake keys the moment its handshake completes.

Initial packets use exactly the RFC 9001 keys for QUIC version 1, derived with HKDF-SHA256 from the client's first connection ID and protected with AES-128-GCM, so a Caltrop connection looks like ordinary QUIC until the handshake bytes inside it. Every later level uses ChaCha20-Poly1305 with ChaCha20 header protection, keyed from Caltrop's schedule, because ChaCha20 runs in constant time without hardware support. The test suite checks the RFC 9001 Appendix A vectors byte for byte.

## Defence in Depth

The protocol is only one layer, and the code adds several more, each meant to hold if another one gives way.

Some of them guard the handshake itself, above all the diversity pin. It remembers the strongest tier a server has used, and a pinned client never offers or accepts anything weaker, which turns a downgrade attack into a hard failure. Decoding is strict, so a message above 64 KiB, an algorithm listed twice, an unsafe server name or a trailing byte ends the handshake before any expensive operation runs, and a mutation fuzzer looks for input that would make either side panic. Every shared secret, traffic secret and private key is wiped from memory when dropped, and every type that holds one prints as "redacted".

Other failures cannot happen between honest parties at all, such as a downgrade below the pin, a transcript that no longer matches or an authority that signs two different landmarks under one id. They raise critical alarms, and the alarms go into a sealed ledger. The ledger chains every entry to the previous one with SHA3-512 and ends with an ML-DSA-87 seal, so a result in which a single character was edited afterwards is found out.

The programs have defences of their own, and the field server needs them most because it faces the internet. It sends a Retry before doing any KEM work once it is busy, limits handshakes per address and in total, and records clients only as keyed hashes of their addresses, so its ledger never holds who connected. A flood of handshakes that never finish shows why the Retry matters: with it every genuine connection still completed, and without it the half-open handshakes took all of the server's places and shut everyone out, the TLS 1.3 baseline included. Tiltyard listens on the loopback interface only and demands a random session token on every API call. It checks the Host and Origin headers against DNS rebinding and cross-site requests, and it serves a strict Content Security Policy with no inline code.

## Batch Signing

A Tier 4 server proves who it is with SQIsign-V, whose signature takes a median of 151 ms to make on the study's laptop. On a quiet server that is fine, because one handshake at a time pays it once. On a busy one it becomes the limit, since a server with two cores can make only about thirteen such signatures a second whatever else it does.

Batch signing lets handshakes that arrive while the signer is busy share the next signature. Each waiting handshake's transcript becomes a leaf of a small Merkle tree, the server signs the root once, and each client receives that one signature with the few hashes that lead from its own leaf to the root. A client that checks the path and the signature knows the server signed its own transcript, exactly as if it had signed it alone. A handshake that finds the signer free still signs alone, with the ordinary CertificateVerify, so nothing changes on a quiet server.

The construction comes from the paper "Batch Signatures, Revisited" (CT-RSA 2024), which proves that it is as hard to forge as the signature inside it and that a client learns nothing about the other handshakes in its batch. On the study's laptop, with 64 Tier 4 handshakes arriving together, the server completes 54 a second when it signs each alone and 136 a second with batch signing.

## Networks, Baselines and Page Loads

Handshake bytes only matter once they cross a network, so Caltrop carries a network of its own. The link emulator sits between a client and a server as a small relay. Every datagram that reaches it meets four rules in turn: one larger than the path's MTU is dropped, the loss model may drop it, it waits its turn at a bottleneck that sends at the profile's bandwidth and drops what overflows a fixed queue, and it is held for half the round trip plus the current jitter offset before it leaves. Five profiles are built in, from a 1 ms laboratory link to a 100 ms line that loses 4% of its datagrams in bursts, and a probe can measure your own line into a sixth. The emulator can also check itself, with a command (`caltrop-netem check`) that sends pings, bursts and oversized datagrams through every profile on your machine and compares what arrived with what the profile promised.

Measurements need something to compare against, and here that is TLS 1.3 with X25519MLKEM768, the hybrid key exchange most browsers now use by default. This baseline runs in the same quinn over the same links, so a baseline connection differs from a Caltrop one only in its handshake and in the cipher that protects the packets after it. That cipher is AES-256-GCM, the first choice of rustls, where Caltrop uses ChaCha20-Poly1305. The client measures every tier and the baseline over every profile in one command, with the server inside the same program, and X25519 alone is available as a second baseline.

Pages are where users feel the cost, so a harness records real sites once, through Chrome, into an archive that keeps every response byte for byte, and then loads them again and again from that archive. Chrome stays unmodified, and every connection it makes reaches a local front end, which opens one connection per origin across the emulated link to a replay server, using whichever tier or baseline is under test. A page that opens connections to five origins therefore pays five handshakes, as it would on the open web. Each load starts in a fresh browser context, and the harness reads the timings that the page itself reports, among them the time to first byte and the largest contentful paint, the moment at which the main content appears.

From Tier 1 up, Caltrop's ServerHello carries every key-exchange ciphertext and fills at least fourteen packets, where the TLS baseline needs two. When one of those packets is lost, stock quinn keeps probing with packets the client cannot yet read while the missing piece waits behind a full congestion window, so the handshake can stall. A two-part change in a vendored copy of quinn-proto, described in `vendor/PATCHES.md`, prevents that, and a regression test runs eighty lossy handshakes on every test run. Any QUIC handshake with a large first flight, post-quantum TLS included, can meet the same problem. The quinn project tracks it as issues #3091 and #3110, and I offered the fix for the second as pull request #3111, which one of quinn's maintainers approved in December 2026.

Tiltyard's Networks tab reads all of this back, from the page loads with their seal checks to the emulated handshakes and the emulator's own check.

## How the Claims Are Checked

The break analysis exists in four forms, and a test fails if two of them disagree, although the four were not built independently of one another, so their agreement catches a slip in one of them rather than a misreading that all four share. The Rust parameter crate derives the expected outcome of every break scenario from first principles. The ProVerif generator derives the same table in Python and writes 512 symbolic models, one per tier, break set and break timing, where Tiers 0 and 0m share theirs. A Rust test compares the two derivations on all 1,472 expected outcomes. Finally, 232 break drills run the real handshake code against an attacker who holds every key of the broken families, and each drill must reach the verdict the analysis predicts. Each tier's honest session is recorded once and attacked under every break set, and the drills run on every processor core, since a Tier 4 drill signs with SQIsign-V more than once.

Sizes are checked the same way, with every algorithm size in the registry compared against the implementation that produces it, and the bytes measured on the wire for every tier against the registry's totals.

Timings come from `caltrop-bench`, which measures every algorithm and every tier in rounds whose order is shuffled from a recorded seed, after warm-up rounds that do not count. Every median arrives with its 95% bootstrap interval. The tool writes a report, a table, every counted sample and a sealed ledger. Its capacity windows send many handshakes to one server at once and count how many it completes per second, for every tier and for Tier 4 with batch signing.

Tiltyard's Results tab reads the newest of those runs. It shows where the numbers came from and whether the seal, the table and the raw samples still check out, and only then the numbers themselves.

## The Field Campaign

A laboratory cannot say what a handshake costs on the open internet, so a server in Nuremberg was measured every two hours for eight days in December 2026. Four places took turns within each slot: a laptop behind a home 5G router in Al-Khobar, and cloud machines in Helsinki, Ashburn and Singapore. Every slot measured each tier and the baseline 100 times with QUIC's usual initial window of 12,000 bytes and 100 times with 64,000 bytes, which no tier's flight exceeds. The first shows what a deployment would see today, and the second how many round trips the protocol itself needs.

Every run writes a table and a sealed ledger. The server keeps a ledger of its own. It records for every accepted handshake how long the server computed, and once a minute how its processor's time was spent, so noise on a shared machine can be told apart from the network.

## What the Measurements Showed

Surviving any single break costs little arithmetic on the study's laptop, where a Tier 3 handshake takes about 5 ms of computing for the server and 6 ms for the client, against roughly one millisecond each in Tier 0. The bytes weigh more, because the two sides exchange 50,664 of them in Tier 3 and 22,697 in Tier 0, and it is these that show up again as round trips.

| Median Time to First Byte (ms) | Al-Khobar | Helsinki | Ashburn | Singapore |
|---|---:|---:|---:|---:|
| TLS 1.3 | 237 | 52 | 205 | 350 |
| Tier 0 | 456 | 113 | 418 | 712 |
| Tier 3 | 563 | 157 | 485 | 812 |
| Tier 3 with the larger window | 369 | 138 | 343 | 502 |
| Tier 4 | 1,344 | 760 | 1,198 | 1,659 |

With the larger window Tier 3 answers sooner from Singapore than Tier 0 does with the same window, 502 against 539 ms, although Tier 0 falls to a lattice break alone. The reason is a rule of QUIC, under which a server may send only three times what it has received until the client's address is validated, and Tier 3's larger ClientHello raises that allowance far enough for the whole answer. Tier 4 pays for its SQIsign signature on every path, which makes it a choice for connections that are few and long-lived.

The campaign also turned up something that has little to do with Caltrop. On the home line in Al-Khobar, TLS 1.3 connections often stalled for about half a second after their port had been quiet for more than five seconds. A device at the home end swaps two packets there, and the server drops the first request because it arrives ahead of the client's Finished. The standard allows a server to keep such a packet until it can read it, and a small buffer in quinn removed the stall when the reordering was emulated. On the same line five long runs lost most or all of their connections, because the path had stopped forwarding their packets. All of these connections are counted, and `docs/results.md` lists the runs.

## Sources

- RFC 9000, QUIC: https://www.rfc-editor.org/rfc/rfc9000
- RFC 9001, Using TLS to Secure QUIC: https://www.rfc-editor.org/rfc/rfc9001
- RFC 9002, QUIC Loss Detection and Congestion Control: https://www.rfc-editor.org/rfc/rfc9002
- RFC 10024, hybrid key agreement for TLS 1.3 (X25519MLKEM768): https://www.rfc-editor.org/rfc/rfc10024
- E. N. Gilbert, Capacity of a Burst-Noise Channel, Bell System Technical Journal 39(5), 1960: https://doi.org/10.1002/j.1538-7305.1960.tb03959.x
- Web Page Replay: https://chromium.googlesource.com/webpagereplay/
- Navigation Timing Level 2: https://www.w3.org/TR/navigation-timing-2/
- Largest Contentful Paint: https://www.w3.org/TR/largest-contentful-paint/
- Chrome DevTools Protocol: https://chromedevtools.github.io/devtools-protocol/
- quinn-proto crypto traits: https://docs.rs/quinn-proto/latest/src/quinn_proto/crypto.rs.html
- FrodoKEM and its ISO standardisation: https://frodokem.org/
- SQIsign round 3: https://sqisign.org/
- HQC: https://pqc-hqc.org/
- RFC 7748, Elliptic Curves for Security (X25519 and X448): https://www.rfc-editor.org/rfc/rfc7748
- CNSA 2.0 profile for TLS 1.3 (ML-KEM-1024 and ML-DSA-87): https://datatracker.ietf.org/doc/draft-becker-cnsa2-tls-profile/
- Wesolowski's attack, which SQIsign's round-3 parameters answer: https://eprint.iacr.org/2026/1486
- NIST's third round of additional signatures: https://csrc.nist.gov/News/2026/nist-advances-9-candidates-to-the-3rd-round-of-pqc
- BSI, notes on recent developments concerning Classic McEliece: https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Crypto/Notes_Classic_McEliece.pdf
