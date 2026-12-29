# Threat Model

This model covers the prototype as it ran for the paper: Caltrop handshakes inside QUIC between the field clients and a field server, the echo that the server runs for the path probe, the link emulator and the page-load harness with Chrome on the author's laptop, Tiltyard, and the ledgers and archives that carry the results into the paper.

## What Needs Protecting

| Asset | Why It Matters |
|---|---|
| Session keys of a handshake | The handshake exists to agree them secretly |
| The server's identity | A client must reach the server it named and no other |
| The break analysis and its evidence | The paper's claims rest on it |
| Measurement records | A wrong or edited number in a table would mislead readers |
| The author's machine | Tiltyard, the page-load front end and Chrome run on it |
| Page archives | They hold what the replayed pages contain; an edited archive would change every page load |

## Who Attacks

Six kinds of attacker are considered, and the first of them sits on the path between client and server, where it can read, drop, reorder, replay and rewrite packets. The second is a cryptanalyst who can recover every private key of one or more mathematical families, during the session or long after it (harvest now, decrypt later). The tiers are designed around this attacker, and the break drills give it exactly this power. The third is a hostile peer, a client that sends malformed or expensive input to a server or a server that does the same to a client.

The other three do not need to be on the path at all. A local attacker has ordinary user rights on the author's machine, or a web page open in the author's browser, and aims at Tiltyard's loopback server. A supply-chain attacker slips a malicious release into a dependency. The last is a dishonest measurer who would like to edit results after the fact, and that includes the author under deadline pressure.

## Boundaries and Defences

| Boundary | Attack | Defence |
|---|---|---|
| Network | Tampering with any handshake byte | Transcript covered by Finished MACs and, in signing tiers, by CertificateVerify; checked by flipping bytes across every tier's server flight and by mutating the client's |
| Network | Downgrade to a weaker tier | Offer list in the transcript; diversity pin refuses weaker tiers outright |
| Network | Reflection and amplification | QUIC's three-times amplification limit, Retry before KEM work when busy |
| Cryptanalysis | Recovering keys of broken families | Tiers spread every guarantee across families; 232 drills on the real code confirm the analysis |
| Cryptanalysis | Forging a landmark | Every required family must have signed the head; a second head under one id is refused |
| Hostile peer | Oversized or malformed messages | 64 KiB message cap checked before buffering, strict list and name rules, mutation fuzzing |
| Hostile peer | Making the server sign SQIsign at will | Per-address rate limits, a cap on concurrent handshakes, Retry when busy, a lane that runs heavy work off the async workers, one job per core, and batch signing, so a burst costs one SQIsign-V signature per busy period rather than one per handshake |
| Hostile peer | Forging or transplanting a batch proof | The client recomputes its own leaf from its own transcript, so a proof from another handshake, or one with any field changed, leads to a root the server never signed; tree size, index and path length are checked before any hashing |
| Batch member | Learning about other handshakes in the same batch | Each leaf mixes in a fresh random value, so a sibling hash reveals nothing about its transcript; only the tree size, and so roughly the server's load, is visible |
| Hostile peer | Certifying another server's name with its own signing key | A chain is accepted only with exactly two certificates, the server's own and the one of the intermediate that signed it, so no server's key counts as an issuer's |
| Hostile peer | Reusing an ephemeral-only key as static | eFrodoKEM keys are refused in certificates and as server credentials |
| Local machine | Another process or web page driving Tiltyard | Loopback only, 256-bit session token, Host and Origin checks, no CORS, strict CSP, no file paths from requests |
| Local machine | Secrets lingering in memory or logs | Secrets wiped on drop; every secret type prints as redacted |
| Supply chain | Known-vulnerable releases | Locked dependencies checked against RustSec; licences and sources pinned by `deny.toml`; CI actions pinned by commit |
| Measurement | Editing results afterwards | Hash-chained ledger with an ML-DSA seal, whose head and key are published in `data/tables/seals.csv` |
| Measurement | Editing a page archive | A SHA3-512 trailer checked before any page is served, and the archive's hash in every run's sealed ledger |
| Internet | Using the probe echo to reflect traffic at a third party | Answers only to addresses that returned a cookie bound to the address and the minute; a hello smaller than 1,200 bytes gets nothing; pongs the size of their pings; trains capped at 32 datagrams; a per-address budget of 1 MB a second |
| Local machine | Another program reaching the page-load front end or the emulator | Both listen on the loopback interface only, and the front end serves only the current load's archive replies or the recorder's fetches of the listed sites |
| Local machine | The harness weakening the author's own browser | Chrome runs with a throwaway profile; the one certificate key it is told to accept exists only for that run and dies with the process; nothing enters a system or browser trust store |
| Recorded sites | A site sending something hostile during recording | Recording runs in that throwaway Chrome profile; responses are stored and replayed as data, size-capped at 64 MiB each, and never executed by the harness itself |
| Supply chain | The vendored quinn-proto drifting from upstream | `vendor/PATCHES.md` names the version and the two marked changes, so the copy can be diffed against the published crate |

## Accepted Risks

- The upstream post-quantum implementations are unaudited, and their side-channel behaviour has not been independently checked.
- The batched CertificateVerify is covered by the reduction in "Batch Signatures, Revisited" and by tests, fuzzing and real QUIC runs, but not yet by a ProVerif model.
- The first contact with a server has no pin, so if every family behind the weakest offered tier is broken, that contact can be downgraded. The attack test `lattice_break_impersonates_tier0_and_the_pin_stops_the_downgrade` shows both halves of this.
- The ClientHello, including the server name and the offered tiers, is visible on the path, as in TLS without Encrypted Client Hello.
- In the KEM tiers the client trusts the server implicitly for one flight before the key confirmation arrives; data in that window is protected by keys only the real server can derive, which makes its long-term secrecy rest on the server's static KEM keys rather than on every family in the exchange.
- A seal proves that a ledger has not changed since it was sealed. It cannot prove that the measurer was honest before sealing, which is why the seal key should be published at once.
- When Tiltyard opens its window, the session address is on the browser's command line. Other programs of the same user can read it there, and on Linux those of other users as well. Use `--no-open` and paste the address on a shared machine.
- While a page-load run is under way, the front end will answer any program on the same machine that connects to its loopback ports, with replies from the archive; it holds no secrets, and it stops with the run.
- Recording visits real sites from the author's connection, so those sites see an ordinary Chrome visit from that address.
