---
title: "The Caltrop Handshake for Cross-Family Authenticated Key Exchange in QUIC"
abbrev: "Caltrop"
category: exp
docname: draft-junaid-caltrop-00
submissiontype: independent
number:
date: 2026-12-29
consensus: false
ipr: none
v: 3
area: "Security"
keyword:
 - post-quantum
 - hybrid
 - KEM authentication
 - Merkle Tree Certificates
 - QUIC
author:
 -
    fullname: "Muhammad Shaheer Bin Junaid"
    organization: Independent
    email: "contact@mshaheerbjunaid.com"

normative:
  RFC5869:
  RFC7748:
  RFC9846:
  RFC9000:
  RFC9001:
  FIPS202:
    title: "SHA-3 Standard: Permutation-Based Hash and Extendable-Output Functions"
    target: https://doi.org/10.6028/NIST.FIPS.202
    author:
      org: National Institute of Standards and Technology
    date: 2015-08
  FIPS203:
    title: "Module-Lattice-Based Key-Encapsulation Mechanism Standard"
    target: https://doi.org/10.6028/NIST.FIPS.203
    author:
      org: National Institute of Standards and Technology
    date: 2024-08
  FIPS204:
    title: "Module-Lattice-Based Digital Signature Standard"
    target: https://doi.org/10.6028/NIST.FIPS.204
    author:
      org: National Institute of Standards and Technology
    date: 2024-08
  FIPS205:
    title: "Stateless Hash-Based Digital Signature Standard"
    target: https://doi.org/10.6028/NIST.FIPS.205
    author:
      org: National Institute of Standards and Technology
    date: 2024-08
  HQC:
    title: "Hamming Quasi-Cyclic (HQC), specification of 22 August 2025"
    target: https://pqc-hqc.org/doc/hqc_specifications_2025_08_22.pdf
    author:
      org: The HQC team
    date: 2025-08-22

informative:
  I-D.ietf-plants-merkle-tree-certs:
  I-D.celi-wiggers-tls-authkem:
  I-D.irtf-cfrg-hybrid-kems:
  I-D.connolly-cfrg-xwing-kem:
  I-D.becker-cnsa2-tls-profile:
  RFC10024:
  KEMTLS:
    title: "Post-Quantum TLS Without Handshake Signatures"
    target: https://eprint.iacr.org/2020/534
    author:
      - name: Peter Schwabe
      - name: Douglas Stebila
      - name: Thom Wiggers
    date: 2020
  FRODO:
    title: "FrodoKEM: Learning With Errors Key Encapsulation"
    target: https://frodokem.org/
    author:
      org: The FrodoKEM team
    date: 2026
  SQISIGN:
    title: "SQIsign specification, 1 September 2026 (NIST round 3)"
    target: https://sqisign.org/spec/sqisign-20260901.pdf
    author:
      org: The SQIsign team
    date: 2026-09-01
  UOV:
    title: "UOV specification, version 3.0 (NIST round 3)"
    target: https://csrc.nist.gov/csrc/media/Projects/pqc-dig-sig/documents/UOV_Specification_R3.pdf
    author:
      org: The UOV team
    date: 2026-08-30
  FAEST:
    title: "FAEST specification, version 2.0 (NIST round 2)"
    target: https://faest.info/faest-spec-v2.0.pdf
    author:
      org: The FAEST team
    date: 2025
  I-D.ietf-tls-batch-signing:
  BATCHSIG:
    title: "Batch Signatures, Revisited (CT-RSA 2024)"
    target: https://eprint.iacr.org/2023/492
    author:
      - name: Carlos Aguilar-Melchor
      - name: Martin R. Albrecht
      - name: Thomas Bailleux
      - name: Nina Bindel
      - name: James Howe
      - name: Andreas Hülsing
      - name: David Joseph
      - name: Marc Manzano
    date: 2024
  GHP18:
    title: "KEM Combiners"
    target: https://eprint.iacr.org/2018/024
    author:
      - name: Federico Giacon
      - name: Felix Heuer
      - name: Bertram Poettering
    date: 2018

--- abstract

Post-quantum TLS deployments mostly rest both session secrecy and server
authentication on a single mathematical family, module lattices. This
document specifies Caltrop, an experimental handshake for QUIC in which
every scheme runs at its strongest standard parameter set, NIST security
category 5, and whose Tier 3 keeps both properties when any one of four
families (lattices, codes, hash functions or elliptic curves) is broken.
Tier 4 adds plain LWE to key exchange, signs the transcript with an
isogeny key on top of KEM authentication, and binds the server through a
landmark whose head carries signatures from five families, so that no
pair of family breaks can impersonate the server. Lower tiers exist so
that the cost of each step of diversity can be measured and so that
deployments can negotiate down to what both peers support.

--- middle

# Introduction

A hybrid key exchange such as X25519MLKEM768 {{RFC10024}} protects session
secrecy against a future quantum computer through ML-KEM {{FIPS203}}, while
the classical X25519 component protects against a flaw in ML-KEM only for
as long as no quantum computer exists. Server authentication in the same
deployments is expected to move to ML-DSA {{FIPS204}}. Against a quantum
adversary both properties then depend on module lattices alone.

Two observations shape this document. First, a protocol is only as strong
as the weakest binding between its trust anchor and its session key: adding
a second family at one point (for example a code-based KEM in the leaf
certificate) achieves nothing if the certificate chain that binds that key
to a name is signed with a single family. Second, the cost of diversity is
dominated by bytes in the first round trip, so a design that removes chain
signatures (as Merkle Tree Certificates {{I-D.ietf-plants-merkle-tree-certs}}
do) can afford diversity elsewhere.

Every scheme in this document runs at its strongest standard parameter
set: NIST security category 5 for each post-quantum scheme, X448 for the
elliptic curve, and SHA3-512 for every hash, MAC and key derivation in the
handshake. Tier 0 therefore uses the public-key algorithms of the CNSA 2.0
profile for TLS 1.3 {{I-D.becker-cnsa2-tls-profile}}, ML-KEM-1024 and
ML-DSA-87, and the higher tiers measure what removing its dependence on one
family costs at the same strength.

Caltrop is a research protocol. It is not intended for production use, and
its code points sit in private ranges.

# Conventions and Definitions

{::boilerplate bcp14-tagged}

Family:
: A hardness assumption shared by a set of schemes. This document uses
  eight: module lattices (ML-KEM, ML-DSA), quasi-cyclic codes (HQC), hash
  functions (SLH-DSA), elliptic curves (X448), plain LWE (FrodoKEM),
  multivariate quadratic maps (UOV), isogenies (SQIsign) and AES as a
  one-way function (FAEST).

Broken family:
: A family for which an adversary can recover any secret key from its public
  key. All guarantees in this document are stated relative to the set of
  broken families.

Binding:
: Any cryptographic link on the path from a client's trust anchor to the
  session key: the session secret, the server's identity key, the link from
  that key to a name, and the protection of the negotiation.

# Threat Model

The adversary controls the network, may record traffic for later
decryption, and may break any subset of the families, either during a
handshake or after it. SHA-3 {{FIPS202}} and the HKDF and HMAC
constructions built on it {{RFC5869}} are assumed secure throughout. Every
post-quantum KEM used here already depends on SHA-3 internally, so it is a
common assumption rather than a family. SLH-DSA is used with its SHA-2
parameter set {{FIPS205}}, so a weakness confined to SHA-2 breaks the hash
family without reaching the transcript, the combiner or the landmark trees.

# Algorithms

| Code   | Algorithm            | Family         | Public key | Ciphertext or signature |
|--------|----------------------|----------------|-----------:|------------------------:|
| 0x0002 | X448                 | elliptic curve |         56 |                      56 |
| 0x0015 | ML-KEM-1024          | lattice        |       1568 |                    1568 |
| 0x0025 | HQC-5                | code           |       7237 |                   14421 |
| 0x0035 | eFrodoKEM-1344-SHAKE | plain LWE      |      21520 |                   21632 |
| 0x0105 | ML-DSA-87            | lattice        |       2592 |                    4627 |
| 0x0115 | SLH-DSA-SHA2-256s    | hash           |         64 |                   29792 |
| 0x0125 | SQIsign-V            | isogeny        |        169 |                     406 |
| 0x0135 | UOV-V-pkc            | multivariate   |     446992 |                     275 |
| 0x0145 | FAEST-256s           | AES            |         48 |                   20696 |
{: title="Algorithm codes and sizes in bytes"}

The low hexadecimal digit of every post-quantum code is the scheme's
NIST security category. X448 {{RFC7748}} is used as a KEM: the
encapsulator's ephemeral public key is the ciphertext and the
Diffie-Hellman output is the 56-byte shared secret. A receiver MUST
reject a share that is a low-order point and MUST reject an all-zero
output. HQC follows {{HQC}}; version 5.1 of November 2026 changes the
scheme's field polynomial and weights but none of these sizes. The three
post-quantum KEMs use implicit rejection, so a corrupted ciphertext yields
an unrelated shared secret rather than an error; the Finished messages
detect it.

eFrodoKEM {{FRODO}} is the ephemeral variant of FrodoKEM, whose key pairs
may serve only a few encapsulations. In this document each MUST serve one
only, so eFrodoKEM keys MUST NOT appear in a certificate, and a receiver
MUST reject an assertion that carries one.
SQIsign {{SQISIGN}} uses the round-3 primes, which replaced the round-2
primes in September 2026. UOV {{UOV}} uses the compressed-public-key format
with (n, m) = (259, 96). FAEST {{FAEST}} reduces to AES-256 as a one-way
function; this document uses specification 2.0, which the prototype's
implementation follows, and specification 3.0 for NIST's third round
shortens FAEST-256s signatures. Neither UOV's large public key nor FAEST's
signature travels in a handshake, because both appear only in landmark
heads that clients install ahead of time. How a signer draws the randomness
that SQIsign and UOV ask for is a local matter; the prototype derives it
from SHAKE256 over a secret key and the message, much as deterministic
ECDSA does.

One dependency between the families is part of this specification's
analysis: a break of plain LWE is taken to break module lattices as well,
because a module instance is a plain instance with added structure. The
converse is not assumed. Classic McEliece is not specified, following the
advice of Germany's BSI of 1 October 2026 against its use in new
developments.

# Tiers

| Tier | Code | Ephemeral KEMs                  | Server authentication                                        | Strength rank |
|------|------|---------------------------------|--------------------------------------------------------------|--------------:|
| 0    | 0x00 | X448, ML-KEM-1024               | ML-DSA-87 leaf, one ML-DSA-87 intermediate                   | 0 |
| 0m   | 0x01 | X448, ML-KEM-1024               | ML-DSA-87 leaf bound by a landmark signed with ML-DSA-87     | 0 |
| 1    | 0x10 | X448, ML-KEM-1024, HQC-5        | as Tier 0                                                    | 1 |
| 2    | 0x20 | X448, ML-KEM-1024, HQC-5        | static ML-KEM-1024 and HQC-5 keys under an ML-DSA-87 chain   | 2 |
| 3    | 0x30 | X448, ML-KEM-1024, HQC-5        | static ML-KEM-1024 and HQC-5 keys bound by a landmark signed with ML-DSA-87 and SLH-DSA-SHA2-256s | 3 |
| 4    | 0x40 | X448, ML-KEM-1024, HQC-5, eFrodoKEM-1344-SHAKE | a SQIsign-V signature over the transcript and static ML-KEM-1024 and HQC-5 keys, all bound by a landmark signed with ML-DSA-87, SLH-DSA-SHA2-256s, UOV-V-pkc, FAEST-256s and SQIsign-V | 4 |
{: title="Tiers"}

Tiers 3 and 4 keep both session secrecy and authentication when any
single family is broken. Tier 4 also keeps authentication when any two
families are broken, because impersonation needs either all five
landmark families or all three proof families (lattices, codes and
isogenies). With a quantum computer assumed, its recorded traffic is
exposed only if plain LWE and codes are both broken. Tier 2 shows why
the binding matters: its leaf carries keys from two families, yet a
lattice break lets an adversary sign a new leaf for any name, so the
second family protects nothing against an active attacker.

# Handshake Messages

Every message is encoded as a one-byte type, a three-byte length and the
body. Integers are big-endian. `vec8`, `vec16` and `vec24` denote byte
strings with one-, two- and three-byte length prefixes. The transcript hash
is SHA3-512 over the exact encoded messages, in order, and a Finished
message carries a 64-byte MAC.

| Type | Message                |
|-----:|------------------------|
|    1 | ClientHello            |
|    2 | ServerHello            |
|    8 | EncryptedExtensions    |
|   11 | Certificate            |
|   15 | CertificateVerify      |
|   16 | BatchCertificateVerify |
|   20 | Finished               |
|   30 | KemEncapsulation       |
{: title="Message types"}

~~~
ClientHello:
  uint16 version = 0xCA17
  opaque random[32]
  vec8   server_name
  vec8   offered_tiers          tier codes in order of preference
  uint8  share_count
  share_count times: uint16 alg, vec24 public_key
  vec16  transport_parameters   opaque; QUIC's when run inside QUIC

ServerHello:
  uint16 version = 0xCA17
  opaque random[32]
  uint8  selected_tier
  uint8  ciphertext_count
  ciphertext_count times: uint16 alg, vec24 ciphertext

EncryptedExtensions:
  vec16  transport_parameters   opaque; QUIC's when run inside QUIC

Assertion:
  vec8   subject
  uint8  key_count
  key_count times: uint16 alg, vec24 public_key

Certificate:
  uint8  form                   0 = chain, 1 = landmark
  form 0:  uint8 count, then count times:
             vec24 assertion, vec8 issuer, uint16 sig_alg,
             vec24 signature
  form 1:  vec24 assertion, uint32 landmark_id, uint32 index,
           uint8 path_length, path_length times opaque hash[64]

CertificateVerify:
  uint16 alg, vec24 signature

BatchCertificateVerify:
  uint16 alg, vec24 signature,
  opaque batch_id[32], uint16 tree_size, uint16 index,
  opaque nonce[32], uint8 path_length,
  path_length times opaque hash[64]

Finished:
  opaque mac[64]

KemEncapsulation:
  uint8  count
  count times: uint16 alg, vec24 ciphertext
~~~

The server's first flight is ServerHello, EncryptedExtensions and
Certificate, followed in the tiers that sign by CertificateVerify or
BatchCertificateVerify ({{batch-signing}}), and in the signed tiers by
Finished. A receiver MUST reject a message whose declared length exceeds
65536 bytes before buffering it, a list that names an algorithm or a tier
twice, a list of more than eight KEM entries, and a server name that is
empty, longer than 253 bytes or contains anything other than ASCII letters,
digits, ".", "-", "_" and ":".

A ClientHello carries one key share for every ephemeral KEM needed by any
offered tier, in ascending algorithm-code order. A chain lists the leaf
first and the intermediate that signed it second; the root is not sent. A
chain certificate's signature covers "caltrop certificate v1", a zero byte,
`vec24(assertion)`, `vec8(issuer)` and the two-byte signature algorithm.

An assertion does not say whether its keys may certify others. The length
of a chain therefore carries that meaning: a root MUST certify
intermediates only, and a client MUST reject a chain that does not hold
exactly two certificates. In a longer chain, the owner of one server's
signing key could issue a certificate for any other name.

# Shared-Secret Combiner

~~~
Combine(label, components) = SHA3-512(
    vec8("caltrop-combiner-v1") || vec8(label) || uint8(n) ||
    for each component: uint16(alg) || vec16(shared_secret) ||
                        vec24(ciphertext) || vec24(public_key) )
~~~

The ephemeral exchange uses the label "ephemeral" and the exchange against
the server's static keys uses "static". Hashing every ciphertext and public
key alongside its shared secret follows the split-key constructions of
{{GHP18}} and the hybrid KEM work in {{I-D.irtf-cfrg-hybrid-kems}} and
{{I-D.connolly-cfrg-xwing-kem}}: modelling SHA3-512 as a random oracle, the
output stays secret while any one shared secret does.

# Key Schedule

The schedule mirrors TLS 1.3 {{RFC9846}} with HKDF over SHA3-512.
Expand-Label is HKDF-Expand-Label of TLS 1.3 with the label prefix
"caltrop " in place of "tls13 ", and Derive-Secret(S, label, T) stands for
Expand-Label(S, label, T, 64). `H(m1..mk)` is the transcript hash through
message `mk`, and `0` is a string of 64 zero bytes. Every secret is 64
bytes.

~~~
early = HKDF-Extract(0, 0)
hs    = HKDF-Extract(Derive-Secret(early, "derived", H("")),
                     eph_secret)
c_hs  = Derive-Secret(hs, "c hs traffic", H(CH..SH))
s_hs  = Derive-Secret(hs, "s hs traffic", H(CH..SH))
~~~

Signed tiers (0, 0m, 1):

~~~
CertificateVerify signs:
  0x20 x 64 || "caltrop server CertificateVerify"
            || 0x00 || H(CH..Certificate)
server Finished = HMAC(Expand-Label(s_hs, "finished", "", 64),
                       H(CH..CertificateVerify))
ms    = HKDF-Extract(Derive-Secret(hs, "derived", H("")), 0)
c_ap  = Derive-Secret(ms, "c ap traffic", H(CH..server Finished))
s_ap  = Derive-Secret(ms, "s ap traffic", H(CH..server Finished))
exp   = Derive-Secret(ms, "exp master",   H(CH..server Finished))
client Finished = HMAC(Expand-Label(c_hs, "finished", "", 64),
                       H(CH..server Finished))
~~~

KEM-authenticated tiers (2, 3, 4), after {{KEMTLS}} and
{{I-D.celi-wiggers-tls-authkem}}. In Tier 4 the server first sends a
CertificateVerify, made with the SQIsign key in its assertion over
H(CH..Certificate) exactly as in the signed tiers, and the client verifies
it before encapsulating:

~~~
static_secret = Combine("static",
                        encapsulations to the server's static keys)
ahs   = HKDF-Extract(Derive-Secret(hs, "derived", H("")),
                     static_secret)
c_ahs = Derive-Secret(ahs, "c ahs traffic", H(CH..KemEncapsulation))
s_ahs = Derive-Secret(ahs, "s ahs traffic", H(CH..KemEncapsulation))
ms    = HKDF-Extract(Derive-Secret(ahs, "derived", H("")), 0)
client Finished = HMAC(Expand-Label(ms, "c finished", "", 64),
                       H(CH..KemEncapsulation))
c_ap  = Derive-Secret(ms, "c ap traffic", H(CH..client Finished))
s_ap  = Derive-Secret(ms, "s ap traffic", H(CH..client Finished))
exp   = Derive-Secret(ms, "exp master",   H(CH..client Finished))
server Finished = HMAC(Expand-Label(ms, "s finished", "", 64),
                       H(CH..client Finished))
~~~

KEMTLS sends the client's Finished under c_ahs. QUIC has no level between
Handshake and 1-RTT, so inside QUIC c_ahs and s_ahs protect no packet, and
KemEncapsulation and the client's Finished both travel under c_hs.

Unlike {{KEMTLS}}, both application secrets bind the transcript through the
client's Finished. The server's Finished adds nothing to that transcript
that the master secret does not already determine, and deriving both
directions at once lets a QUIC client install its 1-RTT keys, and send its
first request, after one round trip. The server's Finished remains a key
confirmation: the client MUST verify it and MUST close the connection if it
fails. Data the server sends before it is protected by keys that only a
party holding the server's static secrets can derive.

# Batch Signing {#batch-signing}

A server MAY send BatchCertificateVerify wherever CertificateVerify is due,
and a client MUST accept either. One signature then covers a batch of
handshakes, which matters most in Tier 4, where each SQIsign-V signature
costs the server about 150 ms in the prototype. The construction is the batch
signature of {{BATCHSIG}}, which proves it unforgeable and weakly private,
instantiated with SHA3-512 and labels of Caltrop's own; the busy-signer
queue follows {{I-D.ietf-tls-batch-signing}}.

For a batch of n handshakes with transcript hashes th_0 to th_(n-1), taken
over ClientHello to Certificate exactly as for CertificateVerify, the server
draws a random 32-byte batch_id and a random 32-byte nonce_i for each
handshake. With N the smallest power of two at least n, and 2 <= N <= 64:

~~~
leaf_i = H("caltrop batch v1" || batch_id || 0x00 || uint32(i)
           || nonce_i || th_i)
node   = H("caltrop batch v1" || batch_id || 0x01 || uint8(level)
           || uint32(j) || left || right)
~~~

Leaves n to N-1 are random 64-byte values that no transcript can open.
level counts from 1 for the parents of leaves, and j is a node's position
within its level. The server signs

~~~
0x20 x 64 || "caltrop server BatchCertificateVerify" || 0x00
          || batch_id || uint16(N) || root
~~~

and sends each client the shared signature with batch_id, N, its own index
i, nonce_i and the sibling hashes from its leaf up to the root. The client
recomputes leaf_i from its own transcript hash, follows the path and
verifies the signature over the root it reaches. It MUST reject a tree size
that is not a power of two from 2 to 64, an index outside the tree, and a
path whose length is not log2(N). The message enters the transcript exactly
where CertificateVerify would.

A server SHOULD sign a handshake alone, with CertificateVerify, whenever a
signing slot is free, so a quiet server sends exactly the bytes of the
unbatched protocol; only handshakes that arrive while every slot is busy
wait for the next signature, and they share it. The prototype keeps half of
its cores' worth of slots for signing and batches SQIsign-V only, since
ML-DSA-87 signs in well under a millisecond.

# Running Inside QUIC

Caltrop runs inside QUIC version 1 {{RFC9000}} in place of TLS 1.3
{{RFC9001}}. ClientHello and ServerHello travel in CRYPTO frames of Initial
packets, protected with the Initial keys of RFC 9001, Section 5.2, so apart
from the bytes inside its CRYPTO frames a Caltrop connection is ordinary
QUIC on the wire. EncryptedExtensions, Certificate, CertificateVerify, the
server's Finished in the signed tiers, KemEncapsulation and the client's
Finished travel at the Handshake level. In the KEM tiers the server's
Finished travels in a CRYPTO frame at the 1-RTT level, because a QUIC server
discards its Handshake keys once its handshake completes. A message MUST
NOT span a change of encryption level.

The Handshake and 1-RTT levels use AEAD_CHACHA20_POLY1305 with ChaCha20
header protection (RFC 9001, Section 5.4.4). For a traffic secret S, the
key, IV and header-protection key are Expand-Label(S, "quic key", "", 32),
Expand-Label(S, "quic iv", "", 12) and Expand-Label(S, "quic hp", "", 32),
and the next generation for a key update is Expand-Label(S, "quic ku", "",
64), each with the "caltrop " label prefix of this document. Retry packets
carry the integrity tag of RFC 9001, Section 5.8.

The QUIC transport parameters travel in ClientHello and in
EncryptedExtensions and are covered by the transcript like every other
field. A server that has not validated a client's address SHOULD send a
Retry before running any KEM operation when it is under load, because a
Tier 4 handshake costs the server a SQIsign-V signature.

# Landmark Binding

An authority collects encoded assertions a into a batch and builds a Merkle
tree over them, padded to a power of two:

~~~
leaf(a)     = SHA3-512("caltrop mtc v1" || 0x00 || a)
node(l, r)  = SHA3-512("caltrop mtc v1" || 0x01 || l || r)
padding     = SHA3-512("caltrop mtc v1" || 0x02)
~~~

It signs the tree head once with each required scheme. Each signature
covers "caltrop landmark v1", a zero byte, `vec8(authority)`, the
landmark id and the number of assertions in the tree, both as uint32,
and the 64-byte root. Clients install heads ahead of time and record
which families' signatures verified. In the handshake, the server sends
only its assertion, the landmark id and the inclusion proof, which is
the index of its leaf and the sibling hashes from the leaf up. The
client MUST refuse an index that is not below the number of assertions,
and a proof that does not lead to the root of the landmark it has
installed under that id. It MUST also refuse a landmark without a
verified signature from every family that the tier requires, which is
the lattice family in Tier 0m, the lattice and hash families in Tier 3,
and the lattice, hash, multivariate, AES and isogeny families in Tier 4.
A client MUST refuse a head whose list of signatures names a scheme
twice, and MUST refuse a second, different head under a landmark id it
has already installed; only an authority that has lost control of its
keys or is misbehaving signs two.

This simplifies {{I-D.ietf-plants-merkle-tree-certs}}, which carries
X.509 structure and uses SHA-256; the prototype keeps SHA-3 here so that
the landmark trees share the common assumption rather than the hash
family.

# Tier Negotiation and the Diversity Pin

The server selects the first tier in the client's list that it supports,
holds a credential for, and has every key share for. The client MUST abort
if the selected tier was not offered.

A client MAY keep a diversity pin per server: the strength rank of the best
tier it has completed with that server. A pinned client MUST NOT offer or
accept any tier of lower rank. Pins only rise. As with HSTS, the first
contact is unprotected.

# Family Withdrawal

When a family is declared broken, a client applies this rule: a tier stays
acceptable only if, with that family removed, its key exchange still has a
family left, its binding still has a family left, and its proof of key
possession still has a family left. Tiers 3 and 4 stay acceptable after the
loss of any one family, and Tier 4's authentication after the loss of any
two, so recovering from a declared break needs a configuration change and
no new certificates. Every other tier needs new certificates or loses
acceptability. A withdrawal of plain LWE withdraws module lattices too.

# Security Considerations

The guarantees of each tier under every combination of broken families are
listed in the accompanying ProVerif models, which check session secrecy
against an adversary who holds the break during the handshake, secrecy when
the break arrives after the session, secrecy of client data sent before the
server's Finished in KEM tiers, and authentication.

Transcript binding protects the negotiation only while the family that
authenticates the transcript survives. If that family is broken, an
adversary can complete a lower tier as the server, which is why the
diversity pin exists.

X448 adds protection only against classical adversaries.

A client without a current landmark cannot use Tier 0m, 3 or 4 and falls
back to a tier whose identity rests on one family; implementations should
surface that loss rather than hide it.

A Tier 4 handshake costs the server a SQIsign-V signature, about 150 ms of
computation in the prototype on a laptop and more on a small server, which
an unauthenticated client could otherwise demand at will. Servers should
combine Retry with limits on concurrent handshakes and on handshakes per
address. Batch signing ({{batch-signing}}) bounds the signing work a burst
can force to one signature per busy period, though each handshake's KEM
work remains.

A batch member learns the tree size, and so roughly how busy the server
was, but nothing about the other handshakes in the batch, whose leaves are
hidden behind their nonces {{BATCHSIG}}. The ProVerif models cover the
unbatched CertificateVerify; the batched form rests on the reduction of
{{BATCHSIG}} to the unforgeability of the inner signature and the
collision resistance of SHA3-512.

The ClientHello, including the server name and the offered tiers, is
readable by anyone on the path, as in TLS without Encrypted Client Hello.

To the author's knowledge, none of the scheme implementations that the
accompanying code uses has been independently audited, and those of SQIsign,
UOV, FAEST, FrodoKEM and HQC are early releases.

# IANA Considerations

This document has no IANA actions. All code points are private to this
experiment.

# Implementation Status

A Rust prototype by the author implements every tier, the combiner, the
key schedule, chains, landmarks and the diversity pin, and runs them inside
QUIC through the quinn library, with packet protection checked against the
test vectors of RFC 9001, Appendix A. Its tests compare measured bytes
against the published sizes, run attacks that emulate broken families,
mutate handshake flights to check that malformed input is always rejected,
and run 232 break drills in which an attacker holding every key of the
broken families attacks the real code; every drill agrees with the
analysis. Its server batches SQIsign-V signatures as described in
{{batch-signing}}, and its benchmark counts how many handshakes per second
one server completes for each tier, with and without batching, when many
arrive at once.
