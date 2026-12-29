"""Generate the Caltrop ProVerif models.

One model per (tier, broken family set, break timing). Tiers 0 to 3 draw on
four families, so each gets the 16 subsets of those four; Tier 4 draws on all
eight, so it gets the 192 subsets of eight that are closed under the one
modelled dependency (a plain-LWE break also breaks module lattices). With two
timings that makes 4 x 16 x 2 + 192 x 2 = 512 files under proverif/build/.
Tier 0 also covers 0m, because the two differ only in bytes, not in which
family protects what.

A broken family is modelled as a private key-recovery destructor that the
attacker can only reach through an oracle process. In the "active" timing the
oracle runs from the start; in the "later" timing it starts in phase 1, once
the first phase stops, with its sessions finished or not, which models
harvest-now-decrypt-later. Using an oracle keeps every phase out of
replicated processes.

The script also writes proverif/expected.csv: the outcome each query should
have, derived from first principles. run.py compares ProVerif against it, and
a Rust test in caltrop-params checks the same table against Tier::expected.

It then writes an attack model under proverif/build-attack/ for every
active scenario in which an attack is expected. An attack model is the full
active model with the honest server left out, and with the client drawing
its encapsulation nonces when its session starts rather than after its
input, which changes nothing the client sends. Where every family that signs
the binding is broken, the client is also held to keys the attacker owns. In
the full models with a lattice break, the attacker can chain client sessions
through those nonces, and ProVerif's search does not finish; in the attack
models it does. Every trace of an attack model is a trace of the full model,
so an attack found there is an attack on the full protocol. A property proved
there proves nothing, because the attacker has no honest server to draw on.

Last, it writes ten reachability models under proverif/build-reach/, one per
tier and timing, with no family broken. Each asks whether the client can
accept, whether the server can commit, and whether both can happen for the
same transcript. A broken model is its tier's honest model with private
destructors and an oracle added, which only adds behaviour, so a trace found
here is also a trace of every broken model of that tier and timing, and no
property proved in those models holds merely because no honest session can
finish.
"""

from __future__ import annotations

import csv
import itertools
import pathlib
import re

FAMILIES = ["LAT", "COD", "HSH", "ECC", "LWE", "MVQ", "ISO", "AES"]
CLASSIC = frozenset(["LAT", "COD", "HSH", "ECC"])
ALL = frozenset(FAMILIES)

# Security tiers. eph: ephemeral KEM families. For signed tiers, `sig` is the
# leaf family and `ca` the binding families. For KEM tiers, `static` are the
# static KEM families and `ca` the families that must all sign the binding.
# The dual tier has both: the server signs the transcript with a `sig` key
# and decapsulates under `static` keys, and the client demands both proofs.
TIERS = {
    "0": {"covers": "0, 0m", "universe": CLASSIC, "eph": ["ECC", "LAT"], "auth": "signed", "sig": "LAT", "ca": ["LAT"]},
    "1": {"covers": "1", "universe": CLASSIC, "eph": ["ECC", "LAT", "COD"], "auth": "signed", "sig": "LAT", "ca": ["LAT"]},
    "2": {"covers": "2", "universe": CLASSIC, "eph": ["ECC", "LAT", "COD"], "auth": "kem", "static": ["LAT", "COD"], "ca": ["LAT"]},
    "3": {"covers": "3", "universe": CLASSIC, "eph": ["ECC", "LAT", "COD"], "auth": "kem", "static": ["LAT", "COD"], "ca": ["LAT", "HSH"]},
    "4": {
        "covers": "4",
        "universe": ALL,
        "eph": ["ECC", "LAT", "COD", "LWE"],
        "auth": "dual",
        "static": ["LAT", "COD"],
        "sig": "ISO",
        "ca": ["LAT", "HSH", "MVQ", "AES", "ISO"],
    },
}

HERE = pathlib.Path(__file__).resolve().parent
BUILD = HERE / "build"
BUILD_ATTACK = HERE / "build-attack"
BUILD_REACH = HERE / "build-reach"


def closure(broken: frozenset) -> frozenset:
    """A plain-LWE break also breaks module lattices; nothing else is implied."""
    return broken | {"LAT"} if "LWE" in broken else broken


def subsets(universe: frozenset):
    """Subsets of `universe` closed under the dependency, in the bit order the
    Rust code uses (1 = LAT, 2 = COD, 4 = HSH, 8 = ECC, 16 = LWE, 32 = MVQ,
    64 = ISO, 128 = AES)."""
    for mask in range(256):
        s = frozenset(f for i, f in enumerate(FAMILIES) if mask >> i & 1)
        if s <= universe and closure(s) == s:
            yield s


def label(broken: frozenset) -> str:
    return "+".join(f for f in FAMILIES if f in broken) or "none"


def expected(tier: str, broken: frozenset) -> dict:
    t = TIERS[tier]
    broken = closure(broken)
    binding = set(t["ca"])
    if t["auth"] == "signed":
        proof = {t["sig"]}
        ke = set(t["eph"])
    elif t["auth"] == "kem":
        proof = set(t["static"])
        ke = set(t["eph"]) | set(t["static"])
    else:
        proof = set(t["static"]) | {t["sig"]}
        ke = set(t["eph"]) | set(t["static"])
    auth = not binding <= broken and not proof <= broken
    passive_all = ke <= broken
    # The authentication query is agreement on the whole transcript, key
    # confirmation included. A signed tier's CertificateVerify covers all of
    # it; Tier 4's signature stops at the server's certificate, so there an
    # attacker who knows every session key can complete the confirmation, and
    # agreement also needs one key-exchange family to survive.
    agreement = auth and (t["auth"] == "signed" or not passive_all)
    active_secrecy = auth and not passive_all
    later_secrecy = not passive_all
    out = {
        ("active", "authentication"): agreement,
        ("active", "secrecy"): active_secrecy,
        ("later", "authentication"): True,
        ("later", "secrecy"): later_secrecy,
    }
    if t["auth"] in ("kem", "dual"):
        # Early data leaves before the server has proved anything in the KEM
        # tiers, so an attacker active in the session supplies the ephemeral
        # half itself and the data rests on the static KEM keys alone; Tier
        # 4's signature authenticates the ephemeral half first.
        later_early = not set(t["static"]) <= broken if t["auth"] == "kem" else later_secrecy
        out[("active", "early_secrecy")] = active_secrecy
        out[("later", "early_secrecy")] = later_early
    return out


PRELUDE = """\
free c: channel.

type skey.
type pkey.
type key.
type nonce.
type fam.
type host.

const LAT: fam.
const COD: fam.
const HSH: fam.
const ECC: fam.
const LWE: fam.
const MVQ: fam.
const ISO: fam.
const AES: fam.
const S: host.
const labCF: bitstring.
const labSF: bitstring.

(* KEMs: decapsulation needs the secret key. *)
fun kpk(fam, skey): pkey.
fun kct(fam, pkey, nonce): bitstring.
fun kss(fam, pkey, nonce): key.
reduc forall f: fam, sk: skey, r: nonce;
  kdec(f, sk, kct(f, kpk(f, sk), r)) = kss(f, kpk(f, sk), r).

(* Signatures. *)
fun spk(fam, skey): pkey.
fun sign(fam, skey, bitstring): bitstring.
reduc forall f: fam, sk: skey, m: bitstring;
  checksig(f, spk(f, sk), m, sign(f, sk, m)) = true.

(* SHA-3 based derivation, MAC and record protection, assumed ideal. *)
fun kdf(bitstring): key.
fun mac(key, bitstring): bitstring.
fun senc(bitstring, key): bitstring.
reduc forall m: bitstring, k: key; sdec(senc(m, k), k) = m.

free payload: bitstring [private].
free earlyPayload: bitstring [private].

event ClientAccept(host, bitstring).
event ServerCommit(host, bitstring).
"""


def break_declarations(broken: frozenset) -> str:
    lines = ["(* Key recovery for each broken family, reachable only through the oracle. *)"]
    for f in FAMILIES:
        if f in broken:
            lines.append(f"reduc forall sk: skey; kbreak{f}(kpk({f}, sk)) = sk [private].")
            lines.append(f"reduc forall sk: skey; sbreak{f}(spk({f}, sk)) = sk [private].")
    return "\n".join(lines) + "\n"


def oracle(broken: frozenset) -> str:
    parts = []
    for f in FAMILIES:
        if f in broken:
            parts.append(f"(! (in(c, p{f}k: pkey); out(c, kbreak{f}(p{f}k))))")
            parts.append(f"(! (in(c, p{f}s: pkey); out(c, sbreak{f}(p{f}s))))")
    return " | ".join(parts) if parts else "0"


def reach_queries() -> str:
    # Reachability: ProVerif answers "is false" with a trace when the event
    # can happen, so every one of these is expected to come out false.
    return (
        "query h: host, t: bitstring; event(ClientAccept(h, t)).\n"
        "query h: host, t: bitstring; event(ServerCommit(h, t)).\n"
        "query h: host, t: bitstring; event(ClientAccept(h, t)) && event(ServerCommit(h, t)).\n"
    )


def queries(tier: str) -> str:
    q = ["query attacker(payload)."]
    if TIERS[tier]["auth"] in ("kem", "dual"):
        q.append("query attacker(earlyPayload).")
    q.append("query h: host, t: bitstring; event(ClientAccept(h, t)) ==> event(ServerCommit(h, t)).")
    return "\n".join(q) + "\n"


def signed_processes(t: dict) -> str:
    eph = t["eph"]
    news = " ".join(f"new e{f}: skey;" for f in eph)
    ch = "(" + ", ".join(f"kpk({f}, e{f})" for f in eph) + ")"
    ct_pat = ", ".join(f"ct{f}: bitstring" for f in eph)
    ct_list = ", ".join(f"ct{f}" for f in eph)
    decs = "\n  ".join(f"let ss{f} = kdec({f}, e{f}, ct{f}) in" for f in eph)
    ss_list = ", ".join(f"ss{f}" for f in eph)
    p_pat = ", ".join(f"p{f}: pkey" for f in eph)
    s_news = " ".join(f"new r{f}: nonce;" for f in eph)
    s_cts = "\n  ".join(f"let ct{f} = kct({f}, p{f}, r{f}) in" for f in eph)
    s_ss = ", ".join(f"kss({f}, p{f}, r{f})" for f in eph)
    leaf = t["sig"]
    ca = t["ca"][0]
    return f"""\
let Client(pkCA: pkey) =
  {news}
  let ch = {ch} in
  out(c, ch);
  in(c, ({ct_pat}, leafpk: pkey, certsig: bitstring, cv: bitstring, sf: bitstring));
  if checksig({ca}, pkCA, (S, leafpk), certsig) = true then
  {decs}
  let tr = (ch, {ct_list}, leafpk, certsig) in
  if checksig({leaf}, leafpk, tr, cv) = true then
  let k = kdf(({ss_list}, tr)) in
  if sf = mac(k, (labSF, tr, cv)) then
  event ClientAccept(S, (tr, cv));
  out(c, mac(k, (labCF, tr, cv, sf)));
  out(c, senc(payload, k)).

let Server(skLeaf: skey, certsig: bitstring) =
  let leafpk = spk({leaf}, skLeaf) in
  in(c, ch: bitstring);
  let ({p_pat}) = ch in
  {s_news}
  {s_cts}
  let tr = (ch, {ct_list}, leafpk, certsig) in
  let cv = sign({leaf}, skLeaf, tr) in
  let k = kdf(({s_ss}, tr)) in
  event ServerCommit(S, (tr, cv));
  out(c, ({ct_list}, leafpk, certsig, cv, mac(k, (labSF, tr, cv)))).

process
  new skCA: skey;
  new skLeaf: skey;
  let pkCA = spk({ca}, skCA) in
  let leafpk = spk({leaf}, skLeaf) in
  let certsig = sign({ca}, skCA, (S, leafpk)) in
  out(c, (pkCA, leafpk, certsig));
  ( (!Client(pkCA)) | (!Server(skLeaf, certsig)) | ORACLE )
"""


def kem_processes(t: dict) -> str:
    eph = t["eph"]
    st = t["static"]
    ca = t["ca"]
    news = " ".join(f"new e{f}: skey;" for f in eph)
    ch = "(" + ", ".join(f"kpk({f}, e{f})" for f in eph) + ")"
    ct_pat = ", ".join(f"ct{f}: bitstring" for f in eph)
    ct_list = ", ".join(f"ct{f}" for f in eph)
    spk_pat = ", ".join(f"sp{f}: pkey" for f in st)
    spk_list = ", ".join(f"sp{f}" for f in st)
    bsig_pat = ", ".join(f"bsig{f}: bitstring" for f in ca)
    bsig_list = ", ".join(f"bsig{f}" for f in ca)
    ca_params = ", ".join(f"pkCA{f}: pkey" for f in ca)
    ca_args = ", ".join(f"pkCA{f}" for f in ca)
    checks = "\n  ".join(
        f"if checksig({f}, pkCA{f}, binding, bsig{f}) = true then" for f in ca
    )
    decs = "\n  ".join(f"let ss{f} = kdec({f}, e{f}, ct{f}) in" for f in eph)
    enc_news = " ".join(f"new ra{f}: nonce;" for f in st)
    encs = "\n  ".join(f"let cta{f} = kct({f}, sp{f}, ra{f}) in" for f in st)
    cta_list = ", ".join(f"cta{f}" for f in st)
    cta_pat = ", ".join(f"cta{f}: bitstring" for f in st)
    ss_eph = ", ".join(f"ss{f}" for f in eph)
    ss_static_c = ", ".join(f"kss({f}, sp{f}, ra{f})" for f in st)
    p_pat = ", ".join(f"p{f}: pkey" for f in eph)
    s_news = " ".join(f"new r{f}: nonce;" for f in eph)
    s_cts = "\n  ".join(f"let ct{f} = kct({f}, p{f}, r{f}) in" for f in eph)
    s_ss_eph = ", ".join(f"kss({f}, p{f}, r{f})" for f in eph)
    s_decs = "\n  ".join(f"let ssa{f} = kdec({f}, sk{f}, cta{f}) in" for f in st)
    s_ss_static = ", ".join(f"ssa{f}" for f in st)
    sk_params = ", ".join(f"sk{f}: skey" for f in st)
    sk_args = ", ".join(f"sk{f}" for f in st)
    bsig_params = ", ".join(f"bsig{f}: bitstring" for f in ca)
    sp_lets = "\n  ".join(f"let sp{f} = kpk({f}, sk{f}) in" for f in st)
    main_news = "\n  ".join([f"new skCA{f}: skey;" for f in ca] + [f"new sk{f}: skey;" for f in st])
    main_lets = "\n  ".join(
        [f"let pkCA{f} = spk({f}, skCA{f}) in" for f in ca]
        + [f"let sp{f} = kpk({f}, sk{f}) in" for f in st]
        + [f"let binding = (S, {spk_list}) in"]
        + [f"let bsig{f} = sign({f}, skCA{f}, binding) in" for f in ca]
    )
    return f"""\
let Client({ca_params}) =
  {news}
  let ch = {ch} in
  out(c, ch);
  in(c, ({ct_pat}, {spk_pat}, {bsig_pat}));
  let binding = (S, {spk_list}) in
  {checks}
  {decs}
  {enc_news}
  {encs}
  let tr = (ch, {ct_list}, {spk_list}, {bsig_list}, {cta_list}) in
  let k = kdf(({ss_eph}, {ss_static_c}, tr)) in
  out(c, ({cta_list}, mac(k, (labCF, tr))));
  out(c, senc(earlyPayload, k));
  in(c, sf: bitstring);
  if sf = mac(k, (labSF, tr)) then
  event ClientAccept(S, tr);
  out(c, senc(payload, k)).

let Server({sk_params}, {bsig_params}) =
  {sp_lets}
  in(c, ch: bitstring);
  let ({p_pat}) = ch in
  {s_news}
  {s_cts}
  out(c, ({ct_list}, {spk_list}, {bsig_list}));
  in(c, ({cta_pat}, cf: bitstring));
  {s_decs}
  let tr = (ch, {ct_list}, {spk_list}, {bsig_list}, {cta_list}) in
  let k = kdf(({s_ss_eph}, {s_ss_static}, tr)) in
  if cf = mac(k, (labCF, tr)) then
  event ServerCommit(S, tr);
  out(c, mac(k, (labSF, tr))).

process
  {main_news}
  {main_lets}
  out(c, ({", ".join(f"pkCA{f}" for f in ca)}, {spk_list}, {bsig_list}));
  ( (!Client({ca_args})) | (!Server({sk_args}, {bsig_list})) | ORACLE )
"""


def dual_processes(t: dict) -> str:
    """Tier 4: the leaf carries static KEM keys and a signing key, all bound by
    one multi-signed landmark binding. The server signs the transcript up to
    its certificate, then the KEMTLS exchange runs as in Tier 3, and both
    proofs feed the transcript that Finished covers."""
    eph = t["eph"]
    st = t["static"]
    ca = t["ca"]
    leaf = t["sig"]
    news = " ".join(f"new e{f}: skey;" for f in eph)
    ch = "(" + ", ".join(f"kpk({f}, e{f})" for f in eph) + ")"
    ct_pat = ", ".join(f"ct{f}: bitstring" for f in eph)
    ct_list = ", ".join(f"ct{f}" for f in eph)
    spk_pat = ", ".join(f"sp{f}: pkey" for f in st)
    spk_list = ", ".join(f"sp{f}" for f in st)
    bsig_pat = ", ".join(f"bsig{f}: bitstring" for f in ca)
    bsig_list = ", ".join(f"bsig{f}" for f in ca)
    ca_params = ", ".join(f"pkCA{f}: pkey" for f in ca)
    ca_args = ", ".join(f"pkCA{f}" for f in ca)
    checks = "\n  ".join(
        f"if checksig({f}, pkCA{f}, binding, bsig{f}) = true then" for f in ca
    )
    decs = "\n  ".join(f"let ss{f} = kdec({f}, e{f}, ct{f}) in" for f in eph)
    enc_news = " ".join(f"new ra{f}: nonce;" for f in st)
    encs = "\n  ".join(f"let cta{f} = kct({f}, sp{f}, ra{f}) in" for f in st)
    cta_list = ", ".join(f"cta{f}" for f in st)
    cta_pat = ", ".join(f"cta{f}: bitstring" for f in st)
    ss_eph = ", ".join(f"ss{f}" for f in eph)
    ss_static_c = ", ".join(f"kss({f}, sp{f}, ra{f})" for f in st)
    p_pat = ", ".join(f"p{f}: pkey" for f in eph)
    s_news = " ".join(f"new r{f}: nonce;" for f in eph)
    s_cts = "\n  ".join(f"let ct{f} = kct({f}, p{f}, r{f}) in" for f in eph)
    s_ss_eph = ", ".join(f"kss({f}, p{f}, r{f})" for f in eph)
    s_decs = "\n  ".join(f"let ssa{f} = kdec({f}, sk{f}, cta{f}) in" for f in st)
    s_ss_static = ", ".join(f"ssa{f}" for f in st)
    sk_params = ", ".join(f"sk{f}: skey" for f in st)
    sk_args = ", ".join(f"sk{f}" for f in st)
    bsig_params = ", ".join(f"bsig{f}: bitstring" for f in ca)
    sp_lets = "\n  ".join(f"let sp{f} = kpk({f}, sk{f}) in" for f in st)
    main_news = "\n  ".join(
        [f"new skCA{f}: skey;" for f in ca] + [f"new sk{f}: skey;" for f in st] + ["new skLeaf: skey;"]
    )
    main_lets = "\n  ".join(
        [f"let pkCA{f} = spk({f}, skCA{f}) in" for f in ca]
        + [f"let sp{f} = kpk({f}, sk{f}) in" for f in st]
        + [f"let leafpk = spk({leaf}, skLeaf) in"]
        + [f"let binding = (S, {spk_list}, leafpk) in"]
        + [f"let bsig{f} = sign({f}, skCA{f}, binding) in" for f in ca]
    )
    return f"""\
let Client({ca_params}) =
  {news}
  let ch = {ch} in
  out(c, ch);
  in(c, ({ct_pat}, {spk_pat}, leafpk: pkey, {bsig_pat}, cv: bitstring));
  let binding = (S, {spk_list}, leafpk) in
  {checks}
  {decs}
  let tr0 = (ch, {ct_list}, {spk_list}, leafpk, {bsig_list}) in
  if checksig({leaf}, leafpk, tr0, cv) = true then
  {enc_news}
  {encs}
  let tr = (tr0, cv, {cta_list}) in
  let k = kdf(({ss_eph}, {ss_static_c}, tr)) in
  out(c, ({cta_list}, mac(k, (labCF, tr))));
  out(c, senc(earlyPayload, k));
  in(c, sf: bitstring);
  if sf = mac(k, (labSF, tr)) then
  event ClientAccept(S, tr);
  out(c, senc(payload, k)).

let Server({sk_params}, skLeaf: skey, {bsig_params}) =
  {sp_lets}
  let leafpk = spk({leaf}, skLeaf) in
  in(c, ch: bitstring);
  let ({p_pat}) = ch in
  {s_news}
  {s_cts}
  let tr0 = (ch, {ct_list}, {spk_list}, leafpk, {bsig_list}) in
  let cv = sign({leaf}, skLeaf, tr0) in
  out(c, ({ct_list}, {spk_list}, leafpk, {bsig_list}, cv));
  in(c, ({cta_pat}, cf: bitstring));
  {s_decs}
  let tr = (tr0, cv, {cta_list}) in
  let k = kdf(({s_ss_eph}, {s_ss_static}, tr)) in
  if cf = mac(k, (labCF, tr)) then
  event ServerCommit(S, tr);
  out(c, mac(k, (labSF, tr))).

process
  {main_news}
  {main_lets}
  out(c, ({", ".join(f"pkCA{f}" for f in ca)}, {spk_list}, leafpk, {bsig_list}));
  ( (!Client({ca_args})) | (!Server({sk_args}, skLeaf, {bsig_list})) | ORACLE )
"""


def model(tier: str, broken: frozenset, timing: str, reach: bool = False) -> str:
    t = TIERS[tier]
    body = {"signed": signed_processes, "kem": kem_processes, "dual": dual_processes}[t["auth"]](t)
    orc = oracle(broken)
    if timing == "later":
        orc = f"(phase 1; ({orc}))"
    else:
        orc = f"({orc})"
    body = body.replace("ORACLE", orc)
    header = (
        "(* Caltrop symbolic model\n"
        f"   Security tier {tier} (covers Tier {t['covers']})\n"
        f"   Broken families: {label(broken)}\n"
        f"   Break timing: {timing}\n"
        + ("   Reachability check: every query is expected to be false.\n" if reach else "")
        + "   Generated by proverif/generate.py; do not edit by hand. *)\n\n"
    )
    q = reach_queries() if reach else queries(tier)
    return header + PRELUDE + "\n" + break_declarations(broken) + "\n" + q + "\n" + body


def attack_model(tier: str, broken: frozenset) -> str:
    """The active model of a scenario without the honest server, with the
    client's encapsulation nonces drawn when its session starts and, where the
    whole binding is broken, with the client held to the attacker's keys."""
    t = TIERS[tier]
    text = model(tier, broken, "active")
    text = text.replace(
        "   Break timing: active\n",
        "   Break timing: active\n"
        "   Attack model: no honest server; the client draws its nonces at the start.\n"
        "   Only attacks found here count; see generate.py.\n",
        1,
    )
    text, n = re.subn(r"\(!Server\([^)]*\)\)", "0", text)
    assert n == 1, (tier, broken, n)
    if "static" in t:
        news = " ".join(f"new e{f}: skey;" for f in t["eph"])
        enc_news = " ".join(f"new ra{f}: nonce;" for f in t["static"])
        assert text.count(f"\n  {enc_news}\n") == 1 and text.count(f"\n  {news}\n") == 1, (tier, broken)
        text = text.replace(f"\n  {enc_news}\n", "\n", 1)
        text = text.replace(f"\n  {news}\n", f"\n  {news} {enc_news}\n", 1)
    if set(t["ca"]) <= broken:
        # Every family that signs the binding is broken, so the attacker can
        # certify keys of its own. The client is then held to keys whose
        # secrets the attacker was given, which only removes behaviour, since
        # the attacker could have made those keys itself.
        keys = [(f"sp{f}", f"kpk({f}, ask{f})", f"ask{f}") for f in t.get("static", [])]
        if "sig" in t:
            keys.append(("leafpk", f"spk({t['sig']}, askLeaf)", "askLeaf"))
        text = text.replace(
            "   Only attacks found here count",
            "   The client accepts only keys the attacker owns.\n   Only attacks found here count",
            1,
        )
        head = re.search(r"let Client\(([^)]*)\) =\n", text)
        params = head.group(1) + "".join(f", pin_{name}: pkey" for name, _, _ in keys)
        text = text[: head.start()] + f"let Client({params}) =\n" + text[head.end():]
        start = text.index("let Client(")
        line_start = text.index("\n  in(c, (", start) + 1
        line_end = text.index("\n", line_start)
        line = text[line_start:line_end]
        for name, _, _ in keys:
            assert line.count(f" {name}: pkey") == 1, (tier, broken, name)
            line = line.replace(f" {name}: pkey", f" =pin_{name}")
        lets = "".join(f"\n  let {name} = pin_{name} in" for name, _, _ in keys)
        text = text[:line_start] + line + lets + text[line_end:]
        call = re.search(r"\(!Client\(([^)]*)\)\)", text)
        args = call.group(1) + "".join(f", pin_{name}" for name, _, _ in keys)
        setup = (
            "  " + " ".join(f"new {sk}: skey;" for _, _, sk in keys) + "\n"
            "  out(c, (" + ", ".join(sk for _, _, sk in keys) + "));\n"
            + "".join(f"  let pin_{name} = {pk} in\n" for name, pk, _ in keys)
        )
        par = text.rindex("\n  ( (!Client(") + 1
        text = text[:par] + setup + text[par:].replace(call.group(0), f"(!Client({args}))", 1)
    return text


def filename(tier: str, broken: frozenset, timing: str) -> str:
    return f"tier{tier}_{timing}_{label(broken).replace('+', '-')}.pv"


def main() -> None:
    BUILD.mkdir(parents=True, exist_ok=True)
    BUILD_ATTACK.mkdir(parents=True, exist_ok=True)
    BUILD_REACH.mkdir(parents=True, exist_ok=True)
    reach = 0
    for tier, timing in itertools.product(TIERS, ["active", "later"]):
        (BUILD_REACH / filename(tier, frozenset(), timing)).write_text(
            model(tier, frozenset(), timing, reach=True), encoding="utf-8"
        )
        reach += 1
    rows = []
    count = 0
    attacks = 0
    scenarios = [(tier, broken) for tier in TIERS for broken in subsets(TIERS[tier]["universe"])]
    for tier, broken in scenarios:
        if not all(value for (tm, _), value in expected(tier, broken).items() if tm == "active"):
            (BUILD_ATTACK / filename(tier, broken, "active")).write_text(attack_model(tier, broken), encoding="utf-8")
            attacks += 1
    for (tier, broken), timing in itertools.product(scenarios, ["active", "later"]):
        (BUILD / filename(tier, broken, timing)).write_text(model(tier, broken, timing), encoding="utf-8")
        count += 1
        for (tm, prop), value in sorted(expected(tier, broken).items()):
            if tm == timing:
                rows.append(
                    {
                        "tier": tier,
                        "broken": label(broken),
                        "timing": timing,
                        "property": prop,
                        "expected": "holds" if value else "fails",
                    }
                )
    with open(HERE / "expected.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=["tier", "broken", "timing", "property", "expected"])
        w.writeheader()
        w.writerows(rows)
    print(
        f"Wrote {count} models to {BUILD}, {attacks} attack models to {BUILD_ATTACK}, "
        f"{reach} reachability models to {BUILD_REACH} "
        f"and {len(rows)} expected outcomes to expected.csv"
    )


if __name__ == "__main__":
    main()
