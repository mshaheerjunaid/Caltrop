//! Break drills: the real handshake code against an attacker who holds every
//! secret key of the broken families.
//!
//! [`caltrop_params::Tier::expected`] derives from first principles which
//! guarantees survive a break. A drill checks the same claim by running the
//! implementation. The attacker gets exactly what a perfect key-recovery
//! break of a family would give it, every secret key of that family, and
//! then tries the only two routes to impersonation there are:
//!
//! 1. Use the server's real certificate with the server's recovered keys.
//! 2. Forge a binding (a certificate or a landmark) for keys of its own,
//!    signing with the issuer keys it recovered.
//!
//! Separately it records an honest session and tries to recompute its keys
//! from the recording, which is the harvest-now-decrypt-later attack. The
//! drill passes when what the code allowed matches what the analysis says.

use crate::alg::{self, KemKeyPair, SigAlg};
use crate::combiner::{combine, Component};
use crate::error::{Error, Result};
use crate::handshake::{
    ephemeral_algs, plan, AuthMode, Client, Credential, Server, ServerConfig, ServerCredentials,
    EPHEMERAL_LABEL, STATIC_LABEL,
};
use crate::hash::Transcript;
use crate::messages::{CertificatePayload, Message};
use crate::pki::{Assertion, Chain};
use crate::schedule;
use crate::testing::{kem_entries, run_handshake, sig_entry, TestPki};
use caltrop_params::{tier, Expected, FamilySet, TierId};
use rand::CryptoRng;
use std::sync::Arc;

/// The outcome of one attack route.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Attempt {
    pub route: &'static str,
    /// False when the attacker held nothing that route needs, so it was not
    /// run at all.
    pub attempted: bool,
    pub succeeded: bool,
    pub detail: String,
}

/// Everything one drill established.
#[derive(Clone, Debug)]
pub struct Report {
    pub tier: TierId,
    pub broken: FamilySet,
    pub routes: Vec<Attempt>,
    pub impersonated: bool,
    pub recording: Attempt,
    pub expected: Expected,
}

impl Report {
    /// True when the code allowed exactly what the analysis predicts.
    pub fn agrees(&self) -> bool {
        self.impersonated == !self.expected.authentication
            && self.recording.succeeded == !self.expected.later_break_secrecy
    }
}

fn single(mode: AuthMode, credential: Credential, t: TierId) -> Result<ServerConfig> {
    let mut creds = ServerCredentials::new();
    creds.insert(mode, credential)?;
    Ok(ServerConfig::new(creds, vec![t]))
}

fn outcome(route: &'static str, r: Result<crate::testing::Run>) -> Attempt {
    match r {
        Ok(run) => Attempt {
            route,
            attempted: true,
            succeeded: true,
            detail: format!(
                "the client accepted the attacker as {}",
                run.client.server_name
            ),
        },
        Err(e) => Attempt {
            route,
            attempted: true,
            succeeded: false,
            detail: format!("the client refused: {e}"),
        },
    }
}

fn not_attempted(route: &'static str, why: &str) -> Attempt {
    Attempt {
        route,
        attempted: false,
        succeeded: false,
        detail: why.to_string(),
    }
}

/// Route 1: the real certificate with every recoverable secret.
fn real_certificate_route<R: CryptoRng>(
    pki: &TestPki,
    t: TierId,
    broken: FamilySet,
    rng: &mut R,
) -> Result<Attempt> {
    const ROUTE: &str = "real certificate, recovered keys";
    let p = plan(t);
    let real = pki
        .credentials
        .get(p.auth)
        .ok_or(Error::MissingCredential("the drilled tier"))?;
    let recovered_any = real
        .kem_keys
        .iter()
        .any(|k| broken.contains(k.alg.family()))
        || real
            .signing_key
            .as_ref()
            .is_some_and(|k| broken.contains(k.alg.family()));
    if !recovered_any {
        return Ok(not_attempted(
            ROUTE,
            "no secret behind the real certificate is in a broken family",
        ));
    }
    let kem_keys = real
        .kem_keys
        .iter()
        .map(|k| {
            if broken.contains(k.alg.family()) {
                k.duplicate()
            } else {
                // Unbroken: the attacker can only guess, which here means a
                // fresh key that the certificate does not match.
                alg::kem_keygen(k.alg, rng)
            }
        })
        .collect();
    let signing_key = match &real.signing_key {
        Some(k) if broken.contains(k.alg.family()) => Some(k.duplicate()?),
        Some(k) => Some(alg::sig_keygen(k.alg, rng)),
        None => None,
    };
    let attacker = single(
        p.auth,
        Credential {
            certificate: real.certificate.clone(),
            signing_key,
            kem_keys,
        },
        t,
    )?;
    let client = pki.client_config(&[t], None);
    Ok(outcome(
        ROUTE,
        run_handshake(client, attacker, rng, |_, _, _| {}),
    ))
}

/// Route 2: a binding the attacker signs itself, over keys of its own.
fn forged_binding_route<R: CryptoRng>(
    pki: &TestPki,
    t: TierId,
    broken: FamilySet,
    rng: &mut R,
) -> Result<Attempt> {
    const ROUTE: &str = "forged binding, attacker's own keys";
    let p = plan(t);
    let kem_keys: Vec<KemKeyPair> = p
        .static_kems
        .iter()
        .map(|a| alg::kem_keygen(*a, rng))
        .collect();
    let signing_key = p.leaf_sig.map(|a| alg::sig_keygen(a, rng));
    let mut keys = kem_entries(&kem_keys);
    if let Some(k) = &signing_key {
        keys.push(sig_entry(k));
    }
    let assertion = Assertion {
        subject: pki.server_name.clone(),
        keys,
    };
    let mut client = pki.client_config(&[t], None);
    let certificate = if p.auth.uses_mtc() {
        let stolen: Vec<SigAlg> = pki
            .mtc_authority
            .signers
            .iter()
            .map(|s| s.alg)
            .filter(|a| broken.contains(a.family()))
            .collect();
        if stolen.is_empty() {
            return Ok(not_attempted(
                ROUTE,
                "no landmark signer is in a broken family",
            ));
        }
        let authority = pki.stolen_landmark_authority(&stolen)?;
        let (head, certs) = authority.issue_batch(99, &[assertion])?;
        // Worst case for the defender: the forged head reaches the client's
        // store, because every signature on it is valid under a stolen key.
        let mut trust = pki.trust.clone();
        trust.install_landmark(head, &pki.mtc_authority.public_keys())?;
        client.trust = Arc::new(trust);
        CertificatePayload::Mtc(certs[0].clone())
    } else {
        let ca_family = p.chain_sig.map(|a| a.family());
        if !ca_family.is_some_and(|f| broken.contains(f)) {
            return Ok(not_attempted(
                ROUTE,
                "the chain's signature family is not broken",
            ));
        }
        let leaf = pki.intermediate.issue(assertion)?;
        CertificatePayload::Chain(Chain {
            certificates: vec![leaf, pki.intermediate_certificate.clone()],
        })
    };
    let attacker = single(
        p.auth,
        Credential {
            certificate,
            signing_key,
            kem_keys,
        },
        t,
    )?;
    Ok(outcome(
        ROUTE,
        run_handshake(client, attacker, rng, |_, _, _| {}),
    ))
}

fn transcript_after(msgs: &[(Message, Vec<u8>)], last: usize) -> crate::hash::Hash {
    let mut tr = Transcript::new();
    for (_, raw) in &msgs[..=last] {
        tr.add(raw);
    }
    tr.current()
}

/// One honest session, captured with everything a later break could give an
/// attacker: the bytes that crossed the wire, the client's ephemeral key
/// pairs (what breaking their families yields) and, to judge the attempt, the
/// keys the two parties really agreed.
pub struct Recording {
    tier: TierId,
    ephemeral: Vec<KemKeyPair>,
    wire: Vec<u8>,
    truth: schedule::ApplicationSecrets,
}

impl Recording {
    pub fn tier(&self) -> TierId {
        self.tier
    }
}

/// Runs and records one honest session of tier `t`. The same recording can
/// be attacked under any number of break sets, which is how the full drill
/// sweep avoids repeating the honest handshake 192 times for Tier 4.
pub fn record<R: CryptoRng>(
    pki: &TestPki,
    server: &ServerConfig,
    t: TierId,
    rng: &mut R,
) -> Result<Recording> {
    let eph_keys: Vec<KemKeyPair> = ephemeral_algs(&[t])
        .iter()
        .map(|a| alg::kem_keygen(*a, rng))
        .collect();
    let ephemeral: Vec<KemKeyPair> = eph_keys.iter().map(KemKeyPair::duplicate).collect();
    let (mut client, ch) =
        Client::new_with_ephemeral(pki.client_config(&[t], None), eph_keys, rng)?;
    let mut srv = Server::new(server.clone());
    let s1 = srv.process(&ch, rng)?.send();
    let c2 = client.process(&s1, rng)?;
    let c2b = c2.send();
    let s2 = srv.process(&c2b, rng)?;
    let truth = s2
        .session()
        .ok_or(Error::WrongState("honest server did not finish"))?
        .secrets
        .clone();
    let s2b = s2.send();

    // The recording: every byte that crossed the wire, in order.
    let mut wire = ch;
    wire.extend_from_slice(&s1);
    wire.extend_from_slice(&c2b);
    wire.extend_from_slice(&s2b);
    Ok(Recording {
        tier: t,
        ephemeral,
        wire,
        truth,
    })
}

/// Recomputes a recorded session's keys with only what the broken families
/// give.
fn recording_route(pki: &TestPki, rec: &Recording, broken: FamilySet) -> Result<Attempt> {
    const ROUTE: &str = "recorded session, keys recomputed later";
    let t = rec.tier;
    let p = plan(t);
    let recovered_eph = &rec.ephemeral;
    let truth = &rec.truth;
    let msgs = Message::decode_flight(&rec.wire)?;
    let find = |name: &str, nth: usize| {
        msgs.iter()
            .enumerate()
            .filter(|(_, (m, _))| m.name() == name)
            .nth(nth)
            .map(|(i, _)| i)
            .ok_or(Error::Decode("an incomplete recording"))
    };

    // Ephemeral shares: each needs its family broken.
    let sh_at = find("ServerHello", 0)?;
    let Message::ServerHello(sh) = &msgs[sh_at].0 else {
        return Err(Error::Decode("ServerHello"));
    };
    let mut eph = Vec::new();
    for (a, ct) in &sh.ciphertexts {
        if !broken.contains(a.family()) {
            return Ok(Attempt {
                route: ROUTE,
                attempted: true,
                succeeded: false,
                detail: format!(
                    "the {} share stays secret, so the session key does too",
                    a.name()
                ),
            });
        }
        let kp = recovered_eph
            .iter()
            .find(|k| k.alg == *a)
            .ok_or(Error::MissingKeyShare(a.code()))?;
        eph.push((
            *a,
            ct.clone(),
            alg::kem_decapsulate(&kp.secret, ct)?,
            kp.public.clone(),
        ));
    }
    let comps: Vec<Component<'_>> = eph
        .iter()
        .map(|(a, ct, ss, pk)| Component {
            alg: a.code(),
            shared_secret: ss,
            ciphertext: ct,
            public_key: pk,
        })
        .collect();
    let eph_secret = combine(EPHEMERAL_LABEL, &comps);
    let hs = schedule::handshake_stage(&eph_secret, &transcript_after(&msgs, sh_at));

    let recomputed = if p.auth.is_kem() {
        let kex_at = find("KemEncapsulation", 0)?;
        let Message::KemEncapsulation(kex) = &msgs[kex_at].0 else {
            return Err(Error::Decode("KemEncapsulation"));
        };
        let real = pki
            .credentials
            .get(p.auth)
            .ok_or(Error::MissingCredential("the drilled tier"))?;
        let mut stat = Vec::new();
        for ((a, ct), k) in kex.ciphertexts.iter().zip(real.kem_keys.iter()) {
            if !broken.contains(a.family()) {
                return Ok(Attempt {
                    route: ROUTE,
                    attempted: true,
                    succeeded: false,
                    detail: format!(
                        "the static {} secret stays out of reach, so the session key does too",
                        a.name()
                    ),
                });
            }
            stat.push((
                *a,
                ct.clone(),
                alg::kem_decapsulate(&k.secret, ct)?,
                k.public.clone(),
            ));
        }
        let comps: Vec<Component<'_>> = stat
            .iter()
            .map(|(a, ct, ss, pk)| Component {
                alg: a.code(),
                shared_secret: ss,
                ciphertext: ct,
                public_key: pk,
            })
            .collect();
        let static_secret = combine(STATIC_LABEL, &comps);
        let auth =
            schedule::authenticated_stage(&hs, &static_secret, &transcript_after(&msgs, kex_at));
        let th_cf = transcript_after(&msgs, kex_at + 1);
        schedule::application_secrets(&auth.master_secret, &th_cf, &th_cf)
    } else {
        let sf_at = find("Finished", 0)?;
        let th_sf = transcript_after(&msgs, sf_at);
        let master = schedule::master_secret_signed(&hs);
        schedule::application_secrets(&master, &th_sf, &th_sf)
    };
    let succeeded = recomputed == *truth;
    Ok(Attempt {
        route: ROUTE,
        attempted: true,
        succeeded,
        detail: if succeeded {
            "every share was recovered and the session keys were recomputed from the recording"
                .into()
        } else {
            "the recomputed keys did not match".into()
        },
    })
}

/// Runs both impersonation routes and the recording route for one tier and
/// break set. `server` must be the honest server built from `pki`.
pub fn run<R: CryptoRng>(
    pki: &TestPki,
    server: &ServerConfig,
    t: TierId,
    broken: FamilySet,
    rng: &mut R,
) -> Result<Report> {
    let rec = record(pki, server, t, rng)?;
    run_with(pki, &rec, broken, rng)
}

/// Like [`run`], attacking a session recorded earlier with [`record`].
pub fn run_with<R: CryptoRng>(
    pki: &TestPki,
    rec: &Recording,
    broken: FamilySet,
    rng: &mut R,
) -> Result<Report> {
    let t = rec.tier;
    let broken = broken.closure();
    let routes = vec![
        real_certificate_route(pki, t, broken, rng)?,
        forged_binding_route(pki, t, broken, rng)?,
    ];
    let impersonated = routes.iter().any(|a| a.succeeded);
    let recording = recording_route(pki, rec, broken)?;
    Ok(Report {
        tier: t,
        broken,
        routes,
        impersonated,
        recording,
        expected: tier(t).expected(broken),
    })
}
