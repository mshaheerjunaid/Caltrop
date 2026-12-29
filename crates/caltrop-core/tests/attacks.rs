//! Attacks on the real implementation. A broken family is emulated by
//! handing the attacker that family's secret keys, which is what a perfect
//! key-recovery break would give it.

use caltrop_core::alg::{self, KemAlg, SigAlg};
use caltrop_core::handshake::{AuthMode, Credential, ServerConfig, ServerCredentials};
use caltrop_core::messages::{CertificatePayload, ClientHello, Message};
use caltrop_core::mtc::LandmarkHead;
use caltrop_core::params::TierId;
use caltrop_core::pki::{Assertion, CertificateAuthority, Chain};
use caltrop_core::testing::{kem_entries, run_handshake, sig_entry, Side, TestPki};
use caltrop_core::Error;
use rand::rngs::StdRng;
use rand::SeedableRng;

const SERVER: &str = "caltrop.test";

fn pki(seed: u64) -> (TestPki, StdRng) {
    let mut rng = StdRng::seed_from_u64(seed);
    let p = TestPki::generate(SERVER, 64, &mut rng);
    (p, rng)
}

fn single(mode: AuthMode, cred: Credential, tier: TierId) -> ServerConfig {
    let mut creds = ServerCredentials::new();
    creds.insert(mode, cred).unwrap();
    ServerConfig::new(creds, vec![tier])
}

#[test]
fn any_flipped_byte_in_the_server_flight_is_caught() {
    for t in TierId::ALL {
        let (p, mut rng) = pki(10);
        let client = p.client_config(&[t], None);
        let (server, _, _) = p.into_server_config(&TierId::ALL);
        // Find the flight length once, then flip bytes spread across it.
        let clean = run_handshake(client.clone(), server.clone(), &mut rng, |_, _, _| {}).unwrap();
        let len = clean.flights[1].1.len();
        for k in 1..=24 {
            let offset = k * len / 25;
            let result = run_handshake(
                client.clone(),
                server.clone(),
                &mut rng,
                |side, n, bytes| {
                    if side == Side::Server && n == 1 {
                        bytes[offset] ^= 0x01;
                    }
                },
            );
            assert!(
                result.is_err(),
                "{t}: flipping byte {offset} of {len} went unnoticed"
            );
        }
    }
}

#[test]
fn stripping_the_strong_tiers_from_the_offer_is_caught_when_signatures_hold() {
    for strong in [TierId::T3, TierId::T4] {
        let (p, mut rng) = pki(11);
        let client = p.client_config(&[strong, TierId::T0], None);
        let (server, _, _) = p.into_server_config(&TierId::ALL);
        let result = run_handshake(client, server, &mut rng, |side, n, bytes| {
            if side == Side::Client && n == 0 {
                let msgs = Message::decode_flight(bytes).unwrap();
                let Message::ClientHello(ch) = &msgs[0].0 else {
                    panic!()
                };
                let downgraded = ClientHello {
                    offered: vec![TierId::T0],
                    ..ch.clone()
                };
                *bytes = Message::ClientHello(downgraded).encode();
            }
        });
        assert_eq!(
            result.unwrap_err(),
            Error::BadSignature("CertificateVerify"),
            "{strong}"
        );
    }
}

/// An attacker who has broken lattices holds every ML-DSA key, including the
/// intermediate CA's, so it can mint certificates for any name.
fn lattice_attacker_signed_server(p: &TestPki, rng: &mut StdRng) -> ServerConfig {
    let leaf_key = alg::sig_keygen(SigAlg::MlDsa87, rng);
    let leaf = p
        .intermediate
        .issue(Assertion {
            subject: SERVER.to_string(),
            keys: vec![sig_entry(&leaf_key)],
        })
        .unwrap();
    single(
        AuthMode::SignedChain,
        Credential {
            certificate: CertificatePayload::Chain(Chain {
                certificates: vec![leaf, p.intermediate_certificate.clone()],
            }),
            signing_key: Some(leaf_key),
            kem_keys: vec![],
        },
        TierId::T0,
    )
}

#[test]
fn lattice_break_impersonates_tier0_and_the_pin_stops_the_downgrade() {
    let (p, mut rng) = pki(12);
    let attacker = lattice_attacker_signed_server(&p, &mut rng);

    // Unpinned client that also offers Tier 0: the impersonation succeeds.
    let unpinned = p.client_config(&[TierId::T3, TierId::T0], None);
    let run = run_handshake(unpinned, attacker.clone(), &mut rng, |_, _, _| {})
        .expect("a lattice break lets the attacker pass as the server in Tier 0");
    assert_eq!(run.client.tier, TierId::T0);

    // A client pinned at Tier 3 never offers Tier 0, so the attacker has
    // nothing it can complete.
    let pinned = p.client_config(&[TierId::T3, TierId::T0], Some(TierId::T3));
    let err = run_handshake(pinned, attacker, &mut rng, |_, _, _| {}).unwrap_err();
    assert_eq!(err, Error::NoCommonTier);
}

#[test]
fn chain_binding_trap_lets_a_lattice_break_impersonate_tier2() {
    let (p, mut rng) = pki(13);
    // Fresh static keys of both families, bound to the victim's name by a
    // certificate the attacker signs with the stolen ML-DSA intermediate key.
    let keys = vec![
        alg::kem_keygen(KemAlg::MlKem1024, &mut rng),
        alg::kem_keygen(KemAlg::Hqc5, &mut rng),
    ];
    let leaf = p
        .intermediate
        .issue(Assertion {
            subject: SERVER.to_string(),
            keys: kem_entries(&keys),
        })
        .unwrap();
    let attacker = single(
        AuthMode::KemChain,
        Credential {
            certificate: CertificatePayload::Chain(Chain {
                certificates: vec![leaf, p.intermediate_certificate.clone()],
            }),
            signing_key: None,
            kem_keys: keys,
        },
        TierId::T2,
    );
    let client = p.client_config(&[TierId::T2], None);
    let run = run_handshake(client, attacker, &mut rng, |_, _, _| {})
        .expect("Tier 2's code-based static key does not help when the chain is lattice-only");
    assert_eq!(run.client.tier, TierId::T2);
}

/// Keeps the real certificate for `mode` but swaps every static KEM key the
/// attacker does not hold, and the signing key unless it is held. This is
/// the position of an attacker who broke exactly the families of `held`.
fn real_certificate_partial_keys(
    p: &TestPki,
    mode: AuthMode,
    tier: TierId,
    held_kems: &[KemAlg],
    holds_signing_key: bool,
    rng: &mut StdRng,
) -> ServerConfig {
    let real = p.credentials.get(mode).unwrap();
    let kem_keys = real
        .kem_keys
        .iter()
        .map(|k| {
            if held_kems.contains(&k.alg) {
                // Recovered: the same public key with its real secret.
                k.duplicate()
            } else {
                alg::kem_keygen(k.alg, rng)
            }
        })
        .collect();
    let signing_key = real.signing_key.as_ref().map(|k| {
        if holds_signing_key {
            k.duplicate().unwrap()
        } else {
            alg::sig_keygen(k.alg, rng)
        }
    });
    single(
        mode,
        Credential {
            certificate: real.certificate.clone(),
            signing_key,
            kem_keys,
        },
        tier,
    )
}

#[test]
fn tier3_holds_when_lattices_fall() {
    let (p, mut rng) = pki(14);
    let client = p.client_config(&[TierId::T3], None);
    let attacker = real_certificate_partial_keys(
        &p,
        AuthMode::KemMtc,
        TierId::T3,
        &[KemAlg::MlKem1024],
        false,
        &mut rng,
    );
    let err = run_handshake(client, attacker, &mut rng, |_, _, _| {}).unwrap_err();
    assert_eq!(err, Error::BadFinished);
}

#[test]
fn tier3_holds_when_codes_fall() {
    let (p, mut rng) = pki(15);
    let client = p.client_config(&[TierId::T3], None);
    let attacker = real_certificate_partial_keys(
        &p,
        AuthMode::KemMtc,
        TierId::T3,
        &[KemAlg::Hqc5],
        false,
        &mut rng,
    );
    let err = run_handshake(client, attacker, &mut rng, |_, _, _| {}).unwrap_err();
    assert_eq!(err, Error::BadFinished);
}

/// What Tier 4 is for, on the real code: lattices and codes both fall, the
/// attacker holds both static secrets, and the isogeny signature still
/// stops it.
#[test]
fn tier4_holds_when_lattices_and_codes_both_fall() {
    let (p, mut rng) = pki(19);
    let client = p.client_config(&[TierId::T4], None);
    let attacker = real_certificate_partial_keys(
        &p,
        AuthMode::DualProofMtc,
        TierId::T4,
        &[KemAlg::MlKem1024, KemAlg::Hqc5],
        false,
        &mut rng,
    );
    let err = run_handshake(client, attacker, &mut rng, |_, _, _| {}).unwrap_err();
    assert_eq!(err, Error::BadSignature("CertificateVerify"));
}

/// Isogenies fall and the attacker can sign, but the static KEM keys still
/// stop it at the Finished check.
#[test]
fn tier4_holds_when_isogenies_and_lattices_fall() {
    let (p, mut rng) = pki(20);
    let client = p.client_config(&[TierId::T4], None);
    let attacker = real_certificate_partial_keys(
        &p,
        AuthMode::DualProofMtc,
        TierId::T4,
        &[KemAlg::MlKem1024],
        true,
        &mut rng,
    );
    let err = run_handshake(client, attacker, &mut rng, |_, _, _| {}).unwrap_err();
    assert_eq!(err, Error::BadFinished);
}

/// The control: holding every proof secret does impersonate, so the two
/// tests above fail for the reason they claim and not by accident.
#[test]
fn tier4_falls_only_when_all_three_proof_families_fall() {
    let (p, mut rng) = pki(21);
    let client = p.client_config(&[TierId::T4], None);
    let attacker = real_certificate_partial_keys(
        &p,
        AuthMode::DualProofMtc,
        TierId::T4,
        &[KemAlg::MlKem1024, KemAlg::Hqc5],
        true,
        &mut rng,
    );
    let run = run_handshake(client, attacker, &mut rng, |_, _, _| {})
        .expect("with lattices, codes and isogenies all broken the attacker passes");
    assert_eq!(run.client.tier, TierId::T4);
}

/// A landmark over an attacker's own assertion, signed only by the families
/// whose keys the attacker holds.
fn forged_landmark(
    p: &TestPki,
    signers: &[SigAlg],
    tier: TierId,
    rng: &mut StdRng,
) -> (LandmarkHead, ServerConfig) {
    let keys = vec![
        alg::kem_keygen(KemAlg::MlKem1024, rng),
        alg::kem_keygen(KemAlg::Hqc5, rng),
    ];
    let mut entries = kem_entries(&keys);
    let leaf = if tier == TierId::T4 {
        let k = alg::sig_keygen(SigAlg::SqisignV, rng);
        entries.push(sig_entry(&k));
        Some(k)
    } else {
        None
    };
    let assertion = Assertion {
        subject: SERVER.to_string(),
        keys: entries,
    };
    let stolen = p.stolen_landmark_authority(signers).unwrap();
    let (head, certs) = stolen.issue_batch(99, &[assertion]).unwrap();
    let mode = if tier == TierId::T4 {
        AuthMode::DualProofMtc
    } else {
        AuthMode::KemMtc
    };
    let config = single(
        mode,
        Credential {
            certificate: CertificatePayload::Mtc(certs[0].clone()),
            signing_key: leaf,
            kem_keys: keys,
        },
        tier,
    );
    (head, config)
}

fn forged_landmark_outcome(seed: u64, signers: &[SigAlg], tier: TierId) -> Error {
    let (p, mut rng) = pki(seed);
    let (head, attacker) = forged_landmark(&p, signers, tier, &mut rng);
    // Worst case: the forged head reaches the client's store, because every
    // signature on it is valid under a stolen key.
    let mut trust = p.trust.clone();
    trust
        .install_landmark(head, &p.mtc_authority.public_keys())
        .expect("the stolen signatures verify");
    let mut client = p.client_config(&[tier], None);
    client.trust = std::sync::Arc::new(trust);
    run_handshake(client, attacker, &mut rng, |_, _, _| {}).unwrap_err()
}

#[test]
fn a_lattice_only_landmark_cannot_carry_tier3() {
    assert_eq!(
        forged_landmark_outcome(16, &[SigAlg::MlDsa87], TierId::T3),
        Error::LandmarkFamilies
    );
}

#[test]
fn a_hash_only_landmark_cannot_carry_tier3() {
    assert_eq!(
        forged_landmark_outcome(17, &[SigAlg::SlhDsaSha2_256s], TierId::T3),
        Error::LandmarkFamilies
    );
}

/// Four of the five landmark families broken at once is still not enough to
/// forge a Tier 4 binding; whichever family is left standing refuses it.
#[test]
fn any_four_of_five_landmark_families_cannot_carry_tier4() {
    let all = caltrop_core::testing::LANDMARK_SIGNERS;
    for (i, spared) in all.iter().enumerate() {
        let stolen: Vec<SigAlg> = all.iter().copied().filter(|a| a != spared).collect();
        assert_eq!(
            forged_landmark_outcome(30 + i as u64, &stolen, TierId::T4),
            Error::LandmarkFamilies,
            "sparing {spared:?}"
        );
    }
}

#[test]
fn a_landmark_with_a_forged_second_signature_is_refused() {
    let (p, mut rng) = pki(18);
    let (mut head, _) = forged_landmark(&p, &[SigAlg::MlDsa87], TierId::T3, &mut rng);
    head.signatures.push((
        SigAlg::SlhDsaSha2_256s,
        vec![0u8; SigAlg::SlhDsaSha2_256s.params().signature],
    ));
    let mut trust = p.trust.clone();
    let err = trust
        .install_landmark(head, &p.mtc_authority.public_keys())
        .unwrap_err();
    assert_eq!(err, Error::BadSignature("landmark head"));
}

/// An authority that signs two different heads under one id has equivocated;
/// the trust store refuses the second and says so.
#[test]
fn landmark_equivocation_is_detected() {
    let (p, mut rng) = pki(22);
    let stolen = p
        .stolen_landmark_authority(&caltrop_core::testing::LANDMARK_SIGNERS)
        .unwrap();
    let k = alg::kem_keygen(KemAlg::MlKem1024, &mut rng);
    let (other, _) = stolen
        .issue_batch(
            p.landmark.id,
            &[Assertion {
                subject: SERVER.to_string(),
                keys: kem_entries(&[k]),
            }],
        )
        .unwrap();
    let mut trust = p.trust.clone();
    assert_eq!(
        trust.install_landmark(other, &p.mtc_authority.public_keys()),
        Err(Error::LandmarkEquivocation(p.landmark.id))
    );
    // Re-installing the identical head is harmless.
    trust
        .install_landmark(p.landmark.clone(), &p.mtc_authority.public_keys())
        .unwrap();
}

/// A server's certificate must not work as an issuer, or the signing key of
/// one site could certify keys for every other.
#[test]
fn a_server_certificate_cannot_issue_another() {
    let (p, mut rng) = pki(24);
    let real = p.credentials.get(AuthMode::SignedChain).unwrap();
    let CertificatePayload::Chain(chain) = &real.certificate else {
        panic!("Tier 0 authenticates with a chain");
    };
    let site = CertificateAuthority {
        name: SERVER.to_string(),
        key: real.signing_key.as_ref().unwrap().duplicate().unwrap(),
    };
    let key = alg::sig_keygen(SigAlg::MlDsa87, &mut rng);
    let forged = site
        .issue(Assertion {
            subject: "victim.test".to_string(),
            keys: vec![sig_entry(&key)],
        })
        .unwrap();
    let mut certificates = vec![forged];
    certificates.extend(chain.certificates.iter().cloned());
    let attacker = single(
        AuthMode::SignedChain,
        Credential {
            certificate: CertificatePayload::Chain(Chain { certificates }),
            signing_key: Some(key),
            kem_keys: vec![],
        },
        TierId::T0,
    );
    let mut client = p.client_config(&[TierId::T0], None);
    client.server_name = "victim.test".to_string();
    let err = run_handshake(client, attacker, &mut rng, |_, _, _| {}).unwrap_err();
    assert_eq!(err, Error::BadCertificate("chain length"));
}

#[test]
fn efrodo_keys_cannot_be_certified() {
    let (p, mut rng) = pki(23);
    let k = alg::kem_keygen(KemAlg::EFrodo1344Shake, &mut rng);
    let cert = p
        .intermediate
        .issue(Assertion {
            subject: SERVER.to_string(),
            keys: kem_entries(&[k]),
        })
        .unwrap();
    let mut w = caltrop_core::codec::Writer::new();
    cert.encode(&mut w);
    let bytes = w.into_bytes();
    let mut r = caltrop_core::codec::Reader::new(&bytes, "test");
    assert_eq!(
        caltrop_core::pki::ChainCertificate::decode(&mut r),
        Err(Error::BadCertificate(
            "ephemeral-only KEM key in a certificate"
        ))
    );
}
