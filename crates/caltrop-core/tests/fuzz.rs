//! Mutation fuzzing on the stable toolchain.
//!
//! cargo-fuzz needs nightly, so this harness does without its coverage
//! guidance and uses seeded mutations of real handshake flights: bit flips,
//! byte rewrites, insertions, deletions, truncations, duplicated slices,
//! corrupted length fields and splices between tiers. No input may make
//! either side panic, and no mutated flight may bring a handshake to
//! completion. The seeds are fixed, so any failure reproduces exactly.

use caltrop_core::handshake::{Client, Server};
use caltrop_core::messages::Message;
use caltrop_core::params::TierId;
use caltrop_core::testing::{run_handshake, PairSigner, TestPki};
use rand::rngs::StdRng;
use rand::{RngExt, SeedableRng};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::Arc;

const SERVER: &str = "caltrop.test";

fn mutate(rng: &mut StdRng, input: &[u8], donor: &[u8]) -> Vec<u8> {
    let mut v = input.to_vec();
    let rounds = rng.random_range(1..=3);
    for _ in 0..rounds {
        if v.is_empty() {
            v.push(rng.random());
            continue;
        }
        let i = rng.random_range(0..v.len());
        match rng.random_range(0..8) {
            0 => v[i] ^= 1 << rng.random_range(0..8),
            1 => v[i] = rng.random(),
            2 => v.insert(i, rng.random()),
            3 => {
                v.remove(i);
            }
            4 => v.truncate(i),
            5 => {
                let end = (i + rng.random_range(1..64)).min(v.len());
                let slice = v[i..end].to_vec();
                let at = rng.random_range(0..=v.len());
                v.splice(at..at, slice);
            }
            6 => {
                // Corrupt a length field: the three bytes after a type byte
                // at a message boundary, set to something near the edges.
                let lens = [0u32, 1, 0xFFFF, 0x0001_0000, 0xFF_FFFF];
                let n = lens[rng.random_range(0..lens.len())];
                if v.len() >= 4 {
                    v[1] = (n >> 16) as u8;
                    v[2] = (n >> 8) as u8;
                    v[3] = n as u8;
                }
            }
            _ => {
                if !donor.is_empty() {
                    let a = rng.random_range(0..donor.len());
                    let b = (a + rng.random_range(1..256)).min(donor.len());
                    let end = (i + (b - a)).min(v.len());
                    v.splice(i..end, donor[a..b].iter().copied());
                }
            }
        }
    }
    v
}

fn corpus() -> Vec<Vec<u8>> {
    let mut rng = StdRng::seed_from_u64(100);
    let pki = TestPki::generate(SERVER, 16, &mut rng);
    let clients: Vec<_> = TierId::ALL
        .iter()
        .map(|t| pki.client_config(&[*t], None))
        .collect();
    let (server, _, _) = pki.into_server_config(&TierId::ALL);
    let batched = server.clone().with_signer(Arc::new(PairSigner));
    let mut flights = Vec::new();
    for (c, t) in clients.into_iter().zip(TierId::ALL) {
        let run = run_handshake(c.clone(), server.clone(), &mut rng, |_, _, _| {}).unwrap();
        flights.extend(run.flights.into_iter().map(|(_, b)| b));
        // The signed tiers again with a batched CertificateVerify, so the
        // mutations reach that decoder too.
        if caltrop_core::plan(t).auth.signs() {
            let run = run_handshake(c, batched.clone(), &mut rng, |_, _, _| {}).unwrap();
            flights.extend(run.flights.into_iter().map(|(_, b)| b));
        }
    }
    flights
}

#[test]
fn the_decoder_never_panics_on_mutated_or_random_input() {
    let flights = corpus();
    let mut rng = StdRng::seed_from_u64(101);
    let mut rejected = 0usize;
    for i in 0..40_000 {
        let base = &flights[i % flights.len()];
        let donor = &flights[(i * 7 + 3) % flights.len()];
        let input = if i % 10 == 0 {
            let n = rng.random_range(0..512);
            (0..n).map(|_| rng.random()).collect()
        } else {
            mutate(&mut rng, base, donor)
        };
        let result = catch_unwind(AssertUnwindSafe(|| Message::decode_flight(&input)));
        let parsed = result.unwrap_or_else(|_| panic!("decoder panicked on input {i}"));
        if parsed.is_err() {
            rejected += 1;
        }
    }
    // Most mutations break framing; the rest are left for the state
    // machines and the MACs to catch, which the next tests check.
    assert!(rejected > 20_000, "only {rejected} rejected");
}

/// A mutated server flight never completes a handshake: either the client
/// rejects it, or (in KEM tiers, where the first server flight carries no
/// MAC) the server rejects the client's answer built on it.
#[test]
fn mutated_server_flights_never_complete_a_handshake() {
    let mut rng = StdRng::seed_from_u64(102);
    let pki = TestPki::generate(SERVER, 16, &mut rng);
    let configs: Vec<_> = TierId::ALL
        .iter()
        .map(|t| (*t, pki.client_config(&[*t], None)))
        .collect();
    let (server_cfg, _, _) = pki.into_server_config(&TierId::ALL);
    let donor = corpus().concat();
    for (t, client_cfg) in configs {
        let rounds = if t == TierId::T4 { 60 } else { 150 };
        for _ in 0..rounds {
            let (mut client, ch) = Client::new(client_cfg.clone(), &mut rng).unwrap();
            let mut server = Server::new(server_cfg.clone());
            let flight = server.process(&ch, &mut rng).unwrap().send();
            let bad = mutate(&mut rng, &flight, &donor);
            if bad == flight {
                continue;
            }
            let outcome = catch_unwind(AssertUnwindSafe(|| {
                match client.process(&bad, &mut rng) {
                    Err(_) => false,
                    Ok(out) => {
                        if out.session().is_some() {
                            return true;
                        }
                        // The client answered a KEM flight; the server must
                        // refuse what it built on the altered transcript.
                        match server.process(&out.send(), &mut rng) {
                            Err(_) => false,
                            Ok(s) => s.session().is_some(),
                        }
                    }
                }
            }));
            let completed = outcome.unwrap_or_else(|_| panic!("{t}: a state machine panicked"));
            assert!(
                !completed,
                "{t}: a mutated server flight completed a handshake"
            );
        }
    }
}

#[test]
fn mutated_client_flights_are_rejected_by_the_server() {
    let mut rng = StdRng::seed_from_u64(103);
    let pki = TestPki::generate(SERVER, 16, &mut rng);
    let configs: Vec<_> = TierId::ALL
        .iter()
        .map(|t| (*t, pki.client_config(&[*t], None)))
        .collect();
    let (server_cfg, _, _) = pki.into_server_config(&TierId::ALL);
    let donor = corpus().concat();
    for (t, client_cfg) in configs {
        let rounds = if t == TierId::T4 { 40 } else { 120 };
        for _ in 0..rounds {
            let (mut client, ch) = Client::new(client_cfg.clone(), &mut rng).unwrap();
            let mut server = Server::new(server_cfg.clone());
            let s1 = server.process(&ch, &mut rng).unwrap();
            let reply = client.process(&s1.send(), &mut rng).unwrap().send();
            let bad = mutate(&mut rng, &reply, &donor);
            if bad == reply {
                continue;
            }
            let outcome = catch_unwind(AssertUnwindSafe(|| server.process(&bad, &mut rng)));
            let result = outcome.unwrap_or_else(|_| panic!("{t}: the server panicked"));
            assert!(
                result.map(|o| o.session().is_none()).unwrap_or(true),
                "{t}: a mutated client flight completed the handshake"
            );
        }
    }
}

#[test]
fn mutated_client_hellos_never_panic_the_server() {
    let mut rng = StdRng::seed_from_u64(104);
    let pki = TestPki::generate(SERVER, 16, &mut rng);
    // One hello per tier and one offering every tier, so the mutations reach
    // every server path rather than only the most expensive one.
    let mut hellos: Vec<Vec<u8>> = TierId::ALL
        .iter()
        .map(|t| {
            Client::new(pki.client_config(&[*t], None), &mut rng)
                .unwrap()
                .1
        })
        .collect();
    hellos.push(
        Client::new(pki.client_config(&TierId::ALL, None), &mut rng)
            .unwrap()
            .1,
    );
    let (server_cfg, _, _) = pki.into_server_config(&TierId::ALL);
    for i in 0..420 {
        let base = &hellos[i % hellos.len()];
        let bad = mutate(&mut rng, base, base);
        let mut server = Server::new(server_cfg.clone());
        let outcome = catch_unwind(AssertUnwindSafe(|| server.process(&bad, &mut rng)));
        assert!(
            outcome.is_ok(),
            "the server panicked on a mutated ClientHello"
        );
    }
}

/// The same for batched server flights: a mutated BatchCertificateVerify,
/// or anything around it, never completes a handshake.
#[test]
fn mutated_batched_server_flights_never_complete_a_handshake() {
    let mut rng = StdRng::seed_from_u64(105);
    let pki = TestPki::generate(SERVER, 16, &mut rng);
    let signed = [TierId::T0, TierId::T0m, TierId::T1, TierId::T4];
    let configs: Vec<_> = signed
        .iter()
        .map(|t| (*t, pki.client_config(&[*t], None)))
        .collect();
    let (server_cfg, _, _) = pki.into_server_config(&signed);
    let server_cfg = server_cfg.with_signer(Arc::new(PairSigner));
    let donor = corpus().concat();
    for (t, client_cfg) in configs {
        let rounds = if t == TierId::T4 { 40 } else { 100 };
        for _ in 0..rounds {
            let (mut client, ch) = Client::new(client_cfg.clone(), &mut rng).unwrap();
            let mut server = Server::new(server_cfg.clone());
            let flight = server.process(&ch, &mut rng).unwrap().send();
            let bad = mutate(&mut rng, &flight, &donor);
            if bad == flight {
                continue;
            }
            let outcome = catch_unwind(AssertUnwindSafe(|| match client.process(&bad, &mut rng) {
                Err(_) => false,
                Ok(out) => {
                    if out.session().is_some() {
                        return true;
                    }
                    match server.process(&out.send(), &mut rng) {
                        Err(_) => false,
                        Ok(s) => s.session().is_some(),
                    }
                }
            }));
            let completed = outcome.unwrap_or_else(|_| panic!("{t}: a state machine panicked"));
            assert!(
                !completed,
                "{t}: a mutated batched flight completed a handshake"
            );
        }
    }
}
