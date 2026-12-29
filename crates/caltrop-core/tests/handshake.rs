//! Every tier completes, both sides agree, and the bytes on the wire match the
//! parameter registry that the paper's tables come from.

use caltrop_core::handshake::{plan, AuthMode, Client, Event, Level, Server};
use caltrop_core::messages::{CertificatePayload, Message};
use caltrop_core::params::{tier, TierId};
use caltrop_core::testing::{flight_size, run_handshake, TestPki};
use rand::rngs::StdRng;
use rand::SeedableRng;

const SERVER: &str = "caltrop.test";

fn setup(seed: u64, batch: usize) -> (TestPki, StdRng) {
    let mut rng = StdRng::seed_from_u64(seed);
    let pki = TestPki::generate(SERVER, batch, &mut rng);
    (pki, rng)
}

#[test]
fn every_tier_completes_and_both_sides_agree() {
    let (pki, mut rng) = setup(1, 1024);
    let clients: Vec<_> = TierId::ALL
        .iter()
        .map(|t| pki.client_config(&[*t], None))
        .collect();
    let (server_cfg, _, _) = pki.into_server_config(&TierId::ALL);
    for (t, client_cfg) in TierId::ALL.iter().zip(clients) {
        let run = run_handshake(client_cfg, server_cfg.clone(), &mut rng, |_, _, _| {})
            .unwrap_or_else(|e| panic!("{t}: {e}"));
        assert_eq!(run.client.tier, *t);
        assert_eq!(run.server.tier, *t);
        assert_eq!(
            run.client.secrets, run.server.secrets,
            "{t}: secrets differ"
        );
        assert_eq!(
            run.client.transcript_hash, run.server.transcript_hash,
            "{t}"
        );
        let expected_flights = if plan(*t).auth.is_kem() { 4 } else { 3 };
        assert_eq!(run.flights.len(), expected_flights, "{t}: flight count");
    }
}

#[test]
fn wire_crypto_bytes_match_the_parameter_registry() {
    let (pki, mut rng) = setup(2, 1024);
    let clients: Vec<_> = TierId::ALL
        .iter()
        .map(|t| pki.client_config(&[*t], None))
        .collect();
    let (server_cfg, _, _) = pki.into_server_config(&TierId::ALL);

    println!(
        "\n| Tier | Client first (crypto/total) | Server first (crypto/total) | Client later (crypto/total) | Server last (total) |"
    );
    println!("|---|---|---|---|---|");
    for (t, client_cfg) in TierId::ALL.iter().zip(clients) {
        let run = run_handshake(client_cfg, server_cfg.clone(), &mut rng, |_, _, _| {}).unwrap();
        let sizes: Vec<_> = run
            .flights
            .iter()
            .map(|(_, b)| flight_size(b).unwrap())
            .collect();

        // Measured MTC proof bytes, so the registry is compared like for like.
        let server_msgs = Message::decode_flight(&run.flights[1].1).unwrap();
        let proof = server_msgs
            .iter()
            .find_map(|(m, _)| match m {
                Message::Certificate(CertificatePayload::Mtc(c)) => Some(c.proof_wire_bytes()),
                _ => None,
            })
            .unwrap_or(0);
        let raw = tier(*t).raw_flights_with_proof(proof);

        assert_eq!(
            sizes[0].crypto, raw.client_first,
            "{t}: client first flight"
        );
        assert_eq!(
            sizes[1].crypto, raw.server_first,
            "{t}: server first flight"
        );
        let later = if plan(*t).auth.is_kem() {
            sizes[2].crypto
        } else {
            0
        };
        assert_eq!(later, raw.client_later, "{t}: client later bytes");

        let last = sizes.last().unwrap().total;
        println!(
            "| {} | {}/{} | {}/{} | {}/{} | {} |",
            t.label(),
            sizes[0].crypto,
            sizes[0].total,
            sizes[1].crypto,
            sizes[1].total,
            sizes[2].crypto,
            sizes[2].total,
            if plan(*t).auth.is_kem() { last } else { 0 }
        );
    }
}

#[test]
fn server_follows_the_client_preference_order() {
    let (pki, mut rng) = setup(3, 16);
    let c1 = pki.client_config(&[TierId::T3, TierId::T2, TierId::T0], None);
    let c2 = pki.client_config(&[TierId::T0, TierId::T3], None);
    let (server_cfg, _, _) = pki.into_server_config(&TierId::ALL);
    let r1 = run_handshake(c1, server_cfg.clone(), &mut rng, |_, _, _| {}).unwrap();
    assert_eq!(r1.client.tier, TierId::T3);
    let r2 = run_handshake(c2, server_cfg, &mut rng, |_, _, _| {}).unwrap();
    assert_eq!(r2.client.tier, TierId::T0);
}

#[test]
fn server_falls_back_to_what_it_supports() {
    let (pki, mut rng) = setup(4, 16);
    let c = pki.client_config(&[TierId::T3, TierId::T1, TierId::T0], None);
    let (server_cfg, _, _) = pki.into_server_config(&[TierId::T1, TierId::T0]);
    let r = run_handshake(c, server_cfg, &mut rng, |_, _, _| {}).unwrap();
    assert_eq!(r.client.tier, TierId::T1);
}

#[test]
fn key_shares_cover_every_offered_tier() {
    let (pki, mut rng) = setup(5, 16);
    let c = pki.client_config(&[TierId::T0, TierId::T1], None);
    let (_, ch) = Client::new(c, &mut rng).unwrap();
    let msgs = Message::decode_flight(&ch).unwrap();
    let Message::ClientHello(hello) = &msgs[0].0 else {
        panic!("first message must be a ClientHello")
    };
    let names: Vec<&str> = hello.key_shares.iter().map(|(a, _)| a.name()).collect();
    // Tier 0 needs two shares and Tier 1 three; the shared two go once.
    assert_eq!(names, vec!["X448", "ML-KEM-1024", "HQC-5"]);
}

#[test]
fn pin_removes_weaker_tiers_from_the_offer() {
    let (pki, mut rng) = setup(6, 16);
    let c = pki.client_config(&[TierId::T3, TierId::T2, TierId::T0], Some(TierId::T3));
    let (client, _) = Client::new(c, &mut rng).unwrap();
    assert_eq!(client.offered(), &[TierId::T3]);
}

#[test]
fn kem_tier_client_keys_are_ready_before_the_server_finished() {
    for t in [TierId::T2, TierId::T3, TierId::T4] {
        let (pki, mut rng) = setup(7, 16);
        let c = pki.client_config(&[t], None);
        let (server_cfg, _, _) = pki.into_server_config(&TierId::ALL);
        let (mut client, ch) = Client::new(c, &mut rng).unwrap();
        let mut server = Server::new(server_cfg);
        let s1 = server.process(&ch, &mut rng).unwrap();
        let c2 = client.process(&s1.send(), &mut rng).unwrap();
        assert!(c2.session().is_none(), "{t}");
        assert!(client.has_application_keys() && !client.is_done(), "{t}");
        let early = c2
            .application_secrets()
            .cloned()
            .expect("KEM tiers expose both application secrets after one round trip");
        let s2 = server.process(&c2.send(), &mut rng).unwrap();
        let c3 = client.process(&s2.send(), &mut rng).unwrap();
        let session = c3.session().unwrap();
        assert_eq!(session.secrets, early, "{t}");
        assert_eq!(s2.session().unwrap().secrets, early, "{t}");
        assert!(client.is_done());
    }
    assert_eq!(plan(TierId::T3).auth, AuthMode::KemMtc);
    assert_eq!(plan(TierId::T4).auth, AuthMode::DualProofMtc);
}

fn levels(out: &caltrop_core::Output) -> Vec<String> {
    out.events
        .iter()
        .map(|e| match e {
            Event::Send(l, _) => format!("send {l:?}"),
            Event::HandshakeSecrets(_) => "handshake keys".into(),
            Event::ApplicationSecrets(_) => "application keys".into(),
            Event::Complete(_) => "complete".into(),
        })
        .collect()
}

/// The event order is the order a QUIC stack must act in, so it is pinned.
#[test]
fn events_come_in_the_order_quic_needs() {
    let (pki, mut rng) = setup(8, 16);
    let signed = pki.client_config(&[TierId::T0], None);
    let kem = pki.client_config(&[TierId::T4], None);
    let (server_cfg, _, _) = pki.into_server_config(&TierId::ALL);

    let (mut client, ch) = Client::new(signed, &mut rng).unwrap();
    let mut server = Server::new(server_cfg.clone());
    let s1 = server.process(&ch, &mut rng).unwrap();
    assert_eq!(
        levels(&s1),
        [
            "send Initial",
            "handshake keys",
            "send Handshake",
            "application keys"
        ]
    );
    let c2 = client.process(&s1.send(), &mut rng).unwrap();
    assert_eq!(
        levels(&c2),
        [
            "handshake keys",
            "send Handshake",
            "application keys",
            "complete"
        ]
    );

    let (mut client, ch) = Client::new(kem, &mut rng).unwrap();
    let mut server = Server::new(server_cfg);
    let s1 = server.process(&ch, &mut rng).unwrap();
    assert_eq!(
        levels(&s1),
        ["send Initial", "handshake keys", "send Handshake"]
    );
    let c2 = client.process(&s1.send(), &mut rng).unwrap();
    assert_eq!(
        levels(&c2),
        ["handshake keys", "send Handshake", "application keys"]
    );
    let s2 = server.process(&c2.send(), &mut rng).unwrap();
    assert_eq!(
        levels(&s2),
        ["application keys", "send Application", "complete"]
    );
    let c3 = client.process(&s2.send(), &mut rng).unwrap();
    assert_eq!(levels(&c3), ["complete"]);
    assert!(matches!(s1.events[0], Event::Send(Level::Initial, _)));
}

/// Feeding the server's flight in pieces, as packets bring it, gives the
/// same session as feeding it whole.
#[test]
fn streaming_one_message_at_a_time_matches_whole_flights() {
    for t in [TierId::T0m, TierId::T3, TierId::T4] {
        let (pki, mut rng) = setup(9, 16);
        let mut c = pki.client_config(&[t], None);
        c.transport_parameters = b"client parameters".to_vec();
        let (server_cfg, _, _) = pki.into_server_config(&TierId::ALL);
        let (mut client, ch) = Client::new(c, &mut rng).unwrap();
        let mut server =
            Server::with_transport_parameters(server_cfg, b"server parameters".to_vec());
        let s1 = server.process(&ch, &mut rng).unwrap();
        assert_eq!(
            server.peer_transport_parameters(),
            Some(&b"client parameters"[..])
        );

        let flight = s1.send();
        let mut buf: Vec<u8> = Vec::new();
        let mut client_out = Vec::new();
        for chunk in flight.chunks(700) {
            buf.extend_from_slice(chunk);
            while let Some(n) = Message::frame_len(&buf).unwrap() {
                let raw: Vec<u8> = buf.drain(..n).collect();
                let msg = Message::decode_one(&raw).unwrap();
                client_out.extend(client.process_message(msg, &raw, &mut rng).unwrap().events);
            }
        }
        assert!(buf.is_empty());
        assert_eq!(
            client.peer_transport_parameters(),
            Some(&b"server parameters"[..])
        );
        let reply: Vec<u8> = client_out
            .iter()
            .filter_map(|e| match e {
                Event::Send(_, b) => Some(b.clone()),
                _ => None,
            })
            .flatten()
            .collect();
        let s2 = server.process(&reply, &mut rng).unwrap();
        let server_session = s2.session().unwrap().clone();
        let client_session = if plan(t).auth.is_kem() {
            client
                .process(&s2.send(), &mut rng)
                .unwrap()
                .session()
                .unwrap()
                .clone()
        } else {
            client_out
                .iter()
                .find_map(|e| match e {
                    Event::Complete(s) => Some(s.clone()),
                    _ => None,
                })
                .unwrap()
        };
        assert_eq!(client_session.secrets, server_session.secrets, "{t}");
        assert_eq!(
            client_session.peer_transport_parameters,
            b"server parameters"
        );
        assert_eq!(
            server_session.peer_transport_parameters,
            b"client parameters"
        );
    }
}

#[test]
fn tier4_offers_plain_lwe_and_a_fresh_frodo_key_every_time() {
    let (pki, mut rng) = setup(10, 16);
    let share = |rng: &mut StdRng| {
        let (_, ch) = Client::new(pki.client_config(&[TierId::T4], None), rng).unwrap();
        let msgs = Message::decode_flight(&ch).unwrap();
        let Message::ClientHello(hello) = &msgs[0].0 else {
            panic!()
        };
        hello.key_shares.clone()
    };
    let a = share(&mut rng);
    let b = share(&mut rng);
    let names: Vec<&str> = a.iter().map(|(alg, _)| alg.name()).collect();
    assert_eq!(
        names,
        ["X448", "ML-KEM-1024", "HQC-5", "eFrodoKEM-1344-SHAKE"]
    );
    assert_ne!(a[3].1, b[3].1, "an eFrodoKEM key pair must never be reused");
}
