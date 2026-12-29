//! Batch-signed CertificateVerify through the real state machines. A shared
//! signature completes every tier that signs, handshakes gathered together
//! really do share one signature, and a proof that was touched, reshaped or
//! moved to another handshake is refused before the client goes further.

use caltrop_core::alg::SigKeyPair;
use caltrop_core::batch::{self, CvSigner, ServerSignature};
use caltrop_core::hash::Hash;
use caltrop_core::messages::{BatchCertificateVerify, Message};
use caltrop_core::params::TierId;
use caltrop_core::testing::{run_handshake, PairSigner, Run, Side, TestPki};
use caltrop_core::{ClientConfig, Error, Result, ServerConfig};
use rand::rngs::StdRng;
use rand::{CryptoRng, SeedableRng};
use std::sync::{Arc, Condvar, Mutex};

const SERVER: &str = "caltrop.test";
const SIGNED: [TierId; 4] = [TierId::T0, TierId::T0m, TierId::T1, TierId::T4];

/// Transcripts gathered so far, and once all have arrived, what each gets.
type Gathered = (Vec<(u64, Hash)>, Option<Vec<Result<ServerSignature>>>);

/// Waits until `want` handshakes have asked, then signs them all at once.
#[derive(Debug)]
struct Gather {
    want: usize,
    seen: Mutex<Gathered>,
    ready: Condvar,
}

impl CvSigner for Gather {
    fn sign(
        &self,
        key: &SigKeyPair,
        th: &Hash,
        rng: &mut dyn CryptoRng,
    ) -> Result<ServerSignature> {
        let mut g = self.seen.lock().unwrap();
        let me = g.0.len();
        g.0.push((me as u64, *th));
        if g.0.len() == self.want {
            let signed = batch::sign_batch(key, &g.0, rng);
            g.1 = Some(signed);
            self.ready.notify_all();
        }
        while g.1.is_none() {
            g = self.ready.wait(g).unwrap();
        }
        g.1.as_ref().unwrap()[me].clone()
    }
}

struct Setup {
    clients: Vec<(TierId, ClientConfig)>,
    server: ServerConfig,
    rng: StdRng,
}

fn setup(seed: u64) -> Setup {
    let mut rng = StdRng::seed_from_u64(seed);
    let pki = TestPki::generate(SERVER, 64, &mut rng);
    let clients = SIGNED
        .iter()
        .map(|t| (*t, pki.client_config(&[*t], None)))
        .collect();
    let (server, _, _) = pki.into_server_config(&SIGNED);
    Setup {
        clients,
        server,
        rng,
    }
}

fn batch_cvs(run: &Run) -> Vec<BatchCertificateVerify> {
    run.flights
        .iter()
        .filter(|(side, _)| *side == Side::Server)
        .flat_map(|(_, bytes)| Message::decode_flight(bytes).unwrap())
        .filter_map(|(m, _)| match m {
            Message::BatchCertificateVerify(b) => Some(b),
            _ => None,
        })
        .collect()
}

/// Rewrites the BatchCertificateVerify in a server flight, if it has one.
fn rewrite(bytes: &mut Vec<u8>, change: &dyn Fn(&mut BatchCertificateVerify)) {
    let Ok(msgs) = Message::decode_flight(bytes) else {
        return;
    };
    if !msgs
        .iter()
        .any(|(m, _)| matches!(m, Message::BatchCertificateVerify(_)))
    {
        return;
    }
    let mut out = Vec::new();
    for (m, raw) in msgs {
        match m {
            Message::BatchCertificateVerify(mut b) => {
                change(&mut b);
                out.extend(Message::BatchCertificateVerify(b).encode());
            }
            _ => out.extend(raw),
        }
    }
    *bytes = out;
}

#[test]
fn a_shared_signature_completes_every_signing_tier() {
    let mut s = setup(1);
    let server = s.server.clone().with_signer(Arc::new(PairSigner));
    for (t, client) in &s.clients {
        let run = run_handshake(client.clone(), server.clone(), &mut s.rng, |_, _, _| {})
            .unwrap_or_else(|e| panic!("{t}: {e}"));
        assert_eq!(run.client.tier, *t);
        assert_eq!(run.client, run.server, "{t}: both sides agree");
        let cvs = batch_cvs(&run);
        assert_eq!(cvs.len(), 1, "{t}: the server sent the batched form");
        assert_eq!(cvs[0].proof.size, 2);
    }
}

#[test]
fn handshakes_gathered_together_share_one_signature() {
    for (t, seed) in [(TierId::T4, 2u64), (TierId::T0, 3)] {
        let s = setup(seed);
        let want = 5;
        let gather = Arc::new(Gather {
            want,
            seen: Mutex::new((Vec::new(), None)),
            ready: Condvar::new(),
        });
        let server = s.server.clone().with_signer(gather);
        let client = s.clients.iter().find(|(c, _)| *c == t).unwrap().1.clone();
        let threads: Vec<_> = (0..want as u64)
            .map(|i| {
                let (client, server) = (client.clone(), server.clone());
                std::thread::spawn(move || {
                    let mut rng = StdRng::seed_from_u64(1000 * seed + i);
                    run_handshake(client, server, &mut rng, |_, _, _| {}).unwrap()
                })
            })
            .collect();
        let runs: Vec<Run> = threads.into_iter().map(|h| h.join().unwrap()).collect();
        let cvs: Vec<BatchCertificateVerify> = runs.iter().flat_map(batch_cvs).collect();
        assert_eq!(cvs.len(), want, "{t}: every handshake was batched");
        assert!(
            cvs.iter().all(|b| b.signature == cvs[0].signature),
            "{t}: one signature"
        );
        let mut places: Vec<u16> = cvs.iter().map(|b| b.proof.index).collect();
        places.sort_unstable();
        assert_eq!(places, vec![0, 1, 2, 3, 4], "{t}: each in its own place");
        assert!(
            cvs.iter().all(|b| b.proof.size == 8),
            "{t}: five leaves fill a tree of eight"
        );
        for run in &runs {
            assert_eq!(run.client, run.server);
        }
    }
}

#[test]
fn a_touched_proof_or_signature_is_refused() {
    let mut s = setup(4);
    let server = s.server.clone().with_signer(Arc::new(PairSigner));
    let (_, client) = s
        .clients
        .iter()
        .find(|(t, _)| *t == TierId::T4)
        .unwrap()
        .clone();
    type Change = Box<dyn Fn(&mut BatchCertificateVerify)>;
    let cases: Vec<(&str, Change, Error)> = vec![
        (
            "a path hash",
            Box::new(|b| b.proof.path[0][7] ^= 1),
            Error::BadSignature("CertificateVerify"),
        ),
        (
            "the leaf's random value",
            Box::new(|b| b.proof.nonce[0] ^= 1),
            Error::BadSignature("CertificateVerify"),
        ),
        (
            "the tree identifier",
            Box::new(|b| b.proof.id[31] ^= 1),
            Error::BadSignature("CertificateVerify"),
        ),
        (
            "the leaf's place",
            Box::new(|b| b.proof.index ^= 1),
            Error::BadSignature("CertificateVerify"),
        ),
        (
            "the signature",
            Box::new(|b| b.signature[3] ^= 1),
            Error::BadSignature("CertificateVerify"),
        ),
        (
            "the tree size",
            Box::new(|b| b.proof.size = 3),
            Error::Decode("batch shape"),
        ),
        (
            "the path length",
            Box::new(|b| b.proof.path.push([0u8; 64])),
            Error::Decode("batch shape"),
        ),
    ];
    for (what, change, want) in cases {
        let got = run_handshake(
            client.clone(),
            server.clone(),
            &mut s.rng,
            |side, _, bytes| {
                if side == Side::Server {
                    rewrite(bytes, &*change);
                }
            },
        )
        .unwrap_err();
        assert_eq!(got, want, "changing {what}");
    }
}

#[test]
fn a_proof_moved_from_another_handshake_is_refused() {
    let mut s = setup(5);
    let server = s.server.clone().with_signer(Arc::new(PairSigner));
    for t in [TierId::T4, TierId::T1] {
        let (_, client) = s.clients.iter().find(|(c, _)| *c == t).unwrap().clone();
        let first =
            run_handshake(client.clone(), server.clone(), &mut s.rng, |_, _, _| {}).unwrap();
        let theirs = batch_cvs(&first).remove(0);
        let got = run_handshake(client, server.clone(), &mut s.rng, |side, _, bytes| {
            if side == Side::Server {
                rewrite(bytes, &|b| *b = theirs.clone());
            }
        })
        .unwrap_err();
        assert_eq!(got, Error::BadSignature("CertificateVerify"), "{t}");
    }
}
