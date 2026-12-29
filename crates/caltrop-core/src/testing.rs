//! A throwaway PKI and in-memory drivers, used by the tests, the byte ledger,
//! the attack harness and Tiltyard.

use crate::alg::{self, KemAlg, SigAlg, SigKeyPair};
use crate::batch::{self, CvSigner, ServerSignature};
use crate::error::{Error, Result};
use crate::handshake::{
    AuthMode, Client, ClientConfig, Credential, Event, Level, Output, Server, ServerConfig,
    ServerCredentials, Session,
};
use crate::hash::{sha3_512, Hash};
use crate::messages::{CertificatePayload, Message};
use crate::mtc::{LandmarkHead, MtcAuthority};
use crate::pki::{Assertion, CertificateAuthority, Chain, KeyEntry, TrustStore};
use caltrop_params::TierId;
use rand::CryptoRng;
use std::sync::Arc;
use std::time::Instant;

/// A CertificateVerify signer that puts every handshake in a batch of two
/// beside a stand-in transcript, so single-threaded tests and the fuzzer
/// meet the batched form every time.
#[derive(Clone, Copy, Debug, Default)]
pub struct PairSigner;

impl CvSigner for PairSigner {
    fn sign(
        &self,
        key: &SigKeyPair,
        transcript_hash: &Hash,
        rng: &mut dyn CryptoRng,
    ) -> Result<ServerSignature> {
        let other = sha3_512(&[b"another handshake in the same batch"]);
        batch::sign_batch(key, &[(0, *transcript_hash), (1, other)], rng).remove(0)
    }
}

/// Landmark id used by the test PKI.
pub const TEST_LANDMARK_ID: u32 = 1;

/// The five co-signers of the test landmark, one per signature family.
pub const LANDMARK_SIGNERS: [SigAlg; 5] = [
    SigAlg::MlDsa87,
    SigAlg::SlhDsaSha2_256s,
    SigAlg::UovVPkc,
    SigAlg::Faest256s,
    SigAlg::SqisignV,
];

/// Every credential a test server needs, plus the authorities that issued
/// them so attack tests can play a party who has broken a family.
pub struct TestPki {
    pub server_name: String,
    pub trust: TrustStore,
    pub credentials: ServerCredentials,
    pub root: CertificateAuthority,
    pub intermediate: CertificateAuthority,
    pub intermediate_certificate: crate::pki::ChainCertificate,
    pub mtc_authority: MtcAuthority,
    pub landmark: LandmarkHead,
    pub batch_size: usize,
}

pub fn kem_entries(keys: &[alg::KemKeyPair]) -> Vec<KeyEntry> {
    keys.iter()
        .map(|k| KeyEntry::Kem {
            alg: k.alg,
            public: k.public.clone(),
        })
        .collect()
}

pub fn sig_entry(key: &SigKeyPair) -> KeyEntry {
    KeyEntry::Sig {
        alg: key.alg,
        public: key.public.clone(),
    }
}

fn static_pair<R: CryptoRng>(rng: &mut R) -> Vec<alg::KemKeyPair> {
    vec![
        alg::kem_keygen(KemAlg::MlKem1024, rng),
        alg::kem_keygen(KemAlg::Hqc5, rng),
    ]
}

impl TestPki {
    /// `batch_size` is how many assertions share the landmark, which sets
    /// the inclusion proof depth (ceil(log2(batch_size)) hashes).
    pub fn generate<R: CryptoRng>(server_name: &str, batch_size: usize, rng: &mut R) -> TestPki {
        TestPki::try_generate(server_name, batch_size, rng).expect("test PKI generation")
    }

    pub fn try_generate<R: CryptoRng>(
        server_name: &str,
        batch_size: usize,
        rng: &mut R,
    ) -> Result<TestPki> {
        let batch_size = batch_size.max(3);
        let root = CertificateAuthority::new("Caltrop Test Root", SigAlg::MlDsa87, rng);
        let intermediate =
            CertificateAuthority::new("Caltrop Test Intermediate", SigAlg::MlDsa87, rng);
        let intermediate_certificate = root.issue(intermediate.self_assertion())?;
        let mut credentials = ServerCredentials::new();

        // Tiers 0 and 1: a signing leaf under the intermediate.
        let leaf_key = alg::sig_keygen(SigAlg::MlDsa87, rng);
        let signed_leaf = intermediate.issue(Assertion {
            subject: server_name.to_string(),
            keys: vec![sig_entry(&leaf_key)],
        })?;
        credentials.insert(
            AuthMode::SignedChain,
            Credential {
                certificate: CertificatePayload::Chain(Chain {
                    certificates: vec![signed_leaf, intermediate_certificate.clone()],
                }),
                signing_key: Some(leaf_key),
                kem_keys: vec![],
            },
        )?;

        // Tier 2: static KEM keys under the same ML-DSA chain.
        let chain_kems = static_pair(rng);
        let kem_leaf = intermediate.issue(Assertion {
            subject: server_name.to_string(),
            keys: kem_entries(&chain_kems),
        })?;
        credentials.insert(
            AuthMode::KemChain,
            Credential {
                certificate: CertificatePayload::Chain(Chain {
                    certificates: vec![kem_leaf, intermediate_certificate.clone()],
                }),
                signing_key: None,
                kem_keys: chain_kems,
            },
        )?;

        // Tiers 0m, 3 and 4: one landmark batch co-signed by five families.
        let mtc_authority = MtcAuthority::new("Caltrop Test Landmarks", &LANDMARK_SIGNERS, rng);
        let mtc_leaf_key = alg::sig_keygen(SigAlg::MlDsa87, rng);
        let mtc_kems = static_pair(rng);
        let dual_kems = static_pair(rng);
        let dual_key = alg::sig_keygen(SigAlg::SqisignV, rng);
        let mut dual_keys = kem_entries(&dual_kems);
        dual_keys.push(sig_entry(&dual_key));
        let mut batch = vec![
            Assertion {
                subject: server_name.to_string(),
                keys: vec![sig_entry(&mtc_leaf_key)],
            },
            Assertion {
                subject: server_name.to_string(),
                keys: kem_entries(&mtc_kems),
            },
            Assertion {
                subject: server_name.to_string(),
                keys: dual_keys,
            },
        ];
        for i in 0..batch_size - 3 {
            batch.push(Assertion {
                subject: format!("site-{i}.example"),
                keys: vec![],
            });
        }
        let (landmark, certs) = mtc_authority.issue_batch(TEST_LANDMARK_ID, &batch)?;
        credentials.insert(
            AuthMode::SignedMtc,
            Credential {
                certificate: CertificatePayload::Mtc(certs[0].clone()),
                signing_key: Some(mtc_leaf_key),
                kem_keys: vec![],
            },
        )?;
        credentials.insert(
            AuthMode::KemMtc,
            Credential {
                certificate: CertificatePayload::Mtc(certs[1].clone()),
                signing_key: None,
                kem_keys: mtc_kems,
            },
        )?;
        credentials.insert(
            AuthMode::DualProofMtc,
            Credential {
                certificate: CertificatePayload::Mtc(certs[2].clone()),
                signing_key: Some(dual_key),
                kem_keys: dual_kems,
            },
        )?;

        let mut trust = TrustStore::new();
        trust.add_root(&root.name, root.key.alg, root.key.public.clone());
        trust.install_landmark(landmark.clone(), &mtc_authority.public_keys())?;

        Ok(TestPki {
            server_name: server_name.to_string(),
            trust,
            credentials,
            root,
            intermediate,
            intermediate_certificate,
            mtc_authority,
            landmark,
            batch_size,
        })
    }

    pub fn client_config(&self, offered: &[TierId], pin: Option<TierId>) -> ClientConfig {
        ClientConfig {
            server_name: self.server_name.clone(),
            offered: offered.to_vec(),
            trust: Arc::new(self.trust.clone()),
            pin,
            transport_parameters: Vec::new(),
        }
    }

    /// The landmark authority as an attacker who has broken the families of
    /// `stolen` would hold it: only those signers' keys.
    pub fn stolen_landmark_authority(&self, stolen: &[SigAlg]) -> Result<MtcAuthority> {
        let mut signers = Vec::new();
        for s in &self.mtc_authority.signers {
            if stolen.contains(&s.alg) {
                signers.push(SigKeyPair {
                    alg: s.alg,
                    public: s.public.clone(),
                    secret: s.secret.duplicate()?,
                });
            }
        }
        Ok(MtcAuthority {
            name: self.mtc_authority.name.clone(),
            signers,
        })
    }

    /// Moves the credentials into a server configuration.
    pub fn into_server_config(self, supported: &[TierId]) -> (ServerConfig, TrustStore, String) {
        (
            ServerConfig::new(self.credentials, supported.to_vec()),
            self.trust,
            self.server_name,
        )
    }
}

/// Which side sent a flight.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Side {
    Client,
    Server,
}

/// A finished in-memory handshake and every flight that crossed the wire.
#[derive(Clone, Debug)]
pub struct Run {
    pub client: Session,
    pub server: Session,
    pub flights: Vec<(Side, Vec<u8>)>,
}

/// Runs a handshake between `client_cfg` and `server_cfg` in memory. The
/// optional `tamper` hook sees every flight before delivery and may rewrite
/// it, which is how the attack tests play a man in the middle.
pub fn run_handshake<R: CryptoRng>(
    client_cfg: ClientConfig,
    server_cfg: ServerConfig,
    rng: &mut R,
    mut tamper: impl FnMut(Side, usize, &mut Vec<u8>),
) -> Result<Run> {
    let mut flights = Vec::new();
    let mut deliver = |side: Side, mut bytes: Vec<u8>, flights: &mut Vec<(Side, Vec<u8>)>| {
        let n = flights.len();
        tamper(side, n, &mut bytes);
        flights.push((side, bytes.clone()));
        bytes
    };

    let (mut client, ch) = Client::new(client_cfg, rng)?;
    let mut server = Server::new(server_cfg);
    let ch = deliver(Side::Client, ch, &mut flights);
    let s1 = server.process(&ch, rng)?;
    let s1_bytes = deliver(Side::Server, s1.send(), &mut flights);
    let c2 = client.process(&s1_bytes, rng)?;
    let c2_bytes = deliver(Side::Client, c2.send(), &mut flights);
    let s2 = server.process(&c2_bytes, rng)?;
    let server_session = s2
        .session()
        .cloned()
        .ok_or(Error::WrongState("server did not finish"))?;
    let client_session = match c2.session() {
        Some(cs) => cs.clone(),
        None => {
            let s2_bytes = deliver(Side::Server, s2.send(), &mut flights);
            let c3 = client.process(&s2_bytes, rng)?;
            c3.session()
                .cloned()
                .ok_or(Error::WrongState("client did not finish"))?
        }
    };
    Ok(Run {
        client: client_session,
        server: server_session,
        flights,
    })
}

/// One message as it crossed the wire, for the byte ledger and Tiltyard.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WireMessage {
    pub name: &'static str,
    pub level: Level,
    pub total: usize,
    pub crypto: usize,
}

/// One processing step of a traced handshake.
#[derive(Clone, Debug)]
pub struct TraceStep {
    /// The side that produced `sent` (and consumed the previous step's).
    pub side: Side,
    pub sent: Vec<WireMessage>,
    /// Wall-clock time this side spent computing the step.
    pub micros: u128,
    /// Key events in this step, in order, as short labels.
    pub keys: Vec<&'static str>,
}

/// A traced handshake: every step with its timing and the final sessions.
#[derive(Clone, Debug)]
pub struct Trace {
    pub tier: TierId,
    pub steps: Vec<TraceStep>,
    pub client: Session,
    pub server: Session,
}

fn wire_messages(out: &Output) -> Result<Vec<WireMessage>> {
    let mut v = Vec::new();
    for e in &out.events {
        if let Event::Send(level, bytes) = e {
            for (m, raw) in Message::decode_flight(bytes)? {
                v.push(WireMessage {
                    name: m.name(),
                    level: *level,
                    total: raw.len(),
                    crypto: crypto_bytes(&m),
                });
            }
        }
    }
    Ok(v)
}

fn key_labels(out: &Output) -> Vec<&'static str> {
    out.events
        .iter()
        .filter_map(|e| match e {
            Event::HandshakeSecrets(_) => Some("handshake keys"),
            Event::ApplicationSecrets(_) => Some("application keys"),
            Event::Complete(_) => Some("complete"),
            Event::Send(..) => None,
        })
        .collect()
}

/// Runs a handshake and records what each side sent and how long it took.
pub fn trace_handshake<R: CryptoRng>(
    client_cfg: ClientConfig,
    server_cfg: ServerConfig,
    rng: &mut R,
) -> Result<Trace> {
    let mut steps = Vec::new();
    let t = Instant::now();
    let (mut client, ch) = Client::new(client_cfg, rng)?;
    let ch_msgs = Message::decode_flight(&ch)?;
    steps.push(TraceStep {
        side: Side::Client,
        sent: ch_msgs
            .iter()
            .map(|(m, raw)| WireMessage {
                name: m.name(),
                level: Level::Initial,
                total: raw.len(),
                crypto: crypto_bytes(m),
            })
            .collect(),
        micros: t.elapsed().as_micros(),
        keys: vec![],
    });
    let mut server = Server::new(server_cfg);

    let t = Instant::now();
    let s1 = server.process(&ch, rng)?;
    steps.push(TraceStep {
        side: Side::Server,
        sent: wire_messages(&s1)?,
        micros: t.elapsed().as_micros(),
        keys: key_labels(&s1),
    });

    let t = Instant::now();
    let c2 = client.process(&s1.send(), rng)?;
    steps.push(TraceStep {
        side: Side::Client,
        sent: wire_messages(&c2)?,
        micros: t.elapsed().as_micros(),
        keys: key_labels(&c2),
    });

    let t = Instant::now();
    let s2 = server.process(&c2.send(), rng)?;
    steps.push(TraceStep {
        side: Side::Server,
        sent: wire_messages(&s2)?,
        micros: t.elapsed().as_micros(),
        keys: key_labels(&s2),
    });
    let server_session = s2
        .session()
        .cloned()
        .ok_or(Error::WrongState("server did not finish"))?;

    let client_session = match c2.session() {
        Some(s) => s.clone(),
        None => {
            let t = Instant::now();
            let c3 = client.process(&s2.send(), rng)?;
            steps.push(TraceStep {
                side: Side::Client,
                sent: vec![],
                micros: t.elapsed().as_micros(),
                keys: key_labels(&c3),
            });
            c3.session()
                .cloned()
                .ok_or(Error::WrongState("client did not finish"))?
        }
    };
    Ok(Trace {
        tier: client_session.tier,
        steps,
        client: client_session,
        server: server_session,
    })
}

/// Cryptographic bytes in one message: keys, ciphertexts, signatures and
/// inclusion proofs. Finished MACs, extensions and framing are not counted,
/// matching the raw byte table of `caltrop-budget`.
pub fn crypto_bytes(msg: &Message) -> usize {
    match msg {
        Message::ClientHello(ch) => ch.key_shares.iter().map(|(_, b)| b.len()).sum(),
        Message::ServerHello(sh) => sh.ciphertexts.iter().map(|(_, b)| b.len()).sum(),
        Message::EncryptedExtensions(_) | Message::Finished(_) => 0,
        Message::Certificate(CertificatePayload::Chain(c)) => c
            .certificates
            .iter()
            .map(|cert| cert.assertion.key_bytes() + cert.signature.len())
            .sum(),
        Message::Certificate(CertificatePayload::Mtc(m)) => {
            m.assertion.key_bytes() + m.proof_wire_bytes()
        }
        Message::CertificateVerify(cv) => cv.signature.len(),
        // A batch member also carries its proof, which that table (written
        // for a quiet server) does not include.
        Message::BatchCertificateVerify(b) => b.signature.len() + b.proof.wire_len(),
        Message::KemEncapsulation(k) => k.ciphertexts.iter().map(|(_, b)| b.len()).sum(),
    }
}

/// Total and cryptographic bytes of a flight.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FlightSize {
    pub total: usize,
    pub crypto: usize,
}

pub fn flight_size(bytes: &[u8]) -> Result<FlightSize> {
    let msgs = Message::decode_flight(bytes)?;
    Ok(FlightSize {
        total: bytes.len(),
        crypto: msgs.iter().map(|(m, _)| crypto_bytes(m)).sum(),
    })
}
