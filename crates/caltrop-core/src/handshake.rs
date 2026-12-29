//! Client and server state machines for every Caltrop tier.
//!
//! Signed tiers (0, 0m, 1) follow the TLS 1.3 flow: the server's first
//! flight ends with CertificateVerify and Finished, and the client answers
//! with its Finished. KEM-authenticated tiers (2, 3) follow KEMTLS: the server
//! sends its static KEM keys, the client encapsulates to them and sends its
//! Finished together with its first application data, and the server's
//! Finished confirms the keys. Tier 4 runs both proofs: the server signs the
//! transcript with its isogeny key and then the KEMTLS exchange runs, and the
//! client needs both to succeed.
//!
//! A server may hand its CertificateVerify to a [`CvSigner`]. A batching
//! signer lets handshakes that reach it while it is busy share one
//! signature, sent as BatchCertificateVerify; a client accepts either form
//! wherever a CertificateVerify is due.
//!
//! Both machines are driven one message at a time, so a transport can feed
//! them as bytes arrive. Every step returns an ordered list of [`Event`]s:
//! bytes to send at a protection level, traffic secrets as they appear, and
//! the finished session. The order is exactly the order a QUIC stack has to
//! install keys and send data in.

use crate::alg::{self, KemAlg, KemKeyPair, SigAlg, SigKeyPair};
use crate::batch::{self, CvSigner, ServerSignature};
use crate::combiner::{combine, Component};
use crate::error::{Error, Result};
use crate::hash::{Hash, Transcript};
use crate::messages::{
    batch_certificate_verify_content, certificate_verify_content, check_server_name,
    BatchCertificateVerify, CertificatePayload, CertificateVerify, ClientHello,
    EncryptedExtensions, KemEncapsulation, Message, ServerHello,
};
use crate::pki::{Assertion, TrustStore};
use crate::schedule::{self, ApplicationSecrets, HandshakeSecrets, TrafficPair};
use caltrop_params::{self as params, FamilySet, KemParams, ServerAuth, SigParams, TierId};
use rand::CryptoRng;
use std::sync::Arc;
use zeroize::Zeroizing;

/// Combiner label for the ephemeral exchange.
pub const EPHEMERAL_LABEL: &[u8] = b"ephemeral";
/// Combiner label for the exchange against the server's static keys.
pub const STATIC_LABEL: &[u8] = b"static";

/// How a tier authenticates the server.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AuthMode {
    SignedChain,
    SignedMtc,
    KemChain,
    KemMtc,
    DualProofMtc,
}

impl AuthMode {
    pub const ALL: [AuthMode; 5] = [
        AuthMode::SignedChain,
        AuthMode::SignedMtc,
        AuthMode::KemChain,
        AuthMode::KemMtc,
        AuthMode::DualProofMtc,
    ];

    /// The server decapsulates under static keys.
    pub fn is_kem(self) -> bool {
        matches!(
            self,
            AuthMode::KemChain | AuthMode::KemMtc | AuthMode::DualProofMtc
        )
    }

    /// The server signs the transcript with a leaf key.
    pub fn signs(self) -> bool {
        matches!(
            self,
            AuthMode::SignedChain | AuthMode::SignedMtc | AuthMode::DualProofMtc
        )
    }

    pub fn uses_mtc(self) -> bool {
        matches!(
            self,
            AuthMode::SignedMtc | AuthMode::KemMtc | AuthMode::DualProofMtc
        )
    }
}

/// A tier resolved to concrete algorithms.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TierPlan {
    pub id: TierId,
    pub ephemeral: Vec<KemAlg>,
    pub auth: AuthMode,
    /// Leaf signing algorithm in the tiers that sign.
    pub leaf_sig: Option<SigAlg>,
    /// Static KEM algorithms in the KEM-authenticated tiers, in order.
    pub static_kems: Vec<KemAlg>,
    /// Signature algorithm on chain certificates, for chain tiers.
    pub chain_sig: Option<SigAlg>,
    /// Families that must have signed the landmark, for MTC tiers.
    pub landmark_families: FamilySet,
}

fn kem_from_params(p: &KemParams) -> KemAlg {
    KemAlg::ALL
        .into_iter()
        .find(|a| a.params() == p)
        .expect("every KEM in a tier has an implementation")
}

fn sig_from_params(p: &SigParams) -> SigAlg {
    SigAlg::ALL
        .into_iter()
        .find(|a| a.params() == p)
        .expect("every signature scheme in a tier has an implementation")
}

fn families_of(signers: &[SigParams]) -> FamilySet {
    FamilySet::from_families(&signers.iter().map(|s| s.family).collect::<Vec<_>>())
}

/// Resolves a tier from the parameter registry, so code and paper tables
/// can never disagree about what a tier contains.
pub fn plan(id: TierId) -> TierPlan {
    let t = params::tier(id);
    let ephemeral = t.ephemeral.iter().map(kem_from_params).collect();
    let static_kems = t.auth.static_kems().iter().map(kem_from_params).collect();
    let leaf_sig = t.auth.leaf().as_ref().map(sig_from_params);
    let (auth, chain_sig, landmark_families) = match t.auth {
        ServerAuth::SignedChain { ca, .. } => (
            AuthMode::SignedChain,
            Some(sig_from_params(&ca)),
            FamilySet::EMPTY,
        ),
        ServerAuth::KemChain { ca, .. } => (
            AuthMode::KemChain,
            Some(sig_from_params(&ca)),
            FamilySet::EMPTY,
        ),
        ServerAuth::SignedMtc {
            landmark_signers, ..
        } => (AuthMode::SignedMtc, None, families_of(landmark_signers)),
        ServerAuth::KemMtc {
            landmark_signers, ..
        } => (AuthMode::KemMtc, None, families_of(landmark_signers)),
        ServerAuth::DualProofMtc {
            landmark_signers, ..
        } => (AuthMode::DualProofMtc, None, families_of(landmark_signers)),
    };
    TierPlan {
        id,
        ephemeral,
        auth,
        leaf_sig,
        static_kems,
        chain_sig,
        landmark_families,
    }
}

/// A certificate with the keys behind it.
#[derive(Debug)]
pub struct Credential {
    pub certificate: CertificatePayload,
    /// The leaf signing key, in the tiers that sign.
    pub signing_key: Option<SigKeyPair>,
    /// The static KEM keys, in the tiers that decapsulate, in tier order.
    pub kem_keys: Vec<KemKeyPair>,
}

/// Everything a server can authenticate with, at most one credential per
/// authentication mode.
#[derive(Debug, Default)]
pub struct ServerCredentials {
    slots: Vec<(AuthMode, Credential)>,
}

impl ServerCredentials {
    pub fn new() -> ServerCredentials {
        ServerCredentials::default()
    }

    /// Installs a credential for `mode`, replacing any earlier one, after
    /// checking it holds exactly the kinds of key the mode needs.
    pub fn insert(&mut self, mode: AuthMode, credential: Credential) -> Result<()> {
        if mode.signs() != credential.signing_key.is_some() {
            return Err(Error::MissingCredential(
                "signing key does not match the mode",
            ));
        }
        if mode.is_kem() == credential.kem_keys.is_empty() {
            return Err(Error::MissingCredential(
                "static keys do not match the mode",
            ));
        }
        if credential.kem_keys.iter().any(|k| k.alg.ephemeral_only()) {
            return Err(Error::MissingCredential(
                "an ephemeral-only KEM cannot be static",
            ));
        }
        self.slots.retain(|(m, _)| *m != mode);
        self.slots.push((mode, credential));
        Ok(())
    }

    pub fn get(&self, mode: AuthMode) -> Option<&Credential> {
        self.slots.iter().find(|(m, _)| *m == mode).map(|(_, c)| c)
    }

    pub fn supports(&self, mode: AuthMode) -> bool {
        self.get(mode).is_some()
    }
}

#[derive(Clone, Debug)]
pub struct ClientConfig {
    pub server_name: String,
    /// Tiers to offer, most preferred first.
    pub offered: Vec<TierId>,
    pub trust: Arc<TrustStore>,
    /// Diversity pin for this server: tiers weaker than it are never offered
    /// or accepted.
    pub pin: Option<TierId>,
    /// Opaque transport parameters carried in the ClientHello.
    pub transport_parameters: Vec<u8>,
}

#[derive(Clone, Debug)]
pub struct ServerConfig {
    pub credentials: Arc<ServerCredentials>,
    /// Tiers this server will negotiate.
    pub supported: Vec<TierId>,
    /// Makes CertificateVerify signatures. Without one, every handshake
    /// signs alone.
    pub signer: Option<Arc<dyn CvSigner>>,
}

impl ServerConfig {
    pub fn new(credentials: ServerCredentials, supported: Vec<TierId>) -> ServerConfig {
        ServerConfig {
            credentials: Arc::new(credentials),
            supported,
            signer: None,
        }
    }

    /// The same server, signing through `signer`.
    pub fn with_signer(mut self, signer: Arc<dyn CvSigner>) -> ServerConfig {
        self.signer = Some(signer);
        self
    }
}

/// The result of a completed handshake.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Session {
    pub tier: TierId,
    pub server_name: String,
    pub secrets: ApplicationSecrets,
    pub transcript_hash: Hash,
    /// The transport parameters the peer sent.
    pub peer_transport_parameters: Vec<u8>,
}

/// The protection a handshake message travels under when Caltrop runs
/// inside QUIC. Outside QUIC the levels are informational.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    Initial,
    Handshake,
    Application,
}

/// One step of progress, in the order it must be acted on.
#[derive(Clone, Debug)]
pub enum Event {
    /// Handshake bytes to send at a protection level.
    Send(Level, Vec<u8>),
    /// Handshake traffic secrets are now available.
    HandshakeSecrets(TrafficPair),
    /// Application traffic secrets are now available in both directions.
    ApplicationSecrets(ApplicationSecrets),
    /// The handshake is complete from this side's point of view.
    Complete(Session),
}

/// What a `process` call produces.
#[derive(Clone, Debug, Default)]
pub struct Output {
    pub events: Vec<Event>,
}

impl Output {
    fn push(&mut self, e: Event) {
        self.events.push(e);
    }

    fn extend(&mut self, other: Output) {
        self.events.extend(other.events);
    }

    /// Every byte to send, concatenated across levels.
    pub fn send(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for e in &self.events {
            if let Event::Send(_, b) = e {
                out.extend_from_slice(b);
            }
        }
        out
    }

    pub fn session(&self) -> Option<&Session> {
        self.events.iter().find_map(|e| match e {
            Event::Complete(s) => Some(s),
            _ => None,
        })
    }

    pub fn application_secrets(&self) -> Option<&ApplicationSecrets> {
        self.events.iter().find_map(|e| match e {
            Event::ApplicationSecrets(s) => Some(s),
            _ => None,
        })
    }
}

/// One KEM component in flight: algorithm, ciphertext, shared secret and the
/// public key it was made against.
type Part<'a> = (KemAlg, Vec<u8>, Zeroizing<Vec<u8>>, &'a [u8]);

fn components<'a>(items: &'a [Part<'a>]) -> Vec<Component<'a>> {
    items
        .iter()
        .map(|(a, ct, ss, pk)| Component {
            alg: a.code(),
            shared_secret: ss,
            ciphertext: ct,
            public_key: pk,
        })
        .collect()
}

/// The ephemeral algorithms a ClientHello offering `offered` carries, in
/// code order, each once.
pub fn ephemeral_algs(offered: &[TierId]) -> Vec<KemAlg> {
    let mut algs: Vec<KemAlg> = Vec::new();
    for t in offered {
        for a in plan(*t).ephemeral {
            if !algs.contains(&a) {
                algs.push(a);
            }
        }
    }
    algs.sort_by_key(|a| a.code());
    algs
}

/// Checks that an assertion carries exactly the keys a tier needs and
/// returns the leaf signing key when the tier signs.
fn check_assertion_shape<'a>(
    plan: &TierPlan,
    assertion: &'a Assertion,
) -> Result<Option<(SigAlg, &'a [u8])>> {
    let kems: Vec<KemAlg> = assertion.kem_keys().iter().map(|(a, _)| *a).collect();
    if kems != plan.static_kems {
        return Err(Error::BadCertificate(
            "static KEM keys do not match the tier",
        ));
    }
    let signer = assertion.signing_key();
    let want_keys = plan.static_kems.len() + usize::from(plan.auth.signs());
    if assertion.keys.len() != want_keys {
        return Err(Error::BadCertificate(
            "leaf carries keys the tier does not use",
        ));
    }
    if plan.auth.signs() {
        let (alg, key) = signer.ok_or(Error::BadCertificate("leaf has no single signing key"))?;
        if Some(alg) != plan.leaf_sig {
            return Err(Error::BadCertificate(
                "leaf algorithm does not match the tier",
            ));
        }
        Ok(Some((alg, key)))
    } else {
        Ok(None)
    }
}

enum ClientState {
    WaitServerHello {
        ephemeral: Vec<KemKeyPair>,
    },
    WaitEncryptedExtensions {
        tier: TierId,
        hs: HandshakeSecrets,
    },
    WaitCertificate {
        tier: TierId,
        hs: HandshakeSecrets,
    },
    WaitCertificateVerify {
        tier: TierId,
        hs: HandshakeSecrets,
        assertion: Assertion,
    },
    WaitSignedFinished {
        tier: TierId,
        hs: HandshakeSecrets,
    },
    WaitKemFinished {
        tier: TierId,
        master: Zeroizing<Hash>,
        th_client_finished: Hash,
        secrets: ApplicationSecrets,
    },
    Done,
    Failed,
}

impl ClientState {
    fn expects(&self) -> &'static str {
        match self {
            ClientState::WaitServerHello { .. } => "ServerHello",
            ClientState::WaitEncryptedExtensions { .. } => "EncryptedExtensions",
            ClientState::WaitCertificate { .. } => "Certificate",
            ClientState::WaitCertificateVerify { .. } => "CertificateVerify",
            ClientState::WaitSignedFinished { .. } | ClientState::WaitKemFinished { .. } => {
                "Finished"
            }
            ClientState::Done | ClientState::Failed => "nothing",
        }
    }
}

pub struct Client {
    cfg: ClientConfig,
    offered: Vec<TierId>,
    transcript: Transcript,
    state: ClientState,
    selected: Option<TierId>,
    peer_transport_parameters: Option<Vec<u8>>,
}

impl Client {
    /// Builds the ClientHello. Returns the client and the bytes to send at
    /// the Initial level.
    pub fn new<R: CryptoRng>(cfg: ClientConfig, rng: &mut R) -> Result<(Client, Vec<u8>)> {
        check_server_name(&cfg.server_name)?;
        let floor = cfg.pin.map(|p| p.strength_rank()).unwrap_or(0);
        let mut offered: Vec<TierId> = Vec::new();
        for t in &cfg.offered {
            if t.strength_rank() >= floor && !offered.contains(t) {
                offered.push(*t);
            }
        }
        if offered.is_empty() {
            return Err(Error::NoCommonTier);
        }
        let ephemeral: Vec<KemKeyPair> = ephemeral_algs(&offered)
            .iter()
            .map(|a| alg::kem_keygen(*a, rng))
            .collect();
        Ok(Client::with_ephemeral(cfg, offered, ephemeral, rng))
    }

    /// Builds the ClientHello from key pairs the caller generated. Only the
    /// break drills use this, to keep copies of the ephemeral secrets the way
    /// an attacker who later breaks a family would recover them.
    #[doc(hidden)]
    pub fn new_with_ephemeral<R: CryptoRng>(
        cfg: ClientConfig,
        ephemeral: Vec<KemKeyPair>,
        rng: &mut R,
    ) -> Result<(Client, Vec<u8>)> {
        check_server_name(&cfg.server_name)?;
        let offered = cfg.offered.clone();
        let want = ephemeral_algs(&offered);
        let have: Vec<KemAlg> = ephemeral.iter().map(|k| k.alg).collect();
        if want != have {
            return Err(Error::MissingKeyShare(
                want.first().map(|a| a.code()).unwrap_or(0),
            ));
        }
        Ok(Client::with_ephemeral(cfg, offered, ephemeral, rng))
    }

    fn with_ephemeral<R: CryptoRng>(
        cfg: ClientConfig,
        offered: Vec<TierId>,
        ephemeral: Vec<KemKeyPair>,
        rng: &mut R,
    ) -> (Client, Vec<u8>) {
        let mut random = [0u8; 32];
        rng.fill_bytes(&mut random);
        let ch = Message::ClientHello(ClientHello {
            random,
            server_name: cfg.server_name.clone(),
            offered: offered.clone(),
            key_shares: ephemeral
                .iter()
                .map(|k| (k.alg, k.public.clone()))
                .collect(),
            transport_parameters: cfg.transport_parameters.clone(),
        });
        let bytes = ch.encode();
        let mut transcript = Transcript::new();
        transcript.add(&bytes);
        let client = Client {
            cfg,
            offered,
            transcript,
            state: ClientState::WaitServerHello { ephemeral },
            selected: None,
            peer_transport_parameters: None,
        };
        (client, bytes)
    }

    /// Feeds a whole flight from the server. On any error the client stays
    /// failed.
    pub fn process<R: CryptoRng>(&mut self, incoming: &[u8], rng: &mut R) -> Result<Output> {
        let msgs = match Message::decode_flight(incoming) {
            Ok(m) => m,
            Err(e) => {
                self.state = ClientState::Failed;
                return Err(e);
            }
        };
        let mut out = Output::default();
        for (msg, bytes) in msgs {
            out.extend(self.process_message(msg, &bytes, rng)?);
        }
        Ok(out)
    }

    /// Feeds one decoded message with its exact bytes. On any error the
    /// client stays failed.
    pub fn process_message<R: CryptoRng>(
        &mut self,
        msg: Message,
        bytes: &[u8],
        rng: &mut R,
    ) -> Result<Output> {
        let state = std::mem::replace(&mut self.state, ClientState::Failed);
        let expected = state.expects();
        match (state, msg) {
            (ClientState::WaitServerHello { ephemeral }, Message::ServerHello(sh)) => {
                self.on_server_hello(&sh, bytes, &ephemeral)
            }
            (
                ClientState::WaitEncryptedExtensions { tier, hs },
                Message::EncryptedExtensions(ee),
            ) => {
                self.transcript.add(bytes);
                self.peer_transport_parameters = Some(ee.transport_parameters);
                self.state = ClientState::WaitCertificate { tier, hs };
                Ok(Output::default())
            }
            (ClientState::WaitCertificate { tier, hs }, Message::Certificate(payload)) => {
                self.on_certificate(tier, hs, &payload, bytes, rng)
            }
            (
                ClientState::WaitCertificateVerify {
                    tier,
                    hs,
                    assertion,
                },
                Message::CertificateVerify(cv),
            ) => self.on_certificate_verify(tier, hs, &assertion, &cv, bytes, rng),
            (
                ClientState::WaitCertificateVerify {
                    tier,
                    hs,
                    assertion,
                },
                Message::BatchCertificateVerify(b),
            ) => self.on_batch_certificate_verify(tier, hs, &assertion, &b, bytes, rng),
            (ClientState::WaitSignedFinished { tier, hs }, Message::Finished(sf)) => {
                self.on_signed_finished(tier, &hs, &sf, bytes)
            }
            (
                ClientState::WaitKemFinished {
                    tier,
                    master,
                    th_client_finished,
                    secrets,
                },
                Message::Finished(sf),
            ) => self.on_kem_finished(tier, &master, &th_client_finished, secrets, &sf, bytes),
            (ClientState::Done, _) => Err(Error::WrongState("client already finished")),
            (ClientState::Failed, _) => Err(Error::WrongState("client failed earlier")),
            (_, m) => Err(Error::UnexpectedMessage {
                expected,
                got: m.msg_type(),
            }),
        }
    }

    fn verify_certificate<'p>(
        &self,
        plan: &TierPlan,
        payload: &'p CertificatePayload,
    ) -> Result<&'p Assertion> {
        let name = &self.cfg.server_name;
        match (plan.auth, payload) {
            (AuthMode::SignedChain | AuthMode::KemChain, CertificatePayload::Chain(chain)) => {
                // Assertions carry no issuing constraint, so in a longer
                // chain one server's signing key could certify another's name.
                if chain.certificates.len() != params::tier(plan.id).auth.certificate_count() {
                    return Err(Error::BadCertificate("chain length"));
                }
                for c in &chain.certificates {
                    if Some(c.sig_alg) != plan.chain_sig {
                        return Err(Error::BadCertificate("chain signature algorithm"));
                    }
                }
                self.cfg.trust.verify_chain(chain, name)
            }
            (
                AuthMode::SignedMtc | AuthMode::KemMtc | AuthMode::DualProofMtc,
                CertificatePayload::Mtc(m),
            ) => self.cfg.trust.verify_mtc(m, name, plan.landmark_families),
            _ => Err(Error::BadCertificate(
                "certificate form does not match the tier",
            )),
        }
    }

    fn on_server_hello(
        &mut self,
        sh: &ServerHello,
        bytes: &[u8],
        ephemeral: &[KemKeyPair],
    ) -> Result<Output> {
        let tier = sh.selected;
        if !self.offered.contains(&tier) {
            return Err(Error::TierNotOffered(tier.code()));
        }
        if let Some(pin) = self.cfg.pin {
            if tier.strength_rank() < pin.strength_rank() {
                return Err(Error::BelowPin {
                    pinned: pin.strength_rank(),
                    selected: tier.strength_rank(),
                });
            }
        }
        let plan = plan(tier);
        let got: Vec<KemAlg> = sh.ciphertexts.iter().map(|(a, _)| *a).collect();
        if got != plan.ephemeral {
            return Err(Error::Decode("ServerHello ciphertext list"));
        }
        let mut parts = Vec::with_capacity(sh.ciphertexts.len());
        for (alg, ct) in &sh.ciphertexts {
            let kp = ephemeral
                .iter()
                .find(|k| k.alg == *alg)
                .ok_or(Error::MissingKeyShare(alg.code()))?;
            let ss = alg::kem_decapsulate(&kp.secret, ct)?;
            parts.push((*alg, ct.clone(), ss, kp.public.as_slice()));
        }
        let eph_secret = Zeroizing::new(combine(EPHEMERAL_LABEL, &components(&parts)));
        self.transcript.add(bytes);
        let hs = schedule::handshake_stage(&eph_secret, &self.transcript.current());
        let traffic = hs.traffic();
        self.selected = Some(tier);
        self.state = ClientState::WaitEncryptedExtensions { tier, hs };
        let mut out = Output::default();
        out.push(Event::HandshakeSecrets(traffic));
        Ok(out)
    }

    fn on_certificate<R: CryptoRng>(
        &mut self,
        tier: TierId,
        hs: HandshakeSecrets,
        payload: &CertificatePayload,
        bytes: &[u8],
        rng: &mut R,
    ) -> Result<Output> {
        let plan = plan(tier);
        let assertion = self.verify_certificate(&plan, payload)?.clone();
        check_assertion_shape(&plan, &assertion)?;
        self.transcript.add(bytes);
        if plan.auth.signs() {
            self.state = ClientState::WaitCertificateVerify {
                tier,
                hs,
                assertion,
            };
            Ok(Output::default())
        } else {
            self.client_kem_flight(tier, &plan, &hs, &assertion, rng)
        }
    }

    fn on_certificate_verify<R: CryptoRng>(
        &mut self,
        tier: TierId,
        hs: HandshakeSecrets,
        assertion: &Assertion,
        cv: &CertificateVerify,
        bytes: &[u8],
        rng: &mut R,
    ) -> Result<Output> {
        let plan = plan(tier);
        let (leaf_alg, leaf_key) = check_assertion_shape(&plan, assertion)?
            .ok_or(Error::BadCertificate("leaf has no signing key"))?;
        if cv.alg != leaf_alg {
            return Err(Error::BadSignature("CertificateVerify algorithm"));
        }
        let content = certificate_verify_content(&self.transcript.current());
        alg::verify(
            leaf_alg,
            leaf_key,
            &content,
            &cv.signature,
            "CertificateVerify",
        )?;
        self.after_certificate_verify(tier, &plan, hs, assertion, bytes, rng)
    }

    /// A signature shared by a batch: the proof must lead from this
    /// handshake's own transcript to a root the leaf key signed.
    fn on_batch_certificate_verify<R: CryptoRng>(
        &mut self,
        tier: TierId,
        hs: HandshakeSecrets,
        assertion: &Assertion,
        b: &BatchCertificateVerify,
        bytes: &[u8],
        rng: &mut R,
    ) -> Result<Output> {
        let plan = plan(tier);
        let (leaf_alg, leaf_key) = check_assertion_shape(&plan, assertion)?
            .ok_or(Error::BadCertificate("leaf has no signing key"))?;
        if b.alg != leaf_alg {
            return Err(Error::BadSignature("CertificateVerify algorithm"));
        }
        let root = batch::root_of(&b.proof, &self.transcript.current())
            .ok_or(Error::BadSignature("batch proof"))?;
        let content = batch_certificate_verify_content(&b.proof.id, b.proof.size, &root);
        alg::verify(
            leaf_alg,
            leaf_key,
            &content,
            &b.signature,
            "CertificateVerify",
        )?;
        self.after_certificate_verify(tier, &plan, hs, assertion, bytes, rng)
    }

    fn after_certificate_verify<R: CryptoRng>(
        &mut self,
        tier: TierId,
        plan: &TierPlan,
        hs: HandshakeSecrets,
        assertion: &Assertion,
        bytes: &[u8],
        rng: &mut R,
    ) -> Result<Output> {
        self.transcript.add(bytes);
        if plan.auth.is_kem() {
            self.client_kem_flight(tier, plan, &hs, assertion, rng)
        } else {
            self.state = ClientState::WaitSignedFinished { tier, hs };
            Ok(Output::default())
        }
    }

    fn on_signed_finished(
        &mut self,
        tier: TierId,
        hs: &HandshakeSecrets,
        sf: &Hash,
        bytes: &[u8],
    ) -> Result<Output> {
        let sfk = schedule::finished_key(&hs.server_handshake_traffic, b"finished");
        schedule::verify_finished(&sfk, &self.transcript.current(), sf)?;
        self.transcript.add(bytes);
        let th_sf = self.transcript.current();
        let master = schedule::master_secret_signed(hs);
        let secrets = schedule::application_secrets(&master, &th_sf, &th_sf);
        let cfk = schedule::finished_key(&hs.client_handshake_traffic, b"finished");
        let cf = Message::Finished(schedule::finished_mac(&cfk, &th_sf)).encode();
        self.transcript.add(&cf);
        self.state = ClientState::Done;
        let mut out = Output::default();
        out.push(Event::Send(Level::Handshake, cf));
        out.push(Event::ApplicationSecrets(secrets.clone()));
        out.push(Event::Complete(self.session(
            tier,
            secrets,
            self.transcript.current(),
        )));
        Ok(out)
    }

    fn client_kem_flight<R: CryptoRng>(
        &mut self,
        tier: TierId,
        plan: &TierPlan,
        hs: &HandshakeSecrets,
        assertion: &Assertion,
        rng: &mut R,
    ) -> Result<Output> {
        let server_keys = assertion.kem_keys();
        let mut parts = Vec::with_capacity(server_keys.len());
        for (alg, public) in &server_keys {
            let (ct, ss) = alg::kem_encapsulate(*alg, public, rng)?;
            parts.push((*alg, ct, ss, *public));
        }
        debug_assert_eq!(
            parts.iter().map(|p| p.0).collect::<Vec<_>>(),
            plan.static_kems
        );
        let kex = Message::KemEncapsulation(KemEncapsulation {
            ciphertexts: parts.iter().map(|(a, ct, _, _)| (*a, ct.clone())).collect(),
        })
        .encode();
        self.transcript.add(&kex);
        let th_kem = self.transcript.current();
        let static_secret = Zeroizing::new(combine(STATIC_LABEL, &components(&parts)));
        let auth = schedule::authenticated_stage(hs, &static_secret, &th_kem);
        let cfk = schedule::finished_key(&auth.master_secret, b"c finished");
        let cf = Message::Finished(schedule::finished_mac(&cfk, &th_kem)).encode();
        self.transcript.add(&cf);
        let th_cf = self.transcript.current();
        let secrets = schedule::application_secrets(&auth.master_secret, &th_cf, &th_cf);
        self.state = ClientState::WaitKemFinished {
            tier,
            master: Zeroizing::new(auth.master_secret),
            th_client_finished: th_cf,
            secrets: secrets.clone(),
        };
        let mut send = kex;
        send.extend_from_slice(&cf);
        let mut out = Output::default();
        out.push(Event::Send(Level::Handshake, send));
        out.push(Event::ApplicationSecrets(secrets));
        Ok(out)
    }

    fn on_kem_finished(
        &mut self,
        tier: TierId,
        master: &Hash,
        th_cf: &Hash,
        secrets: ApplicationSecrets,
        sf: &Hash,
        bytes: &[u8],
    ) -> Result<Output> {
        let sfk = schedule::finished_key(master, b"s finished");
        schedule::verify_finished(&sfk, th_cf, sf)?;
        self.transcript.add(bytes);
        let th_sf = self.transcript.current();
        self.state = ClientState::Done;
        let mut out = Output::default();
        out.push(Event::Complete(self.session(tier, secrets, th_sf)));
        Ok(out)
    }

    fn session(&self, tier: TierId, secrets: ApplicationSecrets, transcript_hash: Hash) -> Session {
        Session {
            tier,
            server_name: self.cfg.server_name.clone(),
            secrets,
            transcript_hash,
            peer_transport_parameters: self.peer_transport_parameters.clone().unwrap_or_default(),
        }
    }

    /// Tiers actually offered after the pin was applied.
    pub fn offered(&self) -> &[TierId] {
        &self.offered
    }

    /// The tier the server selected, once its ServerHello has been checked.
    pub fn selected(&self) -> Option<TierId> {
        self.selected
    }

    /// The server's transport parameters, once EncryptedExtensions arrived.
    pub fn peer_transport_parameters(&self) -> Option<&[u8]> {
        self.peer_transport_parameters.as_deref()
    }

    /// True once the client holds application secrets in both directions.
    pub fn has_application_keys(&self) -> bool {
        matches!(
            self.state,
            ClientState::WaitKemFinished { .. } | ClientState::Done
        )
    }

    /// True once every check the tier asks for has passed, including the
    /// server's key confirmation in KEM tiers.
    pub fn is_done(&self) -> bool {
        matches!(self.state, ClientState::Done)
    }

    pub fn server_name(&self) -> &str {
        &self.cfg.server_name
    }

    /// The name of the message the client is waiting for.
    pub fn waiting_for(&self) -> &'static str {
        self.state.expects()
    }
}

enum ServerState {
    WaitClientHello,
    WaitClientFinished {
        tier: TierId,
        server_name: String,
        hs: HandshakeSecrets,
        th_server_finished: Hash,
        /// Boxed: with 64-byte secrets this variant would otherwise set the
        /// size of every state.
        secrets: Box<ApplicationSecrets>,
    },
    WaitKemEncapsulation {
        tier: TierId,
        server_name: String,
        hs: HandshakeSecrets,
    },
    WaitKemClientFinished {
        tier: TierId,
        server_name: String,
        master: Zeroizing<Hash>,
        th_kem: Hash,
    },
    Done,
    Failed,
}

impl ServerState {
    fn expects(&self) -> &'static str {
        match self {
            ServerState::WaitClientHello => "ClientHello",
            ServerState::WaitClientFinished { .. } | ServerState::WaitKemClientFinished { .. } => {
                "Finished"
            }
            ServerState::WaitKemEncapsulation { .. } => "KemEncapsulation",
            ServerState::Done | ServerState::Failed => "nothing",
        }
    }
}

pub struct Server {
    cfg: ServerConfig,
    transcript: Transcript,
    state: ServerState,
    transport_parameters: Vec<u8>,
    selected: Option<TierId>,
    requested_name: Option<String>,
    peer_transport_parameters: Option<Vec<u8>>,
}

impl Server {
    pub fn new(cfg: ServerConfig) -> Server {
        Server::with_transport_parameters(cfg, Vec::new())
    }

    /// A server that sends `transport_parameters` in EncryptedExtensions.
    pub fn with_transport_parameters(cfg: ServerConfig, transport_parameters: Vec<u8>) -> Server {
        Server {
            cfg,
            transcript: Transcript::new(),
            state: ServerState::WaitClientHello,
            transport_parameters,
            selected: None,
            requested_name: None,
            peer_transport_parameters: None,
        }
    }

    /// Feeds a whole flight from the client. On any error the server stays
    /// failed.
    pub fn process<R: CryptoRng>(&mut self, incoming: &[u8], rng: &mut R) -> Result<Output> {
        let msgs = match Message::decode_flight(incoming) {
            Ok(m) => m,
            Err(e) => {
                self.state = ServerState::Failed;
                return Err(e);
            }
        };
        let mut out = Output::default();
        for (msg, bytes) in msgs {
            out.extend(self.process_message(msg, &bytes, rng)?);
        }
        Ok(out)
    }

    /// Feeds one decoded message with its exact bytes. On any error the
    /// server stays failed.
    pub fn process_message<R: CryptoRng>(
        &mut self,
        msg: Message,
        bytes: &[u8],
        rng: &mut R,
    ) -> Result<Output> {
        let state = std::mem::replace(&mut self.state, ServerState::Failed);
        let expected = state.expects();
        match (state, msg) {
            (ServerState::WaitClientHello, Message::ClientHello(ch)) => {
                self.on_client_hello(&ch, bytes, rng)
            }
            (
                ServerState::WaitClientFinished {
                    tier,
                    server_name,
                    hs,
                    th_server_finished,
                    secrets,
                },
                Message::Finished(cf),
            ) => self.on_client_finished(
                tier,
                server_name,
                &hs,
                &th_server_finished,
                *secrets,
                &cf,
                bytes,
            ),
            (
                ServerState::WaitKemEncapsulation {
                    tier,
                    server_name,
                    hs,
                },
                Message::KemEncapsulation(kex),
            ) => self.on_kem_encapsulation(tier, server_name, &hs, &kex, bytes),
            (
                ServerState::WaitKemClientFinished {
                    tier,
                    server_name,
                    master,
                    th_kem,
                },
                Message::Finished(cf),
            ) => self.on_kem_client_finished(tier, server_name, &master, &th_kem, &cf, bytes),
            (ServerState::Done, _) => Err(Error::WrongState("server already finished")),
            (ServerState::Failed, _) => Err(Error::WrongState("server failed earlier")),
            (_, m) => Err(Error::UnexpectedMessage {
                expected,
                got: m.msg_type(),
            }),
        }
    }

    /// The first offered tier this server supports, holds a credential for,
    /// and has every key share for.
    fn select(&self, ch: &ClientHello) -> Result<TierId> {
        ch.offered
            .iter()
            .copied()
            .find(|t| {
                let p = plan(*t);
                self.cfg.supported.contains(t)
                    && self.cfg.credentials.supports(p.auth)
                    && p.ephemeral
                        .iter()
                        .all(|a| ch.key_shares.iter().any(|(b, _)| b == a))
            })
            .ok_or(Error::NoCommonTier)
    }

    fn on_client_hello<R: CryptoRng>(
        &mut self,
        ch: &ClientHello,
        bytes: &[u8],
        rng: &mut R,
    ) -> Result<Output> {
        self.transcript.add(bytes);
        let tier = self.select(ch)?;
        let plan = plan(tier);
        let cred = self
            .cfg
            .credentials
            .get(plan.auth)
            .ok_or(Error::MissingCredential("the selected tier"))?;

        let mut parts = Vec::with_capacity(plan.ephemeral.len());
        for alg in &plan.ephemeral {
            let (_, public) = ch
                .key_shares
                .iter()
                .find(|(a, _)| a == alg)
                .ok_or(Error::MissingKeyShare(alg.code()))?;
            let (ct, ss) = alg::kem_encapsulate(*alg, public, rng)?;
            parts.push((*alg, ct, ss, public.as_slice()));
        }
        let eph_secret = Zeroizing::new(combine(EPHEMERAL_LABEL, &components(&parts)));

        let mut random = [0u8; 32];
        rng.fill_bytes(&mut random);
        let sh = Message::ServerHello(ServerHello {
            random,
            selected: tier,
            ciphertexts: parts.iter().map(|(a, ct, _, _)| (*a, ct.clone())).collect(),
        })
        .encode();
        self.transcript.add(&sh);
        let hs = schedule::handshake_stage(&eph_secret, &self.transcript.current());
        let server_name = ch.server_name.clone();
        self.selected = Some(tier);
        self.requested_name = Some(server_name.clone());
        self.peer_transport_parameters = Some(ch.transport_parameters.clone());

        let mut flight = Message::EncryptedExtensions(EncryptedExtensions {
            transport_parameters: self.transport_parameters.clone(),
        })
        .encode();
        self.transcript.add(&flight);
        let cert = Message::Certificate(cred.certificate.clone()).encode();
        self.transcript.add(&cert);
        flight.extend_from_slice(&cert);
        if let Some(key) = &cred.signing_key {
            let th = self.transcript.current();
            let signed = match &self.cfg.signer {
                Some(signer) => signer.sign(key, &th, rng)?,
                None => ServerSignature::Single(alg::sign(
                    &key.secret,
                    &certificate_verify_content(&th),
                )?),
            };
            let cv = match signed {
                ServerSignature::Single(signature) => {
                    Message::CertificateVerify(CertificateVerify {
                        alg: key.alg,
                        signature,
                    })
                }
                ServerSignature::Batch { signature, proof } => {
                    Message::BatchCertificateVerify(BatchCertificateVerify {
                        alg: key.alg,
                        signature: signature.to_vec(),
                        proof,
                    })
                }
            }
            .encode();
            self.transcript.add(&cv);
            flight.extend_from_slice(&cv);
        }

        let mut out = Output::default();
        out.push(Event::Send(Level::Initial, sh));
        out.push(Event::HandshakeSecrets(hs.traffic()));
        if plan.auth.is_kem() {
            out.push(Event::Send(Level::Handshake, flight));
            self.state = ServerState::WaitKemEncapsulation {
                tier,
                server_name,
                hs,
            };
        } else {
            let sfk = schedule::finished_key(&hs.server_handshake_traffic, b"finished");
            let sf = Message::Finished(schedule::finished_mac(&sfk, &self.transcript.current()))
                .encode();
            self.transcript.add(&sf);
            flight.extend_from_slice(&sf);
            let th_sf = self.transcript.current();
            let master = schedule::master_secret_signed(&hs);
            let secrets = schedule::application_secrets(&master, &th_sf, &th_sf);
            out.push(Event::Send(Level::Handshake, flight));
            out.push(Event::ApplicationSecrets(secrets.clone()));
            self.state = ServerState::WaitClientFinished {
                tier,
                server_name,
                hs,
                th_server_finished: th_sf,
                secrets: Box::new(secrets),
            };
        }
        Ok(out)
    }

    #[allow(clippy::too_many_arguments)]
    fn on_client_finished(
        &mut self,
        tier: TierId,
        server_name: String,
        hs: &HandshakeSecrets,
        th_sf: &Hash,
        secrets: ApplicationSecrets,
        cf: &Hash,
        bytes: &[u8],
    ) -> Result<Output> {
        let cfk = schedule::finished_key(&hs.client_handshake_traffic, b"finished");
        schedule::verify_finished(&cfk, th_sf, cf)?;
        self.transcript.add(bytes);
        self.state = ServerState::Done;
        let mut out = Output::default();
        out.push(Event::Complete(self.session(
            tier,
            server_name,
            secrets,
            self.transcript.current(),
        )));
        Ok(out)
    }

    fn on_kem_encapsulation(
        &mut self,
        tier: TierId,
        server_name: String,
        hs: &HandshakeSecrets,
        kex: &KemEncapsulation,
        bytes: &[u8],
    ) -> Result<Output> {
        let plan = plan(tier);
        let cred = self
            .cfg
            .credentials
            .get(plan.auth)
            .ok_or(Error::MissingCredential("KEM authentication"))?;
        let got: Vec<KemAlg> = kex.ciphertexts.iter().map(|(a, _)| *a).collect();
        let held: Vec<KemAlg> = cred.kem_keys.iter().map(|k| k.alg).collect();
        if got != held || got != plan.static_kems {
            return Err(Error::Decode("KemEncapsulation ciphertext list"));
        }
        let mut parts = Vec::with_capacity(kex.ciphertexts.len());
        for ((alg, ct), kp) in kex.ciphertexts.iter().zip(cred.kem_keys.iter()) {
            let ss = alg::kem_decapsulate(&kp.secret, ct)?;
            parts.push((*alg, ct.clone(), ss, kp.public.as_slice()));
        }
        self.transcript.add(bytes);
        let th_kem = self.transcript.current();
        let static_secret = Zeroizing::new(combine(STATIC_LABEL, &components(&parts)));
        let auth = schedule::authenticated_stage(hs, &static_secret, &th_kem);
        self.state = ServerState::WaitKemClientFinished {
            tier,
            server_name,
            master: Zeroizing::new(auth.master_secret),
            th_kem,
        };
        Ok(Output::default())
    }

    fn on_kem_client_finished(
        &mut self,
        tier: TierId,
        server_name: String,
        master: &Hash,
        th_kem: &Hash,
        cf: &Hash,
        bytes: &[u8],
    ) -> Result<Output> {
        let cfk = schedule::finished_key(master, b"c finished");
        schedule::verify_finished(&cfk, th_kem, cf)?;
        self.transcript.add(bytes);
        let th_cf = self.transcript.current();
        let secrets = schedule::application_secrets(master, &th_cf, &th_cf);
        let sfk = schedule::finished_key(master, b"s finished");
        let sf = Message::Finished(schedule::finished_mac(&sfk, &th_cf)).encode();
        self.transcript.add(&sf);
        let th_sf = self.transcript.current();
        self.state = ServerState::Done;
        let mut out = Output::default();
        out.push(Event::ApplicationSecrets(secrets.clone()));
        out.push(Event::Send(Level::Application, sf));
        out.push(Event::Complete(self.session(
            tier,
            server_name,
            secrets,
            th_sf,
        )));
        Ok(out)
    }

    fn session(
        &self,
        tier: TierId,
        server_name: String,
        secrets: ApplicationSecrets,
        transcript_hash: Hash,
    ) -> Session {
        Session {
            tier,
            server_name,
            secrets,
            transcript_hash,
            peer_transport_parameters: self.peer_transport_parameters.clone().unwrap_or_default(),
        }
    }

    pub fn selected(&self) -> Option<TierId> {
        self.selected
    }

    /// The server name the client asked for, once its ClientHello arrived.
    pub fn requested_name(&self) -> Option<&str> {
        self.requested_name.as_deref()
    }

    /// The client's transport parameters, once its ClientHello arrived.
    pub fn peer_transport_parameters(&self) -> Option<&[u8]> {
        self.peer_transport_parameters.as_deref()
    }

    pub fn is_done(&self) -> bool {
        matches!(self.state, ServerState::Done)
    }

    /// The name of the message the server is waiting for.
    pub fn waiting_for(&self) -> &'static str {
        self.state.expects()
    }
}
