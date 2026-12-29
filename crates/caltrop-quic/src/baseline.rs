//! The calibration baselines: TLS 1.3 in the same quinn, over the same
//! links as Caltrop, so a baseline measurement differs from a Caltrop one
//! only in the handshake and in the cipher that protects the packets after
//! it, which is rustls's first choice, AES-256-GCM.
//!
//! The study calibrates against quinn with rustls on X25519MLKEM768, the
//! hybrid that most browsers now offer by default. rustls offers that group
//! only through its aws-lc-rs backend, which on Windows wants the NASM
//! assembler besides a C compiler, so the group is implemented here from the
//! ML-KEM-768 that Caltrop's ML-KEM crate already provides and ring's X25519,
//! following RFC 10024: codepoint 0x11EC, the client sends its ML-KEM-768
//! encapsulation key and then its X25519 share (1,216 bytes), the server
//! answers with the ML-KEM ciphertext and then its X25519 share (1,120
//! bytes), and the shared secret is the ML-KEM secret followed by the X25519
//! secret. Plain X25519 is the second baseline, for the cost of the
//! pre-quantum default.
//!
//! The server authenticates with a two-certificate ECDSA P-256 chain, a
//! common shape on the web, generated fresh at start-up. Session
//! tickets and resumption are off on both sides, because every Caltrop
//! measurement is a full handshake and a resumed baseline would not be
//! comparable.

use crate::Tuning;
use ml_kem::{Decapsulate as _, Encapsulate as _, Kem as _, KeyExport as _, TryKeyInit as _};
use rcgen::{
    BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, KeyUsagePurpose,
    PKCS_ECDSA_P256_SHA256,
};
use ring::agreement;
use rustls::crypto::{
    ActiveKeyExchange, CompletedKeyExchange, CryptoProvider, SharedSecret, SupportedKxGroup,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::NamedGroup;
use std::sync::Arc;
use std::time::Duration;

/// ALPN both baseline ends require, so a stray TLS client cannot reach the
/// measurement server by accident.
pub const ALPN: &[u8] = b"caltrop-baseline";

const EK_LEN: usize = 1184;
const CT_LEN: usize = 1088;
const X25519_LEN: usize = 32;

/// Which key exchange a baseline arm offers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Group {
    X25519MlKem768,
    X25519,
}

impl Group {
    pub const ALL: [Group; 2] = [Group::X25519MlKem768, Group::X25519];

    /// The label used on command lines and in CSV files.
    pub fn label(self) -> &'static str {
        match self {
            Group::X25519MlKem768 => "tls",
            Group::X25519 => "tls-classic",
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Group::X25519MlKem768 => "TLS 1.3 X25519MLKEM768",
            Group::X25519 => "TLS 1.3 X25519",
        }
    }

    pub fn from_label(s: &str) -> Option<Group> {
        Group::ALL.into_iter().find(|g| g.label() == s)
    }

    fn kx(self) -> &'static dyn SupportedKxGroup {
        match self {
            Group::X25519MlKem768 => &X25519_MLKEM768,
            Group::X25519 => rustls::crypto::ring::kx_group::X25519,
        }
    }
}

/// X25519MLKEM768 for rustls.
#[derive(Debug)]
pub struct HybridGroup;

/// The one instance rustls is handed.
pub static X25519_MLKEM768: HybridGroup = HybridGroup;

fn x25519_pair() -> Result<(agreement::EphemeralPrivateKey, Vec<u8>), rustls::Error> {
    let rng = ring::rand::SystemRandom::new();
    let sk = agreement::EphemeralPrivateKey::generate(&agreement::X25519, &rng)
        .map_err(|_| rustls::Error::FailedToGetRandomBytes)?;
    let pk = sk
        .compute_public_key()
        .map_err(|_| rustls::Error::FailedToGetRandomBytes)?
        .as_ref()
        .to_vec();
    Ok((sk, pk))
}

fn x25519_agree(sk: agreement::EphemeralPrivateKey, peer: &[u8]) -> Result<Vec<u8>, rustls::Error> {
    agreement::agree_ephemeral(
        sk,
        &agreement::UnparsedPublicKey::new(&agreement::X25519, peer),
        |s| s.to_vec(),
    )
    .map_err(|_| rustls::Error::from(rustls::PeerMisbehaved::InvalidKeyShare))
}

fn bad_share() -> rustls::Error {
    rustls::Error::from(rustls::PeerMisbehaved::InvalidKeyShare)
}

struct HybridClient {
    dk: Box<ml_kem::DecapsulationKey768>,
    x: agreement::EphemeralPrivateKey,
    share: Vec<u8>,
}

impl ActiveKeyExchange for HybridClient {
    fn complete(self: Box<Self>, peer: &[u8]) -> Result<SharedSecret, rustls::Error> {
        if peer.len() != CT_LEN + X25519_LEN {
            return Err(bad_share());
        }
        let ct = ml_kem::Ciphertext::<ml_kem::MlKem768>::try_from(&peer[..CT_LEN])
            .map_err(|_| bad_share())?;
        let mut secret = self.dk.decapsulate(&ct).to_vec();
        secret.extend_from_slice(&x25519_agree(self.x, &peer[CT_LEN..])?);
        Ok(SharedSecret::from(secret))
    }

    fn pub_key(&self) -> &[u8] {
        &self.share
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }
}

impl SupportedKxGroup for HybridGroup {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, rustls::Error> {
        let mut rng = rand::rand_core::UnwrapErr(rand::rngs::SysRng);
        let (dk, ek) = ml_kem::MlKem768::generate_keypair_from_rng(&mut rng);
        let (x, xpk) = x25519_pair()?;
        let mut share = ek.to_bytes().to_vec();
        share.extend_from_slice(&xpk);
        Ok(Box::new(HybridClient {
            dk: Box::new(dk),
            x,
            share,
        }))
    }

    fn start_and_complete(&self, peer: &[u8]) -> Result<CompletedKeyExchange, rustls::Error> {
        if peer.len() != EK_LEN + X25519_LEN {
            return Err(bad_share());
        }
        let ek = ml_kem::EncapsulationKey768::new_from_slice(&peer[..EK_LEN])
            .map_err(|_| bad_share())?;
        let mut rng = rand::rand_core::UnwrapErr(rand::rngs::SysRng);
        let (ct, ss) = ek.encapsulate_with_rng(&mut rng);
        let (x, xpk) = x25519_pair()?;
        let mut secret = ss.to_vec();
        secret.extend_from_slice(&x25519_agree(x, &peer[EK_LEN..])?);
        let mut pub_key = ct.to_vec();
        pub_key.extend_from_slice(&xpk);
        Ok(CompletedKeyExchange {
            group: NamedGroup::X25519MLKEM768,
            pub_key,
            secret: SharedSecret::from(secret),
        })
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }
}

// rustls marks ring's provider deprecated because ring has no post-quantum
// key exchange. This module supplies that group itself, so the warning does
// not apply here.
#[allow(deprecated)]
fn provider(groups: &[Group]) -> Arc<CryptoProvider> {
    let mut p = rustls::crypto::ring::default_provider();
    p.kx_groups = groups.iter().map(|g| g.kx()).collect();
    Arc::new(p)
}

fn err(e: impl std::fmt::Display) -> String {
    e.to_string()
}

/// A baseline server identity: a root the client trusts, and the leaf and
/// intermediate the server sends.
pub struct BaselinePki {
    pub server_name: String,
    pub root: CertificateDer<'static>,
    chain: Vec<CertificateDer<'static>>,
    key: PrivatePkcs8KeyDer<'static>,
}

impl std::fmt::Debug for BaselinePki {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BaselinePki")
            .field("server_name", &self.server_name)
            .field("chain_bytes", &self.chain_bytes())
            .finish_non_exhaustive()
    }
}

impl BaselinePki {
    /// A fresh root, intermediate and leaf for `server_name`, all ECDSA
    /// P-256 with SHA-256.
    pub fn generate(server_name: &str) -> Result<BaselinePki, String> {
        let root_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).map_err(err)?;
        let mut root = CertificateParams::new(Vec::<String>::new()).map_err(err)?;
        root.distinguished_name
            .push(DnType::CommonName, "Caltrop Baseline Root");
        root.is_ca = IsCa::Ca(BasicConstraints::Constrained(1));
        root.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let root_cert = root.self_signed(&root_key).map_err(err)?;
        let root_issuer = Issuer::new(root, root_key);

        let mid_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).map_err(err)?;
        let mut mid = CertificateParams::new(Vec::<String>::new()).map_err(err)?;
        mid.distinguished_name
            .push(DnType::CommonName, "Caltrop Baseline Intermediate");
        mid.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        mid.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let mid_cert = mid.signed_by(&mid_key, &root_issuer).map_err(err)?;
        let mid_issuer = Issuer::new(mid, mid_key);

        let leaf_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).map_err(err)?;
        let mut leaf = CertificateParams::new(vec![server_name.to_string()]).map_err(err)?;
        leaf.distinguished_name
            .push(DnType::CommonName, server_name);
        leaf.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        leaf.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
        let leaf_cert = leaf.signed_by(&leaf_key, &mid_issuer).map_err(err)?;
        Ok(BaselinePki {
            server_name: server_name.to_string(),
            root: root_cert.der().clone(),
            chain: vec![leaf_cert.der().clone(), mid_cert.der().clone()],
            key: PrivatePkcs8KeyDer::from(leaf_key.serialize_der()),
        })
    }

    /// Bytes of certificate the server sends.
    pub fn chain_bytes(&self) -> usize {
        self.chain.iter().map(|c| c.len()).sum()
    }

    /// The rustls configuration behind [`BaselinePki::server_config`], which
    /// the benchmarks also drive directly, without QUIC around it.
    pub fn rustls_server_config(&self) -> Result<rustls::ServerConfig, String> {
        let mut tls = rustls::ServerConfig::builder_with_provider(provider(&Group::ALL))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(err)?
            .with_no_client_auth()
            .with_single_cert(
                self.chain.clone(),
                PrivateKeyDer::Pkcs8(self.key.clone_key()),
            )
            .map_err(err)?;
        tls.alpn_protocols = vec![ALPN.to_vec()];
        tls.send_tls13_tickets = 0;
        tls.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
        tls.max_early_data_size = 0;
        Ok(tls)
    }

    /// A quinn server that accepts both baseline groups.
    pub fn server_config(&self, tuning: Tuning) -> Result<quinn::ServerConfig, String> {
        let tls = self.rustls_server_config()?;
        let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls).map_err(err)?;
        let mut sc = quinn::ServerConfig::with_crypto(Arc::new(crypto));
        sc.transport_config(Arc::new(crate::tuned_transport_config(tuning)));
        sc.migration(false);
        sc.max_incoming(512);
        sc.retry_token_lifetime(Duration::from_secs(15));
        Ok(sc)
    }
}

/// The rustls configuration behind [`client_config`], which the benchmarks
/// also drive directly, without QUIC around it.
pub fn rustls_client_config(root: &[u8], group: Group) -> Result<rustls::ClientConfig, String> {
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from(root.to_vec()))
        .map_err(err)?;
    let mut tls = rustls::ClientConfig::builder_with_provider(provider(&[group]))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(err)?
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.alpn_protocols = vec![ALPN.to_vec()];
    tls.resumption = rustls::client::Resumption::disabled();
    tls.enable_early_data = false;
    Ok(tls)
}

/// A quinn client that trusts `root` and offers only `group`, so the server
/// can never pick another and no retry of the hello is needed.
pub fn client_config(
    root: &[u8],
    group: Group,
    tuning: Tuning,
) -> Result<quinn::ClientConfig, String> {
    let tls = rustls_client_config(root, group)?;
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls).map_err(err)?;
    let mut c = quinn::ClientConfig::new(Arc::new(crypto));
    c.transport_config(Arc::new(crate::tuned_transport_config(tuning)));
    Ok(c)
}

/// Checks that `name` is a server name a baseline certificate can carry.
pub fn check_name(name: &str) -> Result<(), String> {
    ServerName::try_from(name.to_string())
        .map(|_| ())
        .map_err(|_| format!("{name:?} is not a valid TLS server name"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_hybrid_group_agrees_and_has_the_specified_sizes() {
        let client = X25519_MLKEM768.start().unwrap();
        assert_eq!(client.pub_key().len(), 1216);
        let server = X25519_MLKEM768
            .start_and_complete(client.pub_key())
            .unwrap();
        assert_eq!(server.pub_key.len(), 1120);
        let c = client.complete(&server.pub_key).unwrap();
        assert_eq!(c.secret_bytes(), server.secret.secret_bytes());
        assert_eq!(c.secret_bytes().len(), 64);
    }

    #[test]
    fn malformed_shares_are_refused() {
        assert!(X25519_MLKEM768.start_and_complete(&[0u8; 1215]).is_err());
        let client = X25519_MLKEM768.start().unwrap();
        assert!(client.complete(&[0u8; 1121]).is_err());
    }

    #[test]
    fn the_chain_is_two_ecdsa_certificates() {
        let pki = BaselinePki::generate("caltrop.test").unwrap();
        assert_eq!(pki.chain.len(), 2);
        assert!(
            pki.chain_bytes() > 600 && pki.chain_bytes() < 2000,
            "{}",
            pki.chain_bytes()
        );
        assert!(check_name("caltrop.test").is_ok());
    }
}
