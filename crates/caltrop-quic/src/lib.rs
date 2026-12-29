//! Caltrop inside QUIC.
//!
//! quinn implements QUIC (RFC 9000) in pure Rust and keeps its handshake
//! behind the traits in `quinn_proto::crypto`. This crate implements those
//! traits with the Caltrop state machines, so packets, loss recovery and
//! congestion control stay quinn's while the handshake, the key schedule and
//! packet protection become Caltrop's. It also carries the trust bundle, the
//! field-test protocol and the measurement loop the client and server
//! binaries share.

#![forbid(unsafe_code)]

pub mod baseline;
pub mod bundle;
pub mod field;
pub mod keys;
pub mod lane;
pub mod session;
pub mod timer;

pub use session::{CaltropClientConfig, CaltropServerConfig, HandshakeData, PeerIdentity};

use caltrop_core::params::TierId;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

/// What one measured connection uses: a Caltrop tier or a TLS 1.3
/// calibration baseline run through the same quinn.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Arm {
    Caltrop(TierId),
    Tls(baseline::Group),
}

impl Arm {
    /// Command-line and CSV label: `0`, `0m`, `1` to `4`, `tls` or
    /// `tls-classic`.
    pub fn label(self) -> &'static str {
        match self {
            Arm::Caltrop(t) => t.label(),
            Arm::Tls(g) => g.label(),
        }
    }

    /// Name for tables.
    pub fn name(self) -> String {
        match self {
            Arm::Caltrop(t) => format!("Tier {}", t.label()),
            Arm::Tls(g) => g.name().to_string(),
        }
    }

    pub fn from_label(s: &str) -> Option<Arm> {
        TierId::from_label(s)
            .map(Arm::Caltrop)
            .or_else(|| baseline::Group::from_label(s).map(Arm::Tls))
    }

    /// Every Caltrop tier and the hybrid TLS baseline, the default set.
    pub fn standard() -> Vec<Arm> {
        let mut v: Vec<Arm> = TierId::ALL.iter().map(|t| Arm::Caltrop(*t)).collect();
        v.push(Arm::Tls(baseline::Group::X25519MlKem768));
        v
    }

    /// Parses a comma-separated list. `all` is [`Arm::standard`] plus the
    /// classic baseline; `tiers` is the six Caltrop tiers.
    pub fn parse_list(s: &str) -> Result<Vec<Arm>, String> {
        let mut out: Vec<Arm> = Vec::new();
        for item in s.split(',').map(str::trim).filter(|x| !x.is_empty()) {
            let add: Vec<Arm> = match item {
                "all" => {
                    let mut v = Arm::standard();
                    v.push(Arm::Tls(baseline::Group::X25519));
                    v
                }
                "tiers" => TierId::ALL.iter().map(|t| Arm::Caltrop(*t)).collect(),
                other => vec![Arm::from_label(other).ok_or_else(|| {
                    format!("unknown tier or baseline {other:?}: use 0, 0m, 1, 2, 3, 4, tls, tls-classic, tiers or all")
                })?],
            };
            for a in add {
                if !out.contains(&a) {
                    out.push(a);
                }
            }
        }
        if out.is_empty() {
            return Err("no tiers given".into());
        }
        Ok(out)
    }
}

/// Transport settings a field run may vary. Every default is quinn's own, so
/// a run without flags measures QUIC as deployed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Tuning {
    /// Initial congestion window in bytes. quinn's default is 12,000 bytes,
    /// ten datagrams of 1,200, so Tier 4's 30 kB ClientHello and 48 kB
    /// server flight each need more than one window; a larger value
    /// measures how much of that wait a deployment could take back.
    pub initial_window: Option<u64>,
}

/// quinn's default initial congestion window, for records and help text.
pub const DEFAULT_INITIAL_WINDOW: u64 = 12_000;

/// Signature schemes worth batching: those slow enough that one signature
/// per handshake would cap a server's throughput. ML-DSA-87 signs in well
/// under a millisecond and stays unbatched.
pub const BATCHED_ALGS: [caltrop_core::alg::SigAlg; 1] = [caltrop_core::alg::SigAlg::SqisignV];

/// SQIsign-V signatures under way at once by default: half the lane, and at
/// least one, so the other cores can prepare the handshakes the next batch
/// will cover.
pub fn default_batch_signers() -> usize {
    (lane::width() / 2).max(1)
}

/// A CertificateVerify signer for a server: handshakes that find every
/// signing slot busy share the next signature, and wait in the lane as idle
/// meanwhile. Zero `signers` turns batching off.
pub fn batch_signer(signers: usize) -> Arc<caltrop_core::batch::Batcher> {
    Arc::new(caltrop_core::batch::Batcher::new(&BATCHED_ALGS, signers).with_idle(lane::idle_hook))
}

/// Transport settings shared by both sides. The CRYPTO reassembly buffer is
/// raised because a Tier 4 server flight is about 48 kB and its ClientHello
/// about 30 kB, far above quinn's 16 KiB default.
pub fn transport_config() -> quinn::TransportConfig {
    tuned_transport_config(Tuning::default())
}

/// [`transport_config`] with the given tuning applied.
pub fn tuned_transport_config(tuning: Tuning) -> quinn::TransportConfig {
    let mut t = quinn::TransportConfig::default();
    t.crypto_buffer_size(128 * 1024);
    t.max_idle_timeout(Some(
        quinn::IdleTimeout::try_from(Duration::from_secs(20))
            .expect("20 s is a valid idle timeout"),
    ));
    t.max_concurrent_uni_streams(0u32.into());
    t.max_concurrent_bidi_streams(16u32.into());
    if let Some(window) = tuning.initial_window {
        let mut cubic = quinn::congestion::CubicConfig::default();
        cubic.initial_window(window);
        t.congestion_controller_factory(Arc::new(cubic));
    }
    t
}

/// A quinn server configuration whose handshake is Caltrop's.
pub fn server_config(core: caltrop_core::ServerConfig) -> quinn::ServerConfig {
    tuned_server_config(core, Tuning::default())
}

/// [`server_config`] with the given tuning applied.
pub fn tuned_server_config(
    core: caltrop_core::ServerConfig,
    tuning: Tuning,
) -> quinn::ServerConfig {
    let crypto = Arc::new(CaltropServerConfig { core });
    let mut sc = quinn::ServerConfig::new(crypto, Arc::new(session::TokenKey::random()));
    sc.transport_config(Arc::new(tuned_transport_config(tuning)));
    // No connection moves to another address in the field tests, and refusing
    // migration removes a class of path-validation tricks.
    sc.migration(false);
    sc.max_incoming(512);
    sc.retry_token_lifetime(Duration::from_secs(15));
    sc
}

/// A quinn client configuration that offers `cfg`'s tiers.
pub fn client_config(cfg: CaltropClientConfig) -> quinn::ClientConfig {
    tuned_client_config(cfg, Tuning::default())
}

/// [`client_config`] with the given tuning applied.
pub fn tuned_client_config(cfg: CaltropClientConfig, tuning: Tuning) -> quinn::ClientConfig {
    let mut c = quinn::ClientConfig::new(Arc::new(cfg));
    c.transport_config(Arc::new(tuned_transport_config(tuning)));
    c
}

/// Parses an `--initial-window` value: whole bytes between two and a
/// hundred 1,200-byte datagrams.
pub fn parse_initial_window(text: &str) -> Result<u64, String> {
    let v: u64 = text
        .parse()
        .map_err(|e| format!("--initial-window {text}: {e}"))?;
    if !(2_400..=120_000).contains(&v) {
        return Err("--initial-window must be 2400 to 120000 bytes".into());
    }
    Ok(v)
}

/// An endpoint bound to `bind` that speaks QUIC version 1 only, with timers
/// from [`timer::PreciseRuntime`].
pub fn endpoint(
    bind: SocketAddr,
    server: Option<quinn::ServerConfig>,
) -> std::io::Result<quinn::Endpoint> {
    let socket = std::net::UdpSocket::bind(bind)?;
    let mut ec = quinn::EndpointConfig::new(Arc::new(session::Sha3HmacKey::random()));
    ec.supported_versions(vec![keys::QUIC_V1]);
    quinn::Endpoint::new(ec, server, socket, Arc::new(timer::PreciseRuntime))
}

/// Moves `endpoint` to a new local port and returns the address it now has.
/// A home router or an operator's network keeps a state for every flow, and
/// when it stops forwarding one of them, other flows from the same address
/// can still pass. A new port starts a new flow.
pub fn change_port(endpoint: &quinn::Endpoint) -> std::io::Result<SocketAddr> {
    let mut bind = endpoint.local_addr()?;
    bind.set_port(0);
    endpoint.rebind(std::net::UdpSocket::bind(bind)?)?;
    endpoint.local_addr()
}
