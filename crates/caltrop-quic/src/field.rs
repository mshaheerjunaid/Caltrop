//! The field-test protocol, the server's accept loop with its abuse limits,
//! and the client's measurement of one connection.
//!
//! The protocol is deliberately tiny: the client opens one bidirectional
//! stream, sends `CALTROP GET <n>` and reads `n` bytes back. That is enough
//! to time the handshake, the first response byte and a small transfer for
//! every tier, which is what the paper's path measurements need.

use crate::session::{severity_of_reason, HandshakeData, PeerIdentity};
use caltrop_core::ledger::Ledger;
use caltrop_core::{Severity, TierId};
use caltrop_netem::record::now_ms;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::Semaphore;

/// Largest response a client may ask for.
pub const MAX_RESPONSE: usize = 4 * 1024 * 1024;
const REQUEST_PREFIX: &str = "CALTROP GET ";

pub fn request(n: usize) -> Vec<u8> {
    format!("{REQUEST_PREFIX}{n}\n").into_bytes()
}

/// Parses a request, refusing anything but the exact form and a size
/// within [`MAX_RESPONSE`].
pub fn parse_request(bytes: &[u8]) -> Option<usize> {
    let s = std::str::from_utf8(bytes).ok()?;
    let n: usize = s
        .strip_prefix(REQUEST_PREFIX)?
        .strip_suffix('\n')?
        .parse()
        .ok()?;
    (n <= MAX_RESPONSE && bytes == request(n)).then_some(n)
}

/// What one measured connection produced.
#[derive(Clone, Debug, Default)]
pub struct Measurement {
    pub tier: Option<TierId>,
    pub ok: bool,
    pub error: Option<String>,
    /// The path stayed silent for the whole idle timeout.
    pub timed_out: bool,
    pub severity: Option<Severity>,
    pub connect_ms: f64,
    pub first_byte_ms: f64,
    pub total_ms: f64,
    pub rtt_ms: f64,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    pub tx_datagrams: u64,
    pub rx_datagrams: u64,
    pub key_confirmed: bool,
    pub response_bytes: usize,
}

fn ms(d: Duration) -> f64 {
    d.as_secs_f64() * 1000.0
}

fn classify(e: &quinn::ConnectionError) -> (String, Option<Severity>) {
    match e {
        quinn::ConnectionError::TransportError(te) => {
            (te.reason.clone(), severity_of_reason(&te.reason))
        }
        quinn::ConnectionError::ConnectionClosed(c) => {
            let reason = String::from_utf8_lossy(&c.reason).to_string();
            let sev = severity_of_reason(&reason);
            (reason, sev)
        }
        other => (other.to_string(), None),
    }
}

/// Connects once, fetches `response_bytes` and closes. Never panics: every
/// failure comes back inside the measurement, with the alarm severity the
/// session put in the close reason.
pub async fn measure_once(
    endpoint: &quinn::Endpoint,
    config: quinn::ClientConfig,
    addr: SocketAddr,
    server_name: &str,
    response_bytes: usize,
) -> Measurement {
    let mut m = Measurement {
        response_bytes,
        ..Measurement::default()
    };
    let start = Instant::now();
    let connecting = match endpoint.connect_with(config, addr, server_name) {
        Ok(c) => c,
        Err(e) => {
            m.error = Some(e.to_string());
            return m;
        }
    };
    let conn = match connecting.await {
        Ok(c) => c,
        Err(e) => {
            let (reason, sev) = classify(&e);
            m.timed_out = matches!(e, quinn::ConnectionError::TimedOut);
            m.error = Some(reason);
            m.severity = sev;
            m.total_ms = ms(start.elapsed());
            return m;
        }
    };
    m.connect_ms = ms(start.elapsed());
    m.tier = conn
        .handshake_data()
        .and_then(|d| d.downcast::<HandshakeData>().ok())
        .map(|d| d.tier);

    let outcome: Result<(), String> = async {
        let (mut send, mut recv) = conn.open_bi().await.map_err(|e| e.to_string())?;
        send.write_all(&request(response_bytes))
            .await
            .map_err(|e| e.to_string())?;
        send.finish().map_err(|e| e.to_string())?;
        let mut first = [0u8; 1];
        if response_bytes > 0 {
            recv.read_exact(&mut first)
                .await
                .map_err(|e| e.to_string())?;
            m.first_byte_ms = ms(start.elapsed());
        }
        let rest = recv
            .read_to_end(MAX_RESPONSE)
            .await
            .map_err(|e| e.to_string())?;
        let got = rest.len() + usize::from(response_bytes > 0);
        if got != response_bytes {
            return Err(format!("short response: {got} of {response_bytes} bytes"));
        }
        Ok(())
    }
    .await;
    m.total_ms = ms(start.elapsed());
    // A Caltrop session reports when the server's key confirmation arrived.
    // A TLS 1.3 baseline has confirmed the server's key once its handshake
    // completed, because the client checked the server's Finished.
    m.key_confirmed = match conn.peer_identity() {
        Some(id) => match id.downcast::<PeerIdentity>() {
            Ok(p) => p.key_confirmed,
            Err(other) => other
                .downcast::<Vec<rustls::pki_types::CertificateDer<'static>>>()
                .is_ok(),
        },
        None => false,
    };
    let stats = conn.stats();
    m.rtt_ms = ms(stats.path.rtt);
    m.tx_bytes = stats.udp_tx.bytes;
    m.rx_bytes = stats.udp_rx.bytes;
    m.tx_datagrams = stats.udp_tx.datagrams;
    m.rx_datagrams = stats.udp_rx.datagrams;
    m.timed_out = matches!(conn.close_reason(), Some(quinn::ConnectionError::TimedOut));
    conn.close(0u32.into(), b"done");
    match outcome {
        Ok(()) => m.ok = true,
        Err(e) => {
            m.error = Some(e);
            m.severity = Some(Severity::Notice);
        }
    }
    m
}

/// How much unauthenticated work the field server accepts. Every Tier 4
/// handshake costs the server a SQIsign-V signature, 0.15 s of processor
/// time on the study's laptop and more on a small server, so a stranger must
/// not be able to demand them freely. The per-address allowance leaves room
/// for the field client's own runs, which pause 200 ms between connections,
/// so the limiter never shapes the measurements themselves.
#[derive(Clone, Debug)]
pub struct Limits {
    /// Send a Retry before any handshake work, always.
    pub always_retry: bool,
    /// Send a Retry once this many handshakes are already running.
    pub retry_above: usize,
    /// Refuse outright once this many are running.
    pub max_handshakes: usize,
    /// Handshakes a single address may start per `window`, and the burst.
    pub per_address: u32,
    pub window: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            always_retry: false,
            retry_above: 8,
            max_handshakes: 32,
            per_address: 600,
            window: Duration::from_secs(60),
        }
    }
}

/// A token bucket per source address.
struct RateLimiter {
    limits: Limits,
    buckets: HashMap<IpAddr, (f64, Instant)>,
    last_sweep: Instant,
}

impl RateLimiter {
    fn new(limits: Limits) -> RateLimiter {
        RateLimiter {
            limits,
            buckets: HashMap::new(),
            last_sweep: Instant::now(),
        }
    }

    fn allow(&mut self, ip: IpAddr) -> bool {
        let now = Instant::now();
        let cap = f64::from(self.limits.per_address);
        let rate = cap / self.limits.window.as_secs_f64().max(1.0);
        if now.duration_since(self.last_sweep) > self.limits.window {
            let window = self.limits.window;
            self.buckets
                .retain(|_, (_, t)| now.duration_since(*t) < window);
            self.last_sweep = now;
        }
        let (tokens, last) = self.buckets.entry(ip).or_insert((cap, now));
        *tokens = (*tokens + now.duration_since(*last).as_secs_f64() * rate).min(cap);
        *last = now;
        if *tokens >= 1.0 {
            *tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

/// A keyed hash of a client address, so the server ledger can count and
/// group clients without ever storing who they are. The key lives only in
/// memory and dies with the process.
pub struct AddressBlinder([u8; 32]);

impl AddressBlinder {
    pub fn random() -> AddressBlinder {
        use rand::TryRng as _;
        let mut k = [0u8; 32];
        rand::rngs::SysRng
            .try_fill_bytes(&mut k)
            .expect("the system generator works");
        AddressBlinder(k)
    }

    pub fn blind(&self, ip: IpAddr) -> String {
        let text = ip.to_string();
        let h = caltrop_core::hash::sha3_512(&[&self.0, text.as_bytes()]);
        caltrop_core::ledger::to_hex(&h[..8])
    }
}

/// Shared, append-only server ledger.
pub type SharedLedger = Arc<Mutex<Ledger>>;

pub fn record(ledger: &SharedLedger, kind: &str, data: &str) {
    if let Ok(mut l) = ledger.lock() {
        // A kind outside the safe alphabet is a programming error; the entry
        // is dropped rather than letting it panic a server task.
        let _ = l.append(now_ms(), kind, data);
    }
}

async fn serve_connection(conn: quinn::Connection) {
    while let Ok((mut send, mut recv)) = conn.accept_bi().await {
        tokio::spawn(async move {
            let Ok(req) = recv.read_to_end(64).await else {
                return;
            };
            let Some(n) = parse_request(&req) else {
                let _ = send.reset(1u32.into());
                return;
            };
            let chunk = vec![0x5a_u8; 16 * 1024];
            let mut left = n;
            while left > 0 {
                let k = left.min(chunk.len());
                if send.write_all(&chunk[..k]).await.is_err() {
                    return;
                }
                left -= k;
            }
            let _ = send.finish();
        });
    }
}

/// Accepts connections until the endpoint closes, applying `limits` before
/// any expensive work and recording every decision in `ledger`.
pub async fn serve(endpoint: quinn::Endpoint, limits: Limits, ledger: SharedLedger) {
    let gate = Arc::new(Semaphore::new(limits.max_handshakes));
    let blinder = Arc::new(AddressBlinder::random());
    let mut rate = RateLimiter::new(limits.clone());
    while let Some(incoming) = endpoint.accept().await {
        let addr = incoming.remote_address();
        let who = blinder.blind(addr.ip());
        if !rate.allow(addr.ip()) {
            record(
                &ledger,
                "conn.refused",
                &format!("client={who} reason=rate"),
            );
            incoming.refuse();
            continue;
        }
        let in_flight = limits.max_handshakes - gate.available_permits();
        if !incoming.remote_address_validated()
            && (limits.always_retry || in_flight >= limits.retry_above)
        {
            // A Retry costs the server one small packet and proves the
            // client can receive at its address before any KEM runs.
            let _ = incoming.retry();
            continue;
        }
        let Ok(permit) = gate.clone().try_acquire_owned() else {
            record(
                &ledger,
                "conn.refused",
                &format!("client={who} reason=busy"),
            );
            incoming.refuse();
            continue;
        };
        let ledger = ledger.clone();
        tokio::spawn(async move {
            let start = Instant::now();
            let connecting = match incoming.accept() {
                Ok(c) => c,
                Err(e) => {
                    record(&ledger, "conn.failed", &format!("client={who} error={e}"));
                    return;
                }
            };
            match connecting.await {
                Ok(conn) => {
                    drop(permit);
                    // A connection without Caltrop handshake data came in on
                    // the TLS 1.3 baseline endpoint.
                    let data = conn
                        .handshake_data()
                        .and_then(|d| d.downcast::<HandshakeData>().ok());
                    let tier = data
                        .as_ref()
                        .map(|d| d.tier.label().to_string())
                        .unwrap_or_else(|| "tls13".into());
                    // server_ms runs from the first packet to the end of the
                    // handshake, network included; compute_ms is the part
                    // spent computing Caltrop messages (none for TLS 1.3).
                    let compute = data
                        .as_ref()
                        .map(|d| format!(" compute_ms={:.3}", ms(d.compute)))
                        .unwrap_or_default();
                    record(
                        &ledger,
                        "conn.accepted",
                        &format!(
                            "client={who} tier={tier} server_ms={:.3}{compute}",
                            ms(start.elapsed())
                        ),
                    );
                    serve_connection(conn).await;
                }
                Err(e) => {
                    drop(permit);
                    let (reason, sev) = classify(&e);
                    let kind = match sev {
                        Some(Severity::Critical) => "alarm.critical",
                        Some(Severity::Warning) => "alarm.warning",
                        _ => "conn.failed",
                    };
                    record(&ledger, kind, &format!("client={who} reason={reason}"));
                }
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requests_parse_strictly() {
        assert_eq!(parse_request(&request(1234)), Some(1234));
        assert_eq!(parse_request(b"CALTROP GET 5"), None);
        assert_eq!(parse_request(b"CALTROP GET -1\n"), None);
        assert_eq!(parse_request(b"CALTROP GET +5\n"), None);
        assert_eq!(parse_request(b"CALTROP GET 05\n"), None);
        assert_eq!(parse_request(b"GET 5\n"), None);
        assert_eq!(parse_request(&request(MAX_RESPONSE + 1)), None);
    }

    #[test]
    fn the_rate_limiter_allows_a_burst_then_refuses() {
        let mut r = RateLimiter::new(Limits {
            per_address: 3,
            window: Duration::from_secs(60),
            ..Limits::default()
        });
        let ip: IpAddr = "192.0.2.7".parse().unwrap();
        assert!(r.allow(ip) && r.allow(ip) && r.allow(ip));
        assert!(!r.allow(ip));
        assert!(r.allow("192.0.2.8".parse().unwrap()));
    }

    #[test]
    fn blinded_addresses_are_stable_within_a_run_and_unlinkable_across_runs() {
        let a = AddressBlinder::random();
        let b = AddressBlinder::random();
        let ip: IpAddr = "198.51.100.1".parse().unwrap();
        assert_eq!(a.blind(ip), a.blind(ip));
        assert_ne!(a.blind(ip), b.blind(ip));
        assert_eq!(a.blind(ip).len(), 16);
    }
}
