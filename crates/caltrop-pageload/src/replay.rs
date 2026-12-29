//! The replay server: the far end of the emulated link, answering every
//! request from the archive.
//!
//! It runs two endpoints, one whose handshake is Caltrop's (every tier) and
//! one whose handshake is the TLS 1.3 baseline, and serves the same archive
//! the same way on both. Responses go out as fast as the connection's
//! congestion control allows; there is no artificial server delay, so the
//! arms differ in their secure transport alone.

use crate::archive::{Archive, Found};
use crate::wire::{Headers, Request, ResponseHead, FLAG_FUZZY, FLAG_MISS, MAX_REQUEST_BODY};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

/// Server-side counts, for the ledger.
#[derive(Debug, Default)]
pub struct Counts {
    pub connections: AtomicU64,
    pub failed_handshakes: AtomicU64,
    pub requests: AtomicU64,
    pub misses: AtomicU64,
    pub fuzzy: AtomicU64,
    pub bad_requests: AtomicU64,
}

/// Headers a replayed response never carries: hop-by-hop fields that
/// belonged to the original connection, the original length (the replay
/// sets its own), and Alt-Svc, which would invite Chrome to try HTTP/3 to a
/// host that does not exist.
pub fn dropped_header(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "connection"
            | "keep-alive"
            | "proxy-connection"
            | "transfer-encoding"
            | "upgrade"
            | "te"
            | "trailer"
            | "content-length"
            | "alt-svc"
    ) || name.starts_with(':')
}

/// Whether a response with this status carries a Content-Length. Informational,
/// No Content and Not Modified responses have no body to measure.
pub fn has_body_length(status: u16) -> bool {
    !(status < 200 || status == 204 || status == 304)
}

async fn answer(
    archive: &Archive,
    counts: &Counts,
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
) {
    let Ok(bytes) = recv.read_to_end(MAX_REQUEST_BODY + 128 * 1024).await else {
        counts.bad_requests.fetch_add(1, Ordering::Relaxed);
        let _ = send.reset(1u32.into());
        return;
    };
    let Ok(req) = Request::decode(&bytes) else {
        counts.bad_requests.fetch_add(1, Ordering::Relaxed);
        let _ = send.reset(1u32.into());
        return;
    };
    counts.requests.fetch_add(1, Ordering::Relaxed);
    let found = match archive.find(&req.method, &req.url) {
        Found::Exact(e) => Some((e, false)),
        Found::Fuzzy(e) => Some((e, true)),
        Found::Miss => None,
    };
    let (status, flags, headers, body): (u16, u8, Headers, &[u8]) = match found {
        Some((e, fuzzy)) => {
            if fuzzy {
                counts.fuzzy.fetch_add(1, Ordering::Relaxed);
            }
            let mut h: Headers = e
                .headers
                .iter()
                .filter(|(n, _)| !dropped_header(n))
                .cloned()
                .collect();
            if has_body_length(e.status) {
                h.push((
                    "content-length".into(),
                    e.body.len().to_string().into_bytes(),
                ));
            }
            let body: &[u8] = if req.method == "HEAD" { &[] } else { &e.body };
            (e.status, if fuzzy { FLAG_FUZZY } else { 0 }, h, body)
        }
        None => {
            counts.misses.fetch_add(1, Ordering::Relaxed);
            (
                404,
                FLAG_MISS,
                vec![
                    ("content-type".into(), b"text/plain".to_vec()),
                    ("content-length".into(), b"23".to_vec()),
                ],
                b"not in the page archive".as_slice(),
            )
        }
    };
    let head = ResponseHead {
        status,
        flags,
        headers,
        body_len: body.len() as u64,
    };
    if send.write_all(&head.encode()).await.is_err() {
        return;
    }
    for chunk in body.chunks(64 * 1024) {
        if send.write_all(chunk).await.is_err() {
            return;
        }
    }
    let _ = send.finish();
}

/// Serves `archive` on `endpoint` until it closes.
pub async fn serve(endpoint: quinn::Endpoint, archive: Arc<Archive>, counts: Arc<Counts>) {
    while let Some(incoming) = endpoint.accept().await {
        let (archive, counts) = (archive.clone(), counts.clone());
        tokio::spawn(async move {
            let Ok(connecting) = incoming.accept() else {
                counts.failed_handshakes.fetch_add(1, Ordering::Relaxed);
                return;
            };
            let conn = match connecting.await {
                Ok(c) => c,
                Err(_) => {
                    counts.failed_handshakes.fetch_add(1, Ordering::Relaxed);
                    return;
                }
            };
            counts.connections.fetch_add(1, Ordering::Relaxed);
            while let Ok((send, recv)) = conn.accept_bi().await {
                let (archive, counts) = (archive.clone(), counts.clone());
                tokio::spawn(async move { answer(&archive, &counts, send, recv).await });
            }
        });
    }
}

/// Transport settings for page loads: those of every Caltrop measurement,
/// with room for a hundred requests in flight per connection, the limit
/// HTTP/3 servers commonly announce, so that the link and never the harness
/// holds a busy origin back.
pub fn transport(tuning: caltrop_quic::Tuning) -> Arc<quinn::TransportConfig> {
    let mut t = caltrop_quic::tuned_transport_config(tuning);
    t.max_concurrent_bidi_streams(100u32.into());
    Arc::new(t)
}
