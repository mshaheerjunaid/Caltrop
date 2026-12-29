//! The whole replay path without a browser: an HTTPS client stands in for
//! Chrome, talks to the front end, and its requests cross the emulated link
//! over each arm to the replay server and come back from the archive.

use bytes::Bytes;
use caltrop_core::params::TierId;
use caltrop_netem::{Clock, Loss, Profile};
use caltrop_pageload::archive::{Archive, Exchange, Meta};
use caltrop_pageload::lab::Lab;
use caltrop_quic::baseline::Group;
use caltrop_quic::Arm;
use http_body_util::{BodyExt as _, Empty};
use hyper_util::rt::{TokioExecutor, TokioIo};
use std::sync::Arc;
use std::time::Duration;

fn exchange(url: &str, status: u16, ctype: &str, body: &[u8]) -> Exchange {
    Exchange {
        method: "GET".into(),
        url: url.into(),
        request_headers: vec![],
        request_body: vec![],
        status,
        headers: vec![
            ("content-type".into(), ctype.as_bytes().to_vec()),
            ("alt-svc".into(), b"h3=\":443\"".to_vec()),
            ("set-cookie".into(), b"a=1".to_vec()),
            ("set-cookie".into(), b"b=2".to_vec()),
        ],
        body: body.to_vec(),
    }
}

fn archive() -> Arc<Archive> {
    let big: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
    Arc::new(Archive::new(
        Meta {
            sites: vec!["https://www.example.test/".into()],
            recorded_unix_ms: 1,
            browser: "test".into(),
            seed: 1,
            clock_ms: 1,
            tool: "test".into(),
        },
        vec![
            exchange(
                "https://www.example.test/",
                200,
                "text/html",
                b"<h1>home</h1>",
            ),
            exchange(
                "https://cdn.example.test/big.bin?v=1",
                200,
                "application/octet-stream",
                &big,
            ),
        ],
    ))
}

async fn get(
    port: u16,
    host: &str,
    path: &str,
    ca: &rustls::pki_types::CertificateDer<'static>,
) -> (u16, Vec<(String, String)>, Vec<u8>) {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(ca.clone()).unwrap();
    let mut cfg = rustls::ClientConfig::builder_with_provider(caltrop_pageload::ring_provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"h2".to_vec()];
    let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let name = rustls::pki_types::ServerName::try_from(host.to_string()).unwrap();
    let tls = tokio_rustls::TlsConnector::from(Arc::new(cfg))
        .connect(name, tcp)
        .await
        .unwrap();
    let (mut send, conn) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls))
            .await
            .unwrap();
    tokio::spawn(conn);
    let req = http::Request::builder()
        .uri(format!("https://{host}{path}"))
        .body(Empty::<Bytes>::new())
        .unwrap();
    let resp = send.send_request(req).await.unwrap();
    let status = resp.status().as_u16();
    let headers = resp
        .headers()
        .iter()
        .map(|(k, v)| (k.as_str().to_string(), v.to_str().unwrap_or("").to_string()))
        .collect();
    let body = resp
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes()
        .to_vec();
    (status, headers, body)
}

#[test]
fn requests_cross_the_emulated_link_over_every_kind_of_arm() {
    let mut p = Profile::named("broadband").unwrap();
    p.key = "test".into();
    p.rtt = Duration::from_millis(30);
    p.loss = Loss::None;
    let arms = [
        Arm::Caltrop(TierId::T0),
        Arm::Caltrop(TierId::T3),
        Arm::Tls(Group::X25519MlKem768),
    ];
    let a = archive();
    let lab = Lab::start(
        a.clone(),
        &arms,
        &p,
        9,
        Clock::calibrate(),
        caltrop_quic::Tuning::default(),
    )
    .unwrap();
    let ca = lab.front.ca.ca_der().clone();
    for arm in arms {
        lab.begin(arm, &p).unwrap();
        let port = lab.front.tls_port;
        let (home, cdn, miss) = lab.rt.block_on(async {
            let home = get(port, "www.example.test", "/", &ca).await;
            let cdn = get(port, "cdn.example.test", "/big.bin?v=2", &ca).await;
            let miss = get(port, "www.example.test", "/nowhere", &ca).await;
            (home, cdn, miss)
        });
        let (report, link) = lab.end();
        assert_eq!(home.0, 200, "{}", arm.name());
        assert_eq!(home.2, b"<h1>home</h1>");
        // The original connection's Alt-Svc is gone; both cookies survive.
        assert!(!home.1.iter().any(|(k, _)| k == "alt-svc"));
        assert_eq!(home.1.iter().filter(|(k, _)| k == "set-cookie").count(), 2);
        assert_eq!(cdn.0, 200);
        assert_eq!(
            cdn.2, a.exchanges[1].body,
            "the fuzzy match serves the recorded body"
        );
        assert_eq!(miss.0, 404);
        assert_eq!(report.requests, 3);
        assert_eq!((report.misses, report.fuzzy), (1, 1));
        // One handshake per origin, each paying at least one emulated
        // round trip.
        assert_eq!(report.handshakes.len(), 2, "{:?}", report.handshakes);
        assert!(
            report.handshakes.iter().all(|h| h.ok && h.ms >= 30.0),
            "{:?}",
            report.handshakes
        );
        assert!(report.rx_bytes > 300_000);
        assert!(link.down.counts.delivered > 200);
        assert_eq!(link.drops(), 0);
        println!(
            "{}: handshakes {:?} ms, {} bytes down",
            arm.name(),
            report
                .handshakes
                .iter()
                .map(|h| h.ms.round())
                .collect::<Vec<_>>(),
            report.rx_bytes
        );
    }
}
