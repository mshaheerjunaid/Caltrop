//! Record and replay with a real Chrome. A small two-origin site runs on
//! this machine; the recorder fetches it through Chrome, and the run then
//! loads it from the archive over a Caltrop tier and the TLS baseline.
//!
//! It starts Chrome, so `cargo test` skips it. Run it with
//! `cargo test -p caltrop-pageload --test chrome -- --ignored`; set
//! CALTROP_CHROME to a Chrome or Chromium executable if it is not installed
//! in the usual place.

use bytes::Bytes;
use caltrop_core::params::TierId;
use caltrop_netem::Profile;
use caltrop_pageload::certs::{LocalCa, Resolver};
use caltrop_pageload::front::RecorderOptions;
use caltrop_pageload::lab::Waits;
use caltrop_pageload::{chrome, record, run};
use caltrop_quic::baseline::Group;
use caltrop_quic::Arm;
use http_body_util::Full;
use hyper_util::rt::{TokioExecutor, TokioIo};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;

const PAGE: &str = r#"<!doctype html>
<html><head><title>Caltrop test page</title>
<link rel="stylesheet" href="https://cdn.example.test/style.css"></head>
<body><h1>Caltrop page-load test</h1>
<img src="https://cdn.example.test/picture.svg" width="480" height="240" alt="">
<p id="note">waiting</p>
<script>
fetch('/api?token=' + Math.random().toString(36).slice(2))
  .then((r) => r.text())
  .then((t) => { document.getElementById('note').textContent = t; });
</script>
</body></html>"#;

const STYLE: &str = "body { font-family: sans-serif; margin: 40px; } h1 { color: #1d4e89; }";

const PICTURE: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" width="480" height="240"><rect width="480" height="240" fill="#e8eef6"/><circle cx="240" cy="120" r="90" fill="#1d4e89"/></svg>"##;

fn origin_server(ca: Arc<LocalCa>) -> SocketAddr {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async move {
            let mut tls =
                rustls::ServerConfig::builder_with_provider(caltrop_pageload::ring_provider())
                    .with_safe_default_protocol_versions()
                    .unwrap()
                    .with_no_client_auth()
                    .with_cert_resolver(Arc::new(Resolver(ca)));
            tls.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
            let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls));
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            tx.send(listener.local_addr().unwrap()).unwrap();
            loop {
                let (tcp, _) = listener.accept().await.unwrap();
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let Ok(tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    let service = hyper::service::service_fn(
                        |req: http::Request<hyper::body::Incoming>| async move {
                            let host = req
                                .uri()
                                .host()
                                .map(str::to_string)
                                .or_else(|| {
                                    req.headers()
                                        .get("host")
                                        .and_then(|h| h.to_str().ok())
                                        .map(|h| h.split(':').next().unwrap_or("").to_string())
                                })
                                .unwrap_or_default();
                            let (ctype, body) = match (host.as_str(), req.uri().path()) {
                                ("www.example.test", "/") => ("text/html", PAGE.to_string()),
                                ("www.example.test", "/api") => {
                                    ("text/plain", "answered from the archive".to_string())
                                }
                                ("cdn.example.test", "/style.css") => {
                                    ("text/css", STYLE.to_string())
                                }
                                ("cdn.example.test", "/picture.svg") => {
                                    ("image/svg+xml", PICTURE.to_string())
                                }
                                _ => ("text/plain", String::new()),
                            };
                            let mut resp = http::Response::new(Full::new(Bytes::from(body)));
                            resp.headers_mut()
                                .insert("content-type", ctype.parse().unwrap());
                            resp.headers_mut()
                                .insert("cache-control", "max-age=3600".parse().unwrap());
                            Ok::<_, std::convert::Infallible>(resp)
                        },
                    );
                    let _ = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(tls), service)
                        .await;
                });
            }
        });
    });
    rx.recv().unwrap()
}

#[test]
#[ignore = "starts Chrome; run with --ignored"]
fn a_site_records_and_replays_in_chrome_over_caltrop_and_tls() {
    let exe = chrome::find(None).expect("set CALTROP_CHROME to a Chrome or Chromium executable");
    let ca = Arc::new(LocalCa::new().unwrap());
    let addr = origin_server(ca.clone());
    let tmp = std::env::temp_dir().join(format!("caltrop-pageload-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let options = chrome::Options {
        exe,
        show: false,
        tls_port: 0,
        http_port: 0,
        spki: String::new(),
        width: 1366,
        height: 768,
        extra: vec![],
    };
    let resolve: HashMap<String, SocketAddr> = ["www.example.test", "cdn.example.test"]
        .into_iter()
        .map(|h| (h.to_string(), addr))
        .collect();
    let archive = record::record(record::Plan {
        sites: vec!["https://www.example.test/".into()],
        out: tmp.join("archives"),
        name: "test".into(),
        chrome: options.clone(),
        options: RecorderOptions {
            resolve,
            extra_roots: vec![ca.ca_der().clone()],
        },
        check: true,
    })
    .unwrap();
    let a = caltrop_pageload::archive::Archive::read(&archive).unwrap();
    // The page, its stylesheet and picture, and the scripted request.
    assert!(
        a.exchanges.len() >= 4,
        "{:?}",
        a.exchanges.iter().map(|e| &e.url).collect::<Vec<_>>()
    );
    assert!(a.exchanges.iter().any(|e| e.url.contains("/api?token=")));

    let lab = Profile::named("lab").unwrap();
    run::run(run::Plan {
        archive,
        sites: None,
        arms: vec![Arm::Caltrop(TierId::T0), Arm::Tls(Group::X25519MlKem768)],
        profiles: vec![lab],
        loads: 2,
        warmup: 1,
        seed: 3,
        waits: Waits::default(),
        screenshots: true,
        out: tmp.join("pageloads"),
        chrome: options,
        tuning: caltrop_quic::Tuning::default(),
    })
    .unwrap();
    let dir = tmp.join("pageloads");
    let csv_path = std::fs::read_dir(&dir)
        .unwrap()
        .filter_map(|e| e.ok().map(|e| e.path()))
        .find(|p| {
            let n = p.file_name().unwrap().to_string_lossy().to_string();
            n.ends_with(".csv") && !n.ends_with("-summary.csv")
        })
        .unwrap();
    let csv = std::fs::read_to_string(&csv_path).unwrap();
    let header: Vec<&str> = run::CSV_HEADER.split(',').collect();
    let col = |name: &str| header.iter().position(|h| *h == name).unwrap();
    let rows: Vec<Vec<String>> = csv
        .lines()
        .skip(1)
        .map(|l| {
            let mut out = Vec::new();
            let mut cur = String::new();
            let mut quoted = false;
            for c in l.chars() {
                match c {
                    '"' => quoted = !quoted,
                    ',' if !quoted => out.push(std::mem::take(&mut cur)),
                    _ => cur.push(c),
                }
            }
            out.push(cur);
            out
        })
        .collect();
    assert_eq!(rows.len(), 6, "3 rounds of 2 arms");
    for r in &rows {
        assert_eq!(r[col("ok")], "true", "{r:?}");
        assert_eq!(
            r[col("misses")],
            "0",
            "the steady script must make the scripted URL repeat: {r:?}"
        );
        // Chrome may open connections of its own beside the page's two.
        let origins: usize = r[col("origins")].parse().unwrap();
        assert!(origins >= 2, "{r:?}");
        assert!(
            !r[col("lcp_ms")].is_empty() && !r[col("fcp_ms")].is_empty(),
            "{r:?}"
        );
    }
    let shots = std::fs::read_dir(&dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .find(|e| e.file_name().to_string_lossy().ends_with("-shots"))
        .map(|e| std::fs::read_dir(e.path()).unwrap().count())
        .unwrap_or(0);
    assert_eq!(shots, 2);
    let _ = std::fs::remove_dir_all(&tmp);
}
