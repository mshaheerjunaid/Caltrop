//! Tiltyard, the control room for Caltrop.
//!
//! A small web application served on the loopback interface only. It opens in
//! an app window of Edge on Windows and in the default browser elsewhere.
//! Every number it shows comes from the real code: handshakes run through
//! `caltrop-core`, break drills hand an attacker the keys of the broken
//! families and run the handshake again, and ledgers are verified by
//! recomputing their hash chains and seals.
//!
//! The server is built to be safe on a shared machine:
//!
//! - it binds 127.0.0.1 and refuses any other address;
//! - every API call needs a 256-bit session token that only the launch URL
//!   carries, in its fragment, so it never reaches a log or a referrer. The
//!   browser that `open_window` starts has that URL on its command line,
//!   which other accounts may be able to read; `--no-open` avoids that;
//! - the Host header must name this loopback port, which defeats DNS
//!   rebinding, and a cross-site Origin or Sec-Fetch-Site is refused;
//! - responses carry a strict Content-Security-Policy with no inline code,
//!   and all assets are compiled into the binary, so nothing is ever read
//!   from a path a request names;
//! - heavy work runs on a bounded pool, so a flood of requests cannot
//!   starve the machine.

mod api;
mod networks;

use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::{header, HeaderValue, Method, Response, StatusCode};
use axum::middleware::{self, Next};
use axum::routing::{get, post};
use axum::Router;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use subtle::ConstantTimeEq;

const INDEX: &str = include_str!("../assets/index.html");
const APP_JS: &str = include_str!("../assets/app.js");
const APP_CSS: &str = include_str!("../assets/app.css");
/// Tiltyard's seal at the sizes the page uses: the masthead, the loader,
/// the bar and the window icons.
const BRAND: [(&str, &[u8]); 4] = [
    (
        "tiltyard-seal-512.png",
        include_bytes!("../assets/brand/tiltyard-seal-512.png"),
    ),
    (
        "tiltyard-seal-192.png",
        include_bytes!("../assets/brand/tiltyard-seal-192.png"),
    ),
    (
        "tiltyard-seal-96.png",
        include_bytes!("../assets/brand/tiltyard-seal-96.png"),
    ),
    (
        "tiltyard-seal-64.png",
        include_bytes!("../assets/brand/tiltyard-seal-64.png"),
    ),
];
const FONTS: [(&str, &[u8]); 5] = [
    (
        "marcellus-400.woff2",
        include_bytes!("../assets/fonts/marcellus-latin-400-normal.woff2"),
    ),
    (
        "alegreya-400.woff2",
        include_bytes!("../assets/fonts/alegreya-sans-latin-400-normal.woff2"),
    ),
    (
        "alegreya-400-italic.woff2",
        include_bytes!("../assets/fonts/alegreya-sans-latin-400-italic.woff2"),
    ),
    (
        "alegreya-500.woff2",
        include_bytes!("../assets/fonts/alegreya-sans-latin-500-normal.woff2"),
    ),
    (
        "alegreya-700.woff2",
        include_bytes!("../assets/fonts/alegreya-sans-latin-700-normal.woff2"),
    ),
];

const HELP: &str = "\
Usage: tiltyard [--port N] [--no-open]

Serves the Caltrop control room on 127.0.0.1 only and opens it in a window.

  --port N     listen on this port instead of a free one
  --no-open    print the address, session token included, instead of opening it";

const CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; \
                   img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'none'; \
                   frame-ancestors 'none'";

pub struct Gate {
    token: String,
    hosts: [String; 2],
    origins: [String; 2],
}

fn header_str(req: &Request, name: header::HeaderName) -> Option<&str> {
    req.headers().get(name).and_then(|v| v.to_str().ok())
}

fn refuse(status: StatusCode, why: &'static str) -> Response<Body> {
    let mut r = Response::new(Body::from(why));
    *r.status_mut() = status;
    r
}

/// Why a request is refused, if it is. Checked before any handler runs.
fn refusal(gate: &Gate, req: &Request) -> Option<(StatusCode, &'static str)> {
    let host_ok = header_str(req, header::HOST).is_some_and(|h| gate.hosts.iter().any(|a| a == h));
    if !host_ok {
        return Some((StatusCode::MISDIRECTED_REQUEST, "unexpected host"));
    }
    if let Some(origin) = header_str(req, header::ORIGIN) {
        if !gate.origins.iter().any(|o| o == origin) {
            return Some((StatusCode::FORBIDDEN, "cross-origin request"));
        }
    }
    if header_str(req, header::HeaderName::from_static("sec-fetch-site")) == Some("cross-site") {
        return Some((StatusCode::FORBIDDEN, "cross-site request"));
    }
    if !matches!(*req.method(), Method::GET | Method::POST) {
        return Some((StatusCode::METHOD_NOT_ALLOWED, "method not allowed"));
    }
    if req.uri().path().starts_with("/api/") {
        let presented =
            header_str(req, header::HeaderName::from_static("x-tiltyard-token")).unwrap_or("");
        let ok: bool = presented.as_bytes().ct_eq(gate.token.as_bytes()).into();
        if !ok {
            return Some((StatusCode::UNAUTHORIZED, "missing or wrong session token"));
        }
    }
    None
}

/// The single checkpoint every request passes through. Refusals carry the
/// same security headers as every other response.
async fn guard(State(gate): State<Arc<Gate>>, req: Request, next: Next) -> Response<Body> {
    let api = req.uri().path().starts_with("/api/");
    let mut resp = match refusal(&gate, &req) {
        Some((status, why)) => refuse(status, why),
        None => next.run(req).await,
    };
    let h = resp.headers_mut();
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(CSP),
    );
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.insert(
        "cross-origin-opener-policy",
        HeaderValue::from_static("same-origin"),
    );
    h.insert(
        "cross-origin-resource-policy",
        HeaderValue::from_static("same-origin"),
    );
    h.insert(
        "cross-origin-embedder-policy",
        HeaderValue::from_static("require-corp"),
    );
    h.insert(
        "permissions-policy",
        HeaderValue::from_static(
            "camera=(), microphone=(), geolocation=(), usb=(), serial=(), payment=()",
        ),
    );
    if api {
        h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    resp
}

fn asset(content_type: &'static str, body: &'static [u8]) -> Response<Body> {
    let mut r = Response::new(Body::from(body));
    r.headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    r
}

async fn brand(axum::extract::Path(name): axum::extract::Path<String>) -> Response<Body> {
    match BRAND.iter().find(|(n, _)| *n == name) {
        Some((_, bytes)) => asset("image/png", bytes),
        None => refuse(StatusCode::NOT_FOUND, "no such image"),
    }
}

async fn font(axum::extract::Path(name): axum::extract::Path<String>) -> Response<Body> {
    match FONTS.iter().find(|(n, _)| *n == name) {
        Some((_, bytes)) => asset("font/woff2", bytes),
        None => refuse(StatusCode::NOT_FOUND, "no such font"),
    }
}

fn random_token() -> String {
    use rand::TryRng as _;
    let mut b = [0u8; 32];
    rand::rngs::SysRng
        .try_fill_bytes(&mut b)
        .expect("the system generator works");
    caltrop_core::ledger::to_hex(&b)
}

fn open_window(url: &str) {
    // An app-mode Edge window has no address bar or tabs, so Tiltyard looks
    // like a desktop application. Elsewhere the default browser opens it.
    let result = if cfg!(windows) {
        std::process::Command::new("cmd")
            .args(["/C", "start", "", "msedge", &format!("--app={url}")])
            .spawn()
    } else if cfg!(target_os = "macos") {
        std::process::Command::new("open").arg(url).spawn()
    } else {
        std::process::Command::new("xdg-open").arg(url).spawn()
    };
    if result.is_err() {
        println!("Open this address in a browser: {url}");
    }
}

fn repo_root() -> PathBuf {
    // The launcher runs from the repository root; fall back to the binary's
    // ancestors so a direct run from target/release still finds data/.
    let cwd = std::env::current_dir().unwrap_or_default();
    if cwd.join("data").is_dir() {
        return cwd;
    }
    std::env::current_exe()
        .ok()
        .and_then(|p| {
            p.ancestors()
                .find(|a| a.join("data").is_dir())
                .map(PathBuf::from)
        })
        .unwrap_or(cwd)
}

#[tokio::main]
async fn main() {
    let mut port: u16 = 0;
    let mut open = true;
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--port" => match args.next().and_then(|v| v.parse().ok()) {
                Some(p) => port = p,
                None => {
                    eprintln!("--port needs a number");
                    std::process::exit(2);
                }
            },
            "--no-open" => open = false,
            "--help" | "-h" => {
                println!("{HELP}");
                return;
            }
            other => {
                eprintln!("Unknown option {other}");
                std::process::exit(2);
            }
        }
    }
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let listener = match tokio::net::TcpListener::bind(addr).await {
        Ok(l) => l,
        Err(e) => {
            eprintln!("Could not listen on {addr}: {e}");
            std::process::exit(1);
        }
    };
    let local = listener.local_addr().expect("bound address");
    if !local.ip().is_loopback() {
        eprintln!("Refusing to serve on a non-loopback address");
        std::process::exit(1);
    }
    println!("Preparing the engine: a fresh test PKI with five landmark families...");
    let engine = Arc::new(api::Engine::new(repo_root()));
    let token = random_token();
    let p = local.port();
    let gate = Arc::new(Gate {
        token: token.clone(),
        hosts: [format!("127.0.0.1:{p}"), format!("localhost:{p}")],
        origins: [
            format!("http://127.0.0.1:{p}"),
            format!("http://localhost:{p}"),
        ],
    });

    let app = Router::new()
        .route(
            "/",
            get(|| async { asset("text/html; charset=utf-8", INDEX.as_bytes()) }),
        )
        .route(
            "/app.js",
            get(|| async { asset("text/javascript; charset=utf-8", APP_JS.as_bytes()) }),
        )
        .route(
            "/app.css",
            get(|| async { asset("text/css; charset=utf-8", APP_CSS.as_bytes()) }),
        )
        .route("/brand/{name}", get(brand))
        .route(
            "/favicon.ico",
            get(|| async { asset("image/png", BRAND[3].1) }),
        )
        .route("/fonts/{name}", get(font))
        .route("/api/registry", get(api::registry))
        .route("/api/handshake", post(api::handshake))
        .route("/api/expect", post(api::expect))
        .route("/api/drill", post(api::drill))
        .route("/api/ledgers", get(api::ledgers))
        .route("/api/ledgers/{dir}/{name}", get(api::ledger_file))
        .route("/api/ledger/verify", post(api::verify_ledger))
        .route("/api/field", get(api::field))
        .route("/api/results", get(api::results))
        .route("/api/networks", get(networks::networks))
        .route("/api/shot", get(networks::shot))
        .route("/api/primer", get(api::primer))
        .with_state(engine)
        .layer(axum::extract::DefaultBodyLimit::max(api::MAX_BODY))
        .layer(middleware::from_fn_with_state(gate, guard));

    let url = format!("http://127.0.0.1:{p}/#{token}");
    println!("Tiltyard is running at http://127.0.0.1:{p}/ (loopback only).");
    if open {
        open_window(&url);
    } else {
        println!("Session address (keep it private): {url}");
    }
    let shutdown = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    if let Err(e) = axum::serve(listener, app)
        .with_graceful_shutdown(shutdown)
        .await
    {
        eprintln!("Server error: {e}");
    }
}
