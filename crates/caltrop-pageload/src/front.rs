//! The local front end: what Chrome connects to.
//!
//! Chrome's host resolver is told to send every HTTPS and HTTP connection
//! here, so the browser itself is unchanged. The front end terminates
//! Chrome's TLS with a certificate for whatever host was asked for, reads
//! each request, and passes it on:
//!
//! - when replaying, over a QUIC connection to the replay server across the
//!   emulated link, one connection per origin, made with the arm under test
//!   (a Caltrop tier or a TLS 1.3 baseline) the moment Chrome connects to
//!   that origin, as a browser's own handshake would start;
//! - when recording, to the real origin on the internet, keeping a copy of
//!   every exchange for the archive.
//!
//! One page load is one [`LoadSession`]: its origin connections, its
//! handshakes and its counts. Closing the session closes the connections
//! and returns what they carried.

use crate::archive::{origin, Exchange};
use crate::certs::{LocalCa, Resolver};
use crate::wire::{self, Headers, ResponseHead, MAX_REQUEST_BODY, MAX_RESPONSE_BODY};
use bytes::Bytes;
use http::{HeaderName, HeaderValue, Method, Request, Response, StatusCode};
use http_body::Frame;
use http_body_util::combinators::UnsyncBoxBody;
use http_body_util::{BodyExt as _, Full, Limited};
use hyper::body::Incoming;
use hyper_util::rt::{TokioExecutor, TokioIo};
use std::collections::HashMap;
use std::convert::Infallible;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::net::TcpListener;
use tokio::sync::OnceCell;

pub type Body = UnsyncBoxBody<Bytes, io::Error>;

fn full(status: StatusCode, text: &'static str) -> Response<Body> {
    let mut r = Response::new(
        Full::new(Bytes::from_static(text.as_bytes()))
            .map_err(|e: Infallible| match e {})
            .boxed_unsync(),
    );
    *r.status_mut() = status;
    r.headers_mut().insert(
        http::header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain"),
    );
    r
}

/// Request headers that belong to the hop between Chrome and the front
/// end, not to the request.
fn hop_by_hop(name: &str) -> bool {
    matches!(
        name,
        "connection"
            | "keep-alive"
            | "proxy-connection"
            | "transfer-encoding"
            | "upgrade"
            | "te"
            | "trailer"
            | "host"
            | "content-length"
    ) || name.starts_with(':')
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// One handshake made during a load.
#[derive(Clone, Debug)]
pub struct Handshake {
    pub origin: String,
    pub ms: f64,
    pub ok: bool,
    pub error: Option<String>,
}

/// What one load's connections carried, read when the session closes.
#[derive(Clone, Debug, Default)]
pub struct SessionReport {
    pub requests: u64,
    pub misses: u64,
    pub fuzzy: u64,
    pub errors: u64,
    pub handshakes: Vec<Handshake>,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    pub tx_datagrams: u64,
    pub rx_datagrams: u64,
    pub lost_packets: u64,
}

type OriginCell = Arc<OnceCell<Result<quinn::Connection, String>>>;

/// Everything one page load does on the far side of the front end.
pub struct LoadSession {
    endpoint: quinn::Endpoint,
    dial: SocketAddr,
    config: quinn::ClientConfig,
    server_name: String,
    origins: Mutex<HashMap<String, OriginCell>>,
    handshakes: Mutex<Vec<Handshake>>,
    requests: AtomicU64,
    misses: AtomicU64,
    fuzzy: AtomicU64,
    errors: AtomicU64,
    inflight: AtomicI64,
    last_activity: Mutex<Instant>,
}

impl LoadSession {
    pub fn new(
        endpoint: quinn::Endpoint,
        dial: SocketAddr,
        config: quinn::ClientConfig,
        server_name: &str,
    ) -> Arc<LoadSession> {
        Arc::new(LoadSession {
            endpoint,
            dial,
            config,
            server_name: server_name.to_string(),
            origins: Mutex::new(HashMap::new()),
            handshakes: Mutex::new(Vec::new()),
            requests: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            fuzzy: AtomicU64::new(0),
            errors: AtomicU64::new(0),
            inflight: AtomicI64::new(0),
            last_activity: Mutex::new(Instant::now()),
        })
    }

    fn touch(&self) {
        *lock(&self.last_activity) = Instant::now();
    }

    /// The origin's connection, made on first use. Every request for the
    /// origin waits on the same handshake.
    pub async fn connection(self: &Arc<Self>, origin: &str) -> Result<quinn::Connection, String> {
        let cell = lock(&self.origins)
            .entry(origin.to_string())
            .or_default()
            .clone();
        cell.get_or_init(|| async {
            let start = Instant::now();
            let result =
                match self
                    .endpoint
                    .connect_with(self.config.clone(), self.dial, &self.server_name)
                {
                    Ok(connecting) => connecting.await.map_err(|e| e.to_string()),
                    Err(e) => Err(e.to_string()),
                };
            lock(&self.handshakes).push(Handshake {
                origin: origin.to_string(),
                ms: start.elapsed().as_secs_f64() * 1000.0,
                ok: result.is_ok(),
                error: result.as_ref().err().cloned(),
            });
            result
        })
        .await
        .clone()
    }

    /// Starts the origin's handshake without waiting for it.
    pub fn warm(self: &Arc<Self>, origin: String) {
        let s = self.clone();
        tokio::spawn(async move {
            let _ = s.connection(&origin).await;
        });
    }

    async fn exchange(
        self: &Arc<Self>,
        req: wire::Request,
    ) -> Result<(ResponseHead, Bytes, quinn::RecvStream), String> {
        let o = origin(&req.url)
            .ok_or("request without an origin")?
            .to_string();
        let conn = self.connection(&o).await?;
        let (mut send, mut recv) = conn.open_bi().await.map_err(|e| e.to_string())?;
        send.write_all(&req.encode())
            .await
            .map_err(|e| e.to_string())?;
        send.finish().map_err(|e| e.to_string())?;
        let mut buf: Vec<u8> = Vec::new();
        loop {
            match recv
                .read_chunk(64 * 1024, true)
                .await
                .map_err(|e| e.to_string())?
            {
                Some(chunk) => buf.extend_from_slice(&chunk.bytes),
                None => return Err("the stream ended before the response head".into()),
            }
            if let Some((head, used)) = ResponseHead::decode_prefix(&buf)? {
                return Ok((head, Bytes::copy_from_slice(&buf[used..]), recv));
            }
        }
    }

    pub fn inflight(&self) -> i64 {
        self.inflight.load(Ordering::SeqCst)
    }

    pub fn idle_for(&self) -> Duration {
        lock(&self.last_activity).elapsed()
    }

    /// Closes every connection of the load and reports what they did.
    pub fn close(&self) -> SessionReport {
        let mut r = SessionReport {
            requests: self.requests.load(Ordering::SeqCst),
            misses: self.misses.load(Ordering::SeqCst),
            fuzzy: self.fuzzy.load(Ordering::SeqCst),
            errors: self.errors.load(Ordering::SeqCst),
            handshakes: lock(&self.handshakes).clone(),
            ..SessionReport::default()
        };
        for cell in lock(&self.origins).values() {
            if let Some(Ok(conn)) = cell.get() {
                let s = conn.stats();
                r.tx_bytes += s.udp_tx.bytes;
                r.rx_bytes += s.udp_rx.bytes;
                r.tx_datagrams += s.udp_tx.datagrams;
                r.rx_datagrams += s.udp_rx.datagrams;
                r.lost_packets += s.path.lost_packets;
                conn.close(0u32.into(), b"load done");
            }
        }
        r
    }
}

/// A response body read from a QUIC stream as Chrome consumes it.
struct QuicBody {
    first: Option<Bytes>,
    recv: quinn::RecvStream,
    left: u64,
    session: Arc<LoadSession>,
    done: bool,
}

impl QuicBody {
    fn finish(&mut self) {
        if !self.done {
            self.done = true;
            self.session.inflight.fetch_sub(1, Ordering::SeqCst);
            self.session.touch();
        }
    }
}

impl Drop for QuicBody {
    fn drop(&mut self) {
        self.finish();
    }
}

impl http_body::Body for QuicBody {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, io::Error>>> {
        let this = &mut *self;
        if let Some(b) = this.first.take() {
            if !b.is_empty() {
                this.left = this.left.saturating_sub(b.len() as u64);
                return Poll::Ready(Some(Ok(Frame::data(b))));
            }
        }
        if this.left == 0 {
            this.finish();
            return Poll::Ready(None);
        }
        let mut buf = vec![0u8; (this.left.min(64 * 1024)) as usize];
        let mut rb = tokio::io::ReadBuf::new(&mut buf);
        match tokio::io::AsyncRead::poll_read(Pin::new(&mut this.recv), cx, &mut rb) {
            Poll::Ready(Ok(())) => {
                let n = rb.filled().len();
                if n == 0 {
                    this.finish();
                    return Poll::Ready(Some(Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "the replay stream ended early",
                    ))));
                }
                this.left -= n as u64;
                buf.truncate(n);
                this.session.touch();
                Poll::Ready(Some(Ok(Frame::data(Bytes::from(buf)))))
            }
            Poll::Ready(Err(e)) => {
                this.finish();
                Poll::Ready(Some(Err(e)))
            }
            Poll::Pending => Poll::Pending,
        }
    }

    fn size_hint(&self) -> http_body::SizeHint {
        http_body::SizeHint::with_exact(self.left)
    }
}

/// Fetches pages from the real internet while recording.
pub struct Recorder {
    tls: Arc<rustls::ClientConfig>,
    resolve: HashMap<String, SocketAddr>,
    pub exchanges: Mutex<Vec<Exchange>>,
    h2: tokio::sync::Mutex<HashMap<String, hyper::client::conn::http2::SendRequest<Full<Bytes>>>>,
    inflight: AtomicI64,
    errors: AtomicU64,
    failures: Mutex<Vec<(String, String)>>,
    last_activity: Mutex<Instant>,
}

/// Where the recorder may send requests, and whom it trusts.
#[derive(Clone, Debug, Default)]
pub struct RecorderOptions {
    /// Hosts to send somewhere other than where DNS says, for tests and
    /// staging copies of a site.
    pub resolve: HashMap<String, SocketAddr>,
    /// Extra roots beyond the system's, for tests.
    pub extra_roots: Vec<rustls::pki_types::CertificateDer<'static>>,
}

impl Recorder {
    pub fn new(options: RecorderOptions) -> Result<Recorder, String> {
        let mut roots = rustls::RootCertStore::empty();
        let found = rustls_native_certs::load_native_certs();
        for c in found.certs {
            let _ = roots.add(c);
        }
        for c in options.extra_roots {
            roots.add(c).map_err(|e| e.to_string())?;
        }
        if roots.is_empty() {
            return Err("no trusted root certificates found on this system".into());
        }
        // TLS 1.2 as well as 1.3, as Chrome offers: some origins still speak
        // only TLS 1.2 and refuse a 1.3-only hello with a protocol_version alert.
        let mut tls = rustls::ClientConfig::builder_with_provider(crate::ring_provider())
            .with_safe_default_protocol_versions()
            .map_err(|e| e.to_string())?
            .with_root_certificates(roots)
            .with_no_client_auth();
        tls.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        Ok(Recorder {
            tls: Arc::new(tls),
            resolve: options.resolve,
            exchanges: Mutex::new(Vec::new()),
            h2: tokio::sync::Mutex::new(HashMap::new()),
            inflight: AtomicI64::new(0),
            errors: AtomicU64::new(0),
            failures: Mutex::new(Vec::new()),
            last_activity: Mutex::new(Instant::now()),
        })
    }

    pub fn inflight(&self) -> i64 {
        self.inflight.load(Ordering::SeqCst)
    }

    pub fn idle_for(&self) -> Duration {
        lock(&self.last_activity).elapsed()
    }

    pub fn errors(&self) -> u64 {
        self.errors.load(Ordering::SeqCst)
    }

    /// Each failed upstream request, as (URL, reason), in the order it failed.
    pub fn failures(&self) -> Vec<(String, String)> {
        lock(&self.failures).clone()
    }

    async fn connect(&self, host: &str, port: u16) -> Result<tokio::net::TcpStream, String> {
        let target = match self.resolve.get(host) {
            Some(a) => *a,
            None => tokio::net::lookup_host((host, port))
                .await
                .map_err(|e| format!("{host}: {e}"))?
                .next()
                .ok_or_else(|| format!("{host}: no address"))?,
        };
        tokio::time::timeout(
            Duration::from_secs(10),
            tokio::net::TcpStream::connect(target),
        )
        .await
        .map_err(|_| format!("{host}: connect timed out"))?
        .map_err(|e| format!("{host}: {e}"))
    }

    async fn fetch(&self, req: &wire::Request) -> Result<(u16, Headers, Vec<u8>), String> {
        let uri: http::Uri = req.url.parse().map_err(|_| "bad URL")?;
        let host = uri.host().ok_or("URL without a host")?.to_string();
        let https = uri.scheme_str() == Some("https");
        let port = uri.port_u16().unwrap_or(if https { 443 } else { 80 });
        let authority = uri
            .authority()
            .ok_or("URL without an authority")?
            .to_string();
        let path = uri
            .path_and_query()
            .map(|p| p.as_str())
            .unwrap_or("/")
            .to_string();
        let method = Method::from_bytes(req.method.as_bytes()).map_err(|_| "bad method")?;
        let build = |uri_text: &str, with_host: bool| -> Result<Request<Full<Bytes>>, String> {
            let mut b = Request::builder().method(method.clone()).uri(uri_text);
            if with_host {
                b = b.header(http::header::HOST, authority.as_str());
            }
            for (n, v) in &req.headers {
                if hop_by_hop(n) {
                    continue;
                }
                if let (Ok(n), Ok(v)) = (
                    HeaderName::from_bytes(n.as_bytes()),
                    HeaderValue::from_bytes(v),
                ) {
                    b = b.header(n, v);
                }
            }
            b.body(Full::new(Bytes::from(req.body.clone())))
                .map_err(|e| e.to_string())
        };
        let key = format!("{host}:{port}");
        let response = if https {
            let mut cached = self.h2.lock().await.get(&key).cloned();
            if let Some(s) = cached.as_mut() {
                if s.ready().await.is_err() {
                    cached = None;
                }
            }
            match cached {
                Some(mut s) => s
                    .send_request(build(&req.url, false)?)
                    .await
                    .map_err(|e| e.to_string())?,
                None => {
                    let tcp = self.connect(&host, port).await?;
                    let name = rustls::pki_types::ServerName::try_from(host.clone())
                        .map_err(|_| format!("{host} is not a valid server name"))?;
                    let tls = tokio_rustls::TlsConnector::from(self.tls.clone())
                        .connect(name, tcp)
                        .await
                        .map_err(|e| format!("{host}: {e}"))?;
                    let h2 = tls.get_ref().1.alpn_protocol() == Some(b"h2");
                    let io = TokioIo::new(tls);
                    if h2 {
                        let (mut s, conn) =
                            hyper::client::conn::http2::handshake(TokioExecutor::new(), io)
                                .await
                                .map_err(|e| e.to_string())?;
                        tokio::spawn(conn);
                        self.h2.lock().await.insert(key, s.clone());
                        s.send_request(build(&req.url, false)?)
                            .await
                            .map_err(|e| e.to_string())?
                    } else {
                        let (mut s, conn) = hyper::client::conn::http1::handshake(io)
                            .await
                            .map_err(|e| e.to_string())?;
                        tokio::spawn(conn);
                        s.send_request(build(&path, true)?)
                            .await
                            .map_err(|e| e.to_string())?
                    }
                }
            }
        } else {
            let tcp = self.connect(&host, port).await?;
            let (mut s, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
                .await
                .map_err(|e| e.to_string())?;
            tokio::spawn(conn);
            s.send_request(build(&path, true)?)
                .await
                .map_err(|e| e.to_string())?
        };
        let status = response.status().as_u16();
        let mut headers: Headers = Vec::new();
        for (n, v) in response.headers() {
            headers.push((n.as_str().to_string(), v.as_bytes().to_vec()));
        }
        let body = tokio::time::timeout(
            Duration::from_secs(60),
            Limited::new(response.into_body(), MAX_RESPONSE_BODY).collect(),
        )
        .await
        .map_err(|_| "the response body took over 60 s".to_string())?
        .map_err(|e| e.to_string())?
        .to_bytes()
        .to_vec();
        Ok((status, headers, body))
    }
}

/// Where requests go after the front end.
#[derive(Clone)]
pub enum Upstream {
    Replay,
    Record(Arc<Recorder>),
}

/// The front end's two listeners and its current load.
pub struct FrontEnd {
    pub tls_port: u16,
    pub http_port: u16,
    pub ca: Arc<LocalCa>,
    upstream: Upstream,
    session: RwLock<Option<Arc<LoadSession>>>,
}

impl FrontEnd {
    /// Binds both listeners on the loopback interface and starts serving.
    pub async fn start(upstream: Upstream) -> io::Result<Arc<FrontEnd>> {
        let ca = Arc::new(LocalCa::new().map_err(io::Error::other)?);
        // The browser and the front end always agree on TLS 1.3, so replays
        // do not depend on which version an origin happened to speak.
        let mut tls = rustls::ServerConfig::builder_with_provider(crate::ring_provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(io::Error::other)?
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(Resolver(ca.clone())));
        tls.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls));
        let secure = TcpListener::bind("127.0.0.1:0").await?;
        let plain = TcpListener::bind("127.0.0.1:0").await?;
        let fe = Arc::new(FrontEnd {
            tls_port: secure.local_addr()?.port(),
            http_port: plain.local_addr()?.port(),
            ca,
            upstream,
            session: RwLock::new(None),
        });
        let f = fe.clone();
        tokio::spawn(async move {
            while let Ok((tcp, _)) = secure.accept().await {
                let (f, acceptor) = (f.clone(), acceptor.clone());
                tokio::spawn(async move {
                    let _ = tcp.set_nodelay(true);
                    let Ok(stream) = acceptor.accept(tcp).await else {
                        return;
                    };
                    if let Some(sni) = stream.get_ref().1.server_name() {
                        if let Some(s) = f.session() {
                            s.warm(format!("https://{}", sni.to_ascii_lowercase()));
                        }
                    }
                    f.serve(TokioIo::new(stream), "https").await;
                });
            }
        });
        let f = fe.clone();
        tokio::spawn(async move {
            while let Ok((tcp, _)) = plain.accept().await {
                let f = f.clone();
                tokio::spawn(async move {
                    let _ = tcp.set_nodelay(true);
                    f.serve(TokioIo::new(tcp), "http").await;
                });
            }
        });
        Ok(fe)
    }

    async fn serve<I>(self: Arc<Self>, io: TokioIo<I>, scheme: &'static str)
    where
        I: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        let f = self.clone();
        let service = hyper::service::service_fn(move |req| {
            let f = f.clone();
            async move { Ok::<_, Infallible>(f.handle(req, scheme).await) }
        });
        let mut builder = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new());
        builder.http2().max_concurrent_streams(256);
        let _ = builder.serve_connection(io, service).await;
    }

    /// Starts a load: requests from now on go to `session`.
    pub fn begin(&self, session: Arc<LoadSession>) {
        *self.session.write().unwrap_or_else(|e| e.into_inner()) = Some(session);
    }

    /// Ends the load and reports it.
    pub fn end(&self) -> Option<SessionReport> {
        let s = self
            .session
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        s.map(|s| s.close())
    }

    pub fn session(&self) -> Option<Arc<LoadSession>> {
        self.session
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Requests still being answered, and how long since anything moved.
    pub fn activity(&self) -> (i64, Duration) {
        match &self.upstream {
            Upstream::Record(r) => (r.inflight(), r.idle_for()),
            Upstream::Replay => match self.session() {
                Some(s) => (s.inflight(), s.idle_for()),
                None => (0, Duration::from_secs(3600)),
            },
        }
    }

    async fn handle(
        self: Arc<Self>,
        req: Request<Incoming>,
        scheme: &'static str,
    ) -> Response<Body> {
        if req.method() == Method::CONNECT || req.headers().contains_key(http::header::UPGRADE) {
            return full(StatusCode::NOT_IMPLEMENTED, "upgrades are not replayed");
        }
        let authority = req
            .uri()
            .authority()
            .map(|a| a.as_str().to_string())
            .or_else(|| {
                req.headers()
                    .get(http::header::HOST)
                    .and_then(|h| h.to_str().ok())
                    .map(str::to_string)
            });
        let Some(authority) = authority else {
            return full(StatusCode::BAD_REQUEST, "no host");
        };
        let authority = authority.to_ascii_lowercase();
        let default_port = if scheme == "https" { ":443" } else { ":80" };
        let authority = authority
            .strip_suffix(default_port)
            .unwrap_or(&authority)
            .to_string();
        let path = req
            .uri()
            .path_and_query()
            .map(|p| p.as_str())
            .unwrap_or("/")
            .to_string();
        let method = req.method().as_str().to_string();
        let mut headers: Headers = Vec::new();
        for (n, v) in req.headers() {
            if !hop_by_hop(n.as_str()) {
                headers.push((n.as_str().to_string(), v.as_bytes().to_vec()));
            }
        }
        let body = match Limited::new(req.into_body(), MAX_REQUEST_BODY)
            .collect()
            .await
        {
            Ok(b) => b.to_bytes().to_vec(),
            Err(_) => return full(StatusCode::PAYLOAD_TOO_LARGE, "request body too large"),
        };
        let request = wire::Request {
            method,
            url: format!("{scheme}://{authority}{path}"),
            headers,
            body,
        };
        match &self.upstream {
            Upstream::Replay => self.replay(request).await,
            Upstream::Record(r) => record(r, request).await,
        }
    }

    async fn replay(&self, request: wire::Request) -> Response<Body> {
        let Some(session) = self.session() else {
            return full(StatusCode::SERVICE_UNAVAILABLE, "no load in progress");
        };
        session.requests.fetch_add(1, Ordering::SeqCst);
        session.inflight.fetch_add(1, Ordering::SeqCst);
        session.touch();
        let head_only = request.method == "HEAD";
        match session.exchange(request).await {
            Ok((head, first, recv)) => {
                if head.flags & wire::FLAG_MISS != 0 {
                    session.misses.fetch_add(1, Ordering::SeqCst);
                }
                if head.flags & wire::FLAG_FUZZY != 0 {
                    session.fuzzy.fetch_add(1, Ordering::SeqCst);
                }
                let left = if head_only { 0 } else { head.body_len };
                let body = QuicBody {
                    first: Some(first),
                    recv,
                    left,
                    session: session.clone(),
                    done: false,
                };
                build(head.status, &head.headers, body.boxed_unsync())
            }
            Err(_) => {
                session.errors.fetch_add(1, Ordering::SeqCst);
                session.inflight.fetch_sub(1, Ordering::SeqCst);
                session.touch();
                full(StatusCode::BAD_GATEWAY, "the replay connection failed")
            }
        }
    }
}

fn build(status: u16, headers: &Headers, body: Body) -> Response<Body> {
    let mut r = Response::new(body);
    *r.status_mut() = StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_GATEWAY);
    let h = r.headers_mut();
    for (n, v) in headers {
        if crate::replay::dropped_header(n) && n != "content-length" {
            continue;
        }
        if let (Ok(n), Ok(v)) = (
            HeaderName::from_bytes(n.as_bytes()),
            HeaderValue::from_bytes(v),
        ) {
            h.append(n, v);
        }
    }
    r
}

async fn record(r: &Arc<Recorder>, request: wire::Request) -> Response<Body> {
    r.inflight.fetch_add(1, Ordering::SeqCst);
    *lock(&r.last_activity) = Instant::now();
    let result = r.fetch(&request).await;
    let response = match result {
        Ok((status, headers, body)) => {
            let mut out_headers: Headers = headers
                .iter()
                .filter(|(n, _)| !crate::replay::dropped_header(n))
                .cloned()
                .collect();
            if crate::replay::has_body_length(status) {
                out_headers.push(("content-length".into(), body.len().to_string().into_bytes()));
            }
            let bytes = Bytes::from(body.clone());
            lock(&r.exchanges).push(Exchange {
                method: request.method.clone(),
                url: request.url.clone(),
                request_headers: request.headers.clone(),
                request_body: request.body.clone(),
                status,
                headers,
                body,
            });
            build(
                status,
                &out_headers,
                Full::new(bytes)
                    .map_err(|e: Infallible| match e {})
                    .boxed_unsync(),
            )
        }
        Err(e) => {
            r.errors.fetch_add(1, Ordering::SeqCst);
            lock(&r.failures).push((request.url.clone(), e));
            full(StatusCode::BAD_GATEWAY, "the origin could not be reached")
        }
    };
    r.inflight.fetch_sub(1, Ordering::SeqCst);
    *lock(&r.last_activity) = Instant::now();
    response
}
