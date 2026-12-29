//! Floods a server with handshakes that never finish, the cheapest attack on
//! an expensive handshake. Every ClientHello is genuine, but the sockets that
//! send them throw away whatever comes back, as a sender with a forged source
//! address would never see it. A Retry therefore ends each attempt before any
//! key exchange, while a server that skips the Retry computes its first
//! flight and then holds the half-open handshake until its idle timeout.
//!
//!   caltrop-flood --server 127.0.0.1:4433 --bundle trust.bundle --tier 4 --rate 200
//!
//! Hellos leave from many loopback addresses (127.0.1.1 upward), so the
//! server's allowance per address does not cap the flood, and with an initial
//! window of 64,000 bytes, so even a Tier 4 ClientHello leaves whole instead
//! of waiting for acknowledgments that never come. The flood runs for
//! `--seconds` or until `--until-file` exists, and a summary goes to a CSV
//! and a sealed ledger in `--out`.

use caltrop_core::ledger::Ledger;
use caltrop_netem::record::{data_dir, now_ms, seal, slug, write_new};
use caltrop_quic::{baseline, bundle, Arm, CaltropClientConfig};
use quinn::{AsyncUdpSocket, Runtime as _, UdpPoller};
use std::fmt::Debug;
use std::io::{self, IoSliceMut};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

const HELP: &str = "Usage: caltrop-flood [options]
  --server ADDR        Caltrop endpoint of the server (default 127.0.0.1:4433)
  --baseline-port N    port of its TLS 1.3 baseline (default 4443)
  --bundle FILE        the server's trust bundle (default trust.bundle)
  --tier ARM           arm whose ClientHellos to send: 0, 0m, 1, 2, 3, 4 or tls
  --rate N             ClientHellos started per second (default 200)
  --seconds N          longest flood in seconds (default 60)
  --until-file FILE    also stop once FILE exists
  --addresses N        loopback source addresses to spread over (default 200)
  --label TEXT         name for the output files (default flood-ARM)
  --out DIR            where the CSV and the sealed ledger go (default data/flood)";

/// A socket that sends and never hears: every datagram that arrives is
/// read and dropped, so no acknowledgment, flight or Retry reaches the
/// connection.
#[derive(Debug)]
struct Deaf(Arc<dyn AsyncUdpSocket>);

impl AsyncUdpSocket for Deaf {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        self.0.clone().create_io_poller()
    }

    fn try_send(&self, transmit: &quinn::udp::Transmit) -> io::Result<()> {
        self.0.try_send(transmit)
    }

    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [quinn::udp::RecvMeta],
    ) -> Poll<io::Result<usize>> {
        loop {
            match self.0.poll_recv(cx, bufs, meta) {
                Poll::Ready(Ok(_)) => continue,
                other => return other,
            }
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.0.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        self.0.max_transmit_segments()
    }

    fn max_receive_segments(&self) -> usize {
        self.0.max_receive_segments()
    }

    fn may_fragment(&self) -> bool {
        self.0.may_fragment()
    }
}

fn deaf_endpoint(bind: SocketAddr) -> io::Result<quinn::Endpoint> {
    let runtime = caltrop_quic::timer::PreciseRuntime;
    let socket = runtime.wrap_udp_socket(std::net::UdpSocket::bind(bind)?)?;
    let mut ec = quinn::EndpointConfig::new(Arc::new(caltrop_quic::session::Sha3HmacKey::random()));
    ec.supported_versions(vec![caltrop_quic::keys::QUIC_V1]);
    quinn::Endpoint::new_with_abstract_socket(ec, None, Arc::new(Deaf(socket)), Arc::new(runtime))
}

/// The `i`th source address, 127.0.1.1 upward, skipping .0 and .255.
fn source(i: usize) -> SocketAddr {
    let third = 1 + (i / 254) as u8;
    let fourth = 1 + (i % 254) as u8;
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, third, fourth)), 0)
}

struct Args {
    server: SocketAddr,
    baseline_port: u16,
    bundle: PathBuf,
    arm: Arm,
    rate: f64,
    seconds: f64,
    until_file: Option<PathBuf>,
    addresses: usize,
    label: Option<String>,
    out: Option<PathBuf>,
}

fn parse() -> Result<Args, String> {
    let mut a = Args {
        server: "127.0.0.1:4433".parse().expect("valid default"),
        baseline_port: 4443,
        bundle: "trust.bundle".into(),
        arm: Arm::from_label("4").expect("Tier 4 exists"),
        rate: 200.0,
        seconds: 60.0,
        until_file: None,
        addresses: 200,
        label: None,
        out: None,
    };
    let mut it = std::env::args().skip(1);
    while let Some(flag) = it.next() {
        if flag == "--help" || flag == "-h" {
            println!("{HELP}");
            std::process::exit(0);
        }
        let mut val = || it.next().ok_or(format!("{flag} needs a value"));
        match flag.as_str() {
            "--server" => a.server = val()?.parse().map_err(|e| format!("--server: {e}"))?,
            "--baseline-port" => {
                a.baseline_port = val()?
                    .parse()
                    .map_err(|e| format!("--baseline-port: {e}"))?;
            }
            "--bundle" => a.bundle = val()?.into(),
            "--tier" => {
                let v = val()?;
                a.arm = Arm::from_label(&v).ok_or(format!("unknown arm {v}"))?;
            }
            "--rate" => a.rate = val()?.parse().map_err(|e| format!("--rate: {e}"))?,
            "--seconds" => a.seconds = val()?.parse().map_err(|e| format!("--seconds: {e}"))?,
            "--until-file" => a.until_file = Some(val()?.into()),
            "--addresses" => {
                a.addresses = val()?.parse().map_err(|e| format!("--addresses: {e}"))?;
            }
            "--label" => a.label = Some(val()?),
            "--out" => a.out = Some(val()?.into()),
            other => return Err(format!("unknown option {other}\n\n{HELP}")),
        }
    }
    if !(a.rate > 0.0 && a.rate <= 100_000.0) {
        return Err("--rate must be more than 0 and at most 100000".into());
    }
    if !(a.seconds > 0.0 && a.seconds <= 86_400.0) {
        return Err("--seconds must be more than 0 and at most 86400".into());
    }
    if a.addresses == 0 || a.addresses > 254 * 254 {
        return Err("--addresses must be 1 to 64516".into());
    }
    Ok(a)
}

fn fail(msg: impl std::fmt::Display) -> ! {
    eprintln!("caltrop-flood: {msg}");
    std::process::exit(1);
}

#[tokio::main]
async fn main() {
    let args = parse().unwrap_or_else(|e| fail(e));
    let text = std::fs::read_to_string(&args.bundle)
        .unwrap_or_else(|e| fail(format!("could not read {}: {e}", args.bundle.display())));
    let b = bundle::read(&text).unwrap_or_else(|e| fail(format!("refusing the trust bundle: {e}")));
    let tuning = caltrop_quic::Tuning {
        initial_window: Some(64_000),
    };
    let (config, target) = match args.arm {
        Arm::Caltrop(t) => (
            caltrop_quic::tuned_client_config(
                CaltropClientConfig {
                    offered: vec![t],
                    pin: None,
                    trust: Arc::new(b.trust),
                },
                tuning,
            ),
            args.server,
        ),
        Arm::Tls(g) => {
            let root = b
                .baseline_root
                .as_deref()
                .unwrap_or_else(|| fail("the bundle has no TLS 1.3 baseline"));
            (
                baseline::client_config(root, g, tuning).unwrap_or_else(|e| fail(e)),
                SocketAddr::new(args.server.ip(), args.baseline_port),
            )
        }
    };
    let endpoints: Vec<quinn::Endpoint> = (0..args.addresses)
        .map(|i| {
            deaf_endpoint(source(i))
                .unwrap_or_else(|e| fail(format!("could not bind {}: {e}", source(i))))
        })
        .collect();

    let started_ms = now_ms();
    let label = args
        .label
        .clone()
        .unwrap_or_else(|| format!("flood-{}", args.arm.label()));
    let mut ledger = Ledger::new();
    let _ = ledger.append(
        started_ms,
        "run.start",
        &format!(
            "label={} arm={} server={target} rate={} seconds={} addresses={} initial_window=64000 replies=dropped",
            slug(&label),
            args.arm.label(),
            args.rate,
            args.seconds,
            args.addresses
        ),
    );
    println!(
        "Flooding {target} with {} ClientHellos at {} per second from {} addresses.",
        args.arm.name(),
        args.rate,
        args.addresses
    );

    let begun = Arc::new(AtomicU64::new(0));
    let refused = Arc::new(AtomicU64::new(0));
    let start = Instant::now();
    let limit = Duration::from_secs_f64(args.seconds);
    let mut tick = tokio::time::interval(Duration::from_secs_f64(1.0 / args.rate));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Burst);
    let mut sent: u64 = 0;
    let mut stopped_by = "seconds";
    while start.elapsed() < limit {
        tick.tick().await;
        if sent.is_multiple_of(64) {
            if let Some(f) = &args.until_file {
                if f.exists() {
                    stopped_by = "until-file";
                    break;
                }
            }
        }
        let ep = endpoints[(sent as usize) % endpoints.len()].clone();
        let (cfg, begun, refused) = (config.clone(), begun.clone(), refused.clone());
        sent += 1;
        // Each hello is computed on a worker of its own, as an attacker
        // with many cores would, and its connection is kept until it times
        // out: dropping it at once would send a close that frees the
        // server's half-open handshake early.
        tokio::spawn(async move {
            match ep.connect_with(cfg, target, "caltrop.test") {
                Ok(connecting) => {
                    begun.fetch_add(1, Ordering::Relaxed);
                    let _ = connecting.await;
                }
                Err(_) => {
                    refused.fetch_add(1, Ordering::Relaxed);
                }
            }
        });
    }
    let elapsed = start.elapsed().as_secs_f64();
    // Let the last hellos leave before the summary.
    tokio::time::sleep(Duration::from_millis(500)).await;
    let begun = begun.load(Ordering::Relaxed);
    let refused = refused.load(Ordering::Relaxed);
    let line = format!(
        "scheduled={sent} started={begun} not_started={refused} seconds={elapsed:.3} achieved_rate={:.1} stopped_by={stopped_by}",
        begun as f64 / elapsed.max(1e-9)
    );
    println!("{line}");
    let _ = ledger.append(now_ms(), "run.summary", &line);
    let _ = ledger.append(
        now_ms(),
        "run.end",
        &format!("duration_ms={}", now_ms() - started_ms),
    );
    let csv = format!(
        "run_unix_ms,label,arm,server,rate,addresses,scheduled,started,not_started,seconds,achieved_rate\n{started_ms},{},{},{target},{},{},{sent},{begun},{refused},{elapsed:.3},{:.1}\n",
        slug(&label),
        args.arm.label(),
        args.rate,
        args.addresses,
        begun as f64 / elapsed.max(1e-9)
    );
    let (ledger_text, seal_key) = seal(&ledger).unwrap_or_else(|e| fail(e));
    let out_dir = args.out.clone().unwrap_or_else(|| data_dir("flood"));
    if let Err(e) = std::fs::create_dir_all(&out_dir) {
        fail(format!("could not create {}: {e}", out_dir.display()));
    }
    let base = format!("{}-{}", started_ms / 1000, slug(&label));
    for (name, body) in [
        (format!("{base}.csv"), csv),
        (format!("{base}.ledger"), ledger_text),
    ] {
        let p = out_dir.join(name);
        if let Err(e) = write_new(&p, body.as_bytes()) {
            fail(format!("could not write {}: {e}", p.display()));
        }
    }
    println!(
        "Sealed ledger in {} (seal key {seal_key})",
        out_dir.display()
    );
    for ep in &endpoints {
        ep.close(0u32.into(), b"");
    }
}
