//! Timings behind the paper's computation claims.
//!
//! Three groups of measurements run in rounds. In each round every algorithm
//! generates a key pair and runs its other operations once, every tier
//! completes one in-memory handshake, as does the TLS 1.3 baseline of the
//! field runs, and in capacity windows a crowd of
//! handshakes reaches one server at once, through the same lane a QUIC server
//! uses, to count how many it completes per second with and without batch
//! signing. Each group runs in an order shuffled afresh from a recorded seed
//! so slow drift on the machine (heat, a background job) spreads over
//! everything instead of landing on one subject. Warm-up rounds run first and
//! are not counted. Every median comes with its 95% bootstrap interval, the
//! form in which the paper reports timings. Results go to data/benchmarks as
//! a text report, a summary CSV, a CSV of every counted sample and a ledger
//! sealed with ML-DSA-87 that also fixes the samples file's hash, and an
//! existing file is never overwritten.

use caltrop_core::alg::{self, KemAlg, SigAlg};
use caltrop_core::ledger::Ledger;
use caltrop_core::params::TierId;
use caltrop_core::stats::{self, shuffle};
use caltrop_core::testing::TestPki;
use caltrop_core::{Client, ClientConfig, Server, ServerConfig};
use caltrop_netem::record::{count, data_dir, digest, now_ms, seal, stamps, write_new};
use caltrop_quic::baseline::{self, BaselinePki, Group};
use caltrop_quic::lane;
use rand::SeedableRng as _;
use rustls::pki_types::ServerName;
use rustls::quic::Space;
use std::fmt::Write as _;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

/// The capacity subject for Tier 4 with batch signing on.
const BATCHED: &str = "Tier 4 with batch signing";

/// The baseline of the field runs, X25519MLKEM768 with a two-certificate
/// ECDSA P-256 chain, measured like the tiers: rustls in its QUIC mode with
/// no transport around it, so its bytes are the handshake messages QUIC
/// carries in CRYPTO frames, and, like the tiers, with empty transport
/// parameters.
const TLS: &str = "TLS 1.3 X25519MLKEM768";

#[derive(Clone)]
struct TlsArm {
    client: Arc<rustls::ClientConfig>,
    server: Arc<rustls::ServerConfig>,
    name: ServerName<'static>,
}

impl TlsArm {
    fn generate() -> Result<TlsArm, String> {
        let pki = BaselinePki::generate("caltrop.test")?;
        Ok(TlsArm {
            client: Arc::new(baseline::rustls_client_config(
                &pki.root,
                Group::X25519MlKem768,
            )?),
            server: Arc::new(pki.rustls_server_config()?),
            name: ServerName::try_from("caltrop.test").map_err(|e| e.to_string())?,
        })
    }

    /// A client, which computes its key share as it starts.
    fn client(&self) -> Result<rustls::quic::ClientConnection, String> {
        rustls::quic::ClientConnection::new(
            self.client.clone(),
            rustls::quic::Version::V1,
            self.name.clone(),
            Vec::new(),
        )
        .map_err(|e| format!("{TLS}: {e}"))
    }

    fn server(&self) -> Result<rustls::quic::ServerConnection, String> {
        rustls::quic::ServerConnection::new(
            self.server.clone(),
            rustls::quic::Version::V1,
            Vec::new(),
        )
        .map_err(|e| format!("{TLS}: {e}"))
    }
}

/// Handshake bytes in the packet-number spaces that would carry them.
type Flight = Vec<(Space, Vec<u8>)>;

/// Everything an endpoint would now put in CRYPTO frames, split where its
/// keys change; `space` follows the endpoint from one call to the next.
fn drain(
    space: &mut Space,
    mut write: impl FnMut(&mut Vec<u8>) -> Option<rustls::quic::KeyChange>,
) -> Flight {
    let mut parts: Flight = vec![(*space, Vec::new())];
    loop {
        let buf = &mut parts.last_mut().expect("never empty").1;
        let before = buf.len();
        match write(buf) {
            Some(rustls::quic::KeyChange::Handshake { .. }) => *space = Space::Handshake,
            Some(rustls::quic::KeyChange::OneRtt { .. }) => *space = Space::ApplicationData,
            None if buf.len() == before => break,
            None => continue,
        }
        parts.push((*space, Vec::new()));
    }
    parts.retain(|(_, b)| !b.is_empty());
    parts
}

fn flight_len(f: &Flight) -> usize {
    f.iter().map(|(_, b)| b.len()).sum()
}

/// Hands every part of `flight` to the reading endpoint in its own space.
fn feed(
    flight: &Flight,
    mut read: impl FnMut(&[u8], Space) -> Result<(), rustls::Error>,
) -> Result<(), String> {
    for (space, bytes) in flight {
        read(bytes, *space).map_err(tls_err)?;
    }
    Ok(())
}

fn tls_err(e: rustls::Error) -> String {
    format!("{TLS}: {e}")
}

struct Options {
    iterations: usize,
    warmup: usize,
    algorithms: bool,
    handshakes: bool,
    capacity: bool,
    windows: usize,
    connections: usize,
    out: PathBuf,
    write: bool,
    allow_debug: bool,
    seed: Option<u64>,
}

const HELP: &str = "Usage: caltrop-bench [options]

  --iterations N   counted rounds (default 30)
  --warmup N       uncounted rounds first (default 3)
  --only WHAT      algorithms, handshakes or capacity (default all three)
  --windows N      counted capacity windows per tier, after one warm-up (default 5)
  --connections N  handshakes reaching the server at once in a window
                   (default 8 per core, from 16 to 64)
  --seed N         seed for the round order (default: the start time)
  --out DIR        where dated results go (default data/benchmarks)
  --no-write       print only
  --allow-debug    run in a debug build, whose timings mean nothing";

fn parse() -> Result<Options, String> {
    let mut o = Options {
        iterations: 30,
        warmup: 3,
        algorithms: true,
        handshakes: true,
        capacity: true,
        windows: 5,
        connections: (8 * lane::width()).clamp(16, 64),
        out: data_dir("benchmarks"),
        write: true,
        allow_debug: false,
        seed: None,
    };
    let mut it = std::env::args().skip(1);
    while let Some(flag) = it.next() {
        let mut val = || it.next().ok_or(format!("{flag} needs a value"));
        match flag.as_str() {
            "--iterations" => {
                o.iterations = val()?.parse().map_err(|e| format!("--iterations: {e}"))?
            }
            "--warmup" => o.warmup = val()?.parse().map_err(|e| format!("--warmup: {e}"))?,
            "--only" => {
                let what = val()?;
                (o.algorithms, o.handshakes, o.capacity) = match what.as_str() {
                    "algorithms" => (true, false, false),
                    "handshakes" => (false, true, false),
                    "capacity" => (false, false, true),
                    other => {
                        return Err(format!(
                            "--only takes algorithms, handshakes or capacity, not {other}"
                        ))
                    }
                };
            }
            "--windows" => o.windows = val()?.parse().map_err(|e| format!("--windows: {e}"))?,
            "--connections" => {
                o.connections = val()?.parse().map_err(|e| format!("--connections: {e}"))?
            }
            "--seed" => o.seed = Some(val()?.parse().map_err(|e| format!("--seed: {e}"))?),
            "--out" => o.out = val()?.into(),
            "--no-write" => o.write = false,
            "--allow-debug" => o.allow_debug = true,
            "--help" | "-h" => {
                println!("{HELP}");
                std::process::exit(0);
            }
            other => return Err(format!("unknown option {other}\n\n{HELP}")),
        }
    }
    if o.iterations == 0 || o.iterations > 100_000 || o.warmup > 10_000 {
        return Err("--iterations must be 1 to 100000 and --warmup at most 10000".into());
    }
    if !(1..=1_000).contains(&o.windows) || !(2..=256).contains(&o.connections) {
        return Err("--windows must be 1 to 1000 and --connections 2 to 256".into());
    }
    Ok(o)
}

/// Summary statistics of one series, in the series' own unit.
#[derive(Clone, Copy, Debug, PartialEq)]
struct Stats {
    n: usize,
    median: f64,
    p10: f64,
    p90: f64,
    mean: f64,
    min: f64,
    max: f64,
}

/// Nearest-rank percentile of sorted values, `q` between 0 and 1.
fn percentile(sorted: &[f64], q: f64) -> f64 {
    let rank = (q * sorted.len() as f64).ceil() as usize;
    sorted[rank.clamp(1, sorted.len()) - 1]
}

fn summarise(values: &[f64]) -> Option<Stats> {
    if values.is_empty() {
        return None;
    }
    let mut v = values.to_vec();
    v.sort_by(|a, b| a.total_cmp(b));
    let n = v.len();
    let median = if n % 2 == 1 {
        v[n / 2]
    } else {
        (v[n / 2 - 1] + v[n / 2]) / 2.0
    };
    Some(Stats {
        n,
        median,
        p10: percentile(&v, 0.10),
        p90: percentile(&v, 0.90),
        mean: v.iter().sum::<f64>() / n as f64,
        min: v[0],
        max: v[n - 1],
    })
}

/// A named series of samples, kept in the order subjects were first seen.
#[derive(Default)]
struct Series {
    rows: Vec<(String, String, String, &'static str, Vec<f64>)>,
}

impl Series {
    fn push(&mut self, group: &str, subject: &str, measure: &str, unit: &'static str, value: f64) {
        match self
            .rows
            .iter_mut()
            .find(|(g, s, m, _, _)| g == group && s == subject && m == measure)
        {
            Some(row) => row.4.push(value),
            None => self.rows.push((
                group.into(),
                subject.into(),
                measure.into(),
                unit,
                vec![value],
            )),
        }
    }
}

fn ms_since(t: Instant) -> f64 {
    t.elapsed().as_secs_f64() * 1000.0
}

#[derive(Clone, Copy)]
enum Subject {
    Kem(KemAlg),
    Sig(SigAlg),
}

fn algorithm_round<R: rand::CryptoRng>(
    order: &[Subject],
    rng: &mut R,
    series: Option<&mut Series>,
) -> Result<(), String> {
    let mut local = Series::default();
    for s in order {
        match *s {
            Subject::Kem(a) => {
                let t = Instant::now();
                let kp = alg::kem_keygen(a, rng);
                let keygen = ms_since(t);
                let t = Instant::now();
                let (ct, ss) = alg::kem_encapsulate(a, &kp.public, rng)
                    .map_err(|e| format!("{}: {e}", a.name()))?;
                let encaps = ms_since(t);
                let t = Instant::now();
                let ss2 = alg::kem_decapsulate(&kp.secret, &ct)
                    .map_err(|e| format!("{}: {e}", a.name()))?;
                let decaps = ms_since(t);
                if *ss != *ss2 {
                    return Err(format!("{}: decapsulation disagreed", a.name()));
                }
                local.push("algorithm", a.name(), "key generation", "ms", keygen);
                local.push("algorithm", a.name(), "encapsulation", "ms", encaps);
                local.push("algorithm", a.name(), "decapsulation", "ms", decaps);
            }
            Subject::Sig(a) => {
                let mut msg = [0u8; 64];
                rng.fill_bytes(&mut msg);
                let t = Instant::now();
                let kp = alg::sig_keygen(a, rng);
                let keygen = ms_since(t);
                let t = Instant::now();
                let sig = alg::sign(&kp.secret, &msg).map_err(|e| format!("{}: {e}", a.name()))?;
                let signing = ms_since(t);
                let t = Instant::now();
                alg::verify(a, &kp.public, &msg, &sig, "benchmark")
                    .map_err(|e| format!("{}: {e}", a.name()))?;
                let verifying = ms_since(t);
                local.push("algorithm", a.name(), "key generation", "ms", keygen);
                local.push("algorithm", a.name(), "signing", "ms", signing);
                local.push("algorithm", a.name(), "verification", "ms", verifying);
            }
        }
    }
    if let Some(series) = series {
        for (g, s, m, u, v) in local.rows {
            for x in v {
                series.push(&g, &s, &m, u, x);
            }
        }
    }
    Ok(())
}

/// One in-memory handshake of tier `t`, timed step by step on each side.
fn handshake_round<R: rand::CryptoRng>(
    client_cfg: ClientConfig,
    server_cfg: ServerConfig,
    t: TierId,
    rng: &mut R,
    series: Option<&mut Series>,
) -> Result<(), String> {
    let err = |e: caltrop_core::Error| format!("Tier {}: {e}", t.label());
    let mut client_ms = 0.0;
    let mut server_ms = 0.0;
    let mut c2s = 0usize;
    let mut s2c = 0usize;

    let start = Instant::now();
    let (mut client, ch) = Client::new(client_cfg, rng).map_err(err)?;
    let hello_ms = ms_since(start);
    client_ms += hello_ms;
    c2s += ch.len();

    let mut server = Server::new(server_cfg);
    let t0 = Instant::now();
    let s1 = server.process(&ch, rng).map_err(err)?;
    let first_flight_ms = ms_since(t0);
    server_ms += first_flight_ms;
    let s1b = s1.send();
    s2c += s1b.len();

    let t0 = Instant::now();
    let c2 = client.process(&s1b, rng).map_err(err)?;
    let client_reply_ms = ms_since(t0);
    client_ms += client_reply_ms;
    let c2b = c2.send();
    c2s += c2b.len();

    let t0 = Instant::now();
    let s2 = server.process(&c2b, rng).map_err(err)?;
    server_ms += ms_since(t0);
    if s2.session().is_none() {
        return Err(format!("Tier {}: the server did not finish", t.label()));
    }
    let s2b = s2.send();
    s2c += s2b.len();
    if c2.session().is_none() {
        let t0 = Instant::now();
        let c3 = client.process(&s2b, rng).map_err(err)?;
        client_ms += ms_since(t0);
        if c3.session().is_none() {
            return Err(format!("Tier {}: the client did not finish", t.label()));
        }
    }

    if let Some(series) = series {
        let tier = format!("Tier {}", t.label());
        series.push(
            "handshake",
            &tier,
            "client key shares and ClientHello",
            "ms",
            hello_ms,
        );
        series.push(
            "handshake",
            &tier,
            "server first flight",
            "ms",
            first_flight_ms,
        );
        series.push(
            "handshake",
            &tier,
            "client reply to the first flight",
            "ms",
            client_reply_ms,
        );
        series.push(
            "handshake",
            &tier,
            "client computing in all",
            "ms",
            client_ms,
        );
        series.push(
            "handshake",
            &tier,
            "server computing in all",
            "ms",
            server_ms,
        );
        series.push(
            "handshake",
            &tier,
            "client to server bytes",
            "B",
            c2s as f64,
        );
        series.push(
            "handshake",
            &tier,
            "server to client bytes",
            "B",
            s2c as f64,
        );
    }
    Ok(())
}

/// One TLS 1.3 handshake, timed in the same four steps as [`handshake_round`].
fn tls_handshake_round(arm: &TlsArm, series: Option<&mut Series>) -> Result<(), String> {
    let (mut cs, mut ss) = (Space::Initial, Space::Initial);
    let start = Instant::now();
    let mut client = arm.client()?;
    let hello = drain(&mut cs, |b| client.write_hs(b));
    let hello_ms = ms_since(start);

    let mut server = arm.server()?;
    let t0 = Instant::now();
    feed(&hello, |b, sp| server.read_hs_in_space(b, sp))?;
    let flight = drain(&mut ss, |b| server.write_hs(b));
    let first_flight_ms = ms_since(t0);

    let t0 = Instant::now();
    feed(&flight, |b, sp| client.read_hs_in_space(b, sp))?;
    let finished = drain(&mut cs, |b| client.write_hs(b));
    let client_reply_ms = ms_since(t0);
    if client.is_handshaking() {
        return Err(format!("{TLS}: the client did not finish"));
    }

    let t0 = Instant::now();
    feed(&finished, |b, sp| server.read_hs_in_space(b, sp))?;
    let tail = drain(&mut ss, |b| server.write_hs(b));
    let server_ms = first_flight_ms + ms_since(t0);
    if server.is_handshaking() {
        return Err(format!("{TLS}: the server did not finish"));
    }

    if let Some(series) = series {
        let client_ms = hello_ms + client_reply_ms;
        for (measure, unit, value) in [
            ("client key shares and ClientHello", "ms", hello_ms),
            ("server first flight", "ms", first_flight_ms),
            ("client reply to the first flight", "ms", client_reply_ms),
            ("client computing in all", "ms", client_ms),
            ("server computing in all", "ms", server_ms),
            (
                "client to server bytes",
                "B",
                (flight_len(&hello) + flight_len(&finished)) as f64,
            ),
            (
                "server to client bytes",
                "B",
                (flight_len(&flight) + flight_len(&tail)) as f64,
            ),
        ] {
            series.push("handshake", TLS, measure, unit, value);
        }
    }
    Ok(())
}

/// What this run measures, in one line for the screen, the report and the
/// ledger alike.
fn run_plan(o: &Options, seed: u64) -> String {
    let mut parts = Vec::new();
    if o.algorithms || o.handshakes {
        parts.push(format!(
            "{} after {}",
            count(o.iterations, "counted round"),
            count(o.warmup, "warm-up round")
        ));
    }
    if o.capacity {
        parts.push(format!(
            "{} after one warm-up, {} at once, {}",
            count(o.windows, "capacity window"),
            count(o.connections, "handshake"),
            count(
                caltrop_quic::default_batch_signers(),
                "SQIsign-V signing slot"
            )
        ));
    }
    format!("{}; order shuffled from seed {seed}.", parts.join("; "))
}

/// One capacity window: `connections` handshakes reach one server at once,
/// each server step running through the lane as on a QUIC server, and the
/// result is server handshakes completed per second. The clients' own work
/// happens before and between the two timed server phases, so only server
/// computing is on the clock. Each phase's threads are started and parked
/// on a barrier before its clock starts, and a phase lasts from the first
/// thread leaving the barrier to the last one finishing: a QUIC server's
/// workers already exist, and on Windows starting 64 threads takes longer
/// than a Tier 0 handshake.
fn capacity_window<R: rand::CryptoRng>(
    client_cfg: &ClientConfig,
    server_cfg: &ServerConfig,
    connections: usize,
    rng: &mut R,
) -> Result<f64, String> {
    let fail = |e: caltrop_core::Error| e.to_string();
    let mut clients = Vec::with_capacity(connections);
    let mut hellos = Vec::with_capacity(connections);
    for _ in 0..connections {
        let (c, ch) = Client::new(client_cfg.clone(), rng).map_err(fail)?;
        clients.push(c);
        hellos.push(ch);
    }
    let mut servers: Vec<Server> = (0..connections)
        .map(|_| Server::new(server_cfg.clone()))
        .collect();
    type Phase = (Vec<Vec<u8>>, std::time::Duration);
    let at_once = |servers: &mut [Server], inputs: &[Vec<u8>]| -> Result<Phase, String> {
        let gate = std::sync::Barrier::new(servers.len());
        std::thread::scope(|scope| {
            let jobs: Vec<_> = servers
                .iter_mut()
                .zip(inputs)
                .map(|(server, input)| {
                    let gate = &gate;
                    scope.spawn(move || {
                        let mut rng = rand::rand_core::UnwrapErr(rand::rngs::SysRng);
                        gate.wait();
                        let start = Instant::now();
                        let out = lane::run(|| server.process(input, &mut rng)).map(|o| o.send());
                        (start, Instant::now(), out)
                    })
                })
                .collect();
            let mut first_start: Option<Instant> = None;
            let mut last_end: Option<Instant> = None;
            let mut sent = Vec::with_capacity(jobs.len());
            for j in jobs {
                let (start, end, out) = j
                    .join()
                    .map_err(|_| "a server thread panicked".to_string())?;
                first_start = Some(first_start.map_or(start, |s| s.min(start)));
                last_end = Some(last_end.map_or(end, |e| e.max(end)));
                sent.push(out.map_err(fail)?);
            }
            let span = match (first_start, last_end) {
                (Some(s), Some(e)) => e - s,
                _ => std::time::Duration::ZERO,
            };
            Ok((sent, span))
        })
    };
    let (flights, first) = at_once(&mut servers, &hellos)?;
    let mut replies = Vec::with_capacity(connections);
    for (client, flight) in clients.iter_mut().zip(&flights) {
        replies.push(client.process(flight, rng).map_err(fail)?.send());
    }
    let (_, second) = at_once(&mut servers, &replies)?;
    if !servers.iter().all(Server::is_done) {
        return Err("a server did not finish its handshake".into());
    }
    Ok(connections as f64 / (first + second).as_secs_f64())
}

/// Runs `step` on every item at once, one thread each, behind a barrier and
/// through the lane, as [`capacity_window`] runs the tiers' server steps, and
/// returns the outputs with the span from the first start to the last end.
fn at_once<S: Send, I: Sync, O: Send>(
    items: &mut [S],
    inputs: &[I],
    step: impl Fn(&mut S, &I) -> Result<O, String> + Sync,
) -> Result<(Vec<O>, std::time::Duration), String> {
    let gate = std::sync::Barrier::new(items.len());
    std::thread::scope(|scope| {
        let jobs: Vec<_> = items
            .iter_mut()
            .zip(inputs)
            .map(|(item, input)| {
                let (gate, step) = (&gate, &step);
                scope.spawn(move || {
                    gate.wait();
                    let start = Instant::now();
                    let out = lane::run(|| step(item, input));
                    (start, Instant::now(), out)
                })
            })
            .collect();
        let mut first_start: Option<Instant> = None;
        let mut last_end: Option<Instant> = None;
        let mut outs = Vec::with_capacity(jobs.len());
        for j in jobs {
            let (start, end, out) = j
                .join()
                .map_err(|_| "a server thread panicked".to_string())?;
            first_start = Some(first_start.map_or(start, |s| s.min(start)));
            last_end = Some(last_end.map_or(end, |e| e.max(end)));
            outs.push(out?);
        }
        let span = match (first_start, last_end) {
            (Some(s), Some(e)) => e - s,
            _ => std::time::Duration::ZERO,
        };
        Ok((outs, span))
    })
}

/// A capacity window for the TLS 1.3 baseline, built like [`capacity_window`]:
/// the clients' hellos and replies are made off the clock, and the two server
/// phases are timed.
fn tls_capacity_window(arm: &TlsArm, connections: usize) -> Result<f64, String> {
    let mut clients = Vec::with_capacity(connections);
    let mut hellos = Vec::with_capacity(connections);
    for _ in 0..connections {
        let mut space = Space::Initial;
        let mut c = arm.client()?;
        hellos.push(drain(&mut space, |b| c.write_hs(b)));
        clients.push((c, space));
    }
    let mut servers = (0..connections)
        .map(|_| Ok((arm.server()?, Space::Initial)))
        .collect::<Result<Vec<_>, String>>()?;
    let step = |(s, space): &mut (rustls::quic::ServerConnection, Space), input: &Flight| {
        feed(input, |b, sp| s.read_hs_in_space(b, sp))?;
        Ok(drain(space, |b| s.write_hs(b)))
    };
    let (flights, first) = at_once(&mut servers, &hellos, step)?;
    let mut replies = Vec::with_capacity(connections);
    for ((client, space), flight) in clients.iter_mut().zip(&flights) {
        feed(flight, |b, sp| client.read_hs_in_space(b, sp))?;
        replies.push(drain(space, |b| client.write_hs(b)));
    }
    let (_, second) = at_once(&mut servers, &replies, step)?;
    if servers.iter().any(|(s, _)| s.is_handshaking()) {
        return Err("a server did not finish its handshake".into());
    }
    Ok(connections as f64 / (first + second).as_secs_f64())
}

fn cpu_features() -> String {
    let mut found: Vec<&str> = Vec::new();
    #[cfg(target_arch = "x86_64")]
    {
        if std::is_x86_feature_detected!("aes") {
            found.push("aes");
        }
        if std::is_x86_feature_detected!("pclmulqdq") {
            found.push("pclmulqdq");
        }
        if std::is_x86_feature_detected!("avx2") {
            found.push("avx2");
        }
        if std::is_x86_feature_detected!("bmi2") {
            found.push("bmi2");
        }
        if std::is_x86_feature_detected!("adx") {
            found.push("adx");
        }
        if std::is_x86_feature_detected!("avx512f") {
            found.push("avx512f");
        }
    }
    if found.is_empty() {
        "none detected".into()
    } else {
        found.join(" ")
    }
}

fn fmt_value(v: f64, unit: &str) -> String {
    if unit == "B" {
        format!("{v:.0}")
    } else if v >= 100.0 {
        format!("{v:.1}")
    } else if v >= 1.0 {
        format!("{v:.3}")
    } else {
        format!("{v:.4}")
    }
}

fn main() {
    let o = match parse() {
        Ok(o) => o,
        Err(e) => {
            eprintln!("{}", caltrop_core::provenance::sentence(&e));
            std::process::exit(2);
        }
    };
    let profile = if cfg!(debug_assertions) {
        "debug"
    } else {
        "release"
    };
    if cfg!(debug_assertions) && !o.allow_debug {
        eprintln!(
            "This is a debug build, whose timings say nothing about Caltrop. Run it with\n\
             cargo run --release -p caltrop-bench (or scripts\\windows\\bench.bat)."
        );
        std::process::exit(2);
    }
    let started = now_ms();
    let seed = o.seed.unwrap_or(started);
    let (file_stamp, human_stamp) = stamps(started);
    let who = caltrop_core::provenance::Provenance::here();
    let env_line = format!(
        "Caltrop {} {profile} build; {} {}; {}; {} logical cores; CPU features {}",
        env!("CARGO_PKG_VERSION"),
        match std::env::consts::OS {
            "windows" => "Windows",
            "linux" => "Linux",
            "macos" => "macOS",
            other => other,
        },
        std::env::consts::ARCH,
        who.cpu,
        std::thread::available_parallelism().map_or(1, |n| n.get()),
        cpu_features()
    );
    println!("Caltrop benchmark, run {human_stamp}");
    println!("{}", who.line());
    println!("{env_line}");
    let plan_line = run_plan(&o, seed);
    println!("{plan_line}");

    let mut order_rng = rand::rngs::StdRng::seed_from_u64(seed);
    let mut rng = rand::rand_core::UnwrapErr(rand::rngs::SysRng);
    let mut series = Series::default();
    let total = o.warmup + o.iterations;

    if o.algorithms {
        let subjects: Vec<Subject> = KemAlg::ALL
            .iter()
            .map(|a| Subject::Kem(*a))
            .chain(SigAlg::ALL.iter().map(|a| Subject::Sig(*a)))
            .collect();
        for round in 0..total {
            let mut order = subjects.clone();
            shuffle(&mut order, &mut order_rng);
            let counted = round >= o.warmup;
            if let Err(e) = algorithm_round(&order, &mut rng, counted.then_some(&mut series)) {
                eprintln!("Benchmark failed: {e}");
                std::process::exit(1);
            }
            eprint!("\rAlgorithms: round {}/{total}", round + 1);
        }
        eprintln!();
    }

    if o.handshakes {
        eprintln!("Generating the test PKI (batch of 1,024 assertions, five landmark families)...");
        let pki = TestPki::generate("caltrop.test", 1024, &mut rng);
        let clients: Vec<(TierId, ClientConfig)> = TierId::ALL
            .iter()
            .map(|t| (*t, pki.client_config(&[*t], None)))
            .collect();
        let (server_cfg, _, _) = pki.into_server_config(&TierId::ALL);
        let tls = TlsArm::generate().unwrap_or_else(|e| {
            eprintln!("Benchmark failed: {e}");
            std::process::exit(1);
        });
        // None stands for the TLS 1.3 baseline.
        let arms: Vec<Option<(TierId, ClientConfig)>> = std::iter::once(None)
            .chain(clients.into_iter().map(Some))
            .collect();
        for round in 0..total {
            let mut order = arms.clone();
            shuffle(&mut order, &mut order_rng);
            let counted = round >= o.warmup;
            for arm in order {
                let s = if counted { Some(&mut series) } else { None };
                let done = match arm {
                    Some((t, c)) => handshake_round(c, server_cfg.clone(), t, &mut rng, s),
                    None => tls_handshake_round(&tls, s),
                };
                if let Err(e) = done {
                    eprintln!("Benchmark failed: {e}");
                    std::process::exit(1);
                }
            }
            eprint!("\rHandshakes: round {}/{total}", round + 1);
        }
        eprintln!();
    }

    if o.capacity {
        eprintln!(
            "Generating the test PKI for capacity windows ({} at once)...",
            count(o.connections, "connection")
        );
        let pki = TestPki::generate("caltrop.test", 1024, &mut rng);
        let clients: Vec<(TierId, ClientConfig)> = TierId::ALL
            .iter()
            .map(|t| (*t, pki.client_config(&[*t], None)))
            .collect();
        let (plain, _, _) = pki.into_server_config(&TierId::ALL);
        // Every tier as it stands, then Tier 4 again with batch signing, the
        // one tier whose leaf signature is slow enough to batch.
        let tls = TlsArm::generate().unwrap_or_else(|e| {
            eprintln!("Benchmark failed: {e}");
            std::process::exit(1);
        });
        // A subject without a tier is the TLS 1.3 baseline.
        let mut subjects: Vec<(String, Option<TierId>, bool)> = TierId::ALL
            .iter()
            .map(|t| (format!("Tier {}", t.label()), Some(*t), false))
            .collect();
        subjects.push((BATCHED.to_string(), Some(TierId::T4), true));
        subjects.push((TLS.to_string(), None, false));
        let rounds = 1 + o.windows;
        for round in 0..rounds {
            let mut order = subjects.clone();
            shuffle(&mut order, &mut order_rng);
            let counted = round >= 1;
            for (name, t, batched) in order {
                let Some(t) = t else {
                    let rate = tls_capacity_window(&tls, o.connections).unwrap_or_else(|e| {
                        eprintln!("Benchmark failed: {name}: {e}");
                        std::process::exit(1);
                    });
                    if counted {
                        let measure = format!(
                            "server handshakes per second with {} at once",
                            o.connections
                        );
                        series.push("capacity", &name, &measure, "per s", rate);
                    }
                    continue;
                };
                let client = &clients
                    .iter()
                    .find(|(c, _)| *c == t)
                    .expect("every tier has a client")
                    .1;
                let signer = caltrop_quic::batch_signer(caltrop_quic::default_batch_signers());
                let server = if batched {
                    plain.clone().with_signer(signer.clone())
                } else {
                    plain.clone()
                };
                let rate = match capacity_window(client, &server, o.connections, &mut rng) {
                    Ok(r) => r,
                    Err(e) => {
                        eprintln!("Benchmark failed: {name}: {e}");
                        std::process::exit(1);
                    }
                };
                if counted {
                    let measure = format!(
                        "server handshakes per second with {} at once",
                        o.connections
                    );
                    series.push("capacity", &name, &measure, "per s", rate);
                    if batched {
                        let totals = signer.totals();
                        series.push(
                            "capacity",
                            &name,
                            "SQIsign-V signatures per handshake",
                            "ratio",
                            totals.signatures as f64 / totals.handshakes.max(1) as f64,
                        );
                    }
                }
            }
            eprint!("\rCapacity: window {}/{rounds}", round + 1);
        }
        eprintln!();
    }

    // Report subjects in registry order (KEMs, then signatures, then tiers
    // in rank order), whatever order the first counted round happened to
    // take; a stable sort keeps each subject's measures in their own order.
    let rank = |group: &str, subject: &str| -> (usize, usize) {
        let names: Vec<String> = KemAlg::ALL
            .iter()
            .map(|a| a.name().to_string())
            .chain(SigAlg::ALL.iter().map(|a| a.name().to_string()))
            .chain(std::iter::once(TLS.to_string()))
            .chain(TierId::ALL.iter().map(|t| format!("Tier {}", t.label())))
            .chain(std::iter::once(BATCHED.to_string()))
            .collect();
        let g = match group {
            "algorithm" => 0,
            "handshake" => 1,
            _ => 2,
        };
        (
            g,
            names
                .iter()
                .position(|n| n == subject)
                .unwrap_or(usize::MAX),
        )
    };
    series
        .rows
        .sort_by_key(|(group, subject, ..)| rank(group, subject));

    let mut txt = String::new();
    let _ = writeln!(txt, "Caltrop benchmark, run {human_stamp}");
    let _ = writeln!(txt, "{}", who.line());
    let _ = writeln!(txt, "{env_line}");
    let _ = writeln!(txt, "{plan_line}");
    let _ = writeln!(
        txt,
        "Each interval is the 95% percentile bootstrap of the median from {} resamples, drawn from the same seed and the row's name.",
        stats::RESAMPLES
    );
    let mut csv = String::from(
        "group,subject,measure,unit,n,median,median_low95,median_high95,p10,p90,mean,min,max\n",
    );
    let mut samples = String::from("group,subject,measure,unit,round,value\n");
    let mut last_group = String::new();
    for (group, subject, measure, unit, values) in &series.rows {
        let Some(s) = summarise(values) else { continue };
        let name = format!("{group}/{subject}/{measure}");
        let Some((lo, hi)) = stats::median_interval(
            values,
            stats::RESAMPLES,
            &mut stats::interval_rng(seed, &name),
        ) else {
            continue;
        };
        if *group != last_group {
            let _ = writeln!(txt);
            let _ = writeln!(
                txt,
                "| {} | Measure | Unit | Median | 95% Interval | p10 | p90 | Mean | Min | Max |",
                if group == "algorithm" {
                    "Algorithm"
                } else {
                    "Tier"
                }
            );
            let _ = writeln!(txt, "|---|---|---|---|---|---|---|---|---|---|");
            last_group = group.clone();
        }
        let _ = writeln!(
            txt,
            "| {subject} | {measure} | {unit} | {} | {} to {} | {} | {} | {} | {} | {} |",
            fmt_value(s.median, unit),
            fmt_value(lo, unit),
            fmt_value(hi, unit),
            fmt_value(s.p10, unit),
            fmt_value(s.p90, unit),
            fmt_value(s.mean, unit),
            fmt_value(s.min, unit),
            fmt_value(s.max, unit)
        );
        let _ = writeln!(
            csv,
            "{group},{subject},{measure},{unit},{},{:.6},{lo:.6},{hi:.6},{:.6},{:.6},{:.6},{:.6},{:.6}",
            s.n, s.median, s.p10, s.p90, s.mean, s.min, s.max
        );
        for (round, v) in values.iter().enumerate() {
            let _ = writeln!(
                samples,
                "{group},{subject},{measure},{unit},{},{v:.6}",
                round + 1
            );
        }
    }
    print!("{}", txt.lines().skip(3).collect::<Vec<_>>().join("\n"));
    println!();

    if !o.write {
        return;
    }
    let samples_name = format!("bench_{file_stamp}_samples.csv");
    // The record: every summary row, sealed, so a number in the paper can be
    // traced to this run and shown unedited, plus the hash of the samples
    // file, which binds every raw value to the same seal.
    let mut ledger = Ledger::new();
    let _ = ledger.append(
        started,
        "run.start",
        &format!(
            "{env_line}; groups={} rounds={} warmup={} windows={} connections={} batch_signers={} seed={seed} resamples={}",
            [
                (o.algorithms, "algorithms"),
                (o.handshakes, "handshakes"),
                (o.capacity, "capacity")
            ]
            .iter()
            .filter(|(on, _)| *on)
            .map(|(_, g)| *g)
            .collect::<Vec<_>>()
            .join("+"),
            o.iterations,
            o.warmup,
            o.windows,
            o.connections,
            caltrop_quic::default_batch_signers(),
            stats::RESAMPLES
        ),
    );
    let _ = ledger.append(started, "run.provenance", &who.entry());
    for line in csv.lines().skip(1) {
        let _ = ledger.append(now_ms(), "bench.result", line);
    }
    let _ = ledger.append(
        now_ms(),
        "bench.samples",
        &format!(
            "file={samples_name} rows={} sha3-512={}",
            samples.lines().count() - 1,
            digest(samples.as_bytes())
        ),
    );
    let _ = ledger.append(
        now_ms(),
        "run.end",
        &format!("duration_ms={}", now_ms() - started),
    );
    let (ledger_text, seal_key) = match seal(&ledger) {
        Ok(sealed) => sealed,
        Err(e) => {
            eprintln!("{}", caltrop_core::provenance::sentence(&e));
            std::process::exit(1);
        }
    };
    if let Err(e) = std::fs::create_dir_all(&o.out) {
        eprintln!("Could not create {}: {e}", o.out.display());
        std::process::exit(1);
    }
    let base = o.out.join(format!("bench_{file_stamp}"));
    let paths = [
        (base.with_extension("txt"), &txt),
        (base.with_extension("csv"), &csv),
        (o.out.join(&samples_name), &samples),
        (base.with_extension("ledger"), &ledger_text),
    ];
    for (path, body) in &paths {
        if let Err(e) = write_new(path, body.as_bytes()) {
            eprintln!("Could not write {}: {e}", path.display());
            std::process::exit(1);
        }
    }
    println!("\nWrote:");
    for (path, _) in &paths {
        println!("  {}", path.display());
    }
    println!("Seal key fingerprint {seal_key}; publish it now if these numbers go in the paper.");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn statistics_follow_their_definitions() {
        let s = summarise(&[5.0, 1.0, 3.0, 2.0, 4.0]).unwrap();
        assert_eq!(
            (s.n, s.median, s.min, s.max, s.mean),
            (5, 3.0, 1.0, 5.0, 3.0)
        );
        let s = summarise(&[4.0, 1.0, 2.0, 3.0]).unwrap();
        assert_eq!(s.median, 2.5);
        let ten: Vec<f64> = (1..=10).map(f64::from).collect();
        let s = summarise(&ten).unwrap();
        assert_eq!((s.p10, s.p90), (1.0, 9.0));
        assert!(summarise(&[]).is_none());
    }

    #[test]
    fn one_round_of_each_kind_runs() {
        let mut rng = rand::rngs::StdRng::seed_from_u64(3);
        let order = [
            Subject::Kem(KemAlg::MlKem1024),
            Subject::Sig(SigAlg::MlDsa87),
        ];
        let mut series = Series::default();
        algorithm_round(&order, &mut rng, Some(&mut series)).unwrap();
        assert_eq!(series.rows.len(), 6);
        let pki = TestPki::generate("caltrop.test", 4, &mut rng);
        let c = pki.client_config(&[TierId::T0], None);
        let (s, _, _) = pki.into_server_config(&[TierId::T0]);
        handshake_round(c, s, TierId::T0, &mut rng, Some(&mut series)).unwrap();
        assert!(series.rows.iter().any(|r| r.2 == "server computing in all"));
    }

    #[test]
    fn a_capacity_window_completes_every_handshake_with_and_without_batching() {
        let mut rng = rand::rngs::StdRng::seed_from_u64(4);
        let pki = TestPki::generate("caltrop.test", 4, &mut rng);
        let c0 = pki.client_config(&[TierId::T0], None);
        let c4 = pki.client_config(&[TierId::T4], None);
        let (s, _, _) = pki.into_server_config(&[TierId::T0, TierId::T4]);
        assert!(capacity_window(&c0, &s, 3, &mut rng).unwrap() > 0.0);
        let signer = caltrop_quic::batch_signer(1);
        let batched = s.clone().with_signer(signer.clone());
        assert!(capacity_window(&c4, &batched, 6, &mut rng).unwrap() > 0.0);
        let totals = signer.totals();
        assert_eq!(totals.handshakes, 6);
        assert!(
            totals.signatures < 6,
            "six at once share signatures: {totals:?}"
        );
    }
}
