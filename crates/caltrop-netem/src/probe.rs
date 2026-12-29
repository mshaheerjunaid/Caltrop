//! Measuring a real path into a profile.
//!
//! The sixth profile is a line of your own. `echo` runs on the far host, such
//! as the server used for field tests, and `probe` runs at your end.
//! The probe sends a steady stream of full-size pings for the round trip, its
//! spread and the loss in each direction, then trains of back-to-back
//! datagrams each way, whose spacing on arrival gives the bottleneck capacity
//! (packet-train dispersion). The figures become a profile file the emulator
//! reads like any named profile.
//!
//! The echo is reachable from the internet, so it must not become a
//! reflector. A client first proves it receives at its address: the echo
//! answers a padded hello with a cookie bound to the address and the
//! minute, and ignores every later request without a valid cookie. Pongs
//! are the size of their pings, trains are capped at 32 datagrams, every
//! request that asks for more than it sends is padded to 1,200 bytes, and
//! each address is held to a byte budget per second.

use crate::check::TRIANGULAR_SPREAD;
use crate::profile::{bdp_queue, Loss, Profile, DEFAULT_MTU, UDP_IPV4_OVERHEAD};
use caltrop_core::hash::sha3_512;
use rand::RngExt as _;
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const MAGIC: &[u8; 4] = b"CNP1";
const PAD: usize = 1200;
const MAX_TRAIN: u16 = 32;
const MAX_SESSIONS: usize = 4096;
const SESSION_IDLE: Duration = Duration::from_secs(600);
const BUDGET_PER_SECOND: u64 = 1_000_000;
const MAX_REPORTED_TRAINS: usize = 60;
/// Clock minutes a cookie stays valid, the one it was issued in included.
const COOKIE_MINUTES: u64 = 5;

fn minute() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() / 60)
        .unwrap_or(0)
}

fn cookie(secret: &[u8; 32], addr: SocketAddr, minute: u64) -> [u8; 16] {
    let ip = match addr.ip() {
        IpAddr::V4(v) => v.to_ipv6_mapped().octets(),
        IpAddr::V6(v) => v.octets(),
    };
    let h = sha3_512(&[
        b"caltrop-netem cookie",
        secret,
        &ip,
        &addr.port().to_be_bytes(),
        &minute.to_be_bytes(),
    ]);
    let mut c = [0u8; 16];
    c.copy_from_slice(&h[..16]);
    c
}

fn u16_at(b: &[u8], i: usize) -> Option<u16> {
    Some(u16::from_be_bytes(b.get(i..i + 2)?.try_into().ok()?))
}

fn u32_at(b: &[u8], i: usize) -> Option<u32> {
    Some(u32::from_be_bytes(b.get(i..i + 4)?.try_into().ok()?))
}

#[derive(Default)]
struct UpTrain {
    first: Option<(u16, Instant)>,
    last: Option<(u16, Instant)>,
    count: u16,
}

struct Session {
    pings: u32,
    trains: HashMap<u32, UpTrain>,
    seen: Instant,
}

struct Budget {
    window: Instant,
    bytes: u64,
}

/// One train as the echo reports it: its id, how many of its datagrams
/// arrived, and the sequence number and arrival time of the first and last.
type TrainSeen = (u32, u16, (u16, Instant), (u16, Instant));

/// Runs the echo until `stop` is set. Meant for the far host.
pub fn echo(socket: UdpSocket, stop: Arc<AtomicBool>) -> io::Result<()> {
    socket.set_read_timeout(Some(Duration::from_millis(100)))?;
    let secret: [u8; 32] = rand::rng().random();
    let mut sessions: HashMap<(SocketAddr, u32), Session> = HashMap::new();
    let mut budgets: HashMap<IpAddr, Budget> = HashMap::new();
    let mut buf = vec![0u8; 65_535];
    let mut swept = Instant::now();
    while !stop.load(Ordering::Relaxed) {
        let (n, from) = match socket.recv_from(&mut buf) {
            Ok(x) => x,
            Err(_) => continue,
        };
        let now = Instant::now();
        if now - swept > Duration::from_secs(30) {
            sessions.retain(|_, s| now - s.seen < SESSION_IDLE);
            budgets.retain(|_, b| now - b.window < Duration::from_secs(5));
            swept = now;
        }
        let msg = &buf[..n];
        if n < 5 || &msg[..4] != MAGIC {
            continue;
        }
        let mut spend = |bytes: usize| -> bool {
            let b = budgets.entry(from.ip()).or_insert(Budget {
                window: now,
                bytes: 0,
            });
            if now - b.window >= Duration::from_secs(1) {
                b.window = now;
                b.bytes = 0;
            }
            if b.bytes + bytes as u64 > BUDGET_PER_SECOND {
                return false;
            }
            b.bytes += bytes as u64;
            true
        };
        let kind = msg[4];
        if kind == b'H' {
            if n < PAD || !spend(37) {
                continue;
            }
            let mut out = Vec::with_capacity(37);
            out.extend_from_slice(MAGIC);
            out.push(b'C');
            out.extend_from_slice(&msg[5..21]);
            out.extend_from_slice(&cookie(&secret, from, minute()));
            let _ = socket.send_to(&out, from);
            continue;
        }
        let Some(presented) = msg.get(5..21) else {
            continue;
        };
        // A probe runs for about a minute and a half after it is handed its
        // cookie, so a cookie stays good for COOKIE_MINUTES clock minutes:
        // with only the current and the previous one, a probe started late in
        // a minute would have its report request refused.
        let m = minute();
        if !(0..COOKIE_MINUTES)
            .any(|back| presented == cookie(&secret, from, m.saturating_sub(back)))
        {
            continue;
        }
        let Some(session_id) = u32_at(msg, 21) else {
            continue;
        };
        if !sessions.contains_key(&(from, session_id)) && sessions.len() >= MAX_SESSIONS {
            continue;
        }
        let session = sessions.entry((from, session_id)).or_insert(Session {
            pings: 0,
            trains: HashMap::new(),
            seen: now,
        });
        session.seen = now;
        match kind {
            b'P' => {
                let Some(seq) = u32_at(msg, 25) else { continue };
                session.pings = session.pings.saturating_add(1);
                if !spend(n) {
                    continue;
                }
                let mut out = vec![0u8; n.max(17)];
                out[..4].copy_from_slice(MAGIC);
                out[4] = b'p';
                out[5..9].copy_from_slice(&session_id.to_be_bytes());
                out[9..13].copy_from_slice(&seq.to_be_bytes());
                out[13..17].copy_from_slice(&session.pings.to_be_bytes());
                let _ = socket.send_to(&out, from);
            }
            b'T' => {
                let (Some(train), Some(count), Some(size)) =
                    (u32_at(msg, 25), u16_at(msg, 29), u16_at(msg, 31))
                else {
                    continue;
                };
                let size = (size as usize).clamp(64, PAD);
                let count = count.min(MAX_TRAIN);
                if n < PAD || !spend(size * count as usize) {
                    continue;
                }
                let mut out = vec![0u8; size];
                out[..4].copy_from_slice(MAGIC);
                out[4] = b't';
                out[5..9].copy_from_slice(&session_id.to_be_bytes());
                out[9..13].copy_from_slice(&train.to_be_bytes());
                for i in 0..count {
                    out[13..15].copy_from_slice(&i.to_be_bytes());
                    let _ = socket.send_to(&out, from);
                }
            }
            b'U' => {
                let (Some(train), Some(index)) = (u32_at(msg, 25), u16_at(msg, 29)) else {
                    continue;
                };
                if session.trains.len() >= 4 * MAX_REPORTED_TRAINS
                    && !session.trains.contains_key(&train)
                {
                    continue;
                }
                let t = session.trains.entry(train).or_default();
                t.count = t.count.saturating_add(1);
                if t.first.is_none_or(|(i, _)| index < i) {
                    t.first = Some((index, now));
                }
                if t.last.is_none_or(|(i, _)| index > i) {
                    t.last = Some((index, now));
                }
            }
            b'R' => {
                if n < PAD {
                    continue;
                }
                let mut out = Vec::with_capacity(PAD);
                out.extend_from_slice(MAGIC);
                out.push(b'r');
                out.extend_from_slice(&session_id.to_be_bytes());
                out.extend_from_slice(&session.pings.to_be_bytes());
                let mut trains: Vec<TrainSeen> = session
                    .trains
                    .iter()
                    .filter_map(|(id, t)| Some((*id, t.count, t.first?, t.last?)))
                    .collect();
                trains.sort_by_key(|t| t.0);
                trains.truncate(MAX_REPORTED_TRAINS);
                out.extend_from_slice(&(trains.len() as u16).to_be_bytes());
                for (id, count, (fi, ft), (li, lt)) in trains {
                    out.extend_from_slice(&id.to_be_bytes());
                    out.extend_from_slice(&count.to_be_bytes());
                    out.extend_from_slice(&fi.to_be_bytes());
                    out.extend_from_slice(&li.to_be_bytes());
                    let span = lt.saturating_duration_since(ft).as_nanos() as u64;
                    out.extend_from_slice(&span.to_be_bytes());
                }
                if spend(out.len()) {
                    let _ = socket.send_to(&out, from);
                }
            }
            _ => {}
        }
    }
    Ok(())
}

/// How hard a probe pushes and for how long.
#[derive(Clone, Copy, Debug)]
pub struct ProbePlan {
    pub seconds: u32,
    pub ping_hz: u32,
    pub ping_size: usize,
    pub trains: u32,
    pub train_len: u16,
    pub train_gap: Duration,
}

impl Default for ProbePlan {
    fn default() -> ProbePlan {
        ProbePlan {
            seconds: 60,
            ping_hz: 50,
            ping_size: PAD,
            trains: 40,
            train_len: 16,
            train_gap: Duration::from_millis(250),
        }
    }
}

/// Raw figures from one probe.
#[derive(Clone, Debug, Default)]
pub struct Probe {
    pub pings_sent: u32,
    pub pings_at_server: u32,
    /// Round trip of every ping that came back, by sequence number.
    pub rtts: Vec<(u32, f64)>,
    pub down_rates_mbit: Vec<f64>,
    pub up_rates_mbit: Vec<f64>,
}

#[derive(Default)]
struct Arrivals {
    pongs: Vec<(u32, Instant)>,
    trains: HashMap<u32, Vec<(u16, Instant)>>,
    cookie: Option<[u8; 16]>,
    report: Option<Vec<u8>>,
}

fn listen(socket: UdpSocket, into: Arc<Mutex<Arrivals>>, stop: Arc<AtomicBool>, nonce: [u8; 16]) {
    let mut buf = vec![0u8; 65_535];
    while !stop.load(Ordering::Relaxed) {
        let Ok(n) = socket.recv(&mut buf) else {
            continue;
        };
        let now = Instant::now();
        let msg = &buf[..n];
        if n < 5 || &msg[..4] != MAGIC {
            continue;
        }
        let Ok(mut a) = into.lock() else { return };
        match msg[4] {
            b'C' if n >= 37 && msg[5..21] == nonce => {
                let mut c = [0u8; 16];
                c.copy_from_slice(&msg[21..37]);
                a.cookie = Some(c);
            }
            b'p' => {
                if let Some(seq) = u32_at(msg, 9) {
                    a.pongs.push((seq, now));
                }
            }
            b't' => {
                if let (Some(train), Some(i)) = (u32_at(msg, 9), u16_at(msg, 13)) {
                    a.trains.entry(train).or_default().push((i, now));
                }
            }
            b'r' => a.report = Some(msg.to_vec()),
            _ => {}
        }
    }
}

fn rate(first: (u16, Instant), last: (u16, Instant), wire: usize) -> Option<f64> {
    let gaps = last.0.checked_sub(first.0)? as f64;
    let span = last.1.saturating_duration_since(first.1).as_secs_f64();
    (gaps >= 4.0 && span > 0.0).then(|| gaps * wire as f64 * 8.0 / span / 1e6)
}

/// Measures the path to an echo. `say` receives progress lines.
pub fn probe(server: SocketAddr, plan: ProbePlan, say: &dyn Fn(&str)) -> io::Result<Probe> {
    let bind: SocketAddr = if server.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    }
    .parse()
    .expect("valid");
    let socket = crate::relay::bind_udp(bind)?;
    socket.connect(server)?;
    socket.set_read_timeout(Some(Duration::from_millis(20)))?;
    let mut rng = rand::rng();
    let nonce: [u8; 16] = rng.random();
    let session: u32 = rng.random();
    let arrivals = Arc::new(Mutex::new(Arrivals::default()));
    let stop = Arc::new(AtomicBool::new(false));
    let listener = {
        let (s, a, st) = (socket.try_clone()?, arrivals.clone(), stop.clone());
        std::thread::spawn(move || listen(s, a, st, nonce))
    };
    let result = run_probe(&socket, &arrivals, plan, nonce, session, say);
    stop.store(true, Ordering::Relaxed);
    let _ = listener.join();
    result
}

fn run_probe(
    socket: &UdpSocket,
    arrivals: &Arc<Mutex<Arrivals>>,
    plan: ProbePlan,
    nonce: [u8; 16],
    session: u32,
    say: &dyn Fn(&str),
) -> io::Result<Probe> {
    let lock = || {
        arrivals
            .lock()
            .map_err(|_| io::Error::other("probe state poisoned"))
    };
    let mut hello = vec![0u8; PAD];
    hello[..4].copy_from_slice(MAGIC);
    hello[4] = b'H';
    hello[5..21].copy_from_slice(&nonce);
    let mut cookie = None;
    for _ in 0..10 {
        socket.send(&hello)?;
        std::thread::sleep(Duration::from_millis(300));
        cookie = lock()?.cookie;
        if cookie.is_some() {
            break;
        }
    }
    let cookie = cookie.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::TimedOut,
            "no answer from the echo: is caltrop-netem echo running there, and is its UDP port open?",
        )
    })?;
    let header = |kind: u8, len: usize| {
        let mut m = vec![0u8; len];
        m[..4].copy_from_slice(MAGIC);
        m[4] = kind;
        m[5..21].copy_from_slice(&cookie);
        m[21..25].copy_from_slice(&session.to_be_bytes());
        m
    };

    let total = plan.seconds * plan.ping_hz;
    say(&format!(
        "Pinging for {} s ({total} pings of {} bytes)...",
        plan.seconds, plan.ping_size
    ));
    let gap = Duration::from_secs_f64(1.0 / plan.ping_hz as f64);
    let start = Instant::now();
    let mut sent_at = Vec::with_capacity(total as usize);
    for seq in 0..total {
        let mut m = header(b'P', plan.ping_size.max(29));
        m[25..29].copy_from_slice(&seq.to_be_bytes());
        sent_at.push(Instant::now());
        socket.send(&m)?;
        let next = start + gap * (seq + 1);
        if let Some(wait) = next.checked_duration_since(Instant::now()) {
            std::thread::sleep(wait);
        }
        if seq > 0 && seq % (plan.ping_hz * 15) == 0 {
            say(&format!("  {} s done", seq / plan.ping_hz));
        }
    }
    std::thread::sleep(Duration::from_secs(2));

    say(&format!(
        "Sending {} trains each way of {} datagrams...",
        plan.trains, plan.train_len
    ));
    let len = plan.train_len.min(MAX_TRAIN);
    for train in 0..plan.trains {
        let mut m = header(b'T', PAD);
        m[25..29].copy_from_slice(&train.to_be_bytes());
        m[29..31].copy_from_slice(&len.to_be_bytes());
        m[31..33].copy_from_slice(&(PAD as u16).to_be_bytes());
        socket.send(&m)?;
        std::thread::sleep(plan.train_gap);
    }
    for train in 0..plan.trains {
        let mut m = header(b'U', PAD);
        m[25..29].copy_from_slice(&train.to_be_bytes());
        for i in 0..len {
            m[29..31].copy_from_slice(&i.to_be_bytes());
            socket.send(&m)?;
        }
        std::thread::sleep(plan.train_gap);
    }
    std::thread::sleep(Duration::from_secs(1));
    let mut report = None;
    for _ in 0..8 {
        socket.send(&header(b'R', PAD))?;
        std::thread::sleep(Duration::from_millis(400));
        report = lock()?.report.clone();
        if report.is_some() {
            break;
        }
    }
    let report = report
        .ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "the echo never sent its report"))?;

    let a = lock()?;
    let wire = PAD + UDP_IPV4_OVERHEAD;
    let mut out = Probe {
        pings_sent: total,
        pings_at_server: u32_at(&report, 9).unwrap_or(0),
        ..Probe::default()
    };
    let mut seen = vec![false; total as usize];
    for (seq, t) in &a.pongs {
        if let Some(at) = sent_at.get(*seq as usize) {
            if !std::mem::replace(&mut seen[*seq as usize], true) {
                out.rtts.push((
                    *seq,
                    t.saturating_duration_since(*at).as_secs_f64() * 1000.0,
                ));
            }
        }
    }
    for arrivals in a.trains.values() {
        let first = arrivals.iter().min_by_key(|(i, _)| *i);
        let last = arrivals.iter().max_by_key(|(i, _)| *i);
        if let (Some(f), Some(l)) = (first, last) {
            if let Some(r) = rate(*f, *l, wire) {
                out.down_rates_mbit.push(r);
            }
        }
    }
    let count = u16_at(&report, 13).unwrap_or(0) as usize;
    for k in 0..count.min(MAX_REPORTED_TRAINS) {
        let at = 15 + k * 18;
        let (Some(fi), Some(li)) = (u16_at(&report, at + 6), u16_at(&report, at + 8)) else {
            break;
        };
        let Some(span) = report
            .get(at + 10..at + 18)
            .and_then(|b| b.try_into().ok())
            .map(u64::from_be_bytes)
        else {
            break;
        };
        let gaps = li.saturating_sub(fi) as f64;
        if gaps >= 4.0 && span > 0 {
            out.up_rates_mbit
                .push(gaps * wire as f64 * 8.0 / (span as f64 / 1e9) / 1e6);
        }
    }
    out.rtts.sort_by_key(|(s, _)| *s);
    Ok(out)
}

fn median(v: &[f64]) -> Option<f64> {
    let mut s = v.to_vec();
    s.sort_by(f64::total_cmp);
    (!s.is_empty()).then(|| s[s.len() / 2])
}

/// Loss per direction from a probe: `(up, down)`. Each pong the server
/// sent answered one ping it received, so pings lost on the way up never
/// count against the way down.
pub fn directional_loss(p: &Probe) -> (f64, f64) {
    let sent = p.pings_sent.max(1) as f64;
    let at_server = p.pings_at_server.min(p.pings_sent) as f64;
    let back = p.rtts.len() as f64;
    let up = 1.0 - at_server / sent;
    let down = if at_server > 0.0 {
        (1.0 - back / at_server).max(0.0)
    } else {
        0.0
    };
    (up, down)
}

/// Mean length of runs of consecutive pings that never came back.
pub fn mean_loss_run(p: &Probe) -> f64 {
    let mut got = vec![false; p.pings_sent as usize];
    for (s, _) in &p.rtts {
        if let Some(g) = got.get_mut(*s as usize) {
            *g = true;
        }
    }
    let (mut runs, mut lost, mut current) = (0u64, 0u64, 0u64);
    for g in got {
        if g {
            if current > 0 {
                runs += 1;
                current = 0;
            }
        } else {
            current += 1;
            lost += 1;
        }
    }
    if current > 0 {
        runs += 1;
    }
    if runs == 0 {
        0.0
    } else {
        lost as f64 / runs as f64
    }
}

/// Turns a probe into a profile. The round trip is the median, so the
/// profile reproduces a typical moment on the line rather than its best
/// one; the jitter is the 5th-to-95th percentile spread mapped onto the
/// emulator's model; loss is the mean of the two directions, bursty when
/// lost pings came in runs; bandwidth is the median train dispersion, which
/// estimates bottleneck capacity rather than spare capacity.
pub fn to_profile(p: &Probe, key: &str, name: &str) -> Result<Profile, String> {
    let mut rtts: Vec<f64> = p.rtts.iter().map(|(_, r)| *r).collect();
    rtts.sort_by(f64::total_cmp);
    if rtts.len() < 20 {
        return Err("fewer than 20 pings came back; the path cannot be summarised".into());
    }
    let q = |f: f64| rtts[((rtts.len() - 1) as f64 * f).round() as usize];
    let rtt_ms = q(0.5);
    let jitter_ms = ((q(0.95) - q(0.05)) / TRIANGULAR_SPREAD).min(rtt_ms);
    let (up, down) = directional_loss(p);
    let rate = ((up + down) / 2.0).clamp(0.0, 0.5);
    let run = mean_loss_run(p);
    let loss = if rate <= 0.0 {
        Loss::None
    } else if run > 1.2 {
        Loss::Bursty {
            rate,
            burst: run.min(100.0),
        }
    } else {
        Loss::Random { rate }
    };
    let bps = |v: &[f64]| median(v).map_or(0, |m| ((m * 10.0).round() / 10.0 * 1e6) as u64);
    let (down_bps, up_bps) = (bps(&p.down_rates_mbit), bps(&p.up_rates_mbit));
    let rtt = Duration::from_secs_f64(rtt_ms / 1000.0);
    let profile = Profile {
        key: key.into(),
        name: name.into(),
        rtt,
        jitter: Duration::from_secs_f64(jitter_ms / 1000.0),
        loss,
        down_bps,
        up_bps,
        queue_bytes: bdp_queue(down_bps.max(up_bps), rtt),
        mtu: DEFAULT_MTU,
    };
    profile.validate()?;
    Ok(profile)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::relay::Emulator;

    fn probe_through(truth: &Profile, plan: ProbePlan) -> Probe {
        let echo_socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let echo_addr = echo_socket.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let st = stop.clone();
        let echo_thread = std::thread::spawn(move || echo(echo_socket, st));
        let emu = Emulator::start("127.0.0.1:0".parse().unwrap(), echo_addr, truth, 21).unwrap();
        let p = probe(emu.local_addr(), plan, &|_| {}).unwrap();
        stop.store(true, Ordering::Relaxed);
        echo_thread.join().unwrap().unwrap();
        p
    }

    #[test]
    fn a_probe_through_the_emulator_recovers_delay_jitter_and_loss() {
        let mut truth = Profile::named("broadband").unwrap();
        truth.key = "truth".into();
        truth.rtt = Duration::from_millis(30);
        truth.jitter = Duration::from_millis(6);
        truth.loss = Loss::Random { rate: 0.02 };
        truth.down_bps = 0;
        truth.up_bps = 0;
        // Pings 12 ms apart, longer than a jitter slot, so each ping draws
        // its own offsets.
        let plan = ProbePlan {
            seconds: 15,
            ping_hz: 83,
            ping_size: 300,
            trains: 2,
            train_len: 16,
            train_gap: Duration::from_millis(60),
        };
        let run = || {
            let p = probe_through(&truth, plan);
            let got = to_profile(&p, "measured", "Measured").unwrap();
            let ms = |d: Duration| d.as_secs_f64() * 1000.0;
            (ms(got.rtt), ms(got.jitter), directional_loss(&p))
        };
        crate::timed(run, |&(rtt, jitter, (up, down))| {
            (rtt - 30.0).abs() < 2.0
                && (jitter - 6.0).abs() < 2.0
                && (up - 0.02).abs() < 0.015
                && (down - 0.02).abs() < 0.015
        });
    }

    #[test]
    fn a_probe_through_the_emulator_recovers_the_bandwidth_each_way() {
        let mut truth = Profile::named("broadband").unwrap();
        truth.key = "truth".into();
        truth.rtt = Duration::from_millis(20);
        truth.loss = Loss::None;
        truth.down_bps = 24_000_000;
        truth.up_bps = 6_000_000;
        let plan = ProbePlan {
            seconds: 2,
            ping_hz: 50,
            ping_size: 300,
            trains: 12,
            train_len: 16,
            train_gap: Duration::from_millis(60),
        };
        let run = || {
            let p = probe_through(&truth, plan);
            let got = to_profile(&p, "measured", "Measured").unwrap();
            (got.down_bps, got.up_bps)
        };
        crate::timed(run, |&(down, up)| {
            (down as f64 / 24e6 - 1.0).abs() < 0.06 && (up as f64 / 6e6 - 1.0).abs() < 0.06
        });
    }

    #[test]
    fn the_echo_ignores_requests_without_a_valid_cookie() {
        let s = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = s.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let st = stop.clone();
        let t = std::thread::spawn(move || echo(s, st));
        let c = UdpSocket::bind("127.0.0.1:0").unwrap();
        c.set_read_timeout(Some(Duration::from_millis(300)))
            .unwrap();
        let mut m = vec![0u8; PAD];
        m[..4].copy_from_slice(MAGIC);
        m[4] = b'T';
        m[29..31].copy_from_slice(&32u16.to_be_bytes());
        m[31..33].copy_from_slice(&1200u16.to_be_bytes());
        c.send_to(&m, addr).unwrap();
        let mut b = [0u8; 2000];
        assert!(
            c.recv_from(&mut b).is_err(),
            "a train went to an unproven address"
        );
        // A short hello is ignored too: the echo never answers more bytes
        // than it was sent before the address is proven.
        let mut hello = vec![0u8; 100];
        hello[..4].copy_from_slice(MAGIC);
        hello[4] = b'H';
        c.send_to(&hello, addr).unwrap();
        assert!(c.recv_from(&mut b).is_err());
        stop.store(true, Ordering::Relaxed);
        t.join().unwrap().unwrap();
    }

    #[test]
    fn loss_runs_and_directions_are_counted_correctly() {
        let p = Probe {
            pings_sent: 10,
            pings_at_server: 9,
            rtts: [0u32, 1, 4, 5, 6, 9].iter().map(|s| (*s, 10.0)).collect(),
            ..Probe::default()
        };
        // Missing 2-3 and 7-8: two runs of two.
        assert_eq!(mean_loss_run(&p), 2.0);
        let (up, down) = directional_loss(&p);
        assert!((up - 0.1).abs() < 1e-12);
        assert!((down - (1.0 - 6.0 / 9.0)).abs() < 1e-12);
    }
}
