//! The emulator checks itself against its own profile.
//!
//! A test peer runs behind the emulator on this machine, and four probes
//! measure what the emulated link really did: sparse pings for the round
//! trip and its jitter, dense pings for loss, back-to-back bursts each way
//! for bandwidth, and datagrams either side of the MTU. The result is a row
//! of configured-against-measured figures per profile, which is the
//! evidence that the emulator on the machine that ran the experiment
//! behaved as the paper says it did.

use crate::clock::Clock;
use crate::profile::{Loss, Profile, UDP_IPV4_OVERHEAD};
use crate::relay::{Emulator, Report};
use std::io;
use std::net::UdpSocket;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const BURST_PAYLOAD: usize = 1200;
/// Spread between the 5th and 95th percentiles of a round trip whose two
/// directions each add an even draw from ±J/2: the sum is triangular on
/// ±J, and its 90% central range is 2(1 − √0.1)J.
pub const TRIANGULAR_SPREAD: f64 = 2.0 * (1.0 - 0.316_227_766_016_837_94);

/// How long and how hard a check probes.
#[derive(Clone, Copy, Debug)]
pub struct Plan {
    pub sparse_pings: usize,
    pub dense_pings: usize,
    pub dense_gap: Duration,
    pub bursts: usize,
}

impl Default for Plan {
    fn default() -> Plan {
        Plan {
            sparse_pings: 300,
            dense_pings: 3000,
            dense_gap: Duration::from_millis(2),
            bursts: 3,
        }
    }
}

/// Configured and measured figures for one profile.
#[derive(Clone, Debug)]
pub struct Outcome {
    pub profile: Profile,
    pub rtt_median_ms: f64,
    pub rtt_p5_ms: f64,
    pub rtt_p95_ms: f64,
    pub reordered: u64,
    pub dense_sent: usize,
    pub dense_back: usize,
    /// Loss per direction implied by the round-trip loss of dense pings.
    pub loss_measured: f64,
    pub down_mbit: Option<f64>,
    pub up_mbit: Option<f64>,
    /// Whether a datagram one byte over the MTU was dropped while one at the
    /// MTU passed. `None` when the MTU is the largest UDP payload.
    pub mtu_enforced: Option<bool>,
    pub report: Report,
}

fn ms(d: Duration) -> f64 {
    d.as_secs_f64() * 1000.0
}

fn pct(sorted: &[f64], q: f64) -> f64 {
    if sorted.is_empty() {
        return f64::NAN;
    }
    sorted[((sorted.len() - 1) as f64 * q).round() as usize]
}

impl Outcome {
    pub fn rtt_ok(&self) -> bool {
        let want = ms(self.profile.rtt);
        (self.rtt_median_ms - want).abs() <= 0.5 + 0.03 * want
    }

    /// Expected and measured spread between the 5th and 95th percentile.
    pub fn spread(&self) -> (f64, f64) {
        (
            ms(self.profile.jitter) * TRIANGULAR_SPREAD,
            self.rtt_p95_ms - self.rtt_p5_ms,
        )
    }

    pub fn jitter_ok(&self) -> bool {
        let (want, got) = self.spread();
        (got - want).abs() <= 0.5 + 0.3 * want
    }

    /// Loss within four standard errors of the configured rate, with the
    /// error widened for bursty loss, whose draws are correlated.
    pub fn loss_ok(&self) -> bool {
        let want = self.profile.loss.rate();
        let n = self.dense_sent.max(1) as f64;
        let widen = match self.profile.loss {
            Loss::Bursty { burst, .. } => (2.0 * burst).sqrt(),
            _ => 1.0,
        };
        let se = (want * (1.0 - want) / n).sqrt() * widen;
        (self.loss_measured - want).abs() <= (4.0 * se).max(0.002)
    }

    fn rate_ok(got: Option<f64>, want_bps: u64) -> bool {
        match got {
            None => want_bps == 0,
            Some(m) => (m - want_bps as f64 / 1e6).abs() <= 0.05 * want_bps as f64 / 1e6,
        }
    }

    pub fn down_ok(&self) -> bool {
        Outcome::rate_ok(self.down_mbit, self.profile.down_bps)
    }

    pub fn up_ok(&self) -> bool {
        Outcome::rate_ok(self.up_mbit, self.profile.up_bps)
    }

    pub fn passed(&self) -> bool {
        self.misses().is_empty()
    }

    /// What came out off, in words for the summary line.
    pub fn misses(&self) -> Vec<&'static str> {
        let mut out = Vec::new();
        if self.reordered != 0 {
            out.push("reordering");
        }
        if !self.rtt_ok() {
            out.push("round trip");
        }
        if !self.jitter_ok() {
            out.push("jitter");
        }
        if !self.loss_ok() {
            out.push("loss");
        }
        if !self.down_ok() {
            out.push("downlink rate");
        }
        if !self.up_ok() {
            out.push("uplink rate");
        }
        if self.mtu_enforced == Some(false) {
            out.push("MTU");
        }
        out
    }

    pub const CSV_HEADER: &'static str = "profile,name,rtt_set_ms,rtt_median_ms,rtt_p5_ms,rtt_p95_ms,spread_set_ms,spread_measured_ms,reordered,loss_set,loss_measured,dense_sent,dense_back,down_set_mbit,down_measured_mbit,up_set_mbit,up_measured_mbit,mtu,mtu_enforced,late_p99_us,late_max_us,passed";

    pub fn csv_row(&self) -> String {
        let p = &self.profile;
        let opt = |v: Option<f64>| v.map(|x| format!("{x:.3}")).unwrap_or_default();
        let (spread_set, spread_got) = self.spread();
        format!(
            "{},\"{}\",{:.3},{:.3},{:.3},{:.3},{:.3},{:.3},{},{},{:.5},{},{},{},{},{},{},{},{},{},{},{}",
            p.key,
            p.name,
            ms(p.rtt),
            self.rtt_median_ms,
            self.rtt_p5_ms,
            self.rtt_p95_ms,
            spread_set,
            spread_got,
            self.reordered,
            p.loss.rate(),
            self.loss_measured,
            self.dense_sent,
            self.dense_back,
            p.down_bps as f64 / 1e6,
            opt(self.down_mbit),
            p.up_bps as f64 / 1e6,
            opt(self.up_mbit),
            p.mtu,
            self.mtu_enforced.map(|b| b.to_string()).unwrap_or_default(),
            self.report.up.late_p99_us.max(self.report.down.late_p99_us),
            self.report.up.late_max_us.max(self.report.down.late_max_us),
            self.passed()
        )
    }
}

/// Peer state shared with the check.
#[derive(Default)]
struct PeerLog {
    up_arrivals: Vec<Instant>,
    over_mtu: u64,
    at_mtu: u64,
}

/// The test peer: reflects pings, answers burst requests, and logs uplink
/// bursts and MTU probes.
fn peer(socket: UdpSocket, log: Arc<Mutex<PeerLog>>, stop: Arc<AtomicBool>) {
    let mut buf = vec![0u8; 65_535];
    while !stop.load(Ordering::Relaxed) {
        let Ok((n, from)) = socket.recv_from(&mut buf) else {
            continue;
        };
        let now = Instant::now();
        match buf.first() {
            Some(b'p') => {
                let _ = socket.send_to(&buf[..n], from);
            }
            Some(b'b') if n >= 3 => {
                let count = u16::from_be_bytes([buf[1], buf[2]]) as usize;
                let mut d = vec![0u8; BURST_PAYLOAD];
                d[0] = b'd';
                for i in 0..count.min(2_000) {
                    d[1..5].copy_from_slice(&(i as u32).to_be_bytes());
                    let _ = socket.send_to(&d, from);
                }
            }
            Some(b'u') => {
                if let Ok(mut l) = log.lock() {
                    l.up_arrivals.push(now);
                }
            }
            Some(b'm') => {
                if let Ok(mut l) = log.lock() {
                    if buf[1] == 1 {
                        l.over_mtu += 1;
                    } else {
                        l.at_mtu += 1;
                    }
                }
            }
            _ => {}
        }
    }
}

/// Everything the client heard, stamped by a thread that does nothing but
/// listen, so a send never delays a receive or the other way round.
#[derive(Default)]
struct Heard {
    pings: Vec<(u32, bool, Instant)>,
    burst: Vec<Instant>,
}

fn listen(c: UdpSocket, heard: Arc<Mutex<Heard>>, stop: Arc<AtomicBool>) {
    let mut buf = vec![0u8; 65_535];
    while !stop.load(Ordering::Relaxed) {
        let Ok((n, _)) = c.recv_from(&mut buf) else {
            continue;
        };
        let t = Instant::now();
        let Ok(mut h) = heard.lock() else { return };
        if n == 64 && buf[0] == b'p' {
            let seq = u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]);
            h.pings.push((seq, buf[5] == 1, t));
        } else if n == BURST_PAYLOAD && buf[0] == b'd' {
            h.burst.push(t);
        }
    }
}

/// The rate a burst arrived at: the least-squares slope of arrival time
/// against position over the middle 80% of the burst. Both ends are dropped
/// because a release thread woken a little late bunches the first few
/// datagrams, and the slope is fitted to every arrival in between rather
/// than read from the two ends, because a receiving thread that is
/// descheduled for a moment and then drains its socket moves one end by the
/// whole pause. On a 1 Gbit/s link 100 us of that already moves an
/// end-to-end estimate by several per cent.
fn rate_mbit(times: &[Instant], wire: usize) -> Option<f64> {
    if times.len() < 10 {
        return None;
    }
    let trim = times.len() / 10;
    let mid = &times[trim..times.len() - trim];
    let t0 = mid[0];
    let n = mid.len() as f64;
    let xs = (0..mid.len()).map(|i| i as f64);
    let ys: Vec<f64> = mid.iter().map(|t| (*t - t0).as_secs_f64()).collect();
    let mean_x = (n - 1.0) / 2.0;
    let mean_y = ys.iter().sum::<f64>() / n;
    let (mut sxy, mut sxx) = (0.0, 0.0);
    for (x, y) in xs.zip(&ys) {
        sxy += (x - mean_x) * (y - mean_y);
        sxx += (x - mean_x) * (x - mean_x);
    }
    let per_datagram = sxy / sxx;
    (per_datagram > 0.0).then(|| wire as f64 * 8.0 / per_datagram / 1e6)
}

/// The shortest time a rate burst lasts at the link's own rate. Long enough
/// that a receiving thread's scheduling pauses of a few hundred microseconds
/// stay near 1% on the fastest profile.
const RATE_SPAN: Duration = Duration::from_millis(20);

/// Datagrams in one rate burst: enough to fill the queue on slow links, and
/// at least `RATE_SPAN` of sending on fast ones.
fn burst_len(queue_bytes: u64, bps: u64, wire: usize) -> usize {
    if bps == 0 {
        return 0;
    }
    let by_queue = ((queue_bytes as usize / wire).saturating_sub(2)).clamp(10, 400);
    let by_time = (bps as f64 * RATE_SPAN.as_secs_f64() / 8.0 / wire as f64).ceil() as usize;
    by_queue.max(by_time).min(4000)
}

/// Runs the four probes for one profile. Takes a few seconds, longer for
/// slow links and wide jitter.
pub fn check(profile: &Profile, plan: Plan, seed: u64, clock: Clock) -> io::Result<Outcome> {
    let server = crate::relay::bind_udp("127.0.0.1:0".parse().expect("valid"))?;
    server.set_read_timeout(Some(Duration::from_millis(20)))?;
    let log = Arc::new(Mutex::new(PeerLog::default()));
    let stop = Arc::new(AtomicBool::new(false));
    let peer_thread = {
        let (s, l, st) = (server.try_clone()?, log.clone(), stop.clone());
        std::thread::spawn(move || peer(s, l, st))
    };
    let emu = Emulator::start_with_clock(
        "127.0.0.1:0".parse().expect("valid"),
        server.local_addr()?,
        profile,
        seed,
        clock,
    )?;
    let client = crate::relay::bind_udp("127.0.0.1:0".parse().expect("valid"))?;
    client.set_read_timeout(Some(Duration::from_millis(20)))?;
    let heard = Arc::new(Mutex::new(Heard::default()));
    let listener = {
        let (c, h, st) = (client.try_clone()?, heard.clone(), stop.clone());
        std::thread::spawn(move || listen(c, h, st))
    };
    let outcome = probe_all(profile, plan, clock, &emu, &client, &heard, &log);
    emu.wait_idle(Duration::from_secs(2));
    let report = emu.report();
    drop(emu);
    stop.store(true, Ordering::Relaxed);
    let _ = peer_thread.join();
    let _ = listener.join();
    let mut o = outcome?;
    o.report = report;
    Ok(o)
}

fn probe_all(
    profile: &Profile,
    plan: Plan,
    clock: Clock,
    emu: &Emulator,
    client: &UdpSocket,
    heard: &Arc<Mutex<Heard>>,
    log: &Arc<Mutex<PeerLog>>,
) -> io::Result<Outcome> {
    let target = emu.local_addr();
    let tail = profile.rtt + profile.jitter + Duration::from_millis(300);
    let poisoned = || io::Error::other("check state poisoned");

    // Sparse pings, far enough apart that jitter never holds one behind
    // another, for the delay distribution and ordering. Sends keep to a
    // schedule kept by the calibrated clock.
    let gap = (profile.jitter + Duration::from_millis(1))
        .max(crate::shaper::JITTER_SLOT + Duration::from_millis(1));
    let mut sent_at: Vec<Instant> = Vec::with_capacity(plan.sparse_pings);
    let mut ping = [0u8; 64];
    ping[0] = b'p';
    let start = Instant::now();
    for i in 0..plan.sparse_pings as u32 {
        clock.sleep_until(start + gap * i);
        ping[1..5].copy_from_slice(&i.to_be_bytes());
        sent_at.push(Instant::now());
        client.send_to(&ping, target)?;
    }
    std::thread::sleep(tail);

    // Dense pings for loss: only whether each came back matters.
    let mut dense = [0u8; 64];
    dense[0] = b'p';
    dense[5] = 1;
    let start = Instant::now();
    for i in 0..plan.dense_pings as u32 {
        clock.sleep_until(start + plan.dense_gap * i);
        dense[1..5].copy_from_slice(&i.to_be_bytes());
        client.send_to(&dense, target)?;
    }
    std::thread::sleep(tail);

    let (rtts, reordered, back) = {
        let h = heard.lock().map_err(|_| poisoned())?;
        let mut rtts = Vec::new();
        let mut reordered = 0u64;
        let mut highest: Option<u32> = None;
        let mut back = std::collections::HashSet::new();
        for (seq, is_dense, t) in &h.pings {
            if *is_dense {
                back.insert(*seq);
                continue;
            }
            if let Some(at) = sent_at.get(*seq as usize) {
                rtts.push(ms(*t - *at));
            }
            if highest.is_some_and(|x| *seq < x) {
                reordered += 1;
            }
            highest = Some(highest.map_or(*seq, |x| x.max(*seq)));
        }
        rtts.sort_by(f64::total_cmp);
        (rtts, reordered, back.len())
    };
    let rt_loss = 1.0 - back as f64 / plan.dense_pings.max(1) as f64;
    let loss_measured = 1.0 - (1.0 - rt_loss).max(0.0).sqrt();

    // Bursts each way, measured several times with the median kept. On a
    // slow link a burst fills the queue; on a fast one it lasts at least
    // RATE_SPAN, and the queue is widened for the measurement so the burst
    // tests the rate limiter and not the drop-tail. Jitter is switched off
    // meanwhile: it moves whole bursts, and a burst that straddles two
    // jitter slots would be stretched or squeezed by the step between them,
    // which says nothing about the rate limiter either.
    let wire = BURST_PAYLOAD + UDP_IPV4_OVERHEAD;
    let k_down = burst_len(profile.queue_bytes, profile.down_bps, wire);
    let k_up = burst_len(profile.queue_bytes, profile.up_bps, wire);
    let settle = tail + Duration::from_millis(100);
    let mut steady = profile.clone();
    steady.jitter = Duration::ZERO;
    steady.queue_bytes = steady
        .queue_bytes
        .max(((k_down.max(k_up) + 4) * wire) as u64);
    emu.wait_idle(Duration::from_secs(2));
    emu.set_profile(&steady).map_err(io::Error::other)?;
    let mut downs = Vec::new();
    let k = k_down;
    for _ in 0..plan.bursts * usize::from(k > 0) {
        heard.lock().map_err(|_| poisoned())?.burst.clear();
        let mut req = [0u8; 64];
        req[0] = b'b';
        req[1..3].copy_from_slice(&(k as u16).to_be_bytes());
        client.send_to(&req, target)?;
        let span = Duration::from_secs_f64(k as f64 * wire as f64 * 8.0 / profile.down_bps as f64);
        std::thread::sleep(span + settle);
        let arrivals = heard.lock().map_err(|_| poisoned())?.burst.clone();
        if let Some(r) = rate_mbit(&arrivals, wire) {
            downs.push(r);
        }
    }
    let mut ups = Vec::new();
    let k = k_up;
    for _ in 0..plan.bursts * usize::from(k > 0) {
        log.lock().map_err(|_| poisoned())?.up_arrivals.clear();
        let mut d = vec![0u8; BURST_PAYLOAD];
        d[0] = b'u';
        for _ in 0..k {
            client.send_to(&d, target)?;
        }
        let span = Duration::from_secs_f64(k as f64 * wire as f64 * 8.0 / profile.up_bps as f64);
        std::thread::sleep(span + settle);
        let arrivals = log.lock().map_err(|_| poisoned())?.up_arrivals.clone();
        if let Some(r) = rate_mbit(&arrivals, wire) {
            ups.push(r);
        }
    }
    emu.wait_idle(Duration::from_secs(2));
    emu.set_profile(profile).map_err(io::Error::other)?;
    let median = |mut v: Vec<f64>| -> Option<f64> {
        v.sort_by(f64::total_cmp);
        (!v.is_empty()).then(|| v[v.len() / 2])
    };

    // A datagram one byte over the MTU must never arrive, and one at the
    // limit must. Loss takes its share of those too, in runs under some
    // profiles, so they follow one another until one has arrived.
    let mtu_enforced = if profile.mtu < 65_507 {
        let sized = |over: u8| {
            let mut d = vec![0u8; profile.mtu + usize::from(over)];
            d[0] = b'm';
            d[1] = over;
            d
        };
        for _ in 0..5 {
            client.send_to(&sized(1), target)?;
        }
        for _ in 0..400 {
            client.send_to(&sized(0), target)?;
            std::thread::sleep(Duration::from_millis(10));
            if log.lock().map_err(|_| poisoned())?.at_mtu > 0 {
                break;
            }
        }
        std::thread::sleep(settle);
        let l = log.lock().map_err(|_| poisoned())?;
        Some(l.over_mtu == 0 && l.at_mtu > 0)
    } else {
        None
    };

    Ok(Outcome {
        profile: profile.clone(),
        rtt_median_ms: pct(&rtts, 0.5),
        rtt_p5_ms: pct(&rtts, 0.05),
        rtt_p95_ms: pct(&rtts, 0.95),
        reordered,
        dense_sent: plan.dense_pings,
        dense_back: back,
        loss_measured,
        down_mbit: median(downs),
        up_mbit: median(ups),
        mtu_enforced,
        report: Report::default(),
    })
}

/// One check's figures on one line, for a ledger.
pub fn describe(o: &Outcome) -> String {
    let (spread_set, spread_got) = o.spread();
    format!(
        "profile={} rtt_median_ms={:.3} spread_set_ms={spread_set:.3} spread_ms={spread_got:.3} reordered={} loss_set={} loss_measured={:.5} down_mbit={} up_mbit={} mtu_enforced={} passed={} {}",
        o.profile.key,
        o.rtt_median_ms,
        o.reordered,
        o.profile.loss.rate(),
        o.loss_measured,
        o.down_mbit.map(|v| format!("{v:.3}")).unwrap_or_else(|| "none".into()),
        o.up_mbit.map(|v| format!("{v:.3}")).unwrap_or_else(|| "none".into()),
        o.mtu_enforced.map(|b| b.to_string()).unwrap_or_else(|| "none".into()),
        o.passed(),
        o.report.describe()
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn quick() -> Plan {
        Plan {
            sparse_pings: 80,
            dense_pings: 1500,
            dense_gap: Duration::from_micros(500),
            bursts: 2,
        }
    }

    #[test]
    fn the_emulator_passes_its_own_check_on_a_shaped_lossy_link() {
        let mut p = Profile::named("broadband").unwrap();
        p.key = "test".into();
        p.rtt = Duration::from_millis(40);
        p.jitter = Duration::from_millis(4);
        p.loss = Loss::Random { rate: 0.03 };
        p.down_bps = 20_000_000;
        p.up_bps = 8_000_000;
        let run = || check(&p, quick(), 11, Clock::calibrate()).unwrap();
        let o = crate::timed(run, |o| {
            o.reordered == 0 && o.rtt_ok() && o.loss_ok() && o.down_ok() && o.up_ok()
        });
        assert_eq!(o.mtu_enforced, Some(true));
        assert!(o.report.down.counts.drop_loss > 0);
        assert!(o.csv_row().starts_with("test,"));
        assert_eq!(
            o.csv_row().split(',').count(),
            Outcome::CSV_HEADER.split(',').count()
        );
    }

    #[test]
    fn a_run_of_losses_is_not_taken_for_a_wrong_mtu() {
        // With this seed the first 15 datagrams at the limit are lost.
        let mut p = Profile::named("unshaped").unwrap();
        p.loss = Profile::named("lossy").unwrap().loss;
        p.mtu = 1400;
        let plan = Plan {
            sparse_pings: 1,
            dense_pings: 1,
            dense_gap: Duration::ZERO,
            bursts: 0,
        };
        let o = check(&p, plan, 8732, Clock::calibrate()).unwrap();
        assert!(o.report.up.counts.drop_loss >= 15);
        assert_eq!(o.mtu_enforced, Some(true));
    }

    #[test]
    fn a_late_first_datagram_does_not_inflate_the_rate() {
        // 100 datagrams of 1228 B on the wire, 10 us apart (982.4 Mbit/s),
        // with the first released 80 us late and the next one bunched.
        let t0 = Instant::now();
        let mut times: Vec<Instant> = (0..100u64)
            .map(|i| t0 + Duration::from_micros(10 * i))
            .collect();
        times[0] += Duration::from_micros(80);
        times[1] += Duration::from_micros(70);
        let got = rate_mbit(&times, 1228).unwrap();
        assert!((got - 982.4).abs() < 0.5, "{got}");
        assert!(rate_mbit(&times[..9], 1228).is_none());
    }

    #[test]
    fn a_receiver_pause_near_the_end_barely_moves_the_rate() {
        // 2,000 datagrams of 1228 B, 10 us apart (982.4 Mbit/s). The
        // receiving thread is descheduled for 1 ms just before the last
        // datagram it keeps, then drains its socket at 1 us a datagram.
        let t0 = Instant::now();
        let pause = (
            t0 + Duration::from_micros(17_000),
            t0 + Duration::from_micros(18_000),
        );
        let mut last = t0;
        let times: Vec<Instant> = (0..2000u64)
            .map(|i| {
                let at = t0 + Duration::from_micros(10 * i);
                let ready = if at >= pause.0 && at < pause.1 {
                    pause.1
                } else {
                    at
                };
                last = ready.max(last + Duration::from_micros(1));
                last
            })
            .collect();
        let got = rate_mbit(&times, 1228).unwrap();
        assert!((got - 982.4).abs() < 0.03 * 982.4, "{got}");
    }

    #[test]
    fn fast_links_get_bursts_that_last_long_enough() {
        let wire = BURST_PAYLOAD + UDP_IPV4_OVERHEAD;
        // Lab: 1 Gbit/s behind a 125 kB queue would give under 1 ms.
        let k = burst_len(125_000, 1_000_000_000, wire);
        assert!(k as f64 * wire as f64 * 8.0 / 1e9 >= RATE_SPAN.as_secs_f64());
        // Slow links keep the queue-filling burst.
        assert_eq!(burst_len(65_536, 5_000_000, wire), 51);
        assert_eq!(burst_len(125_000, 0, wire), 0);
    }

    #[test]
    fn the_triangular_spread_constant_is_right() {
        // Two even draws on ±1/2 sum to a triangle on ±1; its 5th
        // percentile x solves (x + 1)^2 / 2 = 0.05.
        let x = -1.0 + 0.1f64.sqrt();
        assert!((TRIANGULAR_SPREAD - 2.0 * -x).abs() < 1e-12);
    }
}
