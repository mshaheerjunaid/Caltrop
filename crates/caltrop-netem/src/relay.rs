//! The emulator itself: a UDP relay with one shaped link in each direction.
//!
//! Clients send to the emulator's address instead of the server's. Each
//! client address gets its own upstream socket, as behind a NAT, so the
//! server sees one source per client and its replies find their way back.
//! All clients share the same two shapers, because they share one access
//! link: a page that opens six connections fills one queue, not six.
//!
//! Work is split over plain threads rather than an async runtime, because
//! the release of each datagram must not wait for a busy scheduler. A
//! receiving thread stamps every datagram the moment it arrives and asks
//! the shaper when it may leave; a sending thread per direction holds it
//! until then with the calibrated [`Clock`] and records how late it really
//! left, which is the emulator's own error and goes into every report.

use crate::clock::Clock;
use crate::profile::Profile;
use crate::shaper::{Counts, Direction, Shaper, Verdict};
use socket2::{Domain, Protocol, Socket, Type};
use std::collections::HashMap;
use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

/// Most client addresses served at once.
pub const MAX_FLOWS: usize = 256;
/// A flow with no datagram either way for this long is closed.
pub const FLOW_IDLE: Duration = Duration::from_secs(120);
const POLL: Duration = Duration::from_millis(50);
const MAX_DATAGRAM: usize = 65_535;
const MAX_LATENESS_SAMPLES: usize = 500_000;

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    // A thread that panicked while holding a lock leaves plain counters and
    // queues behind, which are still safe to read.
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// Binds a UDP socket with large buffers, so a burst from a fast server is
/// queued by the shaper, where it is counted, and not silently dropped by
/// the operating system.
pub fn bind_udp(addr: SocketAddr) -> io::Result<UdpSocket> {
    let domain = if addr.is_ipv4() {
        Domain::IPV4
    } else {
        Domain::IPV6
    };
    let s = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    let _ = s.set_recv_buffer_size(8 << 20);
    let _ = s.set_send_buffer_size(8 << 20);
    s.bind(&addr.into())?;
    Ok(s.into())
}

fn ignorable(e: &io::Error) -> bool {
    // Windows reports an ICMP port-unreachable from an earlier send as a
    // reset on the next receive; Linux reports it as refused on a connected
    // socket. Neither says anything about this datagram.
    matches!(
        e.kind(),
        io::ErrorKind::WouldBlock
            | io::ErrorKind::TimedOut
            | io::ErrorKind::Interrupted
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionRefused
    )
}

#[derive(Debug)]
struct Flow {
    client: SocketAddr,
    socket: UdpSocket,
    last_ms: AtomicU64,
    closed: AtomicBool,
}

struct Packet {
    at: Instant,
    flow: Arc<Flow>,
    data: Vec<u8>,
}

#[derive(Default)]
struct Lateness {
    samples: Vec<u32>,
    sent: u64,
}

/// What one direction did since the last reset.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct DirectionReport {
    pub counts: Counts,
    pub sent: u64,
    /// How late datagrams left compared with their scheduled time, in
    /// microseconds.
    pub late_p50_us: u32,
    pub late_p99_us: u32,
    pub late_max_us: u32,
}

/// Both directions plus the flows that were refused.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Report {
    pub up: DirectionReport,
    pub down: DirectionReport,
    pub refused_flows: u64,
}

impl Report {
    /// One line for a ledger entry.
    pub fn describe(&self) -> String {
        let d = |n: &str, r: &DirectionReport| {
            format!(
                "{n}_datagrams={} {n}_delivered={} {n}_drop_loss={} {n}_drop_queue={} {n}_drop_mtu={} {n}_peak_queue={} {n}_late_p50_us={} {n}_late_p99_us={} {n}_late_max_us={}",
                r.counts.datagrams,
                r.counts.delivered,
                r.counts.drop_loss,
                r.counts.drop_queue,
                r.counts.drop_mtu,
                r.counts.peak_queue_bytes,
                r.late_p50_us,
                r.late_p99_us,
                r.late_max_us
            )
        };
        format!(
            "{} {} refused_flows={}",
            d("up", &self.up),
            d("down", &self.down),
            self.refused_flows
        )
    }

    /// Datagrams dropped on purpose in both directions.
    pub fn drops(&self) -> u64 {
        let c = |r: &DirectionReport| r.counts.drop_loss + r.counts.drop_queue + r.counts.drop_mtu;
        c(&self.up) + c(&self.down)
    }
}

struct Inner {
    listen: UdpSocket,
    upstream: Mutex<SocketAddr>,
    flows: Mutex<HashMap<SocketAddr, Arc<Flow>>>,
    up: Mutex<Shaper>,
    down: Mutex<Shaper>,
    up_tx: Mutex<Sender<Packet>>,
    down_tx: Mutex<Sender<Packet>>,
    up_late: Mutex<Lateness>,
    down_late: Mutex<Lateness>,
    profile: Mutex<Profile>,
    stop: AtomicBool,
    in_flight: AtomicUsize,
    refused: AtomicU64,
    clock: Clock,
    epoch: Instant,
    threads: Mutex<Vec<JoinHandle<()>>>,
}

impl Inner {
    fn now_ms(&self) -> u64 {
        self.epoch.elapsed().as_millis() as u64
    }

    fn flow_for(self: &Arc<Self>, client: SocketAddr) -> Option<Arc<Flow>> {
        let mut flows = lock(&self.flows);
        if let Some(f) = flows.get(&client) {
            if !f.closed.load(Ordering::Relaxed) {
                return Some(f.clone());
            }
        }
        flows.retain(|_, f| !f.closed.load(Ordering::Relaxed));
        if flows.len() >= MAX_FLOWS {
            self.refused.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        let upstream = *lock(&self.upstream);
        let local: SocketAddr = if upstream.is_ipv4() {
            if upstream.ip().is_loopback() {
                "127.0.0.1:0"
            } else {
                "0.0.0.0:0"
            }
        } else if upstream.ip().is_loopback() {
            "[::1]:0"
        } else {
            "[::]:0"
        }
        .parse()
        .expect("valid address");
        let socket = bind_udp(local).ok()?;
        socket.connect(upstream).ok()?;
        socket.set_read_timeout(Some(POLL)).ok()?;
        let flow = Arc::new(Flow {
            client,
            socket,
            last_ms: AtomicU64::new(self.now_ms()),
            closed: AtomicBool::new(false),
        });
        flows.insert(client, flow.clone());
        drop(flows);
        let inner = self.clone();
        let f = flow.clone();
        let handle = std::thread::Builder::new()
            .name("netem-flow".into())
            .spawn(move || inner.serve_flow(f))
            .ok()?;
        let mut threads = lock(&self.threads);
        threads.retain(|h| !h.is_finished());
        threads.push(handle);
        Some(flow)
    }

    /// Receives from clients and admits datagrams upward.
    fn serve_clients(self: Arc<Self>) {
        let mut buf = vec![0u8; MAX_DATAGRAM];
        while !self.stop.load(Ordering::Relaxed) {
            let (n, from) = match self.listen.recv_from(&mut buf) {
                Ok(x) => x,
                Err(e) if ignorable(&e) => continue,
                Err(_) => {
                    std::thread::sleep(POLL);
                    continue;
                }
            };
            let now = Instant::now();
            let Some(flow) = self.flow_for(from) else {
                continue;
            };
            flow.last_ms.store(self.now_ms(), Ordering::Relaxed);
            let mut shaper = lock(&self.up);
            if let Verdict::Deliver(at) = shaper.admit(now, n) {
                self.in_flight.fetch_add(1, Ordering::SeqCst);
                let sent = lock(&self.up_tx).send(Packet {
                    at,
                    flow,
                    data: buf[..n].to_vec(),
                });
                if sent.is_err() {
                    self.in_flight.fetch_sub(1, Ordering::SeqCst);
                }
            }
        }
    }

    /// Receives from the server on one flow and admits datagrams downward.
    fn serve_flow(self: Arc<Self>, flow: Arc<Flow>) {
        let mut buf = vec![0u8; MAX_DATAGRAM];
        while !self.stop.load(Ordering::Relaxed) && !flow.closed.load(Ordering::Relaxed) {
            match flow.socket.recv(&mut buf) {
                Ok(n) => {
                    let now = Instant::now();
                    flow.last_ms.store(self.now_ms(), Ordering::Relaxed);
                    let mut shaper = lock(&self.down);
                    if let Verdict::Deliver(at) = shaper.admit(now, n) {
                        self.in_flight.fetch_add(1, Ordering::SeqCst);
                        let sent = lock(&self.down_tx).send(Packet {
                            at,
                            flow: flow.clone(),
                            data: buf[..n].to_vec(),
                        });
                        if sent.is_err() {
                            self.in_flight.fetch_sub(1, Ordering::SeqCst);
                        }
                    }
                }
                Err(e) if ignorable(&e) => {
                    let idle = self
                        .now_ms()
                        .saturating_sub(flow.last_ms.load(Ordering::Relaxed));
                    if idle > FLOW_IDLE.as_millis() as u64 {
                        flow.closed.store(true, Ordering::Relaxed);
                    }
                }
                Err(_) => std::thread::sleep(POLL),
            }
        }
        flow.closed.store(true, Ordering::Relaxed);
    }

    /// Releases admitted datagrams on time, in one direction.
    fn release(self: Arc<Self>, rx: Receiver<Packet>, upward: bool) {
        loop {
            let p = match rx.recv_timeout(POLL) {
                Ok(p) => p,
                Err(RecvTimeoutError::Timeout) => {
                    if self.stop.load(Ordering::Relaxed) {
                        return;
                    }
                    continue;
                }
                Err(RecvTimeoutError::Disconnected) => return,
            };
            if self.stop.load(Ordering::Relaxed) {
                return;
            }
            self.clock.sleep_until(p.at);
            let late = Instant::now().saturating_duration_since(p.at);
            let _ = if upward {
                p.flow.socket.send(&p.data)
            } else {
                self.listen.send_to(&p.data, p.flow.client)
            };
            self.in_flight.fetch_sub(1, Ordering::SeqCst);
            let mut l = lock(if upward {
                &self.up_late
            } else {
                &self.down_late
            });
            l.sent += 1;
            if l.samples.len() < MAX_LATENESS_SAMPLES {
                l.samples
                    .push(late.as_micros().min(u32::MAX as u128) as u32);
            }
        }
    }
}

/// A running emulator. Dropping it stops every thread.
pub struct Emulator {
    inner: Arc<Inner>,
}

fn report(counts: Counts, late: &Lateness) -> DirectionReport {
    let mut s = late.samples.clone();
    s.sort_unstable();
    let q = |f: f64| -> u32 {
        if s.is_empty() {
            0
        } else {
            s[((s.len() - 1) as f64 * f).round() as usize]
        }
    };
    DirectionReport {
        counts,
        sent: late.sent,
        late_p50_us: q(0.5),
        late_p99_us: q(0.99),
        late_max_us: s.last().copied().unwrap_or(0),
    }
}

impl Emulator {
    /// Starts relaying from `listen` to `upstream` under `profile`. The
    /// seed fixes the loss and jitter draws; it goes into every record.
    pub fn start(
        listen: SocketAddr,
        upstream: SocketAddr,
        profile: &Profile,
        seed: u64,
    ) -> io::Result<Emulator> {
        Emulator::start_with_clock(listen, upstream, profile, seed, Clock::calibrate())
    }

    /// [`Emulator::start`] with a clock calibrated elsewhere.
    pub fn start_with_clock(
        listen: SocketAddr,
        upstream: SocketAddr,
        profile: &Profile,
        seed: u64,
        clock: Clock,
    ) -> io::Result<Emulator> {
        profile
            .validate()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        let socket = bind_udp(listen)?;
        socket.set_read_timeout(Some(POLL))?;
        let (up_tx, up_rx) = mpsc::channel();
        let (down_tx, down_rx) = mpsc::channel();
        let inner = Arc::new(Inner {
            listen: socket,
            upstream: Mutex::new(upstream),
            flows: Mutex::new(HashMap::new()),
            up: Mutex::new(Shaper::new(Direction::up(profile), seed)),
            down: Mutex::new(Shaper::new(
                Direction::down(profile),
                seed ^ 0x9e37_79b9_7f4a_7c15,
            )),
            up_tx: Mutex::new(up_tx),
            down_tx: Mutex::new(down_tx),
            up_late: Mutex::new(Lateness::default()),
            down_late: Mutex::new(Lateness::default()),
            profile: Mutex::new(profile.clone()),
            stop: AtomicBool::new(false),
            in_flight: AtomicUsize::new(0),
            refused: AtomicU64::new(0),
            clock,
            epoch: Instant::now(),
            threads: Mutex::new(Vec::new()),
        });
        let spawn = |name: &str, f: Box<dyn FnOnce() + Send>| -> io::Result<JoinHandle<()>> {
            std::thread::Builder::new().name(name.into()).spawn(f)
        };
        let mut handles = Vec::new();
        let i = inner.clone();
        handles.push(spawn("netem-clients", Box::new(move || i.serve_clients()))?);
        let i = inner.clone();
        handles.push(spawn("netem-up", Box::new(move || i.release(up_rx, true)))?);
        let i = inner.clone();
        handles.push(spawn(
            "netem-down",
            Box::new(move || i.release(down_rx, false)),
        )?);
        lock(&inner.threads).extend(handles);
        Ok(Emulator { inner })
    }

    /// The address clients send to.
    pub fn local_addr(&self) -> SocketAddr {
        self.inner
            .listen
            .local_addr()
            .expect("a bound socket has an address")
    }

    pub fn profile(&self) -> Profile {
        lock(&self.inner.profile).clone()
    }

    pub fn clock(&self) -> Clock {
        self.inner.clock
    }

    /// Switches profile. Meant for the quiet moment between measurements:
    /// datagrams already admitted keep their times, the queues start empty.
    pub fn set_profile(&self, profile: &Profile) -> Result<(), String> {
        profile.validate()?;
        lock(&self.inner.up).reconfigure(Direction::up(profile));
        lock(&self.inner.down).reconfigure(Direction::down(profile));
        *lock(&self.inner.profile) = profile.clone();
        Ok(())
    }

    /// Points the emulator at another server and closes every flow, so the
    /// next datagram from each client opens a fresh one.
    pub fn set_upstream(&self, upstream: SocketAddr) {
        *lock(&self.inner.upstream) = upstream;
        for f in lock(&self.inner.flows).drain().map(|(_, f)| f) {
            f.closed.store(true, Ordering::Relaxed);
        }
    }

    pub fn upstream(&self) -> SocketAddr {
        *lock(&self.inner.upstream)
    }

    /// Waits until no admitted datagram is still held, up to `limit`.
    pub fn wait_idle(&self, limit: Duration) -> bool {
        let end = Instant::now() + limit;
        while Instant::now() < end {
            if self.inner.in_flight.load(Ordering::SeqCst) == 0 {
                return true;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        self.inner.in_flight.load(Ordering::SeqCst) == 0
    }

    /// Counters and lateness since the last reset.
    pub fn report(&self) -> Report {
        let up = report(lock(&self.inner.up).counts, &lock(&self.inner.up_late));
        let down = report(lock(&self.inner.down).counts, &lock(&self.inner.down_late));
        Report {
            up,
            down,
            refused_flows: self.inner.refused.load(Ordering::Relaxed),
        }
    }

    pub fn reset_report(&self) {
        lock(&self.inner.up).counts = Counts::default();
        lock(&self.inner.down).counts = Counts::default();
        *lock(&self.inner.up_late) = Lateness::default();
        *lock(&self.inner.down_late) = Lateness::default();
        self.inner.refused.store(0, Ordering::Relaxed);
    }
}

impl Drop for Emulator {
    fn drop(&mut self) {
        self.inner.stop.store(true, Ordering::SeqCst);
        let handles: Vec<JoinHandle<()>> = lock(&self.inner.threads).drain(..).collect();
        for h in handles {
            let _ = h.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::Loss;

    fn echo() -> (UdpSocket, SocketAddr) {
        let s = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = s.local_addr().unwrap();
        let c = s.try_clone().unwrap();
        std::thread::spawn(move || {
            let mut b = [0u8; 2048];
            while let Ok((n, from)) = c.recv_from(&mut b) {
                if &b[..n] == b"stop" {
                    break;
                }
                let _ = c.send_to(&b[..n], from);
            }
        });
        (s, addr)
    }

    fn quiet(rtt_ms: u64) -> Profile {
        let mut p = Profile::named("unshaped").unwrap();
        p.key = "test".into();
        p.rtt = Duration::from_millis(rtt_ms);
        p.loss = Loss::None;
        p
    }

    #[test]
    fn a_round_trip_through_the_relay_takes_the_profiles_rtt() {
        let (_server, addr) = echo();
        let run = || {
            let emu = Emulator::start("127.0.0.1:0".parse().unwrap(), addr, &quiet(30), 1).unwrap();
            let c = UdpSocket::bind("127.0.0.1:0").unwrap();
            c.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            let mut rtts = Vec::new();
            for i in 0..20u8 {
                let t = Instant::now();
                c.send_to(&[i; 100], emu.local_addr()).unwrap();
                let mut b = [0u8; 200];
                let (n, _) = c.recv_from(&mut b).unwrap();
                assert_eq!(&b[..n], &[i; 100]);
                rtts.push(t.elapsed());
            }
            rtts.sort();
            (rtts[10], emu.report())
        };
        let ms = Duration::from_millis;
        let (_, r) = crate::timed(run, |(median, r)| {
            *median >= ms(30) && *median < ms(33) && r.up.late_p99_us < 2_000
        });
        assert_eq!(r.up.counts.delivered, 20);
        assert_eq!(r.down.counts.delivered, 20);
    }

    #[test]
    fn each_client_gets_its_own_flow_and_switching_upstream_closes_them() {
        let (_a, addr_a) = echo();
        let (_b, addr_b) = echo();
        let emu = Emulator::start("127.0.0.1:0".parse().unwrap(), addr_a, &quiet(0), 2).unwrap();
        let ping = |c: &UdpSocket, tag: u8| {
            c.send_to(&[tag; 10], emu.local_addr()).unwrap();
            let mut b = [0u8; 20];
            let (n, from) = c.recv_from(&mut b).unwrap();
            assert_eq!(from, emu.local_addr());
            b[..n].to_vec()
        };
        let c1 = UdpSocket::bind("127.0.0.1:0").unwrap();
        let c2 = UdpSocket::bind("127.0.0.1:0").unwrap();
        for c in [&c1, &c2] {
            c.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        }
        assert_eq!(ping(&c1, 1), vec![1; 10]);
        assert_eq!(ping(&c2, 2), vec![2; 10]);
        assert_eq!(lock(&emu.inner.flows).len(), 2);
        emu.set_upstream(addr_b);
        assert_eq!(lock(&emu.inner.flows).len(), 0);
        assert_eq!(ping(&c1, 3), vec![3; 10]);
        assert_eq!(emu.upstream(), addr_b);
        assert!(emu.wait_idle(Duration::from_secs(1)));
    }
}
