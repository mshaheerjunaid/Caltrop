//! One direction of an emulated link, as pure arithmetic over arrival
//! times, so every rule can be tested without a socket.
//!
//! A datagram that arrives at time `t` meets, in order:
//!
//! 1. the MTU: a payload over the limit is dropped;
//! 2. loss: the loss model decides, one draw per datagram;
//! 3. the bottleneck: it waits until the link is free, is dropped if the
//!    bytes already queued plus its own exceed the queue, and then occupies
//!    the link for its wire size divided by the rate;
//! 4. propagation: half the round trip plus the current jitter offset, but
//!    never ahead of the datagram before it, so jitter delays without
//!    reordering.
//!
//! The result is the instant the datagram leaves the emulator.
//!
//! Jitter is drawn per slot of [`JITTER_SLOT`], not per datagram. Each
//! direction keeps one offset, drawn evenly from ±J/2, until a datagram
//! arrives after its slot has ended, which draws the next. Datagrams that
//! travel together share an offset and keep their spacing, as they do on a
//! real path, where delay varies with queues that every packet of a burst
//! passes through. Drawing per datagram instead, the common shortcut, lets
//! each packet of a burst wait for the slowest draw before it, which pins a
//! busy flow near the top of the jitter range and squeezes its bursts.

use crate::profile::{Loss, Profile, UDP_IPV4_OVERHEAD};
use rand::rngs::StdRng;
use rand::{RngExt as _, SeedableRng as _};
use std::time::{Duration, Instant};

/// How long one jitter offset lasts.
pub const JITTER_SLOT: Duration = Duration::from_millis(10);

/// The rules for one direction.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Direction {
    pub bps: u64,
    pub delay: Duration,
    pub jitter_half: Duration,
    pub loss: Loss,
    pub queue_bytes: u64,
    pub mtu: usize,
}

impl Direction {
    /// Client to server.
    pub fn up(p: &Profile) -> Direction {
        Direction::from(p, p.up_bps)
    }

    /// Server to client.
    pub fn down(p: &Profile) -> Direction {
        Direction::from(p, p.down_bps)
    }

    fn from(p: &Profile, bps: u64) -> Direction {
        Direction {
            bps,
            delay: p.rtt / 2,
            jitter_half: p.jitter / 2,
            loss: p.loss,
            queue_bytes: p.queue_bytes,
            mtu: p.mtu,
        }
    }
}

/// What happens to one datagram.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Leaves the emulator at this instant.
    Deliver(Instant),
    DropMtu,
    DropLoss,
    DropQueue,
}

/// Counters for one direction.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counts {
    pub datagrams: u64,
    pub bytes: u64,
    pub delivered: u64,
    pub drop_mtu: u64,
    pub drop_loss: u64,
    pub drop_queue: u64,
    pub peak_queue_bytes: u64,
}

/// The state of one direction.
#[derive(Debug)]
pub struct Shaper {
    dir: Direction,
    rng: StdRng,
    bad: bool,
    link_free: Option<Instant>,
    last_out: Option<Instant>,
    slot: Option<(Instant, f64)>,
    pub counts: Counts,
}

impl Shaper {
    pub fn new(dir: Direction, seed: u64) -> Shaper {
        Shaper {
            dir,
            rng: StdRng::seed_from_u64(seed),
            bad: false,
            link_free: None,
            last_out: None,
            slot: None,
            counts: Counts::default(),
        }
    }

    pub fn direction(&self) -> Direction {
        self.dir
    }

    /// Switches to new rules with an empty link. Datagrams already admitted
    /// keep the times they were given.
    pub fn reconfigure(&mut self, dir: Direction) {
        self.dir = dir;
        self.bad = false;
        self.link_free = None;
        self.slot = None;
    }

    /// The jitter offset in seconds for a datagram leaving the bottleneck
    /// at `t`.
    fn offset(&mut self, t: Instant) -> f64 {
        let j = self.dir.jitter_half.as_secs_f64();
        if j == 0.0 {
            return 0.0;
        }
        match self.slot {
            Some((start, off)) if t < start + JITTER_SLOT => off,
            _ => {
                let off = self.rng.random::<f64>() * 2.0 * j - j;
                self.slot = Some((t, off));
                off
            }
        }
    }

    fn lost(&mut self) -> bool {
        match self.dir.loss {
            Loss::None => false,
            Loss::Random { rate } => self.rng.random::<f64>() < rate,
            Loss::Bursty { rate, burst } => {
                let (p, r) = Loss::gilbert(rate, burst);
                let flip = self.rng.random::<f64>();
                self.bad = if self.bad { flip >= r } else { flip < p };
                self.bad
            }
        }
    }

    /// Decides the fate of a datagram of `payload` bytes arriving at `now`.
    pub fn admit(&mut self, now: Instant, payload: usize) -> Verdict {
        self.counts.datagrams += 1;
        self.counts.bytes += payload as u64;
        if payload > self.dir.mtu {
            self.counts.drop_mtu += 1;
            return Verdict::DropMtu;
        }
        if self.lost() {
            self.counts.drop_loss += 1;
            return Verdict::DropLoss;
        }
        let wire = (payload + UDP_IPV4_OVERHEAD) as u64;
        let departure = if self.dir.bps == 0 {
            now
        } else {
            let start = self.link_free.map_or(now, |f| f.max(now));
            let waiting = (start - now).as_secs_f64() * self.dir.bps as f64 / 8.0;
            let queued = waiting.ceil() as u64;
            if queued + wire > self.dir.queue_bytes {
                self.counts.drop_queue += 1;
                return Verdict::DropQueue;
            }
            self.counts.peak_queue_bytes = self.counts.peak_queue_bytes.max(queued + wire);
            let busy = Duration::from_secs_f64(wire as f64 * 8.0 / self.dir.bps as f64);
            let done = start + busy;
            self.link_free = Some(done);
            done
        };
        let mut out = departure + self.dir.delay;
        let draw = self.offset(departure);
        if draw >= 0.0 {
            out += Duration::from_secs_f64(draw);
        } else {
            out -= Duration::from_secs_f64(-draw);
        }
        if let Some(last) = self.last_out {
            out = out.max(last);
        }
        self.last_out = Some(out);
        self.counts.delivered += 1;
        Verdict::Deliver(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::Profile;

    fn at(v: Verdict) -> Instant {
        match v {
            Verdict::Deliver(t) => t,
            other => panic!("expected delivery, got {other:?}"),
        }
    }

    #[test]
    fn delay_is_half_the_round_trip_each_way() {
        let p = Profile::named("transcontinental").unwrap();
        let mut s = Shaper::new(Direction::up(&p), 1);
        let t0 = Instant::now();
        let out = at(s.admit(t0, 100));
        let serial = Duration::from_secs_f64(128.0 * 8.0 / 20e6);
        assert_eq!(out - t0, Duration::from_millis(75) + serial);
    }

    #[test]
    fn the_bottleneck_spaces_datagrams_and_drops_past_the_queue() {
        let mut p = Profile::named("lossy").unwrap();
        p.loss = Loss::None;
        let mut s = Shaper::new(Direction::down(&p), 2);
        let t0 = Instant::now();
        let mut outs = Vec::new();
        let mut dropped = 0;
        for _ in 0..100 {
            match s.admit(t0, 1200) {
                Verdict::Deliver(t) => outs.push(t),
                Verdict::DropQueue => dropped += 1,
                v => panic!("{v:?}"),
            }
        }
        // 64 KiB of queue holds 53 datagrams of 1,228 wire bytes.
        assert_eq!(outs.len(), 53);
        assert_eq!(dropped, 47);
        let gap = outs[1] - outs[0];
        let expect = Duration::from_secs_f64(1228.0 * 8.0 / 5e6);
        assert!(gap.abs_diff(expect) < Duration::from_micros(2), "{gap:?}");
        assert!(s.counts.peak_queue_bytes <= p.queue_bytes);
    }

    #[test]
    fn jitter_stays_in_bounds_and_never_reorders() {
        let mut p = Profile::named("mobile").unwrap();
        p.loss = Loss::None;
        p.up_bps = 0;
        let mut s = Shaper::new(Direction::up(&p), 3);
        let t0 = Instant::now();
        let mut last = t0;
        let (mut lo, mut hi) = (Duration::MAX, Duration::ZERO);
        for i in 0..5_000u64 {
            let now = t0 + Duration::from_millis(5 * i);
            let out = at(s.admit(now, 200));
            assert!(out >= last);
            last = out;
            let d = out - now;
            lo = lo.min(d);
            hi = hi.max(d);
        }
        assert!(lo >= Duration::from_millis(20) && hi <= Duration::from_millis(40));
        assert!(lo < Duration::from_millis(21) && hi > Duration::from_millis(39));
    }

    #[test]
    fn a_burst_inside_one_jitter_slot_keeps_its_spacing() {
        let mut p = Profile::named("mobile").unwrap();
        p.loss = Loss::None;
        let mut s = Shaper::new(Direction::down(&p), 7);
        let t0 = Instant::now();
        let outs: Vec<Instant> = (0..6).map(|_| at(s.admit(t0, 1200))).collect();
        let serial = Duration::from_secs_f64(1228.0 * 8.0 / 10e6);
        for w in outs.windows(2) {
            assert!((w[1] - w[0]).abs_diff(serial) < Duration::from_micros(2));
        }
    }

    #[test]
    fn random_and_bursty_loss_hit_their_rates() {
        let mut p = Profile::named("lossy").unwrap();
        p.down_bps = 0;
        let mut s = Shaper::new(Direction::down(&p), 4);
        let t0 = Instant::now();
        let n = 200_000;
        let mut runs = Vec::new();
        let mut run = 0u64;
        for _ in 0..n {
            if s.admit(t0, 100) == Verdict::DropLoss {
                run += 1;
            } else if run > 0 {
                runs.push(run);
                run = 0;
            }
        }
        let rate = s.counts.drop_loss as f64 / n as f64;
        let mean_run = runs.iter().sum::<u64>() as f64 / runs.len() as f64;
        assert!((rate - 0.04).abs() < 0.004, "rate {rate}");
        assert!((mean_run - 3.0).abs() < 0.2, "mean run {mean_run}");

        p.loss = Loss::Random { rate: 0.01 };
        let mut s = Shaper::new(Direction::down(&p), 5);
        for _ in 0..n {
            s.admit(t0, 100);
        }
        let rate = s.counts.drop_loss as f64 / n as f64;
        assert!((rate - 0.01).abs() < 0.001, "rate {rate}");
    }

    #[test]
    fn oversized_datagrams_are_dropped_at_the_mtu() {
        let p = Profile::named("lab").unwrap();
        let mut s = Shaper::new(Direction::up(&p), 6);
        let t0 = Instant::now();
        assert!(matches!(s.admit(t0, 1472), Verdict::Deliver(_)));
        assert_eq!(s.admit(t0, 1473), Verdict::DropMtu);
        assert_eq!(s.counts.drop_mtu, 1);
    }

    #[test]
    fn the_same_seed_and_arrivals_give_the_same_fates() {
        let p = Profile::named("lossy").unwrap();
        let t0 = Instant::now();
        let run = |seed| {
            let mut s = Shaper::new(Direction::down(&p), seed);
            (0..2_000u64)
                .map(|i| s.admit(t0 + Duration::from_millis(3 * i), 1000))
                .collect::<Vec<_>>()
        };
        assert_eq!(run(9), run(9));
        assert_ne!(run(9), run(10));
    }
}
