//! Sleeping to the microsecond on an ordinary desktop.
//!
//! An emulated 1 ms round trip is meaningless if the thread that releases
//! each datagram wakes a millisecond late. The operating system's sleep is
//! trusted only as far as this machine shows it can be. A calibration run
//! at start-up measures how late a 1 ms sleep returns. A wait then sleeps
//! in halves of the time left, so no single sleep is long enough to
//! overshoot by much, and spins through the final stretch that the
//! calibration says sleep cannot be trusted with. On Windows 10 1803 and
//! later, Rust's standard sleep uses a high-resolution waitable timer and
//! that stretch is about a millisecond; on an older system it grows, and
//! the emulator spends a core to stay on time, which it reports rather
//! than hides.

use std::time::{Duration, Instant};

/// A calibrated waiter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Clock {
    spin: Duration,
    overshoot: Duration,
}

/// The longest spin the clock will accept before it trusts sleep instead.
pub const MAX_SPIN: Duration = Duration::from_millis(20);
const PROBE: Duration = Duration::from_millis(1);

impl Clock {
    /// Measures this machine's sleep overshoot. Takes about 80 ms.
    pub fn calibrate() -> Clock {
        let mut over: Vec<Duration> = (0..61)
            .map(|_| {
                let t = Instant::now();
                std::thread::sleep(PROBE);
                t.elapsed().saturating_sub(PROBE)
            })
            .collect();
        over.sort();
        // The second-worst of 61, about the 97th percentile: high enough to
        // cover ordinary jitter, low enough that one preemption during
        // calibration does not set the clock spinning for the whole run.
        Clock::with_overshoot(over[59])
    }

    /// A clock for a known overshoot, mainly for tests.
    pub fn with_overshoot(overshoot: Duration) -> Clock {
        let spin =
            (overshoot + Duration::from_micros(100)).clamp(Duration::from_micros(100), MAX_SPIN);
        Clock { spin, overshoot }
    }

    /// How close to a deadline the clock stops sleeping and spins.
    pub fn spin_window(&self) -> Duration {
        self.spin
    }

    /// How late a 1 ms sleep returned at calibration (about the 97th
    /// percentile).
    pub fn overshoot(&self) -> Duration {
        self.overshoot
    }

    /// True when sleep is too coarse for the clock to idle between
    /// datagrams, so precision costs a busy core.
    pub fn is_coarse(&self) -> bool {
        self.spin > Duration::from_millis(2)
    }

    /// Returns at `deadline`, or as soon after it as the scheduler allows.
    pub fn sleep_until(&self, deadline: Instant) {
        loop {
            let now = Instant::now();
            if now >= deadline {
                return;
            }
            let left = deadline - now;
            if left > 2 * self.spin {
                std::thread::sleep(left / 2);
            } else if left > self.spin + Duration::from_micros(50) {
                std::thread::sleep(left - self.spin);
            } else {
                std::hint::spin_loop();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_calibrated_clock_wakes_close_to_its_deadlines() {
        // A loaded test machine can preempt a spinning thread now and then;
        // the median and the 90th percentile still show a clock that is
        // nowhere near a 15.6 ms tick.
        crate::timed(
            || {
                let c = Clock::calibrate();
                assert!(c.spin_window() >= Duration::from_micros(100));
                let mut late: Vec<Duration> = (0..60u64)
                    .map(|i| {
                        let d = Instant::now() + Duration::from_micros(200 + 331 * i);
                        c.sleep_until(d);
                        Instant::now() - d
                    })
                    .collect();
                late.sort();
                (late[30], late[54])
            },
            |&(median, p90)| median < Duration::from_micros(200) && p90 < Duration::from_millis(1),
        );
    }

    #[test]
    fn the_spin_window_follows_the_overshoot_within_bounds() {
        assert_eq!(
            Clock::with_overshoot(Duration::ZERO).spin_window(),
            Duration::from_micros(100)
        );
        assert_eq!(
            Clock::with_overshoot(Duration::from_millis(1)).spin_window(),
            Duration::from_micros(1100)
        );
        let coarse = Clock::with_overshoot(Duration::from_millis(16));
        assert!(coarse.is_coarse());
        assert_eq!(
            Clock::with_overshoot(Duration::from_secs(1)).spin_window(),
            MAX_SPIN
        );
    }
}
