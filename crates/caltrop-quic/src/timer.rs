//! Timers for quinn that keep sub-millisecond time on every system.
//!
//! quinn's own tokio runtime takes its timers from tokio, whose wheel ticks
//! in whole milliseconds and, on Windows, waits on I/O completion with the
//! system's default 15.6 ms clock. Pacing, loss detection and
//! acknowledgement delays then fire up to 15 ms late, which would inflate
//! every emulated round trip measured on the study's Windows machine. This
//! runtime is quinn's tokio runtime with one change: timers live on a
//! dedicated thread. It waits on a condition variable, so a new earlier
//! deadline can wake it at once, until shortly before the next deadline,
//! and spins for the rest. How early it stops waiting follows how late this
//! machine's timed waits have actually woken, so a coarse clock costs CPU
//! time rather than accuracy, and no unsafe code is needed to ask the
//! operating system for a finer one. Sockets and tasks stay tokio's.

use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap};
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

/// The first estimate of how late a timed wait wakes, before any is measured:
/// on Windows a little more than the default 15.6 ms tick, since a timed wait
/// there may follow it, and elsewhere a fine clock's 2 ms.
const FIRST_SLACK: Duration = if cfg!(windows) {
    Duration::from_millis(17)
} else {
    Duration::from_millis(2)
};
/// The estimate never drops below this, the wake-up jitter of a fine clock.
const MIN_SLACK: Duration = Duration::from_micros(200);
/// Nor rises above this, a little more than Windows' default 15.6 ms tick.
const MAX_SLACK: Duration = Duration::from_millis(25);
/// Longest stretch spent spinning before the state is looked at again, which
/// bounds how late a new, earlier deadline can be noticed while spinning.
const SPIN_CHUNK: Duration = Duration::from_micros(50);

#[derive(Default)]
struct State {
    heap: BinaryHeap<Reverse<(Instant, u64)>>,
    waiting: HashMap<u64, (Instant, Waker)>,
    next_id: u64,
}

struct Service {
    state: Mutex<State>,
    changed: Condvar,
}

fn lock(s: &Service) -> MutexGuard<'_, State> {
    s.state.lock().unwrap_or_else(|e| e.into_inner())
}

fn service() -> &'static Service {
    static SERVICE: OnceLock<&'static Service> = OnceLock::new();
    SERVICE.get_or_init(|| {
        let s: &'static Service = Box::leak(Box::new(Service {
            state: Mutex::new(State::default()),
            changed: Condvar::new(),
        }));
        std::thread::Builder::new()
            .name("caltrop-timers".into())
            .spawn(move || run(s))
            .expect("the timer thread starts");
        s
    })
}

/// Learns from each timed wait how late this machine wakes. A late wake
/// raises the estimate at once, with a quarter more as headroom, and an
/// early one lowers it slowly, so one lucky wait does not cause a late
/// timer.
fn learn(slack: Duration, late: Duration) -> Duration {
    let next = if late >= slack {
        late + late / 4
    } else {
        slack - (slack - late) / 64
    };
    next.clamp(MIN_SLACK, MAX_SLACK)
}

fn run(s: &'static Service) {
    let mut slack = FIRST_SLACK;
    let mut st = lock(s);
    loop {
        let now = Instant::now();
        let mut due = Vec::new();
        while let Some(Reverse((d, id))) = st.heap.peek().copied() {
            match st.waiting.get(&id) {
                Some((current, _)) if *current == d && d <= now => {
                    st.heap.pop();
                    if let Some((_, w)) = st.waiting.remove(&id) {
                        due.push(w);
                    }
                }
                Some((current, _)) if *current == d => break,
                // Rescheduled or dropped since this entry was pushed.
                _ => {
                    st.heap.pop();
                }
            }
        }
        if !due.is_empty() {
            drop(st);
            for w in due {
                w.wake();
            }
            st = lock(s);
            continue;
        }
        let Some(d) = st.heap.peek().map(|Reverse((d, _))| *d) else {
            st = s.changed.wait(st).unwrap_or_else(|e| e.into_inner());
            continue;
        };
        let left = d.saturating_duration_since(now);
        if left > slack + MIN_SLACK {
            // Wait until one slack before the deadline. A notify for an
            // earlier deadline ends the wait early, and only a wait that ran
            // its full time says how late this machine wakes.
            let target = now + (left - slack);
            let (guard, res) = s
                .changed
                .wait_timeout(st, left - slack)
                .unwrap_or_else(|e| e.into_inner());
            st = guard;
            if res.timed_out() {
                slack = learn(slack, Instant::now().saturating_duration_since(target));
            }
        } else {
            // The last stretch: spin with the lock released, looking at the
            // state again every SPIN_CHUNK.
            drop(st);
            let until = d.min(Instant::now() + SPIN_CHUNK);
            while Instant::now() < until {
                std::hint::spin_loop();
            }
            st = lock(s);
        }
    }
}

/// One quinn timer.
#[derive(Debug)]
pub struct Timer {
    deadline: Instant,
    id: Option<u64>,
}

impl Timer {
    fn new(deadline: Instant) -> Timer {
        Timer { deadline, id: None }
    }

    fn forget(&mut self) {
        if let Some(id) = self.id.take() {
            lock(service()).waiting.remove(&id);
        }
    }
}

impl Drop for Timer {
    fn drop(&mut self) {
        self.forget();
    }
}

impl quinn::AsyncTimer for Timer {
    fn reset(self: Pin<&mut Self>, i: Instant) {
        self.get_mut().deadline = i;
    }

    fn poll(self: Pin<&mut Self>, cx: &mut Context) -> Poll<()> {
        let this = self.get_mut();
        if Instant::now() >= this.deadline {
            this.forget();
            return Poll::Ready(());
        }
        let s = service();
        let mut st = lock(s);
        let id = match this.id {
            Some(id) => id,
            None => {
                st.next_id += 1;
                this.id = Some(st.next_id);
                st.next_id
            }
        };
        let deadline = this.deadline;
        let previous = st.waiting.insert(id, (deadline, cx.waker().clone()));
        if previous.map(|(d, _)| d) != Some(deadline) {
            st.heap.push(Reverse((deadline, id)));
            let earliest = st.heap.peek().is_some_and(|Reverse((d, _))| *d == deadline);
            if earliest {
                s.changed.notify_one();
            }
        }
        Poll::Pending
    }
}

/// quinn's tokio runtime with precise timers.
#[derive(Debug)]
pub struct PreciseRuntime;

impl quinn::Runtime for PreciseRuntime {
    fn new_timer(&self, i: Instant) -> Pin<Box<dyn quinn::AsyncTimer>> {
        Box::pin(Timer::new(i))
    }

    fn spawn(&self, future: Pin<Box<dyn Future<Output = ()> + Send>>) {
        tokio::spawn(future);
    }

    fn wrap_udp_socket(
        &self,
        t: std::net::UdpSocket,
    ) -> io::Result<Arc<dyn quinn::AsyncUdpSocket>> {
        quinn::TokioRuntime.wrap_udp_socket(t)
    }

    fn now(&self) -> Instant {
        Instant::now()
    }
}

/// Sleeps on the precise timer thread, for code outside quinn that needs
/// the same resolution.
pub async fn sleep(d: Duration) {
    let mut t = Timer::new(Instant::now() + d);
    std::future::poll_fn(|cx| quinn::AsyncTimer::poll(Pin::new(&mut t), cx)).await
}

#[cfg(test)]
mod tests {
    // How close to its deadline a timer fires is tested in tests/timer_*.rs,
    // each its own test binary, so the timing is not taken while this
    // crate's other tests load every core.
    use super::*;
    use quinn::AsyncTimer as _;

    #[test]
    fn the_slack_rises_at_once_and_falls_slowly() {
        let late = Duration::from_millis(15);
        let up = learn(MIN_SLACK, late);
        assert_eq!(up, late + late / 4);
        let down = learn(up, Duration::from_micros(100));
        assert!(down < up && up - down < up / 32);
        assert_eq!(learn(MAX_SLACK, Duration::from_secs(1)), MAX_SLACK);
        assert_eq!(learn(MIN_SLACK, Duration::ZERO), MIN_SLACK);
    }

    #[test]
    fn a_dropped_timer_is_forgotten() {
        let mut t = Timer::new(Instant::now() + Duration::from_secs(30));
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        assert!(Pin::new(&mut t).poll(&mut cx).is_pending());
        let id = t.id.expect("a pending timer is registered");
        assert!(lock(service()).waiting.contains_key(&id));
        drop(t);
        assert!(!lock(service()).waiting.contains_key(&id));
    }
}
