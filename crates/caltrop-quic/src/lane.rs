//! Where expensive handshake work runs.
//!
//! A Tier 4 server signs with SQIsign-V, a median of 151 ms of processor
//! time on the study's laptop, and a Tier 4 client decapsulates eFrodoKEM-1344
//! and verifies that signature. quinn calls the handshake synchronously from
//! inside a tokio task, so run naively that work would hold a runtime worker
//! and stall every other connection queued behind it.
//!
//! [`run`] does two things around such work. On tokio's multi-threaded
//! runtime it first hands the worker's queue to another thread
//! (`block_in_place`), so packets, timers and other connections keep moving.
//! And it admits at most one heavy job per processor core at a time, so a
//! burst of Tier 4 handshakes queues instead of oversubscribing the cores
//! and slowing every one of them down together. Anywhere else (a
//! current-thread runtime, no runtime at all) it simply runs the work.
//!
//! A job that has to wait on another, as a handshake waits for the batch
//! signature it will share, calls [`idle`]: its slot goes back to the gate
//! for the length of the wait, so the core it held can compute the next
//! handshake instead of sitting unused.

use std::cell::Cell;
use std::sync::{Condvar, Mutex, OnceLock};

thread_local! {
    /// Whether this thread holds a slot of the gate right now.
    static HOLDING: Cell<bool> = const { Cell::new(false) };
}

struct Gate {
    busy: Mutex<usize>,
    freed: Condvar,
    limit: usize,
}

fn gate() -> &'static Gate {
    static GATE: OnceLock<Gate> = OnceLock::new();
    GATE.get_or_init(|| Gate {
        busy: Mutex::new(0),
        freed: Condvar::new(),
        limit: std::thread::available_parallelism().map_or(2, |n| n.get()),
    })
}

/// How many heavy jobs may run at once: one per processor core.
pub fn width() -> usize {
    gate().limit
}

struct Permit(&'static Gate);

fn acquire(g: &Gate) {
    // A poisoned lock only means another job panicked while it held the
    // count; the count itself is still right, so carry on with it.
    let mut busy = g.busy.lock().unwrap_or_else(|e| e.into_inner());
    while *busy >= g.limit {
        busy = g.freed.wait(busy).unwrap_or_else(|e| e.into_inner());
    }
    *busy += 1;
    HOLDING.with(|h| h.set(true));
}

fn release(g: &Gate) {
    let mut busy = g.busy.lock().unwrap_or_else(|e| e.into_inner());
    *busy -= 1;
    HOLDING.with(|h| h.set(false));
    g.freed.notify_one();
}

impl Permit {
    fn take() -> Permit {
        let g = gate();
        acquire(g);
        Permit(g)
    }
}

impl Drop for Permit {
    fn drop(&mut self) {
        release(self.0);
    }
}

/// Runs `wait`, which must do no heavy work itself, with this thread's slot
/// handed back to the gate meanwhile, and takes a slot again before
/// returning. Outside a lane job it simply waits.
pub fn idle<T>(wait: impl FnOnce() -> T) -> T {
    if !HOLDING.with(Cell::get) {
        return wait();
    }
    let g = gate();
    release(g);
    let out = std::panic::catch_unwind(std::panic::AssertUnwindSafe(wait));
    // The slot comes back even if the wait panicked, so the permit that
    // owns it can give it up again as the job unwinds.
    acquire(g);
    out.unwrap_or_else(|p| std::panic::resume_unwind(p))
}

/// [`idle`] in the shape the core's batch signer asks for.
pub fn idle_hook(wait: &mut dyn FnMut()) {
    idle(wait)
}

/// Runs `work` as described in the module documentation and returns its
/// result. Calls must not nest; none in this crate do.
pub fn run<T>(work: impl FnOnce() -> T) -> T {
    let gated = || {
        let _permit = Permit::take();
        work()
    };
    use tokio::runtime::{Handle, RuntimeFlavor};
    match Handle::try_current() {
        Ok(h) if h.runtime_flavor() == RuntimeFlavor::MultiThread => {
            tokio::task::block_in_place(gated)
        }
        _ => gated(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::time::Duration;

    #[test]
    fn never_more_jobs_than_cores_at_once() {
        let now = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));
        let threads: Vec<_> = (0..width() * 3)
            .map(|_| {
                let (now, peak) = (now.clone(), peak.clone());
                std::thread::spawn(move || {
                    run(|| {
                        let n = now.fetch_add(1, Ordering::SeqCst) + 1;
                        peak.fetch_max(n, Ordering::SeqCst);
                        std::thread::sleep(Duration::from_millis(20));
                        now.fetch_sub(1, Ordering::SeqCst);
                    })
                })
            })
            .collect();
        for t in threads {
            t.join().unwrap();
        }
        assert!(peak.load(Ordering::SeqCst) <= width());
        assert!(peak.load(Ordering::SeqCst) >= 1);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn the_runtime_keeps_moving_while_a_job_blocks() {
        // With a single worker, a timer task can only fire during the heavy
        // job if the job gave its worker away, which is the stall this
        // module exists to prevent.
        let ticked = Arc::new(AtomicUsize::new(0));
        let t = ticked.clone();
        let ticker = tokio::spawn(async move {
            for _ in 0..5 {
                tokio::time::sleep(Duration::from_millis(10)).await;
                t.fetch_add(1, Ordering::SeqCst);
            }
        });
        let heavy = tokio::spawn(async {
            run(|| std::thread::sleep(Duration::from_millis(200)));
        });
        tokio::time::sleep(Duration::from_millis(120)).await;
        assert!(ticked.load(Ordering::SeqCst) >= 3, "the ticker stalled");
        heavy.await.unwrap();
        ticker.await.unwrap();
    }

    #[tokio::test]
    async fn a_current_thread_runtime_just_runs_the_job() {
        assert_eq!(run(|| 7), 7);
    }

    #[test]
    fn a_waiting_job_lends_its_slot_to_the_next() {
        // One more job than there are slots, all of which must be inside the
        // barrier at once: that only happens if waiting jobs give their
        // slots back. Without it the test would hang, so it runs under a
        // deadline.
        let n = width() + 1;
        let barrier = Arc::new(std::sync::Barrier::new(n));
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        for _ in 0..n {
            let (b, tx) = (barrier.clone(), done_tx.clone());
            std::thread::spawn(move || {
                run(|| {
                    idle(|| {
                        b.wait();
                    });
                    assert!(HOLDING.with(Cell::get), "the slot comes back");
                });
                tx.send(()).unwrap();
            });
        }
        for _ in 0..n {
            done_rx
                .recv_timeout(Duration::from_secs(20))
                .expect("waiting jobs kept their slots");
        }
        assert!(!HOLDING.with(Cell::get));
    }

    #[test]
    fn idle_outside_a_job_just_waits() {
        assert_eq!(idle(|| 5), 5);
        let mut ran = false;
        idle_hook(&mut || ran = true);
        assert!(ran);
    }
}
