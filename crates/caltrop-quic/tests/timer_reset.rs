//! A timer moved to a nearer deadline fires then, in a test binary of its
//! own so that no other test competes for the processor while it measures.

use std::pin::Pin;
use std::task::Poll;
use std::time::{Duration, Instant};

use quinn::Runtime as _;

/// How long after its new deadline a timer fires that was set to 30 seconds
/// and then moved to 5 milliseconds.
async fn lateness() -> Duration {
    let mut t: Pin<Box<dyn quinn::AsyncTimer>> =
        caltrop_quic::timer::PreciseRuntime.new_timer(Instant::now() + Duration::from_secs(30));
    let pending = std::future::poll_fn(|cx| Poll::Ready(t.as_mut().poll(cx))).await;
    assert!(pending.is_pending());
    let want = Instant::now() + Duration::from_millis(5);
    t.as_mut().reset(want);
    std::future::poll_fn(|cx| t.as_mut().poll(cx)).await;
    let woke = Instant::now();
    assert!(woke >= want, "fired {:?} early", want - woke);
    woke - want
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reset_timer_fires_at_its_new_deadline() {
    // Another program can spoil one measurement, so there are three tries.
    for _ in 0..3 {
        let late = lateness().await;
        println!("reset timer fired {late:?} after its new deadline");
        if late < Duration::from_millis(3) {
            return;
        }
    }
    panic!("the reset timer fired late three times");
}
