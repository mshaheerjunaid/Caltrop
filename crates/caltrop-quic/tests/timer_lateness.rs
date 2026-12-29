//! How late the precise timers fire, in a test binary of its own so that no
//! other test competes for the processor while it measures.

use std::time::{Duration, Instant};

/// Median, 90th percentile and worst lateness over 40 waits of up to 23 ms.
async fn lateness() -> [Duration; 3] {
    let mut tasks = Vec::new();
    for i in 0..40u64 {
        let wait = Duration::from_micros(500 + 1_700 * (i % 13) + 37 * i);
        tasks.push(tokio::spawn(async move {
            let want = Instant::now() + wait;
            caltrop_quic::timer::sleep(wait).await;
            Instant::now() - want
        }));
    }
    let mut late = Vec::new();
    for t in tasks {
        late.push(t.await.unwrap());
    }
    late.sort();
    [late[20], late[36], late[39]]
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn timers_fire_close_to_their_deadlines() {
    // Another program can spoil one measurement, so there are three tries.
    for _ in 0..3 {
        let [median, p90, worst] = lateness().await;
        println!(
            "timer lateness over 40 waits: median {median:?}, 90th percentile {p90:?}, worst {worst:?}"
        );
        if median < Duration::from_millis(1) && p90 < Duration::from_millis(3) {
            return;
        }
    }
    panic!("the timers fired late three times");
}
