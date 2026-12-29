//! A userspace link emulator for Caltrop's lab measurements.
//!
//! The study compares tiers under five network profiles and can add a sixth
//! that was measured on a real line. Kernel tools that shape traffic (netem
//! on Linux, clumsy on Windows) need privileges, differ between systems and
//! keep their own counts, so Caltrop carries its own emulator: a UDP relay
//! that applies delay, jitter, bursty loss, a bandwidth cap with a drop-tail
//! queue and an MTU limit, records what it did to every datagram, and
//! reports how late it released each one. The same code runs on Windows and
//! Linux without administrator rights, and a profile is a few lines of text
//! that travel with the results.
//!
//! [`relay::Emulator`] is the relay, [`profile`] holds the study's profiles,
//! [`check`] measures the emulator against its own settings, and [`probe`]
//! turns a real path into a profile.

#![forbid(unsafe_code)]

pub mod check;
pub mod clock;
pub mod probe;
pub mod profile;
pub mod record;
pub mod relay;
pub mod shaper;

pub use clock::Clock;
pub use profile::{Loss, Overrides, Profile};
pub use relay::{Emulator, Report};

/// Runs a measurement of time and returns it once it is within its bounds.
/// Such tests take turns, so on a small machine one does not steal the cores
/// that another is timing. Each has three tries, because another program can
/// always spoil one of them, while a fault in the code spoils all three.
#[cfg(test)]
pub(crate) fn timed<T: std::fmt::Debug>(run: impl Fn() -> T, good: impl Fn(&T) -> bool) -> T {
    static TIMING: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _turn = TIMING.lock().unwrap_or_else(|e| e.into_inner());
    for _ in 0..3 {
        let got = run();
        if good(&got) {
            return got;
        }
        eprintln!("out of bounds: {got:?}");
    }
    panic!("the timing was out of bounds three times");
}
