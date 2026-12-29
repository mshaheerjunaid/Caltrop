//! Every break scenario, run on the real code, agrees with the analysis.
//!
//! For each tier this enumerates the closed break sets over the families the
//! tier uses (16 for Tier 3, 192 for Tier 4) and runs a drill for each: both
//! impersonation routes against an honest client, and a recorded session
//! the attacker tries to decrypt. The verdicts must match
//! `Tier::expected` in every case.
//!
//! Each tier's honest session is recorded once and attacked under every
//! break set, and the scenarios run on every core, because a Tier 4 drill
//! signs with SQIsign-V and SLH-DSA-SHA2-256s more than once.

use caltrop_core::drill;
use caltrop_core::params::{tier, FamilySet, TierId};
use caltrop_core::testing::TestPki;
use rand::rngs::StdRng;
use rand::SeedableRng;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

#[test]
fn every_drill_agrees_with_the_analysis() {
    // The drills need the attacker's view of the PKI and an honest server
    // built from the same PKI; one seed generates both identically.
    let gen = || TestPki::generate("caltrop.test", 16, &mut StdRng::seed_from_u64(200));
    let (pki, twin) = std::thread::scope(|s| {
        let other = s.spawn(gen);
        (gen(), other.join().unwrap())
    });
    let (server_cfg, _, _) = twin.into_server_config(&TierId::ALL);
    let workers = std::thread::available_parallelism().map_or(2, |n| n.get());

    let mut total = 0;
    for (ti, t) in TierId::ALL.into_iter().enumerate() {
        let mut rng = StdRng::seed_from_u64(201 + ti as u64);
        let rec = drill::record(&pki, &server_cfg, t, &mut rng).unwrap();
        let scenarios = FamilySet::closed_subsets_of(tier(t).relevant_families());
        let next = AtomicUsize::new(0);
        let failures = Mutex::new(Vec::new());
        let impersonations = AtomicUsize::new(0);
        let recordings = AtomicUsize::new(0);
        std::thread::scope(|scope| {
            for _ in 0..workers.min(scenarios.len()) {
                scope.spawn(|| loop {
                    let i = next.fetch_add(1, Ordering::Relaxed);
                    let Some(b) = scenarios.get(i) else { break };
                    let mut rng = StdRng::seed_from_u64(10_000 * (ti as u64 + 1) + i as u64);
                    let r = drill::run_with(&pki, &rec, *b, &mut rng).unwrap();
                    if !r.agrees() {
                        failures.lock().unwrap().push(format!(
                            "{t} with {} broken: code says impersonated={} recorded={}, analysis says {:?}\n{:#?}",
                            b.label(),
                            r.impersonated,
                            r.recording.succeeded,
                            r.expected,
                            r.routes
                        ));
                    }
                    impersonations.fetch_add(usize::from(r.impersonated), Ordering::Relaxed);
                    recordings.fetch_add(usize::from(r.recording.succeeded), Ordering::Relaxed);
                });
            }
        });
        let failures = failures.into_inner().unwrap();
        assert!(failures.is_empty(), "{}", failures.join("\n\n"));
        println!(
            "{t}: {} scenarios, impersonation in {}, recorded traffic exposed in {}",
            scenarios.len(),
            impersonations.into_inner(),
            recordings.into_inner()
        );
        total += scenarios.len();
    }
    assert_eq!(total, 4 + 4 + 8 + 8 + 16 + 192);
}
