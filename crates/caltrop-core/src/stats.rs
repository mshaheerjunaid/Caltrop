//! What the measurement tools share: the order of their rounds, the median
//! and a bootstrap interval around it, which is how the paper reports every
//! timing.
//!
//! The interval is the percentile bootstrap (Efron and Tibshirani, An
//! Introduction to the Bootstrap, 1993): the sample is drawn again with
//! replacement many times, each draw's median is taken, and the 2.5th and
//! 97.5th percentiles of those medians bound the interval. Each series draws
//! from its own generator, seeded from the run's recorded seed and the
//! series' name, so anyone holding the samples and the seed recomputes the
//! same interval, and adding a series to a run leaves the others unchanged.

use rand::rngs::StdRng;
use rand::{RngExt as _, SeedableRng as _};

/// Resamples behind every interval the tools print.
pub const RESAMPLES: usize = 10_000;

/// Shuffles `items` in place (Fisher-Yates) from `rng`.
pub fn shuffle<T>(items: &mut [T], rng: &mut StdRng) {
    for i in (1..items.len()).rev() {
        let j = rng.random_range(0..=i);
        items.swap(i, j);
    }
}

/// The order of the cells in each round, shuffled afresh for every round
/// from one seeded generator, so the whole schedule of a run can be rebuilt
/// from the seed in its ledger.
pub fn schedule<T: Clone>(cells: &[T], rounds: usize, seed: u64) -> Vec<Vec<T>> {
    let mut rng = StdRng::seed_from_u64(seed);
    (0..rounds)
        .map(|_| {
            let mut order = cells.to_vec();
            shuffle(&mut order, &mut rng);
            order
        })
        .collect()
}

/// Median of the values, or `None` when there are none.
pub fn median(values: &[f64]) -> Option<f64> {
    if values.is_empty() {
        return None;
    }
    Some(median_in_place(&mut values.to_vec()))
}

/// Median of a non-empty slice, reordering it in linear time.
fn median_in_place(v: &mut [f64]) -> f64 {
    let n = v.len();
    let (lower, mid, _) = v.select_nth_unstable_by(n / 2, f64::total_cmp);
    if n % 2 == 1 {
        *mid
    } else {
        let below = lower.iter().copied().max_by(f64::total_cmp).unwrap_or(*mid);
        (below + *mid) / 2.0
    }
}

/// The generator for one series' interval, fixed by the run's seed and the
/// series' name alone.
pub fn interval_rng(seed: u64, series: &str) -> StdRng {
    let digest = crate::hash::sha3_512(&[
        b"caltrop bootstrap interval",
        &seed.to_be_bytes(),
        series.as_bytes(),
    ]);
    let mut key = [0u8; 32];
    key.copy_from_slice(&digest[..32]);
    StdRng::from_seed(key)
}

/// The 95% percentile-bootstrap interval for the median of `values`, from
/// `resamples` draws, or `None` when there is nothing to draw from.
pub fn median_interval(values: &[f64], resamples: usize, rng: &mut StdRng) -> Option<(f64, f64)> {
    let n = values.len();
    if n == 0 || resamples == 0 {
        return None;
    }
    let mut draw = vec![0.0; n];
    let mut medians = Vec::with_capacity(resamples);
    for _ in 0..resamples {
        for d in &mut draw {
            *d = values[rng.random_range(0..n)];
        }
        medians.push(median_in_place(&mut draw));
    }
    medians.sort_unstable_by(f64::total_cmp);
    // Nearest rank, in whole numbers so every platform picks the same draw.
    let at = |permille: usize| medians[(resamples * permille).div_ceil(1000).max(1) - 1];
    Some((at(25), at(975)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_schedule_visits_every_cell_once_a_round_and_repeats_from_its_seed() {
        let cells: Vec<u32> = (0..20).collect();
        let rounds = schedule(&cells, 3, 9);
        assert_eq!(rounds, schedule(&cells, 3, 9));
        assert_ne!(rounds, schedule(&cells, 3, 10));
        assert_ne!(rounds[0], rounds[1]);
        for mut order in rounds {
            order.sort_unstable();
            assert_eq!(order, cells);
        }
    }

    #[test]
    fn the_median_follows_its_definition() {
        assert_eq!(median(&[5.0, 1.0, 3.0]), Some(3.0));
        assert_eq!(median(&[4.0, 1.0, 2.0, 3.0]), Some(2.5));
        assert_eq!(median(&[7.0]), Some(7.0));
        assert_eq!(median(&[]), None);
    }

    #[test]
    fn the_interval_brackets_the_median_and_repeats_exactly() {
        let values: Vec<f64> = (1..=101).map(f64::from).collect();
        let (lo, hi) = median_interval(&values, 2_000, &mut interval_rng(7, "x")).unwrap();
        // Over 1 to 101 the median's standard error is about 5, so the
        // interval should reach roughly ten either side of 51, well inside
        // the range of the data.
        assert!(lo <= 51.0 && 51.0 <= hi, "{lo} to {hi}");
        assert!(lo > 30.0 && hi < 72.0 && hi - lo >= 5.0, "{lo} to {hi}");
        assert_eq!(
            median_interval(&values, 2_000, &mut interval_rng(7, "x")),
            Some((lo, hi))
        );
    }

    #[test]
    fn a_constant_series_has_no_spread_and_an_empty_one_has_no_interval() {
        let mut rng = interval_rng(1, "c");
        assert_eq!(median_interval(&[4.5; 30], 500, &mut rng), Some((4.5, 4.5)));
        assert_eq!(median_interval(&[], 500, &mut rng), None);
        assert_eq!(median_interval(&[1.0, 2.0], 0, &mut rng), None);
    }

    #[test]
    fn each_series_draws_from_its_own_generator() {
        let a: u64 = interval_rng(3, "Tier 4 connect").random();
        let b: u64 = interval_rng(3, "Tier 0 connect").random();
        let c: u64 = interval_rng(4, "Tier 4 connect").random();
        let again: u64 = interval_rng(3, "Tier 4 connect").random();
        assert_eq!(a, again);
        assert_ne!(a, b);
        assert_ne!(a, c);
    }
}
