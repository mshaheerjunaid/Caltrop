"""How much slower a page loads over each tier than over the TLS 1.3 baseline.

For every network profile and tier the script takes the ratio between the
tier's median and the baseline's for each site, and gives the geometric mean
of that ratio over the sites with a 95% interval from bootstrap resamples of
the loads within each site. Warm-up loads are left out.

    python3 relative.py PAGELOADS.csv [--resamples N]

It needs numpy.
"""
import argparse
import collections
import csv

import numpy as np

PROFILES = ["lab", "broadband", "mobile", "transcontinental", "lossy"]
TIERS = ["0", "0m", "1", "2", "3", "4"]
METRICS = [("ttfb_ms", "time to first byte"), ("lcp_ms", "largest contentful paint"), ("load_ms", "load event")]


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("file")
    ap.add_argument("--resamples", type=int, default=10000)
    args = ap.parse_args()
    values = collections.defaultdict(list)
    loads = failed = 0
    with open(args.file, newline="", encoding="utf-8") as fh:
        for r in csv.DictReader(fh):
            if r["warmup"] == "true":
                continue
            loads += 1
            failed += r["ok"] != "true"
            for m, _ in METRICS:
                if r["ok"] == "true" and r[m]:
                    values[(m, r["site"], r["profile"], r["tier"])].append(float(r[m]))
    sites = sorted({k[1] for k in values})
    print(f"{loads} loads of {len(sites)} sites, {failed} failed")
    rng = np.random.default_rng(20261220)

    def medians(key):
        v = np.array(values[key])
        picks = rng.integers(0, len(v), (args.resamples, len(v)))
        return float(np.median(v)), np.median(v[picks], axis=1)

    for m, name in METRICS:
        print(f"\n{name}: change against TLS 1.3 (95% interval), and the median difference over the sites")
        for p in PROFILES:
            base = {s: medians((m, s, p, "tls")) for s in sites}
            cells = []
            for t in TIERS:
                tier = {s: medians((m, s, p, t)) for s in sites}
                point = np.exp(np.mean([np.log(tier[s][0] / base[s][0]) for s in sites]))
                boot = np.exp(np.mean([np.log(tier[s][1] / base[s][1]) for s in sites], axis=0))
                low, high = np.percentile(boot, [2.5, 97.5])
                diff = np.median([tier[s][0] - base[s][0] for s in sites])
                cells.append(f"{t}: {100 * (point - 1):+.0f}% ({100 * (low - 1):+.0f} to {100 * (high - 1):+.0f}), {diff:+.0f} ms")
            print(f"  {p:<17}" + " | ".join(cells))


if __name__ == "__main__":
    main()
