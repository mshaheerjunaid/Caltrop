"""Summarise the wide-area campaign, one row per vantage point, window and tier.

The script reads the campaign's sealed ledgers and leaves the warm-up round of
every run out. For each arm it gives the runs, the connections, the failures
and the medians of the connection time, the time to first byte and the round
trip. The 95% intervals come from bootstrap resamples of whole runs, because
the connections of one run share the state of the path at that hour. The TLS
baseline also gets a row for the connections that began within five seconds of
the previous one on its port, which leaves out those that follow a quiet port.

    python3 summary.py DATA_DIR [--until UNIX_MS] [--resamples N] [--csv FILE]

DATA_DIR holds the campaign/ and campaign-wide/ folders, and
campaign-dedicated/ if it is there. It needs numpy.
"""
import argparse
import collections
import csv
import glob
import os

import numpy as np

QUIET_MS = 5000
SEED = 20261220
ORDER = {"0": 0, "0m": 1, "1": 2, "2": 3, "3": 4, "4": 5, "tls": 6, "tls (port in use)": 7}
METRICS = ("connect_ms", "first_byte_ms", "rtt_ms")


def runs(root):
    for folder in ("campaign", "campaign-wide", "campaign-dedicated"):
        for path in sorted(glob.glob(os.path.join(root, folder, "*.ledger"))):
            with open(path, encoding="utf-8", errors="replace") as fh:
                lines = [line.rstrip("\n").split("\t") for line in fh]
            lines = [x for x in lines if len(x) >= 4]
            start = lines[0]
            vantage = start[3].split("vantage=", 1)[1].split(" server=", 1)[0]
            yield folder, vantage, int(start[1]), lines


def fields(text):
    return dict(x.split("=", 1) for x in text.split() if "=" in x)


def weighted_medians(values, run_of, n_runs, resamples, rng):
    """Medians of the pooled values after resampling whole runs."""
    order = np.argsort(values, kind="stable")
    values, run_of = values[order], run_of[order]
    out = np.empty(resamples)
    for i in range(resamples):
        weight = np.bincount(rng.integers(0, n_runs, n_runs), minlength=n_runs)[run_of]
        total = np.cumsum(weight)
        half = total[-1] / 2
        low = np.searchsorted(total, half, side="left")
        high = np.searchsorted(total, half, side="right")
        out[i] = (values[low] + values[min(high, len(values) - 1)]) / 2
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("root")
    ap.add_argument("--until", type=int, default=0)
    ap.add_argument("--resamples", type=int, default=10000)
    ap.add_argument("--csv")
    args = ap.parse_args()
    cells = collections.defaultdict(lambda: collections.defaultdict(list))
    failed = collections.Counter()
    seen = collections.defaultdict(set)
    for folder, vantage, start, lines in runs(args.root):
        if args.until and start > args.until:
            continue
        previous_end = None
        for line in lines:
            if line[2] not in ("bench.handshake", "bench.failure"):
                continue
            f = fields(line[3])
            arm = f["offered"]
            ok = line[2] == "bench.handshake"
            quiet = False
            if arm == "tls":
                began = int(line[1]) - (float(f["first_byte_ms"]) if ok else 0)
                quiet = previous_end is None or began - previous_end > QUIET_MS
                previous_end = int(line[1])
            if f.get("warmup") == "true":
                continue
            arms = [arm] + (["tls (port in use)"] if arm == "tls" and not quiet else [])
            for a in arms:
                key = (folder, vantage, a)
                seen[key].add(start)
                if ok:
                    cells[key][start].append([float(f[m]) for m in METRICS])
                else:
                    failed[key] += 1
    rng = np.random.default_rng(SEED)
    rows = []
    for key in sorted(seen, key=lambda k: (k[0], k[1], ORDER.get(k[2], 99))):
        folder, vantage, arm = key
        groups = [np.array(v) for v in cells[key].values()]
        n = sum(len(g) for g in groups)
        row = {"window": folder, "vantage": vantage, "arm": arm, "runs": len(seen[key]),
               "connections": n + failed[key], "failed": failed[key]}
        if n:
            data = np.vstack(groups)
            run_of = np.concatenate([np.full(len(g), i) for i, g in enumerate(groups)])
            for j, m in enumerate(METRICS):
                b = weighted_medians(data[:, j], run_of, len(groups), args.resamples, rng)
                low, high = np.percentile(b, [2.5, 97.5])
                row.update({m: round(float(np.median(data[:, j])), 2), m + "_low": round(low, 2), m + "_high": round(high, 2)})
            row["first_byte_p90"] = round(float(np.percentile(data[:, 1], 90)), 2)
        rows.append(row)
    last = None
    for r in rows:
        if (r["window"], r["vantage"]) != last:
            last = (r["window"], r["vantage"])
            print(f"\n{r['vantage']}, {r['window']}, {r['runs']} runs")
            print("arm                 connections  failed   connect ms (95%)            first byte ms (95%)         rtt ms   first byte p90")
        if "rtt_ms" in r:
            print(f"{r['arm']:<20}{r['connections']:>10}{r['failed']:>8}   "
                  f"{r['connect_ms']:>8.1f} ({r['connect_ms_low']:.1f} to {r['connect_ms_high']:.1f})".ljust(66)
                  + f"{r['first_byte_ms']:>8.1f} ({r['first_byte_ms_low']:.1f} to {r['first_byte_ms_high']:.1f})".ljust(28)
                  + f"{r['rtt_ms']:>7.1f}{r['first_byte_p90']:>10.1f}")
        else:
            print(f"{r['arm']:<20}{r['connections']:>10}{r['failed']:>8}   no successful connection")
    print("\ntotal connections", sum(r["connections"] for r in rows if r["arm"] != "tls (port in use)"),
          "failed", sum(r["failed"] for r in rows if r["arm"] != "tls (port in use)"))
    if args.csv:
        names = ["window", "vantage", "arm", "runs", "connections", "failed"]
        for m in METRICS:
            names += [m, m + "_low", m + "_high"]
        names.append("first_byte_p90")
        with open(args.csv, "w", newline="", encoding="utf-8") as fh:
            w = csv.DictWriter(fh, names)
            w.writeheader()
            w.writerows(rows)


if __name__ == "__main__":
    main()
