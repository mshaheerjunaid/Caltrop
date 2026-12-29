"""Summarise the server's own records: its computing per handshake and its processor's steal time.

    python3 server.py DATA_DIR

DATA_DIR holds a folder per server, each with the sealed ledgers of its
instances in ledgers/ and ledgers-wide/.
"""
import collections
import glob
import os
import statistics
import sys

TIERS = ["0", "0m", "1", "2", "3", "4", "tls"]


def main():
    for server in sorted(os.listdir(sys.argv[1])):
        compute = collections.defaultdict(list)
        steal, cpu_lines = [], 0
        for path in glob.glob(os.path.join(sys.argv[1], server, "ledgers*", "*.ledger")):
            with open(path, encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    x = line.rstrip("\n").split("\t")
                    if len(x) < 4:
                        continue
                    if x[2] == "conn.accepted":
                        f = dict(p.split("=", 1) for p in x[3].split() if "=" in p)
                        if "compute_ms" in f:
                            compute[f["tier"]].append(float(f["compute_ms"]))
                    elif x[2] == "server.cpu":
                        cpu_lines += 1
                        for p in x[3].split():
                            if p.startswith("steal"):
                                steal.append(float(p.split("=", 1)[1].rstrip("%")))
        print(f"{server}: {sum(map(len, compute.values()))} handshakes, {cpu_lines} processor samples")
        for t in TIERS:
            v = compute.get(t)
            if v:
                v.sort()
                print(f"  tier {t:<4} n {len(v):>7}  computing ms: median {statistics.median(v):8.3f}  p10 {v[len(v) // 10]:8.3f}  p90 {v[9 * len(v) // 10]:8.3f}")
        if steal:
            steal.sort()
            print(f"  steal % over a minute: median {statistics.median(steal):.2f}, 99th percentile {steal[int(0.99 * len(steal))]:.2f}, highest {steal[-1]:.2f}")


if __name__ == "__main__":
    main()
