"""Count the baseline connections that follow a quiet port, for each vantage point.

The script reads the campaign ledgers. For every TLS 1.3 baseline connection
it measures how long the baseline's port had been quiet, from the end of the
previous baseline connection in the same run to the start of this one, and it
calls a connection slow when the first byte of the response arrives more than
400 ms after the connection is up. Warm-up connections count as traffic on the
port but are not counted themselves.

    python3 campaign_gaps.py DATA_DIR [--until UNIX_MS]

DATA_DIR holds the campaign/ and campaign-wide/ folders; --until keeps only the
runs that started at or before that time.
"""
import argparse
import collections
import glob
import os

QUIET_MS = 5000
SLOW_MS = 400


def ledgers(root):
    for folder in ("campaign", "campaign-wide"):
        for path in glob.glob(os.path.join(root, folder, "*.ledger")):
            with open(path, encoding="utf-8", errors="replace") as fh:
                lines = [line.rstrip("\n").split("\t") for line in fh]
            yield int(lines[0][1]), lines


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("root")
    ap.add_argument("--until", type=int, default=0)
    args = ap.parse_args()
    runs = collections.Counter()
    counts = collections.defaultdict(lambda: [0, 0, 0, 0])  # quiet, quiet slow, sooner, sooner slow
    for start, lines in sorted(ledgers(args.root)):
        if args.until and start > args.until:
            continue
        name = lines[0][3].split("vantage=", 1)[1].split(" server=", 1)[0]
        runs[name] += 1
        previous_end = None
        for line in lines:
            if len(line) < 4 or line[2] != "bench.handshake":
                continue
            fields = dict(x.split("=", 1) for x in line[3].split() if "=" in x)
            if fields.get("tier") != "tls":
                continue
            end = int(line[1])
            connect = float(fields["connect_ms"])
            first_byte = float(fields["first_byte_ms"])
            if previous_end is not None and fields.get("warmup") != "true":
                quiet = end - first_byte - previous_end > QUIET_MS
                slow = first_byte - connect > SLOW_MS
                c = counts[name]
                c[0 if quiet else 2] += 1
                c[1 if quiet else 3] += slow
            previous_end = end
    for name in sorted(counts):
        q, qs, s, ss = counts[name]
        print(f"{name}: {runs[name]} runs; after more than 5 quiet seconds {qs} of {q} slow; sooner {ss} of {s} slow")


if __name__ == "__main__":
    main()
