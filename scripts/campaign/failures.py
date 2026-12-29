"""List the campaign runs that lost connections, with the losses of the tiers and of the TLS 1.3 baseline.

For every run with at least one failed connection the script gives its start,
its length, the counted connections that failed and the longest stretch
without a single success. Warm-up connections are left out of the counts.

    python3 failures.py DATA_DIR

DATA_DIR holds the campaign/ and campaign-wide/ folders, and
campaign-dedicated/ if it is there.
"""
import collections
import csv
import datetime
import glob
import os
import sys


def main():
    runs = lost_runs = connections = lost = 0
    rows = []
    for folder in ("campaign", "campaign-wide", "campaign-dedicated"):
        for path in sorted(glob.glob(os.path.join(sys.argv[1], folder, "*.csv"))):
            with open(path, newline="", encoding="utf-8") as fh:
                counted = [r for r in csv.DictReader(fh) if r["warmup"] == "false"]
            runs += 1
            connections += len(counted)
            failed = collections.Counter(r["offered"] for r in counted if r["ok"] != "true")
            if not failed:
                continue
            lost_runs += 1
            lost += sum(failed.values())
            longest = current = 0
            for r in counted:
                current = 0 if r["ok"] == "true" else current + 1
                longest = max(longest, current)
            with open(path[:-4] + ".ledger", encoding="utf-8") as fh:
                entries = [line.split("\t") for line in fh if not line.startswith("seal")]
            minutes = (int(entries[-1][1]) - int(entries[0][1])) / 60000
            start = datetime.datetime.fromtimestamp(int(entries[0][1]) / 1000, datetime.timezone.utc)
            baseline = failed.pop("tls", 0)
            rows.append((start, counted[0]["vantage"], folder, len(counted), sum(failed.values()), baseline, longest, minutes))
    print("start (UTC)          vantage point             folder             counted  tiers lost  baseline lost  longest gap  minutes")
    for start, vantage, folder, n, tiers, baseline, longest, minutes in sorted(rows):
        print(f"{start:%Y-%m-%d %H:%M:%S}  {vantage:<24}  {folder:<17}{n:>9}{tiers:>12}{baseline:>15}{longest:>13}{minutes:>9.0f}")
    print(f"\n{lost_runs} of {runs} runs lost {lost} of {connections} connections")


if __name__ == "__main__":
    main()
