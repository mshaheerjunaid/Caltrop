"""Share of trials in which the last two datagrams of each pattern changed places.

    python3 summarise.py RECORDING.csv[.gz] [--first]

The first trial of every flow is left out, because a new flow has no quiet time behind it.
With --first only those first trials are counted, which shows how a brand-new flow behaves.
"""
import collections
import csv
import gzip
import sys

from patterns import PATTERNS

path = sys.argv[1]
first = "--first" in sys.argv[2:]
trials = collections.defaultdict(dict)
with (gzip.open(path, "rt") if path.endswith(".gz") else open(path)) as f:
    for row in csv.DictReader(f):
        key = int(row["pattern"]), int(row["flow"]), int(row["trial"])
        trials[key][int(row["datagram"])] = int(row["arrival_unix_ns"])
result = collections.defaultdict(lambda: [0, 0, []])
groups = collections.defaultdict(lambda: [0, 0])
for (pattern, _, trial), at in trials.items():
    if (trial == 0) != first:
        continue
    name, _, events = PATTERNS[pattern]
    if name.startswith("pair train"):
        for k in range(len(events) // 2):
            if 2 * k in at and 2 * k + 1 in at:
                groups[k][0] += 1
                groups[k][1] += at[2 * k + 1] < at[2 * k]
        continue
    a, b = len(events) - 2, len(events) - 1
    if a in at and b in at:
        entry = result[pattern]
        entry[0] += 1
        if at[b] < at[a]:
            entry[1] += 1
            entry[2].append((at[a] - at[b]) / 1e6)
for pattern in sorted(result):
    n, swapped, lead = result[pattern]
    middle = f", median lead {sorted(lead)[len(lead) // 2]:.2f} ms" if lead else ""
    print(f"{PATTERNS[pattern][0]:28s} swapped {swapped:4d} of {n:4d} ({100 * swapped / n:4.1f}%){middle}")
print("pair train, by pair:", " ".join(f"{k + 1}:{groups[k][1]}/{groups[k][0]}" for k in sorted(groups)))
