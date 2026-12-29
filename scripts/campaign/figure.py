"""Draw the campaign's median time to first byte in every slot.

One panel per vantage point, one line each for the TLS 1.3 baseline, Tier 3 and
Tier 4, all with the standard initial window. A gap in a line is a slot without
a successful connection.

    python3 figure.py DATA_DIR OUT.png [--until UNIX_MS]

DATA_DIR holds the campaign/ folder. It needs matplotlib and numpy.
"""
import argparse
import collections
import datetime
import glob
import os

import matplotlib

matplotlib.use("Agg")
import matplotlib.dates as mdates
import matplotlib.pyplot as plt
import numpy as np

ARMS = [("tls", "TLS 1.3 Baseline", "#257de0"), ("3", "Tier 3", "#f47230"), ("4", "Tier 4", "#00b894")]
PANELS = ["Al-Khobar", "Helsinki", "Ashburn", "Singapore"]
SLOT_MS = 2 * 3600 * 1000


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("root")
    ap.add_argument("out")
    ap.add_argument("--until", type=int, default=0)
    args = ap.parse_args()
    points = collections.defaultdict(dict)
    for path in sorted(glob.glob(os.path.join(args.root, "campaign", "*.ledger"))):
        with open(path, encoding="utf-8", errors="replace") as fh:
            lines = [x.rstrip("\n").split("\t") for x in fh]
        start = int(lines[0][1])
        if args.until and start > args.until:
            continue
        place = lines[0][3].split("vantage=", 1)[1].split(" server=", 1)[0].split(",", 1)[0]
        values = collections.defaultdict(list)
        for x in lines:
            if len(x) >= 4 and x[2] == "bench.handshake" and "warmup=false" in x[3]:
                f = dict(p.split("=", 1) for p in x[3].split() if "=" in p)
                values[f["offered"]].append(float(f["first_byte_ms"]))
        for arm, v in values.items():
            points[(place, arm)][start // SLOT_MS] = float(np.median(v))
    plt.rcParams.update({"font.family": "serif", "font.serif": ["Times New Roman", "Liberation Serif"],
                         "font.size": 7, "axes.linewidth": 0.5, "xtick.major.width": 0.5, "ytick.major.width": 0.5})
    fig, axes = plt.subplots(2, 2, figsize=(3.45, 2.75), sharex=True, sharey=True)
    slots = [s for d in points.values() for s in d]
    first, last = min(slots), max(slots)
    when = [datetime.datetime.fromtimestamp(s * SLOT_MS / 1000, datetime.timezone.utc) for s in range(first, last + 1)]
    for ax, place in zip(axes.flat, PANELS):
        for arm, label, colour in ARMS:
            d = points.get((place, arm), {})
            y = [d.get(s, np.nan) for s in range(first, last + 1)]
            ax.plot(when, y, color=colour, lw=1.0, label=label, solid_capstyle="round")
        ax.set_title(place, fontsize=7.5, pad=3)
        ax.set_yscale("log")
        ax.set_ylim(40, 2500)
        ax.set_yticks([50, 100, 200, 500, 1000, 2000], ["50", "100", "200", "500", "1,000", "2,000"])
        ax.minorticks_off()
        ax.grid(axis="y", color="#d9d9d9", lw=0.4)
        ax.set_axisbelow(True)
        for side in ("top", "right"):
            ax.spines[side].set_visible(False)
        ax.xaxis.set_major_locator(mdates.DayLocator(interval=2))
        ax.xaxis.set_major_formatter(mdates.DateFormatter("%d Dec"))
        ax.tick_params(length=2, pad=2)
    fig.supylabel("Median Time to First Byte (ms)", fontsize=7.5, x=0.01)
    handles, labels = axes[0, 0].get_legend_handles_labels()
    fig.legend(handles, labels, loc="lower center", ncol=3, frameon=False, fontsize=7, bbox_to_anchor=(0.54, -0.01),
               handlelength=1.6, columnspacing=1.4)
    fig.subplots_adjust(left=0.135, right=0.985, top=0.94, bottom=0.145, hspace=0.24, wspace=0.08)
    fig.savefig(args.out, dpi=1000)
    print(f"Saved {args.out} with {last - first + 1} slots.")


if __name__ == "__main__":
    main()
