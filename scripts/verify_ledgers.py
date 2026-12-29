"""Check every sealed ledger below a folder and compare it with the published list of seals.

The script runs caltrop-ledger on each file, which recomputes the hash chain
and verifies the ML-DSA-87 seal. If the folder holds tables/seals.csv, the
head and the seal key of every listed ledger must also be the published ones.

    python3 scripts/verify_ledgers.py DATA_DIR [--write FILE]

--write saves the list instead of comparing it. Build the tool first with
cargo build --release -p caltrop-quic --bin caltrop-ledger, or give its path
in the environment variable CALTROP_LEDGER.
"""
import argparse
import concurrent.futures
import csv
import os
import re
import subprocess
import sys

NAMES = ["ledger", "entries", "head", "seal_key"]
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOL = os.environ.get("CALTROP_LEDGER") or os.path.join(
    ROOT, "target", "release", "caltrop-ledger" + (".exe" if os.name == "nt" else ""))


def check(root, name):
    out = subprocess.run([TOOL, os.path.join(root, name)], capture_output=True, text=True)
    found = re.search(r"VALID: (\d+) entr(?:y|ies), head ([0-9a-f]+)\s+Sealed by \S+ key ([0-9a-f]+)", out.stdout)
    if out.returncode or not found:
        return name, None, (out.stdout + out.stderr).strip()
    return name, found.groups(), ""


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("root")
    ap.add_argument("--write")
    args = ap.parse_args()
    if not os.path.exists(TOOL):
        sys.exit(f"{TOOL} is missing. Build it with: cargo build --release -p caltrop-quic --bin caltrop-ledger")
    names = sorted(os.path.relpath(os.path.join(d, f), args.root).replace(os.sep, "/")
                   for d, _, files in os.walk(args.root) for f in files if f.endswith(".ledger"))
    with concurrent.futures.ThreadPoolExecutor(os.cpu_count()) as pool:
        results = list(pool.map(lambda n: check(args.root, n), names))
    bad = [(n, why) for n, seal, why in results if seal is None]
    seals = {n: seal for n, seal, _ in results if seal}
    if args.write:
        with open(args.write, "w", newline="", encoding="utf-8") as fh:
            w = csv.writer(fh, lineterminator="\n")
            w.writerow(NAMES)
            w.writerows([n, *seals[n]] for n in names if n in seals)
    listed = 0
    published = os.path.join(args.root, "tables", "seals.csv")
    if not args.write and os.path.exists(published):
        with open(published, newline="", encoding="utf-8") as fh:
            for r in csv.DictReader(fh):
                if r["ledger"] in seals:
                    listed += 1
                    if seals[r["ledger"]] != (r["entries"], r["head"], r["seal_key"]):
                        bad.append((r["ledger"], "differs from the published seal"))
    for name, why in bad:
        print(f"{name}: {why}")
    print(f"{len(seals)} of {len(names)} ledgers verify" + (f", {listed} of them against tables/seals.csv" if listed else ""))
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
