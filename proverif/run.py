"""Run every generated ProVerif model and compare each result with
proverif/expected.csv.

Usage (from the repository root):
    python proverif/generate.py
    python proverif/run.py [--proverif PATH] [--timeout SECONDS] [--only PATTERN]
                           [--jobs N] [--memory MIB] [--resume FOLDER] [--attack | --reach]

ProVerif is found through --proverif, then the PROVERIF environment variable,
then the PATH. Each run writes a new dated folder under proverif/results/
holding summary.csv, summary.md, timings.csv and the raw ProVerif output of
every model, so no earlier result is ever overwritten. The raw output is saved
as each model finishes, so a run that is stopped part way can be finished
with --resume, which verifies only the models that folder lacks. On Linux,
--memory caps each ProVerif process; a model that reaches the cap ends
without verdicts, as a timeout does, instead of exhausting the machine. The
exit code is 0 only when every query matches its expected outcome.

With --attack the script runs the attack models in proverif/build-attack
instead, into a results folder whose name ends in -attack. Every query there
is expected to fail, and only a failure counts: an attack found in an attack
model is an attack on the full model, while a query proved there is reported
as "not shown", since that model leaves the honest server out.

With --reach the script runs the ten reachability models in
proverif/build-reach, into a folder whose name ends in -reach. There every
query asks whether an event can happen, and each must come out "is false",
which ProVerif reports only with a trace: the client accepts, the server
commits, and both do so for the same transcript.
"""

from __future__ import annotations

import argparse
import csv
import datetime as dt
import os
import pathlib
import re
import shutil
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor

HERE = pathlib.Path(__file__).resolve().parent
BUILD = HERE / "build"
BUILD_ATTACK = HERE / "build-attack"
BUILD_REACH = HERE / "build-reach"
RESULTS = HERE / "results"
RESULT_LINE = re.compile(r"^RESULT (?P<query>.*?) (?P<verdict>is true|is false|cannot be proved)\.\s*$")
NAME = re.compile(r"^tier(?P<tier>\d)_(?P<timing>active|later)_(?P<broken>[A-Z\-]+|none)\.pv$")


def find_proverif(explicit: str | None) -> str:
    for candidate in (explicit, os.environ.get("PROVERIF")):
        if candidate:
            return candidate
    for name in ("proverif", "proverif.exe"):
        path = shutil.which(name)
        if path:
            return path
    sys.exit(
        "ProVerif not found. Install it from https://bblanche.gitlabpages.inria.fr/proverif/ "
        "and put it on PATH, or pass --proverif C:\\path\\to\\proverif.exe"
    )


def classify(query: str) -> str | None:
    # A query about phase n is reported on attacker_pn, so the phase-1 queries
    # of the "later" models read "not attacker_p1(payload[])".
    if re.search(r"attacker(_p\d+)?\(earlyPayload", query):
        return "early_secrecy"
    if re.search(r"attacker(_p\d+)?\(payload", query):
        return "secrecy"
    if "ClientAccept" in query:
        return "authentication"
    return None


def classify_reach(query: str) -> str | None:
    if "&&" in query:
        return "same_session"
    if "ClientAccept" in query:
        return "client_accepts"
    if "ServerCommit" in query:
        return "server_commits"
    return None


REACH_PROPERTIES = ["client_accepts", "server_commits", "same_session"]


def verdict_word(verdict: str) -> str:
    # For "not attacker(x)" and for correspondences alike, "is true" means
    # the property was proved and "is false" means ProVerif found an attack.
    return {"is true": "holds", "is false": "fails"}.get(verdict, "unproved")


def load_expected() -> dict:
    with open(HERE / "expected.csv", newline="", encoding="utf-8") as fh:
        return {
            (r["tier"], r["broken"], r["timing"], r["property"]): r["expected"]
            for r in csv.DictReader(fh)
        }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--proverif", help="path to the proverif executable")
    ap.add_argument("--timeout", type=int, default=900, help="seconds allowed per model (default 900)")
    ap.add_argument("--only", default="", help="run only models whose file name contains this text")
    ap.add_argument("--jobs", type=int, default=1, help="models verified at once (default 1)")
    ap.add_argument("--memory", type=int, default=0, help="memory cap per model in MiB, Linux only (default none)")
    ap.add_argument("--resume", default="", help="finish the run in this results folder (a name under proverif/results or a path)")
    ap.add_argument("--attack", action="store_true", help="run the attack models in proverif/build-attack")
    ap.add_argument("--reach", action="store_true", help="run the reachability models in proverif/build-reach")
    args = ap.parse_args()
    if args.attack and args.reach:
        sys.exit("Choose --attack or --reach, not both.")

    exe = find_proverif(args.proverif)
    expected = load_expected()
    folder = BUILD_ATTACK if args.attack else BUILD_REACH if args.reach else BUILD
    models = sorted(p for p in folder.glob("*.pv") if args.only in p.name)
    if not models:
        sys.exit("No models found. Run python proverif/generate.py first.")

    if args.resume:
        out_dir = pathlib.Path(args.resume)
        if not out_dir.is_absolute() and not out_dir.exists():
            out_dir = RESULTS / args.resume
        raw_dir = out_dir / "raw"
        if not raw_dir.is_dir():
            sys.exit(f"No interrupted run in {out_dir}.")
        stamp = out_dir.name
    else:
        suffix = "-attack" if args.attack else "-reach" if args.reach else ""
        stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%d-%H%M%SZ") + suffix
        out_dir = RESULTS / stamp
        raw_dir = out_dir / "raw"
        raw_dir.mkdir(parents=True, exist_ok=False)

    timings_file = out_dir / "timings.csv"
    timings = {}
    if timings_file.exists():
        with open(timings_file, newline="", encoding="utf-8") as fh:
            timings = {r["model"]: float(r["seconds"]) for r in csv.DictReader(fh)}
    else:
        timings_file.write_text("model,seconds\n", encoding="utf-8")
    timings_lock = threading.Lock()
    capped = bool(args.memory) and sys.platform.startswith("linux")
    if args.memory and not capped:
        print("--memory works on Linux only; the models run without a cap.")

    def verify(model: pathlib.Path) -> tuple[str, float]:
        saved = raw_dir / (model.stem + ".txt")
        if saved.exists():
            return saved.read_text(encoding="utf-8"), timings.get(model.name, 0.0)
        cmd = [exe, str(model)]
        if capped:
            cmd = ["sh", "-c", f'ulimit -v {args.memory * 1024}; exec "$0" "$1"', exe, str(model)]
        started = time.monotonic()
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=args.timeout)
            output = proc.stdout + proc.stderr
        except subprocess.TimeoutExpired:
            output = f"TIMEOUT after {args.timeout} s\n"
        seconds = time.monotonic() - started
        # Saved as soon as the model finishes, so an interrupted run loses
        # only the models still being verified.
        saved.write_text(output, encoding="utf-8")
        with timings_lock, open(timings_file, "a", encoding="utf-8") as fh:
            fh.write(f"{model.name},{seconds:.2f}\n")
        return output, seconds

    # Models are independent, so several can be verified at once; results are
    # gathered in file-name order whatever order they finish in.
    with ThreadPoolExecutor(max_workers=max(1, args.jobs)) as pool:
        outcomes = pool.map(verify, models)

        rows = []
        for i, (model, (output, seconds)) in enumerate(zip(models, outcomes), 1):
            m = NAME.match(model.name)
            if not m:
                continue
            tier, timing = m["tier"], m["timing"]
            broken = m["broken"].replace("-", "+")

            found = {}
            for line in output.splitlines():
                r = RESULT_LINE.match(line.strip())
                if r:
                    if args.reach:
                        prop = classify_reach(r["query"])
                        word = {"is false": "reachable", "is true": "unreachable"}.get(r["verdict"], "unproved")
                    else:
                        prop = classify(r["query"])
                        word = verdict_word(r["verdict"])
                    if prop:
                        found[prop] = word

            if args.reach:
                for prop in REACH_PROPERTIES:
                    got = found.get(prop, "missing")
                    status = "match" if got == "reachable" else ("MISMATCH" if got == "unreachable" else "unproved")
                    rows.append(
                        {
                            "tier": tier,
                            "broken": broken,
                            "timing": timing,
                            "property": prop,
                            "expected": "reachable",
                            "proverif": got,
                            "status": status,
                            "seconds": f"{seconds:.2f}",
                            "model": model.name,
                        }
                    )
                print(f"[{i}/{len(models)}] {model.name}: {found or 'no results'} ({seconds:.1f} s)")
                continue

            for (t, b, tm, prop), exp in expected.items():
                if (t, b, tm) != (tier, broken, timing):
                    continue
                got = found.get(prop, "missing")
                status = "match" if got == exp else ("unproved" if got in ("unproved", "missing") else "MISMATCH")
                if args.attack and got == "holds":
                    status = "not shown"
                rows.append(
                    {
                        "tier": tier,
                        "broken": broken,
                        "timing": timing,
                        "property": prop,
                        "expected": exp,
                        "proverif": got,
                        "status": status,
                        "seconds": f"{seconds:.2f}",
                        "model": model.name,
                    }
                )
            print(f"[{i}/{len(models)}] {model.name}: {found or 'no results'} ({seconds:.1f} s)")

    fields = ["tier", "broken", "timing", "property", "expected", "proverif", "status", "seconds", "model"]
    with open(out_dir / "summary.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=fields)
        w.writeheader()
        w.writerows(rows)

    version = subprocess.run([exe, "-help"], capture_output=True, text=True).stdout.splitlines()[:1]
    bad = [r for r in rows if r["status"] != "match"]
    lines = [
        f"# ProVerif {'attack model ' if args.attack else 'reachability ' if args.reach else ''}results, run {stamp}",
        "",
        f"ProVerif: {version[0] if version else exe}",
        f"Queries checked: {len(rows)}, matching the expected outcome: {len(rows) - len(bad)}.",
        "",
        "| Tier | Broken families | Timing | Property | Expected | ProVerif | Status |",
        "|---|---|---|---|---|---|---|",
    ]
    for r in rows:
        lines.append(
            f"| {r['tier']} | {r['broken']} | {r['timing']} | {r['property']} | {r['expected']} | {r['proverif']} | {r['status']} |"
        )
    (out_dir / "summary.md").write_text("\n".join(lines) + "\n", encoding="utf-8")

    print(f"\n{len(rows) - len(bad)} of {len(rows)} queries match. Results in {out_dir}")
    for r in bad:
        print(f"  {r['status']}: tier {r['tier']} {r['timing']} broken={r['broken']} {r['property']} "
              f"expected {r['expected']}, ProVerif {r['proverif']} ({r['model']})")
    return 0 if not bad else 1


if __name__ == "__main__":
    sys.exit(main())
