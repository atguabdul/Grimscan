#!/usr/bin/env python3
"""Measure grimscan's precision/recall, and track drift on a real corpus.

Two modes:

1. Calibration (default) — scan the labelled sample app and report, per bug
   class, recall and precision from its // VULN / // SAFE / // KNOWN-MISS marks:

       python3 tests/calibrate.py

   recall    = real bugs caught / real bugs marked
   precision = real bugs caught / (real bugs caught + safe lines flagged)

2. Regression / drift — scan every immediate sub-folder of a directory of real
   repos and record per-repo, per-class finding counts in a baseline file, then
   on later runs report what changed. No repo contents or names ship in grimscan:
   the baseline file is yours, kept outside the repo.

       python3 tests/calibrate.py /path/to/corpus --update          # write baseline
       python3 tests/calibrate.py /path/to/corpus                    # compare to baseline
       python3 tests/calibrate.py /path/to/corpus --baseline b.json  # custom path

   Exit code is non-zero when drift is found (useful in CI over a fixed corpus).
"""
import argparse
import json
import re
import subprocess
import sys
import tempfile
from collections import Counter, defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent
SCAN = HERE / "scan.py"
APP = HERE / "sample-app"


def scan(target, min_conf=1):
    """Run grimscan on one folder and return its findings list."""
    with tempfile.TemporaryDirectory() as out:
        subprocess.run([sys.executable, str(SCAN), "--local", str(target),
                        "--out", out, "--min-confidence", str(min_conf)],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return json.loads((Path(out) / "report.json").read_text(encoding="utf-8"))["findings"]


def calibrate():
    marks = {}
    for f in sorted(list(APP.rglob("*.js")) + list(APP.rglob("*.ts"))):
        for n, line in enumerate(f.read_text(encoding="utf-8").splitlines(), 1):
            m = re.search(r"//\s*(VULN|SAFE|KNOWN-MISS)(?::([\w-]+))?", line)
            if m:
                marks[(str(f.relative_to(APP)).replace("\\", "/"), n, m.group(2) or "idor")] = m.group(1)

    got = {(f["file"].replace("\\", "/"), f["line"], f["class"]) for f in scan(APP)}
    classes = sorted({k[2] for k in marks})
    print(f"{'class':20} {'recall':>12} {'precision':>12}")
    print("-" * 46)
    tot_c = tot_v = tot_sf = 0
    for c in classes:
        vuln = [k for k in marks if k[2] == c and marks[k] == "VULN"]
        safe = [k for k in marks if k[2] == c and marks[k] == "SAFE"]
        caught = [k for k in vuln if k in got]
        safe_flagged = [k for k in safe if k in got]
        nc, nv, nsf = len(caught), len(vuln), len(safe_flagged)
        tot_c += nc; tot_v += nv; tot_sf += nsf
        recall = nc / nv if nv else 1.0
        precision = nc / (nc + nsf) if (nc + nsf) else 1.0
        print(f"{c:20} {f'{nc}/{nv} = {recall:.0%}':>12} {f'{nc}/{nc+nsf} = {precision:.0%}':>12}")
    print("-" * 46)
    r = tot_c / tot_v if tot_v else 1.0
    p = tot_c / (tot_c + tot_sf) if (tot_c + tot_sf) else 1.0
    print(f"{'OVERALL':20} {f'{tot_c}/{tot_v} = {r:.0%}':>12} {f'{tot_c}/{tot_c+tot_sf} = {p:.0%}':>12}")
    return 0


def corpus(path, baseline, update):
    root = Path(path)
    if not root.is_dir():
        sys.exit(f"not a folder: {path}")
    repos = sorted(d for d in root.iterdir() if d.is_dir())
    counts = {}
    for d in repos:
        per_class = Counter(f["class"] for f in scan(d))
        counts[d.name] = dict(sorted(per_class.items()))
        print(f"scanned {d.name}: {sum(per_class.values())} findings")

    base = Path(baseline)
    if update or not base.exists():
        base.write_text(json.dumps(counts, indent=2), encoding="utf-8")
        print(f"\nbaseline written to {base} ({len(counts)} repos)")
        return 0

    old = json.loads(base.read_text(encoding="utf-8"))
    drift = defaultdict(list)
    for repo in sorted(set(old) | set(counts)):
        o, n = old.get(repo, {}), counts.get(repo, {})
        if repo not in counts:
            drift[repo].append("repo missing from this run")
            continue
        if repo not in old:
            drift[repo].append("new repo (not in baseline)")
        for cls in sorted(set(o) | set(n)):
            if o.get(cls, 0) != n.get(cls, 0):
                drift[repo].append(f"{cls}: {o.get(cls, 0)} -> {n.get(cls, 0)}")
    if not drift:
        print("\nno drift vs baseline.")
        return 0
    print("\nDRIFT vs baseline:")
    for repo, items in drift.items():
        for it in items:
            print(f"  {repo}: {it}")
    return 1


def main():
    ap = argparse.ArgumentParser(description="grimscan calibration and corpus drift")
    ap.add_argument("corpus", nargs="?", help="folder of repos to scan (omit for sample-app calibration)")
    ap.add_argument("--baseline", default=str(HERE / ".work" / "corpus-baseline.json"),
                    help="baseline JSON path (kept outside version control)")
    ap.add_argument("--update", action="store_true", help="write/overwrite the baseline instead of comparing")
    a = ap.parse_args()
    sys.exit(calibrate() if not a.corpus else corpus(a.corpus, a.baseline, a.update))


if __name__ == "__main__":
    main()
