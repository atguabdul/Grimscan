#!/usr/bin/env python3
"""Check the tool against the sample app's // VULN and // SAFE markers.

    python3 tests/run_tests.py

Pass = every VULN line is flagged, and every VULN outranks every flagged SAFE line
(so reading the report top-down, you meet the real bugs first).
"""
import json, re, subprocess, sys, tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent
APP = HERE / "sample-app"

marks = {}
for f in sorted(list(APP.rglob("*.js")) + list(APP.rglob("*.ts"))):
    for n, line in enumerate(f.read_text().splitlines(), 1):
        m = re.search(r"//\s*(VULN|SAFE|KNOWN-MISS)(?::([\w-]+))?", line)
        if m:
            marks[(str(f.relative_to(APP)), n, m.group(2) or "idor")] = m.group(1)

with tempfile.TemporaryDirectory() as out:
    subprocess.run([sys.executable, str(HERE / "scan.py"), "--local", str(APP), "--out", out],
                   check=True, stderr=subprocess.DEVNULL)
    findings = json.loads((Path(out) / "report.json").read_text())["findings"]

got = {(f["file"], f["line"], f["class"]): f for f in findings}
vuln = [k for k, v in marks.items() if v == "VULN"]
safe = [k for k, v in marks.items() if v == "SAFE"]
known_miss = [k for k, v in marks.items() if v == "KNOWN-MISS"]
caught = [k for k in vuln if k in got]
missed = [k for k in vuln if k not in got]
safe_flagged = [k for k in safe if k in got]
unmarked = [k for k in got if k not in marks]

print(f"{'file:line':34} {'class':15} {'expected':10} {'flagged':8} score")
for k in sorted(marks):
    f = got.get(k)
    print(f"{k[0] + ':' + str(k[1]):34} {k[2]:15} {marks[k]:10} {'yes' if f else 'no':8} {f['confidence'] if f else '-'}")
for k in unmarked:
    print(f"{k[0] + ':' + str(k[1]):34} {k[2]:15} {'(none)':10} yes      {got[k]['confidence']}")

print()
print(f"Real bugs caught : {len(caught)}/{len(vuln)}")
print(f"Known misses     : {len(known_miss)} (real bugs the tool cannot see yet; caught anyway: {sum(k in got for k in known_miss)})")
print(f"Safe code flagged: {len(safe_flagged)}/{len(safe)}" +
      (f"  (scores {sorted(got[k]['confidence'] for k in safe_flagged)})" if safe_flagged else ""))
# Ranking is judged per bug class: inside each class, every real bug must outrank every flagged safe line.
ok = not missed
classes = sorted({k[2] for k in marks})
print()
print(f"{'class':15} {'caught':8} {'safe flagged':13} lowest real vs highest safe")
for c in classes:
    cv = [k for k in caught if k[2] == c]
    cs = [k for k in safe_flagged if k[2] == c]
    lv = min((got[k]["confidence"] for k in cv), default=0)
    hs = max((got[k]["confidence"] for k in cs), default=0)
    good = lv > hs and len(cv) == sum(k[2] == c for k in vuln)
    ok = ok and good
    print(f"{c:15} {len(cv)}/{sum(k[2] == c for k in vuln):<6} {len(cs)}/{sum(k[2] == c for k in safe):<11} {lv} vs {hs}  {'ok' if good else 'FAIL'}")
print("PASS" if ok else "FAIL")
sys.exit(0 if ok else 1)
