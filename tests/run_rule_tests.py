#!/usr/bin/env python3
"""Run the Semgrep rule tests and make sure none were silently skipped.

    python3 tests/run_rule_tests.py

`semgrep --test` runs rule files in parallel. On some systems (seen on Windows)
the workers race on ~/.semgrep/settings.yml, one crashes, its rule file is
dropped, and semgrep still prints "All tests passed". This wrapper:
  - gives semgrep a private settings file,
  - retries when a config file "produced errors",
  - fails unless every rule in a tested rules/X.yaml was actually tested.
"""
import os, re, subprocess, sys, tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent
TESTS = HERE / "tests" / "rules"

# semgrep counts every rule in a rules/X.yaml that has a tests/rules/X.js|ts
expected = set()
for y in (HERE / "rules").glob("*.yaml"):
    if any((TESTS / f"{y.stem}{ext}").exists() for ext in (".js", ".ts")):
        expected |= set(re.findall(r"^\s*-\s*id:\s*([\w-]+)", y.read_text(encoding="utf-8"), re.M))

env = dict(os.environ)
env["SEMGREP_SETTINGS_FILE"] = str(Path(tempfile.gettempdir()) / "nodehound-semgrep-settings.yml")
cmd = ["semgrep", "--test", "--config", "rules/", "tests/rules/", "--metrics=off", "--disable-version-check"]

out = ""
for attempt in range(1, 6):
    p = subprocess.run(cmd, cwd=HERE, env=env, capture_output=True, text=True, encoding="utf-8", errors="replace")
    out = p.stdout + p.stderr
    if "produced errors" not in out:
        break
    print(f"(attempt {attempt}: a semgrep worker crashed, retrying)", file=sys.stderr)

print(out.strip())
m = re.search(r"(\d+)/(\d+): ", out)
ran = int(m.group(2)) if m else 0
ok = p.returncode == 0 and "produced errors" not in out and "All tests passed" in out and ran == len(expected)
print(f"\nrules in tested files: {len(expected)}, tested by semgrep: {ran}")
print("PASS" if ok else "FAIL")
sys.exit(0 if ok else 1)
