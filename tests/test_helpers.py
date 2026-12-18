#!/usr/bin/env python3
"""Small checks for scan.py's helper functions.   python3 tests/test_helpers.py"""
import importlib.util
from pathlib import Path

spec = importlib.util.spec_from_file_location("scan", Path(__file__).resolve().parent.parent / "scan.py")
scan = importlib.util.module_from_spec(spec)
spec.loader.exec_module(scan)

fails = 0


def check(name, got, want):
    global fails
    ok = got == want
    fails += not ok
    print(f"{'ok  ' if ok else 'FAIL'} {name}: {got!r}" + ("" if ok else f" (want {want!r})"))


# repo names: accept the usual forms, refuse anything that could escape the work folder
for spec_, want in [("https://github.com/a/b", "a/b"), ("https://github.com/a/b.git", "a/b"),
                    ("git@github.com:a/b.git", "a/b"), ("a/b", "a/b"),
                    ("https://github.com/a/b/tree/main/src", "a/b")]:
    check(f"repo_name {spec_}", scan.repo_name(spec_), want)
for bad in ["../etc", "a/..", "-x/y", "https://example.com/a/b", "a/b c", "a"]:
    try:
        scan.repo_name(bad)
        check(f"repo_name refuses {bad}", "accepted", "refused")
    except ValueError:
        check(f"repo_name refuses {bad}", "refused", "refused")

# middleware: keep names, drop inline functions
check("mw_names", scan.mw_names(["protect", "(req, res, next) => next()", "requireRole('admin')",
                                 "function (req, res, next) { next() }", "security.isAuthorized()"]),
      ["protect", "requireRole('admin')", "security.isAuthorized()"])

# authorization vs authentication middleware names
for n, want in [("isOwner", True), ("requireRole", True), ("authorize", True), ("checkPermissions", True),
                ("canEdit", True), ("hasAccess", True), ("adminOnly", True),
                ("security.isAuthorized", False), ("helmet.frameguard", False), ("cors", False),
                ("protect", False), ("morgan", False)]:
    check(f"authz {n}", bool(scan.AUTHZ_MW.search(n)), want)
for n, want in [("protect", True), ("isAuthenticated", True), ("passport.authenticate", True),
                ("security.isAuthorized", True), ("cors", False)]:
    check(f"authn {n}", bool(scan.AUTHN_MW.search(n)), want)

check("public webhook", scan.score_missing_auth("POST", "/api/WebHooks", [], "", "app.js"), None)
check("handler verifies token", scan.score_missing_auth("ALL", "/items", [], "jwt.verify(token, key)", "app.js"), None)
check("sensitive admin write in demo",
      scan.score_missing_auth("PATCH", "/admin/orders", [], "", "demo/routes.js")[0], 20)

print("PASS" if not fails else f"FAIL ({fails})")
raise SystemExit(1 if fails else 0)
