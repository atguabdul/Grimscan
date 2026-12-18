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

for name in ("requireAuth", "adminAuth", "isAuth", "checkAuth", "ensureAuthenticated",
             "verifyToken", "authenticateJWT", "requireAdmin", "isAdmin", "api_key", "RBAC",
             "passport.authenticate", "authorize", "checkPermission", "signed", "guard"):
    check(f"auth hint {name}", bool(scan.AUTH_LIKE.search(name)), True)
check("author is not auth", bool(scan.AUTH_LIKE.search("author")), False)
check("IDOR keeps narrow matching", bool(scan.AUTHN_MW.search("adminAuth")), False)
args = scan.split_args("router.post('/x', [adminAuth, body('a,b'), [requireAuth]], author)")
check("array middleware", scan.auth_middleware(args[1:-1]), ["adminAuth", "body('a,b')", "requireAuth"])
check("validation argument isn't a guard",
      bool(scan.score_missing_auth("POST", "/x", ["body('token')"], "author", "app.js")), True)
for body in ("return res.sendStatus(403)", "if (!req.session) return", "if (!token) return"):
    check("inline " + body, scan.auth_middleware(["(req, res, next) => { " + body + " }"]), ["inlineAuth"])
check("plain inline", scan.auth_middleware(["function (req, res, next) { next() }"]), [])

for filename in ("x.integ.ts", "x.e2e.js", "x.spec.jsx", "x.test.unit.ts", "__mocks__/x.js",
                 "playwright/x.js", "docs/x.js", "examples/x.js", "fixtures/x.js", "demo/x.js"):
    check(f"skip {filename}", scan.server_file(filename, "express()", True), False)
check("client call", scan.server_file("api.js", "api.post('/x', data)", False), False)
check("frontend router", scan.server_file("web/src/api.js", "Router()", True), False)
check("client express", scan.server_file("client/x.ts", "import express from 'express'", False), True)
check("server router", scan.server_file("routes.js", "const r = Router()", False), True)
check("mounted module", scan.server_file("routes.js", "", True), True)

sources = {"app.js": "const items = require('./items')", "items.js": ""}
mount = dict(path="app.js", start=4, verb="USE", route="/api", last="items", args=["items"])
direct = dict(mount, last="require('./items.js')", start=1)
check("local mounts", scan.mounted_files([mount, direct], sources)["items.js"] == [mount, direct], True)
guard = dict(path="app.js", start=2, route="", middleware=["checkAuth"])
route = dict(route="/items")
check("earlier guard", scan.guarded_mounts(route, [mount], [guard]), True)
check("one open mount", scan.guarded_mounts(route, [mount, direct], [guard]), False)
check("mounted prefix", scan.guarded_mounts(route, [mount], [dict(guard, route="/api/items")]), True)
check("prefix boundary", scan.auth_context(dict(mount, middleware=[]), [dict(guard, route="/a")]), [])

check("public webhook", scan.score_missing_auth("POST", "/api/WebHooks", [], "", "app.js"), None)
check("handler verifies token", scan.score_missing_auth("ALL", "/items", [], "jwt.verify(token, key)", "app.js"), None)
check("sensitive admin write in demo",
      scan.score_missing_auth("PATCH", "/admin/orders", [], "", "demo/routes.js")[0], 20)

print("PASS" if not fails else f"FAIL ({fails})")
raise SystemExit(1 if fails else 0)
