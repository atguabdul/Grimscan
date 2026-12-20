#!/usr/bin/env python3
"""Small checks for scan.py's helper functions.   python3 tests/test_helpers.py"""
import importlib.util
import tempfile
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

code = ["a.js", "b.jsx", "src/c.ts", "d.tsx", "e.mjs", "f.cjs"]
check("code extensions", scan.filter_code_files(code + ["README", "x.js.map", "a.py"]), code)
check("mixed case extensions", scan.filter_code_files(["a.JS", "b.TsX"]), ["a.JS", "b.TsX"])
check("unique paths in order", scan.filter_code_files(["z.js", "a.ts", "z.js"]), ["z.js", "a.ts"])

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

tree = {"app.js": "import api from './api.mjs'",
        "api.mjs": "const { usersRouter: users } = require('./users')",
        "users/index.ts": "import { settingsRoutes } from '../settings'",
        "settings.cjs": ""}
outer = dict(mount, last="api", args=["rateLimit", "authenticate", "api"])
middle = dict(mount, path="api.mjs", last="users", args=["users"])
inner = dict(mount, path="users/index.ts", last="settingsRoutes", args=["settingsRoutes"])
graph = scan.mounted_files([outer, middle, inner], tree)
leaf = dict(route, path="settings.cjs")
check("nested guard", scan.guarded_mounts(leaf, graph["settings.cjs"], [], graph), True)
outer["args"] = ["api"]
check("nested earlier guard", scan.guarded_mounts(leaf, graph["settings.cjs"], [guard], graph), True)
check("nested late guard", scan.guarded_mounts(leaf, graph["settings.cjs"], [dict(guard, start=5)], graph), False)
graph["app.js"] = [dict(inner, path="settings.cjs")]
check("mount cycle", scan.guarded_mounts(leaf, graph["settings.cjs"], [], graph), False)
for depth in (5, 6):
    chain = {i: [dict(mount, path=i + 1)] for i in range(depth)}
    check(f"guard at depth {depth}", scan.guarded_mounts(
        dict(route, path=0), chain[0], [dict(guard, path=depth)], chain), depth == 5)

for path in ("/forgotpassword", "/resetpassword", "/verifymail", "/verify-email", "/signin",
             "/loginWithGoogle", "/resend-confirmation", "/resendCode", "/invite/accept",
             "/unsubscribeAll", "/auth", "/api/Auth/change"):
    check(path, scan.score_missing_auth("POST", path, [], "", "app.js"), None)
for path in ("/author", "/authors/edit", "/auth-settings", "/reauth", "/invite", "/notes/:login"):
    check(path, scan.score_missing_auth("POST", path, [], "", "app.js") is not None, True)

check("public webhook", scan.score_missing_auth("POST", "/api/WebHooks", [], "", "app.js"), None)
check("handler verifies token", scan.score_missing_auth("ALL", "/items", [], "jwt.verify(token, key)", "app.js"), None)
check("sensitive admin write in demo",
      scan.score_missing_auth("PATCH", "/admin/orders", [], "", "demo/routes.js")[0], 20)

for identity in ("req.user?.githubId", "req.user?.id", "req.session?.userId", "res.locals?.user?.id"):
    check(identity, bool(scan.IDENTITY.search(identity)), True)
    for comparison in (identity + " !== id", "id === " + identity):
        check(comparison, bool(scan.OWNERSHIP_COMPARE.search("const id = parseInt(req.params.id, 10); " + comparison)), True)
check("optional read alone", bool(scan.OWNERSHIP_COMPARE.search("req.user?.id")), False)
for param in ("apikey", "apiKey", "api_key", "token", "accessToken", "secret", "key", "hash",
              "signature", "code", "uuid", "shareId", "slug-with-token", "keyboard"):
    baseline = scan.score_missing_auth("POST", "/send/" + param + "Value", [], "", "app.js")[0]
    check(param, scan.score_missing_auth("POST", "/send/:" + param, [], "", "app.js")[0],
          baseline if param == "keyboard" else baseline - 25)

for source in ("jwt.verify(t, k)", "verifyToken(t)", "jwt.decode(t)", "decodeToken(t)", "req.user"):
    check(source, scan.auth_body_fields("const u = " + source + "; req.body.uid = u.id;"), {"uid"})
check("comparison", scan.auth_body_fields("req.body.uid === req.user.id"), set())
check("ordinary assignment", scan.auth_body_fields("req.body.uid = id"), set())
check("local id", scan.request_sources("const {userId: id} = req.body;", "User.findById(id)"), {("body", "userId")})
check("query alias", scan.request_sources("const x = request.query.name;", "{name: x}"), {("query", "name")})
check("mixed", scan.request_sources("", "[req.query.x, req.body.y]"), {("query", "x"), ("body", "y")})
for fn in ("normalise", "normalizeFields", "validate", "_.pick", "copy"):
    check(fn, scan.validated_columns(f"const x = {fn}(req.body); Object.keys(x)"), fn != "copy")
check("different object", scan.validated_columns("const x = pick(y); Object.keys(y)"), False)
for guard in ("/^[a-z]+$/.test(name)", "files.has(name)", "files.includes(name)", "path.basename(name)",
              "const file = files.get(name); if (!file) return res.sendStatus(404)"):
    check(guard, scan.checked_path(guard, "path.join(root, name)"), True)
    check("other value", scan.checked_path(guard, "path.join(root, other)"), False)
check("no rejection", scan.checked_path("files.get(name)", "name"), False)
check("unanchored", scan.checked_path("/abc/.test(name)", "name"), False)

with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    files = scan.FileCache(root)
    for i, version in enumerate(("^5.0.0", "5.x", ">=5", "^4.2", "50.0.1")):
        package = root / str(i)
        package.mkdir()
        (package / "package.json").write_text('{"dependencies":{"express":"' + version + '"}}')
        check(version, scan.express5(package / "routes" / "app.js", files), i < 3)
    (root / "package.json").write_text('{"dependencies":{"express":"^5"}}')
    check("nearest wins", scan.express5(root / "3" / "app.js", files), False)
    path = root / "routes.js"
    path.write_text("const router = require('express').Router();\n"
                    "router.patch('/profiles/:id', (req, res) => {\n"
                    "  User.findOne({ id: req.params.id });\n"
                    "});\nrouter.patch('/profiles/:id', save);\n")

    def result(rule, start, end, cls=None):
        return dict(path=str(path), check_id=rule, start=dict(line=start), end=dict(line=end),
                    extra={"metadata": {"bug-class": cls}})

    results = [result("idor-context-route", 2, 4), result("idor-context-route", 5, 5),
               result("idor-id-from-request-reaches-db-query", 3, 3, "idor")]
    findings = scan.analyse("sample", root, results, files)
    scores = {f["line"]: f["confidence"] for f in findings}
    check("paired registration", scores[2] - scores[5], 20)
    check("paired IDOR", scores[3], 65)
    for source, expected in (("query", 40), ("body", 60)):
        finding = dict(path=str(path), code="req." + source + ".name", title="Mongo",
                       rules=["mongo"], bases=[55])
        finding["class"] = "nosqli"
        check("Express 5 " + source, scan.score_generic(finding, None, None, files)[0], expected)

with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    check("missing ignore file", scan.load_ignores(root), {"globs": [], "classes": set()})
    (root / ".grimscanignore").write_text(
        "# comment\n\nroutes/legacy.js\n*.test.js\nclass:idor\nrule: Custom-ID \n")
    ig = scan.load_ignores(root)
    check("ignore globs", ig["globs"], ["routes/legacy.js", "*.test.js"])
    check("ignore path", scan.finding_ignored("routes/legacy.js", "x", [], ig), True)
    check("ignore Windows path", scan.finding_ignored(r"routes\legacy.js", "x", [], ig), True)
    check("ignore basename", scan.finding_ignored("src/app.test.js", "x", [], ig), True)
    check("ignore class", scan.finding_ignored("app.js", "idor", [], ig), True)
    check("ignore rule", scan.finding_ignored("app.js", "x", ["other", "CUSTOM-ID"], ig), True)
    check("keep unmatched", scan.finding_ignored("app.js", "x", ["other"], ig), False)

weak = {"repo": "sample", "file": "app.js", "line": 3, "class": "idor",
        "confidence": 40, "rules": ["a", "b"], "title": "weak"}
strong = dict(weak, confidence=80, rules=["b", "c"], title="strong")
check("dedupe strongest and ordered rules", scan.dedupe([weak, strong]),
      [dict(strong, rules=["a", "b", "c"])])
check("dedupe preserves inputs", (weak["rules"], strong["rules"]), (["a", "b"], ["b", "c"]))
other = dict(strong, line=4)
check("dedupe different lines", scan.dedupe([weak, other]), [weak, other])

check("koa request source", ("params", "id") in scan.request_sources("", "foo(ctx.params.id)"), True)
check("express request source unchanged", ("params", "id") in scan.request_sources("", "foo(req.params.id)"), True)

print("PASS" if not fails else f"FAIL ({fails})")
raise SystemExit(1 if fails else 0)
