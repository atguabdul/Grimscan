#!/usr/bin/env python3
"""
Grimscan: find and rank possible security bugs (IDOR, injection, SSRF, path traversal,
open redirect, missing auth, mass assignment, prototype pollution, JWT) in Node.js / Express code.

    python3 scan.py https://github.com/owner/repo [owner/other ...]
    python3 scan.py --repos repos.txt
    python3 scan.py --local ./some/folder

What it does, step by step
  1. Shallow-clones each GitHub repo into a scratch folder (or uses --local).
  2. Runs the Semgrep rules in rules/ on the code. Semgrep only READS the
     code; nothing from the target project is ever executed.
  3. For every finding, reads the surrounding handler function and its route
     (verb, path, middleware) and computes a confidence score from 1 to 99.
  4. Writes report.md (for you to read) and report.json (for other tools),
     strongest leads first.

The score is a reading order, not a verdict. A high score means "read this
one first", never "this is a CVE". Always confirm by hand in your lab.
"""

import argparse
import fnmatch
import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
RULES = HERE / "rules"

# Folders that are never production code. Findings there are noise.
EXCLUDES = [
    "node_modules", "dist", "build", "coverage", ".next", "vendor", "public",
    "test", "tests", "__tests__", "spec", "e2e", "cypress", "fixtures",
    "examples", "example", "docs", "*.min.js", "*.test.js", "*.spec.js",
    "*.test.ts", "*.spec.ts", "*.d.ts", "migrations", "seeders", "seeds",
]

# --- signals the ranker looks for (plain regexes over the source text) -------

# Ways an Express app says "this is the logged-in user".
IDENTITY = re.compile(
    r"\b(?:req|request)\s*\??\.\s*(?:user|session|auth|userId|currentUser|account)\b"
    r"|\bres\s*\??\.\s*locals\s*\??\.\s*(?:user|userId|account)\b"
    r"|\bctx\s*\??\.\s*state\s*\??\.\s*(?:user|userId|currentUser|account)\b"
)
OWNER = rf"(?:{IDENTITY.pattern})"
OWNERSHIP_COMPARE = re.compile(
    rf"[!=]==?\s*[^;\n]{{0,60}}{OWNER}"
    rf"|{OWNER}(?:\?\.|[\w.\[\]'\"()])*\s*(?:[!=]==?|\.equals\()"
    rf"|\.equals\(\s*{OWNER}"
    r"|\b(ensureOwner|checkOwner|assertOwner|isOwner|canAccess|authorize|checkPermission|can)\s*\("
)
CREDENTIAL_PARAM = re.compile(
    r"(?i):(?:api_?key|(?:access_?)?token|secret|key|hash|signature|code|uuid|share_?id|slug-with-token)\b"
)
ROLE_CHECK = re.compile(r"\b(isAdmin|is_admin|role|roles|permissions?|scopes?)\b")
# Middleware names that mean "you must be logged in" (authentication only).
AUTHN_MW = re.compile(
    r"(?i)\b(auth\w*|protect\w*|verify\w*|jwt\w*|passport\.authenticate|ensure(Logged|Auth)\w*|"
    r"isAuthenticated|isAuthorized|isLoggedIn|requireLogin|requireUser|loggedIn|authenticated|session)\b"
)
# Broader hints for missing-auth only. Keep "author" distinct from "authorize".
AUTH_LIKE = re.compile(
    r"auth(?!or(?!i[sz]))|protect|login|logged|session|jwt|passport|token|guard|permission|"
    r"role|api_?key|signed|verify|ensure|require(?:user|admin|role|permission|login)|admin|acl|rbac", re.I
)
AUTH_SKIP = re.compile(
    r"(^|/)(node_modules|tests?|__tests__|spec|__mocks__|e2e|cypress|playwright|fixtures|examples|demo|docs)/"
    r"|\.(test|spec)\.[^/]+$|\.(integ|e2e)\.[jt]s$", re.I
)
CLIENT_PATH = re.compile(r"(^|/)(frontend|client|web/src|public|static|www|dist|build)/", re.I)
EXPRESS_IMPORT = re.compile(r"""\b(?:require\s*\(\s*|from\s*|import\s*)['"]express['"]""")
FASTIFY_IMPORT = re.compile(r"""\b(?:require\s*\(\s*|from\s*|import\s*)['"]fastify['"]|\bFastify\s*\(|\bfastify\s*\.\s*(?:listen|register|route|get|post|put|patch|delete)\s*\(""", re.I)
AUTHN_CALL = re.compile(
    r"\b(?:passport\s*\.\s*authenticate|jwt\s*\.\s*verify|(?:req|request)\s*\.\s*isAuthenticated)\s*\("
)
PUBLIC_ROUTE = re.compile(
    r"(?i)login|logout|signin|signup|register|forgot|reset|verify|confirm|callback|oauth|"
    r"webhook|health|\bping\b|invite/accept|unsubscribe|resend|(?:^|/)auth(?:/|$)|"
    r"\b(?:token|refresh|status|contact|subscribe)\b"
)
# File/dir names that mark an intentionally public auth-flow route, matched against the file
# PATH (not the route "/"): routes/api/login/routes.js, auth/register/, oauth/callback.js.
# Kept narrow — only unambiguous pre-login flows, so a /subscriptions or /status file is NOT swept in.
PUBLIC_FILE = re.compile(
    r"(?i)(^|/)(login|logout|signin|sign-in|signup|sign-up|register|registration|"
    r"forgot|forgot-password|reset|reset-password|oauth|sso|callback|webhooks?)(/|[._-]|$)"
)
# Middleware names that mean "you must own this / have the right role" (authorization).
AUTHZ_MW = re.compile(
    r"\b(?!isAuthori[sz]ed\b)("
    r"\w*[Oo]wn(er|ership)\w*|isSelf|sameUser|"
    r"\w*[Aa]uthori[sz]\w*|\w*[Pp]ermi(ssion|t)\w*|checkPerm\w*|"
    r"can[A-Z]\w*|can|acl\w*|ACL|\w*[Rr]ole\w*|\w*[Aa]dmin\w*|\w*[Pp]olicy\w*|"
    r"(has|check|ensure|require|verify)[A-Z]?\w*[Aa]ccess\w*|[Aa]bility\w*"
    r")\b"
)
# An ownership / access check done by a NAMED helper call inside the handler body
# (not route middleware): assertWriter(id, req.user.id), findOwnedAgent(agentId, userId),
# assertBrandAccess(...), requireCustomer(req, res), ensureMember(...). Guard verbs pair with
# ownership/access nouns; plain fetch verbs only pair with "Owned" (so getTeam() is NOT matched).
AUTHZ_HELPER_CALL = re.compile(
    r"\b(?:"
    r"(?:assert|require|ensure|check|verify|guard)\w*?"
    r"(?:Owned|Owner|Ownership|Access|Writer|Editor|Member|Membership|Brand|Tenant|Workspace|"
    r"Org|Team|Scope|Customer|Permission|Role)\w*"
    r"|(?:find|fetch|get|load)\w*?Owned\w*"
    # permission-predicate helpers that return an allow/deny result: assertCanCancel(req, obj),
    # authorizeBookingAccess(...), canEdit(user, doc). The result is usually checked right after.
    r"|(?:assert|require|ensure|check|verify|guard)\w*?Can[A-Z]\w*"
    r"|authori[sz]e\w*"
    r"|can(?:Access|Edit|Update|Delete|Remove|Modify|View|Read|Write|Manage|Cancel|Mutate)\w*"
    r")\s*\(",
    re.I,
)
# An authentication guard CALLED inside the handler body (not as route middleware), taking the
# request object: if (!await checkAuth(req, res)) return; / requireCustomer(req, res) /
# getSessionUser(request). The trailing (req[,)] keeps getUserById(req.params.id) from matching.
AUTH_GUARD_CALL = re.compile(
    r"\b(?:require|ensure|check|verify|assert|validate|get|is)\w*?"
    r"(?:Auth|Authenticated|Login|LoggedIn|Session|User|Customer|Principal|CurrentUser|Viewer)\w*"
    r"\s*\(\s*(?:req|request|ctx)\s*[,)]",
    re.I,
)
# A tenant/row-scope wrapper that runs the handler inside an identity-scoped DB context
# (Postgres RLS and the like): scopedRead(pools, req, ...), scopedWrite(...), withTenant(req),
# requireScope(req).userId. Auth+tenancy live in the wrapper, not in a named route middleware.
SCOPE_WRAPPER = re.compile(
    r"\b(?:scoped[A-Za-z]*|with(?:Scope|Tenant|User|Account|Auth|Session|Rls|Pg|Db)[A-Za-z]*|"
    r"require(?:Scope|Tenant)[A-Za-z]*|runScoped|inScope|asUser|forUser)\s*\(",
    re.I,
)
# Records that hurt when leaked or changed.
SENSITIVE = re.compile(
    r"(?i)(user|account|order|invoice|payment|transaction|message|chat|document|file|"
    r"address|profile|card|billing|receipt|ticket|note|token|key|secret|wallet|basket|cart|"
    r"report|contract|patient|record|statement|subscription|customer|employee)"
)
WRITE_METHOD = re.compile(
    r"\.(findByIdAnd(Update|Delete|Remove)|findOneAnd(Update|Delete|Remove|Replace)|update\w*|"
    r"upsert|replaceOne|delete\w*|destroy|remove)\s*\("
)
TEST_PATH = re.compile(r"(?i)(^|/)(test|tests|spec|__tests__|mock|mocks|fixtures?|seed|scripts?|examples?|demo)(/|$)|\.(test|spec)\.[jt]s$")

RULE_BASE = {
    "idor-id-from-request-reaches-db-query": 40,
    "idor-owner-id-from-client": 55,
}
RULE_SHORT = {
    "idor-id-from-request-reaches-db-query": "id from request -> DB",
    "idor-owner-id-from-client": "owner id from client",
}

# How to confirm each class by hand, in your own lab. Shown under every lead.
CHECK_BY_HAND = {
    "missing-auth": "send the request without a cookie or Authorization header. A 2xx response and a real change mean the route has no login check.",
    "idor": "log in as user A, send this request with an id that belongs to user B. Data or a change for B means IDOR.",
    "sqli": "send a single quote ' or ' OR 1=1-- in this value. An SQL error or more rows than expected means SQL injection.",
    "nosqli": "send the value as an object, e.g. JSON {\"$ne\": null} or ?field[$ne]=x. Getting a record you should not get means NoSQL injection.",
    "cmdi": "add ;id or $(id) or `sleep 5` to the value. Command output or a 5 second delay means command injection.",
    "code-injection": "send 7*7 (or {{7*7}} / <%= 7*7 %> for templates). Seeing 49 means code / template injection.",
    "path-traversal": "send ../../../../etc/passwd (also URL-encoded %2e%2e%2f). Reading a file outside the folder means path traversal.",
    "ssrf": "point the URL at a server you control, then at http://127.0.0.1 and http://169.254.169.254/. A hit on your server or internal data means SSRF.",
    "open-redirect": "set the value to https://example.com or //example.com. Landing on that site means open redirect.",
    "prototype-pollution": "send {\"__proto__\":{\"polluted\":\"yes\"}} or a path like __proto__.polluted, then check in a later request whether new objects have polluted=yes. If they do, it is prototype pollution.",
    "jwt": "change the token payload (e.g. another user id) and send it with a broken signature, with alg none, or signed with the found secret. Being accepted means the token check is weak.",
    "mass-assignment": "add an extra field to the JSON body, e.g. \"role\":\"admin\" or \"isAdmin\":true, then read the record back. The field sticking means mass assignment.",
    "xss": "reflect <script>alert(1)</script> or an onerror handler in this value and open the response in a browser. The script running means XSS.",
    "ssti": "send the engine marker ({{7*7}} / ${7*7} / <%= 7*7 %>). Seeing 49 or a template error means server-side template injection.",
    "deserialization": "send a crafted serialized payload (node-serialize IIFE, or a YAML !!js/function tag). Code running on parse means unsafe deserialization.",
    "cors": "send Origin: https://evil.example with credentials. If the response reflects that origin with Access-Control-Allow-Credentials: true, cross-site credentialed reads are possible.",
    "secrets": "confirm the string is a live credential; if so rotate it immediately and move it to an environment variable or a secrets manager.",
}

# Signals for non-IDOR classes, judged on the code line and the handler.
CLASS_SANITIZER = {
    "sqli": re.compile(r"(?i)\b(escape|escapeId|format|sqlstring|knex\.raw\([^,]+,\s*\[)"),
    "nosqli": re.compile(r"(?i)(mongo-?sanitize|sanitizeFilter|express-mongo-sanitize|typeof\s+\w+\s*[!=]==\s*['\"]string)"),
    "cmdi": re.compile(r"(?i)(shell-?quote|shellescape|execFile)"),
    "path-traversal": re.compile(r"(?i)(path\.(normalize|resolve)\(.*\)\.startsWith|startsWith\(|\.\.\/|includes\(['\"]\.\.['\"]\))"),
    "ssrf": re.compile(r"(?i)(allow-?list|whitelist|isPrivate|isInternal|new URL\(.*\)\.(host|hostname))"),
    "open-redirect": re.compile(r"(?i)(allow-?list|whitelist|startsWith\(['\"]/['\"]\)|isSafeUrl|isRelative)"),
    "prototype-pollution": re.compile(r"(?i)(__proto__|Object\.create\(null\)|new Map\(|hasOwn|Object\.freeze\(Object\.prototype)"),
    "jwt": re.compile(r"(?i)(algorithms\s*:\s*\[\s*['\"](RS|ES|PS|HS)\d{3}|jwtVerify\(|process\.env\.\w*(SECRET|KEY)\b(?!\s*(\|\||\?\?)))"),
    "mass-assignment": re.compile(r"(?i)(allow-?list|whitelist|_\.pick|\bpick\(|\bomit\(|stripUnknown|excludeExtraneousValues)"),
}
ADMIN_ONLY = re.compile(r"(?i)(isAdmin|requireAdmin|adminOnly|ensureAdmin|role\s*[=!]==?\s*['\"]admin|/admin\b)")


VERSION = "0.3.0"


def log(msg):
    print(f"[Grimscan] {msg}", file=sys.stderr)


# --- step 1: get the code ------------------------------------------------------

NAME_PART = re.compile(r"^[A-Za-z0-9_.-]{1,100}$")


def repo_name(spec):
    """Accept https://github.com/owner/repo(.git)(/tree/...), git@github.com:owner/repo or owner/repo."""
    spec = spec.strip()
    m = re.search(r"github\.com[/:]([^/\s]+)/([^/\s#?]+)", spec) or re.fullmatch(r"([^/\s]+)/([^/\s]+)", spec)
    if not m:
        raise ValueError(f"not a GitHub repo: {spec}")
    owner, repo = m.group(1), re.sub(r"\.git$", "", m.group(2))
    # Refuse anything that could escape the work folder or confuse git (.., options, odd characters).
    for part in (owner, repo):
        if not NAME_PART.match(part) or part in (".", "..") or part.startswith("-"):
            raise ValueError(f"suspicious repo name: {spec}")
    return f"{owner}/{repo}"


def clone(spec, workdir, timeout):
    """Shallow clone. Returns (name, path, created_now)."""
    name = repo_name(spec)
    dest = workdir / name.replace("/", "__")
    if (dest / ".git").is_dir():
        log(f"reusing existing clone of {name}")
        return name, dest, False
    if dest.exists():
        shutil.rmtree(dest)  # leftover from an interrupted clone
    log(f"cloning {name} (shallow)")
    cmd = ["git",
           "-c", f"core.hooksPath={os.devnull}",   # never run hooks
           "-c", "core.symlinks=false",              # symlinks become plain files: nothing points outside the clone
           "-c", "protocol.file.allow=never",
           "clone", "--depth", "1", "--single-branch", "--no-tags",
           "--no-recurse-submodules", "--quiet",
           f"https://github.com/{name}.git", str(dest)]
    env = {**os.environ, "GIT_TERMINAL_PROMPT": "0", "GIT_LFS_SKIP_SMUDGE": "1"}
    try:
        subprocess.run(cmd, check=True, timeout=timeout, env=env,
                       stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
    except subprocess.TimeoutExpired:
        shutil.rmtree(dest, ignore_errors=True)
        raise RuntimeError(f"clone took longer than {timeout}s")
    except subprocess.CalledProcessError as e:
        shutil.rmtree(dest, ignore_errors=True)
        raise RuntimeError(f"git clone failed: {(e.stderr or '').strip()[-300:] or 'repo not found or private?'}")
    return name, dest, True


# --- step 2: run semgrep -------------------------------------------------------

def filter_code_files(paths):
    extensions = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"}
    return [p for p in dict.fromkeys(paths) if Path(p).suffix.lower() in extensions]


def changed_files(root, base):
    if not base or base.startswith("-"):
        return None
    try:
        root = Path(root).resolve()
        cmd = ["git", "-C", str(root), "diff", "--name-only", "--diff-filter=ACMR", "-z", "--relative"]
        for ref in (f"{base}...HEAD", base):
            result = subprocess.run(cmd + [ref, "--"], capture_output=True)
            if result.returncode == 0:
                paths = []
                for name in result.stdout.split(b"\0"):
                    path = root / name.decode("utf-8")
                    if path.is_file() and root in path.resolve().parents:
                        paths.append(str(path))
                return filter_code_files(paths)
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
        return None
    return None


def run_semgrep(target, timeout, paths=None):
    cmd = ["semgrep", "scan", "--config", str(RULES), "--json", "--quiet",
           "--metrics=off", "--disable-version-check", "--timeout", "30",
           "--max-target-bytes", "1500000", "--jobs", str(os.cpu_count() or 2)]
    for e in EXCLUDES:
        cmd += ["--exclude", e]
    cmd.extend(paths or [str(target)])
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        raise RuntimeError(f"semgrep took longer than {timeout}s (try --scan-timeout)")
    # Semgrep exits 0 (clean) or 1 (findings); other codes can still carry usable JSON.
    try:
        data = json.loads(p.stdout)
    except json.JSONDecodeError:
        raise RuntimeError(f"semgrep failed ({p.returncode}): {p.stderr.strip()[-800:]}")
    scanned = data.get("paths", {}).get("scanned", [])
    return data.get("results", []), data.get("errors", []), len(scanned)


# --- step 3: understand and score each finding ---------------------------------

class FileCache:
    """Reads source lines once. Refuses files outside the scanned folder."""

    def __init__(self, root):
        self.root = Path(root).resolve()
        self.cache = {}
        self.express_versions = {}

    def lines(self, path):
        if path not in self.cache:
            p = Path(path).resolve()
            if p != self.root and self.root not in p.parents:
                self.cache[path] = []
            else:
                try:
                    self.cache[path] = p.read_text(encoding="utf-8", errors="replace").splitlines()
                except OSError:
                    self.cache[path] = []
        return self.cache[path]

    def text(self, path, start, end):
        return "\n".join(self.lines(path)[start - 1:end])


def handler_name(first_line):
    """Guess the name of a handler from the line where it starts."""
    for pat in (r"function\s+(\w+)", r"(?:exports|module\.exports)\.(\w+)\s*=",
                r"(?:export\s+)?(?:const|let|var)\s+(\w+)\s*=",
                r"(\w+)\s*[:=]\s*(?:async\s*)?(?:function|\()", r"^\s*(?:async\s+)?(\w+)\s*\("):
        m = re.search(pat, first_line)
        if m and m.group(1) not in ("function", "async", "if", "for", "while", "return"):
            return m.group(1)
    return None


def split_args(call_text):
    """Very small argument splitter for router.get('/x', a, b, (req,res)=>...)."""
    inner = call_text[call_text.find("(") + 1:]
    args, depth, cur, quote = [], 0, "", None
    for ch in inner:
        if quote:
            cur += ch
            if ch == quote:
                quote = None
            continue
        if ch in "'\"`":
            quote = ch
        elif ch in "([{":
            depth += 1
        elif ch in ")]}":
            if depth == 0:
                break
            depth -= 1
        elif ch == "," and depth == 0:
            args.append(cur.strip())
            cur = ""
            continue
        cur += ch
    if cur.strip():
        args.append(cur.strip())
    return args


def mw_names(args):
    """Keep middleware that has a NAME (protect, isOwner, security.isAuthorized()).
    Inline functions and option objects are dropped: their bodies would trigger
    the keyword checks by accident (e.g. a header called Permissions-Policy)."""
    out = []
    for a in args:
        a = a.strip()
        # Fastify route options object: { preHandler: [auth, ...], onRequest: fn, schema: {...} }.
        # The names that gate the route live in the preHandler/onRequest/preValidation hooks; pull
        # those out so Fastify auth is seen (an Express route never passes an options object here).
        if a.startswith("{"):
            for hook in re.finditer(
                    r"(?:preHandler|onRequest|preValidation|preParsing)\s*:\s*"
                    r"(\[[^\]]*\]|[A-Za-z_$][\w$.]*(?:\([^()]*\))?)", a):
                val = hook.group(1)
                if val.startswith("["):
                    out.extend(mw_names(split_args("(" + val[1:-1] + ")")))
                else:
                    out.extend(mw_names([val]))
            continue
        m = re.match(r"^(?!function\b|async\b)([A-Za-z_$][\w$.]*)(\([^()]{0,40}\))?", a)
        if m and "=>" not in a.split("(")[0]:
            out.append(m.group(0))
    return out


def match_text(files, result):
    """Read just the matched expression, even for multiple calls on one line."""
    start, end = result["start"], result["end"]
    lines = files.lines(result["path"])[start["line"] - 1:end["line"]]
    if lines:
        lines[-1] = lines[-1][:end.get("col", len(lines[-1]) + 1) - 1]
        lines[0] = lines[0][start.get("col", 1) - 1:]
    return "\n".join(lines)


def build_context(results, files, root):
    handlers, routes = [], []
    for r in results:
        cid = r["check_id"].split(".")[-1]
        path = r["path"]
        if cid in ("idor-context-handler", "koa-context-handler"):
            s, e = r["start"]["line"], r["end"]["line"]
            lines = files.lines(path)
            name = handler_name(lines[s - 1]) if lines else None
            # Factory style:  export function getBasket () { return (req, res) => {...} }
            # The arrow has no name, so look a few lines up for the outer function.
            back = s - 2
            while name is None and back >= max(0, s - 6):
                m = re.search(r"function\s+(\w+)|(?:export\s+)?(?:const|let|var)\s+(\w+)\s*=|"
                              r"(\w+)\s*[:=]\s*(?:async\s*)?\(?\s*\)?\s*=>", lines[back])
                if m:
                    name = m.group(1) or m.group(2) or m.group(3)
                back -= 1
            handlers.append({"path": path, "start": s, "end": e, "name": name})
        elif cid == "idor-context-router-use":
            s = r["start"]["line"]
            args = split_args(match_text(files, r))
            routes.append({"path": path, "start": s, "end": r["end"]["line"], "verb": "FILEUSE",
                           "col": r["start"].get("col", 1),
                           "route": "", "middleware": mw_names(args), "last": "", "text": "", "args": args})
        elif cid == "idor-context-route":
            s, e = r["start"]["line"], r["end"]["line"]
            txt = match_text(files, r)
            args = split_args(txt)
            verb_m = re.search(r"\.(get|post|put|patch|delete|all|use)\s*\(", txt)
            routes.append({"path": path, "start": s, "end": e,
                           "col": r["start"].get("col", 1),
                           "end_col": r["end"].get("col", float("inf")),
                           "verb": verb_m.group(1).upper() if verb_m else "?",
                           "route": args[0].strip("'\"`") if args else "?",
                           "middleware": mw_names(args[1:-1]) if len(args) > 2 else [],
                           "last": args[-1] if args else "",
                           "text": txt, "args": args[1:]})
    return handlers, routes


def parse_route_chains(src):
    """Find route registrations the Semgrep context rule misses, chiefly the
    router.route('/x').get(mw, handler).put(...).delete(...) chaining style where
    the path sits on .route(), not on the verb call. Yields
    (verb, path, [middleware args], handler_name, line) for every verb call that
    has a '/'-path. Calls with no discoverable path (axios.get(url), arr.delete(x))
    are skipped, so only real route registrations become entries."""
    out = []
    for m in re.finditer(r"\.(get|post|put|patch|delete|all)\s*\(", src):
        verb = m.group(1).upper()
        args = split_args(src[m.start():])
        if not args:
            continue
        first = args[0].strip()
        if re.match(r"""^["'`]/""", first):
            path, rest = first.strip("'\"`"), args[1:]
        else:
            # chained style: the path is on the nearest preceding .route('/...')
            before = re.findall(r"\.route\s*\(\s*['\"`](/[^'\"`]*)['\"`]\s*\)", src[:m.start()])
            path, rest = (before[-1] if before else ""), args
        if not path:
            continue
        handler, mws = None, rest
        if rest and re.fullmatch(r"[\w$.]+", rest[-1].strip()):
            handler, mws = rest[-1].strip().split(".")[-1], rest[:-1]
        out.append((verb, path, mws, handler, src.count("\n", 0, m.start()) + 1))
    return out


def local_route_files(routes, files, root):
    """On-disk paths of local router modules reached by a mount (app.use('/x', router)
    or router.use(sub)), resolved even when Semgrep captured no route inside them -
    a file whose routes are all .route().verb() chains produces no captured context,
    so it is otherwise invisible."""
    root = Path(root).resolve()
    suffixes = ("", ".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs",
                "/index.js", "/index.ts", "/index.mjs")
    local = r"""['"](\.\.?/[^'"]+)['"]"""
    bindings = {}
    for path in {r["path"] for r in routes}:
        src = "\n".join(files.lines(path))
        names = bindings[path] = {}
        for spec, module in re.findall(r"(?<![\w$.])([\w$]+|\{[^{}]*\})\s*=\s*\brequire\s*\(\s*" + local + r"\s*\)", src):
            for item in spec.strip("{}").split(","):
                names[item.split(":")[-1].strip()] = module
        for spec, module in re.findall(r"\bimport\s+([\w$]+|\{[^{}]*\})\s+from\s*" + local, src):
            for item in spec.strip("{}").split(","):
                names[re.split(r"\bas\b", item)[-1].strip()] = module
    out = set()
    for u in routes:
        if u["verb"] not in ("USE", "FILEUSE") or not u.get("args"):
            continue
        target = u["last"] or u["args"][-1]
        m = re.fullmatch(r"(?:require|import)\s*\(\s*" + local + r"\s*\)", target)
        module = m.group(1) if m else bindings.get(u["path"], {}).get(target)
        if not module:
            continue
        base = (Path(u["path"]).parent / module).resolve()
        for suffix in suffixes:
            cand = Path(str(base) + suffix)
            if cand.is_file() and (cand == root or root in cand.parents):
                out.add(str(cand))
                break
    return out


def chain_routes(routes, files, root):
    """Synthesize route entries for registrations the Semgrep context rule misses,
    so a controller handler in another file links to the route - and its auth
    middleware - that mounts it. Covers the router.route('/x').verb(...) chaining
    style and routers mounted from a file with no plainly-captured route. Entries
    already captured (same file+verb+path) are left to Semgrep."""
    captured = {(r["path"], r.get("verb"), r.get("route")) for r in routes}
    look = {r["path"] for r in routes} | local_route_files(routes, files, root)
    extra = []
    for path in look:
        for verb, rpath, mws, handler, line in parse_route_chains("\n".join(files.lines(path))):
            if (path, verb, rpath) in captured:
                continue
            args = list(mws) + ([handler] if handler else [])
            extra.append({"path": path, "start": line, "end": line, "col": 1,
                          "end_col": float("inf"), "verb": verb, "route": rpath,
                          "middleware": mw_names(mws), "last": handler or "",
                          "text": "", "args": args})
    return extra


def enclosing_handler(f, handlers):
    best = None
    for h in handlers:
        if h["path"] == f["path"] and h["start"] <= f["line"] <= h["end"]:
            if best is None or (h["end"] - h["start"]) < (best["end"] - best["start"]):
                best = h
    return best


def prefix_middleware(route, routes):
    """Middleware added with app.use('/rest/basket', auth) also guards /rest/basket/:id."""
    mws = []
    for u in routes:
        if u["verb"] != "USE":
            continue
        prefix = u["route"].split(":")[0].rstrip("/*")
        if prefix and route["route"].startswith(prefix):
            mws += u["middleware"] + (mw_names([u["last"]]) if u["last"] and u["last"] != u["route"] else [])
    return list(dict.fromkeys(mws))  # drop duplicates, keep order


def file_middleware(route, routes):
    """router.use(protect) guards every route registered after it in the same file."""
    mws = []
    for u in routes:
        if u["verb"] == "FILEUSE" and u["path"] == route["path"] and u["start"] < route["start"]:
            mws += u["middleware"]
    return mws


def route_for(f, handler, routes):
    r = _route_for(f, handler, [x for x in routes if x["verb"] not in ("USE", "FILEUSE")])
    if r:
        extra = file_middleware(r, routes) + prefix_middleware(r, routes)
        r = dict(r, middleware=list(dict.fromkeys(r["middleware"] + extra)))
    return r


def _route_for(f, handler, routes):
    # inline handler: the route call contains the finding
    inline = [r for r in routes if r["path"] == f["path"] and r["start"] <= f["line"] <= r["end"]
              and (f["line"] != r["start"] or f.get("col", 1) >= r.get("col", 1))
              and (f["line"] != r["end"] or f.get("col", 1) < r.get("end_col", float("inf")))]
    if inline:
        return min(inline, key=lambda r: r["end"] - r["start"])
    # controller handler: a route anywhere that names the handler as its last argument
    if handler and handler.get("name"):
        n = re.compile(rf"\b{re.escape(handler['name'])}\b")
        named = [r for r in routes if n.search(r["last"])]
        if len(named) == 1:
            return named[0]
    return None


def auth_body_fields(text):
    if not re.search(r"\b(?:jwt\.(?:verify|decode)|verifyToken|decodeToken|jwtDecode|decodeJWT)\s*\("
                     r"|\bdecode\s*\(\s*token\b|\b(?:req|request)\.user\b", text, re.I):
        return set()
    return set(re.findall(r"\b(?:req|request)\.body\.(\w+)\s*=(?!=|>)", text))


def request_sources(text, sink):
    """Resolve simple local bindings used in this sink, including destructuring."""
    # Koa uses ctx.* for request input; normalize to the req.* forms handled below.
    _n = lambda t: (t.replace("context.request.body", "req.body").replace("ctx.request.body", "req.body")
                     .replace("context.params", "req.params").replace("ctx.params", "req.params")
                     .replace("context.query", "req.query").replace("ctx.query", "req.query"))
    text, sink = _n(text), _n(sink)
    source = r"\b(?:req|request)\.(body|query|params)\b(?:\.(\w+))?"
    found = set(re.findall(source, sink))
    bindings = {}
    for m in re.finditer(r"\b(?:const|let|var)\s+(\w+|\{[^{}]+\})\s*=\s*" + source, text):
        target, kind, field = m.groups()
        if target.startswith("{"):
            for part in target[1:-1].split(","):
                key, _, alias = part.partition(":")
                bindings[(alias or key).strip()] = (kind, field or key.strip())
        else:
            bindings[target] = (kind, field or "")
    for name, attr in re.findall(r"(?<![\w.])(\w+)(?:\.(\w+))?\b(?!\s*:)", sink):
        if name in bindings:
            kind, field = bindings[name]
            found.add((kind, field or attr))
    return found


def validated_columns(text):
    # Column names taken from a validated / whitelisted object are not injectable
    # (the values beside them are parameterised). Recognise the helper that builds
    # that object, whether assigned plainly or by destructuring.
    verbs = r"(?:normali[sz]e\w*|validate\w*|sanitiz\w*|whitelist\w*|allowed\w*|coerce\w*|\bpick\b|onlyFields|cleanFields|parseFields)"
    clean = r"(?:\w+\.)*" + verbs + r"\s*\("
    if re.search(r"Object\.keys\(\s*" + clean, text, re.I):
        return True
    validated = set()
    for m in re.finditer(r"\b(?:const|let|var)\s+(\{[^{}]+\}|\w+)\s*=\s*(?:await\s+)?" + clean, text, re.I):
        tgt = m.group(1)
        validated.update(re.findall(r"\w+", tgt) if tgt.startswith("{") else [tgt])
    return any(re.search(rf"Object\.keys\(\s*{re.escape(n)}\s*\)", text) for n in validated)


def checked_path(text, sink):
    value = r"([\w.]+)"
    checks = (r"(?:/\^(?:\\.|[^/\n])*\$/[iu]*\.test|[\w.]+\.(?:has|includes)|path\.basename)"
              r"\(\s*" + value + r"\s*[,)]")
    checked = set(re.findall(checks, text))
    for name, key in re.findall(r"\b(\w+)\s*=\s*[\w.]+\.get\(\s*" + value + r"\s*\)", text):
        if re.search(rf"if\s*\(\s*!\s*{name}\s*\)\s*\{{?[^;]{{0,100}}\b404\b", text):
            checked.update((name, key))
    checked.update(re.findall(r"if\s*\(\s*!\s*[\w.]+\.get\(\s*" + value +
                              r"\s*\)\s*\)\s*\{?[^;]{0,100}\b404\b", text))
    for name, expr in re.findall(r"\b(?:const|let|var)\s+(\w+)\s*=\s*([^;\n]+)", text):
        if any(re.search(rf"(?<![\w.]){re.escape(v)}\b", expr) for v in checked):
            checked.add(name)
    return any(re.search(rf"(?<![\w.]){re.escape(v)}\b", sink) for v in checked)


def package_of(path, root):
    """The workspace package a file belongs to: nearest ancestor dir with a package.json, relative to root (\"(root)\" if none)."""
    root = Path(root).resolve()
    p = Path(path).resolve().parent
    while True:
        if (p / "package.json").is_file():
            rel = os.path.relpath(p, root).replace("\\", "/")
            return "(root)" if rel == "." else rel
        if p == root or root not in p.parents:
            break
        p = p.parent
    return "(root)"


def express5(path, files):
    """Stop at the nearest package, even when it does not declare Express."""
    for directory in Path(path).resolve().parents:
        if directory != files.root and files.root not in directory.parents:
            break
        package = directory / "package.json"
        if package not in files.express_versions:
            version = None
            if package.is_file():
                try:
                    data = json.loads("\n".join(files.lines(package)))
                    version = next((data[k]["express"] for k in
                                    ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies")
                                    if isinstance(data.get(k), dict) and "express" in data[k]), "")
                except (ValueError, AttributeError):
                    version = ""
                version = bool(re.match(r"^\s*(?:[~^=]|>=)?\s*5(?:\.|\s|$)", str(version)))
            files.express_versions[package] = version
        if files.express_versions[package] is not None:
            return files.express_versions[package]
    return False


def score(f, handler, route, files, trusted_fields=()):
    """Return (confidence, reasons). Each reason teaches why the score moved."""
    reasons = []
    conf = max(RULE_BASE.get(rid, 40) for rid in f["rules"])
    if "idor-owner-id-from-client" in f["rules"]:
        reasons.append(("+", "the owner/user id comes from the client (params/query/body), not from the session"))
    else:
        reasons.append(("+", "a value from the request reaches a database call"))
    if len(f["rules"]) > 1:
        conf += 5

    code = f["code"]
    htext = files.text(f["path"], handler["start"], handler["end"]) if handler else code

    if trusted_fields:
        sink = f.get("sink", code)
        if re.search(r"\.(?:findById\w*|findOne\w*|updateOne|deleteOne)\(", sink):
            sink = next(iter(split_args(sink)), sink)
        sources = request_sources(htext, sink)
        if len(sources) == 1:
            kind, field = sources.pop()
            if kind == "body" and field in trusted_fields:
                conf -= 40
                reasons.append(("-", f"auth middleware sets req.body.{field} from the token"))

    if WRITE_METHOD.search(code):
        conf += 15
        reasons.append(("+", "the call CHANGES or DELETES data (worse impact than a read)"))
    elif route and route["verb"] in ("PUT", "PATCH", "DELETE"):
        conf += 10
        reasons.append(("+", f"route method is {route['verb']} (changes data)"))

    if re.search(r"\b(req|request)\.params\b", code) or (route and ":" in route["route"]):
        conf += 5
        reasons.append(("+", "the id is in the URL path (easy to change, e.g. /orders/42 -> /orders/43)"))

    if re.search(r"[(,]\s*(req|request)\.(query|body)\s*[,)]", code):
        conf += 15
        reasons.append(("+", "the client controls the WHOLE filter object (e.g. ?owner=anyone)"))

    if SENSITIVE.search(code):
        conf += 10
        reasons.append(("+", "the record looks sensitive (user, order, invoice, message...)"))

    mws = route["middleware"] if route else []
    # judge middleware by NAME only (security.isAuthorized), not by its options
    mw_text = " ".join(m.split("(")[0] for m in mws)
    has_authn = bool(AUTHN_MW.search(mw_text))
    has_authz = bool(AUTHZ_MW.search(mw_text))
    uses_identity = bool(IDENTITY.search(htext))
    compares_identity = bool(OWNERSHIP_COMPARE.search(htext))
    # Raw-SQL ownership scoping: WHERE owner_id = $n / family_owner_id = $n, with a session
    # identity in the handler, confines the query to the caller's own rows (not an ORM .where()).
    if not compares_identity and uses_identity and re.search(
            r"(?i)\b(?:owner|account|tenant|org|family|created_by|member)\w*_?(?:id|by)\s*=\s*[$:@]\w", htext):
        compares_identity = True
    # ORM / query-builder ownership scoping: a where/filter object that pins the row to the
    # caller ({ userId: req.user.id }, { user: req.user._id }, findOne({ _id, owner: req.userId }))
    # is an ownership check even without an == comparison. The value must BE the logged-in identity.
    if not compares_identity and re.search(
            r"(?i)\b(?:user|owner|account|creator|author|member|tenant|org|created_?by|owned_?by)(?:_?id)?"
            r"\s*:\s*(?:await\s+)?(?:" + IDENTITY.pattern + r")", htext):
        compares_identity = True
    # Identity captured in a local variable (const userId = req.user._id; const { _id } = req.user)
    # and then compared is still an ownership check: fetch-then-compare, e.g.
    #   const uid = req.user._id; const t = await Task.findById(id);
    #   if (t.userId.toString() !== uid.toString()) return 403
    if not compares_identity:
        aliases = set(re.findall(
            r"\b(?:const|let|var)\s+([A-Za-z_]\w*)\s*=\s*(?:await\s+)?(?:" + IDENTITY.pattern + r")", htext))
        for mm in re.finditer(
                r"\b(?:const|let|var)\s*\{([^}]*)\}\s*=\s*(?:await\s+)?(?:" + IDENTITY.pattern + r")", htext):
            for part in mm.group(1).split(","):
                nm = part.split(":")[-1].strip()
                if re.fullmatch(r"[A-Za-z_]\w*", nm or ""):
                    aliases.add(nm)
        for a in aliases:
            if len(a) < 2:
                continue
            ae = re.escape(a)
            if re.search(
                    rf"[!=]==?\s*[^;\n]{{0,40}}\b{ae}\b"
                    rf"|\b{ae}\b(?:\?\.|[\w.\[\]'\"()])*\s*(?:[!=]==?|\.equals\()"
                    rf"|\.equals\(\s*{ae}\b", htext):
                compares_identity = True
                break
    # Ownership / access enforced by a named helper call given the identity (not route middleware):
    # assertWriter(id, req.user.id), findOwnedAgent(agentId, userId), requireCustomer(req, res).
    if not compares_identity and AUTHZ_HELPER_CALL.search(htext):
        compares_identity = True
    # Membership check: the caller must be in a collection on the record, e.g.
    # conversation.participants.includes(req.user._id), board.members.has(req.user.id).
    if not compares_identity and re.search(
            r"\.(?:includes|has|indexOf|contains)\s*\(\s*(?:await\s+)?(?:" + IDENTITY.pattern + r")", htext):
        compares_identity = True
    # Tenant/row-scope wrapper (RLS): the handler runs inside scopedRead/scopedWrite(req, ...)
    # or requireScope(req), so every query is confined to the caller's rows at the DB layer.
    if not compares_identity and SCOPE_WRAPPER.search(htext):
        compares_identity = True
    # Tenancy scoping: the row is pinned to the caller's license/branch/workspace, directly
    # ({ license: req.user.license }) or via a *Filter(req.user) helper (branchFilter(req.user)).
    if not compares_identity and (
            re.search(r"(?i)\b(?:license|branch|workspace|company|store|shop|site|tenant|org)(?:_?id)?"
                      r"\s*:\s*(?:await\s+)?(?:" + IDENTITY.pattern + r")", htext)
            or re.search(r"(?i)\b(?:branch|license|tenant|workspace|org|account|scope)\w*[Ff]ilter"
                         r"\s*\(\s*(?:" + IDENTITY.pattern + r")", htext)):
        compares_identity = True

    if has_authz:
        conf -= 45
        reasons.append(("-", f"route has middleware that may check ownership/role: {mw_text[:80]}"))
    if compares_identity:
        conf -= 35
        reasons.append(("-", "the handler compares something with the logged-in user (likely an ownership check, verify it)"))
    elif ROLE_CHECK.search(htext) and uses_identity:
        conf -= 10
        reasons.append(("-", "the handler checks a role/permission (may be admin-only)"))

    if not compares_identity and not has_authz:
        if has_authn or uses_identity:
            conf += 15
            reasons.append(("+", "user must log in, but no ownership check was found: the classic IDOR shape"))
        elif route:
            conf -= 10
            reasons.append(("?", "no login check seen on this route: either a public resource or missing auth entirely"))
        else:
            reasons.append(("?", "route not found (handler may be registered elsewhere): check its middleware by hand"))

    # api.users.update(req, {...}): the whole request (with req.user inside) is handed on,
    # so the called function may do the ownership check itself. Follow it before trusting it.
    if re.search(r"[(,]\s*(req|request)\s*[,)]", code):
        conf -= 20
        reasons.append(("-", "the whole request object is passed on, so the called function may check ownership: open it and follow"))

    if TEST_PATH.search(f["path"]):
        conf -= 30
        reasons.append(("-", "file looks like test/demo/script code"))

    return max(1, min(99, conf)), reasons


def score_generic(f, handler, route, files):
    """Score for every class except IDOR. Base comes from the rule's metadata."""
    cls, title = f["class"], f["title"]
    conf = max(f["bases"]) if f["bases"] else 45
    reasons = [("+", f"a value from the request reaches a dangerous call ({title})")]
    if len(f["rules"]) > 1:
        conf += 5
    code = f["code"]
    htext = files.text(f["path"], handler["start"], handler["end"]) if handler else code

    if re.search(r"\b(req|request)\.(query|body|params)\b", code):
        conf += 5
        reasons.append(("+", "the request value is used right on this line (short path, easy to confirm)"))
    if re.search(r"\b(req|request)\.(headers|cookies)\b", code):
        conf -= 5
        reasons.append(("?", "the value comes from a header or cookie: check whether an attacker can set it"))

    san = CLASS_SANITIZER.get(cls)
    sink = f.get("sink", code)
    if cls == "sqli" and validated_columns(htext):
        conf -= 35
        reasons.append(("-", "column names come from a validated/whitelisted object and values are parameterised: confirm the whitelist"))
    if cls == "sqli" and (
            re.search(r"(?i)order\s+by[^;]{0,60}\$\{?\s*(?:\w*sort\w*|\w*order\w*|\w*column\w*|field|direction)\b", sink)
            or re.search(r"(?i)\b(?:toPaginationOptions|paginationOptions|buildSort|parseSort|sanitizeSort|getSortField|_?build\w*(?:where|filter|sort|query)\w*|parse\w*[Ff]ilters?|whereClause|filterConditions|filterSql)\b", htext)
            or re.search(r"(?i)\b\w*(?:valid|allow|whitelist|permitted|enum|types?|kinds?|accepted|supported)\w*\s*\.\s*(?:includes|has|indexOf)\s*\(", htext)):
        conf -= 25
        reasons.append(("-", "the interpolated part is a column/sort position, usually validated against an allow-list: confirm that list before trusting it"))
    if cls == "sqli" and re.search(
            r"(?:(?<![.\w])(?:SQL|sql)|\$queryRaw(?!Unsafe)|Prisma\.sql)\s*`", htext):
        conf -= 30
        reasons.append(("-", "the query uses a tagged template (SQL`...` / $queryRaw`...`), which parameterises interpolated values: confirm the tag library really binds them"))
    if cls == "nosqli" and {k for k, _ in request_sources(htext, sink)} == {"query"} and express5(f["path"], files):
        conf -= 20
        reasons.append(("-", "Express 5 parses query strings as plain strings, so ?x[$ne]= does not make an object (JSON bodies still can)"))
    if (san and san.search(htext)) or (cls == "path-traversal" and checked_path(htext, sink)):
        conf -= 25
        reasons.append(("-", "the handler seems to check or clean the value: read that check, it may be weak or bypassable"))

    mws = route["middleware"] if route else []
    mw_text = " ".join(m.split("(")[0] for m in mws)
    has_authn = bool(AUTHN_MW.search(mw_text)) or bool(IDENTITY.search(htext))
    if ADMIN_ONLY.search(mw_text + " " + (route["route"] if route else "") + " " + htext):
        conf -= 15
        reasons.append(("-", "looks admin-only: lower impact, the attacker needs an admin account"))
    if route and not has_authn:
        conf += 10
        reasons.append(("+", "no login check seen on this route: anyone on the internet may reach it"))
    elif route:
        reasons.append(("?", "a logged-in user can reach it: still a bug, but needs an account"))
    else:
        reasons.append(("?", "route not found (handler may be registered elsewhere): check how it is reached"))

    if TEST_PATH.search(f["path"]):
        conf -= 30
        reasons.append(("-", "file looks like test/demo/script code"))
    return max(1, min(99, conf)), reasons


KOA_IMPORT = re.compile(r"""\b(?:require\s*\(\s*|from\s*|import\s*)['"](?:koa|koa-router|@koa/router)['"]|\bnew\s+Koa\s*\(""", re.I)


def server_file(filename, source, mounted):
    if AUTH_SKIP.search(filename):
        return False
    if EXPRESS_IMPORT.search(source) or FASTIFY_IMPORT.search(source) or KOA_IMPORT.search(source):
        return True
    return not CLIENT_PATH.search(filename) and (mounted or bool(re.search(r"\b(?:Router|express)\s*\(", source)))


def auth_middleware(args):
    """Flatten middleware arrays without feeding inline bodies to name matching."""
    names = []
    for arg in args:
        if arg.startswith("[") and arg.endswith("]"):
            names.extend(auth_middleware(split_args("(" + arg[1:-1] + ")")))
        elif re.match(r"(?:async\s+)?(?:function\b|\([^)]*\)\s*=>|\w+\s*=>)", arg):
            if (IDENTITY.search(arg) or AUTHN_CALL.search(arg) or
                    re.search(r"\b(?:401|403|token|session|user|authorization)\b", arg, re.I)):
                names.append("inlineAuth")
        else:
            names.extend(mw_names([arg]))
    return names


def mounted_files(routes, sources):
    """Index local router mounts by module path, including extensionless imports."""
    modules = {Path(path).resolve(): path for path in sources}
    suffixes = ("", ".js", ".ts", ".mjs", ".cjs", "/index.js", "/index.ts")
    mounts = {}
    local = r"""['"](\.\.?/[^'"]+)['"]"""
    require = r"\brequire\s*\(\s*" + local + r"\s*\)"
    binding = r"(?<![\w$.])([\w$]+|\{[^{}]*\})"
    bindings = {}
    for path, source in sources.items():
        names = bindings[path] = {}
        for pattern, separator in ((binding + r"\s*=\s*" + require, ":"),
                                   (r"\bimport\s+" + binding + r"\s+from\s*" + local, r"\bas\b")):
            for spec, module in re.findall(pattern, source):
                for item in spec.strip("{}").split(","):
                    names[re.split(separator, item)[-1].strip()] = module
    for u in routes:
        if u["verb"] not in ("USE", "FILEUSE") or not u["args"]:
            continue
        target = u["last"] or u["args"][-1]
        match = re.fullmatch(r"(?:require|import)\s*\(\s*" + local + r"\s*\)", target)
        module = match.group(1) if match else bindings[u["path"]].get(target)
        if not module:
            continue
        base = (Path(u["path"]).parent / module).resolve()
        for suffix in suffixes:
            child = modules.get(Path(str(base) + suffix))
            if child is not None:
                mounts.setdefault(child, []).append(u)
                break
    return mounts


def auth_context(route, uses):
    """Apply only earlier registrations in this file, matching whole path segments."""
    names = list(route["middleware"])
    for u in uses:
        if u["path"] != route["path"] or (u["start"], u.get("col", 1)) >= (route["start"], route.get("col", 1)):
            continue
        prefix = u["route"].split(":")[0].rstrip("/*")
        if not prefix or route["route"] == prefix or route["route"].startswith(prefix + "/"):
            names.extend(u["middleware"])
    return list(dict.fromkeys(names))


def guarded_mounts(route, entries, uses, mounts=None, seen=()):
    """Every mount must guard the full path, including the router-relative part."""
    if len(seen) >= 5 or route.get("path") in seen:
        return False
    for u in entries:
        path = u["route"].rstrip("/") + "/" + route["route"].lstrip("/")
        mount = dict(u, route=path, middleware=auth_middleware(u["args"][:-1]))
        if not any(AUTH_LIKE.search(m.split("(")[0]) for m in auth_context(mount, uses)):
            if not mounts or not guarded_mounts(mount, mounts.get(u["path"], []), uses,
                                                 mounts, seen + (route.get("path"),)):
                return False
    return bool(entries)


def score_missing_auth(verb, path, middleware, handler, filename):
    """Return a score and reasons, or None for public or apparently protected routes."""
    if (verb not in ("POST", "PUT", "PATCH", "DELETE", "ALL")
            or PUBLIC_ROUTE.search(re.sub(r":[\w-]+", "", path))
            or PUBLIC_FILE.search(filename)):
        return None
    mw_text = " ".join(m.split("(")[0] for m in middleware)
    if (AUTH_LIKE.search(mw_text) or IDENTITY.search(handler) or AUTHN_CALL.search(handler)
            or AUTH_GUARD_CALL.search(handler) or SCOPE_WRAPPER.search(handler)):
        return None

    conf = 45
    reasons = [("+", "no login check seen on a route that can change data")]
    if verb in ("DELETE", "PUT", "PATCH"):
        conf += 10
        reasons.append(("+", f"{verb} can change or remove existing data"))
    if CREDENTIAL_PARAM.search(path):
        conf -= 25
        reasons.append(("-", "the URL itself carries a key or token: check how it is validated"))
    if SENSITIVE.search(path + " " + handler):
        conf += 10
        reasons.append(("+", "the route or handler mentions sensitive data"))
    if TEST_PATH.search(filename):
        conf -= 30
        reasons.append(("-", "file looks like test/demo/script code"))
    if ADMIN_ONLY.search(" ".join((mw_text, path, handler))):
        conf -= 15
        reasons.append(("-", "looks admin-only, check whether access is restricted elsewhere"))
    return max(1, min(99, conf)), reasons


def level(c):
    return "HIGH" if c >= 70 else "MEDIUM" if c >= 45 else "LOW"


def analyse(repo, root, results, files):
    handlers, routes = build_context(results, files, root)
    # Link controllers to route files the context rule misses (chained .route().verb()).
    routes += chain_routes(routes, files, root)
    trusted_fields = set()
    for h in handlers:
        trusted_fields.update(auth_body_fields(files.text(h["path"], h["start"], h["end"])))
    merged = {}
    for r in results:
        cid = r["check_id"].split(".")[-1]
        meta = r["extra"].get("metadata", {}) or {}
        cls = meta.get("bug-class")
        if not cls:  # helper rules in context.yaml have no bug-class
            continue
        key = (r["path"], r["start"]["line"], cls)
        f = merged.setdefault(key, {"path": r["path"], "line": r["start"]["line"],
                                    "end_line": r["end"]["line"], "col": r["start"].get("col", 1), "rules": [], "bases": [],
                                    "class": cls, "title": meta.get("title", cls),
                                    "message": r["extra"].get("message", "")})
        # Keep the focused expression separate from the full report lines.
        expression = match_text(files, r)
        if f["class"] == "idor":
            # The owner-key rule can also match just a property of this call.
            f["sink"] = max(f.get("sink", ""), expression, key=len)
        else:
            f["sink"] = f.get("sink", "") + expression + "\n"
        if cid not in f["rules"]:
            f["rules"].append(cid)
            f["bases"].append(int(meta.get("base-confidence", RULE_BASE.get(cid, 45))))
    scored = []
    for f in merged.values():
        f["code"] = files.text(f["path"], f["line"], f["end_line"])
        h = enclosing_handler(f, handlers)
        rt = route_for(f, h, routes)
        if f["class"] == "idor":
            conf, reasons = score(f, h, rt, files, trusted_fields)
        else:
            conf, reasons = score_generic(f, h, rt, files)
        scored.append((f, h, rt, conf, reasons))

    sources = {path: "\n".join(files.lines(path)) for path in {r["path"] for r in routes}}
    mounts = mounted_files(routes, sources)
    servers = {p for p, src in sources.items()
               if server_file(os.path.relpath(p, root).replace("\\", "/"), src, p in mounts)}
    # A mounted router's own name (e.g. sessionRouter) isn't a guard.
    mount_ids = {id(u) for entries in mounts.values() for u in entries}
    uses = [dict(u, middleware=auth_middleware(u["args"][:-1] if id(u) in mount_ids else u["args"])) for u in routes
            if u["verb"] in ("USE", "FILEUSE") and u["path"] in servers]

    for rt in routes:
        if rt["verb"] in ("GET", "USE", "FILEUSE"):
            continue
        if rt["path"] not in servers or guarded_mounts(rt, mounts.get(rt["path"], []), uses, mounts):
            continue
        filename = os.path.relpath(rt["path"], root).replace("\\", "/")
        rt = dict(rt, middleware=auth_middleware(rt["args"][:-1]))
        rt["middleware"] = auth_context(rt, uses)

        # The last argument contains the inline body or names a controller.
        body = rt["last"]
        h = None
        if re.fullmatch(r"[\w$.]+", body):
            name = body.split(".")[-1]
            matches = [item for item in handlers if item["name"] == name]
            local = [item for item in matches if item["path"] == rt["path"]]
            if len(local or matches) == 1:
                h = (local or matches)[0]
                body += "\n" + files.text(h["path"], h["start"], h["end"])
        result = score_missing_auth(rt["verb"], rt["route"], rt["middleware"], body, filename)
        if result:
            f = {"path": rt["path"], "line": rt["start"], "end_line": rt["end"],
                 "class": "missing-auth", "title": "Data-changing route without authentication",
                 "rules": ["missing-auth-route"], "code": rt["text"]}
            scored.append((f, h, rt, *result))

    boosts = {"missing-auth": 20, "idor": 10}
    paired = {}
    for f, _, rt, _, _ in scored:
        if rt and f["class"] in boosts:
            paired.setdefault((rt["path"], rt["start"], rt["col"]), set()).add(f["class"])

    out = []
    for f, h, rt, conf, reasons in scored:
        if rt and f["class"] in boosts and paired[rt["path"], rt["start"], rt["col"]] == boosts.keys():
            conf = min(99, conf + boosts[f["class"]])
            reasons.append(("+", "no login check AND the record is picked by an id from the request: anyone can act on any user's data"))
        lines = files.lines(f["path"])
        ctx_start = max(1, f["line"] - 3)
        ctx_end = min(len(lines), f["end_line"] + 3)
        out.append({
            "repo": repo,
            "class": f["class"],
            "title": f["title"],
            "file": os.path.relpath(f["path"], root),
            "package": package_of(f["path"], root),
            "line": f["line"],
            "rules": f["rules"],
            "confidence": conf,
            "level": level(conf),
            "route": f"{rt['verb']} {rt['route']}" if rt else None,
            "middleware": rt["middleware"] if rt else None,
            "handler": h["name"] if h else None,
            "reasons": [f"{s} {t}" for s, t in reasons],
            "code": f["code"].strip(),
            "snippet": "\n".join(f"{n:>5} {'>' if f['line'] <= n <= f['end_line'] else ' '} {lines[n-1]}"
                                 for n in range(ctx_start, ctx_end + 1)),
        })
    return out


# --- step 4: reports ------------------------------------------------------------

def dedupe(findings):
    best = {}
    rules = {}
    for f in findings:
        key = (f["repo"], f["file"], f["line"], f["class"])
        if key not in best or f["confidence"] > best[key]["confidence"]:
            best[key] = f
        rules.setdefault(key, {}).update(dict.fromkeys(f["rules"]))
    return [dict(f, rules=list(rules[key])) for key, f in best.items()]


def write_reports(findings, summary, outdir, min_conf):
    outdir.mkdir(parents=True, exist_ok=True)
    findings.sort(key=lambda x: (-x["confidence"], x["repo"], x["file"], x["line"]))
    (outdir / "report.json").write_text(json.dumps({"summary": summary, "findings": findings}, indent=2), encoding="utf-8")

    shown = [f for f in findings if f["confidence"] >= min_conf]
    md = ["# Grimscan report", "",
          f"Generated {time.strftime('%Y-%m-%d %H:%M')}. "
          "Scores are a reading order, not a verdict: confirm every lead by hand in your own lab.", "",
          "| Repo | Files scanned | Findings | High | Medium | Low |", "|---|---|---|---|---|---|"]
    for s in summary:
        md.append(f"| {s['repo']} | {s['files_scanned']} | {s['findings']} | {s['high']} | {s['medium']} | {s['low']} |")
    by_class = {}
    for f in findings:
        c = by_class.setdefault(f["class"], {"title": f["title"], "n": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0})
        c["n"] += 1
        c[f["level"]] += 1
    md += ["", "### By bug class", "", "| Class | Findings | High | Medium | Low |", "|---|---|---|---|---|"]
    for cls, c in sorted(by_class.items(), key=lambda kv: -kv[1]["n"]):
        md.append(f"| {cls} ({c['title']}) | {c['n']} | {c['HIGH']} | {c['MEDIUM']} | {c['LOW']} |")
    by_route = {}
    for f in findings:
        by_route.setdefault(f["route"] or "(no route)", []).append(f)
    md += ["", "### By route", "", "| Route | Findings | Top score | Classes |", "|---|---|---|---|"]
    # Findings are already sorted strongest first within each route.
    for route, group in sorted(by_route.items(), key=lambda kv: (-kv[1][0]["confidence"], -len(kv[1]))):
        classes = ", ".join(sorted({f["class"] for f in group}))
        route = route.replace("|", r"\|")
        md.append(f"| {route} | {len(group)} | {group[0]['confidence']} | {classes} |")
    by_package = {}
    for f in findings:
        by_package.setdefault(f.get("package", "(root)"), []).append(f)
    if len(by_package) > 1:
        md += ["", "### By package", "", "| Package | Findings | Top score | Classes |", "|---|---|---|---|"]
        for pkg, group in sorted(by_package.items(), key=lambda kv: (-kv[1][0]["confidence"], -len(kv[1]))):
            classes = ", ".join(sorted({f["class"] for f in group}))
            md.append(f"| {pkg.replace(chr(124), chr(92)+chr(124))} | {len(group)} | {group[0]['confidence']} | {classes} |")
    md += ["", f"## Leads (confidence >= {min_conf}), strongest first", ""]
    if not shown:
        md.append("_No leads above the threshold._")
    for i, f in enumerate(shown, 1):
        md += [f"### {i}. [{f['level']} {f['confidence']}] {f['class']} | {f['repo']} : {f['file']}:{f['line']}", "",
               f"- **Bug class:** {f['title']}",
               f"- **Rule:** {', '.join(RULE_SHORT.get(r, r) for r in f['rules'])}",
               f"- **Route:** {f['route'] or 'not found'}" + (f" (middleware: {', '.join(f['middleware'])})" if f['middleware'] else ""),
               f"- **Handler:** {f['handler'] or 'anonymous'}",
               "- **Why this score:**"]
        md += [f"  - {r}" for r in f["reasons"]]
        md += ["", "````js", f["snippet"], "````", "",
               f"**Check by hand (in your own lab):** {CHECK_BY_HAND.get(f['class'], 'reproduce it locally before you report anything.')}", ""]
    (outdir / "report.md").write_text("\n".join(md), encoding="utf-8")

    driver = {
        "name": "Grimscan",
        "version": VERSION,
        "informationUri": "https://github.com/atguabdul/grimscan",
        "rules": [
            {"id": cls, "name": cls, "shortDescription": {"text": c["title"]}}
            for cls, c in by_class.items()
        ],
    }
    levels = {"HIGH": "error", "MEDIUM": "warning", "LOW": "note"}
    results = []
    for f in findings:
        results.append({
            "ruleId": f["class"],
            "level": levels[f["level"]],
            "message": {"text": f"{f['title']} (confidence {f['confidence']}). " + "; ".join(f["reasons"])},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": f["file"].replace("\\", "/")},
                "region": {"startLine": max(1, f["line"] or 1)},
            }}],
            "properties": {key: f[key] for key in ("confidence", "repo", "route", "class", "package")},
        })
    sarif = {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [{"tool": {"driver": driver}, "results": results}],
    }
    (outdir / "report.sarif").write_text(json.dumps(sarif, indent=2), encoding="utf-8")


def load_ignores(root):
    ignores = {"globs": [], "classes": set()}
    try:
        lines = (root / ".grimscanignore").read_text(encoding="utf-8").splitlines()
    except FileNotFoundError:
        return ignores
    for line in lines:
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith(("class:", "rule:")):
            ignores["classes"].add(line.split(":", 1)[1].strip().lower())
        else:
            ignores["globs"].append(line)
    return ignores


def finding_ignored(file, cls, rules, ignores):
    classes = ignores["classes"]
    if cls.lower() in classes or any(rule.lower() in classes for rule in rules):
        return True
    path = file.replace("\\", "/")
    basename = path.rsplit("/", 1)[-1]
    return any(fnmatch.fnmatch(path, glob) or fnmatch.fnmatch(basename, glob)
               for glob in ignores["globs"])


def main():
    ap = argparse.ArgumentParser(prog="grimscan",
                                 description="Find and rank possible security bugs (IDOR, SQLi, NoSQLi, command and "
                                             "code injection, path traversal, SSRF, open redirect, missing authentication, mass assignment, "
                                             "prototype pollution, JWT) in Node.js / Express apps.")
    ap.add_argument("repos_args", nargs="*", metavar="REPO", help="GitHub URL or owner/repo")
    ap.add_argument("--repos", help="text file with one GitHub repo per line (# for comments)")
    ap.add_argument("--local", action="append", default=[], help="scan a local folder instead (repeatable)")
    ap.add_argument("--diff", metavar="BASE_REF", default=None, help="scan only files changed vs this git ref (e.g. origin/main); context from the whole repo is still used for scoring")
    ap.add_argument("--workdir", default=str(HERE / ".work"), help="where clones go (default: ./.work)")
    ap.add_argument("--out", default=str(HERE / "out"), help="report folder (default: ./out)")
    ap.add_argument("--min-confidence", type=int, default=0, help="hide leads below this score in report.md")
    ap.add_argument("--clone-timeout", type=int, default=600, help="seconds per clone (default 600)")
    ap.add_argument("--scan-timeout", type=int, default=1800, help="seconds per repo scan (default 1800)")
    ap.add_argument("--clean", action="store_true", help="delete the clones made in this run when done")
    ap.add_argument("--version", action="version", version=f"Grimscan {VERSION}")
    a = ap.parse_args()

    for tool, hint in (("semgrep", "python3 -m pip install semgrep"), ("git", "install git")):
        if not shutil.which(tool):
            sys.exit(f"{tool} not found. Fix: {hint}")

    specs = list(a.repos_args)
    if a.repos:
        specs += [l.strip() for l in Path(a.repos).read_text(encoding="utf-8").splitlines()
                  if l.strip() and not l.strip().startswith("#")]
    if not specs and not a.local:
        ap.error("give at least one GitHub repo, --repos FILE or --local DIR")

    workdir = Path(a.workdir).resolve()
    targets, created = [], []
    if specs:
        workdir.mkdir(parents=True, exist_ok=True)
    for spec in dict.fromkeys(specs):  # skip duplicates
        try:
            name, path, new = clone(spec, workdir, a.clone_timeout)
            targets.append((name, path))
            if new:
                created.append(path)
        except Exception as e:  # keep going with the other repos
            log(f"skip {spec}: {e}")
    for d in a.local:
        p = Path(d).resolve()
        if not p.is_dir():
            log(f"skip {d}: not a folder")
            continue
        targets.append((p.name, p))

    all_findings, summary = [], []
    try:
        for name, root in targets:
            log(f"scanning {name}")
            try:
                if a.diff is not None:
                    sel = changed_files(root, a.diff)
                    if sel is None:
                        log(f"warning: diff against {a.diff} failed for {name}, running a full scan")
                    elif not sel:
                        log(f"no changed code files found for {name}")
                        summary.append({"repo": name, "files_scanned": 0, "findings": 0,
                                        "high": 0, "medium": 0, "low": 0, "parse_errors": 0, "by_class": {}})
                        continue
                    results, errors, n_scanned = run_semgrep(root, a.scan_timeout, paths=sel)
                else:
                    results, errors, n_scanned = run_semgrep(root, a.scan_timeout)
            except Exception as e:
                log(f"semgrep error on {name}: {e}")
                summary.append({"repo": name, "error": str(e)[:200], "files_scanned": 0, "findings": 0,
                                "high": 0, "medium": 0, "low": 0, "parse_errors": 0})
                continue
            found = analyse(name, root, results, FileCache(root))
            ig = load_ignores(root)
            found = [f for f in found if not finding_ignored(f["file"], f["class"], f["rules"], ig)]
            found = dedupe(found)
            all_findings += found
            summary.append({"repo": name, "files_scanned": n_scanned, "findings": len(found),
                            "high": sum(f["level"] == "HIGH" for f in found),
                            "medium": sum(f["level"] == "MEDIUM" for f in found),
                            "low": sum(f["level"] == "LOW" for f in found),
                            "parse_errors": len(errors),
                            "by_class": {c: sum(f["class"] == c for f in found) for c in sorted({f["class"] for f in found})}})
            log(f"{name}: {len(found)} findings ({n_scanned} files scanned, {len(errors)} parse errors)")

        out = Path(a.out)
        write_reports(all_findings, summary, out, a.min_confidence)
        log(f"report written to {out / 'report.md'} and {out / 'report.json'}")
    finally:
        if a.clean:  # only what THIS run cloned, never the whole --workdir
            for p in created:
                shutil.rmtree(p, ignore_errors=True)
    if any("error" in s for s in summary) and not all_findings:
        return 2
    return 0 if summary else 2


if __name__ == "__main__":
    sys.exit(main())
