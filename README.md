# grimscan

Sniffs out **possible security bugs** in Node.js / Express code and ranks
them, so you read the strongest leads first.

| Class | What it looks for |
|---|---|
| `idor` | an id or owner id from the request reaches a DB query that is not scoped to the logged-in user |
| `sqli` | request data concatenated into raw SQL (`query`, `raw`, `whereRaw`, `$queryRawUnsafe`...) |
| `nosqli` | request data (that can be an object like `{"$ne": null}`) used inside a MongoDB filter |
| `cmdi` | request data in a shell command (`exec`, `execSync`, `spawn` with `shell: true`) |
| `code-injection` | request data in `eval`, `new Function`, `vm`, or a template engine's compile/render |
| `path-traversal` | request data in a file path (`fs.*`, `sendFile`, `download`) |
| `ssrf` | request data controls the URL the server fetches (`fetch`, `axios`, `got`...) |
| `open-redirect` | request data controls a redirect target |
| `mass-assignment` | the whole request body is written into a model |
| `prototype-pollution` | request data reaches a deep merge, set-by-path or nested computed key |
| `missing-auth` | a POST/PUT/PATCH/DELETE route with no login middleware (found by `scan.py` from route context, not a Semgrep rule) |
| `jwt` | token decoded without verify, no algorithm allowlist, `none` algorithm, hard-coded secret |

It does not find vulnerabilities by itself. It turns "read 900 files" into
"read these 20 handlers first", and explains *why* each one looks suspicious.

```
GitHub repos ──clone──> Semgrep rules ──> ranker (scan.py) ──> report.md / report.json
```

## Frameworks

grimscan supports Express and Fastify through shared request fields such as
`request.params`, `request.body`, `request.query`, and `request.user`.
Koa request sources include `ctx.params`, `ctx.query`, and `ctx.request.body`
with either `ctx` or `context` as the handler parameter.
The missing-auth check currently skips standalone Fastify apps.

NestJS controllers can supply request inputs via `@Param`, `@Body`, `@Query`,
and `@Headers`. The injection, path traversal, SSRF, open redirect, and
ID-from-request IDOR rules recognize these inputs. The missing-auth check
does not yet model NestJS guards.

## Example: what is IDOR (30 seconds)

```js
router.get('/orders/:id', protect, async (req, res) => {
  const order = await Order.findById(req.params.id);   // <- no "is this MY order?" check
  res.json(order);
});
```

`protect` checks that you are logged in. Nothing checks that order `:id` is
yours. Log in as user A, request user B's order id, and you get B's order.
The fix is to scope the query to the user
(`Order.findOne({ _id: id, owner: req.user.id })`) or compare the owner before
returning anything.

## Install

With Python 3.9+ and Git installed, run:

```bash
git clone <this repo> && cd grimscan
pip install -e .      # from the repo root
grimscan --help
```

You can also run `python3 scan.py` directly as shown below.

Linux and macOS work directly. On Windows, run it inside WSL (Semgrep does
not run natively on Windows).

## Use

```bash
# one or more repos (full URL or owner/repo)
python3 scan.py https://github.com/owner/repo owner/other-repo

# a list of repos, one per line (see repos.example.txt)
python3 scan.py --repos repos.txt

# code you already have on disk
python3 scan.py --local ./some-app
```

| Option | Meaning |
|---|---|
| `--out DIR` | where `report.md` / `report.json` go (default `./out`) |
| `--workdir DIR` | where clones go (default `./.work`) |
| `--min-confidence N` | only show leads scoring N or more in `report.md` |
| `--clone-timeout S` / `--scan-timeout S` | give up on a slow repo (defaults 600 / 1800 s) |
| `--clean` | delete the clones made in this run when done |

Open `out/report.md`. It starts with a count per bug class. Every lead shows
the class, the file and line, the route and its middleware, the code around
it, a list of `+` / `-` reasons that explain the score, and how to confirm it
by hand in your own lab.

## PR / diff mode

```sh
grimscan --local . --diff origin/main
```

Semgrep scans only JavaScript and TypeScript files changed since the common
ancestor of the base ref and HEAD. Scoring can still read repository context.
If Git cannot compute that comparison, grimscan retries against the working
tree. If both comparisons fail, it warns and runs a full scan.

## CI (GitHub Actions)

The [grimscan workflow](.github/workflows/grimscan.yml) runs in diff mode
against the base branch for pull requests targeting `main`. Manual runs
scan the full repository.

On private repositories, uploading SARIF to GitHub code scanning requires
GitHub Advanced Security. If the upload fails, the job continues and you
can download the report from the workflow run as the `grimscan-report` artifact.

## Ignoring findings

Create a `.grimscanignore` file in the root of the folder you scan. Add one pattern per line.
Path globs match both the relative path and the filename. Class names and rule IDs
are case-insensitive. Blank lines and lines starting with `#` are ignored.

```text
# Skip legacy routes and test files
routes/legacy.js
*.test.js
class:idor
rule:idor-id-from-request-reaches-db-query
```

## Tests

```bash
python3 tests/run_tests.py                           # tool vs the sample app (VULN / SAFE markers)
python3 tests/run_rule_tests.py                      # rule-level tests (semgrep --test, fails if a rule file was skipped)
python3 tests/test_helpers.py                        # helper functions in scan.py
```

Current result on the sample app (`tests/last_run.txt`):

| Class | Planted bugs caught | Safe look-alikes flagged | Lowest real bug vs highest safe |
|---|---|---|---|
| idor | **19 / 19** | 6 / 19 | 60 vs 55 |
| sqli | 1 / 1 | 0 / 1 | 75 vs - |
| nosqli | 1 / 1 | 0 / 1 | 70 vs - |
| cmdi | 1 / 1 | 0 / 1 | 80 vs - |
| code-injection | 1 / 1 | 0 / 1 | 80 vs - |
| path-traversal | 1 / 1 | 0 / 1 | 70 vs - |
| ssrf | 1 / 1 | 0 / 1 | 70 vs - |
| open-redirect | 1 / 1 | 0 / 1 | 60 vs - |
| mass-assignment | 3 / 3 | 0 / 3 | 50 vs - |
| prototype-pollution | 3 / 3 | 0 / 3 | 55 vs - |
| jwt | 4 / 4 | 0 / 4 | 55 vs - |
| missing-auth | 3 / 3 | 0 / 3 | 55 vs - |

Plus 1 known IDOR miss on purpose (the DB call sits in a helper in another
file). Rule tests: 30 `ruleid` and 28 `ok` cases across the three rule files,
all passing. The new classes have one sample pair each so far; more cases are
on the TODO list in `HANDOFF.md`.

## What is in the repo

| Path | What it is |
|---|---|
| `rules/idor-express.yaml` | The two IDOR rules, heavily commented. Read this to learn the bug pattern. |
| `rules/injection.yaml` | SQLi, NoSQLi, command injection, code / template injection. |
| `rules/files-and-requests.yaml` | Path traversal, SSRF, open redirect. |
| `rules/mass-assignment.yaml` | Mass assignment. |
| `rules/prototype-pollution.yaml` | Prototype pollution. |
| `rules/jwt.yaml` | JWT problems. |
| `rules/context.yaml` | Helper rules (not findings): handlers, routes, `router.use()` middleware. |
| `scan.py` | Clones repos, runs Semgrep, scores each finding, writes the reports. |
| `sample-app/` | A small Express app with planted bugs (`// VULN`), look-alikes that are fine (`// SAFE`) and 1 `// KNOWN-MISS`. `routes/tools.js` holds one VULN/SAFE pair per non-IDOR class (`// VULN:sqli`). |
| `tests/` | The three test suites above. |

## How it works

**1. Semgrep rules (taint mode).** A *source* is where attacker data enters
(`req.params`, `req.query`, `req.body`, sometimes headers and cookies). A
*sink* is the dangerous call for that class, and a *sanitizer* is something
that makes the value safe on the way (`Number()`, `path.basename()`, a fixed
`https://host/` prefix...). Each rule file explains its own sources, sinks
and sanitizers. For IDOR, the sink is a database call
(Mongoose, Sequelize, Prisma, TypeORM, Knex, raw SQL). Semgrep follows the
data through variables and reports when a source reaches a sink and the
query is not already scoped to the logged-in user (`req.user`,
`req.session`, `res.locals`, or a chained `.where('owner').equals(req.user.id)`).

- `idor-id-from-request-reaches-db-query`: an id from the request reaches a DB call.
- `idor-owner-id-from-client`: the owner value itself (`userId`, `ownerId`,
  `accountId`...) comes from the client. Looks safe in review, is not.

**2. Ranker (`scan.py`).** Each rule carries a `bug-class` and a
`base-confidence` in its metadata, so a new rule file is picked up with no
code change. For each finding it finds the surrounding handler,
its route, and the middleware that runs first (on the route, from
`router.use(...)` in the same file, or from `app.use('/prefix', ...)`), then
adjusts a score from 1 to 99:

| Signal | Effect |
|---|---|
| owner id comes from the client | higher start |
| the call updates or deletes | + |
| id is in the URL path | + |
| the client controls the whole filter (`Model.find(req.query)`) | + |
| record name looks sensitive (user, order, invoice, message...) | + |
| login is required but no ownership check is visible (the classic IDOR) | + |
| no login check at all (maybe a public resource) | - |
| the handler compares something with `req.user` | strong - |
| route middleware looks like `isOwner` / `authorize` / `requireRole` | strong - |
| the whole `req` is passed to another function (the check may be inside) | - |
| test / demo / script file | - |

That table is for IDOR. Every other class uses a simpler set: the request
value is used right on the line (+), a check or cleaning of the value is
visible in the handler (-), the route looks admin-only (-), no login check on
the route so anyone can reach it (+), the value comes from a header or cookie
(?), test / demo file (-).

HIGH = 70+, MEDIUM = 45-69, LOW = below 45.

## Limits (read these before trusting a score)

- Semgrep (free version) follows data **inside one function only**. If the
  handler hands the value to a service in another file, the call is missed
  (see the `KNOWN-MISS` case) or the check is invisible.
- Authorization done in a central place (a policy layer, GraphQL resolvers,
  middleware with unusual names) is invisible to the ranker. Always open the
  route and its middleware.
- Route prefixes from `app.use('/api', router)` are not joined to the
  sub-router's paths, and frameworks other than Express-style
  `router.get(...)` (Koa, Fastify, NestJS decorators, custom routers) are
  only partly covered: findings appear, route context is often missing.
- Tuned to miss little, not to be silent. Expect noise; use the score.

## Safety of the tool itself

Clones are shallow, never run hooks, turn symlinks into plain files, skip
submodules and LFS, and time out. Semgrep only parses code; nothing from a
scanned project is executed. Repo names are validated before use, and
`--clean` only removes what the current run cloned.

## Responsible use

Use grimscan on code you are allowed to test. Confirm every lead against
your **own local copy** of the app, never against someone else's live
server. If you confirm a real bug in an open-source project, report it
privately through the project's security policy (`SECURITY.md`) or GitHub's
private vulnerability reporting, give the maintainers time to fix it, and
request the CVE through them or a CNA. Do not publish details before a fix
is available.

## License

MIT, see `LICENSE`.

---

## طريقة الاستخدام (بالعربي)

**وش تسوي الأداة؟** تقرأ كود تطبيقات Node.js (Express) وتدور على أماكن توصل
فيها قيمة من الطلب لمكان خطير بدون فحص. تدور على 8 أنواع: IDOR، SQLi، NoSQLi،
Command injection، Code/Template injection، Path traversal، SSRF، Open redirect، Mass assignment، Prototype pollution، JWT، Missing authentication.
بعدين ترتب النتائج من الأقوى للأضعف وتشرح لك سبب كل درجة، وتقول لك كيف تتأكد
منها بيدك.

**التثبيت:**

```bash
python3 -m pip install semgrep
```

على ويندوز شغلها داخل WSL.

**التشغيل:**

```bash
python3 scan.py https://github.com/owner/repo          # مستودع واحد أو أكثر
python3 scan.py owner/repo                              # نفس الشي بصيغة مختصرة
python3 scan.py --repos repos.txt                       # قائمة مستودعات، واحد في كل سطر
python3 scan.py --local ./app                           # مجلد عندك
python3 scan.py --repos repos.txt --min-confidence 60   # الأقوى فقط
```

افتح `out/report.md`. كل نتيجة فيها الملف والسطر والمسار (route) والـ
middleware والكود حولها، وقائمة أسباب: `+` ترفع الدرجة و`-` تنزلها.

**كيف تراجع نتيجة:** شغّل التطبيق في مختبرك. تحت كل نتيجة في التقرير سطر
"Check by hand" يقول لك وش ترسل. مثال IDOR: سجل دخول بمستخدمين A وB، وأرسل
الطلب بحساب A ورقم سجل يخص B. إذا رجعت بيانات B أو تغيرت، فهو IDOR.

**للتعلم:** افتح ملفات `rules/`، كل قاعدة مشروحة ومعها مثال للثغرة. وافتح
`sample-app/routes/` وقارن الأسطر المعلمة `VULN` بالمعلمة `SAFE`، الفرق بينها
هو الدرس كله.

**الاستخدام المسؤول:** جرّب على نسخة محلية عندك فقط، مو على سيرفر أحد. وأي
ثغرة حقيقية تلقاها تبلغ عنها بشكل خاص عبر سياسة الأمان في المشروع، وتعطيهم
وقت يصلحونها قبل أي نشر.

## Calibration and drift

Measure precision/recall against the labelled sample app:

```bash
python3 tests/calibrate.py
```

Track finding drift across a folder of real repos (the baseline stays out of the repo):

```bash
python3 tests/calibrate.py /path/to/corpus --update   # write baseline
python3 tests/calibrate.py /path/to/corpus            # compare, non-zero exit on drift
```

## Limitations

- **Diff mode** (`--diff`) runs Semgrep only on the changed files, so route/middleware context defined in unchanged files is not seen: cross-file scoring (missing-auth, mounted routers) is weaker than a full scan. Run a full scan periodically.
- **Reflected-XSS** rule flags request data reaching `res.send/write/end`; it can also fire when that data is an indirect value (e.g. a fetched URL's response body), so review XSS hits in context.
- **NestJS** request inputs via `@Param/@Body/@Query` are covered for injection and IDOR; guard-based (`@UseGuards`) missing-auth is not modeled yet.
