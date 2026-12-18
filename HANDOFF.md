# HANDOFF: nodehound

Notes for whoever picks this up next (you, or a Claude Code session on your
own computer). Written 2026-12-18, version 0.3.0.

## 1. First steps on your computer

```bash
unzip nodehound.zip && cd nodehound
python3 -m pip install semgrep            # tested with semgrep 1.190.0
# run the three test suites (section 3) and check they all say PASS
```

The repo does not exist on GitHub yet. Create it **private and empty**
(no README, no license, no .gitignore, because those are already here), then:

```bash
git init -b main
git add . && git commit -m "nodehound 0.3.0"
git remote add origin git@github.com:<you>/nodehound.git
git push -u origin main
```

Before every commit, check that `out/`, `.work/` and any cloned project are
not staged (`git status`). `.gitignore` already covers `out/` and `.work/`.

## 2. The one rule: keep real-project results out of the repo

Nothing about real third-party apps goes in this repo: no scan reports, no
counts, no leads, no file paths, no notes, no cloned folders. Scan real
projects with `--out` and `--workdir` pointing **outside** the repo folder,
for example:

```bash
python3 scan.py --repos ~/targets.txt --workdir ~/nh-work --out ~/nh-out
```

Confirm a lead only against your own local copy of the app. A real bug is
reported privately to the maintainers (SECURITY.md or GitHub private
vulnerability reporting) before anything is published.

## 3. How to run the tests

```bash
python3 tests/run_rule_tests.py                             # rule tests (semgrep --test on rules/, fails if a file was skipped)
python3 tests/run_tests.py                                  # whole tool vs sample-app markers
python3 tests/test_helpers.py                               # helper functions in scan.py
```

Note: `semgrep --test` needs the folder `rules/` as config, not a single
file (a single file crashes semgrep 1.190). Each test file name must match
its rule file name: `rules/X.yaml` is tested by `tests/rules/X.js`.

Save the output with the latest run in `tests/last_run.txt`.

Windows note: plain `semgrep --test` can drop a rule file when its parallel
workers race on `~/.semgrep/settings.yml`, and still print "All tests passed".
`tests/run_rule_tests.py` uses a private settings file, retries, and fails
unless every rule in a tested file was run. Also: `idor-owner-id-from-client`
has no `// ruleid:` line of its own in `tests/rules/idor-express.js` yet.

## 4. What is done (all tests pass, see tests/last_run.txt)

| Class | Rule file | Rule tests (ruleid / ok) | Sample app: caught, safe flagged, lowest real vs highest safe |
|---|---|---|---|
| idor (2 rules) | idor-express.yaml | 7 / 7 | 19/19, 6/19, 60 vs 55 |
| sqli | injection.yaml | in injection.js: 14 / 13 for the 4 classes in this file | 1/1, 0/1, 75 vs - |
| nosqli | injection.yaml | (same file) | 1/1, 0/1, 70 vs - |
| cmdi | injection.yaml | (same file) | 1/1, 0/1, 80 vs - |
| code-injection (2 rules) | injection.yaml | (same file) | 1/1, 0/1, 80 vs - |
| path-traversal | files-and-requests.yaml | in files-and-requests.js: 9 / 8 for the 3 classes in this file | 1/1, 0/1, 70 vs - |
| ssrf | files-and-requests.yaml | (same file) | 1/1, 0/1, 70 vs - |
| open-redirect | files-and-requests.yaml | (same file) | 1/1, 0/1, 60 vs - |
| mass-assignment | mass-assignment.yaml | 15 / 9 | 3/3, 0/3, 50 vs - |
| prototype-pollution (2 rules) | prototype-pollution.yaml | 18 / 11 | 3/3, 0/3, 55 vs - |
| jwt (4 rules) | jwt.yaml | 14 / 10 | 4/4, 0/4, 55 vs - |
| missing-auth | scan.py (`score_missing_auth`, route loop in `analyse`) | helpers in test_helpers.py | 3/3, 0/3, 55 vs - |

Known miss (on purpose): an IDOR where the DB call is in a helper in another
file. Semgrep OSS only follows data inside one function.

How the pieces fit:

- `rules/*.yaml`: each rule has `metadata.bug-class` and
  `metadata.base-confidence`. `scan.py` reads them, so a new rule file with
  those two fields is picked up with no Python change.
- `rules/context.yaml`: helper rules (handlers, routes, `router.use`), no
  `bug-class`, never shown as findings.
- `scan.py`: `score()` is the detailed IDOR ranker. `score_generic()` scores
  every other class from the base plus: value used on the line (+5), header
  or cookie source (-5), a visible check or cleaning in the handler (-25,
  regexes in `CLASS_SANITIZER`), admin-only (-15), no login on the route
  (+10), test/demo path (-30). `CHECK_BY_HAND` holds the "how to confirm"
  line for each class.
- `tests/run_tests.py`: markers are `// VULN`, `// SAFE`, `// KNOWN-MISS`,
  optionally with a class (`// VULN:sqli`). Ranking is checked per class.

Useful facts learned along the way:

- semgrep.dev may be blocked on some networks: always pass
  `--metrics=off --disable-version-check`.
- Semgrep's JSON hides matched code without a login ("requires login"), so
  `scan.py` reads the code from the files itself.
- A YAML pattern containing `: ` must be quoted.
- `pattern-not` on a literal with a regex did not work for open redirect; a
  sanitizer with `metavariable-regex` on `$LIT + $X` did. SSRF uses the same
  trick for a fixed `https://host/` prefix.

## 5. What is left (TODO, in suggested order)

1. **More sample cases for the new classes.** Each has one VULN/SAFE pair.
   Add 3 to 5 pairs each (Knex/Sequelize raw SQL, `$where`, `spawn` arrays,
   `res.download`, redirect allowlists...) so the per-class ranking means
   something.
2. **Missing authentication** (DONE, in scan.py; public-looking paths like /login, /webhook are skipped by `PUBLIC_ROUTE`): flag routes that change data
   (POST/PUT/PATCH/DELETE) with no auth middleware on the route, the router
   or the `app.use` prefix. Best done in `scan.py` from route context, not
   as a Semgrep rule.
3. **Mass assignment** (DONE, rules/mass-assignment.yaml): `Model.create(req.body)`,
   `Object.assign(user, req.body)`, `user.set(req.body)`,
   `findByIdAndUpdate(id, req.body)` with no field picking.
4. **Prototype pollution** (DONE, rules/prototype-pollution.yaml): recursive merge or set-by-path on
   request data, `obj[key1][key2] = value` with keys from the request, old
   lodash `merge`/`set`/`defaultsDeep`.
5. **JWT problems** (DONE, rules/jwt.yaml): `jwt.decode` used as if it verified,
   `algorithms` missing or containing `none`, hard-coded secrets.
6. **Better per-class signals** (PARTLY DONE in 0.3.x: path allowlists/anchored regex, Express 5 query strings, SQL placeholder lists, no-auth + IDOR combo, optional-chaining ownership checks, token-set `req.body` fields; still open: SSRF fixed host, redirect allowlists, express-mongo-sanitize, lodash version) in `score_generic()`: SSRF with a fixed host
   but user-controlled path, redirect allowlists, `path.resolve(...).startsWith`
   checks, `express-mongo-sanitize` on the app, lodash version in
   `package.json`.
7. **Monorepos:** semgrep crashed on large monorepos scanned from the root.
   Find the package folders whose `package.json` depends on express, koa,
   fastify or nest, scan each one, and fall back to subfolders on failure.
8. **Koa / Fastify / NestJS route context:** findings appear, but routes and
   middleware are often not found.
9. **Real-world tryout:** run on the shortlist apps and the 3 earlier apps,
   counts only, results kept outside the repo (section 2).

## 6. Name

`nodehound` (covers all of Node.js, not only IDOR; matches the Riffhound
naming). Alternative if the name is taken: `sinkhound`.

## 7. Lessons from the first real-world tryout (no project names on purpose)

Run on about 60 open-source Express apps, read by hand at the top of each class:

- missing-auth was mostly noise at first (thousands of warnings): auth names like
  `requireAuth`/`adminAuth`, middleware passed as an array, app-wide `app.use(auth)`,
  and frontend `api.post(...)` calls were not understood. Fixed in scan.py.
- The most valuable signal was **no auth middleware + an id from the URL picking the
  record on a write route**: that shape held a real, reportable bug. It now scores HIGH.
- Common safe shapes that used to rank high: `${ids.map(() => '?').join(',')}`
  placeholder lists, allowlist `.has()` / anchored regex `.test()` before `sendFile`,
  auth middleware that overwrites `req.body.userId` from the token, and NoSQL operators
  from `req.query` on Express 5 (simple query parser).
- Careful: `${cols.map(c => `${c} = ?`)}` is only safe when `cols` is an allowlist.
  Column names from `Object.keys(req.body)` are injectable; the rule still flags them.
- Hardened, actively maintained apps (lots of comments about attacks) rarely have bugs at
  the top of the list. Smaller self-hostable products with many hand-written routes are
  where real bugs showed up.

