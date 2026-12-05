# Route Access Audit

[![tests](https://github.com/n3h4a/route-access-audit/actions/workflows/tests.yml/badge.svg)](https://github.com/n3h4a/route-access-audit/actions/workflows/tests.yml)
![Python 3.8+](https://img.shields.io/badge/python-3.8%2B-3776ab)
![No dependencies](https://img.shields.io/badge/dependencies-none-brightgreen)
[![MIT license](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**Can one user of your API read, change or delete another user's data?**
Route Access Audit answers that question for every route, with evidence.

It is an agent skill for Claude Code, Codex, Cursor and other agents that read `SKILL.md`, plus two
standalone Python scripts that work without any agent at all.

```
$ python3 examples/demo.py

| # | Method | Path              | User A | User B | Verdict (B) | Anonymous | Verdict (anon) | Why                                              |
|---|--------|-------------------|--------|--------|-------------|-----------|----------------|--------------------------------------------------|
| 1 | GET    | /docs/d-alice-1   | 200    | 200    | LEAK        | 401       | OK             | user A's marker in response: Alice tax return    |
| 2 | GET    | /notes/n-alice-1  | 200    | 404    | OK          | 401       | OK             | refused with 404                                 |
| 3 | GET    | /search?q=tax     | 200    | 200    | LEAK        | 401       | OK             | user A's marker in response: Alice tax return    |
| 4 | DELETE | /docs/d-alice-1   | 404    | 204    | LEAK        | 401       | OK             | DELETE accepted (204); afterwards user A got 404 |

4 requests: 3 leak, 0 to review by hand.
```

*Bob can read Alice's document, find it through search, and delete it. Her notes are protected.*

---

## Contents

- [Why](#why)
- [Quick start](#quick-start)
- [How it works](#how-it-works)
- [What it looks for](#what-it-looks-for)
- [The scripts](#the-scripts)
- [Safety](#safety)
- [Limitations](#limitations)
- [Project structure](#project-structure)
- [Development](#development)

## Why

The most common serious API bug is also the simplest: change the ID in a URL and you get someone
else's invoice, file or medical record. It's called **IDOR** (insecure direct object reference) or
**BOLA** (broken object level authorization), and it is
[#1 on the OWASP API Security Top 10](https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/).

It's hard to catch because nothing looks broken. Every route requires a login, the tests pass, and
the bug is a missing `AND owner_id = ?` in one query out of thirty. Scanners that look for injection
or leaked secrets can't see it, because the code is valid. It's a question of *whose* data the
query returns.

The only reliable method is tedious: go through every route, follow it down to the database, and
confirm that the caller's ID limits what comes back. This project makes an AI agent do exactly that,
route by route, and cite a `file:line` for every verdict.

## Quick start

### See it work (30 seconds, no setup)

```bash
git clone https://github.com/n3h4a/route-access-audit
```

```bash
cd route-access-audit && python3 examples/demo.py
```

This starts a small local app with three deliberate access bugs, probes it as two users, and prints
the table above. Nothing leaves your machine.

### Use it as an agent skill

Copy the `skill/` folder into your agent's skills directory. For Claude Code:

```bash
cp -r skill ~/.claude/skills/route-access-audit
```

Then, in your project, ask:

> Run a route access audit on this repo.

or

> Can one user see another user's data in this API?

The agent follows [`skill/SKILL.md`](skill/SKILL.md) and writes `ACCESS_AUDIT.md`. See
[`skill/references/example-report.md`](skill/references/example-report.md) for what a finished
report looks like.

### Use the scripts on their own

```bash
python3 skill/scripts/route_inventory.py path/to/your/project
```

Lists every route with its auth hints. See [The scripts](#the-scripts) for the live probe.

## How it works

| Step | What happens | Output |
|---|---|---|
| 1. Inventory | The scanner lists every route; the agent then looks for routes the scanner can't see (GraphQL, file-based routing, ViewSets) | Route table with a count you can check |
| 2. Identity | Find how a handler learns who the caller is, and which global auth rules apply | The trusted source of the user ID |
| 3. Classify | Each route is Public, Self, Owned object, Collection or Admin | What each route *should* enforce |
| 4. Trace | Follow handler → service → query and cite where ownership is enforced | Safe / Vulnerable / Unclear, with `file:line` |
| 5. Probe *(optional)* | Replay user A's requests as user B and as nobody, on a local server | Live LEAK / OK / REVIEW per route |
| 6. Report | `ACCESS_AUDIT.md` with a verdict for every route, plus a fix and a regression test for each finding | A document you can act on |

The code trace decides the verdict. A probe result adds evidence but never overrides it: a route
that returned 404 in the probe but has no ownership check in code is still vulnerable.

## What it looks for

Beyond "is there an ownership check", the audit checks the ten places where these bugs usually hide:

1. **The check runs after the side effect**: the object is updated or deleted, *then* ownership is verified.
2. **Nested objects**: `/projects/{p}/files/{f}` checks the project, but not that file `f` belongs to it.
3. **A second ID in the body**: `{"folderId": …}` or `{"ownerId": …}` moves an object into someone else's account.
4. **Collections**: search, export, CSV downloads, autocomplete and counts that aren't filtered by owner.
5. **Files**: download routes, presigned URLs, and upload folders served without auth.
6. **Background work**: jobs and webhooks that take an object ID and run without the user's context.
7. **403 vs 404**: answering "not yours" differently from "doesn't exist" reveals which IDs exist.
8. **Guessable IDs**: random IDs only slow an attacker down. They aren't access control.
9. **Caches** keyed by object ID alone, which serve one user's object to the next.
10. **Alternative paths**: an old `/v1` route, a batch endpoint or a GraphQL field that reaches the same data.

[`skill/references/patterns.md`](skill/references/patterns.md) shows vulnerable and safe code for each
framework (Spring, FastAPI, Flask, Django/DRF, Express, Prisma, NestJS and plain SQL), including Postgres
row-level security pitfalls.

## The scripts

Both scripts use only the Python standard library (3.8+), so there's nothing to install.

### `route_inventory.py`: list every route

```bash
python3 skill/scripts/route_inventory.py PATH [--format md|json] [--exclude DIR] [--include-tests]
```

| Framework | Detects |
|---|---|
| Spring (Java, Kotlin) | `@GetMapping` and friends, `@RequestMapping` with `method=`, class-level prefixes and annotations |
| FastAPI | `@router.get(...)`, `APIRouter(prefix=…, dependencies=…)`, router-wide auth |
| Flask | `@app.route(…, methods=…)`, `@bp.get(...)`, blueprint `url_prefix` |
| Django | `path()`, `re_path()`, `url()` in `urls.py` |
| Express | `router.get('/…', …)`, `app.use('/prefix', router)` |
| NestJS | `@Controller('…')` with `@Get(':id')` and friends, `@UseGuards` |

For each route it reports the method, the full path, the handler and its `file:line`, the ID parameters,
whether it takes a request body, and **auth hints**: annotations, dependencies or middleware near the
route that suggest who may call it. A route showing "none found" may still be protected by global
config. The skill makes the agent check that, and the script never claims a route is safe.

Example output (some columns trimmed):

```
| # | Method | Path                      | Handler | File                          | ID params | Auth hints                        |
|---|--------|---------------------------|---------|-------------------------------|-----------|-----------------------------------|
| 3 | DELETE | /api/admin/users/{userId} | wipe    | spring/DocController.java:12  | userId    | @PreAuthorize("hasRole('ADMIN')") |
| 4 | GET    | /api/docs/{docId}         | get     | spring/DocController.java:5   | docId     | @AuthenticationPrincipal          |
| 6 | PUT    | /api/legacy/{id}          | legacy  | spring/DocController.java:9   | id        | none found                        |
```

### `cross_user_probe.py`: test it live

You need the app running locally and two test accounts. Write a JSON file of requests that user A
can make, adding **markers**: strings unique to A's data, so leaks show up even inside list responses.

```json
[
  {"method": "GET",    "path": "/api/notes/8d1e…",      "markers": ["8d1e…", "A's secret note"]},
  {"method": "GET",    "path": "/api/search?q=secret",  "markers": ["A's secret note"]},
  {"method": "DELETE", "path": "/api/notes/8d1e…"}
]
```

Put the auth headers in environment variables, then run it:

```bash
export RAA_USER_A='Authorization: Bearer <token of test user A>'
export RAA_USER_B='Authorization: Bearer <token of test user B>'
```

```bash
python3 skill/scripts/cross_user_probe.py --base http://localhost:8080 --requests requests.json
```

| Verdict | Meaning |
|---|---|
| **LEAK** | A's marker came back, the response matched A's, or a write by B changed A's object |
| **OK** | Refused with 401, 403 or 404 |
| **REVIEW** | Something a human should look at (a redirect, an empty 2xx, a validation error before the ownership check) |

It exits with code 1 when it finds a leak, so it can also run in CI against a test server.

## Safety

- **Read-only on code.** The audit never edits your project. Fixes are proposed in the report, and applied only if you ask.
- **The scanner makes no network calls.** It only reads files.
- **The probe only contacts the URL you give it,** and refuses anything that isn't localhost or a private
  address unless you pass `--i-own-this-host`.
- **No writes by default.** POST, PUT, PATCH and DELETE are skipped unless you pass `--allow-writes`, which
  works on loopback addresses only. Use disposable test data: a vulnerable route *will* change it.
- **Credentials stay in environment variables.** They are never printed, logged or written to disk, and no redirects are followed.
- **Never point it at production** or at systems you don't own.

## Limitations

- Route discovery is pattern-based. The workflow makes the agent check for missed routes, but unusual
  setups may need routes added by hand.
- It audits *who can reach which objects*. It isn't a full penetration test: authentication strength,
  session handling, injection and rate limiting are out of scope.
- The probe judges by status codes, markers and response similarity. REVIEW rows need a human look.

## Project structure

```
skill/                        the skill itself; copy this folder to install
├── SKILL.md                  the audit workflow the agent follows
├── scripts/
│   ├── route_inventory.py    offline route scanner
│   └── cross_user_probe.py   two-user live probe
└── references/
    ├── patterns.md           vulnerable vs safe code per framework
    ├── report-template.md    the ACCESS_AUDIT.md format
    └── example-report.md     a finished report
examples/demo.py              runs the probe against the demo app
tests/
├── test_skill.py             unit tests for both scripts
├── vulnerable_app.py         small local app with known access bugs
└── fixtures/                 route samples for all six frameworks
tools/build_zip.py            packages skill/ as a zip with SKILL.md at the root
```

## Development

Run the tests:

```bash
python3 -m unittest discover -s tests -v
```

Package the skill as a zip:

```bash
python3 tools/build_zip.py
```

The tests cover route discovery for every supported framework (prefixes, multiple methods, auth
hints, ID parameters, false positives such as HTTP client calls), and run the probe against the demo
app: read leaks, list leaks, cross-user deletes, writes skipped by default, refusal of public hosts,
and credentials never appearing in output. CI runs them on Python 3.8 and 3.13.

Adding a framework means a scanner function in `route_inventory.py`, a fixture in `tests/fixtures/`
and a test asserting the exact routes it should find.

## License

[MIT](LICENSE)
