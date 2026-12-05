---
name: route-access-audit
description: >-
  Audit every API route for cross-user data access (IDOR / BOLA / missing ownership checks):
  inventory all routes, trace each one from handler to database query to prove an ownership
  check exists, optionally replay one user's requests as a second user on a local server, and
  write a route-by-route report with exact fixes. Use when the user asks "can one user see
  another user's data?", wants an IDOR, BOLA, access-control, authorization, multi-tenant or
  privacy audit of an API, or is about to launch an app that stores per-user data.
---

# Route access audit

Goal: for **every** route, a verdict backed by evidence (file and line) on one question:
*can a caller reach an object that belongs to someone else?* This is OWASP API Security #1
(Broken Object Level Authorization, also called IDOR). General security scans mention it in passing;
this skill does nothing else, and does it exhaustively.

## Ground rules

- **Read-only on code.** Do not edit the user's code during the audit. Propose fixes in the report;
  apply them only if the user asks afterwards.
- **Never against production or third-party systems.** The live probe (step 5) only runs against a
  server the user runs locally or a test server they say they own. If unsure, skip step 5.
- **No real personal data.** For the live probe, use two throwaway test accounts with made-up data.
- **Credentials stay in environment variables.** Never ask the user to paste tokens into the chat,
  never write them to files, never echo them.
- **The scripts make no network calls except** `cross_user_probe.py` to the base URL the user gives.
  `route_inventory.py` only reads files.
- Every claim in the report cites `file:line`. "Probably fine" is not a verdict.

## Requirements

- Python 3.8+ (standard library only, nothing to install).
- The project's source code. Supported for automatic route discovery: Spring (Java/Kotlin),
  FastAPI, Flask, Django, Express, NestJS. Other frameworks work too: build the inventory by hand (step 1).
- For the optional live probe: the app running locally and two test accounts.

## Workflow

### 1. Inventory every route

```bash
python3 scripts/route_inventory.py <project-root> --format md > /tmp/raa-routes.md
```

Use `--format json` if you want to process it, `--exclude <dir>` to skip folders. Test files are skipped.

Then **check the inventory is complete** before trusting it:
- Search for routes the script cannot see: GraphQL resolvers, gRPC services, WebSocket/SSE handlers,
  serverless functions, file-based routing (Next.js `app/api/**/route.ts`, `pages/api`), Django REST
  Framework `ViewSet`s registered on a router, Rails `routes.rb`, Go `HandleFunc`/`r.GET`, Laravel, ASP.NET.
  Add them to the table by hand.
- Note routes mounted under a prefix elsewhere (`include_router(prefix=)`, `app.use('/api', r)`).
- If the project documents an API (OpenAPI file, README route list), compare counts and explain any gap.

Tell the user the route count and where it came from.

### 2. Find the identity and the global rules

Read once, cite in the report:
- **Who is the caller?** How a handler learns the current user (`@AuthenticationPrincipal`, a custom
  argument resolver, `Depends(get_current_user)`, `req.user`, `request.user`, a JWT claim).
- **Global auth config**: Spring `SecurityFilterChain` (`permitAll`, `authenticated`), FastAPI router
  `dependencies=`, Express `app.use(auth)` order, DRF `DEFAULT_PERMISSION_CLASSES`, Nest global guards.
  The inventory's "Auth hints" column only sees nearby code, so a route showing "none found" may still be
  protected globally. Decide it here.
- **Where the user ID can come from**: it must come from the verified session/token, never from the
  path, query, body or a header the client controls (`X-User-Id`, `?userId=`, `body.ownerId`).
- **Tenancy**: if there are organizations/teams/workspaces, the check is "object belongs to a tenant
  the caller is a member of", not just "caller is logged in".

### 3. Classify each route

| Class | Meaning | What must be true |
|---|---|---|
| Public | Meant for anyone (health, login, register, public content) | Returns nothing per-user; rate limits where relevant |
| Self | Acts on the caller only (`/me`, `/account`) | User ID from the session, never from input |
| Owned object | Takes an object ID (path, query or body) | Ownership checked **before** read, write, delete, or any side effect |
| Collection | Lists, search, export, counts, autocomplete | Query is filtered by the caller's ID (or tenant) in the database query itself |
| Admin | Privileged | Role check enforced server-side, not just hidden in the UI |

### 4. Trace each non-public route to the data

For each route, follow handler → service → repository/ORM/SQL and record **where** the caller's ID
constrains the query. Accept as evidence only:
- the query itself filters by owner: `findByIdAndUserId(id, userId)`, `WHERE id = ? AND user_id = ?`,
  `.filter(owner=request.user)`, `scope: { userId }`; or
- an explicit check right after loading and before anything else happens:
  `if (doc.ownerId != userId) throw NotFound`; or
- a policy/guard you have read whose code does that check for this route.

Then check the traps, which are where real bugs hide; see `references/patterns.md` for code
examples per framework:
1. **Check after the side effect**: object updated/deleted/queued, *then* ownership checked.
2. **Nested and child objects**: `/projects/{p}/files/{f}` checks the project but not that file `f`
   belongs to project `p`. Also child tables (`lab-results/{id}`) where the parent is owned but the child
   lookup is by ID alone.
3. **Second ID in the body**: `PATCH /notes/{id}` with `{"folderId": ...}` or `{"ownerId": ...}`
   moves the object into someone else's container or takes over ownership (mass assignment).
4. **Collections**: search, export, CSV/PDF downloads, autocomplete, counts, "recent" feeds, and
   pagination cursors that encode other users' rows.
5. **File and blob access**: download routes, signed/presigned URLs (who can mint them, how long they live),
   static file folders served without auth, predictable storage keys.
6. **Background work**: jobs, webhooks, reprocessing and email triggers that accept an object ID and
   run later without the user context.
7. **Different response for "exists but not yours" vs "does not exist"** (403 vs 404, timing,
   error text): leaks which IDs exist. Recommend 404 for both.
8. **Sequential or guessable IDs** make every miss exploitable; UUIDs only slow it down. Never accept
   "IDs are random" as the control.
9. **Caches** keyed without the user ID (response caches, `@Cacheable(key = "#id")`).
10. **Alternative paths to the same data**: a GraphQL field, an older `/v1` route, a batch endpoint,
    an admin route reachable by normal users.

Record each route as **Safe** (evidence cited), **Vulnerable** (how to reach someone else's data,
concretely), or **Unclear** (what you could not see and what would settle it). Work in batches of
routes and keep the table updated as you go; do not skip routes because earlier ones looked fine.

### 5. Optional: prove it on a running app (local only)

Only if the user agrees and the app runs locally. Ask them to:
1. Create two test accounts (A and B) and some data as A.
2. Put their auth headers in environment variables in **their own terminal**, never in the chat:
   ```bash
   export RAA_USER_A='Authorization: Bearer <A token>'
   export RAA_USER_B='Authorization: Bearer <B token>'
   ```
   (Cookie auth: `'Cookie: session=...'`.)

Write a requests file from A's real object IDs, one entry per owned-object and collection route.
Add `markers`: strings unique to A's data (an ID, a title) so leaks in lists are caught:

```json
[{"method": "GET", "path": "/api/notes/8d1e...", "markers": ["8d1e...", "A's secret note"]},
 {"method": "GET", "path": "/api/search?q=secret", "markers": ["A's secret note"]},
 {"method": "DELETE", "path": "/api/notes/8d1e..."}]
```

```bash
python3 scripts/cross_user_probe.py --base http://localhost:8080 --requests /tmp/raa-requests.json
```

It sends each request as A, as B and with no credentials, and marks B/anonymous as **LEAK**
(A's marker or A's response came back), **OK** (401/403/404), or **REVIEW**. Write requests
(POST/PUT/PATCH/DELETE) are skipped unless `--allow-writes`, which works only on localhost;
use it only on disposable data, since a vulnerable route **will** change A's data.
It refuses non-local hosts unless `--i-own-this-host` (never for production).

A probe result **adds** evidence; it never overrides the code trace. A route that returned 404 in the
probe but has no ownership check in code is still Vulnerable (the ID may simply have been wrong).

### 6. Report

Write `ACCESS_AUDIT.md` in the project root (or where the user asks) using
`references/report-template.md` (a finished example is in `references/example-report.md`). It must contain:
- scope (commit, route count, what was and was not covered), the identity source and global rules;
- the full route table: method, path, class, verdict, evidence `file:line`, probe result;
- one finding per vulnerable route: severity, exactly how another user's data is reached, the fix as a
  minimal code change in the project's own style, and a regression test that would have caught it;
- the Unclear list with what would resolve each;
- systemic recommendations only if they follow from findings (e.g. owner-scoped repository methods,
  a base query scope, 404-for-not-yours).

Severity: **Critical** read/change/delete of another user's sensitive data with a guessable ID;
**High** same with an unguessable ID, or any cross-tenant access; **Medium** existence or metadata leaks,
writes needing extra conditions; **Low** hardening.

Finish with a short summary in chat: counts by verdict, the critical findings, and the report path.
Offer to apply the fixes and add the regression tests as a separate step.

## Known limitations

- Static discovery is pattern-based; step 1's completeness check is mandatory, not optional.
- It audits object-level and collection access. It is not a full penetration test and does not cover
  authentication strength, session handling, injection, or business-logic abuse beyond ownership.
- `cross_user_probe.py` exits with code 1 when it finds a leak, so it can also run in CI against a test server.
- The live probe needs a running app and two accounts, and judges by status, markers and similarity:
  REVIEW rows need a human look.
