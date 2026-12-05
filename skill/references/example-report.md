# Access audit: Paperbox (worked example)

> A fictional document-sharing API, used to show what a finished report looks like.
> The probe table below is real output from `cross_user_probe.py` against a small demo server
> with these exact bugs; the code excerpts are illustrative.

**Commit:** `3f9a2c1` · **Routes audited:** 6 of 6 found · **Live probe:** localhost, test users `alice` and `bob`

## Summary

| Verdict | Routes |
|---|---|
| Vulnerable | 3 (2 critical, 1 high) |
| Unclear | 0 |
| Safe | 2 |
| Public by design | 1 |

The document routes load by ID without the owner, and search is not filtered by owner. Fix the
repository layer once (`findByIdAndOwner`, owner-scoped search) and all three findings close.

## How the caller is identified

- Identity source: bearer token → `request.user`, `auth.py:22`
- Global rules: every route except `/public/*` requires a valid token, `app.py:14`
- Tenancy: none (single-user ownership via `owner`)
- Client-controlled user IDs: none found

## Route table

| # | Method | Path | Class | Verdict | Evidence | Probe (B / anon) |
|---|---|---|---|---|---|---|
| 1 | GET | `/public/{page}` | Public | Public by design | `app.py:31`, returns static content | - |
| 2 | GET | `/docs/{id}` | Owned object | **Vulnerable (critical)** | `docs.py:40` `docs.get(id)`, owner never compared | 200 LEAK / 401 |
| 3 | DELETE | `/docs/{id}` | Owned object | **Vulnerable (critical)** | `docs.py:58` `del docs[id]` | 204 LEAK / 401 |
| 4 | GET | `/notes/{id}` | Owned object | Safe | `notes.py:19` `if n.owner != user: 404` before return | 404 / 401 |
| 5 | GET | `/search` | Collection | **Vulnerable (high)** | `search.py:12` iterates all docs | 200 LEAK / 401 |
| 6 | GET | `/me` | Self | Safe | `auth.py:40` user from token only | - |

Probe output:

```
| # | Method | Path | User A | User B | Verdict (B) | Anonymous | Verdict (anon) | Why |
|---|---|---|---|---|---|---|---|---|
| 1 | GET | `/docs/d-alice-1` | 200 | 200 | **LEAK** | 401 | **OK** | user A's marker in response: Alice tax return; refused with 401 |
| 2 | GET | `/notes/n-alice-1` | 200 | 404 | **OK** | 401 | **OK** | refused with 404; refused with 401 |
| 3 | GET | `/search?q=tax` | 200 | 200 | **LEAK** | 401 | **OK** | user A's marker in response: Alice tax return; refused with 401 |
| 4 | DELETE | `/docs/d-alice-1` | 404 | 204 | **LEAK** | 401 | **OK** | DELETE accepted (204); afterwards user A got 404: A's object was changed or removed; refused with 401 |

4 requests: 3 leak, 0 to review by hand.
```

## Findings

### F1. Critical: any signed-in user can read any document (`GET /docs/{id}`)

- **Where:** `docs.py:40`
- **How:** signed in as bob, `GET /docs/d-alice-1` returns Alice's document. Document IDs appear in
  share links, so they are not secret.
- **Fix:**
  ```diff
  - doc = docs.get(doc_id)
  - if doc is None:
  + doc = docs.get(doc_id)
  + if doc is None or doc.owner != user:
        return 404
  ```
- **Regression test:** `test_other_user_cannot_read_document`: create a doc as alice, GET it as bob,
  expect 404.

### F2. Critical: any signed-in user can delete any document (`DELETE /docs/{id}`)

- **Where:** `docs.py:58`
- **How:** as bob, `DELETE /docs/d-alice-1` returns 204 and Alice loses the document (probe row 4).
- **Fix:** same owner check as F1, **before** the delete.
- **Regression test:** delete as bob → 404, then GET as alice → still 200.

### F3. High: search returns every user's document titles (`GET /search`)

- **Where:** `search.py:12`
- **How:** as bob, `GET /search?q=tax` lists "Alice tax return".
- **Fix:** filter by owner inside the query, not after paging:
  `[d for d in docs.values() if d.owner == user and q in d.title]`.
- **Regression test:** search as bob for a word only in Alice's titles → empty list.

## Out of scope

Authentication strength, session handling, injection, rate limiting.
