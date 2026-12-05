# Access audit: <project name>

**Commit:** `<short sha>` · **Date:** <date> · **Routes audited:** <n> of <n found>
**Live probe:** <run on localhost with two test accounts / not run, because …>

## Summary

| Verdict | Routes |
|---|---|
| Vulnerable | <n> (<n> critical, <n> high, …) |
| Unclear | <n> |
| Safe | <n> |
| Public by design | <n> |

<two or three sentences: the one thing to fix first, and the overall pattern.>

## How the caller is identified

- Identity source: <e.g. `@CurrentUserId` resolved from the JWT `sub` claim, `auth/CurrentUserResolver.java:31`>
- Global rules: <e.g. `SecurityConfig.java:44` permits `/api/v1/auth/**` and `/api/v1/health`, requires auth for the rest>
- Tenancy: <none / organizations via `org_id`, membership checked in …>
- Client-controlled user IDs: <none found / list>

## Route table

| # | Method | Path | Class | Verdict | Evidence | Probe (B / anon) |
|---|---|---|---|---|---|---|
| 1 | GET | `/api/notes/{id}` | Owned object | Safe | `NoteRepository.java:18` `findByIdAndOwnerId` | 404 / 401 |
| 2 | DELETE | `/api/notes/{id}` | Owned object | **Vulnerable (critical)** | `NoteService.java:72` `deleteById(id)` without owner | 204 / 401 |

## Findings

### F1. <Critical>: Any user can delete any note (`DELETE /api/notes/{id}`)

- **Where:** `NoteService.java:72`
- **How:** signed in as any user, `DELETE /api/notes/<id of someone else's note>` returns 204 and the note is gone.
  IDs are <sequential / UUIDs exposed in …>.
- **Fix:**
  ```diff
  - repo.deleteById(id);
  + Note note = repo.findByIdAndOwnerId(id, userId).orElseThrow(NotFound::new);
  + repo.delete(note);
  ```
- **Regression test:** <name and three-line description, in the project's test framework>

## Unclear

| Route | What could not be verified | What would settle it |
|---|---|---|

## Out of scope

Authentication strength, session handling, injection, rate limiting, infrastructure. This is an
object-level authorization audit, not a full penetration test.
