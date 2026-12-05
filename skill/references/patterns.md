# Ownership check patterns by framework

What "safe" and "vulnerable" look like in code. Use these to judge step 4; do not paste them
into the user's project unchanged: match their naming and layering.

## The rule

The caller's ID comes from the verified session. The database query that loads, changes or deletes
the object includes that ID (or the tenant ID), **or** the loaded object's owner is compared before
anything else happens. "Not found" and "not yours" return the same 404.

---

## Spring (Java / Kotlin)

Vulnerable: loads by ID alone.
```java
@GetMapping("/notes/{id}")
public Note get(@AuthenticationPrincipal User me, @PathVariable UUID id) {
    return repo.findById(id).orElseThrow(NotFound::new);   // `me` is never used
}
```
Safe: owner in the query.
```java
public interface NoteRepository extends JpaRepository<Note, UUID> {
    Optional<Note> findByIdAndOwnerId(UUID id, UUID ownerId);
    List<Note> findAllByOwnerIdOrderByCreatedAtDesc(UUID ownerId);
}
return repo.findByIdAndOwnerId(id, me.getId()).orElseThrow(NotFound::new);
```
Traps:
- `@PreAuthorize("isAuthenticated()")` proves login, not ownership. Ownership needs something like
  `@PostAuthorize("returnObject.ownerId == principal.id")` or a check in code.
- `@PostAuthorize` on a method that **writes** runs after the write.
- `repo.deleteById(id)` / `@Modifying` queries without the owner column.
- `@Cacheable(key = "#id")` returns user A's cached object to user B.
- `SecurityFilterChain` with `.anyRequest().permitAll()` or an over-broad `permitAll("/api/**")`.
- Entity binding (`@RequestBody Note note` then `repo.save(note)`) lets the client set `ownerId`.

## FastAPI

Vulnerable:
```python
@router.get("/notes/{note_id}")
def get_note(note_id: int, user: User = Depends(current_user), db: Session = Depends(get_db)):
    return db.get(Note, note_id)
```
Safe:
```python
note = db.scalar(select(Note).where(Note.id == note_id, Note.owner_id == user.id))
if note is None:
    raise HTTPException(404)
```
Traps: `dependencies=[Depends(auth)]` on the router authenticates but never passes the user down;
Pydantic update models that include `owner_id`; `BackgroundTasks` taking an ID without the user.

## Flask

Vulnerable: `Note.query.get_or_404(note_id)` under `@login_required`.
Safe: `Note.query.filter_by(id=note_id, owner_id=current_user.id).first_or_404()`.
Traps: `send_from_directory` on an upload folder keyed by guessable names; `@login_required`
missing on one view in a blueprint where all others have it.

## Django / Django REST Framework

Vulnerable:
```python
class NoteViewSet(viewsets.ModelViewSet):
    queryset = Note.objects.all()
    permission_classes = [IsAuthenticated]
```
Safe:
```python
    def get_queryset(self):
        return Note.objects.filter(owner=self.request.user)
    def perform_create(self, serializer):
        serializer.save(owner=self.request.user)
```
Traps: `has_object_permission` is **not** called for list views or by `get_queryset` overrides that
skip `get_object()`; serializers with `fields = "__all__"` accept `owner`; `PrimaryKeyRelatedField`
with `queryset=Folder.objects.all()` lets a note be moved into another user's folder.

## Express / NestJS

Vulnerable:
```js
router.get('/notes/:id', requireAuth, async (req, res) => {
  res.json(await Note.findById(req.params.id));
});
```
Safe:
```js
const note = await Note.findOne({ _id: req.params.id, owner: req.user.id });
if (!note) return res.sendStatus(404);
```
Prisma: `findFirst({ where: { id, userId } })`, not `findUnique({ where: { id } })`; for updates use
`updateMany({ where: { id, userId } })` and check `count`, because `update({ where: { id } })` cannot
take the owner.
Traps: `app.use(auth)` registered **after** some routers; `req.body.userId` or `req.query.userId`
used as the owner; Nest `@UseGuards(AuthGuard)` without a resource-level check.

## SQL (any stack)

Vulnerable: `SELECT * FROM notes WHERE id = $1`.
Safe: `SELECT * FROM notes WHERE id = $1 AND owner_id = $2`.
Child rows: `UPDATE lab_results SET value=$1 WHERE id=$2 AND document_id IN (SELECT id FROM documents WHERE owner_id=$3)`.
Postgres row-level security (`CREATE POLICY ... USING (owner_id = current_setting('app.user_id')::uuid)`)
is strong defence in depth, but check that every connection actually sets the setting and that the app
role is not a superuser or table owner (both bypass RLS unless `FORCE ROW LEVEL SECURITY`).

## Regression test shape (any stack)

1. Create user A with an object; create user B.
2. As B: GET, PATCH, DELETE A's object by ID → expect 404, and A's object unchanged afterwards.
3. As B: list/search/export → A's object absent.
4. Anonymous: every non-public route → 401.
One test per route is ideal; a table-driven test over all owned-object routes is the next best.
