package x;
@RestController
@RequestMapping(value = "/api")
public class DocController {
    @GetMapping("/docs/{docId}")
    public Doc get(@AuthenticationPrincipal User u, @PathVariable Long docId) { return null; }
    @PostMapping
    public Doc create(@RequestBody DocIn in) { return null; }
    @RequestMapping(path = "/legacy/{id}", method = {RequestMethod.PUT, RequestMethod.DELETE})
    public void legacy(@PathVariable String id) {}
    @PreAuthorize("hasRole('ADMIN')")
    @DeleteMapping(value = "/admin/users/{userId}")
    public void wipe(@PathVariable UUID userId) {}
}
