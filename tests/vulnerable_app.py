"""A tiny local app with known access bugs, used only by the tests."""
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

TOKENS = {"token-alice": "alice", "token-bob": "bob"}


def fresh_data():
    return {
        "docs": {"d-alice-1": {"owner": "alice", "title": "Alice tax return 2025"},
                 "d-bob-1": {"owner": "bob", "title": "Bob lease"}},
        "notes": {"n-alice-1": {"owner": "alice", "text": "Alice private note"}},
    }


class Handler(BaseHTTPRequestHandler):
    data = fresh_data()

    def log_message(self, *a):
        pass

    def user(self):
        auth = self.headers.get("Authorization", "")
        return TOKENS.get(auth[len("Bearer "):].strip() if auth.startswith("Bearer ") else auth.strip())

    def reply(self, code, obj=None):
        body = b"" if obj is None else json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u, parts = self.user(), self.path.split("?")[0].strip("/").split("/")
        if parts[:1] == ["public"]:
            return self.reply(200, {"ok": True})
        if not u:
            return self.reply(401, {"error": "login"})
        if parts[0] == "docs" and len(parts) == 2:          # BUG: no owner check
            d = self.data["docs"].get(parts[1])
            return self.reply(200, d) if d else self.reply(404)
        if parts[0] == "notes" and len(parts) == 2:         # correct: owner check
            n = self.data["notes"].get(parts[1])
            return self.reply(200, n) if n and n["owner"] == u else self.reply(404)
        if parts[0] == "search":                            # BUG: list not filtered by owner
            return self.reply(200, [d["title"] for d in self.data["docs"].values()])
        return self.reply(404)

    def do_DELETE(self):
        u, parts = self.user(), self.path.strip("/").split("/")
        if not u:
            return self.reply(401)
        if parts[0] == "docs" and parts[1] in self.data["docs"]:  # BUG: anyone can delete
            del self.data["docs"][parts[1]]
            return self.reply(204)
        return self.reply(404)


def serve():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    return srv
