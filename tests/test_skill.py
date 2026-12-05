import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPTS = os.path.join(HERE, "..", "skill", "scripts")
sys.path.insert(0, SCRIPTS)
sys.path.insert(0, HERE)

import route_inventory  # noqa: E402
import cross_user_probe  # noqa: E402
import vulnerable_app  # noqa: E402


def routes_for(sub):
    return {(r["method"], r["path"]): r for r in route_inventory.scan(os.path.join(HERE, "fixtures", sub), set())}


class InventoryTest(unittest.TestCase):
    def test_spring(self):
        r = routes_for("spring")
        self.assertEqual(set(r), {("GET", "/api/docs/{docId}"), ("POST", "/api"), ("PUT", "/api/legacy/{id}"),
                                  ("DELETE", "/api/legacy/{id}"), ("DELETE", "/api/admin/users/{userId}")})
        self.assertEqual(r[("GET", "/api/docs/{docId}")]["id_params"], ["docId"])
        self.assertIn("@AuthenticationPrincipal", r[("GET", "/api/docs/{docId}")]["auth_hints"])
        self.assertTrue(r[("POST", "/api")]["takes_body"])
        self.assertIn("@PreAuthorize(\"hasRole('ADMIN')\")", r[("DELETE", "/api/admin/users/{userId}")]["auth_hints"])
        self.assertEqual(r[("PUT", "/api/legacy/{id}")]["auth_hints"], [])

    def test_fastapi(self):
        r = routes_for("fastapi")
        self.assertEqual(set(r), {("GET", "/items/{item_id}"), ("POST", "/items")})
        self.assertTrue(r[("GET", "/items/{item_id}")]["auth_hints"])
        self.assertTrue(r[("POST", "/items")]["takes_body"])
        self.assertFalse(r[("POST", "/items")]["auth_hints"])

    def test_flask(self):
        r = routes_for("flask")
        self.assertEqual(set(r), {("GET", "/files/<int:file_id>"), ("DELETE", "/files/<int:file_id>"),
                                  ("GET", "/files/public/<slug>")})
        self.assertTrue(r[("GET", "/files/<int:file_id>")]["auth_hints"])
        self.assertEqual(r[("GET", "/files/public/<slug>")]["id_params"], ["slug"])

    def test_express(self):
        r = routes_for("express")
        self.assertEqual(set(r), {("GET", "/api/orders/:orderId"), ("POST", "/api/orders")})
        self.assertTrue(r[("GET", "/api/orders/:orderId")]["auth_hints"])
        self.assertTrue(r[("POST", "/api/orders")]["takes_body"])

    def test_nest(self):
        r = routes_for("nest")
        self.assertEqual(set(r), {("GET", "/invoices/:id"), ("PATCH", "/invoices/:id")})
        self.assertTrue(r[("GET", "/invoices/:id")]["auth_hints"])
        self.assertTrue(r[("PATCH", "/invoices/:id")]["takes_body"])

    def test_django(self):
        r = routes_for("django")
        self.assertEqual(set(r), {("ANY", "/accounts/<int:pk>")})
        self.assertEqual(r[("ANY", "/accounts/<int:pk>")]["path_params"], ["pk"])

    def test_markdown_runs(self):
        out = subprocess.run([sys.executable, os.path.join(SCRIPTS, "route_inventory.py"),
                              os.path.join(HERE, "fixtures")], capture_output=True, text=True, check=True).stdout
        self.assertIn("| GET | `/api/docs/{docId}`", out)
        self.assertNotIn("/not/a/route", out)


class ProbeTest(unittest.TestCase):
    def setUp(self):
        vulnerable_app.Handler.data = vulnerable_app.fresh_data()
        self.srv = vulnerable_app.serve()
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.base = f"http://127.0.0.1:{self.srv.server_address[1]}"
        os.environ["RAA_USER_A"] = "Authorization: Bearer token-alice"
        os.environ["RAA_USER_B"] = "Authorization: Bearer token-bob"

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()

    def probe(self, reqs, *extra):
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
            json.dump(reqs, fh)
        args = cross_user_probe.main.__globals__["argparse"].Namespace(
            base=self.base, requests=fh.name, user_a_env="RAA_USER_A", user_b_env="RAA_USER_B",
            allow_writes="--allow-writes" in extra, i_own_this_host=False, timeout=5, delay=0, format="md")
        try:
            return {r["path"]: r for r in cross_user_probe.run(args)}
        finally:
            os.unlink(fh.name)

    def test_reads(self):
        rows = self.probe([
            {"method": "GET", "path": "/docs/d-alice-1", "markers": ["Alice tax return"]},
            {"method": "GET", "path": "/notes/n-alice-1", "markers": ["Alice private note"]},
            {"method": "GET", "path": "/search?q=a", "markers": ["Alice tax return"]},
            {"method": "GET", "path": "/public/x"},
        ])
        self.assertEqual(rows["/docs/d-alice-1"]["b_verdict"], "LEAK")
        self.assertEqual(rows["/docs/d-alice-1"]["anon_verdict"], "OK")
        self.assertEqual(rows["/notes/n-alice-1"]["b_verdict"], "OK")
        self.assertEqual(rows["/search?q=a"]["b_verdict"], "LEAK")
        self.assertEqual(rows["/public/x"]["anon_verdict"], "LEAK")  # identical response: expected for public

    def test_writes_skipped_by_default(self):
        rows = self.probe([{"method": "DELETE", "path": "/docs/d-alice-1"}])
        self.assertEqual(rows, {})
        self.assertIn("d-alice-1", vulnerable_app.Handler.data["docs"])

    def test_write_probe(self):
        rows = self.probe([{"method": "DELETE", "path": "/docs/d-alice-1"}], "--allow-writes")
        row = rows["/docs/d-alice-1"]
        self.assertEqual(row["anon_verdict"], "OK")
        self.assertEqual(row["b_verdict"], "LEAK")        # B's delete went through
        self.assertEqual(row["user_a_status"], 404)       # A's doc is gone: B deleted it

    def test_refuses_public_host(self):
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
            json.dump([], fh)
        p = subprocess.run([sys.executable, os.path.join(SCRIPTS, "cross_user_probe.py"),
                            "--base", "http://93.184.215.14", "--requests", fh.name],
                           capture_output=True, text=True)
        os.unlink(fh.name)
        self.assertNotEqual(p.returncode, 0)
        self.assertIn("not a local address", p.stderr)

    def test_never_prints_credentials(self):
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
            json.dump([{"method": "GET", "path": "/docs/d-alice-1"}], fh)
        p = subprocess.run([sys.executable, os.path.join(SCRIPTS, "cross_user_probe.py"),
                            "--base", self.base, "--requests", fh.name, "--format", "json"],
                           capture_output=True, text=True)
        os.unlink(fh.name)
        self.assertEqual(p.returncode, 1)  # a leak was found
        self.assertNotIn("token-", p.stdout + p.stderr)

    def test_host_kind(self):
        self.assertEqual(cross_user_probe.host_kind("localhost"), "loopback")
        self.assertEqual(cross_user_probe.host_kind("127.0.0.1"), "loopback")
        self.assertEqual(cross_user_probe.host_kind("10.1.2.3"), "private")
        self.assertEqual(cross_user_probe.host_kind("8.8.8.8"), "public")


if __name__ == "__main__":
    unittest.main()
