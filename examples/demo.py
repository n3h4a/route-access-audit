#!/usr/bin/env python3
"""Run the live probe against a small local app with known access bugs.

Starts tests/vulnerable_app.py on a random localhost port, replays Alice's requests as
Bob and as nobody, and prints the probe's table. Nothing leaves your machine.

    python3 examples/demo.py
"""
import json
import os
import subprocess
import sys
import tempfile
import threading

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tests"))
import vulnerable_app  # noqa: E402

REQUESTS = [
    {"method": "GET", "path": "/docs/d-alice-1", "markers": ["Alice tax return"]},
    {"method": "GET", "path": "/notes/n-alice-1", "markers": ["Alice private note"]},
    {"method": "GET", "path": "/search?q=tax", "markers": ["Alice tax return"]},
    {"method": "DELETE", "path": "/docs/d-alice-1"},
]


def main():
    srv = vulnerable_app.serve()
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "requests.json")
        with open(path, "w") as fh:
            json.dump(REQUESTS, fh)
        env = dict(os.environ, RAA_USER_A="Authorization: Bearer token-alice",
                   RAA_USER_B="Authorization: Bearer token-bob")
        probe = os.path.join(ROOT, "skill", "scripts", "cross_user_probe.py")
        result = subprocess.run([sys.executable, probe, "--base", base, "--requests", path, "--allow-writes"],
                                env=env, capture_output=True, text=True)
    srv.shutdown()
    print(result.stdout, end="")
    print(result.stderr, end="", file=sys.stderr)


if __name__ == "__main__":
    main()
