#!/usr/bin/env python3
"""Replay one user's requests as a second user and as nobody, and report what leaks.

The only network calls it makes are to the base URL you give it. It refuses any host that
is not local (localhost, 127.x, ::1, *.localhost, private 10/172.16-31/192.168 ranges)
unless you pass --i-own-this-host. It sends only GET, HEAD and OPTIONS unless you pass
--allow-writes, and writes are refused on non-loopback hosts even then.
Credentials are read from environment variables and never printed.
Python 3.8+, standard library only.

Requests file (JSON): a list of objects, each made from user A's own data:
  [{"method": "GET", "path": "/api/v1/documents/7f3c...", "markers": ["7f3c...", "Thyroid panel"]},
   {"method": "PATCH", "path": "/api/v1/notes/42", "body": {"title": "probe"}}]
"markers" are strings unique to user A (IDs, names, filenames). If one shows up in a response
to user B or to an anonymous caller, that is a leak even when the status code looks harmless.

Usage:
  export RAA_USER_A='Authorization: Bearer <token-of-user-A>'
  export RAA_USER_B='Cookie: session=<session-of-user-B>'
  python3 cross_user_probe.py --base http://localhost:8080 --requests reqs.json [--format md|json]
"""
import argparse
import difflib
import ipaddress
import json
import os
import socket
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

SAFE = {"GET", "HEAD", "OPTIONS"}
MAX_BODY = 200_000


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


OPENER = urllib.request.build_opener(NoRedirect, urllib.request.ProxyHandler({}))


def host_kind(host):
    """Return 'loopback', 'private' or 'public' for a hostname."""
    h = (host or "").strip("[]").lower()
    if h == "localhost" or h.endswith(".localhost"):
        return "loopback"
    try:
        addrs = {ai[4][0] for ai in socket.getaddrinfo(h, None)}
    except socket.gaierror:
        return "public"
    kinds = set()
    for a in addrs:
        ip = ipaddress.ip_address(a.split("%")[0])
        kinds.add("loopback" if ip.is_loopback else "private" if ip.is_private else "public")
    if kinds == {"loopback"}:
        return "loopback"
    return "public" if "public" in kinds else "private"


def header_from_env(name):
    if not name:
        return None
    val = os.environ.get(name)
    if not val:
        sys.exit(f"environment variable {name} is empty or not set")
    if ":" not in val:
        sys.exit(f"{name} must look like 'Header-Name: value'")
    k, v = val.split(":", 1)
    return k.strip(), v.strip()


def send(base, req, header, timeout):
    url = base.rstrip("/") + "/" + req["path"].lstrip("/")
    data, headers = None, {"Accept": "application/json, */*", "User-Agent": "route-access-audit-probe"}
    if "body" in req and req["body"] is not None:
        data = json.dumps(req["body"]).encode() if not isinstance(req["body"], str) else req["body"].encode()
        headers["Content-Type"] = req.get("content_type", "application/json")
    for k, v in (req.get("headers") or {}).items():
        headers[k] = v
    if header:
        headers[header[0]] = header[1]
    r = urllib.request.Request(url, data=data, method=req.get("method", "GET").upper(), headers=headers)
    t = time.time()
    try:
        with OPENER.open(r, timeout=timeout) as resp:
            return resp.status, resp.read(MAX_BODY).decode("utf-8", "replace"), round((time.time() - t) * 1000)
    except urllib.error.HTTPError as e:
        try:
            body = e.read(MAX_BODY).decode("utf-8", "replace")
        except Exception:
            body = ""
        return e.code, body, round((time.time() - t) * 1000)
    except (urllib.error.URLError, OSError) as e:
        return 0, f"connection error: {e}", 0


def canon(body):
    try:
        return json.dumps(json.loads(body), sort_keys=True)
    except ValueError:
        return body


def similar(a, b):
    a, b = canon(a), canon(b)
    if not a and not b:
        return 1.0
    return difflib.SequenceMatcher(None, a[:20000], b[:20000], autojunk=False).quick_ratio()


def judge(base_status, base_body, status, body, markers):
    """Verdict for one replay against user A's baseline."""
    hits = [m for m in markers if m and m in body]
    if hits:
        return "LEAK", "user A's marker in response: " + ", ".join(hits[:3])
    if status == 0:
        return "ERROR", body[:120]
    if status in (401, 403, 404):
        return "OK", f"refused with {status}"
    if 300 <= status < 400:
        return "REVIEW", f"redirect {status}: check where it goes"
    if 200 <= status < 300:
        if not (200 <= base_status < 300):
            return "REVIEW", f"user A got {base_status} but this caller got {status}"
        sim = similar(base_body, body)
        if sim >= 0.9 and len(canon(body)) > 2:
            return "LEAK", f"same response as user A ({sim:.0%} alike)"
        if len(canon(body)) <= 2:
            return "REVIEW", f"{status} with empty body: did it act on user A's object?"
        return "REVIEW", f"{status}, response {sim:.0%} like user A's: read it"
    if status == 400 or status == 422:
        return "REVIEW", f"{status}: validation ran before the ownership check?"
    return "REVIEW", f"status {status}"


def run(a):
    parsed = urllib.parse.urlparse(a.base)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        sys.exit("--base must be an http(s) URL")
    kind = host_kind(parsed.hostname)
    if kind == "public" and not a.i_own_this_host:
        sys.exit(f"refusing {parsed.hostname}: not a local address. Run your app locally, or pass "
                 "--i-own-this-host if it is a test server you own (never production).")
    with open(a.requests, encoding="utf-8") as fh:
        reqs = json.load(fh)
    if not isinstance(reqs, list):
        sys.exit("requests file must hold a JSON list")
    writes = [r for r in reqs if r.get("method", "GET").upper() not in SAFE]
    if writes and not a.allow_writes:
        print(f"skipping {len(writes)} write request(s); pass --allow-writes to include them", file=sys.stderr)
        reqs = [r for r in reqs if r not in writes]
    if writes and a.allow_writes and kind != "loopback":
        sys.exit("--allow-writes only works against localhost / 127.0.0.1 / ::1")
    ua, ub = header_from_env(a.user_a_env), header_from_env(a.user_b_env)
    results = []
    for r in reqs:
        method = r.get("method", "GET").upper()
        markers = r.get("markers") or []
        row = {"method": method, "path": r["path"]}
        # Writes: probe as B and anonymous first, then confirm A still has access.
        order = ["anon", "b", "a"] if method not in SAFE else ["a", "b", "anon"]
        got = {}
        for who in order:
            hdr = {"a": ua, "b": ub, "anon": None}[who]
            got[who] = send(a.base, r, hdr, a.timeout)
            time.sleep(a.delay)
        sa, ba, _ = got["a"]
        row["user_a_status"] = sa
        for who in ("b", "anon"):
            st, body, ms = got[who]
            if method not in SAFE and 200 <= st < 300:
                # Writes run before user A's check, so A's status shows what the write did.
                if not (200 <= sa < 300):
                    verdict, why = "LEAK", (f"{method} accepted ({st}); afterwards user A got {sa}: "
                                            "A's object was changed or removed")
                else:
                    verdict, why = "REVIEW", f"{method} accepted ({st}): check whether A's object changed"
            else:
                verdict, why = judge(sa, ba, st, body, markers)
            row[who + "_status"], row[who + "_verdict"], row[who + "_why"] = st, verdict, why
        if not (200 <= sa < 300) and method in SAFE:
            row["note"] = "user A could not read this: fix the request before trusting the row"
        results.append(row)
    return results


def to_md(rows):
    out = ["| # | Method | Path | User A | User B | Verdict (B) | Anonymous | Verdict (anon) | Why |",
           "|---|---|---|---|---|---|---|---|---|"]
    for i, r in enumerate(rows, 1):
        why = "; ".join(x for x in (r["b_why"], r["anon_why"], r.get("note", "")) if x)
        out.append(f"| {i} | {r['method']} | `{r['path']}` | {r['user_a_status']} | {r['b_status']} | "
                   f"**{r['b_verdict']}** | {r['anon_status']} | **{r['anon_verdict']}** | {why.replace('|', '/')} |")
    leaks = sum("LEAK" in (r["b_verdict"], r["anon_verdict"]) for r in rows)
    review = sum("REVIEW" in (r["b_verdict"], r["anon_verdict"]) for r in rows)
    out.append("")
    out.append(f"{len(rows)} requests: {leaks} leak, {review} to review by hand.")
    return "\n".join(out)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--base", required=True, help="e.g. http://localhost:8080")
    ap.add_argument("--requests", required=True, help="JSON file of user A's requests")
    ap.add_argument("--user-a-env", default="RAA_USER_A", help="env var holding user A's auth header")
    ap.add_argument("--user-b-env", default="RAA_USER_B", help="env var holding user B's auth header")
    ap.add_argument("--allow-writes", action="store_true", help="also send POST/PUT/PATCH/DELETE (loopback only)")
    ap.add_argument("--i-own-this-host", action="store_true", help="allow a non-local test host you own")
    ap.add_argument("--timeout", type=float, default=10)
    ap.add_argument("--delay", type=float, default=0.05, help="seconds between requests")
    ap.add_argument("--format", choices=["md", "json"], default="md")
    a = ap.parse_args(argv)
    rows = run(a)
    print(json.dumps(rows, indent=2) if a.format == "json" else to_md(rows))
    sys.exit(1 if any("LEAK" in (r["b_verdict"], r["anon_verdict"]) for r in rows) else 0)


if __name__ == "__main__":
    main()
