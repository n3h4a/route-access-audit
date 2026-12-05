#!/usr/bin/env python3
"""List every HTTP route in a codebase, with the hints an access audit needs.

Read-only and offline: it reads source files and prints JSON or a Markdown table.
It makes no network calls and changes no files. Python 3.8+, standard library only.

Frameworks: Spring (Java/Kotlin), FastAPI, Flask, Django, Express, NestJS.

Usage:
    python3 route_inventory.py PATH [--format md|json] [--exclude DIR ...]
"""
import argparse
import json
import os
import re
import sys

SKIP_DIRS = {".git", "node_modules", "build", "target", "dist", "out", ".venv", "venv",
             "__pycache__", ".next", ".gradle", ".idea", "coverage", "vendor", "site-packages"}
TEST_HINT = re.compile(r"(^|/)(tests?|__tests__|spec|e2e)(/|$)|(Test|Tests|IT|Spec)\.(java|kt)$|"
                       r"(^|/)test_[^/]*\.py$|_test\.py$|\.(test|spec)\.[jt]sx?$")
ID_NAME = re.compile(r"(^|_)(id|uuid|guid|key|slug|pk)$|Id$|Uuid$|Key$", re.I)

# Words near a route that suggest who may call it. Hints only: the agent must read the code.
AUTH_HINTS = [
    r"@PreAuthorize\((?:[^()]|\([^()]*\))*\)", r"@PostAuthorize\((?:[^()]|\([^()]*\))*\)", r"@Secured\((?:[^()]|\([^()]*\))*\)", r"@RolesAllowed\((?:[^()]|\([^()]*\))*\)",
    r"@AuthenticationPrincipal", r"@CurrentUser\w*", r"\bPrincipal\b", r"\bAuthentication\b",
    r"Depends\(\s*\w*(user|auth|token|login|session|verify|require)\w*", r"Security\(",
    r"@\w*login_required", r"@\w*permission\w*", r"@\w*(auth|jwt|token)\w*_required",
    r"\bcurrent_user\b", r"\brequest\.user\b", r"IsAuthenticated", r"\bpermission_classes\b",
    r"@UseGuards\((?:[^()]|\([^()]*\))*\)", r"\b(requireAuth|isAuthenticated|ensureAuth\w*|authenticate\w*|"
    r"passport\.authenticate|verifyToken|checkJwt|requireUser|protect|authorize\w*)\b",
    r"\breq\.user\b",
]
AUTH_RE = re.compile("|".join(AUTH_HINTS), re.I)
PUBLIC_RE = re.compile(r"@(PermitAll|AllowAnonymous|Public)\b|\bpermitAll\b|AllowAny|@public_route", re.I)

HTTP = ["get", "post", "put", "patch", "delete", "head", "options"]


def norm(*parts):
    path = "/".join(p.strip("/") for p in parts if p and p.strip("/"))
    return "/" + path if path else "/"


def first_string(text):
    m = re.search(r"""["']([^"']*)["']""", text)
    return m.group(1) if m else ""


def all_strings(text):
    return re.findall(r"""["']([^"']*)["']""", text)


def path_params(path):
    names = re.findall(r"\{(\w+)(?::[^}]*)?\}", path)            # Spring, FastAPI
    names += re.findall(r"<(?:\w+:)?(\w+)>", path)              # Flask, Django
    names += re.findall(r"(?<![<\w]):(\w+)", re.sub(r"<[^>]*>", "", path))  # Express, Nest
    names += re.findall(r"\(\?P<(\w+)>", path)                  # Django re_path
    return list(dict.fromkeys(names))


def line_of(text, idx):
    return text.count("\n", 0, idx) + 1


def window(lines, lineno, before=6, after=12):
    return "\n".join(lines[max(0, lineno - 1 - before): lineno - 1 + after])


def hints(text):
    found = []
    for m in AUTH_RE.finditer(text):
        h = re.sub(r"\s+", " ", m.group(0))[:80]
        if h not in found:
            found.append(h)
    return found


def route(method, path, file, line, handler, ctx, body_param=False):
    params = path_params(path)
    return {
        "method": method.upper(), "path": path, "file": file, "line": line, "handler": handler,
        "path_params": params,
        "id_params": [p for p in params if ID_NAME.search(p)] or ([params[-1]] if params else []),
        "takes_body": body_param,
        "auth_hints": hints(ctx),
        "public_hint": bool(PUBLIC_RE.search(ctx)),
    }


# ---------- Spring (Java / Kotlin) ----------
SPRING_MAP = re.compile(r"@(Get|Post|Put|Patch|Delete|Request)Mapping\b(\s*\((?:[^()]|\([^()]*\))*\))?")


def mapping_paths(args):
    if not args:
        return [""]
    inner = args.strip()[1:-1]
    m = re.search(r"\b(?:value|path)\s*=\s*(\{[^}]*\}|\"[^\"]*\")", inner)
    if m:
        return all_strings(m.group(1)) or [""]
    if inner.strip().startswith(("\"", "{")):
        head = re.match(r"\s*(\{[^}]*\}|\"[^\"]*\")", inner)
        return all_strings(head.group(1)) if head else [""]
    return [""]


def scan_spring(text, rel):
    out, lines = [], text.splitlines()
    cls = re.search(r"\b(class|interface)\s+\w+", text)
    prefix, class_ctx, body_start = [""], "", 0
    if cls:
        head = text[:cls.start()]
        # Class-level annotations (e.g. @PreAuthorize on the class) cover every method.
        class_ctx = "\n".join(x for x in head.splitlines() if x.strip().startswith("@"))
        brace = text.find("{", cls.end())
        body_start = brace + 1 if brace >= 0 else cls.end()
        for m in SPRING_MAP.finditer(head):
            if m.group(1) == "Request":
                prefix = mapping_paths(m.group(2))
    for m in SPRING_MAP.finditer(text):
        if cls and m.start() < cls.start():
            continue
        kind, args = m.group(1), m.group(2)
        if kind == "Request":
            methods = re.findall(r"RequestMethod\.(\w+)", args or "") or ["ANY"]
        else:
            methods = [kind]
        rest = text[m.end():m.end() + 1500]
        sig = re.search(r"(?:fun\s+|[\w<>\[\],.?\s]+\s)(\w+)\s*\(", rest)
        handler = sig.group(1) if sig else "?"
        paren = rest[sig.end() - 1:] if sig else ""
        depth, end = 0, 0
        for i, ch in enumerate(paren):
            depth += ch == "("
            depth -= ch == ")"
            if depth == 0 and i:
                end = i
                break
        params = paren[:end + 1]
        lineno = line_of(text, m.start())
        # Only this method's own annotations and parameters: from the end of the previous
        # member ('}' or ';') to the end of the parameter list. Never a neighbour's.
        start = max(text.rfind("}", 0, m.start()), text.rfind(";", 0, m.start()), body_start - 1) + 1
        ctx = class_ctx + "\n" + text[start:m.start()] + m.group(0) + rest[:sig.start() if sig else 0] + params
        for p in prefix:
            for sub in mapping_paths(args):
                for meth in methods:
                    out.append(route(meth, norm(p, sub), rel, lineno, handler, ctx, "@RequestBody" in params))
    return out


# ---------- FastAPI / Flask (Python) ----------
PY_DECOR = re.compile(r"@(\w+)\.(get|post|put|patch|delete|head|options|route|api_route)\s*\((.*?)\)\s*\n"
                      r"(?:[ \t]*@[^\n]*\n)*\s*(?:async\s+)?def\s+(\w+)\s*\(", re.S)


def scan_python(text, rel):
    out, lines = [], text.splitlines()
    prefixes, router_ctx = {}, {}
    for m in re.finditer(r"(\w+)\s*=\s*(?:APIRouter|Blueprint|FastAPI)\s*\((.*?)\)\s*\n", text, re.S):
        pm = re.search(r"(?:prefix|url_prefix)\s*=\s*[\"']([^\"']*)", m.group(2))
        prefixes[m.group(1)] = pm.group(1) if pm else ""
        router_ctx[m.group(1)] = m.group(2)  # router-wide dependencies apply to every route on it
    for m in PY_DECOR.finditer(text):
        obj, verb, args, handler = m.groups()
        if verb in ("route", "api_route"):
            mm = re.search(r"methods\s*=\s*[\[(]([^\])]*)", args)
            methods = [s.upper() for s in all_strings(mm.group(1))] if mm else ["GET"]
        else:
            methods = [verb]
        lineno = line_of(text, m.start())
        sig_end = text.find(":\n", m.end())
        sig = text[m.end():sig_end if sig_end > 0 else m.end() + 600]
        body = re.search(r":\s*(?!str|int|float|bool|UUID|uuid)[A-Z]\w*(?:Request|In|Create|Update|Body|Schema|Payload)\b"
                         r"|UploadFile|\bFile\(|\bForm\(|\bBody\(", sig)
        nxt = re.search(r"\n(?=@|def |async def |class )", text[m.end():])
        func = text[m.end():m.end() + (nxt.start() if nxt else 3000)]
        ctx = "\n".join(lines[max(0, lineno - 3):lineno - 1]) + "\n" + m.group(0) + func + "\n" + router_ctx.get(obj, "")
        for meth in methods:
            out.append(route(meth, norm(prefixes.get(obj, ""), first_string(args)), rel, lineno, handler, ctx,
                             bool(body) or "request.json" in ctx or "get_json" in ctx))
    # Django urls.py
    if re.search(r"\b(path|re_path|url)\s*\(", text) and "urlpatterns" in text:
        for m in re.finditer(r"\b(path|re_path|url)\s*\(\s*r?[\"']([^\"']*)[\"']\s*,\s*([\w.]+(?:\.as_view\(\))?)", text):
            if m.group(3).startswith("include"):
                continue
            lineno = line_of(text, m.start())
            out.append(route("ANY", norm(m.group(2).lstrip("^").rstrip("$")), rel, lineno, m.group(3),
                             window(lines, lineno, 1, 1)))
    return out


# ---------- Express / NestJS (JS / TS) ----------
EXPRESS = re.compile(r"\b(\w+)\.(get|post|put|patch|delete|all)\s*\(\s*([\"'`])([^\"'`]*)\3")
NEST_CTRL = re.compile(r"@Controller\s*\(\s*(?:[\"']([^\"']*)[\"']|\{[^}]*path\s*:\s*[\"']([^\"']*)[\"'][^}]*\})?\s*\)")
NEST_ROUTE = re.compile(r"@(Get|Post|Put|Patch|Delete|All)\s*\(\s*(?:[\"']([^\"']*)[\"'])?\s*\)")


def scan_js(text, rel):
    out, lines = [], text.splitlines()
    ctrl = NEST_CTRL.search(text)
    if ctrl:
        base = ctrl.group(1) or ctrl.group(2) or ""
        for m in NEST_ROUTE.finditer(text):
            lineno = line_of(text, m.start())
            rest = text[m.end():m.end() + 800]
            h = re.search(r"(?:async\s+)?(\w+)\s*\(", rest)
            ctx = window(lines, lineno, 8, 10)
            out.append(route(m.group(1), norm(base, m.group(2) or ""), rel, lineno, h.group(1) if h else "?",
                             ctx, "@Body(" in rest[:400]))
        return out
    mounts = {}
    for m in re.finditer(r"\.use\s*\(\s*[\"']([^\"']+)[\"']\s*,\s*(?:[\w,\s()]*,\s*)?(\w+)\s*\)", text):
        mounts[m.group(2)] = m.group(1)
    for m in EXPRESS.finditer(text):
        obj, verb, _, path = m.groups()
        if obj in ("axios", "http", "https", "fetch", "client", "api", "request", "supertest", "agent",
                   "map", "params", "query", "headers", "cache", "store", "localStorage", "res", "response"):
            continue
        if not path.startswith("/"):
            continue
        lineno = line_of(text, m.start())
        call = text[m.start():m.start() + 600]
        ctx = window(lines, lineno, 3, 3) + "\n" + call
        out.append(route("ANY" if verb == "all" else verb, norm(mounts.get(obj, ""), path), rel, lineno,
                         "inline", ctx, "req.body" in text[m.start():m.start() + 3000]))
    return out


SCANNERS = {".java": scan_spring, ".kt": scan_spring, ".py": scan_python,
            ".js": scan_js, ".mjs": scan_js, ".cjs": scan_js, ".ts": scan_js}


def scan(root, excludes, include_tests=False):
    routes = []
    for d, dirs, files in os.walk(root):
        dirs[:] = sorted(x for x in dirs if x not in SKIP_DIRS and not x.startswith(".")
                         and os.path.join(d, x) not in excludes)
        for f in sorted(files):
            ext = os.path.splitext(f)[1]
            if ext not in SCANNERS or f.endswith((".d.ts", ".min.js")):
                continue
            full = os.path.join(d, f)
            rel = os.path.relpath(full, root).replace(os.sep, "/")
            if not include_tests and TEST_HINT.search(rel):
                continue
            try:
                if os.path.getsize(full) > 1_000_000:
                    continue
                with open(full, encoding="utf-8", errors="replace") as fh:
                    text = fh.read()
            except OSError:
                continue
            routes.extend(SCANNERS[ext](text, rel))
    for r in routes:
        r["needs_owner_check"] = bool(r["id_params"]) or (r["takes_body"] and r["method"] != "GET")
    return routes


def to_md(routes):
    rows = ["| # | Method | Path | Handler | File | ID params | Auth hints | Owner check needed? |",
            "|---|---|---|---|---|---|---|---|"]
    for i, r in enumerate(routes, 1):
        auth = ", ".join(r["auth_hints"]) or ("public?" if r["public_hint"] else "**none found**")
        rows.append("| {} | {} | `{}` | `{}` | `{}:{}` | {} | {} | {} |".format(
            i, r["method"], r["path"], r["handler"], r["file"], r["line"],
            ", ".join(r["id_params"]) or "-", auth.replace("|", "\\|"),
            "yes" if r["needs_owner_check"] else "check"))
    n = len(routes)
    flagged = sum(r["needs_owner_check"] for r in routes)
    noauth = sum(not r["auth_hints"] for r in routes)
    rows.append("")
    rows.append(f"{n} routes; {flagged} take an object ID or a body; {noauth} show no auth hint nearby "
                "(may still be covered by global config: check it).")
    return "\n".join(rows)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("path")
    ap.add_argument("--format", choices=["md", "json"], default="md")
    ap.add_argument("--exclude", action="append", default=[], help="directory to skip (repeatable)")
    ap.add_argument("--include-tests", action="store_true")
    a = ap.parse_args(argv)
    root = os.path.abspath(a.path)
    if not os.path.isdir(root):
        sys.exit(f"not a directory: {a.path}")
    excludes = {os.path.join(root, e) if not os.path.isabs(e) else e for e in a.exclude}
    routes = scan(root, excludes, a.include_tests)
    routes.sort(key=lambda r: (r["path"], r["method"]))
    print(json.dumps(routes, indent=2) if a.format == "json" else to_md(routes))


if __name__ == "__main__":
    main()
