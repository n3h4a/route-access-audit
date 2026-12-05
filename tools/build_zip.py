#!/usr/bin/env python3
"""Build dist/route-access-audit.zip: SKILL.md at the zip root, plus scripts and references, ready to share."""
import os
import re
import sys
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SKILL = os.path.join(ROOT, "skill")
OUT = os.path.join(ROOT, "dist", "route-access-audit.zip")
ALLOWED = {".md", ".py", ".json", ".txt"}


def main():
    text = open(os.path.join(SKILL, "SKILL.md"), encoding="utf-8").read()
    front = re.match(r"---\n(.*?)\n---\n", text, re.S)
    if not front or not re.search(r"^name:\s*\S", front.group(1), re.M) or "description:" not in front.group(1):
        sys.exit("SKILL.md needs frontmatter with name and description")
    files = []
    for d, dirs, names in os.walk(SKILL):
        dirs[:] = [x for x in dirs if x != "__pycache__"]
        for n in names:
            full = os.path.join(d, n)
            if os.path.splitext(n)[1] not in ALLOWED:
                sys.exit(f"unexpected file type: {full}")
            if n.endswith(".py") and os.path.getsize(full) > 20_000:
                sys.exit(f"script over the 20 KB guideline: {full}")
            files.append(full)
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    with zipfile.ZipFile(OUT, "w", zipfile.ZIP_DEFLATED) as z:
        for f in sorted(files):
            z.write(f, os.path.relpath(f, SKILL))
    print(f"{OUT}: {len(files)} files, {os.path.getsize(OUT)} bytes")
    for f in sorted(files):
        print("  " + os.path.relpath(f, SKILL))


if __name__ == "__main__":
    main()
