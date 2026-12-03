"""Link checker: every relative markdown link in the repository must resolve (URL-decoded)."""

from __future__ import annotations

import pathlib
import re
import sys
import urllib.parse

ROOT = pathlib.Path(".").resolve()
LINK = re.compile(r"\]\(([^)\s]+?\.md)(#[^)]*)?\)")

broken = []
checked = 0
for p in ROOT.rglob("*.md"):
    if ".git" in p.parts or "archive" in p.parts or "__pycache__" in p.parts:
        continue
    try:
        text = p.read_text(encoding="utf-8")
    except Exception:
        continue
    for match in LINK.finditer(text):
        target = urllib.parse.unquote(match.group(1))
        if target.startswith(("http://", "https://", "mailto:")):
            continue
        checked += 1
        if not (p.parent / target).resolve().exists():
            broken.append(f"{p.relative_to(ROOT).as_posix()} -> {target}")

print(f"checked {checked} relative markdown links")
if broken:
    print(f"{len(broken)} BROKEN:", file=sys.stderr)
    for b in broken:
        print("  " + b, file=sys.stderr)
    raise SystemExit(1)
print("all resolve")
