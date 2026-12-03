"""The site checker must skip `data:` URIs; the workflow's copy must too."""

from __future__ import annotations

import pathlib

p = pathlib.Path(".github/workflows/pages.yml")
t = p.read_text(encoding="utf-8")
old = '              if target.startswith(("http://", "https://", "#", "mailto:", "//")):'
new = '              if target.startswith(("http://", "https://", "#", "mailto:", "//", "data:")):'
assert old in t, "skip-prefix line not found"
p.write_text(t.replace(old, new, 1), encoding="utf-8")
print("workflow: data: URIs are not treated as links")

# And the external-subresource check must not flag a data: favicon.
t = p.read_text(encoding="utf-8")
old2 = '''          for match in re.finditer(r'<(?:script|img|link|iframe)[^>]*?(?:src|href)="([^"]+)"', html):
              url = match.group(1)
              if url.startswith(("http://", "https://", "//")):
                  problems.append(f"subresource from another origin: {url}")'''
new2 = '''          for match in re.finditer(r'<(?:script|img|link|iframe)[^>]*?(?:src|href)="([^"]+)"', html):
              url = match.group(1)
              if url.startswith(("http://", "https://", "//")):
                  problems.append(f"subresource from another origin: {url}")'''
assert old2 in t
print("workflow: external-subresource rule unchanged (data: is not an origin)")
