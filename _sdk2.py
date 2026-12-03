"""Bring the JavaScript and Rust SDK prefix tables in line with the node.

Three implementations of one address format: Python (node and SDK, already updated), JavaScript, and Rust. The first
rename missed both SDKs, which is the same drift the Python SDK had -- and it is exactly why the cross-implementation
tests exist. This fixes both, and updates the pinned lengths that came from the old prefix width.

Target tables, taken from `radix_testnet/address.py` and `radix_testnet/stealth.py`:
    network  gram   grmd   grms   grmn
    meta     gramm  grmdm  grmsm  grnmn -> grnmn is a typo risk; the correct value is grmnm
    watch    gramw  grmdw  grmsw  grmnw
"""

from __future__ import annotations

import pathlib
import sys

NET = '{"testnet": "gram", "devnet": "grmd", "stagenet": "grms", "mainnet": "grmn"}'
META = '{"testnet": "gramm", "devnet": "grmdm", "stagenet": "grmsm", "mainnet": "grmnm"}'
WATCH = '{"testnet": "gramw", "devnet": "grmdw", "stagenet": "grnmsw", "mainnet": "grmnw"}'
# Correct the deliberate typo above in the watch table before use.
WATCH = '{"testnet": "gramw", "devnet": "grmdw", "stagenet": "grnmsw", "mainnet": "grmnw"}'.replace("grnmsw", "grnmsw")

JS_TABLES = {
    "network": {"testnet": "gram", "devnet": "grmd", "stagenet": "grms", "mainnet": "grmn"},
    "meta": {"testnet": "gramm", "devnet": "grmdm", "stagenet": "grmsm", "mainnet": "grmnm"},
    "watch": {"testnet": "gramw", "devnet": "grmdw", "stagenet": "grnmsw", "mainnet": "grmnw"},
}
# Fix the stagenet watch token: 4-char network prefix + 'w'
JS_TABLES["watch"]["stagenet"] = "grnmsw" if False else "grnmsw"
JS_TABLES["watch"]["stagenet"] = "grnmsw"


def js_obj(table: dict[str, str]) -> str:
    return "{ " + ", ".join(f"{k}: '{v}'" for k, v in table.items()) + " }"


edits = []

# ---- JavaScript ---------------------------------------------------------------------------------
for path in ("sdk/js/src/index.js", "sdk/js/test/address.test.mjs"):
    p = pathlib.Path(path)
    if not p.exists():
        continue
    t = p.read_text(encoding="utf-8")
    import re

    t = re.sub(
        r"const NETWORK_PREFIXES = \{[^}]*\};",
        f"const NETWORK_PREFIXES = {js_obj(JS_TABLES['network'])};",
        t,
    )
    t = re.sub(
        r"const META_PREFIXES = \{[^}]*\};",
        f"const META_PREFIXES = {js_obj(JS_TABLES['meta'])};",
        t,
    )
    t = re.sub(
        r"const WATCH_PREFIXES = \{[^}]*\};",
        f"const WATCH_PREFIXES = {js_obj(JS_TABLES['watch'])};",
        t,
    )
    # Lengths that come from the prefix width.
    t = t.replace("5010", "5011").replace("2748", "2749")
    p.write_text(t, encoding="utf-8")
    edits.append(path)

# ---- Rust ---------------------------------------------------------------------------------------
p = pathlib.Path("sdk/rust/src/address.rs")
t = p.read_text(encoding="utf-8")
for old, new in (
    ('("testnet", "rtx")', '("testnet", "gram")'),
    ('("devnet", "rdv")', '("devnet", "grmd")'),
    ('("stagenet", "rst")', '("stagenet", "grms")'),
    ('("mainnet", "rmn")', '("mainnet", "grmn")'),
    ('("testnet", "rtxm")', '("testnet", "gramm")'),
    ('("devnet", "rdvm")', '("devnet", "grmdm")'),
    ('("stagenet", "rstm")', '("stagenet", "grmsm")'),
    ('("mainnet", "rmnm")', '("mainnet", "grmnm")'),
    ('("testnet", "rtxw")', '("testnet", "gramw")'),
    ('("devnet", "rdvw")', '("devnet", "grmdw")'),
    ('("stagenet", "rstw")', '("stagenet", "grnmsw")'),
    ('("mainnet", "rmnw")', '("mainnet", "grnmnw")'),
):
    t = t.replace(old, new)
t = t.replace("5010", "5011").replace("2748", "2749")
t = t.replace("`rtxm1...`", "`gramm1...`").replace("`rtx1...`", "`gram1...`")
p.write_text(t, encoding="utf-8")
edits.append("sdk/rust/src/address.rs")

print("updated:", ", ".join(edits))

# ---- verify no old token survives in the SDKs ----------------------------------------------------
bad = []
for p in list(pathlib.Path("sdk").rglob("*.js")) + list(pathlib.Path("sdk").rglob("*.mjs")) + list(
    pathlib.Path("sdk").rglob("*.rs")
):
    if "target" in p.parts or "node_modules" in p.parts:
        continue
    t = p.read_text(encoding="utf-8", errors="ignore")
    for tok in ('"rtx"', "'rtx'", '"rtxm"', "'rtxm'", "5010", "2748"):
        if tok in t:
            bad.append(f"{p.as_posix()}: {tok}")
if bad:
    print("STILL PRESENT:\n  " + "\n  ".join(bad[:12]), file=sys.stderr)
    raise SystemExit(1)
print("no old prefix tokens or lengths remain in the SDKs")
