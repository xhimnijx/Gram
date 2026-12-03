#!/usr/bin/env bash
# O-2 test design check: does `systemd-analyze verify` accept the unit when the only missing
# thing (the /opt/radix venv) is substituted for /bin/true? This is what tests/test_packaging.py
# does on CI, where /opt/radix does not exist.
set -euo pipefail
src=/mnt/c/Radix/deploy/radix-node.service
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
python3 - "$src" "$tmp/radix-node.service" <<'PY'
import re, sys
text = open(sys.argv[1], encoding="utf-8").read()
text = re.sub(r"(?ms)^ExecStart=.*?(?=^[A-Za-z])", "ExecStart=/bin/true\n", text)
open(sys.argv[2], "w", encoding="utf-8").write(text)
PY
echo "---- effective ExecStart ----"
grep -n '^ExecStart' "$tmp/radix-node.service"
echo "---- systemd-analyze verify ----"
systemd-analyze verify "$tmp/radix-node.service"
echo "VERIFY_RC=$?"
