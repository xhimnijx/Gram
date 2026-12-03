#!/usr/bin/env bash
# O-2 test design check: the exact substitution tests/test_packaging.py performs so
# `systemd-analyze verify` is meaningful on a CI runner that has no /opt/radix and no radix
# user: ExecStart -> /bin/true, User/Group -> nobody/nogroup (present on Ubuntu runners).
set -euo pipefail
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
python3 - "$tmp/radix-node.service" <<'PY'
import re, sys
text = open("/mnt/c/Radix/deploy/radix-node.service", encoding="utf-8").read()
text = re.sub(r"(?m)^ExecStart=.*$", "ExecStart=/bin/true", text)
text = text.replace("\n    --data-dir", "\n# removed: --data-dir")
text = re.sub(r"(?m)^User=radix$", "User=nobody", text)
text = re.sub(r"(?m)^Group=radix$", "Group=nogroup", text)
open(sys.argv[1], "w", encoding="utf-8").write(text)
PY
grep -nE '^(ExecStart|User|Group)=' "$tmp/radix-node.service"
systemd-analyze verify "$tmp/radix-node.service"
echo "VERIFY_RC=$?"
