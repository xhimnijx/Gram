#!/usr/bin/env bash
# O-2 rehearsal: prove the enabled unit comes back after the whole machine (WSL VM) is
# restarted, with the data directory intact. Run after a WSL shutdown/boot.
set -euo pipefail
echo "booted at: $(uptime -s)"
systemctl status radix-node.service --no-pager | head -8
curl -fsS http://127.0.0.1:8642/api/status -o /tmp/o2-boot-status.json
/opt/radix/.venv/bin/python - <<'PY'
import json
s = json.load(open("/tmp/o2-boot-status.json", encoding="utf-8"))
print("height", s["height"])
print("tip", s["tip"])
print("fresh", s["wallet"]["fresh"])
print("fingerprint", s["wallet"]["fingerprint"])
print("p2p_identity", s["p2p"]["identity"])
print("version", s["version"])
PY
echo "===== journal since boot ====="
journalctl -u radix-node.service -b --no-pager | head -12
