#!/usr/bin/env bash
# O-2 rehearsal recovery: the first rollback rehearsal hit the unit's StartLimit (the good
# start was refused with "Start request repeated too quickly" before reset-failed was added
# to the rollback path). This clears the failure state and starts the already-restored code.
set -euo pipefail
systemctl reset-failed radix-node.service || true
systemctl start radix-node.service
for _ in $(seq 1 60); do
    if curl -fsS --max-time 1 http://127.0.0.1:8642/api/status >/dev/null 2>&1; then break; fi
    sleep 0.25
done
curl -fsS http://127.0.0.1:8642/api/status -o /tmp/o2-recover-status.json
/opt/radix/.venv/bin/python - <<'PY'
import json
s = json.load(open("/tmp/o2-recover-status.json", encoding="utf-8"))
print("version", s["version"])
print("height", s["height"])
print("tip", s["tip"])
print("wallet", s["wallet"]["fingerprint"], "fresh", s["wallet"]["fresh"])
print("p2p_identity", s["p2p"]["identity"])
PY
systemctl is-active radix-node.service
