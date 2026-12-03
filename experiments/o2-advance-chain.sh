#!/usr/bin/env bash
# O-2 rehearsal: advance the installed chain by two empty blocks (service stopped), then
# start it again and print the resulting status. Rehearsal fixture, not an operator tool.
set -euo pipefail
systemctl stop radix-node.service
runuser -u radix -- env PYTHONPATH=/opt/radix /opt/radix/.venv/bin/python \
    /mnt/c/Radix/experiments/o2-advance-chain.py /var/lib/radix
systemctl start radix-node.service
for _ in $(seq 1 60); do
    if curl -fsS --max-time 1 http://127.0.0.1:8642/api/status >/dev/null 2>&1; then break; fi
    sleep 0.25
done
curl -fsS http://127.0.0.1:8642/api/status > /tmp/o2-status.json
python3 - /tmp/o2-status.json <<'PY'
import json, sys
s = json.load(open(sys.argv[1], encoding="utf-8"))
print("height", s["height"])
print("tip", s["tip"])
print("fresh", s["wallet"]["fresh"])
print("fingerprint", s["wallet"]["fingerprint"])
print("p2p_identity", s["p2p"]["identity"])
PY
