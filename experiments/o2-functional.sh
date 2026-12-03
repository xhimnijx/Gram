#!/usr/bin/env bash
# O-2 rehearsal: functional operations under the hardened unit, and a timed restart that
# must preserve the chain and the wallet. Run inside the Ubuntu rehearsal VM.
#
# A fresh single-machine node has no funds, so `/api/mine` correctly refuses "nothing to
# mine" (docs/RUNBOOKS.md section 1). The chain was advanced by two empty blocks with the
# service stopped (experiments/o2-advance-chain.sh) so that this script can prove a
# restart and an upgrade preserve a real, non-genesis chain.
set -euo pipefail
PY=/opt/radix/.venv/bin/python
CLI=(-m radix_testnet.cli --backend python)
cd /opt/radix

status_field() {
    curl -fsS http://127.0.0.1:8642/api/status | "$PY" -c "import json,sys; s=json.load(sys.stdin); print(s$1)"
}

HEIGHT_BEFORE="$(status_field '["height"]')"
TIP_BEFORE="$(status_field '["tip"]')"
FINGERPRINT_BEFORE="$(status_field '["wallet"]["fingerprint"]')"
NODEKEY_BEFORE="$(status_field '["p2p"]["identity"]')"
echo "===== baseline: height=$HEIGHT_BEFORE tip=$TIP_BEFORE wallet=$FINGERPRINT_BEFORE"

echo
echo "===== a real runtime write through the node's HTTP API, under ProtectSystem=strict"
/usr/bin/time -f "settings write wall %e s" "$PY" "${CLI[@]}" settings --set o2_rehearsal=true
stat -c "%a %U:%G %n" /var/lib/radix/settings.json
grep -o '"o2_rehearsal": true' /var/lib/radix/settings.json

echo
echo "===== restart under the hardening (timed)"
START=$(date +%s%N)
systemctl restart radix-node.service
for _ in $(seq 1 120); do
    if curl -fsS --max-time 1 http://127.0.0.1:8642/api/status >/dev/null 2>&1; then break; fi
    sleep 0.25
done
END=$(date +%s%N)
echo "restart+ready: $(( (END-START)/1000000 )) ms"

HEIGHT_AFTER="$(status_field '["height"]')"
TIP_AFTER="$(status_field '["tip"]')"
FINGERPRINT_AFTER="$(status_field '["wallet"]["fingerprint"]')"
FRESH_AFTER="$(status_field '["wallet"]["fresh"]')"
NODEKEY_AFTER="$(status_field '["p2p"]["identity"]')"
echo "===== after restart: height=$HEIGHT_AFTER tip=$TIP_AFTER wallet=$FINGERPRINT_AFTER fresh=$FRESH_AFTER"
[[ "$HEIGHT_BEFORE" == "$HEIGHT_AFTER" ]] || { echo "FAIL height changed"; exit 1; }
[[ "$TIP_BEFORE" == "$TIP_AFTER" ]] || { echo "FAIL tip changed"; exit 1; }
[[ "$FINGERPRINT_BEFORE" == "$FINGERPRINT_AFTER" ]] || { echo "FAIL wallet changed"; exit 1; }
[[ "$NODEKEY_BEFORE" == "$NODEKEY_AFTER" ]] || { echo "FAIL node key changed"; exit 1; }
[[ "$FRESH_AFTER" == "False" ]] || { echo "FAIL wallet reports fresh after restart"; exit 1; }
echo "===== PASS: chain, wallet and node key survived a restart under the hardening"

echo
echo "===== chain_tool check (timed)"
START=$(date +%s%N)
runuser -u radix -- "$PY" /opt/radix/scripts/chain_tool.py check /var/lib/radix
END=$(date +%s%N)
echo "chain_tool check: $(( (END-START)/1000000 )) ms"

echo
echo "===== chain_tool backup (timed)"
START=$(date +%s%N)
runuser -u radix -- "$PY" /opt/radix/scripts/chain_tool.py backup /var/lib/radix /tmp/o2-functional-snapshot.db
END=$(date +%s%N)
echo "chain_tool backup: $(( (END-START)/1000000 )) ms"
ls -l /tmp/o2-functional-snapshot.db

echo
echo "===== version reported by the CLI"
"$PY" "${CLI[@]}" --version

echo
echo "===== security exposure score (number and grade)"
systemd-analyze security radix-node.service --no-pager 2>&1 | grep -E "Overall exposure|→" | head -3
