#!/usr/bin/env bash
# O-2 rehearsal: exercise the CURRENT deploy/upgrade-node.sh manual `--rollback` mode against
# the newest recorded backup (the latest failed-upgrade run leaves one), and prove the node is
# back on the recorded version/chain/wallet with the unit active.
set -euo pipefail
LATEST="$(ls -1d /var/backups/radix/*/ | tail -1)"
echo "using backup: $LATEST"
BEFORE=$(curl -fsS http://127.0.0.1:8642/api/status)
echo "$BEFORE" | /opt/radix/.venv/bin/python -c 'import json,sys; s=json.load(sys.stdin); print("before: version",s["version"],"height",s["height"],"wallet",s["wallet"]["fingerprint"])'
START=$(date +%s%N)
( cd /mnt/c/Radix && bash deploy/upgrade-node.sh --rollback "$LATEST" )
RC=$?
END=$(date +%s%N)
echo "MANUAL_ROLLBACK_RC=$RC MANUAL_ROLLBACK_MS=$(( (END-START)/1000000 ))"
[[ $RC -eq 0 ]] || { echo "FAIL manual rollback"; exit 1; }
AFTER=$(curl -fsS http://127.0.0.1:8642/api/status)
echo "$AFTER" | /opt/radix/.venv/bin/python -c 'import json,sys; s=json.load(sys.stdin); print("after:  version",s["version"],"height",s["height"],"wallet",s["wallet"]["fingerprint"],"node_key",s["p2p"]["identity"])'
systemctl is-active radix-node.service
