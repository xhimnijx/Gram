#!/usr/bin/env bash
# O-2 rehearsal: time the FAILED-upgrade path with the fast-failure detection, and prove the
# automatic rollback still restores the previous version and chain. The current install must
# be the simulated v0.2.0 and /tmp/radix-v2, /tmp/radix-v3 must exist from o2-upgrade.sh.
set -euo pipefail
status_field() {
    curl -fsS http://127.0.0.1:8642/api/status | /opt/radix/.venv/bin/python -c "import json,sys; s=json.load(sys.stdin); print(s$1)"
}
ms_between() { echo $(( ($2 - $1) / 1000000 )); }

# WSL clears /tmp when the VM shuts down; rebuild the rehearsal trees from the Windows
# working tree if needed (the installed /opt/radix and /var/lib/radix survive).
if [[ ! -d /tmp/radix-v2 ]]; then
    mkdir -p /tmp/radix-v2
    rsync -a --exclude '.git/' --exclude 'proof_rust/' --exclude 'sdk/' --exclude 'build/' \
        --exclude 'dist/' --exclude 'android/' --exclude 'studies/' --exclude '.dsh-pdf-reader/' \
        --exclude '*.egg-info/' --exclude '__pycache__/' --exclude '.pytest_cache/' \
        /mnt/c/Radix/ /tmp/radix-v2/
    sed -i 's/^__version__ = "0\.1\.0"$/__version__ = "0.2.0"/' /tmp/radix-v2/radix_testnet/__init__.py
    chmod 755 /tmp/radix-v2/deploy/upgrade-node.sh /tmp/radix-v2/deploy/install-node.sh
    chmod 644 /tmp/radix-v2/deploy/radix-node.service /tmp/radix-v2/deploy/radix-node.sysusers
fi
# The rehearsal trees must use the CURRENT upgrade script (with fast failed-start detection).
cp /mnt/c/Radix/deploy/upgrade-node.sh /tmp/radix-v2/deploy/upgrade-node.sh
if [[ ! -d /tmp/radix-v3 ]]; then
    cp -a /tmp/radix-v2 /tmp/radix-v3
    sed -i 's/^__version__ = "0\.2\.0"$/__version__ = "0.2.1"/' /tmp/radix-v3/radix_testnet/__init__.py
    printf '\nthis_is_not_valid_python_for_the_O2_rollback_rehearsal\n' >> /tmp/radix-v3/radix_testnet/node.py
fi

HEIGHT0="$(status_field '["height"]')"
TIP0="$(status_field '["tip"]')"
FP0="$(status_field '["wallet"]["fingerprint"]')"
KEY0="$(status_field '["p2p"]["identity"]')"
VER0="$(status_field '["version"]')"
echo "baseline: version=$VER0 height=$HEIGHT0 tip=$TIP0 wallet=$FP0 key=$KEY0"
[[ "$VER0" == "0.2.0" ]] || { echo "FAIL: expected the simulated v0.2.0 to be installed"; exit 1; }

echo
echo "########## failed upgrade v0.2.0 -> broken v0.2.1 (fast failure detection) ##########"
START=$(date +%s%N)
if ( cd /tmp/radix-v2 && ./deploy/upgrade-node.sh --source /tmp/radix-v3 ); then RC=0; else RC=$?; fi
END=$(date +%s%N)
echo "FAILED_UPGRADE_RC=$RC FAILED_UPGRADE_TOTAL_MS=$(ms_between "$START" "$END")"
[[ $RC -ne 0 ]] || { echo "FAIL: the broken release was accepted"; exit 1; }
sleep 1
HEIGHT1="$(status_field '["height"]')"
TIP1="$(status_field '["tip"]')"
FP1="$(status_field '["wallet"]["fingerprint"]')"
KEY1="$(status_field '["p2p"]["identity"]')"
VER1="$(status_field '["version"]')"
echo "after rollback: version=$VER1 height=$HEIGHT1 tip=$TIP1 wallet=$FP1 key=$KEY1"
[[ "$VER1" == "0.2.0" && "$HEIGHT1" == "$HEIGHT0" && "$TIP1" == "$TIP0" ]] || { echo "FAIL: rollback did not restore"; exit 1; }
[[ "$FP1" == "$FP0" && "$KEY1" == "$KEY0" ]] || { echo "FAIL: rollback changed wallet/key"; exit 1; }
echo "PASS: fast failure detection + automatic rollback"
systemctl is-active radix-node.service
