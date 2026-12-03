#!/usr/bin/env bash
# O-2 rehearsal: install -> upgrade to a simulated new release -> failed upgrade -> automatic
# rollback, against the real installed data directory and systemd unit.
#
# The "new releases" are copies of the tree with the package version bumped (v2) and with a
# deliberate syntax error injected into radix_testnet/node.py (v3). These are rehearsal
# artefacts under /tmp; the repository is not modified.
set -euo pipefail
status_field() {
    curl -fsS http://127.0.0.1:8642/api/status | /opt/radix/.venv/bin/python -c "import json,sys; s=json.load(sys.stdin); print(s$1)"
}
ms_between() { echo $(( ($2 - $1) / 1000000 )); }

# WSL clears /tmp when the VM shuts down; rebuild the rehearsal checkout from the Windows
# working tree if needed (the installed /opt/radix and /var/lib/radix survive).
if [[ ! -d /tmp/radix-src ]]; then
    echo "re-creating /tmp/radix-src from /mnt/c/Radix"
    mkdir -p /tmp/radix-src
    rsync -a --exclude '.git/' --exclude 'proof_rust/' --exclude 'sdk/' --exclude 'build/' \
        --exclude 'dist/' --exclude 'android/' --exclude 'studies/' --exclude '.dsh-pdf-reader/' \
        --exclude '*.egg-info/' --exclude '__pycache__/' --exclude '.pytest_cache/' \
        /mnt/c/Radix/ /tmp/radix-src/
    chmod 644 /tmp/radix-src/deploy/radix-node.service /tmp/radix-src/deploy/radix-node.sysusers \
        /tmp/radix-src/deploy/radix-node.env.example /tmp/radix-src/deploy/docker-healthcheck.py \
        /tmp/radix-src/scripts/upgrade_checks.py
    chmod 755 /tmp/radix-src/deploy/install-node.sh /tmp/radix-src/deploy/upgrade-node.sh \
        /tmp/radix-src/deploy/docker-entrypoint.sh
fi

echo "########## baseline ##########"
HEIGHT0="$(status_field '["height"]')"
TIP0="$(status_field '["tip"]')"
FP0="$(status_field '["wallet"]["fingerprint"]')"
KEY0="$(status_field '["p2p"]["identity"]')"
VER0="$(status_field '["version"]')"
echo "version=$VER0 height=$HEIGHT0 tip=$TIP0 wallet=$FP0 key=$KEY0"

echo
echo "########## build the simulated v0.2.0 release ##########"
rm -rf /tmp/radix-v2 /tmp/radix-v3
cp -a /tmp/radix-src /tmp/radix-v2
sed -i 's/^__version__ = "0\.1\.0"$/__version__ = "0.2.0"/' /tmp/radix-v2/radix_testnet/__init__.py
grep -n '^__version__' /tmp/radix-v2/radix_testnet/__init__.py

echo
echo "########## upgrade $VER0 -> v0.2.0 (timed) ##########"
START=$(date +%s%N)
if ( cd /tmp/radix-src && ./deploy/upgrade-node.sh --source /tmp/radix-v2 ); then RC=0; else RC=$?; fi
END=$(date +%s%N)
echo "UPGRADE_V2_RC=$RC UPGRADE_V2_MS=$(ms_between "$START" "$END")"
if [[ $RC -ne 0 ]]; then echo "FAIL: the successful upgrade exited non-zero"; exit 1; fi

HEIGHT1="$(status_field '["height"]')"
TIP1="$(status_field '["tip"]')"
FP1="$(status_field '["wallet"]["fingerprint"]')"
KEY1="$(status_field '["p2p"]["identity"]')"
VER1="$(status_field '["version"]')"
echo "after upgrade: version=$VER1 height=$HEIGHT1 tip=$TIP1 wallet=$FP1 key=$KEY1"
[[ "$VER1" == "0.2.0" ]] || { echo "FAIL: new version not installed"; exit 1; }
[[ "$HEIGHT1" == "$HEIGHT0" && "$TIP1" == "$TIP0" ]] || { echo "FAIL: chain changed"; exit 1; }
[[ "$FP1" == "$FP0" && "$KEY1" == "$KEY0" ]] || { echo "FAIL: wallet/node key changed"; exit 1; }
echo "PASS: v0.2.0 installed, same chain, wallet and node key"
echo "backup dirs:"; ls -1 /var/backups/radix/

echo
echo "########## build the simulated BROKEN v0.2.1 release ##########"
cp -a /tmp/radix-v2 /tmp/radix-v3
sed -i 's/^__version__ = "0\.2\.0"$/__version__ = "0.2.1"/' /tmp/radix-v3/radix_testnet/__init__.py
printf '\nthis_is_not_valid_python_for_the_O2_rollback_rehearsal\n' >> /tmp/radix-v3/radix_testnet/node.py
tail -2 /tmp/radix-v3/radix_testnet/node.py

echo
echo "########## failed upgrade v0.2.0 -> v0.2.1 (must roll back) ##########"
START=$(date +%s%N)
if ( cd /tmp/radix-v2 && ./deploy/upgrade-node.sh --source /tmp/radix-v3 ); then RC=0; else RC=$?; fi
END=$(date +%s%N)
echo "UPGRADE_V3_RC=$RC UPGRADE_V3_MS=$(ms_between "$START" "$END")"
if [[ $RC -eq 0 ]]; then echo "FAIL: the broken release was accepted"; exit 1; fi
sleep 1
HEIGHT2="$(status_field '["height"]')"
TIP2="$(status_field '["tip"]')"
FP2="$(status_field '["wallet"]["fingerprint"]')"
KEY2="$(status_field '["p2p"]["identity"]')"
VER2="$(status_field '["version"]')"
echo "after rollback: version=$VER2 height=$HEIGHT2 tip=$TIP2 wallet=$FP2 key=$KEY2"
[[ "$VER2" == "0.2.0" ]] || { echo "FAIL: rollback did not restore the previous version"; exit 1; }
[[ "$HEIGHT2" == "$HEIGHT0" && "$TIP2" == "$TIP0" ]] || { echo "FAIL: rollback did not restore the chain"; exit 1; }
[[ "$FP2" == "$FP0" && "$KEY2" == "$KEY0" ]] || { echo "FAIL: rollback changed wallet/node key"; exit 1; }
echo "PASS: the broken release was refused and the previous version + chain were restored"
echo "failed data directories kept:"; ls -d /var/lib/radix.failed-* 2>/dev/null || true
echo "backup dirs:"; ls -1 /var/backups/radix/
echo
echo "########## final service state ##########"
systemctl is-active radix-node.service
echo "NRestarts=$(systemctl show radix-node.service -p NRestarts --value)"
