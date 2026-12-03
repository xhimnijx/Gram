#!/usr/bin/env bash
# O-2 rehearsal: inspect the installed hardened unit and prove it is actually running
# under the hardening it claims. Run inside the Ubuntu rehearsal VM:
#   wsl -d Ubuntu -- bash /mnt/c/Radix/experiments/o2-check-service.sh
set -uo pipefail
echo "===== unit state ====="
systemctl is-active radix-node.service
systemctl is-enabled radix-node.service
systemctl status radix-node.service --no-pager | head -14
echo
echo "===== main process ====="
PID="$(systemctl show -p MainPID --value radix-node.service)"
echo "MAINPID=$PID"
ps -o pid,user,group,args -p "$PID"
echo
echo "===== kernel-level confinement (from /proc/$PID/status) ====="
grep -E "^(NoNewPrivs|Seccomp|CapEff|CapBnd|Threads|Seccomp_filters):" "/proc/$PID/status" || true
echo
echo "===== unit properties actually applied ====="
systemctl show radix-node.service -p NoNewPrivileges -p ProtectSystem -p ProtectHome -p PrivateTmp \
    -p PrivateDevices -p RestrictAddressFamilies -p SystemCallFilter -p MemoryDenyWriteExecute \
    -p LockPersonality -p LimitNOFILE -p LimitCORE -p StateDirectory -p UMask -p User -p Group \
    -p CapabilityBoundingSet -p RestrictNamespaces -p RestrictSUIDSGID -p ProtectProc -p ProcSubset
echo
echo "===== filesystem layout and permissions ====="
ls -la /var/lib/radix
ls -la /etc/radix
stat -c "%a %U:%G %n" /var/lib/radix /var/lib/radix/wallet.keystore /var/lib/radix/node.key \
    /etc/radix/radix-wallet.passphrase /etc/radix/radix-node.env /etc/systemd/system/radix-node.service
echo
echo "===== /api/status ====="
curl -fsS http://127.0.0.1:8642/api/status | python3 -c 'import json,sys; s=json.load(sys.stdin); print("height",s["height"]); print("tip",s["tip"]); print("version",s["version"]); print("wallet",s["wallet"]); print("faucet_balance",s["faucet"]["balance"]); print("p2p_identity",s["p2p"]["identity"]); print("send",s["rpc"]["send"] if "rpc" in s else "n/a")'
echo
echo "===== journal (tail) ====="
journalctl -u radix-node.service --no-pager -n 30
echo
echo "===== security exposure score ====="
systemd-analyze security radix-node.service --no-pager 2>&1 | tail -25
