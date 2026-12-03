#!/usr/bin/env bash
# Run the O-3 tests on Linux in an ISOLATED network namespace.
#
# The shared WSL distro on this machine runs a rehearsal `radix-node.service` (another task's
# work) that owns 127.0.0.1:8642/8643 -- exactly the default ports the O-3 port test must bind.
# `unshare -n` gives the test run its own loopback, so the test measures the node's defaults
# instead of colliding with an unrelated service. CI (ubuntu-latest) has no such service and
# runs the tests normally: scripts/o3-linux-audit.sh.
set -euo pipefail
WORK="${1:-/tmp/radix-o3-audit}"
cd "$WORK"
if ! command -v unshare >/dev/null; then
  echo "error: unshare is not available; run scripts/o3-linux-audit.sh instead" >&2
  exit 2
fi
exec unshare -n -- bash -c '
  set -euo pipefail
  ip link set lo up
  cd '"$WORK"'
  echo "=== network namespace listeners (should be none before the tests) ==="
  ss -ltn || true
  echo "=== O-3 tests that must be GREEN ==="
  python3 -m pytest -q -o addopts="-ra" \
    tests/test_testnet_secrets_default_install.py \
    tests/test_testnet_least_privilege.py \
    tests/test_testnet_secret_inventory.py
  echo "=== O-3 findings pins (EXPECTED RED until the named fixes land) ==="
  python3 -m pytest -q -o addopts="-ra" tests/test_testnet_o3_findings.py || true
'
