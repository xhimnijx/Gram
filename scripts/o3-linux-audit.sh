#!/usr/bin/env bash
# O-3: run the audit on a real Linux filesystem.
#
# The Windows session cannot verify a POSIX file mode -- os.open(..., 0o600) has no effect
# there, and `stat.S_IMODE` on Windows reports a mode no kernel enforces. CI runs on
# ubuntu-latest; this script reproduces that locally from Windows with WSL, using a copy on
# the WSL *native* filesystem because /mnt/c is a DrvFs mount that reports every file as
# 0777 regardless of its ACL.
#
# Usage (from a Windows shell in the repository root):
#   wsl -d Ubuntu -- bash scripts/o3-linux-audit.sh
#
# It refuses to run against /mnt/c and it never touches a real data directory: every probe
# and test uses a temporary directory of its own.
set -euo pipefail

SOURCE="${1:-/mnt/c/Radix}"
WORK="${2:-/tmp/radix-o3-audit}"

case "$(readlink -f "$SOURCE")" in
  /mnt/*)
    ;;
  *)
    echo "error: source $SOURCE is not the /mnt/c checkout this script expects" >&2
    exit 2
    ;;
esac

echo "== copying the checkout to a native Linux filesystem ($WORK)"
rm -rf "$WORK"
mkdir -p "$WORK"
rsync -a \
  --exclude .git \
  --exclude .pytest_cache \
  --exclude __pycache__ \
  --exclude 'proof_rust/target' \
  --exclude dist \
  --exclude build \
  --exclude '*.pyc' \
  "$SOURCE"/ "$WORK"/

cd "$WORK"

echo "== python"
python3 --version
python3 - <<'PY'
import cryptography, pytest, sys
print("cryptography", cryptography.__version__, "pytest", pytest.__version__, "python", sys.version.split()[0])
PY

echo
echo "== the default-install probe, on a real POSIX filesystem"
python3 experiments/o3-audit/probe_default_install.py

echo
echo "== the O-3 tests that must be GREEN"
# -o addopts: the repository pins `-n auto`; one xdist worker keeps the fixed default-port
# test honest (a single process owns the listener) and the run short.
if command -v ss >/dev/null && ss -ltn 2>/dev/null | grep -qE '127\.0\.0\.1:864[23]'; then
  echo "NOTE: 127.0.0.1:8642 or :8643 is already in use on this machine, so the default-port"
  echo "      test will fail for an environmental reason. On a shared box run the tests in an"
  echo "      isolated network namespace: experiments/o3-audit/wsl_netns_run.sh"
fi
python3 -m pytest -q -o addopts='-ra' \
  tests/test_testnet_secrets_default_install.py \
  tests/test_testnet_least_privilege.py \
  tests/test_testnet_secret_inventory.py

echo
echo "== the O-3 findings pins (EXPECTED RED until the named fixes land)"
if python3 -m pytest -q -o addopts='-ra' tests/test_testnet_o3_findings.py; then
  echo "NOTE: every findings test passed -- the defects this audit pinned are fixed."
else
  echo "EXPECTED: the findings tests are red; docs/O-3-SECRETS-AND-LEAST-PRIVILEGE.md lists each"
  echo "defect with the file/line to change. This is evidence, not a broken test."
fi

echo
echo "== done"
