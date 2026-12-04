#!/usr/bin/env bash
# Install the Radix testnet node as a hardened systemd service on Ubuntu (PLAN O-2).
#
# Usage, from the repository root (the directory holding pyproject.toml):
#
#     sudo bash ./deploy/install-node.sh
#
# What it does:
#   1. apt-installs the runtime packages (python3, python3-venv, pip, rsync, curl).
#   2. creates the unprivileged `radix` system user from deploy/radix-node.sysusers.
#   3. copies the application to /opt/radix (root-owned; the service can read, not write).
#   4. builds /opt/radix/.venv from the EXACT pins in packaging/requirements/runtime.lock.
#   5. creates /var/lib/radix (0700 radix:radix) and a wallet passphrase file at
#      /etc/radix/radix-wallet.passphrase (0600 radix:radix). The passphrase is generated,
#      never printed, and kept OUT of the data directory so a backup of the data directory
#      is not simultaneously the lock and the key.
#   6. installs /etc/systemd/system/radix-node.service and starts it, then proves it is
#      serving /api/status before declaring success.
#
# This installer refuses to run over an existing installation. Upgrades must go through
# deploy/upgrade-node.sh, which backs up the data directory (chain snapshot, verified by
# scripts/chain_tool.py) and rolls back automatically if the new version fails.
#
# It deliberately does NOT open a firewall port, install WireGuard, or configure a reverse
# proxy. The node binds 127.0.0.1 and has no RPC authentication: exposing it is a decision
# an operator should make on purpose. See docs/PACKAGING.md.
#
# Rehearsed on Ubuntu 26.04 (WSL2, systemd 259) end to end; see docs/PACKAGING.md for the
# measured times and for what has NOT been rehearsed (bare-metal Ubuntu 24.04, a real
# release-to-release upgrade, non-systemd hosts).

set -euo pipefail

SERVICE_USER="radix"
SERVICE_GROUP="radix"
INSTALL_DIR="/opt/radix"
DATA_DIR="/var/lib/radix"
ETC_DIR="/etc/radix"
PASS_FILE="$ETC_DIR/radix-wallet.passphrase"
ENV_FILE="$ETC_DIR/radix-node.env"
UNIT_NAME="radix-node.service"
UNIT_PATH="/etc/systemd/system/$UNIT_NAME"
STATUS_URL="http://127.0.0.1:8642/api/status"
# Same pin as .github/workflows/release.yml (PIP_VERSION) and docs/REPRODUCIBILITY.md.
PIP_VERSION="26.2.1"

say() { printf '\n\033[1m==> %s\033[0m\n' "$*"; }
fail() { printf '\n\033[31merror:\033[0m %s\n' "$*" >&2; exit 1; }

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

# --------------------------------------------------------------------------- preflight
[[ $EUID -eq 0 ]] || fail "run this with sudo"
[[ -f "$ROOT_DIR/pyproject.toml" && -d "$ROOT_DIR/radix_testnet" ]] || \
    fail "run this from the repository root (pyproject.toml and radix_testnet/ not found)"
command -v systemctl >/dev/null 2>&1 || \
    fail "systemd is required; this installer targets systemd Linux (Ubuntu 24.04+), not containers"
if [[ "$(ps -p 1 -o comm= 2>/dev/null)" != "systemd" ]]; then
    echo "warning: PID 1 is not systemd; the unit will be installed but not started." >&2
    echo "         This is the documented path for a container/CI check only." >&2
fi
if [[ -e "$UNIT_PATH" || -d "$INSTALL_DIR/.venv" ]]; then
    fail "an existing installation was found ($INSTALL_DIR and/or $UNIT_PATH).
       Use 'sudo bash ./deploy/upgrade-node.sh' to upgrade it: that script takes a verified chain
       snapshot and rolls back automatically if the new version fails. Re-running the
       installer over a live installation would replace code without a backup."
fi
cd "$ROOT_DIR"

# ------------------------------------------------------------------- packages + Python
say "Installing packages (python3, venv, pip, rsync, curl)"
apt-get update -qq
DEBIAN_FRONTEND=noninteractive apt-get install -y -qq \
    python3 python3-venv python3-pip rsync ca-certificates curl >/dev/null

python3 - <<'PY' || fail "Python 3.12 or newer is required (pyproject.toml requires >=3.11; the pinned deployment is 3.12+, and Ubuntu 24.04 ships 3.12)."
import sys
raise SystemExit(0 if sys.version_info >= (3, 12) else 1)
PY
say "Python $(python3 -c 'import sys; print("%d.%d.%d" % sys.version_info[:3])')"

# ------------------------------------------------------------------------------- user
say "Creating the $SERVICE_USER system user (declarative: deploy/radix-node.sysusers)"
install -d -m 0755 /usr/lib/sysusers.d
install -m 0644 deploy/radix-node.sysusers /usr/lib/sysusers.d/radix-node.conf
if command -v systemd-sysusers >/dev/null 2>&1; then
    systemd-sysusers radix-node.conf
else
    id -u "$SERVICE_USER" >/dev/null 2>&1 || \
        useradd --system --home "$INSTALL_DIR" --shell /usr/sbin/nologin "$SERVICE_USER"
fi
id -u "$SERVICE_USER" >/dev/null 2>&1 || fail "the $SERVICE_USER user was not created"
install -d -m 0750 -o root -g "$SERVICE_GROUP" "$ETC_DIR"

# ------------------------------------------------------------------------------- code
say "Copying the application to $INSTALL_DIR"
install -d -m 0755 "$INSTALL_DIR"
# The data directory is NOT under /opt/radix, and .venv is excluded so a later code sync
# cannot delete the interpreter it is running from. Build outputs and captured scratch
# data are excluded because a deployable tree does not need them.
rsync -a --delete --chown=root:"$SERVICE_GROUP" \
    --exclude='.git/' --exclude='.venv/' --exclude='__pycache__/' --exclude='*.pyc' \
    --exclude='.pytest_cache/' --exclude='build/' --exclude='dist/' \
    --exclude='proof_rust/target/' --exclude='sdk/node_modules/' --exclude='android/' \
    --exclude='studies/' --exclude='.dsh-pdf-reader/' --exclude='*.egg-info/' \
    ./ "$INSTALL_DIR"/
chmod -R u+rwX,go+rX,go-w "$INSTALL_DIR"
# 0755 directories/files are readable by the service user; nothing under /opt/radix is
# writable by it (ProtectSystem=strict would refuse the write at runtime anyway).

say "Building the virtual environment from the pinned runtime lock"
rm -rf "$INSTALL_DIR/.venv"
python3 -m venv "$INSTALL_DIR/.venv"
chown -R root:"$SERVICE_GROUP" "$INSTALL_DIR/.venv"
"$INSTALL_DIR/.venv/bin/pip" install --quiet --upgrade "pip==$PIP_VERSION"
"$INSTALL_DIR/.venv/bin/pip" install --quiet --only-binary=:all: --no-cache-dir \
    -r "$INSTALL_DIR/packaging/requirements/runtime.lock"
# No editable install: the unit runs from WorkingDirectory=/opt/radix, and the wheel
# deliberately ships radix_core only (pyproject.toml), so the source tree IS the deployment
# unit for the CLI. The packaged desktop/macOS/Windows form is the PyInstaller binary.

# ----------------------------------------------------------------------------- data
say "Preparing $DATA_DIR"
install -d -m 0700 -o "$SERVICE_USER" -g "$SERVICE_GROUP" "$DATA_DIR"

if [[ -f "$PASS_FILE" ]]; then
    say "Keeping the existing wallet passphrase file at $PASS_FILE"
else
    if [[ -f "$DATA_DIR/wallet.keystore" ]]; then
        fail "$DATA_DIR/wallet.keystore exists but $PASS_FILE does not.
       Refusing to generate a new passphrase: it would not open the existing wallet, and the
       node would refuse to start with a confusing message. Restore the passphrase file (the
       operator copied it out of the backup on purpose) or restore the wallet from its
       recovery phrase with 'wallet --restore' before installing."
    fi
    # Generated rather than prompted: this runs non-interactively under sudo, and a prompt
    # here is how an install hangs. The operator is told where it is and that losing it
    # loses the wallet. It is created with umask 077 so it is never group/world readable,
    # and it is deliberately outside /var/lib/radix: a tar of the data directory must not
    # contain both the encrypted wallet and its passphrase.
    umask 077
    head -c 32 /dev/urandom | base64 | tr -d '\n' > "$PASS_FILE"
    chown "$SERVICE_USER:$SERVICE_GROUP" "$PASS_FILE"
    chmod 0600 "$PASS_FILE"
    umask 022
    say "Generated a wallet passphrase at $PASS_FILE (0600 $SERVICE_USER:$SERVICE_GROUP)"
fi

if [[ -f "$ENV_FILE" ]]; then
    say "Keeping the existing environment file at $ENV_FILE"
else
    install -m 0640 -o root -g "$SERVICE_GROUP" deploy/radix-node.env.example "$ENV_FILE"
    say "Wrote an optional environment file at $ENV_FILE (peer allowlist/seeds)"
fi

# ------------------------------------------------------------------------------- unit
say "Installing and starting $UNIT_NAME"
install -m 0644 deploy/radix-node.service "$UNIT_PATH"
systemctl daemon-reload
systemctl enable "$UNIT_NAME" >/dev/null
systemctl restart "$UNIT_NAME"

say "Waiting for the node to answer $STATUS_URL"
deadline=$((SECONDS + 60))
while :; do
    if curl -fsS --max-time 2 "$STATUS_URL" -o /tmp/radix-status.json 2>/dev/null; then
        break
    fi
    if (( SECONDS >= deadline )); then
        echo
        journalctl -u "$UNIT_NAME" -n 40 --no-pager || true
        rm -f /tmp/radix-status.json
        fail "the service did not serve $STATUS_URL within 60 s (journal output above)"
    fi
    sleep 1
done

# The health check is deliberately data-level, not socket-level: a node that answers HTTP
# with no chain or a locked wallet is not installed. Same fields as the Docker HEALTHCHECK
# (deploy/docker-healthcheck.py).
python3 - <<'PY' || fail "the node answered but its /api/status is not healthy (see the error above)"
import json
import sys

with open("/tmp/radix-status.json", "r", encoding="utf-8") as stream:
    status = json.load(stream)
problems = []
height = status.get("height")
if type(height) is not int or height < 0:
    problems.append(f"height {height!r}")
tip = status.get("tip")
if not isinstance(tip, str) or len(tip) != 64:
    problems.append(f"tip {tip!r}")
wallet = status.get("wallet") or {}
if not wallet.get("fingerprint"):
    problems.append("wallet.fingerprint empty (wallet did not open)")
if wallet.get("encrypted") is not True:
    problems.append("wallet.encrypted is not true")
if not (status.get("p2p") or {}).get("identity"):
    problems.append("p2p.identity empty (node key did not load)")
if problems:
    print("unhealthy /api/status: " + ", ".join(problems), file=sys.stderr)
    raise SystemExit(1)
print(f"healthy: height {height}, tip {tip[:16]}..., wallet {wallet['fingerprint']}")
PY
rm -f /tmp/radix-status.json

say "Installed and running"
echo "  service     : systemctl status $UNIT_NAME"
echo "  data        : $DATA_DIR"
echo "  passphrase  : $PASS_FILE   (0600 $SERVICE_USER; BACK IT UP SEPARATELY from $DATA_DIR)"
echo "  logs        : journalctl -u $UNIT_NAME -f"
echo "  status      : sudo -u $SERVICE_USER $INSTALL_DIR/.venv/bin/gram status"
echo "  wallet      : sudo -u $SERVICE_USER $INSTALL_DIR/.venv/bin/gram wallet --help"
echo "  first coins : on testnet/devnet, `sudo -u $SERVICE_USER $INSTALL_DIR/.venv/bin/gram miner`"
echo "               mines coinbase-only blocks; the reward matures after 100 blocks"
echo "                (or: curl -s http://127.0.0.1:8642/api/status | head -c 400)"
echo
echo "The node is bound to 127.0.0.1 only and has no RPC authentication. To reach it from"
echo "another machine, use an SSH/VPN tunnel, not a port forward. See docs/PACKAGING.md."
echo
echo "Upgrade (from the repository root, after checking out the new version):"
echo "  sudo bash ./deploy/upgrade-node.sh"
echo
