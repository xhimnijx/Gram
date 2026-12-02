#!/usr/bin/env bash
# Install the Radix testnet node on Ubuntu as a systemd service.
#
# Usage, from the repository root:
#   sudo ./deploy/install-node.sh
#
# What it does not do, deliberately: open a firewall port, install WireGuard, or
# configure DNS. Those are covered in DEPLOY.md, and the node has no authentication,
# so exposing it is a decision someone should make on purpose rather than inherit
# from an installer.

set -euo pipefail

SERVICE_USER="radix"
INSTALL_DIR="/opt/radix"
DATA_DIR="/var/lib/radix"
UNIT_NAME="radix-node.service"

say() { printf '\n\033[1m==> %s\033[0m\n' "$*"; }
fail() { printf '\n\033[31merror:\033[0m %s\n' "$*" >&2; exit 1; }

[[ $EUID -eq 0 ]] || fail "run this with sudo"
[[ -f pyproject.toml && -d radix_testnet ]] || fail "run this from the repository root"
command -v systemctl >/dev/null || fail "systemd is required"

say "Installing packages"
apt-get update -qq
DEBIAN_FRONTEND=noninteractive apt-get install -y -qq \
    python3 python3-venv python3-pip rsync >/dev/null

PYTHON_VERSION=$(python3 -c 'import sys; print("%d.%d" % sys.version_info[:2])')
say "Python $PYTHON_VERSION detected"
python3 - <<'PY' || fail "Python 3.12 or newer is required (check pyproject.toml)"
import sys
raise SystemExit(0 if sys.version_info >= (3, 12) else 1)
PY

say "Creating the service user"
if ! id -u "$SERVICE_USER" >/dev/null 2>&1; then
    useradd --system --home "$INSTALL_DIR" --shell /usr/sbin/nologin "$SERVICE_USER"
fi

say "Copying the application to $INSTALL_DIR"
mkdir -p "$INSTALL_DIR"
rsync -a --delete \
    --exclude '.git' --exclude 'build' --exclude 'dist' --exclude '*.apk' \
    --exclude 'proof_rust/target' --exclude 'android' --exclude '__pycache__' \
    ./ "$INSTALL_DIR"/

say "Creating the virtual environment"
python3 -m venv "$INSTALL_DIR/.venv"
"$INSTALL_DIR/.venv/bin/pip" install --quiet --upgrade pip
"$INSTALL_DIR/.venv/bin/pip" install --quiet -e "$INSTALL_DIR"

say "Preparing $DATA_DIR"
mkdir -p "$DATA_DIR"
chown -R "$SERVICE_USER:$SERVICE_USER" "$DATA_DIR" "$INSTALL_DIR"
chmod 700 "$DATA_DIR"

# The wallet is an ENCRYPTED keystore since W-3. Two files matter now:
#   wallet.keystore     the encrypted wallet (created on first start or by `wallet --encrypt`)
#   wallet.passphrase   the passphrase that opens it, read by the unit's --wallet-passphrase-file
# A legacy plaintext wallet.mnemonic is migrated automatically on first start and REMOVED once the
# new keystore has been re-opened and verified.
if [[ -f "$DATA_DIR/wallet.keystore" ]]; then
    say "An existing encrypted wallet was found; keeping it"
elif [[ -f "$DATA_DIR/wallet.mnemonic" ]]; then
    say "A plaintext wallet was found; it will be migrated to an encrypted keystore on first start"
else
    say "No wallet yet - it will be created on first start"
fi

PASSPHRASE_FILE="$DATA_DIR/wallet.passphrase"
if [[ -f "$PASSPHRASE_FILE" ]]; then
    say "Keeping the existing wallet passphrase file"
else
    # Generated rather than asked for: this runs non-interactively under sudo, and a prompt here is
    # how an install hangs. The operator is told exactly where it is and that losing it loses the
    # wallet.
    umask 077
    head -c 32 /dev/urandom | base64 | tr -d '\n' > "$PASSPHRASE_FILE"
    chown "$SERVICE_USER:$SERVICE_USER" "$PASSPHRASE_FILE"
    chmod 600 "$PASSPHRASE_FILE"
    umask 022
    say "Generated a wallet passphrase at $PASSPHRASE_FILE (mode 600)"
fi

say "Installing the systemd unit"
install -m 0644 deploy/radix-node.service "/etc/systemd/system/$UNIT_NAME"
systemctl daemon-reload
systemctl enable "$UNIT_NAME" >/dev/null
systemctl restart "$UNIT_NAME"

sleep 3
if ! systemctl is-active --quiet "$UNIT_NAME"; then
    journalctl -u "$UNIT_NAME" -n 30 --no-pager || true
    fail "the service did not start"
fi

say "Node is running"
if [[ -f "$DATA_DIR/wallet.mnemonic" ]]; then
    # The phrase is NOT in the journal any more, and this script must not go looking for it
    # there. The node deliberately stopped printing it, because anything on stdout lands in
    # syslog and then in every log shipper an operator runs. This block used to grep the
    # journal for a "NEW WALLET" banner and print whatever followed it -- against a node that
    # no longer emits that banner, it announced a recovery phrase and then printed an empty
    # line, which is the worst possible outcome: the operator believes they have no phrase.
    echo
    echo "  wallet passphrase: $DATA_DIR/wallet.passphrase  (mode 600, user $SERVICE_USER)"
    echo "                     THIS OPENS THE WALLET. Back it up separately from the data directory:"
    echo "                     a backup containing both is the key and the lock in one file."
    echo "  recovery phrase:   inside the encrypted keystore, and in no log"
    echo "                     Read it with: wallet --show   (it asks for the passphrase)"
    echo
fi
echo "  data        : $DATA_DIR"
echo "  status      : curl -s http://127.0.0.1:8642/api/status | head -c 400"
echo "  logs        : journalctl -u $UNIT_NAME -f"
echo
echo "The node is bound to 127.0.0.1 only. See DEPLOY.md before exposing it:"
echo "it has no authentication and anyone who reaches it can spend the faucet."
