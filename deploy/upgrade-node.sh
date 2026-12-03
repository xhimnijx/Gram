#!/usr/bin/env bash
# Upgrade the installed Radix testnet node -- back up, swap the code, restart, verify, and
# roll back automatically if the new version is not healthy (PLAN O-2).
#
# Usage, from the new release's repository root:
#
#     sudo bash ./deploy/upgrade-node.sh                 # upgrade to THIS checkout
#     sudo bash ./deploy/upgrade-node.sh --source DIR    # upgrade to another tree
#     sudo bash ./deploy/upgrade-node.sh --no-rollback   # leave a failed new version stopped
#     sudo bash ./deploy/upgrade-node.sh --rollback DIR  # manually return to a recorded backup
#     sudo bash ./deploy/upgrade-node.sh --list          # list recorded backups
#
# The sequence, and why each step exists:
#
#   1. record /api/status (height, tip, wallet fingerprint, node key, version, balance)
#   2. stop the service and verify the data directory with scripts/chain_tool.py
#   3. make TWO backups: a verified SQLite snapshot (chain_tool.py backup, which refuses a
#      corrupt source and re-verifies the copy) and a full tar of /var/lib/radix (wallet
#      keystore, node key, logs) plus a copy of the old code tree
#   4. rsync the new code, reinstall the pinned runtime dependencies, install the new unit
#   5. start, wait for /api/status, and compare it against step 1: the SAME wallet, the SAME
#      node identity, a height that did not go down, the same tip if the height is unchanged
#   6. on any failure: stop, put the failed data directory aside (never delete it), restore
#      the tar (or the chain snapshot), reinstall the old code and unit, start it, and verify
#      it is back at the recorded height/tip/wallet before exiting non-zero
#
# Step 3 is the part a "copy the files and restart" upgrade skips. Step 6 is the part that
# makes an upgrade safe to attempt.
#
# Rehearsed end to end on Ubuntu 26.04 (WSL2, systemd 259) against a real data directory,
# including the failing-upgrade path and the rollback; timings are in docs/PACKAGING.md.

set -euo pipefail

SERVICE_USER="radix"
INSTALL_DIR="/opt/radix"
DATA_DIR="/var/lib/radix"
BACKUP_ROOT="/var/backups/radix"
UNIT_NAME="radix-node.service"
UNIT_PATH="/etc/systemd/system/$UNIT_NAME"
STATUS_URL="http://127.0.0.1:8642/api/status"
PIP_VERSION="26.2.1"

say() { printf '\n\033[1m==> %s\033[0m\n' "$*"; }
warn() { printf '\033[33mwarning:\033[0m %s\n' "$*" >&2; }
fail() { printf '\n\033[31merror:\033[0m %s\n' "$*" >&2; exit 1; }

START_NS="$(date +%s%N)"
step() {
    local now elapsed_s elapsed_ms
    now="$(date +%s%N)"
    elapsed_s=$(( (now - START_NS) / 1000000000 ))
    elapsed_ms=$(( ((now - START_NS) / 1000000) % 1000 ))
    printf '[%4d.%03ds] %s\n' "$elapsed_s" "$elapsed_ms" "$*"
}

wait_for_http() {
    local deadline=$((SECONDS + ${1:-60}))
    local failed_streak=0
    while (( SECONDS < deadline )); do
        if curl -fsS --max-time 2 "$STATUS_URL" -o /dev/null 2>/dev/null; then
            return 0
        fi
        # A release whose ExecStart crashes is not going to become healthy because we waited
        # the full timeout: systemd gives up after StartLimitBurst restarts and moves the unit
        # to "failed". Detect that (three consecutive polls, so a unit that is merely between
        # automatic restarts is not mistaken for a dead one) and return early, so the rollback
        # starts in seconds rather than after the deadline.
        if systemctl is-failed --quiet "$UNIT_NAME"; then
            failed_streak=$((failed_streak + 1))
            if (( failed_streak >= 3 )); then
                return 1
            fi
        else
            failed_streak=0
        fi
        sleep 1
    done
    return 1
}

run_chain_tool() {
    # As the service user: root opening the SQLite database would create -wal/-shm files
    # owned by root, and the service user then cannot write them. Same reason the unit runs
    # as radix.
    runuser -u "$SERVICE_USER" -- "$INSTALL_DIR/.venv/bin/python" \
        "$INSTALL_DIR/scripts/chain_tool.py" "$@"
}

capture_status() {
    # The reduced snapshot (scripts/upgrade_checks.py) is what `verify` compares. An install
    # from before O-2 has no such script; fall back to the raw /api/status document, which
    # the verifier still reads for height/tip/wallet/node identity (the balance check is
    # skipped because the raw document nests it under faucet.balance).
    local destination="$1"
    if [[ -f "$INSTALL_DIR/scripts/upgrade_checks.py" ]]; then
        "$INSTALL_DIR/.venv/bin/python" "$INSTALL_DIR/scripts/upgrade_checks.py" \
            capture "$STATUS_URL" "$destination" >/dev/null
    else
        curl -fsS --max-time 5 "$STATUS_URL" -o "$destination"
    fi
}

# ------------------------------------------------------------------------- arguments
MODE="upgrade"
SOURCE_DIR=""
AUTO_ROLLBACK=1
BACKUP_DIR=""
while (( $# )); do
    case "$1" in
        --source) [[ $# -ge 2 ]] || fail "--source needs a directory"; SOURCE_DIR="$2"; shift 2 ;;
        --rollback) [[ $# -ge 2 ]] || fail "--rollback needs a backup directory"; MODE="rollback"; BACKUP_DIR="${2%/}"; shift 2 ;;
        --no-rollback) AUTO_ROLLBACK=0; shift ;;
        --list) MODE="list"; shift ;;
        -h|--help) sed -n '2,45p' "${BASH_SOURCE[0]}"; exit 0 ;;
        -*) fail "unknown option $1 (see --help)" ;;
        *) SOURCE_DIR="$1"; shift ;;
    esac
done

# ------------------------------------------------------------------------- preflight
[[ $EUID -eq 0 ]] || fail "run this with sudo"
command -v systemctl >/dev/null 2>&1 || fail "systemd is required"
[[ -f "$UNIT_PATH" ]] || fail "$UNIT_NAME is not installed (looked for $UNIT_PATH)"
[[ -x "$INSTALL_DIR/.venv/bin/python" ]] || fail "no virtual environment at $INSTALL_DIR/.venv"
if [[ "$MODE" == "upgrade" ]]; then
    [[ -d "$DATA_DIR" ]] || fail "no data directory at $DATA_DIR"
fi
command -v runuser >/dev/null 2>&1 || fail "runuser (util-linux) is required"

if [[ "$MODE" == "list" ]]; then
    if [[ ! -d "$BACKUP_ROOT" ]]; then
        echo "no backups under $BACKUP_ROOT"
        exit 0
    fi
    for dir in "$BACKUP_ROOT"/*/; do
        [[ -d "$dir" ]] || continue
        before="$dir/status-before.json"
        if [[ -f "$before" ]]; then
            "$INSTALL_DIR/.venv/bin/python" - "$before" "$dir" <<'PY'
import json, pathlib, sys
before = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
entry = pathlib.Path(sys.argv[2])
print(
    f"{entry.name}  height {before.get('height')}  version {before.get('version')!r}  "
    f"wallet {before.get('wallet', {}).get('fingerprint')}  "
    f"({sum(p.stat().st_size for p in entry.rglob('*') if p.is_file()) // (1024*1024)} MiB)"
)
PY
        else
            echo "$(basename "$dir")  (incomplete: no status-before.json)"
        fi
    done
    exit 0
fi

if [[ "$MODE" == "rollback" ]]; then
    [[ -d "$BACKUP_DIR" ]] || fail "no such backup directory: $BACKUP_DIR"
    [[ -f "$BACKUP_DIR/status-before.json" ]] || fail "$BACKUP_DIR has no status-before.json"
    [[ -f "$BACKUP_DIR/data.tgz" ]] || fail "$BACKUP_DIR has no data.tgz"
    [[ -d "$BACKUP_DIR/code" ]] || fail "$BACKUP_DIR has no code/ tree"
    SOURCE_DIR="$BACKUP_DIR/code"
else
    SOURCE_DIR="${SOURCE_DIR:-$PWD}"
    SOURCE_DIR="$(cd "$SOURCE_DIR" && pwd)"
    [[ -f "$SOURCE_DIR/pyproject.toml" && -d "$SOURCE_DIR/radix_testnet" ]] || \
        fail "$SOURCE_DIR is not a Radix checkout (pyproject.toml and radix_testnet/ not found)"
    [[ -f /etc/radix/radix-wallet.passphrase ]] || \
        fail "no wallet passphrase at /etc/radix/radix-wallet.passphrase; the node cannot unlock" \
             "the wallet after the restart. Restore it first (docs/PACKAGING.md)."
fi

# =========================================================== rollback (shared path)
do_rollback() {
    local backup="$1"
    local status_before="$backup/status-before.json"
    local failed_dir="$DATA_DIR.failed-$(date -u +%Y%m%dT%H%M%SZ)"

    step "ROLLBACK: stopping $UNIT_NAME"
    systemctl stop "$UNIT_NAME" || true

    step "ROLLBACK: moving the failed data directory to $failed_dir (nothing is deleted)"
    if [[ -d "$DATA_DIR" ]]; then
        mv "$DATA_DIR" "$failed_dir"
    fi

    if ! tar -xzf "$backup/data.tgz" -C /var/lib; then
        warn "the full data archive could not be extracted; falling back to the verified chain"
        warn "snapshot only (wallet/node.key will be missing, so the node must refuse to start)"
        install -d -m 0700 -o "$SERVICE_USER" -g "$SERVICE_USER" "$DATA_DIR"
        if [[ -f "$backup/chain-snapshot.db" ]]; then
            run_chain_tool restore "$DATA_DIR" "$backup/chain-snapshot.db" --force || true
        fi
    fi
    install -d -m 0700 -o "$SERVICE_USER" -g "$SERVICE_USER" "$DATA_DIR"
    chown -R "$SERVICE_USER:$SERVICE_USER" "$DATA_DIR"

    step "ROLLBACK: reinstalling the old code from $backup/code"
    rsync -a --delete --chown=root:"$SERVICE_USER" \
        --exclude='.venv/' --exclude='__pycache__/' --exclude='*.pyc' \
        "$backup/code/" "$INSTALL_DIR"/
    install -m 0644 "$backup/code/deploy/radix-node.service" "$UNIT_PATH"
    install -m 0644 "$backup/code/deploy/radix-node.sysusers" /usr/lib/sysusers.d/radix-node.conf
    systemctl daemon-reload
    "$INSTALL_DIR/.venv/bin/pip" install --quiet --only-binary=:all: --no-cache-dir \
        -r "$INSTALL_DIR/packaging/requirements/runtime.lock" || \
        warn "could not reinstall the old runtime pins; the existing venv is being used"

    step "ROLLBACK: verifying the restored data directory with scripts/chain_tool.py"
    if ! run_chain_tool check "$DATA_DIR"; then
        warn "the restored data directory does not verify; stopping before serving it"
        return 2
    fi

    step "ROLLBACK: starting $UNIT_NAME"
    # A broken release can trip the unit's StartLimit (5 starts / 120 s). systemd keeps that
    # state after `stop`, so the good start would be refused with "Start request repeated too
    # quickly" -- exactly what happened in the first rehearsal of this path. Clear the failure
    # state explicitly, then start.
    systemctl reset-failed "$UNIT_NAME" 2>/dev/null || true
    if ! systemctl start "$UNIT_NAME"; then
        journalctl -u "$UNIT_NAME" -n 40 --no-pager || true
        warn "the rolled-back unit could not be started"
        return 2
    fi
    if ! wait_for_http 60; then
        journalctl -u "$UNIT_NAME" -n 40 --no-pager || true
        warn "the rolled-back node did not answer $STATUS_URL"
        return 2
    fi
    capture_status "$backup/status-after-rollback.json" || return 2
    if ! "$INSTALL_DIR/.venv/bin/python" "$INSTALL_DIR/scripts/upgrade_checks.py" verify \
            "$status_before" "$backup/status-after-rollback.json" --mode rollback; then
        warn "the node answers, but it is not the pre-upgrade chain/wallet; do not trust it"
        return 2
    fi
    return 0
}

if [[ "$MODE" == "rollback" ]]; then
    say "Manual rollback to $BACKUP_DIR"
    if do_rollback "$BACKUP_DIR"; then
        step "ROLLBACK COMPLETE: $UNIT_NAME is back on the recorded chain and code"
        echo
        echo "  backup used : $BACKUP_DIR"
        echo "  failed data : $DATA_DIR.failed-*  (kept for inspection; delete by hand)"
        echo "  next        : journalctl -u $UNIT_NAME -n 50 --no-pager"
        exit 0
    fi
    fail "rollback failed; the recorded backup and the failed data directory are both intact."
fi

# ======================================================================== upgrade
say "Upgrading $INSTALL_DIR from $SOURCE_DIR"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
BACKUP_DIR="$BACKUP_ROOT/$STAMP"
if [[ -e "$BACKUP_DIR" ]]; then
    BACKUP_DIR="$BACKUP_ROOT/$STAMP-$$"
fi
step "creating $BACKUP_DIR"
# The parent is root-owned but group-traversable by the service user: chain_tool.py runs as
# radix (so it never creates root-owned SQLite sidecars inside the data directory), and it
# has to be able to write the verified snapshot into the per-run backup directory.
install -d -m 0750 -o root -g "$SERVICE_USER" "$BACKUP_ROOT"
install -d -m 0700 -o "$SERVICE_USER" -g "$SERVICE_USER" "$BACKUP_DIR"

step "recording the pre-upgrade /api/status"
if ! capture_status "$BACKUP_DIR/status-before.json"; then
    fail "the running node does not answer $STATUS_URL, so an upgrade cannot be verified
       (and a node that is already down is not an upgrade). Start it first, or use
       --rollback with a recorded backup."
fi

step "stopping $UNIT_NAME"
systemctl stop "$UNIT_NAME"

step "checking the data directory (scripts/chain_tool.py check)"
if ! run_chain_tool check "$DATA_DIR"; then
    warn "the data directory does NOT validate; restarting the unchanged node"
    systemctl start "$UNIT_NAME" || true
    fail "refusing to upgrade a data directory that does not pass its own check. Restore from a
       backup first: see docs/PACKAGING.md 'Rollback'."
fi

step "making a verified chain snapshot (scripts/chain_tool.py backup)"
run_chain_tool backup "$DATA_DIR" "$BACKUP_DIR/chain-snapshot.db" || {
    systemctl start "$UNIT_NAME" || true
    fail "the chain snapshot could not be made; the node was restarted unchanged"
}

step "archiving the full data directory (wallet keystore, node key, logs)"
tar -C /var/lib -czf "$BACKUP_DIR/data.tgz" radix
step "copying the old code tree to $BACKUP_DIR/code"
install -d -m 0755 "$BACKUP_DIR/code"
rsync -a "$INSTALL_DIR"/ "$BACKUP_DIR/code"/ \
    --exclude='.venv/' --exclude='__pycache__/' --exclude='*.pyc'

step "installing the new code into $INSTALL_DIR"
rsync -a --delete --chown=root:"$SERVICE_USER" \
    --exclude='.venv/' --exclude='__pycache__/' --exclude='*.pyc' --exclude='.git/' \
    --exclude='.pytest_cache/' --exclude='build/' --exclude='dist/' \
    --exclude='proof_rust/target/' --exclude='sdk/node_modules/' --exclude='android/' \
    --exclude='studies/' --exclude='.dsh-pdf-reader/' --exclude='*.egg-info/' \
    "$SOURCE_DIR"/ "$INSTALL_DIR"/
chmod -R u+rwX,go+rX,go-w "$INSTALL_DIR"

step "installing the new unit file and pinned runtime dependencies"
install -m 0644 "$SOURCE_DIR/deploy/radix-node.service" "$UNIT_PATH"
install -m 0644 "$SOURCE_DIR/deploy/radix-node.sysusers" /usr/lib/sysusers.d/radix-node.conf
systemctl daemon-reload
"$INSTALL_DIR/.venv/bin/pip" install --quiet --upgrade "pip==$PIP_VERSION"
"$INSTALL_DIR/.venv/bin/pip" install --quiet --only-binary=:all: --no-cache-dir \
    -r "$INSTALL_DIR/packaging/requirements/runtime.lock"

step "starting $UNIT_NAME"
# Clear any StartLimit state from a previous failed attempt; without this a fresh start can
# be refused with "Start request repeated too quickly" and look like a new-version failure.
systemctl reset-failed "$UNIT_NAME" 2>/dev/null || true
systemctl start "$UNIT_NAME"
HEALTHY=0
if wait_for_http 90; then
    capture_status "$BACKUP_DIR/status-after.json" && HEALTHY=1
fi
if (( HEALTHY )); then
    if ! "$INSTALL_DIR/.venv/bin/python" "$INSTALL_DIR/scripts/upgrade_checks.py" verify \
            "$BACKUP_DIR/status-before.json" "$BACKUP_DIR/status-after.json" --mode upgrade; then
        HEALTHY=0
    fi
fi
if ! (( HEALTHY )); then
    journalctl -u "$UNIT_NAME" -n 60 --no-pager || true
    if (( AUTO_ROLLBACK )); then
        say "the new version is not healthy -- ROLLING BACK"
        if do_rollback "$BACKUP_DIR"; then
            step "ROLLED BACK: $UNIT_NAME is back on the recorded code and chain"
            echo
            echo "  new source     : $SOURCE_DIR (NOT running; inspect it, then try again)"
            echo "  backups        : $BACKUP_DIR"
            echo "  failed data    : $DATA_DIR.failed-*  (kept for inspection)"
            exit 1
        fi
        fail "AUTOMATIC ROLLBACK FAILED. The backups are intact and no data was deleted:
       backup: $BACKUP_DIR
       failed data kept at: $DATA_DIR.failed-*
       Restore by hand -- see docs/PACKAGING.md 'Rollback'."
    fi
    fail "the new version is not healthy and --no-rollback was given. The failed data
       directory and the verified backups are intact:
       backup: $BACKUP_DIR
       To roll back: sudo bash ./deploy/upgrade-node.sh --rollback $BACKUP_DIR"
fi

step "UPGRADE COMPLETE"
echo
echo "  backup        : $BACKUP_DIR"
echo "  keep it until  : the new version has run long enough to trust (and at least one backup cycle)"
echo "  verify        : systemctl status $UNIT_NAME"
echo "                  sudo -u $SERVICE_USER $INSTALL_DIR/.venv/bin/python -m radix_testnet.cli status"
echo "  roll back     : sudo bash ./deploy/upgrade-node.sh --rollback $BACKUP_DIR"
echo
