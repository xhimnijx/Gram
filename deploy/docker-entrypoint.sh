#!/bin/sh
# Entrypoint for the Radix testnet node image (PLAN O-2).
#
# It has three jobs, in this order, and then it execs the node:
#
#   1. Make the data directory's passphrase usable by an unattended node. The node refuses
#      to start without one since W-3 (encrypted wallet), so "docker run" must not leave a
#      first-run node unable to boot. If no passphrase file is supplied and no wallet
#      exists yet, one is generated and its path is printed LOUDLY -- it is not printed by
#      the node, and losing it loses the wallet. If a wallet keystore exists, a missing
#      passphrase is a hard error: silently generating a new one would just make the node
#      refuse to unlock the existing wallet with a less clear message.
#   2. Choose defaults that make the image usable as a server: bind 0.0.0.0 so a published
#      port reaches it. That disables the legacy unauthenticated /api/send by design (the
#      A-2 loopback rule); remote spending needs the authenticated /rpc/v1 surface, see
#      docs/RPC.md. All defaults are overrideable with environment variables or arguments.
#   3. Dispatch: `node` (the default) runs the node; any other CLI subcommand runs that
#      subcommand against the same data directory and URL defaults (e.g. `status`).
#
# It never prints the passphrase and never runs as root.
set -eu

DATA_DIR="${RADIX_DATA_DIR:-/var/lib/radix}"
BACKEND="${RADIX_BACKEND:-python}"
PASS_FILE="${RADIX_WALLET_PASSPHRASE_FILE:-$DATA_DIR/wallet.passphrase}"
STATUS_URL="${RADIX_NODE_URL:-http://127.0.0.1:8642}"

if ! mkdir -p "$DATA_DIR" 2>/dev/null; then
    echo "error: $DATA_DIR is not writable by the container user ($(id -u):$(id -g))." >&2
    echo "       A bind mount must be chowned, e.g. 'sudo chown -R 10001:10001 /srv/radix'." >&2
    echo "       A named volume is initialized from the image and works as-is." >&2
    exit 78
fi

if [ ! -f "$PASS_FILE" ]; then
    if [ -n "${RADIX_WALLET_PASSPHRASE_FILE:-}" ]; then
        echo "error: RADIX_WALLET_PASSPHRASE_FILE is set to $PASS_FILE, but that file does not exist." >&2
        echo "       Mount the passphrase file (0600), or unset the variable to let the entrypoint" >&2
        echo "       generate one for a brand-new wallet." >&2
        exit 78
    fi
    if [ -f "$DATA_DIR/wallet.keystore" ]; then
        echo "error: $DATA_DIR/wallet.keystore exists but no passphrase file was found at" >&2
        echo "       $PASS_FILE. Refusing to generate a new passphrase: it would not open the" >&2
        echo "       existing wallet. Restore the passphrase file from the backup you kept" >&2
        echo "       separately from the data volume." >&2
        exit 78
    fi
    umask 077
    head -c 32 /dev/urandom | base64 | tr -d '\n' > "$PASS_FILE"
    chmod 0600 "$PASS_FILE"
    umask 022
    echo "WARNING: no wallet passphrase was supplied; generated one at $PASS_FILE." >&2
    echo "WARNING: back this file up SEPARATELY from the $DATA_DIR volume -- a backup that" >&2
    echo "WARNING: contains both the encrypted wallet and its passphrase is the lock and the" >&2
    echo "WARNING: key in one file. It is not printed anywhere and can be copied with:" >&2
    echo "WARNING:   docker cp <container>:$PASS_FILE ./radix-wallet.passphrase" >&2
fi

# `docker run IMAGE` and `docker run IMAGE node ...` both run the node; anything else is a
# CLI subcommand against the same node (status, wallet, mine, send, ...).
case "${1:-}" in
    node)
        shift
        exec /opt/venv/bin/python -m radix_testnet.cli \
            --url "$STATUS_URL" \
            --data-dir "$DATA_DIR" \
            --backend "$BACKEND" \
            node \
            --host "${RADIX_NODE_HOST:-0.0.0.0}" \
            --port "${RADIX_NODE_PORT:-8642}" \
            --p2p-port "${RADIX_NODE_P2P_PORT:-8643}" \
            --wallet-passphrase-file "$PASS_FILE" \
            "$@"
        ;;
    ""|--*)
        exec /opt/venv/bin/python -m radix_testnet.cli \
            --url "$STATUS_URL" \
            --data-dir "$DATA_DIR" \
            --backend "$BACKEND" \
            node \
            --host "${RADIX_NODE_HOST:-0.0.0.0}" \
            --port "${RADIX_NODE_PORT:-8642}" \
            --p2p-port "${RADIX_NODE_P2P_PORT:-8643}" \
            --wallet-passphrase-file "$PASS_FILE" \
            "$@"
        ;;
    *)
        exec /opt/venv/bin/python -m radix_testnet.cli \
            --url "$STATUS_URL" \
            --data-dir "$DATA_DIR" \
            --backend "$BACKEND" \
            "$@"
        ;;
esac
