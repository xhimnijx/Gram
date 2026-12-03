# Deploying a stagenet node

How to run the testnet node on a second machine (a spare Ubuntu laptop) so that your
PC, your phone and other people can use it.

> [!WARNING]
> **Research prototype. No value, no security claim.**
> The node has **no authentication**. The spend route is disabled whenever the listener is not on
> loopback, and peer-triggered proof verification is rate-limited, but there is still no way to
> authenticate a remote client — so do not put this on the public internet. The section on access
> explains what to do instead, and `docs/RUNBOOKS.md` has the tested procedures.

## Read this before you plan anything: the peer layer is authenticated AND encrypted

**Corrected 2026-12-03.** The peer layer is **protocol 5**: every peer proves possession of
an Ed25519 node key in a signed handshake, the session key is a hybrid of X25519 and **ML-KEM-768**,
and **every frame after the handshake is AES-256-GCM encrypted**: 4-byte length, 8-byte sequence, then
ciphertext and tag, with the sequence number as the nonce and the signed transcript as associated data.
The whole body including the message type is encrypted, so a passive observer cannot read what peers
exchange or even which message kinds flow. A shared secret is no longer used for anything; setting
`RADIX_P2P_SECRET` produces a warning and is ignored.

Three consequences you must plan for:

- **v1 through v4 peers are refused by name, with no downgrade path.** v4 was authenticated but sent
  frames in the clear; it is retired. Both ends must run this version. Upgrading one node of a pair
  does not half-work; it fails closed.
- **Authentication is not authorisation.** With no allowlist every peer is authenticated and attributed
  but still *admitted*. Set `RADIX_P2P_ALLOWED_KEYS` to the other nodes' public keys (from
  `/api/status` -> `p2p.identity`) to make this a closed network. The startup log says which policy is
  active, and so does `/api/status`.
- **What is still visible.** Frame lengths and timing, connection direction, and the handshake's
  public material remain observable: there is no padding and no traffic-analysis resistance. Encryption
  protects content, not the fact that two nodes are talking. See `docs/TRANSPORT-ENCRYPTION.md`.

Consequences that still matter:

- The Ubuntu laptop is **the** node. Your PC and phone are *clients* pointing at it.
  That is what a stagenet is here — one server, several clients — not a network of
  peers.
- **The data directory is the only copy of the chain.** There is nothing to re-sync
  from. Back it up, or treat it as disposable and accept starting over.
- Two independent nodes are two *separate* universes with different chains. Useful for
  testing, misleading if you call it a network.

## The shape of the setup

```text
      Ubuntu laptop                          your devices
  ┌────────────────────┐              ┌──────────────────────┐
  │ radix-node.service │◄── WireGuard │ Windows PC (browser) │
  │  127.0.0.1:8642    │   or Tailscale│ Android app          │
  │  /var/lib/radix    │              │ a reviewer's browser │
  └────────────────────┘              └──────────────────────┘
```

The node binds `127.0.0.1` by default. Remote clients reach it through a private
network, never through a port forward.

## Install on the Ubuntu laptop

```bash
sudo apt-get install -y git
git clone https://github.com/xhimnijx/Radix.git
cd Radix
sudo ./deploy/install-node.sh
```

The script installs to `/opt/radix` and enables `radix-node.service` with the chain and wallet
in `/var/lib/radix`.

**It does not print the recovery phrase, and no log contains it.** The node stopped printing the
phrase because anything on stdout reaches the journal and then every log shipper an operator runs.
The phrase is written to `/var/lib/radix/wallet.mnemonic` (24 words) and nowhere else.

Check it:

```bash
curl -s http://127.0.0.1:8642/api/status | head -c 400
sudo -u radix cat /var/lib/radix/wallet.mnemonic   # 24 words; back this up, then read the warning below
```

### If Python is older than 3.12

```bash
sudo apt-get install -y software-properties-common
sudo add-apt-repository -y ppa:deadsnakes/ppa
sudo apt-get install -y python3.12 python3.12-venv
sudo ./deploy/install-node.sh   # re-run; it picks up python3
```

## Access from your other devices

### Option A — Tailscale (easiest)

```bash
curl -fsSL https://tailscale.com/install.sh | sh
sudo tailscale up
tailscale ip -4          # e.g. 100.101.102.103
```

Then on every device, install Tailscale and use `http://100.101.102.103:8642`.
Nothing is exposed to the internet; Tailscale handles NAT and encryption.

### Option B — WireGuard (no third party)

On the laptop, create `/etc/wireguard/wg0.conf` with a key pair and one peer per
device, then `sudo systemctl enable --now wg-quick@wg0`. Clients use the laptop's
WireGuard address (`10.8.0.1:8642`).

### Option C — same LAN, for testing only

```bash
sudo systemctl edit radix-node.service      # add:
# [Service]
# ExecStart=
# ExecStart=/opt/radix/.venv/bin/python -m radix_testnet.cli --data-dir /var/lib/radix node --host 0.0.0.0 --port 8642
sudo systemctl daemon-reload && sudo systemctl restart radix-node
```

Now `http://<laptop-LAN-IP>:8642` works from the same Wi-Fi — **for reading only.**

`/api/send` is served only when the listener is bound to a loopback address, so binding `0.0.0.0`
disables it: a remote client gets `403` with an explicit message and `/api/status` reports
`rpc.send.enabled: false`. That is deliberate — there is no authentication on this RPC, so a
network-reachable spend route is a theft waiting for a port scan.

**Consequence for a LAN setup:** other devices can see balances, blocks and history, but they cannot
spend. To spend from this node, either use it on the laptop itself, or use Option A/B (a private
tunnel) and reach it at `127.0.0.1` from the node's own machine. Sending from a phone over a plain LAN
bind is not supported until A-1 (authenticated RPC) lands.

## Why not `radix.maximgil.com` yet

It is the right name for the future and the wrong move now. Three reasons:

1. **No authentication.** There is no way to tell a client from a scanner, so every endpoint a
   public URL exposes is exposed to everyone. The spend route is loopback-only, which stops the
   worst case, but it also means a public deployment cannot spend at all — the two constraints
   together are why A-1 (authenticated RPC) has to land before this is publishable.
2. **Partial rate limiting.** Peer-triggered proof verification is token-bucketed and connections
   are capped, so the trivial loop is closed. An *unauthenticated local* caller is not throttled,
   and there is still no per-client budget — see A-1.
3. **It is a privacy coin.** Pointing a domain at your home connection permanently ties
   your identity and address to node activity. That is exactly the correlation the
   project exists to avoid.

When there is something worth publishing — after Phase 0 and a batch-verification
fix — put it on a **VPS** behind Caddy or Cloudflare with rate limits and proof-of-work
admission, and keep your home IP out of it entirely.

## Backups

| What | Where | What happens if lost |
|---|---|---|
| **Wallet phrase** | `/var/lib/radix/wallet.mnemonic` | **You lose the wallet.** It is **24 words**, and it is the only copy — the node does not print it and no log contains it. Write it down, then treat the file as the backup it is. |
| Chain state | `/var/lib/radix/chain.json` | The chain is gone. **Nothing re-creates it for you:** `--peer` is set, but nothing in the shipped node calls `sync_from` on startup (`docs/DEPLOY-DRIFT.md` finding 8). Restore the file, or accept a restart from genesis. |
| Address book, settings | same directory | Cosmetic |

The phrase and the chain are a matched pair: outputs on the chain belong to keys
derived from the phrase. The node **refuses to start** if the phrase is missing while a
chain exists, precisely so this cannot happen by accident.

Back up the whole directory while the service is stopped:

```bash
sudo systemctl stop radix-node
sudo tar czf radix-backup-$(date +%F).tar.gz -C /var/lib radix
sudo systemctl start radix-node
```

## Operating it

```bash
sudo systemctl status radix-node
sudo journalctl -u radix-node -f          # logs
sudo journalctl -u radix-node -n 200      # recent
sudo systemctl restart radix-node
```

The node also writes JSONL events to `/var/lib/radix/node.log`
(`node.start`, `chain.ready`, `tx.accepted`, `block.mined`, `request.rejected`).

### Upgrading

```bash
cd Radix && git pull
sudo ./deploy/install-node.sh     # re-runs rsync, keeps /var/lib/radix
```

Because the wallet is a phrase and the chain is a file, an upgrade is only a code
swap. **A parameter change would not be** — it would be a new derivation version, and
the phrase would need to keep deriving the old wallet. That is what the `v1` tag in
`mnemonic.wallet_seed` is for.

### If you want the fast prover

```bash
sudo apt-get install -y cargo
cd /opt/radix/proof_rust && sudo cargo build --release --bin prove_request --bin verify_request
sudo systemctl edit radix-node.service    # --backend rust is already the default in the unit
```

Proving goes from ~2 minutes to under a second, and **verification — which is what a
node actually does — from 40.3 s to 0.44 s per tagged spend** (91x, measured; 110 ms of
work plus a subprocess per input).

Both binaries are needed: `prove_request` for sending, `verify_request` for checking
transactions. If either is missing the node **refuses to start** and prints the two
commands above, rather than silently falling back to the slow reference implementation.
Pass `--backend python` deliberately if that is what you want.

## Resources

- **Disk:** the chain grows monotonically — spent outputs cannot be pruned, because a
  ring signature hides which output was spent. A testnet is small; this is the scaling
  problem a real network would face.
- **CPU:** proving is the expensive part, and only the node's wallet does it when you
  send from the web UI. Verification is 110 ms per transaction with the Rust backend.
- **RAM:** a few hundred MB. The ring pool is 1024 lattice keys, ~2 MB.

## Troubleshooting

| Symptom | Cause |
|---|---|
| `could not be read as a wallet phrase` | the phrase file is corrupt; restore your written phrase with `wallet --restore` |
| `missing but a chain exists` | the phrase was deleted; restore it or remove the chain deliberately |
| `no node at http://127.0.0.1:8642` | the service is not running — `systemctl status radix-node` |
| app shows `error: HTTP 400` on Send | the node rejected the spend; the reason is in the response and in `node.log` |
| `the Rust prover is not built` | `cargo build --release --bin prove_request` in `proof_rust/` |

## Related

- [`TESTNET.md`](TESTNET.md) — running locally and building the app
- [`SECURITY.md`](SECURITY.md) — what is in scope for a report
- `vault/The Android App.md` — pointing the phone at this node
