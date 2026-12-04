# Running a Gram node or miner

**For the operator of a value-free research network.** This is the operating manual: how to run the
node as a service, configure it, open the right ports (and not the wrong ones), mine, monitor, back
up, upgrade, restore, and respond to an incident. Installation paths — source, wheel, pipx, desktop,
systemd, Docker — are in [`INSTALL.md`](INSTALL.md); the deeper rehearsal record is
[`docs/PACKAGING.md`](docs/PACKAGING.md) and the step-by-step procedures are
[`docs/RUNBOOKS.md`](docs/RUNBOOKS.md).

> [!WARNING]
> **Research prototype. No value. No security claim. Amounts are public.** There is no token sale,
> no market, no custody and no financial return. The consensus and peer-to-peer layers work and are
> tested, but the cryptography has never been professionally audited, and the RPC surface has no
> authentication on its legacy routes. Do not expose this node to the internet, do not put value on
> it, and do not present it to users as private money. **Mainnet refuses to start while the launch
> gate is closed** (decision D22): a node started with `RADIX_NETWORK=mainnet` will exit by design.

---

## 1. What you are operating

A single-process node with a JSON-over-HTTP wallet API, a peer-to-peer gossip/sync layer, a miner
that settles the mempool into blocks, and a CLI/desktop client. The chain is a longest-chain
proof-of-work chain with LWMA difficulty (120 s target, trivial `POW_BITS = 10` for block shape, not
security). Coins enter only through mining: **the genesis allocation is burned** and no node can
spend it ([`docs/GENESIS.md`](docs/GENESIS.md)).

The properties you can rely on, and the ones you cannot, are stated in [`STATUS.md`](STATUS.md) and
[`CRYPTOGRAPHER-GUIDE.md`](CRYPTOGRAPHER-GUIDE.md). The short version for an operator: no known way
to mint coins without a valid proof, a value-binding claim that is conditional and unaudited, public
amounts, effective sender anonymity `n_V` rather than 1,024, and an archival ledger that must be
kept (the ring pool and every output are consensus state — nothing prunes them away).

## 2. Choose a deployment

| deployment | use it for | install |
|---|---|---|
| **systemd on Ubuntu** (recommended for anything long-running) | a node others connect to; automatic restart; hardened unit; managed backup/upgrade | [`INSTALL.md`](INSTALL.md) §3.5, [`docs/PACKAGING.md`](docs/PACKAGING.md) |
| **Docker** | a reproducible container, a second node on one machine, quick trials | [`INSTALL.md`](INSTALL.md) §3.6 |
| **source checkout / wheel**, foreground | development, review, a laptop node | [`INSTALL.md`](INSTALL.md) §3.1–3.3 |
| **desktop applications** | a local wallet/node/miner GUI on a workstation | [`docs/DESKTOP.md`](docs/DESKTOP.md) |

Only the systemd and Docker paths were rehearsed end to end (Ubuntu 26.04 under WSL2, Docker Desktop
on Windows; the honest limits are in `docs/PACKAGING.md` §Status). Windows and macOS have a
CI-built binary, not a rehearsed service install. The shipped deployments bind the HTTP API to
loopback and are meant to be reached through an SSH/VPN tunnel, not a port forward.

## 3. The service

```bash
sudo systemctl status radix-node          # state, recent log lines
sudo systemctl restart radix-node         # restart; the chain persists
sudo systemctl stop radix-node            # stop
sudo journalctl -u radix-node -f          # the JSONL log, live
sudo journalctl -u radix-node -n 100 --no-pager
```

The unit is hardened: dedicated unprivileged `radix` user, no capabilities, `NoNewPrivileges`,
`ProtectSystem=strict` with `/var/lib/radix` the only writable path, private `/tmp` and `/dev`,
seccomp allowlist, `MemoryDenyWriteExecute`, no core dumps, and a bounded restart loop
(5 starts / 2 min). It binds `127.0.0.1` and passes `--backend python` deliberately, so the unit
never silently switches prover. Every directive and why the node survives it is argued in
`docs/PACKAGING.md` §The hardening block. The unit runs the source tree in `/opt/radix` with the
pinned venv at `/opt/radix/.venv`; the desktop binaries are a separate packaged form.

> [!CAUTION]
> **The shipped unit still execs the legacy CLI, not the product `gram node`.** On a fresh
> `/var/lib/radix` the legacy path creates the **repository-derived genesis wallet** (public phrase,
> no funds) and does not perform the product's random-wallet creation or genesis-wallet refusal, so
> a first systemd/Docker start is *not* the `gram node` first run described in [`INSTALL.md`](INSTALL.md).
> With the unit stopped, create your own wallet before it holds anything:
>
> ```bash
> sudo -u radix /opt/radix/.venv/bin/python -m radix_testnet.entry --data-dir /var/lib/radix \
>     wallet --new --wallet-passphrase-file /etc/radix/radix-wallet.passphrase --print-phrase
> sudo systemctl start radix-node
> ```
>
> or restore your own phrase. This is a known deployment gap in the tree, not a security feature;
> the `gram` path is the product path.

A node stops cleanly on `SIGTERM`/`SIGINT` (and `Ctrl+C`): it closes the RPC and peer listeners,
persists the ledger, prints `stopped cleanly at height N; state persisted to <dir>` and exits 0, so
`systemctl stop`/`restart` and container stops are graceful. For scripted checks and CI there is
`gram node --stop-after SECONDS`, which performs the same clean shutdown instead of waiting for a
signal.

A node has two storage modes ([`docs/RUNBOOKS.md`](docs/RUNBOOKS.md), PLAN S-5): **archival**
(every block body) and **pruned** (headers plus the complete ledger, bodies below `prune_depth`
dropped). The ledger — outputs, spent tags, ring pool — is *always* complete: pruning that would
make a valid proof unverifiable is rejected because it would fork the node off. Set the mode with
`node_mode`/`prune_depth` in `config.json` or `RADIX_NODE_MODE`/`RADIX_PRUNE_DEPTH`; leave it unset
and a data directory keeps the mode it already had.

**The service is not automatically a peer of anyone.** On its own it mines a private chain. Connect
it to other nodes only over a private network (see §5).

## 4. Configuration

Precedence: command-line flags override `config.json`, and the documented environment variables
override the file for the settings they name. The file lives in the data directory
(`/var/lib/radix/config.json` on the systemd install) and is created on first start.

| key | default | meaning |
|---|---|---|
| `host` | `127.0.0.1` | HTTP and peer-listener bind address. Anything but loopback disables the unauthenticated `/api/send` route (by design). |
| `port` | `8642` | HTTP node/wallet API. |
| `log_level` | `info` | `debug` / `info` / `warn` / `error`; read at startup. |
| `auto_open_browser` | `true` | local GUI convenience; set false on a server. |
| `auto_mine` | `false` | mine the mempool automatically. Off by default on purpose: a node that silently mines should be a decision, not a surprise. |
| `auto_mine_interval` | `3.0` | seconds between auto-mine attempts. |
| `node_mode` | unset | `archival` or `pruned`; unset keeps the data directory's existing mode. |
| `prune_depth` | unset | how many of the tip's bodies a pruned node keeps (default tied to finality depth, 100). |

The peer listener defaults to port `8643` on the node's bind host. The product CLI moves or disables
it with `gram node --p2p-port PORT` (`0` = ephemeral, `-1` = disabled) and sets fixed peers with
`gram node --peer HOST:PORT` (repeatable); the legacy CLI has the same `--p2p-port`/`--peer` flags.
Run one node per host by default — a second node on the same machine needs a different data
directory *and* a free peer port (`--port`, `--p2p-port`). The shipped unit passes `--p2p-port
8643`; a node behind a VPN should bind the private address with `--host` and treat that as a
deliberate exposure change (§5).

The environment file for the service is `/etc/radix/radix-node.env`
([`deploy/radix-node.env.example`](deploy/radix-node.env.example)); it never holds the wallet
passphrase. Environment variables an operator may set include `RADIX_NETWORK` (leave on testnet),
`RADIX_NODE_MODE`, `RADIX_PRUNE_DEPTH`, `RADIX_LOG_LEVEL`, `RADIX_P2P_SEEDS`,
`RADIX_P2P_DNS_SEEDS`, `RADIX_P2P_ALLOWED_KEYS`, and `RADIX_RPC_TOKEN` (for the authenticated RPC).
`gram config` prints the effective configuration; `gram config --init` writes a default one.

## 5. Ports, peers and firewall

| port | protocol | who talks to it | exposure |
|---|---|---|---|
| 8642 | HTTP (`/api`, `/rpc/v1`, `/metrics`, GUI) | local clients, CLI, wallet; remote clients only with a token and TLS/VPN; monitoring with a token | **loopback only** in the shipped deployment. Never port-forward `/api`. |
| 8643 | peer protocol 5 (X25519 + ML-KEM-768 handshake, AES-256-GCM frames) | other nodes | private network/VPN only; not the public internet. |

The peer layer is **authenticated and encrypted**, not merely private: every peer proves possession
of an Ed25519 node key in a signed handshake, the session key is a hybrid of X25519 and ML-KEM-768,
and every frame after the handshake is AES-256-GCM encrypted
([`docs/TRANSPORT-ENCRYPTION.md`](docs/TRANSPORT-ENCRYPTION.md), [`docs/WIRE-PROTOCOL.md`](docs/WIRE-PROTOCOL.md)).
Frame lengths and timing remain observable; there is no traffic-analysis resistance. Protocol
versions are fail-closed: a v1–v4 peer is refused by name, so **upgrade peers together**.

**Authentication is not authorisation.** With no allowlist every authenticated peer is admitted
(open enrollment, the testnet default). For a closed network, set `RADIX_P2P_ALLOWED_KEYS` to the
comma-separated Ed25519 public keys from each peer's `/api/status` → `p2p.identity` (the same value
appears in the startup log as `p2p.identity`). A malformed allowlist refuses to start rather than
running open. Dial fixed peers with `gram node --peer HOST:PORT` (repeatable) or `RADIX_P2P_SEEDS`;
DNS seeds with `RADIX_P2P_DNS_SEEDS`. This project does not operate public seeds, a DNS seed domain,
a bootstrap fleet or a hosted status page — an operator running a real testnet must provide and
document their own.

Firewall posture: deny inbound 8642 from everything except loopback/VPN; allow 8643 only between
your peers' private addresses; do not forward either port to the internet. With the default
loopback bind the peer listener is local-only: peering between machines means binding the node to a
private-network address (VPN), never the public internet — and that non-loopback bind disables the
unauthenticated `/api/send` route by design. Remote wallet access uses the authenticated `/rpc/v1`
surface with a bearer-token file, TLS (node-terminated or a TLS proxy), and per-token/per-IP rate
limits — [`docs/RPC.md`](docs/RPC.md) has the contract and honest limits of a shared token.

## 6. Mining

Coins enter the chain only through mining. There is **no economic layer**: no sale, no market, no
custody, and the token has no value. The chain has no fee market — every pending transaction is
included in the next block this node mines, ordered by transaction id, and a higher fee buys no
priority. The mempool holds up to 64 transactions; a full pool evicts by fee rate. The minimum fee is
1 atom; the block reward and the 10% treasury burn are defined in
[`docs/CONSENSUS-SPEC.md`](docs/CONSENSUS-SPEC.md) §13.

Mine with the product CLI, the desktop miner, or the API:

```bash
gram miner                # follow a node's mempool and mine
gram miner --once         # one block on demand
gram miner --no-empty     # strict mempool-only: refuse to mine an empty block
python -m radix_testnet.cli mine --watch --interval 2.0     # source-tree equivalent
```

**First coins.** The genesis allocation is burned, so a fresh wallet starts at zero. Start
`gram node`, then run `gram miner` in another terminal: **on an empty mempool the default is to
mine a coinbase-only block**, which is consensus-valid and is how a fresh node gets its first coins.
This is allowed on **testnet/devnet only** — the node refuses `allow_empty` elsewhere — and the
coinbase reward becomes spendable after `COINBASE_MATURITY = 100` blocks. `--no-empty` restores
strict mempool-only mining; `/api/mine` accepts `allow_empty` in the body or query string on
testnet/devnet for the same purpose. At the 120 s block target an operator should budget hours for a
first mature reward, not seconds; `gram doctor` and `gram --help` print the same path. The first run
creates a **new random wallet** (the repository-derived genesis wallet is refused by default; it is
reachable on testnet/devnet only with `--allow-genesis-wallet`, and it has a public phrase, no funds
and no privacy). **Back it up**: the encrypted keystore plus passphrase, or the recovery phrase
printed once with `--print-phrase` on the first start. Never put value behind a mining wallet:
reward maturity, reorgs and the unaudited state all argue against it.

## 7. Monitoring

The node exposes Prometheus metrics on the **authenticated** RPC surface — `GET /metrics`,
`/rpc/v1/metrics`, `/api/metrics` — served by one handler with the same bearer-token gate as the rest
of `/rpc/v1` (a tokenless node answers `503 auth_not_configured`). Configure `rpc.json` with a
`token_file` (`0600`) and scrape with that token in the `Authorization` header; never put the token
in a URL. `deploy/prometheus.yml`, `deploy/alerts.yml`, `deploy/grafana/radix-node-dashboard.json`
and `deploy/promtail.yml` are the shipped stack.

The four required signals: **tip lag** (`radix_tip_lag_blocks`, negative = behind; alert at >3
blocks behind the best peer for 5 min), **peers** (`radix_peers{state="inbound|outbound|banned"}`,
`radix_peer_store_live`; alert when no inbound peer and no live peer for 10 min), **mempool**
(`radix_chain_mempool_transactions`; alert above 48/64 for 10 min), and **disk**
(`radix_disk_free_bytes`/`radix_disk_total_bytes`; warning below 10% or 1 GiB, critical below 5% or
512 MiB). Two more complete the set: **not syncing** (>3 behind and height unchanged for 10 min) and
**node down** (Prometheus `up == 0`, 2 min). Thresholds, rationale and the runbook anchor for each
alert are in [`docs/O-4-MONITORING.md`](docs/O-4-MONITORING.md) §6; the step-by-step response is in
[`docs/RUNBOOKS.md`](docs/RUNBOOKS.md) §15.

**What is verified and what is not.** The endpoint, auth gate, per-scrape cost, cardinality (worst
case 40 series, no id-valued labels), the alert rules and dashboard queries are tested against a
live node. The consuming stack was **not deployed** in the project environment: Prometheus, Grafana,
Loki and Promtail were not installed, so the files are schema-valid and metric-checked, not exercised
end to end ([`deploy/README.md`](deploy/README.md)). Run `promtool check config` when you deploy
them.

Quick health checks without Prometheus:

```bash
curl -s http://127.0.0.1:8642/api/status | head -c 600
gram status
```

The fields that matter: `height`, a 64-hex `tip`, `wallet.encrypted` true and `wallet.fresh` false
after first run, a non-empty `p2p.identity`, `disk.degraded` false, and `supply.consistent` true.
A listening node with no chain, a locked wallet or no node key is **not** healthy — that is exactly
what the Docker healthcheck and the installer's post-start check enforce.

## 8. Logs

The node writes one JSON object per line to `node.log` in the data directory **and** to stderr
(the systemd unit sends stderr to the journal). Every record carries `ts` (UTC), `event` (a stable
dotted name such as `chain.ready`, `tx.accepted`, `rpc.rate_limited`) and `level`. Event-specific
fields are open — a shipper must not assume a fixed set. The log never contains the passphrase,
bearer token or a private key.

```bash
sudo journalctl -u radix-node -f | grep '"level": "error"'     # after a restart storm or failure
ls /var/lib/radix/node.log                                     # the on-disk copy
```

`log_level` is read at startup: `debug` adds high-volume events, `info` carries lifecycle and
accepted work, `warn` carries refusals and degraded conditions, `error` needs an operator. Rotation
is installed by `deploy/logrotate.d/radix-node` (daily, 7 compressed copies, no restart needed);
`deploy/promtail.yml` ships the same file to Loki with `level`/`event` labels
([`docs/O-4-MONITORING.md`](docs/O-4-MONITORING.md) §8).

## 9. Backups

**The data directory is the only copy of this chain.** A single-machine testnet has no peers to
re-sync from, and a corrupted ledger cannot be repaired from peers in general. What to protect:

- the data directory (`/var/lib/radix`): `chain.json` (SQLite), `wallet.keystore`, `node.key`,
  `peers.json`, `bans.json`, `settings.json`, `node.log`;
- the wallet passphrase (`/etc/radix/radix-wallet.passphrase`) — deliberately **outside** the data
  directory, so a copy of the data directory is not simultaneously the lock and the key;
- the wallet's recovery phrase, recorded somewhere safe and offline.

Use the verified snapshot tool, not a file copy of a live WAL database:

```bash
sudo -u radix /opt/radix/.venv/bin/python /opt/radix/scripts/chain_tool.py check   /var/lib/radix
sudo -u radix /opt/radix/.venv/bin/python /opt/radix/scripts/chain_tool.py backup  /var/lib/radix /var/backups/radix/chain.sqlite
sudo -u radix /opt/radix/.venv/bin/python /opt/radix/scripts/chain_tool.py restore /var/lib/radix /var/backups/radix/chain.sqlite
```

`backup` verifies the source, writes with SQLite's online-backup API and re-verifies the snapshot;
`restore` verifies into a staging directory before touching live data. A plain copy of the stopped
directory also works (`docs/RUNBOOKS.md` §3). Backups contain secrets: keep them private, encrypt
them, and test a restore before you need one. The upgrade script takes both a verified snapshot and
a full data-directory archive under `/var/backups/radix/<timestamp>/`.

## 10. Restart, upgrade, rollback

A restart is safe: the chain and wallet are persisted, and the service is enabled
(`WantedBy=multi-user.target`). After a restart, verify the same wallet fingerprint, the same
`p2p.identity`, and a height/tip that did not go backwards — `scripts/upgrade_checks.py` does exactly
that comparison. `wallet.fresh: true` after a restart means the wallet was **not found** and a new
one was created: stop and restore from backup.

Upgrade with the script, never by copying files over a live install:

```bash
cd Gram && git fetch --tags && git checkout <release-tag>
sudo bash ./deploy/upgrade-node.sh                  # backup, swap, verify, auto-rollback
sudo bash ./deploy/upgrade-node.sh --list           # recorded backups
sudo bash ./deploy/upgrade-node.sh --rollback <ts>  # manual return
```

The script records status, stops the unit, validates the data directory, takes the verified
snapshot and full archive, installs the new code and pinned dependencies, starts, and compares
wallet/identity/height/tip; on failure it restores the backup and reports non-zero. The on-disk
state is **forward-only**: an older node refuses a newer schema by name, so a downgrade requires the
snapshot restore, not just the old code. A peer-protocol bump is a network event: upgrade all nodes
together or they refuse each other by design. Details, measured timings and the manual rollback are
in [`docs/PACKAGING.md`](docs/PACKAGING.md) §Upgrade; the general procedures are
[`docs/RUNBOOKS.md`](docs/RUNBOOKS.md) §4–5.

## 11. Security notes

- **RPC**: the legacy `/api` surface has **no authentication**. The shipped units bind it to
  loopback, and `/api/send` refuses a non-loopback listener (no opt-in flag). For remote access use
  the authenticated `/rpc/v1` contract with a token file and TLS; the token goes in the
  `Authorization: Bearer` header only, is rate-limited per token and per IP, and is never accepted
  in a URL. Read [`docs/RPC.md`](docs/RPC.md) §3 and §5 before exposing anything.
- **Keys**: the wallet keystore is encrypted under a passphrase; the P2P identity is `node.key`
  (0600). A fresh data directory gets a **new random wallet**; the repository-derived genesis
  wallet (public phrase, zero balance) is refused by default and only reachable on testnet/devnet
  with `--allow-genesis-wallet`. **Back up the keystore + passphrase, or the recovery phrase**
  printed once with `--print-phrase` on the first start; do not put the passphrase in the
  environment or a command line on a shared host (the unit passes a `0600` file, the less-safe
  unattended path). An OS-keystore copy (Windows DPAPI) and a separate signing process are
  available; there is no hardware wallet ([`docs/RUNBOOKS.md`](docs/RUNBOOKS.md) §14).
- **First coins / mining**: a fresh node has no coins (the genesis allocation is burned). On
  testnet/devnet, `gram miner` mines consensus-valid coinbase-only blocks when the mempool is
  empty; the reward matures after 100 blocks. The product mines at the protocol's 120 s target —
  budget hours for a first mature reward, not seconds.
- **Host**: dedicated unprivileged user, hardened unit, full-disk encryption, no core dumps, a
  patched OS. The unit's hardening is only the node's own confinement; it does not firewall the
  machine and does not protect the passphrase from root.
- **Network**: peers are authenticated and encrypted, but the network is open-enrollment unless
  you allowlist; protocol downgrade is refused; there is no padding or traffic-analysis resistance.
- **The software is unaudited.** These are prototype controls on a prototype. They do not make it
  fit to hold value or to promise privacy to users.

## 12. Incidents

**Suspected exploit, bad release or unexpected chain behaviour.** The first action is to stop
producing, and not to delete anything:

1. `sudo systemctl stop radix-node` (or Ctrl+C for a foreground node). The node stops cleanly on
   `SIGTERM`/`SIGINT` — listeners closed, ledger persisted, `stopped cleanly at height N` printed.
   Stopping does **not** roll back state; it prevents further blocks and further spend acceptance
   on this node.
2. Preserve the data directory, `node.log`, the journal output and the exact release/commit you ran
   (`gram version`, `git rev-parse HEAD`). Copy them aside; do not edit them.
3. Run `chain_tool.py check` and record the result. A failed check is information, not a reason to
   wipe the directory.
4. Follow the restore/rollback procedures in [`docs/RUNBOOKS.md`](docs/RUNBOOKS.md) §5–§8, and the
   upgrade script's `--rollback` path for a bad release.
5. Report what happened with a reproduction if you can; the project's finding convention is in
   [`CRYPTOGRAPHER-GUIDE.md`](CRYPTOGRAPHER-GUIDE.md) §6 and [`CONTRIBUTING.md`](CONTRIBUTING.md).
   Do not announce a fix before the reproduction is recorded.

**Chain halt (no new blocks):** check that a miner is running and funded, that the mempool is not
empty, that the tip timestamp is advancing, and that the peer set is alive. A static height between
blocks is normal; the alert requires "behind *and* not advancing".

**Key compromise:** stop the node, treat the wallet as lost and restore it from its recovery phrase
into a **new** data directory (do not overwrite the evidence), rotate the P2P identity by removing
`node.key` (this changes `p2p.identity`, so update every allowlist), and record the incident. Core
dumps are disabled by the unit; a copied process memory is a full compromise of the wallet.

**Do not "fix" a mainnet gate refusal.** `RADIX_NETWORK=mainnet` exits deliberately while the launch
gate is closed; there is no supported bypass ([`docs/DECISIONS.md`](docs/DECISIONS.md) D22).

## 13. Operational checklist

First day: install and pass `gram doctor`; verify `/api/status` (chain, encrypted wallet, node
identity, `supply.consistent`); record the wallet fingerprint, `p2p.identity` and genesis hash;
back up the passphrase and data directory separately; put monitoring/alerts in place before anyone
depends on the node; keep the release commit recorded.

Ongoing: watch tip lag, peers, mempool and disk; rotate and ship logs; take verified backups;
re-run `gram doctor` after any environment change; check the supply invariant
(`supply.consistent`) and the height of the node against peers; upgrade with the script and verify;
keep the "testnet, no value, unaudited" label on every surface.

---

*Research prototype — no value, not audited, amounts public. AI role-play experiment label applies to
the 2026-12-04 launch-candidate package; it is not an audit and no third party signed it. The
maximum defensible statement is the D21 claim level, and the maximum defensible deployment is a
monitored, value-free research network.*
