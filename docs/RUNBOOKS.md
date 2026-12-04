# Runbooks: start, stop, upgrade, rollback, reindex, restore, chain halt

**Status: rehearsed on one machine, 2026-12-02.** These are procedures, not prose. Every
command below marked **TESTED** was actually executed against a throwaway data directory on
a Windows 11 host (Python 3.12.10, package `gram-testnet 0.1.0`, source at `C:\Radix`), and
the "expected output" blocks are what that execution printed. Anything that could not be
executed here is marked **UNTESTED** with the reason; a command being in this file does not
mean it was run.

The three numbers to know before reading anything else:

- **`p2p` wire protocol is version 5** (`radix_testnet/p2p.py::PROTOCOL_VERSION`; N-10 bumped it
  from 4 for the headers-first sync redesign -- the transport frames are unchanged, every
  refusal is by version number, and there is no downgrade). A v5 node refuses a v1-v4 peer and
  refuses a classical-only key exchange.
- **The chain state file is schema version 10** (`radix_testnet/store.py::STATE_VERSION`). A
  build can *read* an older database only where the chain it describes is still reproducible
  (migrations 1→…→10, and since D13 a chainful pre-10 file is refused by name because the block
  protocol version changed every hash) and refuses a *newer* one, so a code downgrade after a
  schema bump is a restore-from-backup operation, not a swap. A v6 or older file that carries a
  pre-F-2 (envelope version 4) transaction is refused at load: the compact envelope changes the
  transaction ids and block hashes, so there is nothing to migrate.
- **`/api/send` exists only on a loopback bind** (PLAN A-2). On any other `--host` the node
  starts, serves reads and mining, but refuses every spend with HTTP 403 and says so in status
  and at startup. A "LAN-accessible node" can be read but not spent from; use a tunnel.

**A note on the tree this was rehearsed against.** Other work was editing the node while this
document was being written: `radix_testnet/rust_backend.py`, `cli.py` and `node.py` changed
between 03:36 and 03:41 UTC on the rehearsal day, adding CLI read commands, a `--json` flag,
the `rpc` status block and the A-2 send rule. Every procedure below was re-checked against the
tree *after* those edits (last re-check ~03:48 UTC), including first start, a 104-block
restart, phrase removal/restore, corrupt and newer-schema chain refusal, directory wipe,
p2p v2/v3 handshake (the tree was protocol 3 then; the current build is protocol 5),
allowlist refusal, peer-no-sync, and the A-2 rule. Line numbers are from
that tree; if the checkout has moved again, re-run the R11 checklist before trusting them.

> [!WARNING]
> Research prototype. No value, no security claim, no authentication on the HTTP API, no
> rate limiting. The shipped configuration binds loopback only. See [`../DEPLOY.md`](../DEPLOY.md) and
> [`../SECURITY.md`](../SECURITY.md). This document assumes a **single node**; the shipped
> node does not sync, discover peers, or reindex from the network (see R6 and
> [`DEPLOY-DRIFT.md`](DEPLOY-DRIFT.md)).

---

## Status legend

| Mark | Meaning |
|---|---|
| **TESTED** | Executed on this machine; expected output below is observed output. |
| **PARTLY TESTED** | The parts that can run on Windows were executed; the Linux/systemd part was not. |
| **UNTESTED** | Not executed. The command is copied from `deploy/`, `DEPLOY.md` or the source and must be rehearsed before you rely on it. |

Rehearsal environment: Windows 11, `python 3.12.10`, source checkout at `C:\Radix`, no
systemd, no root, no second machine, no older release available, `git` deliberately not used.
All rehearsal data directories were under `%TEMP%\radix-runbook-20261202-032922\`. Nothing in
the repository was modified or deleted during the rehearsal.

---

## 0. Data directory: what you must not lose

The node keeps everything in one directory. For the systemd deployment that is
`/var/lib/radix`; on Windows it is `%LOCALAPPDATA%\RadixTestnet`; `--data-dir` overrides it.

| File | Meaning | If lost |
|---|---|---|
| `wallet.keystore` | **The wallet**, encrypted at rest (scrypt + AES-256-GCM, PLAN W-3; see R12). Secret. A fresh node writes it under a passphrase the operator supplies; `--restore` accepts 12/15/18/21/24-word BIP-39 phrases and stores the result encrypted. Mode 0600 where POSIX modes apply. | **The wallet is lost** unless you have this file **and** the passphrase (or the recovery phrase written down on paper). The node **refuses to start** if it is missing while `chain.json` exists. |
| `wallet.mnemonic` | **Legacy pre-W-3 plaintext wallet.** Read exactly once to migrate it into `wallet.keystore`, then removed. A build of this tree never writes it. See R12. | If it is left behind, the wallet is not actually protected. The node migrates it on next start (or `wallet --encrypt`); it refuses to start if the file cannot be migrated. |
| `wallet-nonces.sqlite3` | Durable AES-GCM nonce history for keystore writes. Not needed to decrypt anything; regenerated if missing. | Cosmetic. Do **not** restore an older copy of this file while keeping a newer `wallet.keystore`; it must not be rolled back independently (R12). |
| `wallet-passphrase.dpapi` | **Optional W-4 convenience:** the wallet passphrase protected by the Windows OS keystore (DPAPI, current-user scope), written only by `wallet --keychain-store`. Not a wallet file and not usable outside the same Windows user. See R14.1. | The convenience copy is lost; the wallet is **not** — keep the written passphrase and `wallet.keystore`. Re-run `--keychain-store` after re-keying. |
| `signer.json` | **Runtime only (W-4):** the signing process's loopback endpoint and per-run session token, 0600 while a `signer` runs; removed on a clean stop. Secret: the token is a signing capability for the life of the run. See R14.2. | Nothing persistent is lost; start the signer again. A stale file is replaced by the next start, and clients pointed at it fail with "unreachable". |
| `chain.json` | **Since PLAN S-1 this file is a SQLite state database** (WAL, state schema 9): blocks, outputs, spent tags, pool, mempool, supply accounting. The `.json` name is kept because every caller and script finds the state by it. The node never re-verifies it on load (it trusts its own file). `chain.json.database` marks the directory as database-backed; `chain.json.v8.bak` is the pre-migration JSON file, written once and never read automatically. | **The chain is lost.** There is no reachable re-sync (R6). Restore from a verified snapshot (`python scripts/chain_tool.py restore`) or start a new chain from genesis. Do **not** copy `chain.json` by hand while a node is running; make snapshots with `python scripts/chain_tool.py backup`. |
| `chain.json.database` | Marker recording that `chain.json` was a state database. Used to refuse an old JSON file copied over a live database (which would silently roll the chain back). | The database is still the state; the marker is rewritten on the next save. Remove it only to *intend* a rollback. |
| `chain.json.v8.bak` | The v8 JSON file the migration replaced. Written once (first migration wins), never read automatically, never deleted by the node. | The pre-migration undo; cosmetic otherwise. Remove it once you are satisfied with the database. |
| `node.key` | This node's long-term Ed25519 peer identity (`p2p.identity` in `/api/status`). Secret (private half). | Not funds, but every peer's allowlist names the old public key; peers refuse the new one until it is added there. |
| `config.json` | host/port/log level/auto-mine settings used by the desktop launcher. | Defaults; cosmetic. |
| `addressbook.json`, `settings.json` | GUI conveniences. | Cosmetic. |
| `node.log` | JSONL event log (same events also go to stderr, i.e. the journal under systemd). | Cosmetic. The recovery phrase is **never** written here. |

Two safety rules for this prototype:

1. **One process per data directory.** The node takes no lock file. Rehearsed before PLAN S-1:
   two node processes started on the same directory both loaded and served height 104
   simultaneously; each held its own in-memory chain and wrote the whole JSON file on every
   mutation, so the last writer won — the two processes overwrote each other's blocks. Since S-1
   the state is a SQLite database: concurrent writers are serialised by its lock (a second writer
   fails with `EBUSY` after the 30 s busy timeout rather than interleaving), but two node
   processes sharing one directory is still not supported — the in-memory chains diverge and each
   overwrites the other's committed state. Do not do this.
2. **A fresh install gets a wallet.** Since the productisation change (2026-12-04) the `gram`
   launcher creates a **new random wallet** on a fresh data directory; the repository-derived
   genesis phrase (`radix_testnet/params.py::genesis_wallet()`, fingerprint `4c55eb13`, zero
   balance) is refused by default and only reachable on testnet/devnet with
   `--allow-genesis-wallet`. The rehearsals below predate that change and record the legacy
   `python -m radix_testnet` path; their `4c55eb13` fingerprints are historical. For the legacy
   path the old trap still applies: the encrypted keystore created on a brand-new directory held
   `params.genesis_phrase()`, fingerprint `4c55eb13` — the same on every fresh node (the
   passphrase is not; it is supplied by the operator and never written). If you
   want a wallet that is actually yours, install your own phrase with
   `wallet --restore --force` (R7) and write it down; otherwise a wiped directory "comes back"
   with the same wallet fingerprint and looks restored when it is not (R7.5). **Changed by W-6
   (R7.9):** replacing a wallet whose fingerprint differs now also requires
   `--replace-wallet`; `--force` alone is refused. A fresh directory has no wallet file yet, so
   the first install needs neither flag.

The recovery phrase is **not** in the journal, stdout, `node.log`, or any captured log, and the
wallet passphrase is never written anywhere by the node. (Since W-4 the **operator** can ask for a
DPAPI-protected copy with `wallet --keychain-store` — R14.1 — which is an explicit action, not a
node write.) Rehearsed: the phrase appears nowhere in the captured stdout/stderr/node.log of any
start or restart below, the keystore bytes contain no phrase, and the installer is written not to
go looking for it in the log.

---

## 1. First start

### 1a. From source on this machine — TESTED

Use a temporary/throwaway directory while rehearsing. Do not rehearse against
`%LOCALAPPDATA%\RadixTestnet` or `/var/lib/radix`.

```powershell
$env:RADIX_TESTNET_UNATTENDED = "1"   # second key: 'unattended is less safe, I mean it'
$env:RADIX_WALLET_PASSPHRASE = "first-start-rehearsal-passphrase"
$DATA = Join-Path $env:TEMP "radix-first-start"
python -u -m radix_testnet.cli --data-dir $DATA --backend python `
    node --host 127.0.0.1 --port 18745 --p2p-port -1
```

**PLAN W-3: the wallet is encrypted at rest and the node needs a passphrase.** On a terminal
the node asks for it (twice when creating or replacing a wallet, once to unlock). When there is
no terminal — systemd, CI, the rehearsals in this document — it **refuses to start** rather
than quietly writing an unprotected wallet, unless the two-key unattended path is set:
`RADIX_TESTNET_UNATTENDED=1` *and* either `RADIX_WALLET_PASSPHRASE` or
`RADIX_WALLET_PASSPHRASE_FILE=<0600 file>`. The node prints a `LESS SAFE` warning on stderr and
logs `wallet.unattended_passphrase`; `/api/status` reports `wallet.passphrase_source` and
`wallet.unattended`. A lone `RADIX_WALLET_PASSPHRASE` with no `RADIX_TESTNET_UNATTENDED=1` is
refused, so a stray environment variable cannot silently unlock a production wallet. Details:
R12.

Notes: `--data-dir` and `--backend` are **top-level** options and must come **before** the
`node` subcommand (the unit file says this too). `--p2p-port -1` disables the peer listener
for a local rehearsal; `0` also disables it; omit it to listen on 8643. `--backend python` is
the slow reference prover, and it is what `deploy/radix-node.service` currently uses. The
source default is `--backend rust`, which refuses to start if the Rust binaries are missing.

**Host binding rule (PLAN A-2), tested.** The `/api/send` route is served only when the socket
is bound to a loopback address (`127.0.0.1`, `::1`, or a name that resolves to one). On a
non-loopback bind (`0.0.0.0`, a LAN address, a Tailscale/WireGuard address) the node still
starts but prints a warning and refuses spends. Observed with `--host 0.0.0.0`:

```text
WARNING: /api/send is DISABLED on this listener (/api/send is disabled because this node is
bound to '0.0.0.0', which is not a loopback address. …)
```

`POST /api/send` then returns HTTP 403 with (observed, body):

```json
{"error": "/api/send is disabled because this node is bound to '0.0.0.0', which is not a loopback address. The route is unauthenticated and signs spends from this node's wallet, so serving it on a network address would let anyone who can reach the port spend the wallet. Run the node on 127.0.0.1 and use the local GUI or CLI, or reach it through an SSH or VPN tunnel."}
```

and `/api/status` reports it in the `rpc` block:
`"rpc": {"bind": "0.0.0.0", "send": {"enabled": false, "refusal": "…"}}`. This is a policy,
not a flag; there is no opt-in. It makes the old "bind 0.0.0.0 for LAN testing" advice in
`DEPLOY.md` wrong — see [`DEPLOY-DRIFT.md`](DEPLOY-DRIFT.md) DD-17.

Expected stdout on the **first** start of an empty directory (observed, with the unattended
passphrase path set; a terminal prompt substitutes for the two environment variables):

```text
GRAM TESTNET -- NO VALUE, NO SECURITY CLAIM, NOT A CURRENCY. Local harness for exercising the Candidate-B proof.

NEW WALLET - the recovery phrase is NOT printed here and is NOT stored in plain text.
It is encrypted in <$DATA>\wallet.keystore; the passphrase is
required to unlock it and is not stored anywhere. Back up that file AND remember
the passphrase separately: either one alone cannot restore the wallet.
wallet fingerprint 4c55eb13
gram testnet node on http://127.0.0.1:18745  (Ctrl+C to stop)
TESTNET - NO VALUE - NO SECURITY CLAIM
```

Expected stderr (this is the journal under systemd; observed, with `<...>` abbreviating and the
unattended warning kept verbatim because its absence would be the signal that something is wrong):

```json
{"data_dir": "<$DATA>", "event": "node.start", "persist": true, "ts": "<utc>"}
{"event": "p2p.identity_created", "identity": "<64-hex>", "path": "<$DATA>\\node.key", "ts": "<utc>"}
{"allowed_keys": 0, "event": "p2p.identity", "identity": "<64-hex>", "policy": "open-enrollment", "ts": "<utc>"}
WARNING: the wallet passphrase was read from the environment variable RADIX_WALLET_PASSPHRASE. ... LESS SAFE ...
{"event": "wallet.unattended_passphrase", "source": "the environment variable RADIX_WALLET_PASSPHRASE", "ts": "<utc>"}
{"event": "wallet.keystore_created", "fingerprint": "4c55eb13", "path": "<$DATA>\\wallet.keystore", "ts": "<utc>"}
{"event": "chain.ready", "height": 0, "outputs": 1, "pool": 1025, "ts": "<utc>"}
```

First start took about 4 seconds from process launch to a serving node (genesis construction
and wallet derivation dominate; scrypt + AES-GCM keystore creation adds ~0.3 s with the current KDF profile). Files created
(observed sizes; on Windows the directory ACL applies instead of POSIX mode 0600):

```text
chain.json             22635   (schema version 3)
config.json              145
node.key                  92   (public/private identity, mode 0600 on POSIX)
node.log                1418
wallet-nonces.sqlite3   8192   (durable AES-GCM nonce history; not needed to decrypt)
wallet.keystore          315   (encrypted; the phrase is NOT in it; mode 0600 on POSIX)
```

Verify:

```powershell
curl.exe -s http://127.0.0.1:18745/api/status
python -m radix_testnet.cli --url http://127.0.0.1:18745 status
```

Observed `status` CLI output (current tree; `--json` prints the raw reply with a leading
banner, for scripts):

```text
height        0
tip           1101e0d5fe6b6e825d1b0982a049bbfec94acbd6ebedaaffb49d5771fbaefa98
mempool       0
utxo          1
ring pool     1025
faucet        0 over 0 notes
backend       python
parameters    q = 4294966337, depth 2, ring 1024, k' 1
send          enabled
```

The `send` line is the A-2 rule (above): `enabled` only on a loopback bind, otherwise
`disabled` plus the reason. Newer CLI builds also have read-only commands that are useful
during an incident — `blocks`, `mempool`, `accounts`, `history`, `addressbook`, `settings`,
`tx` — but none of them change chain state.

Observed `/api/status` fields that matter for the rest of this document:

| Field | First start value | Meaning |
|---|---|---|
| `height` | `0` | Only the genesis block exists. |
| `tip` | `f48109e4…17eb` | Current build's genesis block hash. A different tip at height 0 means a different genesis seed/version — a different chain. |
| `wallet.fresh` | `true` | **This run created** the wallet file. It says nothing about whether a chain existed — a chain is created only when there is no `chain.json`, and the node refuses to create a wallet when `chain.json` is present. |
| `wallet.fingerprint` | a random fingerprint | The fresh random wallet (product path); the legacy path used `4c55eb13` (repo-derived, public, zero balance). |
| `faucet.balance` | `0` | The genesis allocation is **burned**: no key can spend it. Coins enter only as block rewards — and see the next note. |
| `p2p.protocol` | `2` | **Wrong.** The wire protocol is 3. This status field is hard-coded to `2` at `radix_testnet/node.py:960`; do not use it to decide what a peer speaks. See [`DEPLOY-DRIFT.md`](DEPLOY-DRIFT.md). |
| `rpc.bind`, `rpc.send.enabled` | `127.0.0.1`, `true` | The actual bind address and whether the A-2 rule allows this listener to sign spends. `false` on any non-loopback bind (R1a). |

> [!CAUTION]
> **A fresh node cannot produce its first block.** `POST /api/mine` goes to
> `Chain.mine(allow_empty=False)`, which refuses on an empty mempool. Observed:
> `python -m radix_testnet.cli mine` exits 1 with `refused: nothing to mine`, and the node
> logs `{"event": "request.rejected", "reason": "nothing to mine", "route": "/api/mine"}`.
> A fresh node has a zero balance, so it cannot create the transaction that would let it
> mine. Blocks only arrive from a peer that already has a chain, or from a restored
> `chain.json`. This is a real product gap, not a mistake in the procedure.

### 1b. systemd on Ubuntu (`/opt/radix`, `/var/lib/radix`) — UNTESTED

> **O-2 update (2026-12-03): this section is now historical.** The systemd install was
> rehearsed end to end on Ubuntu 26.04 under WSL2 (systemd 259): `deploy/install-node.sh`
> installs, starts, survives a reboot, and is upgraded/rolled back with measured times. The
> shipped unit now passes the wallet passphrase from
> `/etc/radix/radix-wallet.passphrase` (outside the data directory) and the installer creates
> that file itself, so the "unit has no terminal / not updated for W-3" warning below no longer
> describes `deploy/`. Use **[`PACKAGING.md`](PACKAGING.md)** as the current procedure;
> `DEPLOY.md` still carries the pre-O-2 text.

Not executable when this section was written: this machine had no systemd, no root, and was not
Ubuntu. Commands below are from [`../DEPLOY.md`](../DEPLOY.md) and
[`../deploy/install-node.sh`](../deploy/install-node.sh) as they were then; none were run.

```bash
# UNTESTED
sudo apt-get install -y git
git clone https://github.com/xhimnijx/Gram.git
cd Gram
sudo ./deploy/install-node.sh
```

`install-node.sh` creates the `radix` service user, rsyncs the tree to `/opt/radix`, builds
`/opt/radix/.venv`, creates `/var/lib/radix` (mode 0700), installs
`deploy/radix-node.service`, enables it and restarts it. **WARNING, PLAN W-3:** the shipped
systemd unit has no terminal, so the node now **refuses to start** until a passphrase source is
configured. `install-node.sh` and `deploy/radix-node.service` have not been updated for this
and are UNTESTED with W-3. The unit needs a drop-in — the passphrase file must be readable by
the `radix` service user and not world-readable:

```bash
# UNTESTED, and needed before the first W-3 start on systemd
sudo install -m 0600 -o radix -g radix /dev/null /etc/radix-wallet-passphrase
sudo -u radix -- sh -c 'read -r -s p; printf "%s" "$p" > /etc/radix-wallet-passphrase'
sudo systemctl edit radix-node.service
# in the drop-in:
# [Service]
# Environment=RADIX_TESTNET_UNATTENDED=1
# Environment=RADIX_WALLET_PASSPHRASE_FILE=/etc/radix-wallet-passphrase
sudo systemctl daemon-reload
sudo systemctl restart radix-node
```

This is the documented unattended path (R12); it is **less safe** than typing the passphrase,
so the unit is expected to print the `LESS SAFE` warning to the journal and to report
`wallet.unattended: true` in `/api/status`. Verify with:

```bash
# UNTESTED
curl -s http://127.0.0.1:8642/api/status      # wallet.encrypted true, wallet.unattended true
sudo journalctl -u radix-node -n 50 --no-pager  # must contain no phrase and no passphrase
sudo systemctl status radix-node
```

**UNTESTED, and possibly wrong:** `DEPLOY.md` says the installer "prints the recovery phrase
once"; the current script does not print it at all (AUDIT-3 M-2 fix) and instead prints the
file path. `DEPLOY.md` also says to write down "the 12 words"; the phrase is **24 words**.
And the installer's hint "(read it, move it somewhere safe, then remove it)" is dangerous:
removing the wallet file while `chain.json` exists makes the node refuse to start (R7.2).
Copy the keystore (and keep the passphrase, separately); do not remove either. See
[`DEPLOY-DRIFT.md`](DEPLOY-DRIFT.md).

### 1c. Verify the genesis before starting — TESTED

Block zero is the network identity, and a node with no peer has nothing to compare it against.
Before a first start — or after restoring a state directory — run the preflight against the
published hash. It recomputes block zero and exits non-zero with both hashes if the chain is
anchored to a different genesis:

```powershell
python scripts/genesis.py preflight --data-dir <data-dir>
python scripts/genesis.py preflight --data-dir <data-dir> --expect f48109e4…17eb
```

The published hash, its exact inputs and the history of every superseded hash are in
[`GENESIS-HASH.md`](GENESIS-HASH.md). The node process itself does **not** yet check the local
genesis at startup: PLAN X-2 records the exact `node.py` patch in that document, not applied
because of the item's write scope. Until it is applied, a wrong-network node looks healthy until it
meets a peer — and then the handshake refuses it, which is the first and only local signal.

---

## 2. Stop and start

### 2a. Stop/start a rehearsal node — TESTED

Stop the process; state is written after every mutation (`atomic_write` → temp file →
`os.replace`), so no shutdown flush is needed. Killing the process is safe for the state.

```powershell
# find and stop the node process (or press Ctrl+C in the console that started it)
Get-Process python | Where-Object { $_.Id -eq <PID> } | Stop-Process
# verify nothing is listening
curl.exe -s --max-time 2 http://127.0.0.1:18745/api/status
```

Observed after `Stop-Process -Id <pid> -Force`:

```text
port down
```

(the `curl`/`Invoke-WebRequest` connect fails; the node prints nothing because it was
terminated, not interrupted). Observed once in the rehearsal, when an ordinary client
disconnected a keep-alive socket: stderr received a `ConnectionResetError` traceback from the
HTTP handler thread. It is noise, not corruption: see [`DEPLOY-DRIFT.md`](DEPLOY-DRIFT.md).

The only shutdown message the node has is the one Ctrl+C prints to stdout — `stopped` — and
there is no signal handler for `SIGTERM`; systemd's default stop therefore kills the process
the same way `Stop-Process` does. That is acceptable because nothing is buffered in memory
that is not already on disk (each block/tx is persisted before the API returns), but it means
**do not assume a graceful drain of in-flight HTTP requests**.

Restart and verify (same directory):

```powershell
python -u -m radix_testnet.cli --data-dir $DATA --backend python `
    node --host 127.0.0.1 --port 18745 --p2p-port -1
```

Observed difference from first start: **no** `NEW WALLET` block, and status shows
`wallet.fresh: false`, the same `wallet.fingerprint`, the same `node.key` identity, and the
same height/tip/balance as before the stop. Observed on the 104-block rehearsal chain:

| Field | Before stop | After restart |
|---|---|---|
| `height` | 104 | 104 |
| `tip` | `0000c625…3c32` | `0000c625…3c32` |
| `faucet.balance` | 187200 | 187200 |
| `wallet.fresh` | false | false |
| `wallet.fingerprint` | `4c55eb13` | `4c55eb13` |
| `p2p.identity` | `b447cbd6…4220` | `b447cbd6…4220` |
| `node.log` `chain.ready` event | height 104 | height 104 |

Loading the 1.4 MB, 104-block `chain.json` and becoming ready took 3.4 s from process launch
(2 s of that is after `node.start` in the log). The node does not re-verify its own blocks on
load.

Also observed: a status poll against a stopped node fails, and the CLI prints

```text
no node at http://127.0.0.1:18745/api/status -- start one with: node
```

(exit code 1), while the HTTP request itself gets a connection failure. That is step 0 of
every incident: check that the node is up before anything else.

### 2b. systemd stop/start — UNTESTED

```bash
# UNTESTED
sudo systemctl status radix-node
sudo systemctl stop radix-node
sudo systemctl start radix-node
sudo systemctl restart radix-node
sudo journalctl -u radix-node -f
```

`deploy/radix-node.service` has `Restart=on-failure`, `RestartSec=5`,
`StartLimitBurst=5`/`StartLimitIntervalSec=120`: a crashed node restarts by itself (up to five
times in two minutes), a `systemctl stop` does not. Remember that distinction in R8 — stopping
is not the same as keeping it stopped.

---

## 3. Backup

### 3a. Copy the whole stopped directory — TESTED (copy-based; `tar` variant UNTESTED)

```powershell
# stop the node first (R2), then copy the whole directory
Copy-Item -Recurse $DATA "$DATA-backup-$(Get-Date -Format yyyyMMdd-HHmmss)"
```

The rehearsal backup was taken while stopped and contained:

```text
chain.json             1463933
config.json                145
node.key                    92
node.log                  1607
wallet-nonces.sqlite3     8192   (nonce history; cosmetic, do not roll back alone)
wallet.keystore            315   (encrypted; requires the passphrase to open)
```

**PLAN W-3: the passphrase is part of the backup.** The keystore file without the passphrase is
unreadable, and the passphrase without the file restores nothing. Record the passphrase on the
backup medium **separately from** the copied directory, or write the recovery phrase down on
paper (the only backup that survives losing both). Do not put the passphrase in the same file
tree or archive as the keystore: one stolen backup would then contain both.

Verify the copy, and record the values you will need to prove a restore later:

```powershell
Get-FileHash "$DATA\chain.json", "$DATA\wallet.keystore" -Algorithm SHA256
python -m radix_testnet.cli --url http://127.0.0.1:<port> status   # or record height/tip before stopping
python -m radix_testnet.cli --data-dir $DATA --backend python wallet
```

The `wallet` output is (observed, with the unattended passphrase path set; on a terminal it
prompts instead and the warning line below is absent):

```text
fingerprint  4c55eb13
file         <$DATA>\wallet.keystore (encrypted)
accounts     4
passphrase   required and not stored: without it this file cannot be unlocked
phrase       never printed: stdout may be recorded
WARNING: the wallet passphrase was read from ... LESS SAFE ...
```

Write down, on the backup medium itself, the **height**, **tip**, **wallet fingerprint** and
**node key** (`p2p.identity`). Those four values are how R7 tells "restored" from "started
fresh".

The `tar`/`systemctl` version from `DEPLOY.md` was not run (no systemd here):

```bash
# UNTESTED
sudo systemctl stop radix-node
sudo tar czf gram-backup-$(date +%F).tar.gz -C /var/lib radix
sudo systemctl start radix-node
```

The directory is 0700 and owned by the `radix` user; run the backup as root, and keep the
archive off the machine (it contains the wallet phrase).

---

## 4. Upgrade (and the wire-change rule)

### 4a. The rule

An upgrade is a code swap **only when these versions do not move**:

| Compatibility surface | Where | Consequence if it moves |
|---|---|---|
| p2p transport `PROTOCOL_VERSION` | `radix_testnet/p2p.py` (= **5**) | Breaking wire change. A mismatch is refused; there is no downgrade. **Both nodes must be upgraded together**, and no node may mine/relay across the window. |
| block format `PROTOCOL_VERSION` / `MIN_PROTOCOL_VERSION` | `radix_testnet/chain.py` (= **2**/2); version **1 is retired and refused by name** (D13) | A node refuses a block whose version it does not know, in either direction, and names a retired version instead of only the range. **Same rule: every node upgrades together.** |
| on-disk state `STATE_VERSION` | `radix_testnet/store.py` (= **10**) | New code can migrate an older database forward only where the chain is still reproducible; since D13 a pre-10 state that contains a chain is refused by name. **Old code refuses a newer database.** A rollback after a schema bump needs the backup, not the old binary (R5). |
| genesis `GENESIS_VERSION` / `RADIX_GENESIS_SEED` / allocation | `radix_testnet/params.py` | Different block zero = different chain. Not an "upgrade": a network change. Since D13 the block protocol version is part of the header, so genesis (and every block hash) already changes when the protocol version does; two nodes with different genesis are separate chains (`sync_from` checks genesis, but sync is not reachable — R6). |

**Update (N-10):** the `/api/status` `p2p.protocol` field no longer lies -- it reads
`p2p.PROTOCOL_VERSION` directly (currently **5**), so it CAN be used to check the peer protocol
and an operator should read it first. The paragraph and rehearsal below are the historical
record from the v3 era, when the field was hard-coded; the refusal *shape* is still exactly the
same, with the current version number substituted.

`/api/status` previously could not be used to check the peer protocol: it reported
`p2p.protocol: 2` while the wire was version 3 (hard-coded at `radix_testnet/node.py:960`). The
refusal itself, which the refusing node writes to its log, was the reliable evidence. The
current build refuses a v4 peer with this text (the same shape, current numbers):

```json
{"event": "p2p.refused", "peer": "127.0.0.1:54389", "reason": "the peer speaks p2p protocol 4; this node speaks protocol 5. There is no downgrade path: v1 and v2 (the classical X25519-only handshake), v3 (authenticated but unencrypted frames) and v4 (the N-3/N-5 era) are refused; upgrade both nodes.", "ts": "..."}
```

Historical v3-era observation, kept so the version bump is visible (sending a v2 handshake to a
v3 node):

```json
{"event": "p2p.refused", "peer": "127.0.0.1:54389", "reason": "the peer speaks p2p protocol 2; this node speaks 3. There is no downgrade path: v1 and v2 (the classical X25519-only handshake) are refused; upgrade both nodes.", "ts": "..."}
```

and the client side raises the same text: `REFUSED: the peer refused the handshake: …`. The
current refusal is pinned by
`tests/test_testnet_transport_encryption.py::test_protocol_3_is_refused_by_name_at_both_ends`
(which asserts `p2p.PROTOCOL_VERSION == 5` and the v3 refusal text at both ends).

Rehearsed evidence for the rule (all TESTED on this machine, against the **protocol-3** tree;
the same checks at protocol 5 are covered by the test above, not re-executed by hand here):

- A v3 client handshake against a v3 node succeeded and returned
  `{"genesis": "f48109e4…17eb", "height": 104, "tip": "0000c625…3c32", "type": "hello", "work": 11312843…}`.
  (At protocol 5 that handshake is refused by number; only v5 peers connect.)
- A raw `p2p.client` frame with `"proto": 2` was refused with the v3-era message above. The
  current build refuses "proto": 2 and "proto": 4 the same way, with the text shown first.
- A proto-3 hello offering only classical X25519 (`"kex": "x25519"`) was refused:
  `"the peer offered key exchange 'x25519' … there is no downgrade path: a classical-only peer is refused rather than negotiated down, because a classical session key is not post-quantum."`
- A retired shared-secret variable is now ignored loudly. Starting with
  `RADIX_P2P_SECRET=old-shared-secret` logs
  `{"event": "p2p.legacy_secret_ignored", "variable": "RADIX_P2P_SECRET", "reason": "shared-secret p2p authentication was retired (PLAN N-2); set RADIX_P2P_ALLOWED_KEYS to the peers' node keys instead"}`.
  Any upgrade from a pre-N-2 deployment must translate the old shared secret into an
  allowlist on **both** nodes (R9) before the old nodes are replaced.

### 4b. Ubuntu upgrade from `DEPLOY.md` — UNTESTED (the upgrade runbook as a whole is PARTLY TESTED: §4a and §4c were rehearsed)

> **O-2 update (2026-12-03): use `deploy/upgrade-node.sh`, not `git pull && install-node.sh`.**
> That script backs up the chain with a verified `chain_tool.py` snapshot plus a full data
> directory tar, installs the new code, restarts, verifies the same wallet/node key/height with
> `scripts/upgrade_checks.py`, and rolls back automatically on failure. It was rehearsed on
> Ubuntu 26.04/WSL2 against a real data directory: 5.19 s for a successful upgrade, 40.5 s for a
> deliberately broken release ending in a verified automatic rollback. See
> **[`PACKAGING.md`](PACKAGING.md)** "Upgrade". The text below is the pre-O-2 procedure and its
> expected results were never observed on a real systemd host.

Not executable when this section was written (no systemd/root/Ubuntu, no second release, and
`git` was deliberately not run). The commands are the ones the repository prescribed at the
time; rehearse them before relying on them:

```bash
# UNTESTED — 4.1 update code
cd Gram
git pull
git log -1 --oneline                     # record the commit you are upgrading TO

# UNTESTED — 4.2 stop producing before the swap if the release bumps a protocol version
sudo systemctl stop radix-node

# UNTESTED — 4.3 install the new code over /opt/radix; /var/lib/radix is kept
sudo ./deploy/install-node.sh

# UNTESTED — 4.4 confirm it came back
sudo systemctl is-active radix-node
curl -s http://127.0.0.1:8642/api/status | head -c 400
sudo journalctl -u radix-node -n 50 --no-pager
```

Every expected result for 4.2–4.4 is UNTESTED. The parts of an upgrade that *were* rehearsed
on this machine:

- **The data directory is independent of the application directory.** TESTED: the 104-block
  data directory was started from a copied application tree (`%TEMP%\...\app-v2\` holding only
  `radix_testnet/` + `radix_core/`, standing in for `/opt/radix`), stopped, and started again
  from the original checkout. Both runs served `height 104`, same tip, `balance 187200`. This
  validates the `rsync`-code / keep-data shape of `install-node.sh`, not any version change.
- **Old data loads in new code.** The loader migrates schema v1→…→v10 and refuses newer
  (R5). A genuine old release was not available to rehearse a real migration.
- **A protocol-breaking release is not peer-compatible.** TESTED from the receiving side: v2
  and classical-only handshakes are refused with the exact messages above. There was no v2
  build to test a mixed-version pair end to end, so "both nodes upgrade together" is policy
  enforced by the refusals, not a rehearsed two-machine migration.

### 4c. Verification after an upgrade (works on any platform)

Use these **after** the node is back, whatever the platform (since O-2 these checks are encoded
in `scripts/upgrade_checks.py`, which `deploy/upgrade-node.sh` runs automatically; the list here
is what it compares):

1. `wallet.fresh` must be `false` and the fingerprint must equal the value recorded at
   backup. A `true` here means the upgrade created a new wallet instead of opening
   `wallet.keystore` — stop and restore (R7) before doing anything else. Check that
   `wallet.encrypted` is `true` and `wallet.keystore_file` is `wallet.keystore`; a W-3
   build that reports a plaintext wallet has not migrated and must not be trusted.
2. `height`, `tip` and `faucet.balance` must equal the values recorded at backup. A lower
   height means the data directory was not the one you think (or a fresh chain was made).
3. `p2p.identity` must equal the recorded node key. A new key means `node.key` was lost and
   every peer's allowlist must be updated (R10).
4. `node.log` must contain `node.start` then `p2p.identity` then `chain.ready` with the
   expected height, and **no** `p2p.legacy_secret_ignored` unless you meant to retire it.
5. If peers are configured, check their logs after the next block/transaction exchange: a
   version mismatch appears as `p2p.refused` on the refusing side, not in `/api/status`.
6. `rpc.send.enabled` must be `true` if this node is meant to sign spends. `false` means the
   bind address is not loopback, so the GUI/CLI send will get HTTP 403 (R1a) — an upgrade
   that changes the bind is a spend outage even though reads still work.

---

## 5. Rollback

> **S-1 update: the state is a SQLite database since state schema 9.**
> The rehearsed procedures below were executed in the JSON era and are kept as evidence. For the
> current build:
> * make snapshots with `python scripts/chain_tool.py backup <data-dir> <snapshot>`; it verifies
>   the source, uses SQLite's online backup and re-verifies the copy. Do not copy a live
>   `chain.json` by hand — the WAL sidecars are not part of a plain file copy.
> * restore with `python scripts/chain_tool.py restore <data-dir> <snapshot>`; it verifies the
>   snapshot in staging before touching live data and refuses to overwrite a different ledger
>   without `--force`.
> * a JSON-era backup still restores: the tool verifies it, installs it, and the next start
>   migrates it to the database. Copying `chain.json.v8.bak` over a live database is **refused by
>   name** (the `chain.json.database` marker exists) because it would silently roll the chain
>   back; see `docs/S-1-DATABASE.md` §5.3 for the intentional-rollback procedure.
> * older builds cannot read a schema-9 database; the migration is forward-only. A build rollback
>   (5a) must be paired with a JSON-era backup restore.

There are three different "rollbacks". Only the second and third can be rehearsed here; the
first needs a previous release, which this machine does not have.

### 5a. Roll the code back — UNTESTED

```bash
# UNTESTED
cd Gram
git checkout <the-commit-recorded-before-the-upgrade>
sudo systemctl stop radix-node
sudo ./deploy/install-node.sh          # reinstalls the old code over /opt/radix
sudo systemctl start radix-node
```

**Do not roll the code back past a state-schema bump.** If the new release wrote
`STATE_VERSION` 3 and the old release understands at most 2, the old build refuses to start
with the message in 5b. Rolling back then requires restoring the pre-upgrade `chain.json` from
the backup — and any block produced since the backup is lost, because there is no undo journal
and no re-sync (R6). For a protocol-version bump the same applies to peers: old and new nodes
cannot be mixed; the rollback is a network event, not one machine's event.

### 5b. Refuse a newer database (safety property) — TESTED

Changing `"version"` in `chain.json` to `4` simulates an old build meeting a newer database
(the JSON was otherwise intact; this is a simulation of the version gate, not of a real
schema). Observed startup output, exit code 1:

```text
radix_testnet.node.StateError: <$DATA>\chain.json could not be read (chain state is version 4
but this build understands at most 3; this database was written by a newer node -- upgrade
this one rather than deleting the file). Move it aside to start a new chain; the old file is
left untouched.
```

This is the correct behaviour: the build refuses rather than silently loading a database it
might misinterpret. It is also the reason a "just delete chain.json and restart" recovery is
always wrong while a backup exists — it throws away history that might load under the next
release.

### 5c. Roll the state back from the backup — TESTED

This is the only rollback that could be executed here, and it is the one that matters:

```powershell
# stop the node, put the failed/new state aside (never delete it), restore the backup
Stop-Process -Id <pid>
Move-Item "$DATA\chain.json" "$DATA\chain.json.failed-$(Get-Date -Format yyyyMMdd-HHmmss)"
Copy-Item "<backup>\chain.json" "$DATA\chain.json"
Copy-Item "<backup>\wallet.keystore" "$DATA\wallet.keystore"   # keep the matched pair
# the passphrase is NOT in the backup directory by design; restore it from where you recorded it
Copy-Item "<backup>\node.key" "$DATA\node.key"                 # keep the peer identity
# start and verify against R4c
```

Rehearsed (on a throwaway copy): corrupt `chain.json` → restore `chain.json` from the backup
→ node started at `height 104`, `tip 0000c625…3c32`, `balance 187200`, `wallet.fresh: false`,
fingerprint `4c55eb13`, node key unchanged. Note that **the wallet and the chain are a matched
pair**: restoring a chain without its phrase, or vice versa, cannot be detected by the node —
only by comparing balance/history with the backup record (R7.4).

---

## 6. Reindex from scratch

**There is no reindex command, and there is no reachable re-sync.** This is the most
important operational fact in this document after the restore section.

Rehearsed and inspected:

- `python -m radix_testnet.cli --help` lists no reindex, sync, resync or halt command. The
  current tree's list is `{node,status,address,mine,send,blocks,mempool,accounts,history,
  addressbook,settings,tx,replace,fees,label,wallet,gui}`; the `blocks`/`mempool`/`accounts`/
  `history`/`replace`/`fees`/`label`/`addressbook`/`settings` commands are read/watch and
  mempool-replacement tools added by concurrent work, not a repair path. `replace` operates on
  this node's **pending** mempool (W-8) and cannot reconstruct history or a dropped transaction;
  `node --help` has only `--host --port --p2p-port --peer`.
- `--peer HOST:PORT` is described in the help as "peer to sync from and push blocks to", but
  in this revision nothing calls `Node.sync_from` or `Node.discover_all` in production
  code — they are definitions used by tests only. Rehearsed: a fresh node started with
  `--peer 127.0.0.1:18743` (whose peer was at height 104) **stayed at height 0 after 6–8
  seconds**, logged no `chain.adopted`/`peers.discovered` event, and reported no sync state.
  The peer layer relays transactions and pushes newly mined blocks; it does **not** pull a
  chain on start or on a timer.
- The data directory description in `DEPLOY.md` says the chain is the only copy. That is
  true in practice.

Therefore "reindex from scratch" has exactly one honest implementation in this revision:

### 6a. Rebuild state from the backup — TESTED (same procedure as R5c)

1. Stop the node (R2). Every mutation is already on disk; nothing is lost by stopping.
2. Keep the failed state: `Move-Item "$DATA\chain.json" "$DATA\chain.json.failed-<timestamp>"`.
3. Copy `chain.json` (and ideally `wallet.keystore` + `node.key`) from the newest verified
   backup into the data directory. The keystore needs its passphrase; the passphrase is not
   in the backup tree by design (R3a).
4. Start the node (R2) and verify height/tip/balance/fingerprint/node key against the backup
   record (R4c).

This is a **state rebuild**, not a revalidation: the node does not re-verify `chain.json` on
load (documented in `radix_testnet/store.py`), so a restored file is trusted. That trust is
why the backup must be taken from the machine itself and protected.

### 6b. What "reindex from scratch" is not

- **Not** "delete `chain.json` and restart". Rehearsed: with `wallet.mnemonic` present and
  `chain.json` moved aside, the node starts a **fresh chain from genesis**: `height 0`,
  `tip f48109e4…17eb`, `balance 0`, `blocks 1`, and it logs `{"event": "chain.ready",
  "height": 0, ...}`. The wallet is still loaded (`wallet.fresh: false`), so this looks
  superficially healthier than it is. All history and all coins on the old chain are gone;
  they cannot be pulled from a peer (above).
- **Not** reachable from the network. If a future revision wires `sync_from` into startup,
  this runbook must be rewritten and re-rehearsed — until then, do not promise an operator
  that a peer will repopulate an empty node. **W-6 update:** the wallet command now performs a
  *local* **rescan** of the `chain.json` it finds (it reports the notes and balance belonging to
  the restored keys, R7.9); that is wallet recovery against the chain file, **not** a reindex and
  **not** a network resync. With no `chain.json` there is still nothing to rebuild history from.
- **Not** what the version guard is for. A newer-schema database must be migrated by the
  newer build, restored from backup, or abandoned deliberately (R5b), never "reindexed" by
  deleting it.

Rehearsed version-mismatch evidence (schema): putting `"version": 4` in `chain.json` makes the
current build refuse to start with the message quoted in R5b — i.e. the "reindex" reflex
(delete and restart) is prevented for the one case where it would destroy a future-readable
database.

---

## 7. Restore from the phrase (the procedure that matters most)

Two failures look alike from the operator's chair and are not:

- **Restored**: the wallet phrase is back on a machine, **and** the chain that this phrase's
  keys own is back. Height, tip and balance match the backup.
- **Started fresh**: the node is running with a valid wallet and a brand-new chain from
  genesis. Height 0, balance 0, history empty. If the operator used a repo-derived wallet,
  the fingerprint is **identical** to the lost one, so the wallet check passes while the
  money is gone.

The node has no status field that says "restored". These procedures add the verification the
node does not do; R7.9 adds a restore-time preflight and a rescan report (library-tested, CLI
wiring pending).

### 7.1 The phrase is 24 words, and the default one is not secret

The wallet is a **24-word** BIP-39 phrase (not the "12 words" `DEPLOY.md` describes; a
restored phrase may have 12, 15, 18, 21 or 24 words — the checksum must be valid), sealed
inside `wallet.keystore` together with the derivation version that produced its keys (R12).
Observed (legacy path, before the productisation change of 2026-12-04): the wallet created on a
fresh directory held `params.genesis_phrase()`; `params.genesis_wallet().fingerprint` is
`4c55eb13` — every fresh node therefore started with the same public wallet. The `gram` launcher
now creates a new random wallet instead and refuses the genesis phrase by default. On the legacy
path an operator who had not replaced the phrase with their own had **no secret wallet at all**;
anyone who could read the repository could derive it.

To install a wallet of your own, generate a phrase elsewhere (or use another device) and
restore it **before** there is any chain (no flags are needed on an empty directory), or with
`--force --replace-wallet` when replacing a *different* wallet on a data directory that already
has one (7.3, R7.9). Write it down; the file is a convenience copy.

### 7.2 When the wallet file is missing or invalid and a chain exists — TESTED

Observed startup output (exit code 1, traceback on stderr; last line, with `<...>`
abbreviating):

```text
radix_testnet.node.StateError: <$DATA>\wallet.keystore and <$DATA>\wallet.mnemonic are both
missing but a chain exists. The chain's outputs belong to keys derived from the wallet phrase;
starting a new wallet would orphan them. Restore the encrypted keystore (or the plaintext
phrase) or remove the chain deliberately.
```

That is the refusal the design promises. **Do not "fix" it by deleting `chain.json`** unless
you have accepted losing the chain (R6b). Restore the wallet (the passphrase is prompted for; on
an unattended host use the two-key path of R12):

```powershell
# 1. put the phrase back, encrypted under the passphrase this node will use.
#    --force is still REQUIRED while chain.json exists (W-6 additionally asks for
#    --replace-wallet when replacing a wallet of a different fingerprint; see R7.9):
python -u -m radix_testnet.cli --data-dir $DATA --backend python wallet --restore "<24 words>" --force
# observed: restored wallet <fingerprint> to <$DATA>\wallet.keystore (encrypted)

# 2. start and run the R4c checks
```

Without `--force` the command refuses (observed, exit code 1):

```text
a chain exists here, so replacing the wallet would orphan its outputs; pass --force only if
that is what you mean
```

Note what this means for `DEPLOY.md`'s troubleshooting row (`restore your written phrase with
wallet --restore`): that exact command **does not work** when a chain exists. It needs
`--force`. See [`DEPLOY-DRIFT.md`](DEPLOY-DRIFT.md).

A corrupt `wallet.keystore` produces (observed; the same message is emitted for a wrong
passphrase, because an authenticated ciphertext cannot distinguish the two):

```text
radix_testnet.node.StateError: <$DATA>\wallet.keystore could not be unlocked (wallet password
is incorrect or envelope authentication failed). The file was NOT modified and NO new wallet
was created: a fresh wallet beside an existing chain would orphan its outputs. Check the
passphrase; if it is lost, the wallet is lost -- restore its recovery phrase with `wallet
--restore` if you have it.
```

A corrupt **legacy plaintext** `wallet.mnemonic` produces (observed; the file is left in place
and no keystore is written):

```text
radix_testnet.node.StateError: <$DATA>\wallet.mnemonic could not be read as a wallet phrase
(a wallet phrase is invalid: a phrase must have 12, 15, 18, 21 or 24 words). The plaintext
file is left untouched and the node will not start; move it aside only if you accept losing
this wallet, or restore the phrase with `wallet --restore`.
```

The checked BIP-39 checksum is what makes a mistyped word fail loudly instead of opening a
silently different, empty wallet: a word count other than 12/15/18/21/24, an unknown word, or
a bad checksum all refuse. The keystore re-checks it after decryption, so a damaged keystore
cannot yield a different wallet either.

### 7.3 Restoring onto a chain: the fingerprint is the check — TESTED, including the failure case

Right way (rehearsed): stop, `wallet --restore "<phrase from the backup>" --force`, start,
then check all four recorded values in R4c. Observed after restoring the correct phrase with
`--force` onto the 104-block chain: `wallet.fresh: false`, fingerprint `4c55eb13` (matches
backup), `height 104`, tip unchanged, `balance 187200`.

Wrong way (rehearsed deliberately, on a throwaway copy): restore a **different valid 12-word
phrase** with `--force` onto the same 104-block chain:

```text
restored wallet d4ff6a94 to <$DATA>\wallet.mnemonic
```

The node then **starts normally** with no warning at all: `height 104`, same tip,
`wallet.fresh: false`, `balance 0`, fingerprint `d4ff6a94` instead of `4c55eb13`. Every output
on that chain now belongs to keys nobody holds; the node cannot tell. **This is the silent
failure the restore procedure exists to prevent.** It is caught only by comparing the
fingerprint (and balance/history) against the value recorded at backup time.

> [!IMPORTANT]
> **W-6 closed this hole in the restore decision, and the CLI wiring is the remaining half.**
> The rehearsed silent output above is the *old* behaviour, kept here because it is exactly what
> the preflight in R7.9 detects. Once `wallet --restore` is wired (R7.9 status note), restoring a
> phrase whose fingerprint differs from the wallet on disk is **refused** unless the operator
> also passes `--replace-wallet`, and the refusal names both fingerprints and says the existing
> wallet's notes become unspendable. `--force` alone is never enough to replace a *different*
> wallet. Until that wiring is in the tree, the fingerprint/balance checks below and in R7.7 are
> still mandatory.

### 7.4 Phrase-only recovery on an empty machine — TESTED (and this is the trap)

If the machine or data directory is gone and all you have is the phrase:

```powershell
# 1. restore the phrase into a directory with no chain yet (no --force needed)
python -u -m radix_testnet.cli --data-dir $DATA_WIPED --backend python wallet --restore "<24 words>"
# observed: restored wallet <fingerprint> to <$DATA_WIPED>\wallet.mnemonic

# 2. start the node
python -u -m radix_testnet.cli --data-dir $DATA_WIPED --backend python node --host 127.0.0.1 --port 18748 --p2p-port -1
```

Observed result on a wiped rehearsal directory holding the default phrase (values from
`/api/status`; `wallet.fresh` shown as the boolean it is):

```text
height        0
blocks        1
tip           1101e0d5fe6b6e825d1b0982a049bbfec94acbd6ebedaaffb49d5771fbaefa98
wallet.fresh  false        <- the wallet file existed, so it was LOADED
fingerprint   4c55eb13     <- identical to the lost wallet, because it is the repo default
balance       0
node key      43dfb21f…    <- new peer identity; the old one was in the wiped node.key
```

**The wallet was restored. The chain was not.** `wallet.fresh: false` here means only "the
wallet file was loaded", not "the data is restored". With the default phrase the fingerprint
cannot distinguish the two cases either. Only the chain fields can:

- restored: `height` > 0 and `tip` equals the recorded backup tip, balance/history match;
- started fresh: `height 0`, `tip` = the genesis hash above, `balance 0`, `blocks 1`.

So: **phrase-only recovery restores the wallet, not the chain.** Coins that existed in block
rewards (or change) on the old chain are gone unless the old `chain.json` is also recovered.
W-6 adds a **local rescan** of a recovered `chain.json` (R7.9), which is what proves the phrase
owns that chain; there is still **no** rescan that can rebuild chain *history* from a phrase, and
no network resync (R6). A phrase is necessary, not sufficient.

### 7.5 Wiping the whole directory — TESTED; it looks restored and is not

Rehearsed: delete every file in the data directory (a throwaway copy), then start. Observed:

```text
NEW WALLET - the recovery phrase is NOT printed here and is NOT stored in plain text.
It is encrypted in <$DATA>\wallet.keystore; the passphrase is ... 
wallet fingerprint 4c55eb13
```

and in `/api/status`:

| Field | Before wipe (backup record) | After wipe |
|---|---|---|
| `height` | 104 | **0** |
| `tip` | `0000c625…3c32` | **`f48109e4…17eb`** (genesis) |
| `blocks` | 105 | **1** |
| `faucet.balance` | 187200 | **0** |
| `wallet.fresh` | false | **true** |
| `wallet.fingerprint` | `4c55eb13` | **`4c55eb13`** (same!) |
| `p2p.identity` | `b447cbd6…4220` | **`37ecf0c9…`** (new) |

For a wallet whose phrase is **not** the repo default (rehearsed with a custom 12-word
phrase, fingerprint `807bb8de`), a wipe is visible in the wallet too: the node recreates the
default wallet with fingerprint `4c55eb13`, which does not match the custom one. For the
default wallet (the common case for this repository) the fingerprint is unchanged, so the
wallet identity check gives false confidence. The mandatory checks are `height`, `tip` and
`balance` against the backup record, plus the `node.key` identity change.

### 7.6 Full restore from a backup — TESTED

Procedure (all steps rehearsed):

1. Stop the node (or confirm it is not running).
2. Move the damaged directory aside — never delete it: `Move-Item $DATA "$DATA.damaged-<ts>"`.
3. Copy the backup's `wallet.keystore`, `chain.json` and `node.key` into a new data directory
   (same names). `config.json`/book stores are optional conveniences. The passphrase is not in
   the backup tree by design (R3a): supply it at startup (R12).
4. Start the node and run the R4c checks.

Observed at the end of the rehearsal:

```text
height        104
tip           0000c625fc39cd57fb16f3e804e95829a330d453b920816790d3412c79723c32
wallet.fresh  false
fingerprint   4c55eb13
balance       187200
node key      b447cbd6…4220   (matches the backup record)
```

Partial restore also works, with consequences: with only `wallet.keystore` + `chain.json`
(no `node.key`, no `config.json`) the node starts at the recorded height/balance but with a
**new** node key (`3b2dc328…` in the rehearsal); every peer allowlist must then be updated
(R10). If you do not need to keep the peer identity, this is a valid restore.

### 7.7 "Restored" vs "started fresh": the four checks

Run all four; any failure means "not restored":

| # | Check | Restored looks like | Started fresh looks like |
|---|---|---|---|
| 1 | `wallet.fresh` in `/api/status` | `false` — wallet file was loaded | `true` if the node had to create the phrase file; **`false` if only the chain was lost** (this check alone cannot prove chain recovery) |
| 2 | `height` / `tip` vs the backup record | height > 0, tip equals the recorded tip | height 0, tip = recorded genesis hash |
| 3 | `faucet.balance` and `/api/history` vs the backup record | balance equals the recorded balance; history shows the recorded transactions | balance 0; history empty |

Note that `/api/history` lists **transaction payloads only** — block rewards (coinbase) are not
history entries. A restored chain whose blocks were all empty has an empty history while
`height` is high, so history is a weak check; `height`/`tip` are the strong ones.
| 4 | `p2p.identity` vs the recorded node key | equal if `node.key` was restored; new if not | new key (identity did not survive the wipe) |

Plus the wallet fingerprint against the value written on the backup medium. For the default
(repo-derived) wallet, check 2/3/4 are the only ones that detect the loss. The node itself
never warns about a wiped chain; it is a healthy node on a different chain.

**W-6 fifth check (once the CLI wiring lands, R7.9):** `wallet --restore` prints a **rescan** of
the local chain before the node starts, e.g. `rescan  chain height 104, 141 output(s): 3 note(s)
found (2 unspent, 1 already spent), balance 187200`. `0 notes found` on a chain with history is a
failed restore: the same command exits non-zero and prints a warning, and the operator must not
treat it as success. This is a *wallet* check; checks 2/3/4 above are still needed for the chain.

### 7.8 Corrupt/absent files: exact messages and the recovery move

All observed on throwaway copies. The node's CLI prints the traceback and exits 1; the last
line quoted here is what matters.

| Damage | Message (last line) | Recovery |
|---|---|---|
| `chain.json` corrupt | `<chain.json> could not be read (Expecting value: line 1 column 1 (char 0)). Move it aside to start a new chain; the old file is left untouched.` | restore `chain.json` from backup (R5c); only if you accept the loss, move it aside and accept a fresh chain |
| `chain.json` newer schema | `<chain.json> could not be read (chain state is version 4 but this build understands at most 3; this database was written by a newer node -- upgrade this one rather than deleting the file). Move it aside to start a new chain; the old file is left untouched.` | run the newer build; or restore the older backup (R5) |
| `wallet.keystore` missing, chain present, no legacy file | `…wallet.keystore and …wallet.mnemonic are both missing but a chain exists. … Restore the encrypted keystore (or the plaintext phrase) or remove the chain deliberately.` | `wallet --restore "<phrase>" --force` (7.2) and supply the passphrase |
| `wallet.keystore` corrupt or passphrase wrong | `…wallet.keystore could not be unlocked (wallet password is incorrect or envelope authentication failed). The file was NOT modified and NO new wallet was created…` | try the passphrase again; restore from the phrase with `wallet --restore "<phrase>" --force` if it is truly lost (7.2) |
| legacy `wallet.mnemonic` corrupt (migration refused) | `…wallet.mnemonic could not be read as a wallet phrase (…). The plaintext file is left untouched and the node will not start…` | same restore; the plaintext is not deleted on a failed migration |
| `node.key` corrupt | `…node.key could not be read as a node key (… expected 'radix-testnet-node-key/1' and one seed line). Move it aside only if you accept a new peer identity: peers' allowlists name the old key, so they will refuse this node until the new one is added.` | restore `node.key`, or move it aside and re-allowlist the new key on every peer (R10) |

`chain.json` is the only file whose loss loses the ledger. `wallet.keystore` is the only file
whose loss loses the wallet; the passphrase is the other half of that loss (R3a, R12). Keep a
backup of the chain and the keystore together, off the machine, and the passphrase recorded
somewhere else.

### 7.9 W-6: safe restore, rescan, derivation versions, gap limit — LIBRARY TESTED, CLI WIRING PENDING

**Status of this section.** The decision layer is implemented and tested in
`radix_testnet/wallet.py::preflight_restore` and
`tests/test_testnet_wallet_recovery.py` (18 tests: rescan counts and the "found nothing" report,
derivation-version refusal naming both versions, the wrong-phrase confirmation, the unreadable
wallet case, the gap limit and account discovery). The `wallet --restore`/`--rescan` flags below
are the specified CLI interface and are **not wired in this checkout yet**; until they are, the
old command still behaves as R7.3 records and the checks in R7.3/R7.7 remain mandatory. Do not
treat this section as a rehearsed command sequence until the CLI half lands.

**What a W-6 restore decides before it writes anything.** It never writes first and asks later:

1. **Derivation version.** A phrase is `words + derivation version -> keys`; the version is part
   of the KDF salt, so the same words under a different version are a different, empty wallet.
   The version this build reproduces is `v1`; a request for any other version is refused, naming
   both versions (below). A wallet file that records a *different* version than the restore would
   derive is also refused, naming both: the chain's notes belong to the recorded version.
2. **Fingerprint.** The restored phrase's fingerprint is compared with the wallet already on
   disk. Different fingerprint -> the restore is refused unless `--replace-wallet` is passed,
   and the refusal says the existing wallet's notes become unspendable. **`--force` is not
   confirmation of that.** This is the R7.3 trap closed.
3. **Rescan.** The restored keys are scanned against the **local** `chain.json` (no peer is
   contacted; there is no network resync). The result — notes found (unspent and already spent)
   and balance — is printed. `0 notes found` on a chain that has history is a **failure**, not a
   success: the command exits 1 and says so.
4. **Account discovery.** Accounts are derived from the phrase one index at a time until the gap
   limit is reached, and the report says which limit stopped the scan.

**Commands (pending CLI wiring).**

```powershell
# read-only: inspect the wallet AND rescan the local chain for its notes
python -m radix_testnet.cli --data-dir $DATA --backend python wallet --rescan
# ... looking deeper than the gap limit (see below)
python -m radix_testnet.cli --data-dir $DATA --backend python wallet --rescan --accounts 8

# restore into a data directory with NO wallet file yet: no flags needed
python -m radix_testnet.cli --data-dir $DATA_WIPED --backend python wallet --restore "<phrase>"

# replace the wallet file that is already there, when it is the SAME wallet: --force
python -m radix_testnet.cli --data-dir $DATA --backend python wallet --restore "<phrase>" --force

# replace a DIFFERENT wallet (the fingerprint differs): --force AND --replace-wallet
python -m radix_testnet.cli --data-dir $DATA --backend python wallet --restore "<phrase>" --force --replace-wallet

# known used account index beyond the gap limit (see below)
python -m radix_testnet.cli --data-dir $DATA --backend python wallet --restore "<phrase>" --force --replace-wallet --accounts 8
```

`--derivation-version <version>` pins the derivation version explicitly; omit it and a bare
paper phrase uses this build's current version (`v1`), while a wallet-file payload that carries a
`# radix-wallet-derivation=` line uses the version it records.

**Success output (format; wiring pending).**

```text
restored wallet 4c55eb13 to <$DATA>\wallet.keystore (encrypted)
derivation   v1
accounts     4 account(s) derived, used indices 0 (highest 0, gap limit 4)
rescan       chain height 104, 141 output(s): 3 note(s) found (2 unspent, 1 already spent), balance 187200
```

Restoring writes an encrypted keystore, so the command asks for the new wallet passphrase (or
uses the W-3 unattended passphrase file/environment when one is configured); back that passphrase
up separately from the file. Exit code 0 means "the phrase is installed **and** the local chain was
scanned". With no `chain.json` at all, the rescan line says exactly that and the exit code is still
0 (there is nothing to find yet); that is a wallet restore, not a chain restore (R7.4).

**Refusal: wrong phrase onto an existing, funded chain (the R7.3 trap).** With a wallet already
on disk and `--force` but no `--replace-wallet`, nothing is written and the command exits non-zero
with the two fingerprints and the consequence:

```text
refusing to replace this wallet without explicit confirmation:
  - the existing wallet has fingerprint 4c55eb13, but this phrase derives fingerprint d4ff6a94.
    Replacing it overwrites the only on-disk copy of the existing wallet phrase; any note the
    existing wallet owns on this chain (or any other) becomes unspendable unless that phrase is
    written down somewhere else
  - the restored wallet found 0 notes on a chain with 141 output(s) (height 104). This phrase is
    not confirmed to be the chain's wallet; installing it replaces the wallet file and the
    previous wallet's notes become unspendable with the new phrase
This is a different wallet from the one on disk, or it could not be confirmed. Pass
--replace-wallet to confirm the replacement, or stop and check the phrase.
```

The user must type `--replace-wallet` as well as `--force`; only then is the file written (and the
rescan warning is repeated). If the existing wallet **cannot be read at all** (unreadable file,
locked keystore, wrong passphrase), there is no fingerprint to compare: nothing can be verified,
the refusal says `the existing wallet could not be read, so its fingerprint cannot be compared.
This tool cannot verify that you are restoring the same wallet`, and `--replace-wallet` is the
only way forward. That is the most likely case after moving a data directory, and it is the one
where the tool must be explicit that it is guessing nothing.

**Refusal: derivation version.** Unsupported version asked for:

```text
derivation version 'v2' is not one this build can reproduce (this build derives 'v1'). The same
phrase under a different derivation version derives different keys, so restoring it here would
open a different, empty wallet rather than the one those notes belong to. ...
```

Wallet on disk written by a different (but known) version:

```text
the wallet on disk records derivation version 'v1', but this restore would derive 'v2'. The same
phrase under a different derivation version derives different keys, so the notes on this chain
belong to the version on disk and would become unspendable. Refusing; restore with derivation
version 'v1'.
```

A derivation bump is a **wallet migration**, never a silent re-derivation: existing
wallet files record the version that wrote them (in the wallet-file payload or the encrypted
keystore payload, see §0), so the node opens them with the same keys after an upgrade. Keep that
line with the phrase when you copy a wallet file by hand.

**The gap limit is 4 consecutive unused accounts.** Accounts are derived from the phrase
(0, 1, 2, …), so a restore can discover accounts it was never told about — but only until it sees
the limit:

- Derivation stops after **4** consecutive accounts with no notes on the chain, and the automatic
  scan derives at most **64** accounts. The report distinguishes the two: `gap limit 4` versus
  `stopped at the 64-account scan cap (gap limit 4 not reached) -- raise --accounts to look
  deeper`.
- **What a wallet with a used index beyond the gap misses:** if accounts 0–3 have no notes and
  account 4 (or 8, or 64) does, the automatic scan stops at the run of unused accounts and reports
  `none with notes` / `0 notes found`. Those notes are real and spendable, and the wallet will
  not show them until it is told to look. This is a property of every gap-limit wallet (BIP-44
  has the same one); it is documented here so "0 notes" is never silently taken as "no funds".
- **What the user must do:** pass `--accounts N` with `N` greater than the highest account index
  ever used (e.g. `--accounts 8` scans indices 0–7). Each extra account costs a lattice keygen,
  measured at about **0.25 s**, so a deep scan is seconds, not milliseconds. Afterwards the same
  report shows the used account(s) and the balance. If you do not know the highest index, use
  `--rescan --accounts N` with increasing N and watch for the balance to appear.

**Safe restore, in the order an operator performs it (with the CLI wiring):**

1. **Stop the node.** One writer per data directory (R0 rule 1); the restore reads the chain file.
2. **Back up the whole data directory** (R3a) and write down `wallet fingerprint`, `height`, `tip`,
   `balance` and `p2p.identity` from the backup record.
3. **Restore the phrase** with the command above. Read the output: the fingerprint must equal the
   recorded one, the rescan must report the notes/balance you expect, and any refusal must be
   understood before re-running with extra flags. A command that writes the new wallet and then
   reports `0 notes found` on a chain with history has **replaced the file with a wallet that does
   not own the funds**: stop, do not start the node, and restore the previous wallet file from the
   step-2 backup (R5c/R7.6) before re-checking the phrase.
4. **Start the node and run the R4c and R7.7 checks** (height, tip, balance, fingerprint, node
   key). The restore command's rescan is a wallet-side check, not a chain-side one.

---

## 8. Chain halt / emergency stop

There is **no halt switch** in the software: no `--halt`, no API route, no kill-switch config.
The chain "halts" for an operator in one of two ways, and the response differs.

### 8.1 You need to stop production now (a bad release, a suspected exploit, a wrong chain) — PARTLY TESTED (process method tested; systemd not)

1. **Stop every node you operate** (the network is not yours to stop):
   - rehearsal/local: stop the process (`Ctrl+C`, or `Stop-Process -Id <pid>`) — TESTED; the
     HTTP port stops answering (observed: connect failure / "port down").
   - systemd — UNTESTED here:
     ```bash
     # UNTESTED
     sudo systemctl stop radix-node
     sudo systemctl mask radix-node        # keep it down; stop alone does not mask
     sudo systemctl status radix-node
     ```
     `Restart=on-failure` will restart a *crashed* node within ~5 s (up to 5 times in
     120 s); `systemctl stop` does not trigger it, but `mask` is what guarantees nothing
     else starts it. Rehearsable only on the Ubuntu host.
2. **Preserve the data before touching anything.** Copy the whole data directory aside
   (R3a — TESTED copy-based). Do not delete, do not "clean", do not restart with `--data-dir`
   pointing somewhere else.
3. **Do not upgrade or downgrade in a hurry.** A protocol bump makes a mixed network
   inoperative (R4a); on a halted network that is acceptable, but write down what you are
   doing and to which commit/tag.
4. **Announce.** There is no status page, no node-facing switch, and no way to tell a
   stranger's node to stop. Every operator must apply the stop independently.
5. **Restart** only after the cause is understood, using R2, then R4c to prove the node came
   back to the same chain (height/tip/fingerprint/node key).

### 8.2 The chain stopped producing blocks by itself — what to check

A single node produces blocks only when it has a mempool (`POST /api/mine` refuses
`nothing to mine`), and in this revision it never pulls a chain from a peer (R6). So
"height is not moving" is the normal state of an idle node, not evidence of a halt. Check, in
order:

1. `python -m radix_testnet.cli --url http://127.0.0.1:8642 status`: is the node up at all?
   If the CLI says `no node at … -- start one with: node`, the node is stopped (R2).
2. Is there anything to mine? `mempool` in status; `POST /api/mine` returns
   `{"error": "nothing to mine"}` when the pool is empty. That is normal, not a halt.
3. Is the wallet funded? `faucet.balance` 0 with a fresh install means no spend can be made
   against it (R1 caution). An empty chain never starts producing blocks by itself.
4. `node.log` / `journalctl -u radix-node -n 200`: look for the last `block.mined`, or for
   `chain.ready`, `request.rejected`, `p2p.refused`, `block.rejected`. A consensus rule that
   raises (for example the supply cap in `docs/CONSENSUS-SPEC.md` §5, enforced by
   `Chain.check_supply`) appears as an exception in the process log, not as a status flag.
   The shipped schedule is tuned to land exactly on the cap at block 1,000,104 (~3.8 years at
   120 s blocks) so it should not raise in normal operation; if it does, that is a halt.
5. If the state file is corrupt or a newer schema, startup refuses with the messages in 7.8 —
   that is a halt in the sense that the node will not run, and the answer is restore (R5/R6),
   not force.
6. Emergency *isolation* short of stopping: start the node with `--p2p-port -1` (TESTED
   throughout this document: the rehearsal nodes ran with no peer listener) so it cannot
   exchange peer messages while you investigate. There is no firewall-level procedure
   rehearsed here. UNTESTED: `sudo ufw deny 8643` or the WireGuard-equivalent on the Ubuntu
   host.

### 8.3 What stopping does and does not guarantee

- TESTED: after an abrupt stop, a restart loads the same height/tip/balance/fingerprint/node
  key (R2a). Each block and transaction was persisted before its API call returned.
- TESTED: the stopped node's port closes (connect failure).
- UNTESTED: systemd's restart/mask behaviour, journal retention, remote operators stopping
  their own nodes.
- Not provided at all: multi-node coordination, a signed halt message, a status page, or any
  way to make a peer stop mining. `PLAN.md` O-7/O-8/X-7 cover those and are open.

---

## 9. Peer allowlist (the env var) — PARTLY TESTED (env var tested; systemd wiring UNTESTED)

The peer layer authenticates every peer by an Ed25519 node key, and authorises by an
allowlist. **The allowlist is an environment variable: `RADIX_P2P_ALLOWED_KEYS`**, a comma- or
space-separated list of 32-byte public keys in hex. Empty/unset is *open enrollment* — every
peer is authenticated, none is authorised — and the node says so in the log and in
`/api/status` (`"policy": "open-enrollment"`). This is stated at
`deploy/radix-node.service` lines 13–21 and implemented in `radix_testnet/p2p.py::TrustPolicy`.

Rehearsed (local process):

```powershell
$env:RADIX_P2P_ALLOWED_KEYS = "<the peer's p2p.identity hex>"
python -u -m radix_testnet.cli --data-dir $DATA --backend python node --host 127.0.0.1 --port 18753 --p2p-port 18743
Remove-Item Env:RADIX_P2P_ALLOWED_KEYS   # do not leave it set in your shell by accident
```

Observed in `/api/status`: `"p2p": {"policy": "allowlist", "allowed_keys": 1,
"identity": "<this node's key>"}`. Observed in the log:
`{"allowed_keys": 1, "event": "p2p.identity", "identity": "<key>", "policy": "allowlist", ...}`.

- A probe handshaking with the allowlisted key succeeded and got `type: hello`.
- A probe with a key **not** on the list was refused (client side):
  `REFUSED: the peer refused the handshake: refusing a handshake request from node key <hex>: it is not in this node's allowlist (RADIX_P2P_ALLOWED_KEYS). Add the key to both nodes' allowlists, or leave the allowlist empty for open enrollment.`
  and the node logged `p2p.refused` with the same reason.
- A malformed value refuses to start (it does not silently run open). Observed, exit code 1:
  `ValueError: node key 'not-a-hex-key' is not hex` (traceback from node construction).
- The retired shared secret `RADIX_P2P_SECRET` is ignored with a warning event (R4a), so an
  old deployment that still sets it is visibly not protected by it.

Operating rules:

1. A node's public key is `p2p.identity` in `/api/status` (the private half is `node.key`).
   A node with a non-empty allowlist refuses every peer key not on it. If only one node has a
   list, connections still work only because the other node is still in open enrollment — the
   listed node gains a boundary, the open one does not. Configure both sides deliberately.
2. Losing/regenerating `node.key` (data wipe, corruption) changes the key; peers must add the
   new one before they will talk (R10).
3. Open enrollment is the default. If the node is reachable by anyone at all, this is a
   network anyone can join — which is why `DEPLOY.md` says not to expose the port.
4. On Ubuntu the variable belongs in a systemd drop-in — **UNTESTED here**:
   ```bash
   # UNTESTED
   sudo systemctl edit radix-node.service
   # in the drop-in:
   # [Service]
   # Environment=RADIX_P2P_ALLOWED_KEYS=<peer1-hex>,<peer2-hex>
   sudo systemctl daemon-reload
   sudo systemctl restart radix-node
   sudo journalctl -u radix-node -n 20 --no-pager     # expect policy=allowlist
   ```
   The unit file ships the line commented out (`#Environment=RADIX_P2P_ALLOWED_KEYS=`) so an
   unedited unit runs open enrollment by design.

---

## 10. Restore or replace the peer identity (`node.key`)

`node.key` is a secret and is part of the backup. Its public half is the name peers put in
their allowlists. Rehearsed:

- Restore **without** `node.key`: node starts at the recorded height/balance but with a new
  `p2p.identity` (`3b2dc328…` in the rehearsal). Peers that allowlisted the old key refuse
  the new one with the message in R9 until it is added there.
- Restore **with** `node.key`: node starts with the recorded identity (`b447cbd6…`), no peer
  changes needed.
- Corrupt `node.key`: startup refuses with the message in 7.8 rather than silently re-keying
  (deliberate: a silent new identity would break every allowlist without telling anyone).
- Never share `node.key` between two nodes: "two nodes that share this file are the same peer
  to the transport" (`radix_testnet/p2p.py`).

If you intentionally replace the identity, move the old `node.key` aside only after adding the
new public key to every peer's `RADIX_P2P_ALLOWED_KEYS` (R9) — otherwise the network drops
you and the error appears only in the peers' logs.

---

## 11. Rehearsal record

Every claim above that is marked TESTED is backed by an execution on 2026-12-02 in
`%TEMP%\radix-runbook-20261202-032922\` (throwaway directories only; the repository was not
modified). The first pass ran against the tree as it stood at ~03:29–03:38 UTC; the node and
CLI were edited concurrently at 03:36–03:41 UTC, so **every procedure below was re-executed
against the final tree at ~03:46–03:48 UTC** — first start, the 104-block restart, phrase
removal/restore, corrupt/newer chain, wipe, p2p v3/v2 (at protocol 3; the current build
refuses v2-v4), peer-no-sync and A-2 — and the quoted
output is from that pass. (The allowlist code is in `p2p.py`, which was not edited in that
window; its rehearsal stands. Other modules edited concurrently were re-read for any effect.)
Summary of what was actually run:

| Runbook | What was executed | Result |
|---|---|---|
| R1 first start | empty dir → start, status, files, node.log, `mine` | TESTED: height 0, fresh wallet `4c55eb13`, genesis `f48109e4…`, balance 0; `mine` → `refused: nothing to mine` (re-run after W-3 with the unattended passphrase path: writes `wallet.keystore`, no plaintext file — R12) |
| R2 stop/start | start on 104-block chain, `Stop-Process -Force`, restart, status | TESTED: port closes; height/tip/balance/fingerprint/node key persist |
| R2 two processes | two nodes on one data directory, different ports | TESTED: both started and served; **no lock**; last writer wins |
| R3 backup | copy stopped directory, `wallet` inspect, record height/tip/fingerprint/node key | TESTED (copy); `Get-FileHash` is the verification step shown but not recorded here; `tar`/systemctl UNTESTED. W-3: the backup now contains `wallet.keystore`, and the passphrase must be recorded separately (R12) |
| R4 upgrade | `git pull` + `install-node.sh` + systemctl; real version change | **UNTESTED** — no systemd, no older release, git not run |
| R4 partial | code swap between two copies of the same build over one data dir | TESTED: height 104 preserved both directions |
| R4 wire rule | v3 handshake; v2 raw frame; classical-only kex; legacy secret env (rehearsed against the protocol-3 tree) | TESTED then: v3 accepted; v2 and classical refused with exact reasons; legacy var warned and ignored. **Current build is protocol 5**; v1-v4 are refused by number, pinned by `tests/test_testnet_transport_encryption.py::test_protocol_3_is_refused_by_name_at_both_ends` |
| R5 rollback | code rollback; schema-4 refusal; restore `chain.json` from backup | code rollback **UNTESTED**; version-4 refusal TESTED; state restore TESTED (height 104/tip/balance back) |
| R6 reindex | CLI help; `--peer` against a 104-block peer for 8 s; missing-chain starts | TESTED: no reindex/sync command; peer node stayed at height 0; missing `chain.json` → fresh genesis |
| R7 restore | remove the wallet file with chain present; restore with/without `--force`; wrong phrase with `--force`; phrase-only on wiped dir; wipe; full restore; partial restore; custom phrase | all TESTED before W-3; after W-3 the same procedures apply with `wallet.keystore` and a passphrase, and `wallet --restore` writes an encrypted keystore (R12). Exact messages and values in R7 |
| R8 emergency stop | kill process, port check, restart | process method TESTED; systemd `stop`/`mask` UNTESTED |
| R9 allowlist | env var set/unset, allowlisted handshake, stranger refusal, malformed value, legacy secret | TESTED locally; systemd drop-in UNTESTED |
| R10 peer identity | restore with/without `node.key`; corrupt `node.key` | TESTED |
| A-2 send rule | `--host 0.0.0.0` start; status `rpc`; `POST /api/send`; loopback control | TESTED (latest pass): 403 with A-2 text on `0.0.0.0`; enabled on `127.0.0.1` |

**W-6 (recovery) record — added 2026-12-02, after the rehearsal above.** The restore decision was
rewritten (R7.9) and is tested at the library level, not end-to-end through the CLI:

| Change | What was executed | Result |
|---|---|---|
| W-6 preflight/rescan/versioning/gap limit | `python -m pytest -q tests/test_testnet_wallet_recovery.py` | **TESTED (library): 18 tests** — rescan counts and the "found nothing" report, unsupported- and changed-version refusals that name both versions, wrong-phrase-on-existing-chain confirmation (both fingerprints and "unspendable" in the refusal), unreadable existing wallet, gap limit miss + `--accounts` reach, wallet-file version marker round-trip |
| W-6 CLI (`wallet --restore/--rescan` flags in R7.9) | not run | **UNTESTED** — the CLI wiring is specified but not in this checkout; the old CLI still behaves as R7.3 records. Do not quote R7.9 as rehearsed until it is wired and re-run. |

**What was not rehearsed, and is therefore not "done":** systemd lifecycle on Ubuntu, any
second-machine/peer-networked procedure, a real release-to-release upgrade, a real
downgrade, `tar` backup/restore, firewall isolation, a rehearsal by a second person (the
`PLAN.md` O-5 done-condition), and the W-6 restore/rescan CLI wiring above. The local executions
were performed by one agent on one machine; that is stronger than prose, not as strong as a
two-person drill.

Known documentation/code drift found during this rehearsal is recorded in
[`DEPLOY-DRIFT.md`](DEPLOY-DRIFT.md) — read it before trusting `DEPLOY.md` on phrase length,
`wallet --restore`, the Rust default, or peer sync.


**W-3 (encrypted wallet) record — added 2026-12-02, on the same throwaway-host method.** What was
re-executed end to end against this tree (unattended passphrase path, `stdin` not a terminal,
throwaway directories):

| Change | What was executed | Result |
|---|---|---|
| W-3 keystore creation/unlock | empty dir → node start → stop → restart; `/api/status`; directory listing; CLI `wallet --show` | TESTED: `wallet.keystore` (315 B) + `wallet-nonces.sqlite3` created, `wallet.mnemonic` absent, restart reports `wallet.fresh: false`, same fingerprint, `wallet.encrypted: true`; `LESS SAFE` warning and `wallet.unattended_passphrase` event observed on stderr/journal |
| W-3 migration | dir with legacy `wallet.mnemonic` → node start; also `wallet --encrypt` | TESTED: `wallet.migrated` / `plaintext_removed: true`, `wallet.mnemonic` gone, `wallet.keystore` present; CLI `--encrypt` prints `encrypted the wallet into …` then `removed the plaintext wallet …` |
| W-3 refusals | corrupt keystore; wrong passphrase; missing wallet beside chain; corrupt legacy file; no passphrase source; stray `RADIX_WALLET_PASSPHRASE` without `RADIX_TESTNET_UNATTENDED=1` | TESTED: exit 1 in every case, exact messages in R7.2/R12, the damaged file is never modified, no new wallet is created, and a corrupt plaintext file is not deleted |
| W-3 restore | `wallet --restore "<phrase>"` into an empty dir, then node start | TESTED: `restored wallet <fp> to <$DATA>\wallet.keystore (encrypted)`, phrase absent from the file, node unlocks it with the passphrase and reports the same fingerprint |
| W-3 library | `python -m pytest -q tests/test_wallet_keystore.py tests/test_testnet_wallet_keystore.py tests/test_testnet_wallet_seed.py tests/test_testnet_no_secret_output.py` | TESTED: 47 tests (keystore envelope, round-trip/wrong-passphrase/tamper/unsupported-profile, migration preserve-address-and-balance, migration both-files rules, refusals, unattended path, CLI) |

Not rehearsed for W-3: the systemd drop-in that supplies `RADIX_WALLET_PASSPHRASE_FILE` (no
systemd here), and a migration of a *real* pre-W-3 data directory from another machine (only
hand-built legacy directories were used).

**W-4 (OS keystore + signing process) record — added 2026-12-02, same throwaway-host method.**
The full procedure is R14; this is what was actually executed against this tree:

| Change | What was executed | Result |
|---|---|---|
| W-4 tier 1 (DPAPI) | node start with the unattended passphrase → `wallet --keychain-store` → remove `RADIX_TESTNET_UNATTENDED` and `RADIX_WALLET_PASSPHRASE` → `--wallet-passphrase-keychain wallet` and `--wallet-passphrase-keychain node`; `--keychain-status`; `--keychain-remove` | TESTED: `wallet-passphrase.dpapi` (360 B for the rehearsal passphrase), the passphrase appears in no file, `/api/status` reports `passphrase_source: passphrase_os_keystore` and `unattended: false`, and a missing/wrong copy is a refusal rather than a fallback. Tests: `tests/test_wallet_os_keystore.py` (17) |
| W-4 tier 2 (signing process) | `signer` subprocess started with `--wallet-passphrase-keychain` and **no** passphrase env/file; a node process holding a *different* wallet and a poisoned local prover asked it to sign a real spend; the node verified and mined the block | TESTED: the real 23,808-byte tagged proof was produced by pid ≠ node pid, the node never called a local prover, the recipient scanned the 100 atoms. Tests: `tests/test_wallet_signer.py` (22, two `slow`); measured 1,858 ms to sign with the Rust prover and 59,881 B of public payload |
| W-4 not done | hardware wallet, macOS/Linux OS keystore, remote/air-gapped signer, signer-side policy, watch-only node mode | recorded in R14.3 and `docs/W-4-OS-KEYSTORE-AND-SIGNER.md` §7; the node-integrated `--signer` mode still holds the seed in the node |

---

## 12. W-3: the encrypted wallet (keystore, passphrase, migration)

**Status: TESTED on one Windows host, 2026-12-02**, against the tree that introduced W-3. The
transcripts below are observed from throwaway data directories, using the unattended passphrase
path so a non-interactive rehearsal could run; a person on a terminal sees a password prompt in
place of the two environment variables.

### 12.1 What the wallet file is now

`wallet.keystore` is an encrypted envelope produced by `radix_core/wallet_keystore.py`:

- **KDF:** scrypt, r = 8, p = 1, 32-byte key, fresh 16-byte salt per write. New files use
  **profile 2** (`N = 2^17`, 128 MiB, ~0.3 s per open on the reference machine); files written
  before the profile change use **profile 1** (`N = 2^15`, 32 MiB), still open, and migrate with
  `migrate_wallet_file_v1` / `migrate_secret_file_v1`. A passphrase guess pays the cost of whichever
  profile the file carries.
- **Cipher:** AES-256-GCM with a fresh 96-bit nonce. The nonce is reserved in
  `wallet-nonces.sqlite3` (durable SQLite, `synchronous=FULL`) **before** the ciphertext is
  produced, so a repeated entropy source is refused rather than silently emitting a
  key/nonce pair twice.
- **Payload:** the wallet file text — the 24-word phrase plus a
  `# radix-wallet-derivation=v1` line. Keeping the derivation version inside the keystore means a
  future derivation bump can still open an old wallet with the version that wrote it; the phrase
  alone cannot say which derivation produced its keys.
- **Authentication:** the salt is bound as AAD; a KDF profile byte is authenticated too. A wrong
  passphrase and a tampered file are cryptographically indistinguishable and produce the same
  refusal. That is deliberate: the message must never tempt an operator to "start fresh".
- **File lifecycle:** created `O_EXCL`, 0600 on POSIX, fsynced, and never overwritten by a node
  start. A migration writes a temporary file, re-opens it, verifies it, publishes it atomically
  without clobbering, and only then deletes the plaintext. `wallet-nonces.sqlite3` is not needed
  to decrypt; keep it with the keystore and do not restore an older copy of it independently.

The passphrase itself is **never written by the node** — not to the data directory, `node.log`,
stdout/stderr or any environment it sets. It exists in the operator's head (or in a file the
operator created for the unattended path, which is R12.3) and in the process's memory while the
node runs.

> **W-4 update (2026-12-02):** the operator may now ask the OS keystore to keep a **protected**
> copy of the passphrase (`wallet --keychain-store`, Windows DPAPI). That file
> (`wallet-passphrase.dpapi`) is written by that explicit command, not by a node start, and the
> passphrase is not recoverable from it outside the same Windows user. Section 14 is the full
> procedure and its limits. The statement above remains true for everything the node itself does.

### 12.2 Operator workflow

**Create a wallet** (first start of an empty directory): start the node on a terminal; it asks for
a passphrase twice. Choose a long one and record it somewhere other than the data directory. The
wallet file and the passphrase are two halves of one backup.

**Back up** (R3): copy `wallet.keystore` with `chain.json` and `node.key`, and record the
**passphrase separately** — never inside the same archive, or one stolen backup contains both.
Also write the recovery phrase down on paper: it is the only backup that survives losing both the
keystore and the passphrase.

**Inspect:** `python -m radix_testnet.cli --data-dir <DIR> --backend python wallet` (prompts; or
use the unattended path) prints the fingerprint and `file  <DIR>\wallet.keystore (encrypted)`.
It never prints the phrase, with or without `--show`.

**Lose the passphrase but have the phrase on paper:** the keystore is unusable, but the wallet is
not lost — restore the phrase into a new keystore under a new passphrase:
`wallet --restore "<words>" --force` (plus `--replace-wallet` if W-6's preflight asks for it when
the on-disk fingerprint differs; see R7.9). **Lose both** and the wallet is gone.

**A pre-W-3 plaintext wallet** (`wallet.mnemonic` present) must be migrated. There are two ways,
and both remove the plaintext only after a verified keystore exists:

```powershell
# Preferred: explicit migration, while the node is stopped.
$env:RADIX_TESTNET_UNATTENDED = "1"                       # only for unattended hosts
$env:RADIX_WALLET_PASSPHRASE = "<the passphrase you will use from now on>"
python -u -m radix_testnet.cli --data-dir $DATA --backend python wallet --encrypt
# observed:
#   encrypted the wallet into <$DATA>\wallet.keystore
#   removed the plaintext wallet <$DATA>\wallet.mnemonic

# Or simply start the node: it detects wallet.mnemonic, asks for the passphrase (twice on a
# terminal), migrates, and logs {"event": "wallet.migrated", "plaintext_removed": true}.
```

On a terminal, drop the two `$env:` lines and type the passphrase when prompted. Either way the
node then refuses to start if the migration could not be completed — it never runs with the
plaintext file still only half-converted. The `wallet --encrypt` command is an alias of
`wallet --migrate`.

**Verify the migration** before trusting it:

1. `wallet.mnemonic` is gone and `wallet.keystore` exists (the command says so; check the directory).
2. `wallet` prints the same fingerprint as the backup record.
3. Start the node and compare `height`, `tip`, `faucet.balance`, `p2p.identity` with the record
   (R4c); `wallet.fresh` must be `false` and `wallet.encrypted` `true`.
4. **A pre-W-3 backup still contains the plaintext phrase.** Migrating the live directory does not
   rewrite old backups or archives; destroy or re-protect every copy of the old `wallet.mnemonic`
   or the encryption has protected nothing that matters.

A failed migration leaves the plaintext file exactly where it was (observed message in R7.2) and
the node refuses to start. Do not delete the plaintext yourself until the keystore is proven to
open and its fingerprint matches; deleting it early is the one step that can lose the wallet.

### 12.3 The unattended path (automated testnets) — LESS SAFE, two keys

An automated testnet has no one to type a passphrase. The documented path is **two** environment
variables, so a single stray variable cannot silently downgrade a production wallet:

```powershell
$env:RADIX_TESTNET_UNATTENDED   = "1"      # second key: "I know this is less safe"
$env:RADIX_WALLET_PASSPHRASE    = "<passphrase>"     # OR:
$env:RADIX_WALLET_PASSPHRASE_FILE = "C:\path\to\wallet-passphrase"   # 0600 file
python -u -m radix_testnet.cli --data-dir $DATA --backend python node
```

- `RADIX_WALLET_PASSPHRASE` / `RADIX_WALLET_PASSPHRASE_FILE` are **ignored and refused** unless
  `RADIX_TESTNET_UNATTENDED=1` is also set. Observed last line when the second key is missing:

  ```text
  radix_testnet.node.StateError: RADIX_WALLET_PASSPHRASE is set, but RADIX_TESTNET_UNATTENDED=1 is
  not. The environment/passphrase-file unlock path is for automated testnets only and is LESS SAFE
  than a typed passphrase, so a single stray variable does not silently downgrade this wallet. Set
  RADIX_TESTNET_UNATTENDED=1 as well if this really is a disposable test wallet (see
  docs/RUNBOOKS.md, W-3), or run the node on a terminal and type the passphrase.
  ```

- `--wallet-passphrase-file PATH` is an **explicit** operator action and does not need the
  second key. It is a top-level option (before the subcommand) and is also accepted directly
  after `node` and `wallet`, so all of these work:

  ```text
  python -m radix_testnet.cli --wallet-passphrase-file <PATH> --data-dir <DIR> node
  python -m radix_testnet.cli --data-dir <DIR> node --wallet-passphrase-file <PATH>
  python -m radix_testnet.cli --data-dir <DIR> wallet --wallet-passphrase-file <PATH>
  python -m radix_testnet.app --wallet-passphrase-file <PATH>       # desktop launcher
  ```

  `Node(wallet_passphrase_file=...)` in code is the same explicit action. A passphrase
  **file** is still a plaintext secret on disk; keep it 0600, outside the data directory and
  outside backups. A group/world-readable file draws an extra warning on POSIX.
- Using either environment path prints, on stderr and in the log:

  ```text
  WARNING: the wallet passphrase was read from the environment variable RADIX_WALLET_PASSPHRASE.
  That is the unattended path for automated testnets and is LESS SAFE than typing it at the
  console: ... Use it only for a disposable test wallet; see docs/RUNBOOKS.md (W-3).
  ```

  and logs `{"event": "wallet.unattended_passphrase", "source": "..."}`.
- `/api/status` makes the active policy visible, the same way `p2p.policy` does:

  ```json
  "wallet": {"fingerprint": "4c55eb13", "fresh": true, "keystore_file": "wallet.keystore",
              "encrypted": true, "legacy_phrase_file": "wallet.mnemonic",
              "passphrase_source": "passphrase_env", "unattended": true}
  ```

- If a passphrase is needed and there is **no** terminal and **no** unattended source, the node
  refuses (observed, exit 1):

  ```text
  radix_testnet.node.StateError: a wallet passphrase is required to create a new wallet, but there
  is no terminal to ask on and no unattended source is configured. Run this on a terminal, or for an
  automated testnet set RADIX_WALLET_PASSPHRASE_FILE=<a 0600 file holding the passphrase> (or
  RADIX_WALLET_PASSPHRASE). Both are LESS SAFE than a prompt; see docs/RUNBOOKS.md (W-3).
  ```

  This is checked with a real console probe, not `isatty()` alone, so a Windows service whose stdin
  is `NUL` refuses instead of hanging on an invisible prompt.

### 12.4 What W-3 does and does not claim

**Claims (tested):** the phrase is not written to disk in plaintext by this build; a wrong
passphrase or damaged keystore is refused without creating a new wallet; migration removes the
plaintext only after the new file is verified readable; a restart opens the same wallet; the
unattended path is explicit, warned about, and visible in `/api/status`.

**Not claimed:** protection from a local attacker with the passphrase, a keylogger or memory
access; zeroization (Python cannot reliably wipe secrets); protection against an older keystore
copy being restored (there is no anti-rollback state — an attacker who can replace files can
restore an old wallet, though it is the same wallet); password quality enforcement (the keystore
accepts any non-empty passphrase up to 4096 bytes — use a long diceware-style one); and hardware
custody. Old plaintext backups are outside this control entirely (R12.2).

**W-4 (2026-12-02) moves two of those boundaries, and no others:** the passphrase can be kept in
the Windows OS keystore instead of the environment/a 0600 file (R14.1), and the signing act can be
delegated to a separate process (R14.2). Hardware custody is still **not** claimed — see
`docs/W-4-OS-KEYSTORE-AND-SIGNER.md` §1.4 — and "protection from a local attacker" is unchanged:
any code running as the same Windows user can unprotect the DPAPI copy exactly as the node does.
The claim that changed is only the passphrase's **storage location**, not the trust boundary.

Tests: `tests/test_wallet_keystore.py` (envelope), `tests/test_testnet_wallet_keystore.py`
(node/CLI wiring, migration, refusals, unattended path), and the node/CLI output guards in
`tests/test_testnet_wallet_seed.py` and `tests/test_testnet_no_secret_output.py`.

---

## 13. W-8: a transaction is stuck (replace or cancel)

> **TESTNET - NO VALUE - NO SECURITY CLAIM.** Replacement here is a payload swap, not a fee
> bid: this chain has no fee market. The full policy is `docs/FEES-AND-REPLACEMENT.md`.

### 13.1 Decide which "stuck" this is (30 seconds)

1. `python -m radix_testnet.cli status` — is anything producing blocks? If `mempool` is non-zero
   and no block is being mined (`auto_mine` off, nobody running `mine`), the transaction is not
   stuck by policy. **Mine a block** (`mine`, or the GUI's "Mine mempool"). Raising the fee would
   not have helped: every pending transaction is included in the next block, ordered by
   transaction id (PLAN L-2), not by fee.
2. `python -m radix_testnet.cli mempool` — is the transaction still listed?
   - **Listed and `replaceable`**: it can be replaced or cancelled (13.2).
   - **Listed but `not replaceable`**: its signed anchor is not this tip. `mine` will drop it;
     send it again (`send`/`tx`). No replacement is possible because nothing is pending.
   - **Not listed at all**: it was mined, evicted from a full mempool, or dropped when the tip
     moved (AUDIT-2 C-2 drops stale anchors). `history` says whether it was mined
     (`confirmed`, with `confirmations`); if not, the tag is free and you re-create the spend
     with `send`/`tx`. A replacement needs a *pending* transaction to replace.
3. If the transaction is confirmed, it is **too late**: a block spends the tag. There is nothing
   to replace and no undo.

`python -m radix_testnet.cli fees` states the fee policy at any point. It will not recommend a
priority fee because none exists.

### 13.2 Replace or cancel a pending transaction

Use the 16-character id `mempool`/`history` print, or the full id, as `--id`. The replacement
must pay a **strictly higher fee** than the original; it must spend the **same note(s)** (same
tags) and declare the same input values; and the old payload is evicted so only one of the two
can ever be mined.

```bash
# Cancel: pay the note back to this wallet, less the higher fee, if this wins the race.
python -m radix_testnet.cli replace --id 1f3c0b2a4d5e6f70 --cancel --fee 25

# Correct a payment: same note, different recipient/amount, higher fee.
python -m radix_testnet.cli replace --id 1f3c0b2a4d5e6f70 --to gramm1... --amount 90 --fee 25

# Submit a replacement another wallet already built and signed.
python -m radix_testnet.cli replace --id 1f3c0b2a4d5e6f70 --tx replacement.json

# Settle whichever one wins.
python -m radix_testnet.cli mine
```

Expected success output:

```text
submitted replacement 9a2e... (fee 25), replacing 1f3c...
mine it with: mine
```

Signing takes ~0.5–2 s with the Rust prover and 1–2 minutes with the Python reference oracle;
the command says so before it starts.

### 13.3 Refusals you may see, and what they mean

| Refusal contains | Meaning | What to do |
|---|---|---|
| `already mined in block N` | Too late: the original is in the chain. | Nothing. It is a confirmed transaction; check `history` and its `confirmations`. |
| `must pay a strictly higher fee` | The replacement fee is not above the pending transaction's fee. Read the fee from `mempool`/`history` and go higher. | Retry with a higher `--fee`. |
| `must spend exactly the same tags` | The claimed replacement is a different spend, not a replacement of this one. While the original is pending, spending one of its tags would be a double spend. | If you meant a new spend, use `send`/`tx` (no tag conflict). Otherwise the replacement must spend the original note. |
| `must spend the same inputs` (declared input values differ) | The replacement changes what is claimed to be spent instead of paying the extra fee out of the outputs. | Rebuild it from the same note/amount. |
| `there is no pending transaction with that id` | Not in this node's mempool: never accepted, evicted, or dropped as stale. | Re-create the spend against the current tip (`send`/`tx`) if it was dropped; check `history` if it may have been mined. |
| `matches N transactions` | The id prefix is ambiguous. | Pass the full id, or more characters. |
| `no note this wallet owns has the tag...` | The pending transaction was not built from a note in this node's wallet. | Build the replacement with the owning wallet and submit it with `--tx`. |
| `declares input values ... but the notes ... are worth ...` | The declared inputs are bound to notes by the proof, and they do not match the notes this wallet owns — the transaction was built elsewhere, or the ledger moved under this wallet. | Build the replacement with the wallet that built the original, and submit it with `--tx`. |

### 13.4 What cancellation is, and is not

A cancellation is a replacement that pays the value back to this wallet, less the higher fee. It
is the only available meaning: a pending transaction has spent nothing yet, so a node cannot
"remove" it from the chain, and only a block spends a tag. For a multi-input transaction the whole
input value (the sum of all inputs) comes back in one output.

- It is a **race**: if another node mines the original first, the cancellation is refused as too
  late and the payment went through. There is no guarantee.
- You pay the higher fee if the cancellation is mined.
- It is **not network-wide**: the replacement is relayed like any other transaction (N-5), but a
  peer that still has the original pending refuses it as a double spend (it cannot tell the two
  are the same spend being superseded). Resolving that needs a signed replacement marker, which
  does not exist. Replace on every node that matters, or accept that this node's queue is the
  one being changed.
- The returned funds land on the oldest input's account through its meta-address (a fresh
  one-time key), so they stay spendable.

### 13.5 Labels and confirmations

```bash
python -m radix_testnet.cli label 1f3c0b2a4d5e6f70 "rent"   # name it
python -m radix_testnet.cli label                            # list
python -m radix_testnet.cli label 1f3c0b2a4d5e6f70 --clear   # remove
```

Labels are stored in the node's `settings.json` under `tx_labels`, keyed by the full transaction
id (the short id is resolved against the node's mempool/history), survive a restart, and are
carried onto a replacement. `history` prints `[label]`, the number of confirmations, and
`replaceable` for pending entries. A block is treated as final after `FINALITY_DEPTH = 100`
blocks — a node policy, not proof-of-work finality (`docs/FINALITY.md`); `/api/status` publishes
the finalized height and hash.

### 13.6 Paying an amount that spans more than two notes (W-1)

A transaction carries at most **two** inputs, because each input costs one 23,296-byte proof and the
per-transaction proof budget is 65,536 bytes (`docs/COIN-SELECTION.md`). The wallet selects
automatically: one exact note, else the smallest single covering note, else the two-note combination
with the least change, oldest first on ties. To see the selection without signing anything:

```bash
python -m radix_testnet.cli wallet --plan 6000 --fee 10
```

```text
plan         2 input(s) 3000 + 4000 atoms (oldest first), amount 6000, fee 10, change 990
  input            3000 atoms  account 0  chain order 0
  input            4000 atoms  account 1  chain order 1
spendable    7000 atoms over 2 note(s); selectable in one transaction: 2 input(s)
             nothing was signed; ring decoys are chosen at build time
```

If the amount needs more than two notes, the command refuses by name (with the balance and the
limit). Consolidate first: pay **one of your own addresses** enough to merge the notes you want into
one, then spend the larger note:

```bash
# Merge two notes into one fresh note (less the fee), then pay for real.
python -m radix_testnet.cli send --to <your own meta-address> --amount 1990 --fee 10
python -m radix_testnet.cli mine
```

A meta-address payment lands on a fresh one-time key, so the merged note is spendable by the same
account; paying a plain address lands as a static note that is spendable once. `wallet --plan` shows
the resulting selection the next time.

### 13.7 What W-8 does not claim

No fee market (E-1), no network-wide replacement marker (N-5 relayed the replacement as a
transaction but cannot resolve a peer that still holds the original), no guarantee that a
cancellation wins the race, and no offline/air-gapped replacement workflow (W-10). Multi-input
replacement **is** supported since W-1 for transactions this node's wallet built
(`docs/COIN-SELECTION.md`). Tests: `tests/test_testnet_rbf.py`,
`tests/test_testnet_multi_input.py`.

---

## 14. W-4: the OS keystore and signing in another process

> **Status: TESTED on one Windows host, 2026-12-02.** The DPAPI backend is Windows-only in this
> build; the signing process is platform-independent and its process boundary is tested with a
> real proof. The design and the honest limits are in
> [`docs/W-4-OS-KEYSTORE-AND-SIGNER.md`](W-4-OS-KEYSTORE-AND-SIGNER.md); this section is the
> operator procedure.

### 14.1 Keep the passphrase in the OS keystore (tier 1)

The wallet file is still `wallet.keystore` (W-3). The *passphrase* can be protected by Windows
DPAPI instead of sitting in `RADIX_WALLET_PASSPHRASE` or a 0600 file:

```powershell
# The wallet must already exist (start the node once, or `wallet --restore`).
# This verifies the passphrase opens the wallet BEFORE storing it.
python -m radix_testnet.cli --data-dir $DATA wallet --keychain-store

# Use it with no passphrase in the environment and no passphrase file:
python -m radix_testnet.cli --data-dir $DATA --wallet-passphrase-keychain node

# Inspect or delete the protected copy (the wallet keystore is never touched):
python -m radix_testnet.cli --data-dir $DATA wallet --keychain-status
python -m radix_testnet.cli --data-dir $DATA wallet --keychain-remove
```

Observed on the rehearsal host: `wallet-passphrase.dpapi` is ~360 bytes, DPAPI protect takes
~0.27 ms and unprotect ~0.23 ms, and `/api/status` reports
`"passphrase_source": "passphrase_os_keystore"` with `"unattended": false`. A copy of that file
on another Windows account or machine does **not** open the wallet. The file is a protected
**copy** of the passphrase, not a new wallet format: keep the written passphrase, keep
`wallet.keystore`, and re-run `--keychain-store` after re-keying. Asking for
`--wallet-passphrase-keychain` when no copy exists (or when it cannot be unprotected) is a
**refusal** — it does not fall back to the environment or a prompt.

**What it does not do:** any code running as the same Windows user can unprotect it exactly as
the node does, so a compromised OS session still yields the wallet. It is not hardware custody and
it is not a TPM. macOS Keychain / Linux Secret Service are not in this build.

### 14.2 Sign in a separate process (tier 2)

The `signer` command unlocks the wallet **once** and holds it. Other processes send it
`(recipient, amount, fee, chain tip)` and receive the public wire transaction; the seed and the
spend secret never cross the channel.

```powershell
# Terminal 1 -- the signing process (its environment needs no passphrase when 14.1 is in place)
python -m radix_testnet.cli --data-dir $DATA --wallet-passphrase-keychain signer
# signer       listening on 127.0.0.1:PORT (pid N)
# descriptor   $DATA\signer.json (0600; it holds the session token)
# the spend secret stays in THIS process; clients only receive proofs

# Terminal 2 -- ask it to sign and submit the result; this process holds no key
python -m radix_testnet.cli --data-dir $DATA sign --to gramm1... --amount 100 --fee 10
python -m radix_testnet.cli mine
```

Two properties worth knowing before trusting it:

1. **The signer is trusted.** It holds the key, so it can pay anyone. In this revision it has no
   amount cap, no recipient allowlist and no confirmation step; a client with the descriptor token
   can ask it to spend. That is why it listens on loopback only (a hostname or non-loopback
   address is refused before binding), why `signer.json` is 0600 and its loader refuses a
   group/other-readable copy, and why the token is per-run.
2. **The node can still hold the wallet.** `node --signer` delegates the *proof* but the node
   still unlocks its wallet to scan and report (`node.py`'s wallet lifecycle is a full wallet; a
   watch-only node mode is a `node.py` change this item could not make). If the spend secret must
   not be in the node process at all, the separated shape is: keep the funded wallet only in the
   **signer's** data directory, give the node the public chain and a different wallet, and use
   `sign` to spend. **That shape is tested for one spend at a shared chain snapshot, not as a
   continuous deployment:** the signer reloads a chain file from its own data directory, so it
   either shares the directory with a node (which then loads `wallet.keystore` too, losing the
   locality) or its snapshot goes stale and the tip check refuses to sign. A watched/feeded chain
   for a separate signer is in `docs/W-4-OS-KEYSTORE-AND-SIGNER.md` §7 as not done.
   `docs/W-4-OS-KEYSTORE-AND-SIGNER.md` §1.3 states the difference and §3.3 lists the
   fail-closed cases.

A wrong token, an unknown request field, a stale chain tip or a malformed payload is a named
refusal; an unreachable signer makes a delegated wallet **fail closed** (no local fallback).
Ctrl+C stops the signer and removes `signer.json`; a killed signer leaves a stale descriptor that
the next start replaces.

### 14.3 What W-4 did not deliver

No hardware wallet (the prover is the wallet; `docs/W-4-OS-KEYSTORE-AND-SIGNER.md` §1.4), no
macOS/Linux OS keystore, no remote (network) signer, no signer-side policy, no replacement or
cancellation through the signer, no air-gapped workflow (W-10 still open), and no zeroization or
constant-time claim (C-10 still open). The node-integrated mode does **not** keep the seed out of
the node process; the separated signer deployment does.

---

<a id="monitoring-and-alerting-o-4"></a>
## 15. Monitoring and alerting (O-4)

**What changed.** Detection used to be manual: there was a text log and nothing else, and the
O-6 drill recorded that on an unwatched node the recovery steps never start. The node now
serves Prometheus metrics, `deploy/alerts.yml` defines the alerts, and
`deploy/grafana/radix-node-dashboard.json` is the dashboard. Every number below comes from the
node itself; there is no sidecar exporter.

**The one command an operator needs.** `/metrics` is an alias of the versioned route
`/rpc/v1/metrics` and it requires the SAME bearer token every other `/rpc/v1` data route
requires (an unauthenticated monitoring endpoint would expose peer identities and mempool
activity, so none is served):

```bash
# The token is in the file `rpc.json` names; never put it in the URL, the shell history or a curl -v log.
curl -s -H "Authorization: Bearer $(cat /var/lib/radix/rpc-token)" \
     http://127.0.0.1:8642/metrics | grep -E 'radix_(tip_lag|peers|mempool|disk)'
```

The four required signals, and the metric each comes from:

| Signal | Metric(s) | Where it comes from |
|---|---|---|
| tip lag | `radix_tip_lag_blocks` (local height minus best peer height; negative = behind), `radix_peer_best_height`, `radix_peer_height_samples`, `radix_peer_best_height_age_seconds` | peer heights advertised in `hello`, kept in a bounded table (see below) |
| peer count | `radix_peers{state="inbound"\|"outbound"\|"banned"}`, `radix_peer_store_live` | the p2p listener's live counters and the persisted peer store |
| mempool depth | `radix_chain_mempool_transactions`, `radix_chain_mempool_bytes`, `radix_chain_mempool_capacity_transactions` | `chain.mempool` (bytes are the canonical encoded size) |
| disk pressure | `radix_disk_free_bytes`, `radix_disk_total_bytes`, `radix_disk_data_dir_bytes`, `radix_store_chain_file_bytes`, `radix_store_wal_bytes`, `radix_disk_sample_age_seconds` | a capped filesystem sample of the data directory (see below) |

**Peer heights and tip lag.** Before O-4 the node recorded a peer's advertised height only
inside one sync call and discarded it, so "best known peer height" did not exist. It now keeps
the height from every authenticated `hello` in a **bounded** table (256 entries, 15-minute
staleness, no per-peer metric label). A peer can lie about its height -- `hello` is cheap and
peer-triggerable -- so treat tip lag as a prompt to investigate, never as a fact about the
network; sync still decides on **delivered work** (N-10), not on an advertised number.

**Sampled values are named as such.** The disk figures are a cached sample: they are refreshed
at most every 15 s, the walk is capped at 4,096 entries (`radix_disk_scan_truncated` = 1 says the
byte count is a lower bound), and `radix_disk_sample_age_seconds` reports how old the sample is.
Mempool bytes are cached by the mempool's exact id tuple and are exact, not sampled: the cost is
paid once per mempool state, never per scrape. The endpoint does not walk the chain.

### <a id="monitoring-tip-lag"></a>15.1 `RadixTipLag` -- the node is behind its best peer

**Fires when:** `radix_peer_best_height - radix_chain_height > 3` for 5 minutes (3 blocks is
~6 minutes at the 120 s target; with the `for:` this is ~11 minutes behind).

1. Check that the signal is real: `radix_peer_height_samples` must be > 0, and
   `radix_peer_best_height_age_seconds` small. If the samples are stale, the "peer height" is
   an old claim and the alert is not evidence of anything.
2. Find which peer is ahead: `python -m radix_testnet.cli --url http://127.0.0.1:8642 status`
   shows `p2p.discovery.outbound` and per-peer tables; `node.log` has `chain.sync_diverged` and
   `chain.adopted` events with the height each sync reached.
3. Run a sync by hand against one peer and read the refusal if it fails:
   `python -m radix_testnet.cli --url http://127.0.0.1:8642 sync <host:port>` (the CLI prints
   the peer's own reason). A peer that keeps failing the genesis check is on another network;
   one refused for work is not ahead in work, whatever it advertises.
4. If the local chain is genuinely stalled rather than behind, follow §8.2 ("the chain stopped
   producing blocks by itself");
   if the node is partitioned, follow 15.2.

### <a id="monitoring-no-peers"></a>15.2 `RadixNoPeers` -- no live peer for 10 minutes

**Fires when:** `sum(radix_peers{state="inbound"}) == 0` and `radix_peer_store_live == 0` for
10 minutes. A deliberately standalone local node satisfies this by design; disable the rule on
such a node rather than pretending it is wired to a network.

1. Is the listener up? `/api/status` -> `p2p.listener` (null means `--p2p-port -1` was used) and
   the startup line `peer listener on host:port`.
2. Did bootstrap fail? Look for `peers.bootstrap_failed`, `peers.ready` and `p2p.connection_refused`
   in the log (the reason -- DNS, connection refused, allowlist -- is in the event).
3. Check the seed configuration: `status.p2p.discovery.seeds`, `RADIX_P2P_SEEDS`,
   `RADIX_P2P_DNS_SEEDS`, `seeds.json`, and the persisted `peers.json`
   (`status.p2p.discovery.store`). An empty seed set means the node has no one to dial.
4. Check the allowlist (`RADIX_P2P_ALLOWED_KEYS`): a mistyped key refuses every peer, and the
   log says so at the handshake.
5. To retry now: `python -m radix_testnet.cli --url ... discover <host:port>` or restart with a
   seed. Firewall-level procedure is not rehearsed here (§8.3 says so).

### <a id="monitoring-mempool"></a>15.3 `RadixMempoolSaturated` -- mempool above 75%

**Fires when:** `radix_chain_mempool_transactions > 48` (75% of `chain.MEMPOOL_MAX` = 64) for
10 minutes. At capacity, admission evicts the **lowest fee rate** rather than growing, and no
transaction confirms until a block is mined.

1. Is a miner running? `status`/`mempool` show pending transactions; the shipped node mines only
   when asked (`POST /api/mine`, the CLI `mine --watch`, or the wallet's auto-mine). Start it:
   `python -m radix_testnet.cli --url ... mine --watch`.
2. Is the chain stalled, so mining does nothing? Follow §8.2.
3. Is the pool being filled by a flood rather than use? `radix_verification_queue_*` and
   `radix_peer_connections_refused_total` show whether peers are pushing work; the N-8 limits
   bound it (`docs/N-8-DOS-HARDENING.md`), and the log has `tx.throttled` events.
4. If you must clear the pool, mine it (`mine`), do not delete files by hand.

### <a id="monitoring-disk"></a>15.4 `RadixDiskLow` / `RadixDiskCritical` -- disk pressure

**Fires when:** free space is below **10% of the filesystem OR below 1 GiB** for 10 minutes
(warning), and below **5% OR 512 MiB** for 5 minutes (critical: the next state write can fail
and halt the chain).

1. How much and what: compare `radix_disk_free_bytes` with `radix_disk_total_bytes`; then
   `radix_disk_data_dir_bytes` (everything in the data directory), `radix_store_chain_file_bytes`
   (the SQLite chain), `radix_store_wal_bytes` (its WAL) and the `node.log` size. These are
   sampled values, so check `radix_disk_sample_age_seconds` before believing a single scrape.
2. The chain is the data that matters: take a backup first (R3a -- copy the stopped directory;
   `scripts/chain_tool.py backup` for a consistent snapshot), then free space.
3. A checkpoint WAL normally shrinks on its own after a commit; a WAL that keeps growing while
   the node is running is the SQLite writer's, and stopping the node cleanly lets SQLite fold it
   back in.
4. `node.log` grows without bound by design (the node appends one JSON line per event). It is
   cosmetic, so it is the safe thing to rotate: `deploy/logrotate.d/radix-node` (ship it to
   `/etc/logrotate.d/`) rotates daily and keeps 7. The node opens the file per append, so a
   rename-based rotation needs no signal and no restart.
5. If the volume cannot be grown, move the data directory to a larger one (`--data-dir`) while
   the node is stopped and restore per R5/R6 -- do not delete `chain.json`, `.v8.bak` or
   `.database` files to win a few megabytes.

### <a id="monitoring-not-syncing"></a>15.5 `RadixNotSyncing` -- behind and not advancing

**Fires when:** more than 3 blocks behind AND `changes(radix_chain_height[10m]) == 0` for
10 minutes. A static height alone is normal (the next block is up to 120 s away); the
combination is the failure.

1. This is the same investigation as 15.1, with the extra fact that a sync attempt is failing
   rather than merely slow. Run `sync <peer>` by hand and read the refusal; look for
   `chain.sync_diverged`, `chain.getchain_refused` and `tx.throttled`/`block.throttled` in the
   log (a peer serving at its budget is backpressure, not a lie, and the sync retries it).
2. Confirm the node is on the right network: `RADIX_EXPECTED_GENESIS_HASH` and
   `docs/GENESIS-HASH.md` (a wrong-genesis peer is refused by name in the sync output).
3. If the peer is simply behind in **work**, the node is correct not to adopt it (N-10: the
   decision is on delivered work, never an advertised figure). That is a peer problem, not a
   local one.
4. If the node itself is wedged, follow §8.1/§8.2; do not "fix" it by deleting state.

### <a id="monitoring-node-down"></a>15.6 `RadixNodeDown` -- the scrape itself fails

**Fires when:** `up{job="radix-node"} == 0` for 2 minutes. `up` is Prometheus's own metric: a
node that cannot answer `/metrics` cannot report its own absence.

1. Is the process alive? `systemctl status radix-node` / the terminal that started it (R2).
2. Does the port answer at all? `curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8642/rpc/v1`
   (the descriptor needs no token; `000` means nothing is listening).
3. Did the token change? The node re-reads its token file **per request**, so a rotated or
   unreadable token file makes `/metrics` answer `401`/`503` while the node stays up. Prometheus's
   own scrape error names the status code. On a node with no token configured the versioned
   surface fails closed with `503 auth_not_configured`; configure `rpc.json`/`RADIX_RPC_TOKEN`.
4. If the node is restarting/crashed, R2 and 7.8 give the refusal messages; the JSONL log and
   `journalctl -u radix-node -n 200` (systemd) are the evidence.

### 15.7 Log shipping and what to alert on in the log

`node.log` is JSONL (one object per line) and the same records go to stderr, i.e. the journal on
the shipped systemd unit. `deploy/promtail.yml` ships the file to Loki; section 6 of
`docs/O-4-MONITORING.md` documents the field contract (`ts`, `event`, `level` plus event
fields) and the log-level setting (`config.json`'s `log_level`, default `info`; restart to
change it). Useful log queries once aggregated:

- `{job="radix-node"} | json | level="error"` -- everything the node reported as an error.
- `{job="radix-node"} | json | event=~"p2p\\.connection_refused|p2p\\.refused"` -- peers being
  refused (allowlist, caps, scoring).
- `{job="radix-node"} | json | event="chain.sync_diverged"` -- syncs measuring from genesis
  because a peer did not extend our tip.

### 12.2 If you launch the node outside the systemd unit

The packaged unit sets `LimitCORE=0`. A hand-started node now does the equivalent itself: `serve()` calls
`radix_testnet/hardening.py`, which sets `RLIMIT_CORE` to 0 and (on Linux) clears the dumpable flag before the
process holds a wallet secret, so a crash writes no core dump into whatever directory you started from -- one of
which is the repository. That does not cover a swap file, a kernel dump, or a Windows Error Reporting dump; the
module's return value lists exactly what it could not do, and `python -c "from radix_testnet import hardening;
print(hardening.harden_process())"` shows it on your machine.

The Rust prover child also wipes its copy of the request, the parsed secret and the mask-stream key before it exits
(`proof_rust/src/zero.rs`). The Python process cannot lock its own heap; that limitation is stated rather than
papered over.
