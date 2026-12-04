# Deploy drift: what the deployment docs say vs what the code does

Found while writing [`RUNBOOKS.md`](RUNBOOKS.md) and rehearsing it on 2026-12-02 (Windows 11,
Python 3.12.10, `radix-testnet 0.1.0`, throwaway data directories under
`%TEMP%\radix-runbook-20261202-032922`). Every "reality" below was observed in that
rehearsal or is a direct reading of the cited line. This file **records** the drift; it does
not fix it — the rehearsal's write scope was `docs/RUNBOOKS.md` and this file, so
`DEPLOY.md`, `deploy/` and `radix_testnet/` were not touched.

Severity: **HIGH** = an operator following the doc will do the wrong thing or lose data /
believe a false security property. **MEDIUM** = wastes time or hides a real state.
**LOW/INFO** = cosmetic or misleading, low consequence.

Line numbers are as of the working tree at ~03:48 UTC on 2026-12-02, after concurrent edits
by another agent landed (`rust_backend.py`, `cli.py` and `node.py` changed at 03:36–03:41;
`DEPLOY.md`, `deploy/` and most other modules did not). The drift entries cover both what was
observed in the first rehearsal pass and what is true in the final tree; DD-17 is new in that
final tree.

> **Transport-version note (2026-12-03).** This record was written against the **protocol-3**
> tree. The transport has since moved: N-3 sealed session frames with AES-256-GCM at
> **protocol 4**, and N-10 bumped the number to **protocol 5** for headers-first sync. Where a
> finding below states the p2p version it has been annotated with the current value; the
> *drift reported against `DEPLOY.md`* is still real, because `DEPLOY.md` itself was never
> re-versioned (see DD-1). The audit's method and the other findings are unchanged.

---

## DD-1 — `DEPLOY.md` still describes the pre-N-2 peer layer: HMAC shared secret, not Ed25519 identities {#dd-1}

**Doc says** (`DEPLOY.md:13-20`): "nodes relay transactions, sync whole chains with fork
reconciliation, discover peers two hops out, and authenticate every message with an HMAC when
a shared secret is configured. What is still true is that the transport is not encrypted … and
a node's identity is a shared secret rather than a key."

**Reality** (source and rehearsal, updated 2026-12-03): the transport is **protocol 5**
(`PROTOCOL_VERSION = 5`, `p2p.py`). It is per-node **Ed25519** identity plus a hybrid
**X25519 + ML-KEM-768** session key, and every post-handshake frame is **AES-256-GCM sealed**
under that session key with a sequence number as nonce and the transcript in the AAD (N-3,
protocol 4; N-10 bumped the version number to 5 and moved the domain separators). There is no
HMAC on a session frame any more. At the time of this rehearsal the tree was protocol 3 and
frames carried a sequence number and an HMAC over cleartext JSON; that is why the quoted
`DEPLOY.md` text says otherwise. The shared-secret model was retired
(PLAN N-2, `docs/AUDIT-REMEDIATION.md` A3-H1). The allowlist is the environment variable
`RADIX_P2P_ALLOWED_KEYS`; the old `RADIX_P2P_SECRET` is read only to log
`p2p.legacy_secret_ignored`. Rehearsed: setting `RADIX_P2P_SECRET=old-shared-secret` started
the node normally and logged the retirement warning; a v2 handshake was refused.

**Why it matters:** an operator who upgrades a two-node deployment will keep setting the old
shared secret, see a warning they may not read, and believe the link is authenticated to a
password when the actual boundary is now either open enrollment or an allowlist. The
`deploy/radix-node.service` comment (lines 13–21) is current; `DEPLOY.md` is not. The claim
"the transport is not encrypted" was already false at protocol 4 and is false at protocol 5:
the frames are sealed. `DEPLOY.md:13-29` still says protocol 3, HMAC frames and "not
encrypted", and has to be rewritten.

**Fix:** rewrite `DEPLOY.md:13-29` around the **v5** transport (AES-256-GCM frames, no HMAC)
and `RADIX_P2P_ALLOWED_KEYS` (or point at `deploy/radix-node.service` and `RUNBOOKS.md` §9).
Docs owner. `DEPLOY.md` is a repository-root document, outside the scope of the docs sweep
that annotated this record.

---

## DD-2 — the installer does not print the recovery phrase; `DEPLOY.md` says it prints it once {#dd-2}

**Doc says** (`DEPLOY.md:55`): "The script installs to `/opt/radix`, prints the recovery phrase
**once**, and enables `radix-node.service` …"

**Reality:** `deploy/install-node.sh:78-90` deliberately does not print it (AUDIT-3 M-2 fix).
It prints the **file path** and the sentence "It is NOT in the journal, and no log contains
it." Rehearsed: no startup path prints the phrase; a search for a phrase fragment across all
captured stdout/stderr/`node.log` found nothing.

**Why it matters:** an operator who runs the installer, sees no phrase banner, and trusts
`DEPLOY.md` may conclude the phrase was lost or that they must reinstall. Conversely, an
operator who expects it in the journal may grep for it and find nothing (which is the desired
security property, but the doc sets the wrong expectation).

**Fix:** update `DEPLOY.md:55` and `:60-63` to say the phrase is a file the operator must read
on the machine and copy, never printed to stdout/journal. Docs owner.

---

## DD-3 — the installer's "…then remove it" instruction bricks the next start {#dd-3}

**Doc/script says** (`deploy/install-node.sh:87`): `recovery phrase: $DATA_DIR/wallet.mnemonic
(read it, move it somewhere safe, then remove it)`.

**Reality:** `node.py:400-434` refuses to start when `wallet.mnemonic` is missing while
`chain.json` exists. Rehearsed exact output (exit code 1):

```text
radix_testnet.node.StateError: <$DATA>\wallet.mnemonic is missing but a chain exists. The
chain's outputs belong to keys derived from that phrase; starting a new wallet would orphan
them. Restore the phrase or remove the chain deliberately.
```

The node also writes its wallet file on first start and needs it on every later start — the
file is not a one-time delivery, it is the node's key store. "Remove it" after reading is
exactly the action that produces the refusal.

**Fix:** `(read it, write it down, and keep the file — the node needs it to start; A3-M2 is
why it is not printed)`. `deploy/` owner.

---

## DD-4 — "12 words" is wrong; the phrase is 24 words {#dd-4}

**Doc says** (`DEPLOY.md:126`): "**You lose the wallet.** Write the 12 words on paper…".
`wallet.py:271` docstring says "the same twelve words rebuild the same four accounts".

**Reality:** the node's phrase file is 154 bytes of **24** BIP-39 English words. Rehearsed:
every fresh start, and `params.genesis_phrase()` itself, was 24 words. `mnemonic.py` supports
12/15/18/21/24; this node writes 24.

**Fix:** `DEPLOY.md:126` and `wallet.py:271` → 24 words (or "the words in the file" so a future
length change cannot make the doc wrong). Docs owner for `DEPLOY.md`; `radix_testnet/` owner
for the docstring.

---

## DD-5 — `wallet --restore` as printed in troubleshooting refuses when a chain exists {#dd-5}

**Doc says** (`DEPLOY.md:196`, and implicitly `:197`): for `could not be read as a wallet
phrase`, "restore your written phrase with `wallet --restore`".

**Reality** (`cli.py:340-402`, guard at `:364`): with a `chain.json` present,
`wallet --restore "<phrase>"` refuses. Rehearsed exact output (exit code 1):

```text
a chain exists here, so replacing the wallet would orphan its outputs; pass --force only if
that is what you mean
```

The working command is `wallet --restore "<phrase>" --force`; rehearsed it prints
`restored wallet 4c55eb13 to <path>` and the node then starts with the same chain and the
restored fingerprint. The `--force` guard is good (it protects against replacing a live
wallet); the doc is missing the flag and, more importantly, missing the verification step:
after any restore the operator must compare the fingerprint with the backup record, because
`--force` will happily install the **wrong** phrase onto an existing chain without a warning
(rehearsed: fingerprint changed `4c55eb13` → `d4ff6a94`, node started at height 104 with
balance 0 and no error). See `RUNBOOKS.md` §7.3.

**Fix:** rewrite the troubleshooting row with `--force` and the four restore checks.
Docs owner.

---

## DD-6 — "`--backend rust` is already the default in the unit" is false; the unit pins python {#dd-6}

**Doc says** (`DEPLOY.md:170-172`, "If you want the fast prover"): "…`sudo systemctl edit
radix-node.service` # `--backend rust` is already the default in the unit".

**Reality** (`deploy/radix-node.service:24-27`):

```ini
ExecStart=/opt/radix/.venv/bin/python -m radix_testnet.cli \
    --data-dir /var/lib/radix \
    --backend python \
    node --host 127.0.0.1 --port 8642
```

The unit explicitly runs the **slow Python reference** prover. The source default is `rust`
(`cli.py:420-428`, default at `:424`), which is what the sentence is confusing: the *CLI*
default is rust, the *unit* default is python. `DEPLOY.md` also says the perf claim (0.44 s
verification) is the reason to switch, which is true, but the operator must actually
remove/override `--backend python` in a drop-in.

**Fix:** either the unit should use the fast backend (and its `Documentation=`/comment should
say why), or `DEPLOY.md` must show the real override (a drop-in with a replacement
`ExecStart=` line, as the LAN option already does at `DEPLOY.md:96-101`). `deploy/` owner.

---

## DD-7 — `/api/status` reported `p2p.protocol: 2`; the wire was 3 {#dd-7}

**FIXED since this rehearsal.** `/api/status` now reports `p2p.PROTOCOL_VERSION`
(`node.py`, in the `p2p` block, with a comment explaining that the field used to be a stale
copy of the constant). This entry is kept as the record of the defect and its shape.

**Reality at rehearsal:** `radix_testnet/node.py:960` hard-coded `"protocol": 2` inside the
`p2p` block of `/api/status`, while `radix_testnet/p2p.py:165` was `PROTOCOL_VERSION = 3`.
(The transport is now **protocol 5**; the status field follows the constant.) Rehearsed every
status call:

```json
"p2p": {"protocol": 2, "identity": "...", "policy": "open-enrollment", "allowed_keys": 0, "identity_file": "node.key"}
```

**Why it mattered:** "check `/api/status` on both nodes" is the obvious operator verification
for the wire-change rule (R4a) and it could not detect a mismatch — both a v2 and a v3 node
reported 2 before the change, and a v3 node still reported 2 then. The version the operator
needs is `p2p.PROTOCOL_VERSION`, not `chain.PROTOCOL_VERSION` (which legitimately was 1 when
this finding was written; D13 later moved the block protocol version to 2 and retired 1).
Before the fix the only reliable mismatch signal was a refusal in the peer's log
(`p2p.refused`, exact text in `RUNBOOKS.md` §4a); now the status field is also reliable.

**Fix:** `"protocol": p2p.PROTOCOL_VERSION` in `node.py::status`, and consider also exposing
`chain.PROTOCOL_VERSION`/`MIN_PROTOCOL_VERSION` and `store.STATE_VERSION` (the upgrade
runbook needs all of them). `radix_testnet/` owner. No test currently asserts this field's
value, which is why it drifted.

---

## DD-8 — `--peer` says it syncs; nothing in production code syncs or discovers {#dd-8}

**Doc/help says** (`cli.py:449-456`): `--peer HOST:PORT`, "peer to sync from and push blocks
to (repeatable)". `DEPLOY.md:16-18` says nodes "sync whole chains with fork reconciliation,
discover peers two hops out".

**Reality:** `Node.sync_from` and `Node.discover_all` exist and are exercised by tests, but a
grep of `radix_testnet/` finds **no production caller** — they are not invoked by `node`,
`serve`, the desktop launcher, a timer or the CLI. `--peer` only feeds `Node.peers`, which is
used by `relay_tx` and `broadcast_block`. Rehearsed twice, including on the final tree: a
fresh node started with `--peer 127.0.0.1:18743` (peer at height 104) **stayed at height 0**
after 6–8 seconds, logged `node.start`/`p2p.identity`/`chain.ready` only, no `chain.adopted`,
and `/api/status` has no sync field. `--p2p-port` listeners accept messages, but adoption is
never started. The CLI now has more read commands (`blocks`, `mempool`, `history`, …); none of
them sync either.

**Why it matters:** this is the difference between "wipe and reindex from a peer" (impossible
today) and "restore from backup" (required). `RUNBOOKS.md` §6 documents the only real
procedure. If a peer-layer item (N-2/O-7) wires sync later, both the help text and the runbook
must change.

**Fix:** either call `sync_from`/`discover_all` on startup and from a timer (a real product
change, with tests), or change the `--peer` help to "push blocks and relay transactions to"
and remove the sync claims from `DEPLOY.md`. Split between `radix_testnet/` and docs owners.

---

## DD-9 — the "faucet" framing predates the burned genesis: a fresh node has zero coins and cannot bootstrap a block {#dd-9}

**Doc says** (`DEPLOY.md:8-11`, `:103-104`; `deploy/install-node.sh:96`): "anyone who can
reach the port can spend the faucet".

**Reality** (`docs/GENESIS.md:69-107`, `radix_testnet/params.py:148-159`): the genesis
allocation is **burned** — it pays hash-to-key keys for which no secret exists. The `gram`
launcher now creates a **new random wallet** on a fresh directory; the legacy path used the
repo-derived genesis wallet whose balance against the shipped genesis is **0**. Rehearsed first
start (legacy): `faucet.balance: 0`, `supply.genesis: 4000` (the burned note), wallet
fingerprint `4c55eb13` on every fresh directory. Coins can only be created as block rewards, and
`POST /api/mine` now accepts an `allow_empty` flag on testnet/devnet so a fresh node can mine
its first coinbase-only blocks (`gram miner`); the legacy default remains `Chain.mine(allow_empty=False)`,
so on an empty mempool
it refuses: observed `python -m radix_testnet.cli mine` → `refused: nothing to mine` (exit 1).
A fresh node therefore cannot produce its first block, and a fresh node's faucet is empty
until it receives a chain from a peer (which it cannot pull — DD-8) or a restored backup.

Also stale in the same direction: "anyone who reaches the port can spend the faucet" only
matters once the node **has** coins, and the default wallet phrase is derivable from the
repository, so it is not a secret at all. The HTTP API is still unauthenticated (AUDIT-3 H-4
fixes CSRF/rebinding, not authentication), so the warning about exposure still applies — for
the node's wallet, not for a pot of genesis coins.

**Why it matters:** an operator reads the deploy docs, expects a funded faucet, exposes the
port, and gets a node that can neither spend nor mine. `RUNBOOKS.md` §1a and §6b state the
real behaviour.

**Fix:** update `DEPLOY.md:8-11`/`:103-104` and `install-node.sh:96` to say the faucet starts
empty, coins come only from mining, and a fresh node cannot mine until a funded chain or a
peer-supplied block exists; state clearly that the default wallet phrase is repo-derivable.
Docs + `deploy/` owners.

---

## DD-10 — `GENESIS.md`'s phrase derivation is the wrong formula (128 *bits* used as 128 *bytes*) {#dd-10}

**Doc says** (`docs/GENESIS.md:12-13`): `genesis_phrase() mnemonic( sha3_256("radix/genesis/
phrase/" || version || 0x00 || seed)[:16] )` — 16 bytes = 128 bits = a 12-word phrase.

**Reality** (`radix_testnet/params.py:92-95`):

```python
entropy = hashlib.sha3_256(b"radix/genesis/phrase/" + ... + genesis_seed()).digest()[
    : M.entropy_for_word_count(12)
]
return M.to_mnemonic(entropy)
```

`entropy_for_word_count(12)` returns **128 (bits)**, and the value is used as a **byte slice**
on a 32-byte digest, so the slice is the whole digest: 32 bytes → a **24-word** phrase.
Rehearsed: `params.genesis_phrase()` is 24 words and `to_entropy()` returns 32 bytes, and the
first-start wallet file is byte-identical to it.

**Why it matters:** the genesis *commitment* and allocation do not depend on the phrase (the
allocation pays burned hash-to-key outputs from the seed, not the wallet), so no consensus
value is wrong. But the documented derivation does not reproduce the phrase an operator will
find on disk, and a reader who reimplements it to "recover the genesis wallet" gets a
different wallet. The helper's unit (bits vs bytes) is a trap in the code itself.

**Fix:** docs owner: correct `GENESIS.md:12-13` to state that the **full 32-byte** digest is
used (24 words), or change the code to slice `entropy_for_word_count(12) // 8` bytes and state
12 words deliberately. The second is a `radix_testnet/` change and would change the phrase and
therefore every fresh node's wallet, so it is a real decision, not a typo fix.

---

## DD-11 — the upgrade section omits the wire-change rule {#dd-11}

**Doc says** (`DEPLOY.md:154-164`, "Upgrading"): "Because the wallet is a phrase and the chain
is a file, an upgrade is only a code swap. A parameter change would not be — it would be a new
derivation version…". It mentions only the derivation `v1` tag in `mnemonic.wallet_seed`.

**Reality:** an upgrade is only a code swap if four compatibility surfaces do not move:
p2p `PROTOCOL_VERSION` (**5** today; 3 when this finding was written), block
`PROTOCOL_VERSION`/`MIN_PROTOCOL_VERSION` (2/2 today; 1/1 then, `chain.py`), on-disk
`STATE_VERSION` (10 today; 3 then, `store.py`), and genesis
(`GENESIS_VERSION`/`RADIX_GENESIS_SEED`). A p2p or block protocol bump **requires every node
to upgrade together** and cannot be rolled back by mixing versions (there is no downgrade
path; rehearsed refusals in `RUNBOOKS.md` §4a). `DEPLOY.md` never states this.

**Fix:** add the version table and the "both nodes together" rule to `DEPLOY.md`'s upgrade
section (or link `RUNBOOKS.md` §4). Docs owner.

---

## DD-12 — upgrade instructions offer no way to record what you upgraded from/to {#dd-12}

**Doc says** (`DEPLOY.md:156-159`): `git pull` then `sudo ./deploy/install-node.sh`.

**Reality/why it matters:** there is no recorded version to roll back to except the git log on
the machine (and `git fetch` is not done here). `--version` reports `0.1.0` for everything in
this checkout, and there is no release tag scheme yet (O-10 open). A rollback runbook needs
"the commit/tag you were on before". Rehearsed: `python -m radix_testnet.cli --version` is
`radix-testnet 0.1.0`, and `/api/status` `version` is the same string, which cannot
distinguish two builds that share a version.

**Fix:** `DEPLOY.md` should tell the operator to record `git log -1 --oneline` (and the
`--version`) before pulling; O-10 should make `--version` identify a build. Docs + release
owner.

---

## DD-13 — the desktop launcher prints "no peers" while starting a peer listener {#dd-13}

**Doc/UI says** (`radix_testnet/app.py:131`): `Ctrl+C to stop. No value, no security claim, no
peers.`

**Reality:** `app.py:98-110` starts the p2p listener when `config.json` has a `p2p_port`
(default 8643), and `node.py::serve` for the CLI prints `peer listener on …`. The "no peers"
line is a leftover from before NN-1/S-09. Cosmetic, but it is the line an operator reads at
startup and it contradicts `/api/status.p2p`.

**Fix:** replace with "peer listener on …" or remove the "no peers" claim. `radix_testnet/`
owner.

---

## DD-14 — there is no graceful shutdown; SIGTERM/`Stop-Process` is abrupt and can log a traceback {#dd-14}

**Reality:** `serve()` catches `KeyboardInterrupt` (prints `stopped`) and `app.py` catches
`KeyboardInterrupt` (prints `stopping`); no code handles `SIGTERM`. Under systemd the default
stop sends SIGTERM, which terminates Python without running either handler. This is
state-safe — every block/transaction is persisted (`store.atomic_write`) before its API call
returns; rehearsed: kill then restart gave identical height/tip/balance/fingerprint/node key —
but in-flight HTTP requests are dropped, and an ordinary client disconnecting a keep-alive
socket printed a `ConnectionResetError` traceback from `socketserver` to stderr (observed once
in the rehearsal, unrelated to the kill itself). Under systemd that traceback lands in
`journalctl`, where it looks like a crash.

**Fix:** docs: state in `DEPLOY.md`/`RUNBOOKS.md` that stop is abrupt and why it is safe (done
in `RUNBOOKS.md` §2a). Code (optional): handle `ConnectionResetError` in the HTTP handler
`handle()` and install a SIGTERM handler for symmetry. `radix_testnet/` owner.

---

## DD-15 — installer readiness race: `sleep 3` before the phrase path check {#dd-15}

**Reality:** `deploy/install-node.sh:70-90` does `systemctl restart`, `sleep 3`, `systemctl
is-active --quiet`, then prints the phrase path only `if [[ -f "$DATA_DIR/wallet.mnemonic" ]]`.
`Type=simple` makes the unit "active" as soon as the process is exec'd, so `is-active` can
succeed before the HTTP listener exists; and the phrase path line is conditional. Observed on
this machine: `node.start` → wallet file at about +2 s, `chain.ready`/status-serving at about
+3.4–4 s. The 3 s sleep is therefore tight on a slow machine. The failure mode is benign
(the service works, the operator just sees no phrase path), but the check is not a readiness
check.

**Fix:** loop on `curl /api/status` (or `journalctl` for `chain.ready`) with a timeout, then
print the phrase path unconditionally from the known file location. `deploy/` owner.

---

## DD-16 — `config.json` is launcher-only, but the docs read as if it configures the node {#dd-16}

**Reality:** only `radix_testnet/app.py` reads `config.json` (`app.py:85-88` for host/port and
`config.get("auto_mine")`/`p2p_port`). `python -m radix_testnet.cli … node` uses only its
flags (`cli.py:437-460`) and never reads `config.json`; `--host`, `--port`, `--p2p-port`,
`--peer` defaults are not overridden by it. The rehearsal started the CLI node with explicit
flags throughout (that is the only path that works), and the code reading above is what shows
`config.json` is not consulted. The shipped systemd unit passes flags explicitly anyway.

**Fix:** `TESTNET.md:106-125` and `DEPLOY.md` should say `config.json` configures the desktop
launcher, not the CLI/systemd node. Docs owner.

---

## DD-17 — `DEPLOY.md`'s LAN option says both "bind 0.0.0.0" and "anyone can spend the faucet"; A-2 now makes the send route unreachable on that bind {#dd-17}

**Doc says** (`DEPLOY.md:95-104`, "Option C — same LAN, for testing only"): edit the unit to
`node --host 0.0.0.0 --port 8642`, then "`http://<laptop-LAN-IP>:8642` works from the same
Wi-Fi. **Anyone on that Wi-Fi can spend the faucet.** Turn it back off when you are done."

**Reality (final tree, PLAN A-2, new since that doc was written):**
`radix_testnet/node.py:77-81` and `:207-235` implement a policy that `/api/send` is served
**only** by a listener bound to a loopback address; `do_POST` refuses before reading a body
(`node.py:1310-1323`). Rehearsed with `--host 0.0.0.0`:

- startup stdout: `WARNING: /api/send is DISABLED on this listener (/api/send is disabled
  because this node is bound to '0.0.0.0', which is not a loopback address. …)`.
- `/api/status`: `"rpc": {"bind": "0.0.0.0", "send": {"enabled": false, "refusal": "…"}}`.
- `POST /api/send` → **HTTP 403** with
  `{"error": "/api/send is disabled because this node is bound to '0.0.0.0', which is not a
  loopback address. … Run the node on 127.0.0.1 and use the local GUI or CLI, or reach it
  through an SSH or VPN tunnel."}`
- Loopback control: `127.0.0.1` → `rpc.send.enabled: true`, CLI `status` prints `send enabled`.

**Why it matters:** Option C is now internally wrong in both directions. It claims LAN clients
can spend, and they cannot (they can read the GUI and status, then every send is 403); and its
security warning ("anyone on that Wi-Fi can spend the faucet") no longer describes the risk
correctly, because the send route is off. Options A and B have the same shape: the node only
serves `/api/send` if its socket is loopback, so a client reaching the laptop's Tailscale
address (`100.x`) or WireGuard address (`10.8.0.1`) directly is either unreachable (node bound
to 127.0.0.1) or read-only (node bound to the tunnel address). The only arrangement that both
exposes the node and allows remote spending in this revision is a tunnel that terminates on
the laptop's loopback, e.g. `ssh -L 8642:127.0.0.1:8642 laptop` and then use
`http://127.0.0.1:8642` on the client (or the equivalent forwarding through Tailscale/WireGuard).
The safe replacement for Option C is: keep `--host 127.0.0.1`, and forward a local port over
SSH/WireGuard.

**Fix:** rewrite `DEPLOY.md` Option C to the tunnel form, delete the "anyone on the Wi-Fi can
spend" sentence (or attach it to the correct pre-A-2 context), and document `rpc.send` in the
status section. Docs owner.

---

## Claims checked and found correct (no drift)

So the list above is read as "everything else is fine", these were explicitly checked:

| Claim | Where | Rehearsal result |
|---|---|---|
| The phrase is never in the journal/stdout/`node.log` | `install-node.sh:80-85`, `AUDIT-REMEDIATION` A3-M2 | Confirmed: phrase prefix absent from every captured log; NEW WALLET text prints path only. |
| The node refuses to start when the phrase is missing while a chain exists | `DEPLOY.md:131-132`, `node.py:423-434` | Confirmed, exact message in `RUNBOOKS.md` §7.2. |
| A corrupt chain is refused, not silently replaced | `node.py:296-321` | Confirmed: `chain.json could not be read (…)`, exit 1, old file untouched. |
| A newer-schema database is refused by an older build | `store.py:133-138` | Confirmed with `"version": 4` (simulation), `RUNBOOKS.md` §5b. |
| A malformed allowlist refuses to start rather than running open | `deploy/radix-node.service:13-21`, `p2p.py:398-405` | Confirmed: `ValueError: node key 'not-a-hex-key' is not hex`, exit 1. |
| No downgrade path from the p2p protocol; both nodes must upgrade together | `p2p.py` | Confirmed from the receiver side at rehearsal (protocol 3): v2 hello and classical-only kex both refused with the documented reasons. At protocol 5 the handshake refuses v1-v4 by number. |
| `--data-dir` is a top-level option and must precede the subcommand | `deploy/radix-node.service:23` | Confirmed by CLI usage (`--data-dir` before `node`). |
| `RADIX_P2P_SECRET` is retired and ignored loudly | `p2p.py:176-179`, `node.py:344-352` | Confirmed: warning event, node otherwise normal. |
| A-2: `/api/send` is served only on a loopback bind | `node.py:77-81`, `:207-235`, `:1310-1323` | Confirmed: 403 + `rpc.send.enabled: false` on `0.0.0.0`, enabled on `127.0.0.1` (DD-17 is that `DEPLOY.md` disagrees). |
| Loopback bind + no authentication; do not expose the port | `DEPLOY.md:5-11` | Confirmed by code and by starting with `--host 127.0.0.1`; the port has no auth. |

Not verified because it was not executable here: everything involving systemd on Ubuntu,
`tar` backup/restore, and any second machine (see the rehearsal record at the end of
`RUNBOOKS.md`).

---

## How these were found

1. Read `DEPLOY.md`, `deploy/radix-node.service`, `deploy/install-node.sh`,
   `docs/AUDIT-REMEDIATION.md`, then `radix_testnet/` `cli.py`, `node.py`, `store.py`,
   `params.py`, `p2p.py`, `chain.py`, `wallet.py`, `app.py` to find what the shipped code
   actually does.
2. Ran the node for real from throwaway directories: first start, CLI status, `mine`,
   abrupt stop, restart, corrupt chain, newer-schema chain, missing/corrupt/restored
   wallet phrase, wiped directory, phrase-only restore, wrong-phrase restore, full and
   partial backup restore, two processes on one data directory, a code swap between two copies
   of the tree, a v3 handshake (the tree was protocol 3 at rehearsal; a v5 node now refuses
   v3 and v4 by number), a v2 hello, a classical-only kex, allowlist set and unset,
   malformed allowlist, legacy secret env, a peer-configured node left running to see whether
   it syncs, and both the loopback and the `0.0.0.0` bind for A-2. **Two passes:** one against
   the tree at ~03:29–03:38 UTC, then a full re-run of the core procedures after another agent
   edited `radix_testnet/` at 03:36–03:41 UTC; the second pass is what the quoted output above
   comes from. Exact commands and observed output are in `RUNBOOKS.md`.
3. Grepped the docs for the claims and the code for their implementation; the row above
   records the ones that disagree or agree.

Fix ownership: `DEPLOY.md`, `TESTNET.md`, `docs/GENESIS.md` are documentation. `deploy/` is
the unit/installer. `radix_testnet/` is the node. This file deliberately contains no fixes.
