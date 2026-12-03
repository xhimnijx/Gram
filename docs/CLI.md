# CLI reference and RPC-to-command mapping

`python -m radix_testnet.cli` is the command-line face of the same node the browser GUI
talks to. This document is the **complete map of the node's HTTP endpoints to CLI commands**
(PLAN A-5): every route either has a command that performs the same action, or is listed as
deliberately GUI-only with the reason.

The mapping is not documentation-by-hope. `radix_testnet/node.py` carries an `RPC_ENDPOINTS`
table, and `tests/test_testnet_cli.py` fails if the table and the handler's dispatch
disagree, if a table entry names a command the parser does not have, or if a route in the
table is missing from this file. A new endpoint without a command and a reason breaks the
build.

That table describes the **unversioned** surface, `/api/...`: the loopback protocol the GUI
and the CLI use. PLAN A-1 added a second, **versioned and authenticated** surface,
`/rpc/v1/...`, for remote clients; its contract is [`docs/RPC.md`](RPC.md). The CLI speaks
both: with `--token-file` (or `RADIX_RPC_TOKEN`) every command below switches to `/rpc/v1`
and sends the token, and without it the CLI is the loopback client it always was. Everything
else about the commands — arguments, output, exit codes — is the same.

Everything is a **valueless testnet** (`GRAM TESTNET -- NO VALUE, NO SECURITY CLAIM`) and every
command prints that banner. The default node URL is `http://127.0.0.1:8642`.

## Global options

| Option | Meaning |
|---|---|
| `--url URL` | node to talk to (default `http://127.0.0.1:8642`) |
| `--data-dir PATH` | where the chain and wallet live; used by `node` and `wallet` only |
| `--backend {python,rust}` | prover implementation (default `rust`; `python` is the slow reference oracle) |
| `--token-file PATH` | bearer token file from `/rpc/v1` (PLAN A-1); switches the CLI to the versioned contract. `RADIX_RPC_TOKEN` in the environment works too; the flag wins if both are set. A token is **never** accepted as part of `--url` |
| `--wallet-passphrase-keychain` | read the wallet passphrase from the OS keystore (Windows DPAPI) instead of a file or an environment variable (PLAN W-4). Store one with `wallet --keychain-store`; asking for it when none is stored is a refusal, never a fallback to the environment |
| `--json` | print the raw JSON reply instead of a formatted table, for scripts |
| `--version` | print the version and exit |

Global options go **before** the subcommand: `gram-testnet --json blocks`, not
`gram-testnet blocks --json`.

## Endpoint-to-CLI mapping

| RPC endpoint | Method | CLI command | What it does |
|---|---|---|---|
| `/` | GET | `gui` | opens the browser GUI |
| `/index.html` | GET | `gui` | the same page under its file name |
| `/api/status` | GET | `status` (also `address`) | chain, wallet, node status |
| `/api/blocks` | GET | `blocks` | blocks from the tip down |
| `/api/mempool` | GET | `mempool` | transactions waiting for a block |
| `/api/accounts` | GET | `accounts` | accounts, balances and addresses |
| `/api/history` | GET | `history` | confirmed and pending transactions |
| `/api/addressbook` | GET, POST | `addressbook` | list contacts, or save one |
| `/api/settings` | GET, POST | `settings` | show settings, or change them |
| `/metrics` | GET | *(none — monitoring)* | Prometheus text exposition (tip lag, peers, mempool, disk); scraped by `deploy/prometheus.yml`, no CLI consumer — see `docs/O-4-MONITORING.md` |
| `/api/metrics` | GET | *(none — monitoring)* | the `/api` mirror of the versioned metrics route; still requires the RPC bearer token |
| `/explorer` | GET | *(none — GUI only)* | the single-page block explorer |
| `/api/explorer/blocks` | GET | *(none — GUI only)* | block list for the explorer, newest first |
| `/api/explorer/block` | GET | *(none — GUI only)* | one block and its transaction envelope summaries |
| `/api/explorer/tx` | GET | *(none — GUI only)* | one confirmed transaction by id |
| `/api/explorer/search` | GET | *(none — GUI only)* | block height, block hash or transaction id lookup |
| `/api/explorer/address` | GET | *(none — GUI only)* | address format check, and why a chain-side balance is not computable |
| `/api/qr.png` | GET | *(none — GUI/Android only)* | QR image for the Receive page and the phone app |
| `/api/qr` | GET | *(none — GUI only)* | QR SVG drawn into the Receive page |
| `/static/units.js` | GET | *(none — GUI asset)* | the shared amount formatter both browser pages load; the rendering rule is [`UNITS.md`](UNITS.md) |
| `/api/send` | POST | `send` | build and sign a spend from the node's wallet |
| `/api/replace` | POST | `replace` | replace a pending transaction with a higher-fee one, or cancel it back to the wallet (W-8) |
| `/api/mine` | POST | `mine` | mine the mempool into a block |
| `/api/tx` | POST | `tx` | submit an already-built wire transaction |
| `/api/faucet` | GET, POST | `faucet` | testnet-only faucet: show its policy and budget, or request one fixed payout (PLAN A-6; enabled by `faucet.json`) |

### Endpoints with no CLI equivalent, and why

- `` `/api/qr.png` `` and `` `/api/qr` `` return an **image** for a browser or a phone to draw.
  A terminal cannot render a QR code, and adding a command that writes PNG bytes to stdout
  would be the only way to look at it. `address` already prints the exact text the QR code
  encodes, which is the actionable part (copy it into a wallet). The endpoints stay
  GUI-only.

`gui` covers `` `/` `` and `` `/index.html` `` by opening them in the default browser rather
than duplicating the page in the terminal, which is the closest equivalent a CLI can have.

The block explorer's six routes (PLAN A-3) are GUI-only for the same kind of reason: they feed
a browser page, and the CLI already reads the same chain through `status`, `blocks` and
`history`. They are also **metadata-only by policy** — no amounts, no recipient linkage, no
ring contents — so an explorer command would be a second query API with no new data and a
reason to widen that policy later. `` `/explorer` `` is the page; `docs/EXPLORER.md` is the
policy behind it, including its address rule (`/api/explorer/address` reports that a
chain-side balance is not computable, and shows the local wallet's view only on a loopback
listener).

## The `/api/send` deployment rule (PLAN A-2)

`/api/send` builds a real tagged ring signature and submits a spend **from the node's own
wallet**. The API has no authentication, so the operating system's loopback boundary is the
only access control it has. The rule is therefore:

> The route is served **only when the HTTP listener is actually bound to a loopback
> address** (`127.0.0.0/8`, `::1`, or the name `localhost`). Any other bind — `0.0.0.0`,
> `::`, a LAN address, a public address — refuses the route.

That is enforced in code, three ways:

1. **Request time.** `Handler.do_POST` refuses `/api/send` with HTTP 403 before it reads the
   request body, on a non-loopback listener. It is a property of the deployment, not of the
   caller: a request from `127.0.0.1` to a node bound to `0.0.0.0` is refused too, because
   the port is reachable from the network regardless of where this one connection came
   from.
2. **Status.** `GET /api/status` carries `rpc.send.enabled` and `rpc.send.refusal`, so a
   client can see it cannot sign before trying. `status` prints
   `send          DISABLED (node is not bound to loopback)`.
3. **Startup.** A network bind logs `rpc.send_disabled` (visible in the JSON log and in
   `node.log`) and `node` prints a warning line.

There is deliberately **no opt-in flag**. An unauthenticated route that signs from the
node's wallet is not made safe by a flag: the flag becomes the thing an operator copies from
a blog post, and a mistake is theft. The safe way to send to a remote node is to keep it
loopback-bound and reach it through the machine that owns the wallet:

```bash
# On the node's machine, the default bind is already loopback:
python -m radix_testnet.cli node

# From a laptop, tunnel the loopback port over SSH, then use the local CLI:
ssh -L 8642:127.0.0.1:8642 me@node-host
python -m radix_testnet.cli send --to rtxm1... --amount 100 --fee 10
```

**Caveat, stated rather than hidden:** if a reverse proxy on the node's own machine forwards
to `127.0.0.1:8642`, the listener *is* loopback and this rule cannot see the proxy. The node
does not ship one and does not support one; do not put `/api/send` behind a proxy, and read
PLAN A-1 (authenticated, versioned RPC) before exposing anything. The rule closes the
misconfigured-bind hole, not the deliberate-proxy hole.

What a non-loopback deployment can still do: the read routes, and the other unauthenticated
write routes (`mine`, `addressbook`, `settings`). Those are not fund-moving, and A-2 is
scoped to the spend route; they are listed here so nobody mistakes the rule for full
authentication.

**A-1 updated the remedy, not the rule.** The legacy `/api/send` route is still served only
by a loopback listener, for the reason above. What A-1 added is an *authenticated* spend
route, `POST /rpc/v1/send`, which a remote client may use with a bearer token: the credential
is what the legacy route lacked. A node with no token configured answers that route with
`503` and serves no data at all, so "no token" still means "no remote spend". The next
section is how the CLI uses it.

**W-8 added a second signing route, under the same rule.** `POST /api/replace` replaces or
cancels a pending transaction, and it also makes the node sign with its wallet. It is therefore
served only on a loopback listener, reported as `rpc.replace.enabled` in `/api/status`, and
refused with 403 on a network bind exactly like `/api/send` (there is no opt-in flag). A remote
client uses the authenticated `POST /rpc/v1/replace` with its token instead.

## Authenticated remote access (PLAN A-1)

`/api/...` has no authentication. The versioned surface `GET/POST /rpc/v1/...` does: a
bearer token, TLS, per-token and per-IP rate limits, and `limit`/`cursor` pagination. The
full contract — token configuration, `rpc.json`, TLS termination or a TLS proxy, the
rate-limit budget, the pagination rules and the honest limits of a shared token — is
[`docs/RPC.md`](RPC.md).

The CLI is a client for both surfaces. With a token it switches to the versioned contract:

```bash
# The token file is 0600 and holds one token per line; it is the wallet's spending credential.
python -m radix_testnet.cli --token-file /var/lib/radix/rpc-token \
    --url https://rpc.example.org status

# The environment variable is the convenience form (read once at startup on the node side).
RADIX_RPC_TOKEN="$(cat /var/lib/radix/rpc-token)" \
    python -m radix_testnet.cli --url https://rpc.example.org status

# A remote spend: the token authorises it, so this works against a network-bound node.
python -m radix_testnet.cli --token-file rpc-token --url https://rpc.example.org \
    send --to rtxm1... --amount 100 --fee 10
```

Two rules the CLI enforces for you, both from the contract:

- **The token never travels in a URL.** It goes in the `Authorization: Bearer` header only;
  a `token=` query parameter is refused by the node with `400 token_in_url` because URLs end
  up in logs, caches and shell history.
- **A token is not sent over cleartext HTTP to a non-loopback host.** The CLI refuses with a
  message naming `https://` before it opens a connection. Loopback `http://` is allowed,
  because that is the local GUI's own transport and never leaves the machine.

Pagination: against `/rpc/v1`, `blocks`, `history` and `mempool` take `--limit` (page size,
maximum 200) and `--cursor` (the `page.next_cursor` value from the previous reply, used
verbatim). Against the legacy `/api` surface the same commands keep their old behaviour
(`--limit` truncates the full list, and `--cursor` is refused because that surface is not
paginated). This difference is stated here rather than hidden: a page size is not the same
thing as a display limit.

A refused authenticated request exits non-zero with the node's own reason (`refused: ...`),
including `refused: the per-token rate limit is exhausted; retry after N s` for a throttled
client.

## Keys

The node holds the only copy of the wallet. The CLI does not print secrets and does not sign
locally (offline signing is PLAN W-10). Since W-4 it can ask a separate signing process for a
signature (`sign`), and it can keep the passphrase in the Windows OS keystore
(`--wallet-passphrase-keychain`); in both cases the CLI process itself never holds the spend key.

| Command | What it does |
|---|---|
| `wallet` | prints the wallet **fingerprint**, the phrase-file path and the account count. The recovery phrase is never printed to stdout, because in the shipped systemd unit stdout is the journal — use `wallet --show` to be told that again explicitly. |
| `wallet --restore "word1 ... word12"` | installs a recovery phrase; refuses to overwrite an existing wallet or a chain's wallet without `--force`, writes the file atomically and does not echo the phrase. |
| `wallet --plan AMOUNT [--fee N] [--json]` | dry-runs **coin selection** (PLAN W-1) against the local chain and wallet: which notes a spend of `AMOUNT + fee` would use, their accounts and chain order, the change, the spendable balance and the input limit. Signs nothing and needs no node. It refuses, naming the limit and the balance, when the amount needs more than one transaction's inputs; `docs/COIN-SELECTION.md` has the policy and the consolidation workflow. |
| `wallet --keychain-store [--wallet-passphrase-file P]` | PLAN W-4 tier 1: verify the passphrase opens `wallet.keystore` and then store a **DPAPI-protected** copy beside it (`wallet-passphrase.dpapi`, 0600, ~360 B). A passphrase that does not open the wallet is refused and nothing is written. Windows DPAPI only in this build; `docs/W-4-OS-KEYSTORE-AND-SIGNER.md` §2 has the threat model (it is a per-user protection, not hardware custody). |
| `wallet --keychain-status` / `--keychain-remove` | report the OS-keystore backend and whether a passphrase copy is stored, or delete the copy. The wallet keystore is never touched by either. |
| `address` | the node faucet's short and full addresses, from `/api/status`. |
| `accounts --full` | each account's full `rtxm1...` meta-address; without `--full` it prints short forms. |

## Transaction building and signing

The node builds and signs spends; the CLI is the client. Signing a Candidate-B tagged ring
signature takes ~1–2 minutes in Python and ~0.5 s with the Rust backend, so `send` says so
before it starts. Since PLAN W-1 a spend may combine notes: the wallet selects one exact note, else
the smallest single covering note, else the two-note combination with the least change (oldest
first, deterministic), and signs one proof per input. One transaction carries at most two inputs at
this revision's proof budget; `wallet --plan` shows the selection and
[`docs/COIN-SELECTION.md`](COIN-SELECTION.md) states the policy and the consolidation workflow.

| Command | What it does |
|---|---|
| `send --to ADDRESS --amount N [--fee N]` | asks the node to build and sign a spend and put it in the mempool (`POST /api/send`). On success: `submitted <id> to the mempool`; then `mine`. |
| `replace --id TXID (--cancel --fee N \| --to ADDRESS --amount N --fee N \| --tx FILE)` | replaces one pending transaction with a higher-fee one that spends the same tags (`POST /api/replace`). The old payload is evicted and only one of the two can be mined. `--cancel` pays the note back to this wallet (less the higher fee); `--to/--amount` corrects a payment; `--tx FILE` submits a replacement built and signed elsewhere (the node verifies, does not sign). `--id` accepts the full id or the 16-character id `mempool`/`history` print. A mined transaction is refused as too late; a lower/equal fee, a different tag set or a different declared input value is refused. See `docs/FEES-AND-REPLACEMENT.md`. |
| `tx --file PATH` | submits an **already-built** wire transaction (`POST /api/tx`). The file is the JSON object that `chain.spend_to_wire` produces; the node verifies it against the chain and does not sign. `--file -` reads standard input. |
| `mine [--watch] [--interval S]` | mines the mempool into a block (`POST /api/mine`); `--watch` keeps mining until interrupted. |

```text
$ python -m radix_testnet.cli send --to rtxm1... --amount 100 --fee 10
signing a real tagged ring signature over 1024 members; this takes 1-2 minutes
submitted 1f3c... to the mempool
mine it with: mine

$ python -m radix_testnet.cli replace --id 1f3c0b2a4d5e6f70 --cancel --fee 25
signing a real tagged ring signature over 1024 members; this takes 1-2 minutes
submitted cancellation 9a2e... (fee 25), replacing 1f3c...
mine it with: mine
```

There is **no fee market** in this chain, so a higher fee does not make a transaction confirm
sooner: every pending transaction is included in the next block this node mines, ordered by
transaction id (PLAN L-2). `fees` prints that policy; the only reasons to pay more are the
replacement rule (`--fee` must be strictly above the original's), the full-mempool eviction
rate, and paying the miner. A transaction is actually un-stuck by mining a block — or, in the
stale-anchor case, by sending it again (`send`/`tx`); it cannot be replaced because it is no
longer pending. [`docs/FEES-AND-REPLACEMENT.md`](FEES-AND-REPLACEMENT.md) is the full account.

## Signing in a separate process (PLAN W-4)

A SMILE ring signature needs the spend secret **in memory while the proof is generated**, so
"signing outside the node process" means a process that holds the secret and another that does
not. `signer` is the first and `sign` is the second. `docs/W-4-OS-KEYSTORE-AND-SIGNER.md` has the
protocol, the measured cost and the honest limits; the two points to know here are that the
**service is trusted** (it holds the key and has no amount/recipient policy in this revision) and
that it is **loopback-only** with a per-run 0600 token.

| Command | What it does |
|---|---|
| `signer [--port N] [--descriptor PATH]` | unlocks the wallet **once** and serves signing requests. Prints `signer listening on 127.0.0.1:PORT (pid N)` and publishes `<data-dir>/signer.json` (endpoint + session token, 0600). Reloads the persisted chain per request, so it refuses to sign against a stale anchor. Ctrl+C stops it and removes the descriptor. With `--wallet-passphrase-keychain` its environment needs no passphrase (W-4 tier 1). |
| `sign --to ADDRESS --amount N [--fee N] [--signer DESCRIPTOR] [--out PATH]` | asks the signing service for a signed spend (`/api/tx` receives the public payload). This process never unlocks the wallet. Prints `signed by the signing service ...; this process holds no spend key`, then `submitted <id>`. `--out` writes the wire transaction instead of submitting it (submit later with `tx --file`). |
| `node --signer [DESCRIPTOR]` | the node's `/api/send`/`/rpc/v1/send` delegate the proof to the service. The node refuses to start if the service's wallet fingerprint differs from the node's. **The node still unlocks its wallet to scan and report** (a watch-only node mode needs a `node.py` change); use the separated `sign` deployment if the secret must not be in the node process. |

```text
$ python -m radix_testnet.cli --data-dir DATA --wallet-passphrase-keychain signer
signer       listening on 127.0.0.1:50176 (pid 10380)
wallet       fingerprint 4c55eb13 at height 104
descriptor   DATA\signer.json (0600; it holds the session token)

$ python -m radix_testnet.cli --data-dir DATA sign --to rtxm1... --amount 100 --fee 10
signed by the signing service at 127.0.0.1:50176 (pid 10380, wallet 4c55eb13, 1858 ms); this process holds no spend key
submitted 1f3c... to the mempool
mine it with: mine
```

## Faucet

The testnet faucet (`PLAN A-6`) is the one route the CLI always speaks on the **unversioned**
surface: it is deliberately unauthenticated — a developer asking a public faucet for testnet coins
cannot be handed the node's bearer token, because that token can spend the node's whole wallet.
`--token-file` therefore has no effect on this command; see [`FAUCET.md`](FAUCET.md) for the
policy, the budget and the honest limits (a caller with many IPs can spend the whole window
budget).

| Command | Endpoint | Notes |
|---|---|---|
| `faucet` | `/api/faucet` (GET) | prints whether the faucet is enabled, the network (testnet/devnet only), the fixed payout, the remaining window budget, the per-IP limit, and the source wallet's balance with the time it was measured. A node without `faucet.json` answers 404, and the CLI says so. |
| `faucet --to ADDRESS` | `/api/faucet` (POST) | requests the fixed payout to a full `rtxm1...` meta-address (`accounts --full` prints those; the short id is refused). Prints the amount, fee, txid and whether the payout is already confirmed in a block. `--json` prints the raw receipt. |

```text
$ python -m radix_testnet.cli faucet --to rtxm1...
paid 1000 atoms (fee 1) to rtxm1...
txid        3f0c...
confirmed   block 12 (1 confirmation(s))
TESTNET ONLY - no value, and the amount is public on chain
```

The request is a real signed transaction from the faucet's funded source wallet and costs a real
proof, so it can take seconds (Rust prover) to minutes (Python oracle). A refusal exits non-zero
with the node's reason: `refused: the per-IP faucet limit ... retry after N s`, or
`refused: the faucet's budget ... is spent`, or `refused: the faucet cannot pay right now: ...`.

## Queries

| Command | Endpoint | Notes |
|---|---|---|
| `status` | `/api/status` | height, tip, mempool, UTXOs, ring pool, faucet balance, backend, parameters, and the A-2 send policy. Against `/rpc/v1` it also prints the contract version and whether the deployment has a token |
| `blocks [--limit N] [--cursor C]` | `/api/blocks` | newest first; default 20, `--limit 0` for all. Against `/rpc/v1` `--limit` is the page size (max 200) and `--cursor` continues from `page.next_cursor` |
| `mempool [--limit N] [--cursor C]` | `/api/mempool` | id, fee, value and output count of each pending transaction, plus whether it is still `replaceable` (W-8); paged only against `/rpc/v1` |
| `accounts [--full]` | `/api/accounts` | index, name, balance, note count, spent/funded/empty, address |
| `history [--limit N] [--cursor C]` | `/api/history` | confirmed from blocks and pending from the mempool; the node caps the legacy reply at 50, `/rpc/v1` pages it (default 50, max 200). W-8 adds each entry's full `txid`, `confirmations`, saved `label`, and `replaceable` (pending only); a label prints as `[name]` beside the row |
| `fees` | `/api/status` | what this chain actually does about fees: a flat minimum, no market, no priority. Prints the admitted/evicted policy and the replacement rule (`docs/FEES-AND-REPLACEMENT.md`) |
| `label [TXID [TEXT] \| --clear TXID]` | `/api/settings` | names a transaction (stored in `settings.json` under `tx_labels`, keyed by the full id), lists labels, or clears one. The 16-character id `history` prints is resolved against the node's mempool/history; an ambiguous prefix is refused |
| `addressbook [NAME ADDRESS]` | `/api/addressbook` | with no arguments lists; with both saves that contact |
| `settings [--set KEY=VALUE ...]` | `/api/settings` | with no flags shows; `--set` merges values (`true`, numbers and JSON objects are parsed as JSON, everything else is a string) |

All query commands accept the global `--json` flag, which prints the raw reply (the same
shape the GUI consumes) for scripts and tests:

```bash
python -m radix_testnet.cli --json status
python -m radix_testnet.cli --json accounts
```

## Errors and exit status

A refused or unreachable node exits non-zero with a one-line reason on stderr:

- `no node at http://127.0.0.1:8642 -- start one with: node` — nothing is listening.
- `refused: <reason>` — the node returned an HTTP error; the reason is the node's own
  message. The A-2 case is: `refused: /api/send is disabled because this node is bound to
  '0.0.0.0', which is not a loopback address. ...`
- `refused: the bearer token in the Authorization header is not one of this node's tokens`
  (A-1) — the token file is stale, or `rpc.json` on the node names a different file.
- `refused: this node has no bearer token configured ...` (A-1) — the node is running as a
  loopback GUI only; configure `rpc.json` (see `docs/RPC.md`) to use the versioned contract.
- `refused: the per-token rate limit is exhausted; retry after N s` (A-1) — wait and retry;
  the CLI does not retry for you.

## Not implemented here

- **Offline signing / air-gapped workflows** — PLAN W-10. `send` asks the node to sign; the
  W-4 `signer` is a local loopback service that holds the key, not an air gap. This CLI never
  handles the private key itself.
- **Encrypted keystore** — done (PLAN W-3): the wallet phrase lives in `wallet.keystore`
  (encrypted under a passphrase) and the node refuses to start without unlocking it. The
  passphrase is never written by the node; since W-4 the operator may explicitly store a
  DPAPI-protected copy with `wallet --keychain-store`, and that is a per-user protection rather
  than hardware custody (§2 of [`docs/W-4-OS-KEYSTORE-AND-SIGNER.md`](W-4-OS-KEYSTORE-AND-SIGNER.md)).
- **A hardware wallet** — W-4 delivered the OS-keystore and separate-signing-process tiers, not
  hardware custody: a 1,024-member SMILE prover needs the secret in memory and produces a
  23,040-byte proof, so a device bridge is a research project rather than an integration
  (`docs/W-4-OS-KEYSTORE-AND-SIGNER.md` §1.4).
- **Pagination on the legacy `/api` surface** — `/rpc/v1` has the full `limit`/`cursor`
  contract (A-1); `/api` keeps its old bounded/truncated behaviour on purpose, so the GUI
  protocol does not change under the GUI.
- **Network-wide replacement and a fee market** — W-8 replaces a pending transaction in *this
  node's* mempool and relays the replacement like any transaction (N-5 has inventory relay and
  mempool sync; see [`docs/GOSSIP.md`](GOSSIP.md)). A peer that still holds the original still
  refuses the replacement as a double spend, because it cannot tell the two are the same spend:
  that needs a signed replacement marker, which N-5 did not add. There is no fee market at all
  (PLAN E-1): a higher fee does not buy priority. See
  [`docs/FEES-AND-REPLACEMENT.md`](FEES-AND-REPLACEMENT.md).
- **The QR endpoints** — GUI/Android only, as explained above.

## Tests

- `tests/test_testnet_cli.py` — the mapping is complete and every command parses, calls the
  right endpoint, renders, and works against a live node.
- `tests/test_wallet_os_keystore.py` — W-4 tier 1: the DPAPI envelope and file, no-fallback
  refusals, and the `wallet --keychain-*` / `--wallet-passphrase-keychain` wiring for `node`.
- `tests/test_wallet_signer.py` — W-4 tier 2: descriptor/protocol/token/stale-tip refusals, the
  fail-closed wallet seam, the `signer`/`sign`/`node --signer` wiring, and two slow tests that
  sign a real proof in a subprocess and mine it on a node whose local provers are poisoned.
- `tests/test_testnet_rbf.py` — W-8: the replacement rules and their adversarial cases, the
  node's `/api/replace` and `/rpc/v1/replace` routes, the A-2 rule on the replacement route,
  cancellation, the fee policy, history labels/confirmations, the wallet builders (including
  multi-input replacement/cancellation since W-1), and the CLI commands above.
- `tests/test_testnet_multi_input.py` — W-1: coin selection, multi-input spends, the derived
  input limit, and `wallet --plan`.
- `tests/test_testnet_cli_token.py` — the CLI's A-1 mode: the versioned path, the header,
  pagination pass-through, the cleartext refusal, and that the token never enters a URL.
- `tests/test_testnet_rpc_send_binding.py` — the `/api/send` loopback rule, including the
  wildcard-bind refusal and the loopback control.
- `tests/test_testnet_rpc_hardening.py` — the Origin/Sec-Fetch-Site/Host/Content-Type CSRF
  refusals that protect the state-changing routes on a loopback listener.
- The A-1 contract's own suites are listed at the end of `docs/RPC.md`.
