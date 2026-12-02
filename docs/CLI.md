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

Everything is a **valueless testnet** (`TESTNET - NO VALUE - NO SECURITY CLAIM`) and every
command prints that banner. The default node URL is `http://127.0.0.1:8642`.

## Global options

| Option | Meaning |
|---|---|
| `--url URL` | node to talk to (default `http://127.0.0.1:8642`) |
| `--data-dir PATH` | where the chain and wallet live; used by `node` and `wallet` only |
| `--backend {python,rust}` | prover implementation (default `rust`; `python` is the slow reference oracle) |
| `--json` | print the raw JSON reply instead of a formatted table, for scripts |
| `--version` | print the version and exit |

Global options go **before** the subcommand: `radix-testnet --json blocks`, not
`radix-testnet blocks --json`.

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
| `/api/qr.png` | GET | *(none — GUI/Android only)* | QR image for the Receive page and the phone app |
| `/api/qr` | GET | *(none — GUI only)* | QR SVG drawn into the Receive page |
| `/api/send` | POST | `send` | build and sign a spend from the node's wallet |
| `/api/mine` | POST | `mine` | mine the mempool into a block |
| `/api/tx` | POST | `tx` | submit an already-built wire transaction |

### Endpoints with no CLI equivalent, and why

- `` `/api/qr.png` `` and `` `/api/qr` `` return an **image** for a browser or a phone to draw.
  A terminal cannot render a QR code, and adding a command that writes PNG bytes to stdout
  would be the only way to look at it. `address` already prints the exact text the QR code
  encodes, which is the actionable part (copy it into a wallet). The endpoints stay
  GUI-only.

`gui` covers `` `/` `` and `` `/index.html` `` by opening them in the default browser rather
than duplicating the page in the terminal, which is the closest equivalent a CLI can have.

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
authentication. PLAN A-1 is the item that closes them.

## Keys

The node holds the only copy of the wallet. The CLI does not print secrets and does not sign
locally (offline signing is PLAN W-10).

| Command | What it does |
|---|---|
| `wallet` | prints the wallet **fingerprint**, the phrase-file path and the account count. The recovery phrase is never printed to stdout, because in the shipped systemd unit stdout is the journal — use `wallet --show` to be told that again explicitly. |
| `wallet --restore "word1 ... word12"` | installs a recovery phrase; refuses to overwrite an existing wallet or a chain's wallet without `--force`, writes the file atomically and does not echo the phrase. |
| `address` | the node faucet's short and full addresses, from `/api/status`. |
| `accounts --full` | each account's full `rtxm1...` meta-address; without `--full` it prints short forms. |

## Transaction building and signing

The node builds and signs spends; the CLI is the client. Signing a Candidate-B tagged ring
signature takes ~1–2 minutes in Python and ~0.5 s with the Rust backend, so `send` says so
before it starts.

| Command | What it does |
|---|---|
| `send --to ADDRESS --amount N [--fee N]` | asks the node to build and sign a spend and put it in the mempool (`POST /api/send`). On success: `submitted <id> to the mempool`; then `mine`. |
| `tx --file PATH` | submits an **already-built** wire transaction (`POST /api/tx`). The file is the JSON object that `chain.spend_to_wire` produces; the node verifies it against the chain and does not sign. `--file -` reads standard input. |
| `mine [--watch] [--interval S]` | mines the mempool into a block (`POST /api/mine`); `--watch` keeps mining until interrupted. |

```text
$ python -m radix_testnet.cli send --to rtxm1... --amount 100 --fee 10
signing a real tagged ring signature over 1024 members; this takes 1-2 minutes
submitted 1f3c... to the mempool
mine it with: mine
```

## Queries

| Command | Endpoint | Notes |
|---|---|---|
| `status` | `/api/status` | height, tip, mempool, UTXOs, ring pool, faucet balance, backend, parameters, and the A-2 send policy |
| `blocks [--limit N]` | `/api/blocks` | newest first; default 20, `--limit 0` for all |
| `mempool` | `/api/mempool` | id, fee, value and output count of each pending transaction |
| `accounts [--full]` | `/api/accounts` | index, name, balance, note count, spent/funded/empty, address |
| `history [--limit N]` | `/api/history` | confirmed from blocks and pending from the mempool; the node caps the reply at 50 |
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

## Not implemented here

- **Offline signing / air-gapped workflows** — PLAN W-10. `send` asks the node to sign; this
  CLI never handles the private key.
- **Encrypted keystore** — PLAN W-3. The phrase lives in `wallet.mnemonic` (plain text, 0600
  where the platform has POSIX modes).
- **Pagination** — only `blocks` and `history` have `--limit`, and `history` is bounded by
  the server. A stable paged RPC is PLAN A-1.
- **The QR endpoints** — GUI/Android only, as explained above.

## Tests

- `tests/test_testnet_cli.py` — the mapping is complete and every command parses, calls the
  right endpoint, renders, and works against a live node.
- `tests/test_testnet_rpc_send_binding.py` — the `/api/send` loopback rule, including the
  wildcard-bind refusal and the loopback control.
- `tests/test_testnet_rpc_hardening.py` — the Origin/Sec-Fetch-Site/Host/Content-Type CSRF
  refusals that protect the state-changing routes on a loopback listener.
