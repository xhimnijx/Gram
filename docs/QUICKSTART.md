# Quickstart: your first ten minutes on the Radix testnet RPC

> **TESTNET - NO VALUE - NO SECURITY CLAIM.** This is a research harness. The
> bearer token can spend the node's wallet. Do not put it anywhere that matters.

This walks a developer from an empty checkout to a **signed, mined, confirmed
payment** over the authenticated `/rpc/v1` contract, using any of the three client
SDKs. The reference is [`docs/API-REFERENCE.md`](API-REFERENCE.md); the frozen
contract is [`docs/RPC.md`](RPC.md).

Time budget: about ten minutes, most of it waiting for the first block.

---

## 0. What you need

| | Needed for | Check |
|---|---|---|
| Python 3.11+ (3.12 is what this tree uses) | the node, the Python SDK, all tests | `python --version` |
| Node 18+ (optional) | the JS/TS SDK and its live tests | `node --version` |
| Rust 1.99.1 via `rustup` (optional) | the Rust client and the fast prover | `cargo --version` |

From the repository root. No `pip install` is needed to start: the node runs from
the checkout, and the Python SDK is standard-library only. To install the SDK
properly later: `pip install -e sdk/python`.

---

## 1. Start a funded node (2 minutes)

The shipped node starts with a **burned** genesis: nobody, including the operator,
can spend the genesis coins, and `POST /rpc/v1/mine` refuses to mine an empty
mempool. That means a stock fresh node has **no way to obtain its first coin
through the API**. This is a real gap in the testnet, stated here rather than
hidden.

The development launcher in the Python SDK exists for exactly this. It creates a
disposable data directory whose genesis pays the node's own wallet, writes a
bearer token and `rpc.json`, and mines pending transactions automatically:

```bash
python sdk/python/examples/dev_node.py --data-dir .radix-demo
```

It prints something like:

```text
genesis for this disposable chain pays the node wallet: 4000 atoms
auto-miner: ON (pending transactions are mined every second)
url:        http://127.0.0.1:8642
token file: C:\Radix\.radix-demo\rpc-token
token:      <43-character token>
data dir:   C:\Radix\.radix-demo
```

Keep that terminal open. `Ctrl+C` stops it. **Never point this launcher at a data
directory you care about**: it is a harness with a hardcoded development passphrase
and a spentable genesis by design.

If you want to run the real node instead (for example against a chain that already
has coins), the equivalent normal command is:

```bash
python -m radix_testnet.cli node --data-dir .radix-node
```

That node starts with **zero balance** and will prompt for a wallet passphrase on
a fresh directory. It also does not mine by itself; you will need coins from
somewhere and a miner.

---

## 2. Get the token (30 seconds)

The token is the bearer credential for every authenticated route. The launcher
wrote it to `.radix-demo/rpc-token` (one token per line, first line used) and
configured `.radix-demo/rpc.json` as `{"token_file": "rpc-token"}`. You do not need
to do anything else on the node side.

The token goes in the `Authorization: Bearer` header. **Never in a URL**: the node
refuses a credential in the query string with `400 token_in_url`, because URLs end
up in logs, caches, `Referer` headers and shell history. Never log it either; log
lines on the node carry only `SHA-256(token)[:16]`.

Check that the node is alive and speaking the contract (this route needs no token):

```bash
curl -s http://127.0.0.1:8642/rpc/v1
# {"banner": "TESTNET - NO VALUE - NO SECURITY CLAIM",
#  "contract": {"name": "radix-rpc", "version": 1, "path": "/rpc/v1", ...}, ...}
```

Then authenticate a read:

```bash
# bash:
curl -s -H "Authorization: Bearer $(cat .radix-demo/rpc-token)" \
     http://127.0.0.1:8642/rpc/v1/status
# PowerShell:
$t = Get-Content .radix-demo/rpc-token -First 1
Invoke-WebRequest -UseBasicParsing -Headers @{ Authorization = "Bearer $t" } `
  http://127.0.0.1:8642/rpc/v1/status
```

A `401` means the token file is not the one the node is using (or was rotated). A
`503 auth_not_configured` means the node has no token at all: put `rpc.json` in
the data directory and restart it.

---

## 3. Fund a wallet and read the address (1 minute)

You already have coins: the launcher's genesis pays account 0 (`4000` atoms).
"Funding a wallet" in this prototype means exactly that -- genesis allocation for a
disposable chain, an incoming payment for a real one. There is no faucet route.

Read the wallet accounts. **`address` is the deposit address to publish**; it is a
`rtxm1...` meta-address (5010 characters -- long, and that is expected):

```bash
curl -s -H "Authorization: Bearer $(cat .radix-demo/rpc-token)" \
     http://127.0.0.1:8642/rpc/v1/accounts
```

Each account looks like:

```json
{"index": 0, "name": "Account 1",
 "short": "rtx18e69fc339405fbe3",
 "address": "rtxm11el...RLU-4u1idNAPsKZW",
 "balance": 4000, "notes": 4, "spent": false}
```

`short` is a **display id**, not an address. Sending to it is refused. Use
`address`.

The unit is the **atom**: `100` atoms is one display unit; the minimum fee is `1`
atom (`status["fees"]["minimum_fee_atoms"]`). Amounts are public on-chain
(`status["privacy"]["confidential"] == false`).

---

## 4. Run the SDK quickstart (2 minutes)

Pick one language; all three perform the same five steps: read the descriptor,
read the status, verify a receive address, send a payment that the **node signs**,
and watch the deposit and the confirmation.

### Python (reference SDK, standard library only)

```bash
python sdk/python/examples/quickstart.py \
    --url http://127.0.0.1:8642 --token-file .radix-demo/rpc-token
```

### JavaScript / TypeScript (Node 18+, no `npm install`, no build step)

```bash
node sdk/js/examples/quickstart.mjs \
    http://127.0.0.1:8642 .radix-demo/rpc-token
```

### Rust

```bash
cd sdk/rust
cargo run --example quickstart -- http://127.0.0.1:8642 ../../.radix-demo/rpc-token
```

Expected output (abridged, same story in every language):

```text
1. node speaks radix-rpc v1
2. height 0, mempool 0, backend rust
   wallet balance 4000 atoms over 4 notes
3. receive address verified locally: meta, 5010 chars
4. sending 10 atoms to account 1: rtxm1...
   confirmed in block 1: 9a2e...  (confirmations: 1)
5. deposit seen on account 1: balance 10 atoms (+10)
done: ...
NOTE: no secret left this machine and no SDK code signed anything; the node did.
```

That last note is the important one: **the SDK did not sign anything**. The node
built and signed the tagged ring signature from its wallet. The SDK sent
`POST /rpc/v1/send` and polled for the result. See each SDK's README
("What signs, and where") for the full honest division.

---

## 5. Do it by hand with `curl` (2 minutes)

The SDK examples hide nothing; this is the same session in three requests. Send
10 atoms to account 1's address (copy the full `address` from step 3):

```bash
BASE=http://127.0.0.1:8642
TOKEN=$(cat .radix-demo/rpc-token)
ADDRESS=$(curl -s -H "Authorization: Bearer $TOKEN" $BASE/rpc/v1/accounts \
  | python -c "import json,sys; print(json.load(sys.stdin)['accounts'][1]['address'])")

# 1. Ask the node to build and SIGN a spend (0.5-2 s with the Rust prover,
#    1-2 minutes with the Python reference oracle).
curl -s -X POST -H "Authorization: Bearer $TOKEN" \
     -H "Content-Type: application/json" \
     -d "{\"to\": \"$ADDRESS\", \"amount\": 10, \"fee\": 1}" \
     $BASE/rpc/v1/send
# {"id": "1f3c0b2a4d5e6f70", "fee": 1, "amount": 10}

# 2. Mine the pending transaction (the dev launcher's auto-miner may have already
#    done this for you; an empty mempool answers 400 "nothing to mine").
curl -s -X POST -H "Authorization: Bearer $TOKEN" \
     -H "Content-Type: application/json" -d '{}' $BASE/rpc/v1/mine
# {"height": 5, "hash": "bb...", "transactions": 1}

# 3. Read the confirmation. `confirmations` grows with each new block; 1 means
#    "in a block", and `status` becomes "confirmed".
curl -s -H "Authorization: Bearer $TOKEN" "$BASE/rpc/v1/history?limit=5"
# {"history": [{"status": "confirmed", "height": 5, "confirmations": 1,
#               "id": "1f3c0b2a4d5e6f70", "txid": "1f3c...", ...}], "page": {...}}
```

The `id` from `send` is the short form; `history`/`mempool` carry both `id` and the
full `txid`. After the node mines, the recipient account's balance in
`GET /rpc/v1/accounts` reflects the deposit (the node scans its own chain).

### Pagination

```bash
curl -s -H "Authorization: Bearer $TOKEN" "$BASE/rpc/v1/blocks?limit=2"
# page: {"limit": 2, "count": 2, "has_more": true, "next_cursor": "eyJ...", "max_limit": 200}
curl -s -H "Authorization: Bearer $TOKEN" \
  "$BASE/rpc/v1/blocks?limit=2&cursor=eyJ..."
```

Cursors are opaque; pass them back verbatim. A stale cursor is `400
invalid_cursor`: restart from the first page rather than guessing. `limit` is
1-200 (default 50); asking for 201 is a `400`, not a silent clamp.

---

## 6. What "funding", "sending" and "confirming" actually mean here

| Step | Who does it | How you see it |
|---|---|---|
| token | operator writes `rpc.json` + a 0600 token file | `GET /rpc/v1` reports `auth.configured: true` |
| fund | genesis allocation (dev launcher) or an incoming payment | `GET /rpc/v1/accounts` -> `balance` |
| deposit address | the node's wallet derives a meta-address | `GET /rpc/v1/accounts` -> `address`; verify locally with the SDK's `verify_address` |
| send | **the node** selects notes, signs, submits | `POST /rpc/v1/send`; the SDKs only request it |
| mine | the operator or the dev launcher's auto-miner | `POST /rpc/v1/mine`; `status.mempool` drops |
| confirm | blocks pile up on top | `GET /rpc/v1/history` -> `status: "confirmed"`, `confirmations` |
| deposit | the node's wallet scans new notes | `GET /rpc/v1/accounts` -> `balance` for the receiving account |

A deposit flow is a **balance watch**, not a per-address scan: `/history` exposes
status, height, fee, value, output count and ids, but not the counterparty address
or a direction. The SDK helpers `wait_for_deposit` / `waitForDeposit` poll
`/accounts`; `wait_for_confirmation` / `waitForConfirmation` poll `/history`.

---

## 7. Errors you will actually hit

| Symptom | Cause | Fix |
|---|---|---|
| `401 unauthenticated` | no `Authorization` header | add `Authorization: Bearer <token>` |
| `401 invalid_token` | token file not the node's current one | read the node's `rpc.json`/`token_file`; rotation is an edit to that file |
| `503 auth_not_configured` | node has no token configured | put `rpc.json` + token file in the data directory, restart the node |
| `400 token_in_url` | credential in the query string | move it to the header; the SDKs never put it in a URL |
| `429 rate_limited` | 120 req/min per token or 240 per IP | wait `Retry-After` seconds; the SDKs retry automatically |
| `400 rejected: nothing to mine` | mempool empty | normal; wait for a transfer or use the dev launcher's auto-miner |
| `400 rejected: ...insufficient...` | the node's wallet has no coins | fund it: dev launcher, or send it coins from a funded node |
| `400 invalid_cursor` | live list moved under a cursor | restart pagination from page one |
| `InsecureTransport` / "refusing ... cleartext" | token over plain HTTP to a non-loopback host | use `https://`, a loopback address, or a tunnel (SSH port-forward) |
| GUI/CLI `--url` auth missing | the shipped CLI needs `--token-file` (or `RADIX_RPC_TOKEN`) to use `/rpc/v1` | pass it; without it the CLI speaks the unauthenticated `/api` surface |
| slow `send` (1-2 minutes) | Python prover backend | build the Rust prover (`cd proof_rust && cargo build --release --bin prove_request --bin verify_request`) or accept the wait |

---

## 8. Use the shipped CLI against the same node

The repository CLI already speaks this contract when given a token. It prints the
same data you have been reading with `curl`:

```bash
python -m radix_testnet.cli --url http://127.0.0.1:8642 \
    --token-file .radix-demo/rpc-token status
python -m radix_testnet.cli --url http://127.0.0.1:8642 \
    --token-file .radix-demo/rpc-token blocks --limit 2
python -m radix_testnet.cli --url http://127.0.0.1:8642 \
    --token-file .radix-demo/rpc-token history
```

Without `--token-file` the CLI is the old loopback client and uses the
unauthenticated `/api` surface; that is why the option is required here.

---

## 9. Next steps

* [`docs/API-REFERENCE.md`](API-REFERENCE.md) - every route, parameter, response
  field and error code.
* [`docs/RPC.md`](RPC.md) - the frozen contract: token model, TLS options, the
  honest limits of a shared bearer token, deployment checklist.
* [`sdk/README.md`](../sdk/README.md) - the three SDKs side by side, and the
  "what signs, and where" table.
* [`docs/CLI.md`](CLI.md) - the command-line map, including the legacy `/api`
  surface.

---

## 10. How this quickstart was tested

This is a research prototype, not a published product, so the honest statement is:
the steps above are executed by the repository's tests on this machine, not yet by
an unrelated external developer. The tests start a **real node in-process** (no
mocks), with a funded wallet and a bearer token, and then:

* `python sdk/python/examples/quickstart.py` is run end-to-end by
  `tests/test_sdk_python.py`;
* `node sdk/js/examples/quickstart.mjs` is run by `tests/test_sdk_js.py`;
* `cargo run --example quickstart` is run by `tests/test_sdk_rust.py`;
* the `curl` session in section 5 is the same sequence the Python SDK test
  performs through `radix_sdk` (descriptor -> accounts -> verify -> send -> mine
  -> history), including the real tagged ring signature produced by the node.

Run the whole first-session check with:

```bash
python -m pytest -q -o addopts="" \
    tests/test_sdk_python.py tests/test_sdk_js.py tests/test_sdk_rust.py \
    tests/test_sdk_api_reference.py
```

**Feedback from writing this against the actual code** (the things a first-time
developer trips over, kept here instead of in a private note):

1. **There is no faucet and the genesis is burned.** A fresh node has zero coins
   and cannot mine an empty block, so the very first "fund a wallet" step is
   impossible through the API alone. The dev launcher is the workaround, and the
   real fix is a separately deployed faucet or a documented genesis tool.
2. **Funded-node setup is not one command in the shipped CLI.** The launcher lives
   in the SDK examples; the node itself has no `--fund` flag, deliberately.
3. **A deposit address is 5010 characters.** Copy/paste is error-prone, and a
   single typo is only caught if the client verifies the checksum -- which is why
   all three SDKs expose `verify_address` before spending.
4. **`short` looks like an address but is not.** `rtx18e69...` starts with the
   address prefix, so a developer can paste it into `send` and get a length error.
   The SDKs give a pointed message; the node's message is also specific.
5. **Amounts are atoms, and amounts are public.** `10` is 0.1 of a display unit;
   `status.privacy.confidential` is `false` today.
6. **Nothing mines in the background on the normal node**, so a `send` stays
   pending until `mine` is called. The dev launcher's auto-miner exists because
   every quickstart otherwise stalls at step 4.
7. **History has no direction or counterparty.** "Did my deposit arrive?" is a
   balance question on `/accounts`, not a history scan. This is surprising the
   first time and is a privacy property, not an oversight.
8. **The node signs.** Any tutorial-style example that shows SDK-side signing for
   this chain is wrong; a SMILE ring signature needs the wallet secret, which is
   on the node.
