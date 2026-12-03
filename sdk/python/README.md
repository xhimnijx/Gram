# `radix_sdk`: the Python client for the Gram testnet RPC

A typed, standard-library-only client for the authenticated, versioned HTTP
contract at `/rpc/v1` (`docs/API-REFERENCE.md`). It is the reference SDK: the JS/TS
and Rust clients mirror this operation set.

> **TESTNET - NO VALUE - NO SECURITY CLAIM.** This is a research harness. The
> token is a shared bearer credential, not multi-user identity.

## What this SDK can and cannot do

**The SDK never signs a transaction, and it never holds a wallet secret.** A spend
is a SMILE tagged ring signature over 1024 members; producing it needs the lattice
parameters and the wallet's secret key, and both live on the node by design. An SDK
cannot construct that proof from a token, and a token is not a signing key. The
honest division of work is:

| You want to... | The SDK does | The node does |
|---|---|---|
| read chain state | builds `GET /rpc/v1/status`, `blocks`, `mempool`, `history` | owns the chain |
| get a deposit address | reads `accounts()[i].address`, **verifies it locally** | owns the wallet and derives the meta-address |
| send a payment | verifies the recipient, sends `{"to","amount","fee"}` | selects notes, builds and **signs** the proof, submits it |
| watch a deposit | polls `accounts()[i].balance` until it grows | scans the chain, owns the notes |
| confirm a payment | polls `history` until the entry is in a block | mines / receives blocks |
| replace a transaction | sends `{"id","to","amount","fee"}` or `{"id","cancel":true,"fee"}` | re-signs the replacement |
| submit a pre-built spend | passes the wire JSON to `POST /rpc/v1/tx` | verifies, does not sign |
| verify an address | full format + 72-bit checksum check, both address kinds | decodes the lattice keys when it spends |

So: `client.send()` is a **request to the node to sign and submit**, not a local
signature. Use `send_and_confirm()` (or `client.send()` + `wait_for_confirmation()`)
for a payment, and `wait_for_deposit()` for a deposit. If a doc or an example tells
you an SDK signs a transaction, it is wrong; that is exactly the lie this README
exists to prevent.

Install: `pip install -e sdk/python` (no dependencies; the witness is
`pyproject.toml` with an empty `dependencies` list). Python 3.11+.

## A first session

Start a funded development node in one terminal (the shipped node starts with a
**burned** genesis, so a stock fresh node has no coins -- see
[`docs/QUICKSTART.md`](../../docs/QUICKSTART.md) for why):

```bash
python sdk/python/examples/dev_node.py --data-dir .radix-demo
# prints the token file path and the token
```

Then, in Python:

```python
from radix_sdk import RadixClient, receive_address, send_and_confirm, wait_for_deposit

client = RadixClient.from_token_file(".radix-demo/rpc-token", "http://127.0.0.1:8642")

print(client.descriptor().contract_version)        # 1
print(client.status().faucet.balance)              # 4000 atoms

# Deposit flow: publish an address, verify it locally, watch the balance.
receiving = receive_address(client, 0)          # verifies the meta-address checksum
print(receiving.address)                        # gramm1... (5011 characters)

# Withdrawal flow: the node signs; this SDK asks it to. Account 1 is the payee
# here so the deposit watch below has something to observe.
payee = receive_address(client, 1)
payment = send_and_confirm(
    client, payee.address, amount=10, fee=1, timeout=60, auto_mine=True
)
print(payment.txid, payment.confirmed.height, payment.confirmed.confirmations)

deposit = wait_for_deposit(client, account_index=1, minimum_atoms=10,
                           since_balance=0, timeout=60)
print(deposit.received)                          # 10 atoms landed on account 1
```

`examples/quickstart.py` is that session as a runnable script, and
`tests/test_sdk_python.py` runs it against a real node in-process.

## The generated client

`radix_sdk.generated_client.GeneratedRpcClient` is a second face of the same
contract, and it is **generated** from the contract's machine-readable schema
([`docs/rpc/v1.openapi.json`](../../docs/rpc/v1.openapi.json), OpenAPI 3.1.0) by
[`scripts/generate_rpc_sdk.py`](../../scripts/generate_rpc_sdk.py). It has one
method per route/method pair, named from the schema's `operationId`, and it
subclasses the same `RadixClient`, so the token handling, TLS rules, typed errors
and retries above apply unchanged. Use it when you want the contract literal rather
than the typed models:

```python
from radix_sdk import GeneratedRpcClient

client = GeneratedRpcClient.from_token_file(
    ".radix-demo/rpc-token", "http://127.0.0.1:8642"
)
print(client.get_status()["height"])
page = client.get_blocks(limit=2)
print(page["page"]["has_more"], page["page"]["next_cursor"])
```

Its POST methods take the JSON object documented in `docs/RPC.md` section 8 as a
mapping, and `get_metrics()` returns the Prometheus text as `str`. The schema is
descriptive for response bodies and typed precisely only where the node validates
(the `limit`/`cursor` parameters), so no field is claimed that the node does not
enforce. Regenerate and check both artifacts with:

```bash
python scripts/generate_rpc_spec.py && python scripts/generate_rpc_sdk.py
python scripts/generate_rpc_sdk.py --check
```

The drift gate is `tests/test_rpc_codegen.py`; the full story is in
[`docs/RPC.md`](../../docs/RPC.md) section 13.

## Operations

| Method | Route | Notes |
|---|---|---|
| `descriptor()` | `GET /rpc/v1` | no token required; typed `Descriptor` |
| `status()` | `GET /rpc/v1/status` | typed `Status`, with `.raw` for everything else |
| `blocks(limit, cursor)` | `GET /rpc/v1/blocks` | `Page[Block]`, newest first |
| `mempool(limit, cursor)` | `GET /rpc/v1/mempool` | `Page[MempoolEntry]` |
| `history(limit, cursor)` | `GET /rpc/v1/history` | `Page[HistoryEntry]`, confirmed then pending |
| `accounts()` | `GET /rpc/v1/accounts` | `tuple[Account, ...]`; `.address` is a meta-address |
| `addressbook()` / `save_contact()` | `GET`/`POST /rpc/v1/addressbook` | `tuple[Contact, ...]` |
| `settings()` / `update_settings()` | `GET`/`POST /rpc/v1/settings` | plain mappings |
| `send(to, amount, fee)` | `POST /rpc/v1/send` | **node signs**; returns the short id |
| `mine()` | `POST /rpc/v1/mine` | operator action; refuses an empty mempool |
| `submit_transaction(tx)` | `POST /rpc/v1/tx` | for a wire spend built elsewhere |
| `replace_with_tx()` / `replace_signed()` / `cancel()` | `POST /rpc/v1/replace` | W-8 replacement, not a fee bid |
| `iter_blocks()` / `iter_history()` / `iter_mempool()` | paginated reads | raise `StaleCursorError` rather than restart |

Flow helpers in `radix_sdk.flows`: `verify_recipient`, `receive_address`,
`send_and_confirm`, `wait_for_confirmation`, `wait_for_deposit`,
`find_history_entry`.

A terminal: `python -m radix_sdk --token-file .radix-demo/rpc-token status` (and
`blocks`, `history`, `accounts`, `send`, `mine`, `confirm`, `verify-address`, ...).

## Addresses: verify locally, never derive

There are two formats and they are not interchangeable:

* `gramm1...` **meta-address**, 5011 characters: the published receive address. A
  payer derives a fresh one-time key from it, so payments to it are not linkable
  on-chain. This is what `accounts()[i].address` contains, and what you publish.
* `gram1...` **payment address**, 2749 characters: the pre-C-8 form. Paying it works
  and is linkable by design.

`verify_address()` checks the closed network prefix set, the exact length, the
version digit, the canonical base64url payload, and the 72-bit SHA-256 checksum,
for both formats. It does **not** decode the lattice keys: this SDK deliberately
does not depend on the proof implementation, and the node performs the full key
validation before it spends anything. "Verified locally" means "not a typo or a
truncated paste", not "the key is well formed".

The SDK cannot *derive* an address: that needs the wallet seed and lattice key
generation (plus an ML-KEM viewing key for a meta-address), i.e. the node's wallet.
`accounts()[i].short` is a 16-character display id, **not** a payment address;
`verify_address` deliberately gives a pointed error if you pass one.

## Errors, retries and rate limits

Every refusal raises a subclass of `RadixError` with `.status`, `.code`,
`.message`, `.request_id` and `.retry_after`:

| Exception | When |
|---|---|
| `AuthenticationError` | 401 `unauthenticated` / `invalid_token` |
| `OperationRejectedError` | 400 `rejected`: the node's own reason (bad recipient, insufficient funds, empty mempool, replacement rules) |
| `StaleCursorError` | 400 `invalid_cursor`: restart from the first page |
| `BadRequestError` | other 400s (`unknown_parameter`, `token_in_url`, ...) |
| `RateLimitedError` | 429 after the SDK's retries are used up |
| `ServerError` | 500, or 503 (including `auth_not_configured`) |
| `TransportError` | no reply: network, DNS, TLS, timeout |

A 429 is retried automatically (`max_retries`, default 2), sleeping for the node's
`Retry-After`; the request was refused before it ran, so retrying is safe. GETs are
also retried on a transport error. A POST is **not** retried after a lost reply,
because the node may have executed it. `client.last_rate_limit` exposes the
`RateLimit-*` budget of the last reply.

## Security notes

* The token travels only in the `Authorization: Bearer` header. The SDK never puts
  it in a URL (the node refuses that with `400 token_in_url`), and never logs it.
* The SDK refuses to send a token over cleartext HTTP to a non-loopback host
  (`InsecureTransportError`). Loopback `http://` is allowed. Pass
  `allow_insecure_cleartext=True` only on a network you control.
* TLS is verified normally. For a private CA, pass `ssl_context=`; the node itself
  can terminate TLS, or sit behind a TLS proxy (`docs/RPC.md` section 5).
* One token authorises the whole node, including spending. There is no read-only
  token. Rotate by editing the node's token file; `token=` may be a callable to
  re-read it per request.

## Honest limitations

* **No signing, no key handling, no address derivation** -- by design, see above.
* **History has no direction or counterparty.** A `HistoryEntry` shows status,
  height, fee, value, output count and `txid`; it does not say "you received 10
  atoms from address X". That is why the deposit flow watches an account balance
  rather than scanning for incoming transactions.
* **Amounts are public** (`status().privacy["confidential"] == false`); the chain
  hides the sender within a 1024-key ring, not the amount.
* **No faucet, no first coin.** The shipped genesis is burned and `/rpc/v1/mine`
  refuses an empty mempool, so a fresh node cannot fund itself through the API.
  Use `examples/dev_node.py` for a disposable funded node, and never for value.
* **No subscriptions/streaming.** Polling is the contract; the SDK's wait helpers
  poll. There is no websocket, no JSON-RPC batching.
* Not thread-safe (one `last_rate_limit` attribute). Use one client per thread.

## Tests

```bash
# the SDK's own live test, against a real node started in-process
python -m pytest -q -o addopts="" tests/test_sdk_python.py
# offline unit tests (address verification, error mapping, pagination contract)
python -m pytest -q -o addopts="" sdk/python/tests
# the schema/SDK drift gates (these also start a node and drive the generated client)
python -m pytest -q -o addopts="" tests/test_rpc_codegen.py
```

`tests/test_sdk_python.py` starts the node with `tests/rpc_support.py`, funds it with
`tests/support.py::fund_node`, and exercises a real signed spend through the Rust
prover. Nothing is mocked.
