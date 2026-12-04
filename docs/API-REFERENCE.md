# `/rpc/v1` API reference

> **TESTNET - NO VALUE - NO SECURITY CLAIM.** This is a research harness. The
> bearer token is a shared credential with full wallet authority, not multi-user
> identity; it is not a production API.

This document is the **client-facing reference** for the node's authenticated,
versioned HTTP surface: every `/rpc/v1` route, its method, authentication,
parameters, response shape and error codes, plus the local `/api` surface it is
built beside.

* The frozen contract, including the security model and deployment guidance, is
  [`docs/RPC.md`](RPC.md). This document agrees with it; it does not replace it.
* The contract is also machine-readable: [`rpc/v1.openapi.json`](rpc/v1.openapi.json)
  (OpenAPI 3.1.0) is generated from `RPC_V1_ROUTES` by
  `scripts/generate_rpc_spec.py`, and the Python SDK's
  `sdk/python/radix_sdk/generated_client.py` is generated from it by
  `scripts/generate_rpc_sdk.py`. The schema marks which parts the node validates and
  which are descriptive; see `docs/RPC.md` section 13.
* The node's route table is `radix_testnet/node.py::RPC_V1_ROUTES` (and
  `RPC_ENDPOINTS` for `/api`). A test,
  `tests/test_sdk_api_reference.py`, fails if any route here is missing from
  `RPC_V1_ROUTES`/`RPC_ENDPOINTS`, if a method or pagination flag disagrees, if an
  error code here is not in `docs/RPC.md`, or if a documented constant drifts.
* Language SDKs implementing this reference: [`sdk/python/`](../sdk/python/),
  [`sdk/js/`](../sdk/js/), [`sdk/rust/`](../sdk/rust/). A first session is in
  [`docs/QUICKSTART.md`](QUICKSTART.md).

Everything is JSON over HTTP/1.1. There is no JSON-RPC, no batching, no
subscriptions, no cookies and no CORS: this is a small REST contract for
non-browser clients. Browser access is the loopback GUI at `/`, which is the
unauthenticated `/api` protocol and is not part of this reference.

---

## 1. Base URL, headers and versioning

```
http://127.0.0.1:8642/rpc/v1/...           # loopback development
https://rpc.example.org/rpc/v1/...         # a network deployment (TLS)
```

Every response on `/rpc/v1` carries:

| Header | Meaning |
|---|---|
| `X-Radix-RPC-Version` | the contract integer, currently **1** |
| `X-Request-Id` | per-request id; the same value appears in the node's JSONL log for refusals and rate limits |
| `Cache-Control` | `no-store` |
| `X-Content-Type-Options` | `nosniff` |
| `RateLimit-Limit` | requests per 60 s window for the scope that just consumed a request |
| `RateLimit-Remaining` | whole requests left |
| `RateLimit-Reset` | seconds until the bucket is full again |
| `RateLimit-Policy` | e.g. `120;w=60` |
| `RateLimit-Scope` | `token` once authenticated, `ip` before that |

Successful body is always a JSON object. A refusal is always the same envelope
(section 8). `GET /rpc/v1` is the one route answered **without** a token: it is the
machine-readable contract descriptor.

The version is in the path. A breaking change gets a new `/rpc/vN`; additive
fields and routes never change the path or the integer. The deprecated alias
`/rpc/v0/...` is the unauthenticated `/api/...` surface under a version name and
returns `Deprecation: true`, `Link: </rpc/v1>; rel="successor-version"` and
`X-Radix-RPC-Version: 0`. Unknown versions answer `404 unknown_version` with the
served versions in the body, so "wrong version" and "wrong path" are distinct.

---

## 2. Authentication

```
Authorization: Bearer <token>
```

* The token is configured on the node by `rpc.json` (a `token_file`, one token per
  line) or the `RADIX_RPC_TOKEN` environment variable. See `docs/RPC.md` section 3.
* Only the header is accepted. A credential in the query string
  (`token`, `access_token`, `api_key`, `apikey`, `bearer`, `password`, `secret`)
  is refused with `400 token_in_url`.
* The node never logs the token; log lines carry a 16-hex-character token id
  (`SHA-256(token)[:16]`) and a hashed client address.
* On a node with **no** token configured, every authenticated route answers
  `503 auth_not_configured`; there is no "serve data unauthenticated" fallback.
* The token is re-read on every request: rotation is an edit to the token file, no
  restart needed. A token file that becomes unusable fails closed (`503
  auth_unavailable`).
* One token authorises every route, including `POST /rpc/v1/send` and
  `POST /rpc/v1/replace`. There is no read-only token and no per-user identity.

The node **can** terminate TLS itself (`rpc.json` `tls.cert_file`/`tls.key_file`)
or sit behind a TLS-terminating proxy; TLS is mandatory for a non-loopback
deployment. A bearer token over cleartext HTTP to a non-loopback host is a token
on the wire, and the shipped CLI and all three SDKs refuse to send one unless
explicitly overridden.

---

## 3. Rate limits

Two continuous token buckets apply to every request (a refill, not a fixed
window):

| Scope | Burst | Sustained | Applies to |
|---|---|---|---|
| per IP | 40 | 240 requests/minute | every request, including `401` refusals and the descriptor |
| per token | 20 | 120 requests/minute | requests authenticated with that token |

A request consumes the per-IP budget first, then, if authenticated, the per-token
budget. On exceed the request is refused with:

```http
HTTP/1.1 429 Too Many Requests
Retry-After: 7
RateLimit-Scope: token
```

```json
{"error": {"code": "rate_limited", "message": "the per-token rate limit is exhausted; retry after 7 s", "contract": 1, "retry_after": 7}}
```

`Retry-After` is a whole number of seconds (at least 1) derived from the actual
bucket state. A client should sleep that long and retry; the SDKs do this
automatically (`max_retries`, default 2). A retried request is safe because a
`429` was refused before any node work was executed.

---

## 4. Pagination

`GET /rpc/v1/blocks`, `GET /rpc/v1/mempool` and `GET /rpc/v1/history` are
paginated. They take exactly two optional query parameters; any other parameter is
`400 unknown_parameter` (typos are not silently ignored):

| Parameter | Meaning |
|---|---|
| `limit` | page size, integer **1-200**; default **50**; `0`, negative, non-numeric or above 200 is `400 bad_request` (never a silent clamp) |
| `cursor` | opaque continuation token from the previous reply's `page.next_cursor`, at most **512 bytes**; never parse or construct it |

Every paginated reply is `{"<list key>": [...], "page": {...}}`:

```json
{
  "blocks": [{"height": 7, "hash": "aa...", "nonce": 3, "transactions": 2, "timestamp": 1700000000}],
  "page": {"limit": 200, "count": 1, "has_more": true, "next_cursor": "eyJhIjo2LCJrIjoiYmxvY2tzIiwidiI6MX0", "max_limit": 200}
}
```

* `next_cursor` is `null` exactly when `has_more` is `false`; stop there.
* `count` is the number of entries in this page (may be less than `limit`, or 0).
* `max_limit` is the documented maximum, so a client can discover it.
* A cursor names the **last entry returned**, not an offset. If the list moved such
  that the anchored entry no longer exists (a reorg, a mined or evicted pending
  transaction, a different data directory), the node refuses it with
  `400 invalid_cursor` and the client restarts from the first page. Silence would
  duplicate or skip entries; a `400` cannot be mistaken for data.

`GET /rpc/v1/accounts` and the address book and settings are bounded lists and are
not paginated.

---

## 5. Request rules

* A trailing slash is tolerated; the path is otherwise exact.
* `GET` routes take no body and only the query parameters listed here.
* `POST` routes require `Content-Type: application/json` (else `415
  unsupported_media_type`), a `Content-Length` header (else `411`), and a JSON
  **object** body (a non-object or non-JSON body is `400 bad_request`). An empty
  body is treated as `{}` when `Content-Length: 0` is sent.
* Bodies are limited to **1 MiB** (`1048576` bytes; else `413
  request_too_large`). A body must arrive within the node's 15 s read deadline
  (else `408 timeout`).
* Unknown query parameters are refused with `400 unknown_parameter`; a repeated
  parameter is `400 bad_request`.
* Every request is authenticated (except `GET /rpc/v1`) **before** any body is read
  or node work is done.

---

## 6. Route index

One row per method. "Auth" is whether a bearer token is required; "Paginated" is
whether the route takes `limit`/`cursor`; the `/api` column names the
unauthenticated local route the versioned route mirrors (`-` for the descriptor,
which has no legacy counterpart).

| Method | Path | Auth | Paginated | `/api` route | Purpose |
|---|---|---|---|---|---|
| GET | `/rpc/v1` | no | no | - | the contract descriptor: versions, routes, limits, auth and TLS state |
| GET | `/rpc/v1/metrics` | yes | no | `/api/metrics` | Prometheus text exposition: tip lag, peer counts, mempool depth, disk pressure and node health (O-4) |
| GET | `/rpc/v1/status` | yes | no | `/api/status` | chain, wallet, node and RPC status |
| GET | `/rpc/v1/blocks` | yes | yes | `/api/blocks` | blocks from the tip down |
| GET | `/rpc/v1/mempool` | yes | yes | `/api/mempool` | transactions waiting for a block |
| GET | `/rpc/v1/history` | yes | yes | `/api/history` | confirmed transactions from blocks, then pending ones from the mempool |
| GET | `/rpc/v1/accounts` | yes | no | `/api/accounts` | wallet accounts, balances, addresses and spent state |
| GET | `/rpc/v1/addressbook` | yes | no | `/api/addressbook` | saved contacts: list, or save (replace) one |
| POST | `/rpc/v1/addressbook` | yes | no | `/api/addressbook` | saved contacts: list, or save (replace) one |
| GET | `/rpc/v1/settings` | yes | no | `/api/settings` | saved settings: show, or merge values |
| POST | `/rpc/v1/settings` | yes | no | `/api/settings` | saved settings: show, or merge values |
| POST | `/rpc/v1/send` | yes | no | `/api/send` | build and sign a spend from this node's wallet |
| POST | `/rpc/v1/mine` | yes | no | `/api/mine` | mine the mempool into a block |
| POST | `/rpc/v1/tx` | yes | no | `/api/tx` | submit an already-built wire transaction |
| POST | `/rpc/v1/replace` | yes | no | `/api/replace` | replace a pending transaction with a higher-fee one that spends the same tags, or cancel it by paying it back to this node's wallet (W-8) |

The route methods above are the complete set: a listed route with another method
is `405 method_not_allowed` with an `Allow` header, and an unlisted `/rpc/v1/...`
path is `404 not_found`.

---

## 7. Routes

### 7.1 `GET /rpc/v1` - contract descriptor

**Auth:** none. **Parameters:** none.

The one unauthenticated route. It carries no chain, wallet, mempool, peer,
settings or address-book data; it exists so a client can discover what it is
talking to and whether it can authenticate before it has credentials.

```json
{
  "banner": "TESTNET - NO VALUE - NO SECURITY CLAIM",
  "contract": {
    "name": "radix-rpc",
    "version": 1,
    "path": "/rpc/v1",
    "status": "current",
    "documented": "docs/RPC.md",
    "compatibility": "the path version changes only for a breaking change; ..."
  },
  "versions": {
    "v1": {"status": "current", "contract": 1, "path": "/rpc/v1"},
    "v0": {"status": "deprecated", "alias_of": "/api", "successor": "/rpc/v1", "note": "..."}
  },
  "auth": {
    "scheme": "bearer",
    "header": "Authorization",
    "configured": true,
    "required": ["/rpc/v1/status", "..."],
    "optional": ["/rpc/v1"],
    "limits": "one shared token authorises every route, including spending ..."
  },
  "tls": {"enabled": false},
  "node": {"version": "0.1.0", "bind": "127.0.0.1"},
  "limits": {
    "rate": {"ip": {"burst": 40, "per_minute": 240}, "token": {"burst": 20, "per_minute": 120}},
    "page": {"default": 50, "max": 200, "cursor_max_bytes": 512},
    "request_body_bytes": 1048576,
    "connections": 64
  },
  "deprecated": {"status": "deprecated", "alias_of": "/api", "successor": "/rpc/v1", "note": "..."},
  "routes": [
    {"path": "/rpc/v1/status", "methods": ["GET"], "auth": true, "paginated": false, "purpose": "chain, wallet, node and RPC status"},
    {"path": "/rpc/v1/send", "methods": ["POST"], "auth": true, "paginated": false, "spends_from_wallet": true, "purpose": "build and sign a spend from this node's wallet"}
  ]
}
```

`routes` is the route table, one entry per path, with `methods`, `auth`,
`paginated`, `purpose`, and `spends_from_wallet` only on the routes that spend
from the node's wallet (`/rpc/v1/send`). `auth.configured` is `false` when the
node has no token configured; then every authenticated route answers `503`.

**Errors:** none other than the common `429` (the per-IP budget covers the
descriptor too).

---

### 7.2 `GET /rpc/v1/status` - chain, wallet, node and RPC status

**Auth:** bearer. **Parameters:** none.

Returns the same payload as `GET /api/status`, plus the versioned surface's own
state. Top-level keys (all present):

| Key | Shape |
|---|---|
| `banner` | `"TESTNET - NO VALUE - NO SECURITY CLAIM"` |
| `version` | node version string |
| `privacy` | `{mode, confidential, ring, claim}`: the machine-readable privacy claim. Currently `mode: "public-amounts"`, `confidential: false`, `ring: 1024` |
| `height`, `tip`, `anchor`, `blocks` | current chain position (tip/anchor are hex) |
| `mempool`, `outputs`, `pool` | counts of pending transactions, UTXO outputs, ring pool |
| `supply` | `{notes_ever, spent, treasury, minted, genesis, total, ...}` (exact ledger accounting) |
| `burned` | the treasury/burn report: `{atoms, units, spendable: false, policy: "burned", what, by_height}`. `atoms` is the integer amount; `units` is the **rendered** amount as a string with exactly two decimals, produced by the canonical formatter (`radix_testnet/units.py`). It is a string, not a float: a binary float is a second and lossy rendering of a value that has an exact one. See [`UNITS.md`](UNITS.md) |
| `finality` | `{depth, finalized_height, finalized_hash, policy}` |
| `disk` | PLAN S-8's storage state: `{persisted, full, degraded, errno, mining, last_persisted_height, recoveries}`. While `full` is `true` it also carries `since`, `last_attempt`, `failed_saves`, `reason`, `memory_height`, `unannounced_blocks` and `what_to_do`. `errno` is `28` (`ENOSPC`); `mining` is `"refused"` while degraded and `"allowed"` otherwise; `last_persisted_height` can lag `height` while a save is owed. A full disk refuses **writes** (`503 storage_degraded` on the write routes) but not reads; the first later successful save clears the mode. See [`S-8-CAPACITY.md`](S-8-CAPACITY.md) |
| `fees` | the fee policy: `{atoms_per_unit, decimals, minimum_fee_atoms, recommended_fee_atoms, market: false, inclusion, ordering, mempool: {...}, replacement: {...}}`. A client that renders an amount for a human must use `atoms_per_unit` and `decimals` from here rather than a hard-coded 100/2; see [`UNITS.md`](UNITS.md) |
| `p2p` | `{protocol, identity, policy, allowed_keys, identity_file, gossip, queues, budgets}`. `gossip` is N-5's bounded dedup window; `queues` is N-8's live verification/relay accounting (`depth`, `peak_depth`, `refused`, `cpu_ms_total`, `top_peers_by_cpu`); `budgets` is the remaining work allowance (verify units node-wide and per peer, inventory bytes, inbound message count) plus `top_peers_by_cpu`. See [`N-8-DOS-HARDENING.md`](N-8-DOS-HARDENING.md) |
| `wallet` | `{fingerprint, fresh, keystore_file, encrypted, legacy_phrase_file, passphrase_source, unattended}` |
| `faucet` | `{address, full_address, balance, notes, accounts}`: `address` is a 16-hex display id, `full_address` is the primary account's `gramm1...` meta-address. **This is the node's wallet under a historical name, not a disbursement service.** |
| `testnet_faucet` | `{enabled, route, ...}`: the PLAN A-6 faucet. When enabled: `testnet_only`, `network`, `policy`, `source`, `budget`, `what_limits_this`, `what_this_does_not_stop`. When not: `{enabled: false, route: "/api/faucet", why}`. See [`FAUCET.md`](FAUCET.md) |
| `webhooks` | `{enabled, ...}`: the PLAN A-7 merchant indexer. When enabled: `network`, `event` (`version`, `kinds`, `delivery`), `policy` (consumer host only, `signed`, watch counts -- never the secret or the full URL), `watched`, `index` (indexed tip, tracked payments, `finality_breach`), `delivery` (`pending`, `outbox_max`, `delivered`, `dropped`, `failed_attempts`, `last_error`), `what_this_is_not`. When not: `{enabled: false, why}`. See [`WEBHOOKS.md`](WEBHOOKS.md) |
| `backend` | `"python"` or `"rust"` |
| `parameters` | `{q, depth, tag_rows, ring}` |
| `api` | `{version: "v1", contract: 1, auth: {scheme: "bearer", configured: bool}, tls: {enabled: bool}}` |
| `legacy` | `{api: "/api", send: {enabled, refusal}, replace: {enabled, refusal, route}}`: the A-2 loopback rule for the unauthenticated routes |
| `rpc` | `{bind, send: {enabled, refusal, short, route}, replace: {enabled, refusal, short, route}}`: the authenticated signing routes. On a node with no token, `send.enabled` and `replace.enabled` are `false` and `short` explains why |

The smallest unit is the **atom**, and every amount in this document is an integer number of
atoms. The display unit is the **unit**: `fees.atoms_per_unit == 100` and `fees.decimals == 2`,
so an amount of `100` atoms renders as `1.00` units. The rendering and parsing rules are stated
in [`UNITS.md`](UNITS.md).

**Errors:** `401` (no/invalid token), `503` (no token configured).

---

### 7.3 `GET /rpc/v1/blocks` - blocks from the tip down

**Auth:** bearer. **Parameters:** `limit` (1-200, default 50), `cursor`
(paginated; section 4).

Newest first. Each entry:

```json
{"height": 7, "hash": "aa...", "nonce": 3, "transactions": 2, "timestamp": 1700000000}
```

`hash` is the full hex block hash, `nonce` the proof-of-work nonce, `transactions`
how many transactions the block contains, `timestamp` Unix seconds. The cursor is
anchored to a height, so blocks mined between pages do not duplicate or skip older
entries. A cursor whose height no longer exists (a reorg or a different data
directory) is refused.

**Errors:** `400 bad_request` (bad `limit`), `400 unknown_parameter`,
`400 invalid_cursor`, `401`, `429`, `503`.

---

### 7.4 `GET /rpc/v1/mempool` - transactions waiting for a block

**Auth:** bearer. **Parameters:** `limit`, `cursor` (paginated).

Insertion order. Each entry:

```json
{"id": "1f3c0b2a4d5e6f70", "txid": "1f3c...", "fee": 10, "outputs": 1, "value": 100, "replaceable": true}
```

`id` is the 16-character short form, `txid` the full 64-character id.
`replaceable` is true only while the payload is still anchored to the current tip
and can be replaced or cancelled (`POST /rpc/v1/replace`). The mempool is a live
list: a transaction mined or evicted between pages makes a cursor into that
section stale (`400 invalid_cursor`).

**Errors:** as `/blocks`, plus a live-list `invalid_cursor` is expected rather than
an error condition for a polling client.

---

### 7.5 `GET /rpc/v1/history` - confirmed then pending

**Auth:** bearer. **Parameters:** `limit`, `cursor` (paginated).

Confirmed transactions newest-first by `(height, transaction index)`, then pending
transactions from the mempool. Each entry:

```json
{
  "status": "confirmed",
  "height": 7,
  "timestamp": 1700000000,
  "fee": 10,
  "value": 100,
  "outputs": 1,
  "id": "1f3c0b2a4d5e6f70",
  "txid": "1f3c...",
  "confirmations": 3,
  "label": "rent",
  "replaceable": false
}
```

| Field | Meaning |
|---|---|
| `status` | `"confirmed"` or `"pending"` |
| `height`, `timestamp` | the block, for confirmed entries; `null` while pending |
| `fee`, `value`, `outputs` | fee in atoms, total output value in atoms, output count |
| `id`, `txid` | short and full transaction ids |
| `confirmations` | blocks on top of a confirmed transaction; `0` pending |
| `label` | the operator's saved name, or `null` |
| `replaceable` | pending only: still anchored to the tip and replaceable |

Confirmed history is stable while the tip grows. The pending section is live: if
a transaction is mined or evicted between pages, a cursor pointing into it is
refused (`400 invalid_cursor`).

The entry deliberately carries no direction and no counterparty address: amounts
are public, but which address an output belongs to is not exposed by this route.
A client that wants to watch a deposit watches the receiving account's balance
(`/accounts`), not this list.

**Errors:** as `/blocks`.

---

### 7.6 `GET /rpc/v1/accounts` - wallet accounts, balances, addresses, spent state

**Auth:** bearer. **Parameters:** none. Not paginated: the wallet derivation bounds
it (four accounts in the shipped testnet).

```json
{
  "accounts": [
    {"index": 0, "name": "Account 1", "short": "gram18e69fc339405fbe3", "address": "gramm1...", "balance": 4000, "notes": 4, "spent": false}
  ]
}
```

* `address` is the published receive address: a `gramm1...` **meta-address**
  (5010 characters). A payer derives a fresh one-time key from it, so payments to
  it are not linkable on-chain. This is the address to give to a depositor.
* `short` is a 16-hex display id derived from the address. It is **not** a payment
  address; sending to it is refused by the node.
* `balance` and `notes` are the node's scanned view of spendable atoms and unspent
  notes for that account.
* `spent` says the account's historic notes are consumed on-chain.

**Errors:** `401`, `429`, `503`.

---

### 7.7 `GET /rpc/v1/addressbook` - saved contacts

**Auth:** bearer. **Parameters:** none.

```json
{"addressbook": [{"name": "Alice", "address": "gramm1..."}]}
```

The node stores the address verbatim; it does not verify it on save. A client
should verify an address with the SDK's documented checksum check before paying
it.

**Errors:** `401`, `429`, `503`.

---

### 7.8 `POST /rpc/v1/addressbook` - save (or replace) one contact

**Auth:** bearer. **Body:**

```json
{"name": "Alice", "address": "gramm1..."}
```

`name` is truncated to 40 characters; an entry with the same `address` is replaced.
The whole address book is returned:

```json
{"addressbook": [{"name": "Alice", "address": "gramm1..."}]}
```

**Errors:** `400 rejected` (missing/empty `name` or `address`), `400 bad_request`,
`415`, `401`, `429`, `503`.

---

### 7.9 `GET /rpc/v1/settings` - saved settings

**Auth:** bearer. **Parameters:** none.

```json
{"settings": {"tx_labels": {"<txid>": "rent"}, "auto_mine": false}}
```

The settings are the operator's own small JSON object (the same one `/api/settings`
exposes). Settings are not a client-replaceable document here; use the merge route.

**Errors:** `401`, `429`, `503`.

---

### 7.10 `POST /rpc/v1/settings` - merge settings

**Auth:** bearer. **Body:** a JSON object of keys to values; it is merged into the
saved settings (top-level `dict.update` semantics), not replaced.

```json
{"auto_mine_interval": 3.0}
```

Response: the merged settings, as in `GET /rpc/v1/settings`.

**Errors:** `400 bad_request` (non-object body), `415`, `401`, `429`, `503`.

---

### 7.11 `POST /rpc/v1/send` - build, sign and submit a spend from the node's wallet

**Auth:** bearer. **Body:**

```json
{"to": "gramm1...", "amount": 100, "fee": 10}
```

| Field | Type | Meaning |
|---|---|---|
| `to` | string | a testnet address: a `gramm1...` meta-address (recommended, one-time addressing) or an `gram1...` payment address. The node validates the key material, not just the checksum |
| `amount` | integer | atoms to send; must be positive |
| `fee` | integer | atoms; at least the chain minimum of **1**; the node pays the miner |

**This is where signing happens, and only here.** The node selects notes from its
wallet, builds a tagged ring signature over a 1024-member ring and submits the
spend to its mempool. The SDKs do not sign: they send this request. Signing takes
about 0.5-2 s with the Rust prover and 1-2 minutes with the Python reference
oracle, so a client timeout must be generous (the SDKs default to 120 s).

Response:

```json
{"id": "1f3c0b2a4d5e6f70", "fee": 10, "amount": 100}
```

`id` is the 16-character short id; the full `txid` appears in `history`/`mempool`
once the transaction is there. Nothing is mined by this route: call
`POST /rpc/v1/mine` (or have a miner produce a block) and poll
`GET /rpc/v1/history` until the entry is confirmed.

**Errors:** `400 rejected` with the node's own reason (invalid recipient, amount
out of range, insufficient funds, stale wallet state, ...), `400 bad_request`,
`415`, `401`, `429`, `503`.

---

### 7.12 `POST /rpc/v1/mine` - mine the mempool into a block

**Auth:** bearer. **Body:** `{}` (an empty JSON object; `Content-Type:
application/json` and `Content-Length` are still required).

Response:

```json
{"height": 8, "hash": "bb...", "transactions": 2}
```

The node's existing mining behaviour, unchanged: every pending transaction is
included in the next block this node mines, ordered by transaction id. There is no
fee market and no priority. On testnet/devnet `POST /api/mine` accepts `allow_empty` for a
consensus-valid coinbase-only block (the product's first-coin path); without it an **empty**
mempool is refused with `400 rejected`
(`"nothing to mine"`): this route does not manufacture empty blocks. Mining is the
node operator's action; it is exposed here because the bearer token authorises the
whole node, and a local development node does not mine by itself.

**Errors:** `400 rejected` (`nothing to mine`, or stale pending transactions were
dropped), `415`, `401`, `429`, `503`.

---

### 7.13 `POST /rpc/v1/tx` - submit an already-built wire transaction

**Auth:** bearer. **Body:** the wire transaction object that
`radix_testnet/chain.py::spend_to_wire` produces (a JSON object with `v`, the
proof material, outputs and declared inputs). This is for a transaction built and
signed **elsewhere**: the node verifies it against the chain and does **not** sign.

Response:

```json
{"id": "9a2e0b1c3d4f5a60"}
```

**Errors:** `400 rejected` (bad proof, stale anchor, spent tag, ...), `400
bad_request`, `415`, `401`, `429`, `503`.

---

### 7.14 `POST /rpc/v1/replace` - replace or cancel a pending transaction (W-8)

**Auth:** bearer. **Body:** exactly one of three forms:

```json
{"id": "1f3c0b2a4d5e6f70", "tx": {"v": 3, "...": "..."}}
```
```json
{"id": "1f3c0b2a4d5e6f70", "to": "gramm1...", "amount": 90, "fee": 25}
```
```json
{"id": "1f3c0b2a4d5e6f70", "cancel": true, "fee": 25}
```

* `id` is the full transaction id or a unique prefix (the 16-character short form
  `mempool`/`history` print); an ambiguous prefix is `400 rejected`, never guessed.
* `tx` submits a replacement built and signed elsewhere; the node verifies it and
  does not sign. It cannot be combined with `to`/`amount`/`cancel`.
* `to`/`amount` and `cancel` make the node **sign** from its wallet (slow, like
  `send`). `cancel` pays the note back to this wallet less the higher fee.
* `fee` is required with the signing forms and must be strictly greater than the
  pending transaction's fee. There is no fee market: a replacement changes the
  payload (fee, outputs, recipient, or a cancellation), it does not outbid.

Success:

```json
{"id": "9a2e...", "txid": "9a2e...", "replaced": "1f3c...", "replaced_txid": "1f3c...", "fee": 25}
```

The short and full id of the replacement, the short and full id of what it
superseded, and the new fee. Only one of the two can ever be mined.

**Errors:** `400 rejected` with the node's own reason (fee not strictly higher, a
different tag set or declared inputs, a proof/anchor/balance failure, or "too late
to replace this transaction: it was already mined in block N"). Nothing is evicted
on a refusal. `415`, `401`, `429`, `503`.

---

### 7.15 `GET /rpc/v1/metrics` - Prometheus exposition (O-4)

**Auth:** bearer. **Response:** `text/plain; version=0.0.4; charset=utf-8`, the
Prometheus text exposition format -- **not** the JSON envelope. The same body is
served at `/metrics` (the conventional scrape path) and at `/api/metrics` (its
`/api` mirror); all three go through the same bearer-token check and the same
per-IP/per-token rate limits, because an unauthenticated monitoring endpoint would
expose peer and mempool activity.

The four operational signals:

| Signal | Metrics |
|---|---|
| tip lag | `radix_tip_lag_blocks` (local height minus best peer height; negative = behind), `radix_peer_best_height`, `radix_peer_height_samples`, `radix_peer_best_height_age_seconds` |
| peer count | `radix_peers{state="inbound"\|"outbound"\|"banned"}`, `radix_peer_store_live` |
| mempool depth | `radix_chain_mempool_transactions`, `radix_chain_mempool_bytes`, `radix_chain_mempool_capacity_transactions` |
| disk pressure | `radix_disk_free_bytes`, `radix_disk_total_bytes`, `radix_disk_data_dir_bytes`, `radix_store_chain_file_bytes`, `radix_store_wal_bytes` |

Every metric is `radix_`-prefixed, counters end in `_total`, sizes in `_bytes` and
durations in `_seconds`. Labels are bounded (`state` has 3 values, `reason` 4,
`queue` 2, and `node_info` has one series); no series is labelled by a peer key,
address or transaction id. The disk figures are a **cached sample** (age in
`radix_disk_sample_age_seconds`, capped walk reported by `radix_disk_scan_truncated`);
mempool bytes are exact and cached per mempool state. The full metric list, the
sampling bounds and the measured endpoint cost are in
[`O-4-MONITORING.md`](O-4-MONITORING.md). **Errors:** `401`, `429`, `503`.
Deployment files: `deploy/prometheus.yml`, `deploy/alerts.yml`,
`deploy/grafana/radix-node-dashboard.json`.

---

## 8. Error envelope and codes

Every refusal from `/rpc/v1` is one JSON object:

```json
{
  "error": {
    "code": "invalid_token",
    "message": "the bearer token in the Authorization header is not one of this node's tokens",
    "contract": 1
  }
}
```

`code` is machine-readable; `message` is the node's own reason and may be shown to
a user. Every refusal carries `X-Radix-RPC-Version`; `X-Request-Id` identifies the
node log line. Additional keys appear where useful (`retry_after` on a `429`,
`versions` on an unknown version).

| HTTP | `code` | Meaning |
|---|---|---|
| 400 | `bad_request` | malformed JSON body, non-object body, or a page parameter that is not usable |
| 400 | `unknown_parameter` | a query parameter this route does not define (a typo, not silently ignored) |
| 400 | `token_in_url` | a credential was sent in the query string; use the `Authorization` header |
| 400 | `invalid_cursor` | the cursor was not issued by this node for this list, or is stale (section 4) |
| 400 | `rejected` | the node refused the operation; `message` is the node's own reason (bad address, amount, proof, nothing to mine, ...) |
| 401 | `unauthenticated` | no usable `Authorization: Bearer` header |
| 401 | `invalid_token` | a token was presented and it is not configured on this node |
| 404 | `not_found` | not a `/rpc/v1` route (the response lists what is served) |
| 404 | `unknown_version` | `/rpc/<something else>/...`; the response lists the served versions |
| 405 | `method_not_allowed` | the route exists but not for this method; `Allow` header names the methods |
| 408 | `timeout` | the request body did not arrive within the read deadline |
| 411 | `bad_request` | a POST without a `Content-Length` header |
| 413 | `request_too_large` | body over `MAX_REQUEST_BODY` (1 MiB) |
| 415 | `unsupported_media_type` | a POST without `Content-Type: application/json` |
| 429 | `rate_limited` | a rate-limit budget is exhausted; `Retry-After` says when to come back |
| 500 | `internal` | a bug; the traceback is in `node.log`, not in the reply |
| 503 | `auth_not_configured` | the node serves the descriptor but no authenticated route until a token is configured |
| 503 | `auth_unavailable` | a token *was* configured but cannot be read or is unusable right now (fail closed) |
| 503 | `storage_degraded` | the node's state database cannot be written (disk full, `ENOSPC`): writes — mining, sending, replacing — are refused, reads are served, and the first later successful save clears the mode (`docs/S-8-CAPACITY.md`) |

A `401` also carries `WWW-Authenticate: Bearer realm="radix-rpc"`. A `405` carries
`Allow`. A `429` carries `Retry-After` and the body's `retry_after`.

---

## 9. Contract constants

These are checked against the code by `tests/test_sdk_api_reference.py`; a change
in the build that does not change this document fails the test.

| Constant | Value |
|---|---|
| contract name / version / path | `radix-rpc` / `1` / `/rpc/v1` |
| `X-Radix-RPC-Version` | `1` |
| page default / maximum | `50` / `200` |
| cursor maximum bytes | `512` |
| request body maximum | `1048576` bytes (1 MiB) |
| per-IP burst / per minute | `40` / `240` |
| per-token burst / per minute | `20` / `120` |
| token environment variable | `RADIX_RPC_TOKEN` |
| node RPC config file | `rpc.json` |
| token length bounds | `32`-`256` visible ASCII characters |
| token minimum-rate-limit header scope values | `ip`, `token` |
| default node URL | `http://127.0.0.1:8642` |

---

## 10. Appendix: the local `/api` surface

The unauthenticated, unversioned **loopback GUI protocol**. It is not part of this
contract and has no authentication; the A-2 rule refuses `/api/send` and
`/api/replace` on any non-loopback bind. It is listed here because every
`/rpc/v1` route except the descriptor mirrors one of these, and because a client
author needs to know which surface they are looking at. `docs/RPC.md` section 1
explains why the versioned surface was added beside it rather than replacing it.
**One exception to "no authentication": `/api/metrics`** (and its top-level alias
`/metrics`) requires the versioned RPC's bearer token. Monitoring data exposes peer
and mempool activity, so O-4 did not add an anonymous reading of it to the loopback
surface; on a node with no token configured those paths answer `503
auth_not_configured`, like every other data route on the versioned surface.

One row per method. `CLI` is the shipped CLI command that performs the same
action (`node-only` means the route has no command and a reason, see `docs/CLI.md`).

| Method | Path | CLI | Purpose |
|---|---|---|---|
| GET | `/` | `gui` | the single-page browser GUI |
| GET | `/index.html` | `gui` | the single-page browser GUI, under its file name |
| GET | `/api/status` | `status` | chain, wallet and node status |
| GET | `/api/blocks` | `blocks` | blocks from the tip down |
| GET | `/api/mempool` | `mempool` | transactions waiting for a block |
| GET | `/api/accounts` | `accounts` | wallet accounts, balances and addresses |
| GET | `/api/history` | `history` | confirmed and pending transactions |
| GET | `/api/addressbook` | `addressbook` | saved contacts: list, or save one |
| POST | `/api/addressbook` | `addressbook` | saved contacts: list, or save one |
| GET | `/api/settings` | `settings` | saved settings: show, or change |
| POST | `/api/settings` | `settings` | saved settings: show, or change |
| GET | `/metrics` | node-only | Prometheus text exposition: tip lag, peer counts, mempool depth, disk pressure and node health (O-4) |
| GET | `/api/metrics` | node-only | the /api mirror of the versioned metrics route; it still requires the RPC bearer token (monitoring data is not anonymous on the loopback surface) |
| GET | `/explorer` | node-only | the single-page block explorer (metadata only; see docs/EXPLORER.md) |
| GET | `/api/explorer/blocks` | node-only | block list for the explorer, newest first, paged by before=/limit= |
| GET | `/api/explorer/block` | node-only | one block and its transaction envelope summaries, by height= or hash= |
| GET | `/api/explorer/tx` | node-only | one confirmed transaction by full id= (envelope metadata only) |
| GET | `/api/explorer/search` | node-only | resolve a block height, a block hash or a transaction id |
| GET | `/api/explorer/address` | node-only | validate an address, state that the chain cannot compute its balance, and show the local wallet's view on a loopback listener only |
| GET | `/api/qr.png` | node-only | QR code as a PNG, for the Android app |
| GET | `/api/qr` | node-only | QR code as SVG, for the GUI's Receive page |
| POST | `/api/send` | `send` | build and sign a spend from the node's wallet |
| POST | `/api/replace` | `replace` | replace a pending transaction with a higher-fee one that spends the same tags, or cancel it by paying it back to this wallet (the old one is evicted) |
| POST | `/api/mine` | `mine` | mine the mempool into a block |
| POST | `/api/tx` | `tx` | submit an already-built wire transaction |
| GET | `/api/faucet` | `faucet` | testnet-only faucet: report its policy and budget, or request one fixed payout to an address (enabled by faucet.json; no value, no security claim) |
| POST | `/api/faucet` | `faucet` | testnet-only faucet: report its policy and budget, or request one fixed payout to an address (enabled by faucet.json; no value, no security claim) |

`/api/qr.png` and `/api/qr` answer `200` with the image for a `text` that fits a QR code,
`400` when `text` is missing, and `400` with the encoder's own reason when the text is too large
to encode (2,953 bytes is the encoder's ceiling, so a 5,010-character meta-address gets a
refusal rather than a broken image). A value the caller chose is a bad request, not a `500`:
`docs/RPC.md` defines `500` as this node having a bug. T-3's RPC fuzz pinned the old `500` and
the route now answers the documented `400`; `tests/test_io_fuzz.py` asserts it.

Two write routes are loopback-only by the A-2 rule: `/api/send` and
`/api/replace`. They are refused with `403` on any listener that is not bound to a
loopback address, because they sign from the node's wallet without authentication.
The authenticated `/rpc/v1/send` and `/rpc/v1/replace` are the remote path.

`/api/faucet` (PLAN A-6) is the deliberate exception: it is unauthenticated and
reachable on a network bind because a public testnet faucet cannot be loopback-only.
It signs from a **separate funded faucet wallet** (or an explicitly opted-in node
wallet), pays one fixed amount to a caller-named meta-address, and is bounded by a
persisted budget and per-IP limits. It answers `404` unless `faucet.json` enables it,
and `403 not_testnet` on any network that is not testnet/devnet. Full policy:
[`FAUCET.md`](FAUCET.md); exchange guidance: [`EXCHANGE-INTEGRATION.md`](EXCHANGE-INTEGRATION.md).

---

## 11. What this reference does not promise

* No batching, streaming/subscriptions, sessions, cookies, CORS or OAuth. There is
  one bearer token and one principal.
* No read-only token, no per-user identity, no per-route scopes.
* No client-side signing path in this contract. A transaction is signed by the
  node's wallet (or built elsewhere and submitted as a wire object to
  `POST /rpc/v1/tx`).
* A **testnet faucet** exists as an opt-in `/api` route (PLAN A-6): `POST /api/faucet`
  pays one fixed amount to a caller's meta-address from a separately funded wallet,
  gated to testnet/devnet and rate-limited/budgeted. It is not part of the `/rpc/v1`
  contract and it is not a production funding path: [`FAUCET.md`](FAUCET.md) has the
  policy and [`EXCHANGE-INTEGRATION.md`](EXCHANGE-INTEGRATION.md) the integration
  guidance. Amount confidentiality is still absent: the chain publishes amounts
  (`privacy.confidential == false`) and the genesis allocation is burned; a node on a
  fresh chain has no coins until a faucet operator funds one, and the faucet can only
  spend what it was funded with.
* No promise of value. This is a testnet with no value and no security claim.

## 12. Tests that keep this document honest

* `tests/test_sdk_api_reference.py` - route/constant/error-code drift against
  `RPC_V1_ROUTES`, `RPC_ENDPOINTS` and `docs/RPC.md`.
* `tests/test_testnet_rpc_contract.py`, `tests/test_testnet_rpc_auth.py` - the
  contract's behaviour: version headers, descriptor, auth model, deprecations.
* `tests/test_sdk_python.py`, `tests/test_sdk_js.py`, `tests/test_sdk_rust.py` -
  each SDK against a real node started in-process.
