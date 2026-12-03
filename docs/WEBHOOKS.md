# Webhooks: the merchant indexer (PLAN A-7)

> **TESTNET - NO VALUE - NO SECURITY CLAIM.** This is a research prototype. The webhook feed tells
> you what a *testnet* node believes about a chain that carries no value. Amounts are public, the
> finality is weak subjectivity, and no part of this has been audited. Do not build a custody
> system on it.

**Item:** A-7 of `PLAN.md`. **Module:** [`radix_testnet/webhooks.py`](../radix_testnet/webhooks.py).
**Companion documents:** [`EXCHANGE-INTEGRATION.md`](EXCHANGE-INTEGRATION.md) (the polling contract
this is the push version of), [`FINALITY.md`](FINALITY.md) (why "final" is a policy, not a proof),
[`W-5-VIEW-KEYS.md`](W-5-VIEW-KEYS.md) (what a watch key is), [`DECISIONS.md`](DECISIONS.md) D9
(amounts are public).

The indexer tracks payments to a set of watched addresses and POSTs an event to one HTTP endpoint
as blocks are applied. It is **block-driven**: it scans only the outputs in each new block, never
the whole chain, and it stores each payment's block hash so a reorg is a hash comparison rather
than a rescan. It is **opt-in**: a node with no `webhooks.json` has no indexer, no thread and no
outbound traffic.

The webhook feature is asynchronous and best-effort with respect to the chain: it can be wrong
about the outside world (a consumer can be down), but it must never be wrong in a way a consumer
cannot detect. That is why every event is signed, every event has a stable id, and the reorg case
is a first-class event rather than an absence of one.

---

## 1. The three events, and why there are three

A payment is not a single fact on this chain. It arrives in a block, and a block can be replaced
until `FINALITY_DEPTH = 100` blocks have been built on top of it (`docs/FINALITY.md`). A feed that
reported only "payment arrived" would invite a consumer to credit a deposit that can still vanish;
a feed that waited 100 blocks (~3.3 hours) before saying anything would be useless for a merchant
who wants to show "pending" and for an exchange's risk policy. So the feed reports the transition:

| Event | Fires when | What a consumer should do |
|---|---|---|
| `payment.confirmed` | the payment's output is in a block this node accepted. `confirmations` is reported; `final` is `false`. | Record it as **provisional**. Credit small amounts with a hold if your policy allows; do not release. |
| `payment.finalized` | `confirmations >= FINALITY_DEPTH` (`final: true`). The node's finality policy will refuse a chain that removes this block. | Release the credit / withdraw. This is as final as this chain gets -- which is **weak subjectivity**, not proof-of-work finality. |
| `payment.reorged` | **compensating event:** the block that carried a confirmed payment is no longer on this node's chain, *before* finality. `confirmations` is `0` and it names the event it undoes in `compensation_for`. | **Reverse the credit.** The payment was not made: its transaction is not in the node's chain any more. If it is re-mined on the winning branch, a *new* `payment.confirmed` event follows (same `payment_id`, new `event_id` and block). |

`payment.reorged` is the done-when of A-7 and the reason the other two are distinguishable. A
consumer that credits on `payment.confirmed` must handle it; a consumer that only acts on
`payment.finalized` can ignore it (but should still record it, because a reversed deposit is a
support question even if you never credited it).

A **finalized payment is never reversed by a webhook.** A chain that would remove a block at or
below the finalized height is refused by `Node.sync_from` (`docs/FINALITY.md`), so it cannot be
adopted and no compensation is emitted. If the chain file is replaced out of band (a restore, an
edited data directory) the indexer reports `finality_breach: true` in `/api/status` and logs
`webhooks.finality_breach` at error level, and **still emits no `payment.reorged`**: a consumer
was told the payment is final and acted on it; revoking that silently through the same channel
would be worse than telling an operator. That asymmetry is deliberate and tested.

---

## 2. The event schema (version 1)

Every event is one JSON object, POSTed as the request body (canonical JSON: sorted keys, no
spaces, ASCII). `version` is the schema version; a consumer should refuse a version it does not
know.

| Field | Type | Meaning |
|---|---|---|
| `version` | int | Event schema version. This build emits `1`. |
| `event` | string | `payment.confirmed`, `payment.finalized` or `payment.reorged`. |
| `event_id` | string (64 hex) | **Stable identity of this event.** Content-derived: the same confirmed payment in the same block always produces the same id, so a retry (in this process or after a restart) re-sends the same id. De-duplicate by this. |
| `payment_id` | string (64 hex) | **Stable identity of the payment** (derived from the transaction id and output position). The three events for one payment share it, and it never changes across a re-mining. It is opaque: treat it as a key, not something to reconstruct. |
| `network` | string | `testnet` for this build. Refuse an event from another network. |
| `source` | string | `wallet` (an account of the node's own wallet) or `watch_key` (an imported W-5 viewing capability). |
| `account` | int | Wallet account index for `wallet`, or the position in `watch_keys` for `watch_key`. This is the field that maps a payment back to the customer you assigned that addressed to. |
| `label` | string or null | The operator's label from `webhooks.json` (`watch_keys` entries may carry one). Echoed verbatim; the node attaches no meaning. |
| `address_id` | string (32 hex) | First 32 hex characters of `SHA-256("radix/webhook/address/v1" \|\| 0x00 \|\| <meta-address text>)`. Identifies the watched address without putting the 5,010-character address in every event (and in the bounded outbox). |
| `amount_atoms` | int | The output's value in atoms (100 atoms = 1 unit; `units.py`). Integer, never a float. |
| `txid` | string (64 hex) | The transaction id (`chain.transaction_id`). |
| `vout` | int | Index of the output inside that transaction. `(txid, vout)` identifies the payment. |
| `output_id` | string (64 hex) | The chain's note identifier (`chain.output_id(note)`) for the output. Useful for cross-checking against your own ledger tooling; two byte-identical outputs can share it, which is why `vout` is the payment's identity. |
| `height` | int | Height of the block that paid it. |
| `block_hash` | string (64 hex) | Hash of that block. The fingerprint the reorg check compares. |
| `block_time` | int | The block's timestamp (Unix seconds). |
| `confirmations` | int | `tip_height - height + 1` as of the event. `1` for a freshly mined confirmation; `>= 100` for a finalization; `0` for a compensation. |
| `final` | bool | `false` for `confirmed` and `reorged`, `true` for `finalized`. **This is the field to branch on if you only read one.** |
| `finality_depth` | int | `FINALITY_DEPTH` (`100`) at the node that emitted it, so a consumer does not hard-code it. |
| `finalized_height` | int | The node's finalized height at the time the event was built. |
| `tip_height` | int | The node's tip height at the time the event was built. |
| `emitted_at` | string | ISO-8601 UTC timestamp when the event was created (not when it was delivered). |
| `confirmation_event_id` | string | **`finalized` and `reorged` only.** The `event_id` of the confirmation this event follows. |
| `compensation_for` | string | **`reorged` only.** Same value as `confirmation_event_id`, named for the payment's semantics: this event undoes that confirmation. |
| `reason` | string | **`reorged` only.** Human-readable, says the block is gone before finality and names the replacement tip. Never parse it. |

### Example: confirmed (1 confirmation, not final)

```json
{
  "version": 1,
  "event": "payment.confirmed",
  "event_id": "f94f00984c47a35b6ca3d3bbe0dcfc5297e6ea000b985935cba9d41f43caf6ea",
  "payment_id": "7d60c1a83d0ec80189a432b373de92fd583fa475dcba6420242f28a40bf776fb",
  "network": "testnet",
  "source": "wallet",
  "account": 0,
  "label": null,
  "address_id": "1f0c1c2d3e4f5061728394a5b6c7d8e9",
  "amount_atoms": 12345,
  "txid": "b3c1…",
  "vout": 0,
  "output_id": "9d2a…",
  "height": 42,
  "block_hash": "0003…",
  "block_time": 1780000042,
  "confirmations": 1,
  "final": false,
  "finality_depth": 100,
  "finalized_height": 0,
  "tip_height": 42,
  "emitted_at": "2026-12-02T21:55:24Z"
}
```

### Example: finalized (the node will not reverse it)

```json
{
  "version": 1,
  "event": "payment.finalized",
  "event_id": "bd0ffa413b31577313be27f9526d61e1a1a231545deb27876052d763404cb3c0",
  "payment_id": "7d60c1a83d0ec80189a432b373de92fd583fa475dcba6420242f28a40bf776fb",
  "confirmation_event_id": "f94f00984c47a35b6ca3d3bbe0dcfc5297e6ea000b985935cba9d41f43caf6ea",
  "height": 42,
  "confirmations": 100,
  "final": true,
  "finality_depth": 100,
  "finalized_height": 42,
  "tip_height": 141,
  "…": "the payment fields (txid, vout, amount_atoms, …) are repeated unchanged"
}
```

### Example: reorged (compensating event)

```json
{
  "version": 1,
  "event": "payment.reorged",
  "event_id": "9ae9a815570297dac93991700132fd1c9dcf1775b0ee50cfa4bdbbac4e13e0e0",
  "payment_id": "7d60c1a83d0ec80189a432b373de92fd583fa475dcba6420242f28a40bf776fb",
  "confirmation_event_id": "f94f00984c47a35b6ca3d3bbe0dcfc5297e6ea000b985935cba9d41f43caf6ea",
  "compensation_for": "f94f00984c47a35b6ca3d3bbe0dcfc5297e6ea000b985935cba9d41f43caf6ea",
  "height": 42,
  "block_hash": "0003…",
  "confirmations": 0,
  "final": false,
  "tip_height": 44,
  "reason": "the block that carried this payment is no longer on this node's chain, before finality. The replacement tip is 555a… . Treat the confirmed credit as reversed: this payment was not made.",
  "…": "the payment fields (txid, vout, amount_atoms, …) are repeated unchanged"
}
```

### Event ids, and what they guarantee

* `event_id` is derived from the facts that identify the event, **not** from a counter or a clock:
  `confirmed` = domain-separated SHA-256 over `payment_id` and the block hash; `finalized` and
  `reorged` are over `payment_id` and the confirmation's event id. That is what makes a retry
  carry the same id and a consumer able to de-duplicate with a set of seen ids.
* A **re-confirmed** payment (the transaction is re-mined on the winning branch) is a **new
  confirmation event with a new event_id**, because it is in a new block. It keeps the same
  `payment_id`, and it follows a `payment.reorged` for the old block. A consumer that keys on
  `payment_id` alone must therefore treat the latest confirmation as authoritative.
* Ids are opaque strings. Do not parse them; derive `payment_id` from `txid`+`vout` if needed.

---

## 3. Delivery guarantees, and the limits of each

**The guarantee is at-least-once delivery with a stable event id, for as long as the event stays
in the node's bounded outbox.** Precisely:

* A delivery is successful only on an HTTP **2xx** answer. Anything else (a 4xx, a 5xx, a timeout,
  a connection error, a TLS failure) is retried with **exponential backoff**: the first retry after
  `initial_backoff_seconds` (default `1`), doubling to `max_backoff_seconds` (default `60`), then
  every `max_backoff_seconds` **forever** while the event is queued. Nothing is given up on.
* A **retry re-sends the same body**. The event object, its `event_id` and therefore the HMAC
  signature are byte-identical across attempts (the `X-Radix-Delivery-Attempt` header increments).
  A receiver that handled a request but lost the acknowledgement sees a duplicate; **de-duplicate
  by `event_id`**.
* The outbox is **persisted** in `<data_dir>/webhooks-state.json` and flushed by the delivery
  worker after each enqueue/attempt, so a node restart resumes undelivered events. A crash between
  the chain write and the state write is repaired at startup by `reconcile`: the block is
  re-scanned and the event is created then.
* **It is NOT exactly-once.** Duplicates are normal and expected. That is what `event_id` is for.
* **It is NOT ordered.** Retries are independent: a `payment.finalized` for one payment can arrive
  before a still-retrying `payment.confirmed` for another, and a `payment.reorged` can arrive
  before an old confirmation that is stuck in backoff. Treat events as state transitions that may
  arrive late and out of order, and prefer the newest event for a `payment_id`.
* **It is NOT unbounded.** The outbox holds at most `OUTBOX_MAX = 4096` events (a few MiB of
  state, and hours of a typical testnet's payment volume). If a consumer is unreachable long
  enough to fill it, the **oldest undelivered event is dropped**, `dropped` in `/api/status`
  increments and `webhooks.dropped` is logged at warn. There is no way to both bound the node's
  memory and promise unlimited delivery; a consumer that needs more must poll
  (`EXCHANGE-INTEGRATION.md` §4) as its reconciliation path. **Dropping a compensating event is
  the dangerous case**, which is why the bound is large, the drop is loud, and polling stays the
  authoritative reconciliation.
* **It is NOT a delivery while the node is down.** If the node process is stopped, no event is
  generated or delivered; when it restarts it reconciles the chain it persisted (blocks that
  arrived while it was down via `sync_from` are indexed and emitted). Historical payments from
  before webhooks were enabled are **not** replayed: enabling the feature starts observation at
  the current tip. Reconcile those from the chain/`GET /rpc/v1/accounts`.
* **After a reorg it re-scans from the fork point, not from "the part that could still be
  reorged".** The indexer remembers the hashes of the last 400 blocks. A chain adoption therefore
  reports payments on the *winning* branch that this node had not seen yet -- including ones
  already below the new tip's finality line, which arrive as `confirmed` and then immediately
  `finalized`. A node that was behind does not silently skip deposits. If a replacement is deeper
  than the retained window, the indexer says so (`desynchronised`) and reports a finality breach
  if a payment it called final was among the casualties.
* **It is NOT a stronger finality than the node has.** `final: true` means "this node's
  weak-subjectivity policy will refuse a chain that removes this block". It does not mean
  proof-of-work finality; a node that was offline longer than `FINALITY_DEPTH` and syncs from an
  untrusted peer inherits that peer's history (`FINALITY.md`).

### Never block block processing

The indexer is on the block-apply path only for local work: `observe_block` scans the outputs of
the one new block, appends to an in-memory queue and returns. The HTTP POST lives on a dedicated
worker thread with a bounded timeout (`timeout_seconds`, default 5, maximum 30). A consumer that
accepts a connection and never answers costs one timeout of the worker's time and **nothing on the
block path**; a backlog is delayed, not dropped (unless the outbox fills, above). This is the same
rule PLAN N-8 applied to peer relay, and it is measured in
`tests/test_testnet_webhooks.py::test_a_slow_consumer_never_blocks_the_block_path`.

---

## 4. How to verify a webhook came from the node

Every request carries an HMAC-SHA256 signature over the **exact request body**, keyed by the
`secret` (or `secret_file`) in `webhooks.json`. Only the node and the receiver know that secret.

Request headers on every delivery:

| Header | Value |
|---|---|
| `X-Radix-Event` | the event kind (`payment.confirmed`, …) |
| `X-Radix-Event-Id` | the event's stable id (same as the body's `event_id`) |
| `X-Radix-Payment-Id` | the payment's stable id |
| `X-Radix-Delivery-Attempt` | 1 for the first attempt, incrementing on retries |
| `X-Radix-Signature` | `sha256=<lowercase hex HMAC-SHA256(secret, raw_body)>` |
| `Content-Type` | `application/json` |
| `User-Agent` | `radix-testnet-webhooks/1` |

The signature covers the **body**, not the headers (a header such as `X-Radix-Event-Id` is
convenience, and a receiver that trusts a header without checking the body has not authenticated
anything). A minimal Python check:

```python
import hashlib
import hmac

def verify(secret: bytes, raw_body: bytes, signature_header: str) -> bool:
    supplied = signature_header.removeprefix("sha256=")
    expected = hmac.new(secret, raw_body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, supplied)
```

Do this **before** parsing the JSON, over the raw bytes exactly as received. Then:

1. **Refuse `version != 1`** and an unknown `event` rather than guessing.
2. **Refuse a `network` that is not yours.**
3. **De-duplicate by `event_id`** (persist the ids you have handled, at least for the retention
   window; duplicates are normal).
4. Optionally refuse an `emitted_at` far in the past, for replay hygiene -- but the real replay
   defence is remembering `event_id`s, because a genuine retry of an old queued event is also old.

**What the signature does and does not prove.** It proves that the body was produced by a party
holding the secret and was not modified in transit. It does **not** prove the node is honest or
correct: a compromised node, or a leaked secret, forges valid events. HTTPS (or a VPN/tunnel) is
required for confidentiality of the payload; the node **refuses a plain-HTTP URL to a non-loopback
host** unless the operator sets `"allow_insecure_http": true`, and that flag is for a link that is
already protected another way. Redirects are **not** followed: a consumer that answers 3xx is
retried (and should be fixed), never silently sent somewhere else.

The secret is a secret: prefer `secret_file` (a 0600 file on POSIX; the node refuses a
group/world-readable one), keep it out of backups you would not put a key in, and rotate it by
editing the file and restarting the node.

---

## 5. Enabling it

Put `webhooks.json` in the node's data directory. Absent or `"enabled": false` means no indexer,
no worker and no traffic. This is a separate file on purpose: **no chain, wire or ledger format
changes** for A-7 (like `faucet.json`), and no new HTTP route.

```json
{
  "enabled": true,
  "url": "https://merchant.example/radix/webhook",
  "secret_file": "webhook-secret.txt",
  "wallet_accounts": [0, 1],
  "watch_keys": [
    {"key": "gramw1…", "label": "customer-42"},
    "gramw1…"
  ],
  "timeout_seconds": 5,
  "initial_backoff_seconds": 1,
  "max_backoff_seconds": 60
}
```

| Key | Default | Meaning |
|---|---|---|
| `enabled` | — (required) | `true` turns the indexer on; `false` is a deliberate "off" that still validates the file. |
| `url` | — (required when enabled) | Where events are POSTed. `http` is allowed only to a loopback host unless `allow_insecure_http` is `true`; `https` verifies the platform trust store. No credentials in the URL, no fragment. |
| `secret` / `secret_file` | — (exactly one when enabled) | The HMAC key. `secret` is at least 32 characters; `secret_file` is a path relative to the data directory or absolute, read bounded, and refused on POSIX if group/world-readable. There is deliberately no unsigned mode. |
| `wallet_accounts` | all accounts | Which accounts of the node's own wallet to watch. Indices must exist (this build derives four); `[]` means none. |
| `watch_keys` | `[]` | Addresses the node does not own, supplied as W-5 **watch keys** (`gramw1…`), each a string or `{"key": "...", "label": "..."}`. A plain address or a meta-address cannot be watched -- detection needs a viewing capability. At most 32. |
| `timeout_seconds` | `5` | Per-delivery HTTP timeout, `0.1`–`30`. This is what bounds a hung consumer's cost. |
| `initial_backoff_seconds` | `1` | First retry delay, `0.1`–`3600`. |
| `max_backoff_seconds` | `60` | Backoff cap and steady retry interval, at least the initial and at most `86400`. |
| `allow_insecure_http` | `false` | Required to POST to plain HTTP on a non-loopback host. |

Unknown keys, wrong types, a missing secret, a malformed watch key or an account the wallet does
not have all **refuse to start** -- a webhook indexer with half a policy would be invisible from
the outside until a deposit was missed. A corrupt or unknown-version `webhooks-state.json` also
refuses to start rather than silently resetting the outbox; move it aside to re-prime at the
current tip (undelivered events are lost, and that is a deliberate, documented operator act).

The node logs `webhooks.enabled` at startup with the consumer host and the watch count, and
`/api/status` → `webhooks` reports:

```json
{
  "enabled": true,
  "network": "testnet",
  "event": {"version": 1, "kinds": ["payment.confirmed", "payment.finalized", "payment.reorged"],
             "delivery": "at-least-once, de-duplicate by event_id"},
  "policy": {"consumer": "https://merchant.example", "signed": true, "watch_keys": 2, "…": "…"},
  "watched": [{"source": "wallet", "account": 0, "label": null, "address_id": "…"}, …],
  "index": {"tip_height": 141, "finalized_through": 41, "reorg_window": 400,
             "tracked_payments": 2, "finality_breach": false, "index_errors": 0},
  "delivery": {"pending": 0, "outbox_max": 4096, "delivered": 7, "dropped": 0,
                "failed_attempts": 1, "last_error": "…"},
  "what_this_is_not": ["not exactly-once: …", "not ordered: …", "…"]
}
```

`policy.consumer` is `scheme://host:port` only: a URL path or query can be a capability and this
route is unauthenticated on the local API. The secret never appears in status or in a log line.

---

## 6. Which addresses can be watched

* **The node's own wallet accounts** (`wallet_accounts`; default: all of them). This is the same
  view `GET /rpc/v1/accounts` exposes, which is why A-6's integration can be moved to webhooks
  without a key-management change. Assign accounts to customers exactly as the polling integration
  does; `account` in the event is the index.
* **A watch key** (`watch_keys`) for an address the node does not hold. A W-5 `WatchKey` is the
  meta-address plus the ML-KEM viewing secret: enough to identify and recognise payments to that
  address, and it cannot spend. One watch key per customer gives one event stream with a per
  customer `label`. This is the smallest correct way to attribute many addresses to one node.
* **Not a bare address.** A plain `gram1…` address or a meta-address (`gramm1…`) carries no viewing
  key, so the node cannot recognise the one-time keys paid to it; configuring one is a startup
  refusal that says so. (A plain, pre-C-8 *output key* can be watched by an account that owns it,
  which is the wallet-account case above.)

The node's wallet derives a fixed number of accounts (four in this build), so one node serves four
wallet accounts plus up to 32 watch keys. Deriving addresses on demand is W-5/W-2;
`docs/EXCHANGE-INTEGRATION.md` §3.2 states the current limitation.

The cost of watching is paid per block, not per poll: one hint check per hinted output per watched
address (0.07 ms measured for the cheap ML-KEM filter), plus one ownership check once per payment
(one matrix-vector product; cached by output id). A block is scanned once as it is applied.

---

## 7. What a merchant should do with each event

The state machine the events describe:

```text
             payment.confirmed (final=false)
 pending ────────────────────────────────────► confirmed (provisional)
                                                   │
                       confirmations >= 100        │        block replaced
             payment.finalized (final=true) ◄──────┴──────► payment.reorged
                       │                                        │
                       ▼                                        ▼
                    credited                                  reverse
                    released                                  the credit
```

* **Journal before acting.** Store `(payment_id, event_id, txid, vout, height, block_hash,
  confirmations, amount_atoms, account/label)`. `block_hash` is what lets you match a compensation
  to a credit without trusting event ordering.
* **Credit with a hold at confirmation, release at finalization** (or wait for `final: true`
  entirely). The confirmation policy in `EXCHANGE-INTEGRATION.md` §5 applies unchanged; the
  webhooks just deliver the transitions instead of you polling for them.
* **On `payment.reorged`: reverse the credit** for `compensation_for`/`payment_id`, and treat the
  payment as not made. If the same `payment_id` is confirmed again later (transaction re-mined on
  the winning branch) it is a new confirmation and a new credit decision.
* **Poll as reconciliation.** Webhooks are push, and push can be missed (the outbox bound, or a
  consumer bug). Polling `GET /rpc/v1/accounts`/`history` on a slow schedule is still the
  authoritative reconciliation, and is mandatory if you credit large amounts or handle customer
  funds. The polling contract is `docs/EXCHANGE-INTEGRATION.md` §4 and §6.
* **Treat `finality_breach: true` as an operator incident.** It means a payment this node called
  final is not on the chain it now holds -- a restored/replaced data directory, not a normal reorg.
  Stop and escalate; do not "fix" it by pointing the node at another peer.

---

## 8. What the indexer does not report (and other honest limits)

* **No spends.** It reports outputs paying a watched address, not when a note is spent. Outgoing
  spends of your own wallet have no event; use `/rpc/v1/history`/`accounts` for those. (The chain
  cannot reveal which note a ring signature spent -- that is the anonymity working as designed.)
* **No mempool / 0-conf events.** An event means "in a block this node accepted". A mempool
  sighting is never an event, for the same reason it is never a credit in the polling guide.
* **No coinbase / block rewards.** Only transaction outputs are scanned. A mining node pays the
  block reward to its own wallet key with no transaction; those outputs are not events (they are
  also immature for `COINBASE_MATURITY = 100` blocks). Do not use webhooks to account for mining
  income.
* **Amounts are public.** Every value, fee and transaction id in an event is readable by anyone on
  the chain (`docs/DECISIONS.md` D9). The privacy this chain does have is sender anonymity in a
  1,024-key ring and unlinkable recipients; it is not amount privacy, and a webhook does not add
  any.
* **One consumer.** `webhooks.json` posts to one URL. Fan-out, filtering, retries with a dead-letter
  queue and subscription management are the consumer's (or a broker's) job.
* **No compression, no batching.** One event per HTTP request. That is deliberate at this scale and
  for this schema version; the delivery worker is a small bounded loop, not a queue service.
* **State is a separate file, not a chain format.** `webhooks-state.json` holds the outbox, the
  tracked payments, the remembered hashes of the last `REORG_WINDOW` (400) blocks, the delivery
  counters and the indexed tip. It is versioned; an unknown version is a startup refusal. Deleting
  it re-primes the indexer at the current tip and loses anything undelivered.
* **`final` is weak subjectivity.** Stated three times because it is the single most dangerous
  misreading available: `FINALITY_DEPTH = 100` blocks at a 120 s target is ~3.3 hours, it bounds
  what this node will reorg, and it is not a proof that the chain cannot be rewritten by a party
  with more work. See `docs/FINALITY.md`.

---

## 9. Reference

* [`radix_testnet/webhooks.py`](../radix_testnet/webhooks.py) -- the implementation.
* [`docs/EXCHANGE-INTEGRATION.md`](EXCHANGE-INTEGRATION.md) -- the polling contract this pushes.
* [`docs/FINALITY.md`](FINALITY.md) -- `FINALITY_DEPTH`, weak subjectivity, what is not final.
* [`docs/W-5-VIEW-KEYS.md`](W-5-VIEW-KEYS.md) -- watch keys, what they can and cannot do.
* [`docs/DECISIONS.md`](DECISIONS.md) §D2/§D9 -- amounts are public.
* [`docs/FAUCET.md`](FAUCET.md) -- the other opt-in node service, whose opt-in/config/fail-closed
  shape this follows.
* `tests/test_testnet_webhooks.py` -- the executable contract: the confirmation, the reorg
  compensation (fabricated and through a live `sync_from`), finalized-never-reversed, stable ids
  across retries, HMAC verification, restart resumption, the outbox bound, and the slow-consumer
  measurement.
