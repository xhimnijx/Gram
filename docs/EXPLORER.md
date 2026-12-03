# A-3 — Block explorer and explorer API: what it may show

**Status:** implemented. This document is the *policy*, written before the code, because on this
chain the policy is the feature. The explorer is the page at `/explorer`; the API is the five
`/api/explorer/...` routes listed in §7. The executable form of every claim here is
`tests/test_testnet_explorer.py` and `tests/test_testnet_explorer_privacy.py`.

> Research prototype. **TESTNET — NO VALUE — NO SECURITY CLAIM.**

---

## 1. The tension, and the rule that resolves it

The product is a private payment system: outputs are paid to one-time keys, a meta-address never
reaches the chain, and amounts are meant to be hidden (`docs/PAPER.md` §8 records how much of
that is still open). An ordinary block explorer — list every output, every amount, every address,
and index them so they can be joined — would undo exactly the work the rest of the tree is doing.
The explorer is the easiest place in the system to accidentally publish the ledger as a database.

The rule this implementation is built on:

> **The explorer may publish what the chain already publishes as *consensus metadata*.
> It must not derive, index, join or render anything that turns public bytes into a link.
> Where the chain itself leaks something, the explorer says so instead of implying it is safe.**

That is why "the explorer does not show amounts" is *not* a privacy claim, and this document does
not make one. It is a data-model commitment: the explorer has no amount field, no recipient
field, no address index and no output key. When C-1 closes and amounts really are hidden, the
explorer needs no change. Until then, §5 says what the chain leaks.

Three documents set the boundary:

- `docs/PAPER.md` §8 — the honest limitations (one-time addressing partially built, range
  constraint not wired into the wallet, amounts carried in the clear). An explorer may not
  present any of these as finished.
- `docs/C-10-CONSTANT-TIME.md` — the verifier is public-data-only, so read paths have no
  secret-dependent timing surface. The explorer adds **no signing and no scanning**, and that is
  deliberate: a view-key scan on the address page would be both a denial-of-service lever and an
  ownership-timing oracle (§6).
- `radix_testnet/stealth.py`'s docstring — the single clearest statement of what one-time
  addressing hides (which address received a note) and what it does not (`T_K` is published; a
  stealth payment's presence is visible; a view key links everything).

---

## 2. The decision table

`Yes` under "on chain" means an observer with a node can see it today. "Explorer" is what this
API chooses to serve, and the *why* is the policy.

| Datum | On chain? | Explorer? | Why |
|---|---|---|---|
| Block height, hash, previous link, anchor | yes | **yes** | Consensus metadata; a block is identified by these. |
| Block timestamp | yes (miner-supplied) | **yes** | Needed to browse a chain. Not trusted wall-clock time; see §5. |
| Target, version, nonce | yes | **yes** | Proof-of-work metadata. |
| Transaction count, block size, proof sizes, envelope version, hint count | yes | **yes** | Cost and shape of the chain, not its contents. |
| Transaction id | derived from the payload | **yes** | Public identity; it covers the payload without revealing it. |
| Fee | yes | **yes** | Public by design: the miner is paid it, and the economics are public. Hiding a fee would not make a transfer private. |
| Transaction root, state root | in the header | **yes** | Public commitments over public data. They are hashes; they link nothing. |
| Supply accounting (notes ever, minted, spent, burned, treasury, circulating, `consistent`) | yes; already in `/api/status` | **yes** | Aggregate figures already published, with the accounting caveat stated (§5). |
| The D2 privacy claim (`mode`, `confidential`, `ring`, `claim`) | already in `/api/status` | **yes** | The explorer shows the same report so it cannot advertise a confidence the proof does not provide. |
| **Per-transaction amounts** | **yes, today** (C-1 open) | **no** | Target model hides them; the explorer's data model must not depend on a temporary leak. This is not protection — see §5. |
| **Recipient linkage** (which output pays which address) | no | **no** | Outputs are one-time keys + sealed ML-KEM hints; only a view key links them. The explorer does not serve note keys or hints, and does not host a scan service. |
| **Ring membership / which note a spend consumed** | ring indices are on the wire; the real member is hidden by the proof | **no** | The explorer serves ring *size* (a protocol constant), not ring indices, and never a guess. Publishing an indexed ring table would invite the false reading "the ring shows where the money went". |
| Note keys (`key`), hint bytes | yes | **no** | Public bytes, but serving them builds the output dataset a view-key holder can link. Expensive too: a key is thousands of integers. |
| Tags (key images), signatures | yes | **no** | Published for double-spend detection and verification; the explorer does not need them to browse, and does not re-publish them as a correlate-able set. |
| Coinbase recipient key | yes (a literal key, reused while W-2 is open) | **no** — `has_coinbase` only | The chain links a miner's rewards to one key today. The explorer does not turn that into a reward table; it also does not pretend the key is hidden (§5). |
| **Any per-address total** | **not computable** | **no** | §6: a chain-side "balance of this address" would be a fabrication and a privacy break. The API returns `answer: "not_computable_from_chain"` instead. |
| Mempool contents | node-local | **no** | A per-node pending set is not chain data, differs per node, and publishing it would create a public set of unconfirmed spends. The explorer browses the confirmed chain only. |
| Local wallet reports (own accounts) | no — local state | **loopback only**, labelled | §6: shown on the address page only when the listener is bound to loopback, exactly like `/api/send` (A-2). Never presented as chain data. |

The machine-checkable version of this table is `radix_testnet/explorer.py::NEVER_SERVED`: a
recursive test walks every successful response and fails if any field with one of those names
appears. Counts are named `input_count`, `output_count`, `signature_count`, `proof_bytes`,
`fees` — metadata, not contents.

---

## 3. What the API serves, and why each line is safe

### Block list and block detail

`GET /api/explorer/blocks?limit=&before=` and `GET /api/explorer/block?height=|hash=`.

A block summary is the header: `height`, `hash`, `previous`, `anchor`, `timestamp`, `version`,
`nonce`, `target` + `target_hex`, `transaction_count`, `fees`, `proof_bytes`, `size_bytes`,
`has_coinbase`, `genesis`, `final`, `transaction_root`, `state_root`.

None of these is a transaction *content*. The commitments are hashes; a hash of a payload is not
a link to the payload's meaning. `fees` is the sum of public fees. `has_coinbase` exists because a
block that pays nobody is a real condition (the testnet mines empty blocks without a miner key);
the key itself is not served.

### Transaction detail

`GET /api/explorer/tx?id=<64 hex>`.

A transaction is served as an **envelope**: `id`, `fee`, `input_count`, `output_count`,
`ring_size`, `signature_count`, `proof_bytes`, `size_bytes`, `envelope` (wire version),
`hinted_outputs` (how many outputs carry a C-8 hint), `status`, the containing block and
`confirmations`.

Why this is not an amount leak *in the target model*: it contains no value, no key, no ring, no
tag. Why it is not one *today*: it does not contain them, but that does not matter — the chain
still publishes them to anyone with a node (§5). The envelope fields themselves are public
metadata: the proof size is what the chain costs, the counts are how the transaction is shaped,
the fee is the miner's revenue, `hinted_outputs` is the one property C-8's stealth docstring says
is visible anyway ("a chain observer sees that *a* stealth payment happened").

`hinted_outputs` deserves one sentence: it is a count, not a link. It says the envelope used
one-time addressing. It does not say for whom, and it is already derivable from the wire payload.

### Search

`GET /api/explorer/search?q=` resolves, in order:

1. a **decimal block height** (at most 10 digits);
2. a **block hash** (64 hex, or a unique prefix of at least 16 hex characters);
3. a **transaction id** (same rule).

The 16-character minimum exists because `/api/history` and `/api/mempool` print ids truncated to
16 hex characters (64 bits); without prefix search the explorer could not resolve the ids the rest
of the node hands out. A prefix that matches more than one object is a `409` with a candidate
list, never a silent pick: a wrong answer on a privacy explorer is worse than an error.

A search never resolves a pending transaction (see the mempool row above).

---

## 4. Why the explorer does not serve the transaction contents

Even where the chain publishes a byte, serving it through an indexable API is a separate act with
separate consequences. The reasons, grouped:

1. **It would be a permanent dataset, not a temporary view.** Chain files are rotated, and nodes can
   now run in pruned mode (`docs/S-5-PRUNING.md`: block bodies below a horizon are dropped, so a
   pruned node's explorer cannot even show the transactions of old blocks), but a public explorer
   API becomes a durable, queryable copy. A leak that the chain has today is one the explorer would
   preserve indefinitely.
2. **It would be a join surface.** Amounts + recipients + ring membership + output keys, served
   together and indexed by address, is exactly the "database of everything" that defeats the
   privacy model. The `NEVER_SERVED` list is the boundary, and the address endpoint has no
   `balance` field at all rather than a `null` one a client could misread.
3. **It would lock the explorer to today's wire format.** The target model hides amounts (C-1)
   and partially builds one-time addressing (C-8). An explorer whose schema depends on
   `input_values` or `outputs[].value` would break — or would force the chain to keep leaking —
   when those land. The metadata schema here is stable across that change.
4. **The API's job is browsing, not proving.** Inclusion, proof verification and supply audit
   belong to a verifier and to S-6's chain tooling. An explorer that tried to be one would invite
   trust it cannot support (§10).

---

## 5. Where the chain itself already leaks — stated, not smoothed over

An explorer that hides these facts while the chain publishes them would be security theatre.
The honest position is that the explorer **declines to amplify**, and the chain remains the
problem:

1. **Amounts are public today.** `GET /api/status` reports `privacy.mode = "public-amounts"`,
   `confidential: false`, with the claim text "transaction amounts are public until the
   value-binding construction is complete". `chain.spend_to_wire` emits each output's `value`, each
   spend's `input_values`, and the `fee` in the clear. `docs/CONFIDENTIAL-TRANSACTIONS.md` is a
   plan, not an implementation; `docs/PAPER.md` §8 says the range constraint is in the proof but
   the wallet does not use it, and "the amounts a wallet actually spends are still carried in the
   clear." **Anyone with a node reads the amounts of every explorer transaction today.** The
   explorer not serving them protects nothing yet; it is a commitment for the day that changes,
   and the page states this explicitly rather than implying safety.
2. **A view key links a wallet's outputs.** Given the viewing key, a hint can be tested and the
   per-note shift derived (`stealth.py`; `PRIVACY-MODEL.md` G3). That is Monero's own leakage and
   is accepted by the design; it is a disclosure, not a break.
3. **A stealth payment's presence is visible.** A note carrying a hint announces that one-time
   addressing was used, though not for whom. The explorer exposes a count, which is the same
   fact.
4. **The tag image `T_K` is published** (D5). It gives an observer one linear equation about the
   shift `T - T_K = A'·delta`, which does not yield the short shift without solving SIS, but it is
   a leak that an unpublished `T_K` would not have. `stealth.py` records this rather than hiding
   it.
5. **The ring is public; only the real member is hidden by the proof.** Ring indices and tags are
   in the wire payload. The sender-anonymity claim is "within a 1024-member ring", and the early
   chain's ring pool is dominated by deterministic decoys, so the effective anonymity set is the
   protocol's, not the network's. `PRIVACY-MODEL.md` G4 already says this.
6. **Plain (pre-C-8) addresses are linkable by construction.** They are the note key itself; the
   wallet keeps accepting them so old funds are not orphaned (`wallet.py`). A payment to a plain
   address is not unlinkable, and the explorer's address page says so.
7. **Mining rewards are paid to a literal, reused key** (W-2 is open: a coinbase note is paid to
   a literal key, so two rewards to one key share it). The chain links a miner's rewards to one
   key; the explorer shows `has_coinbase` and not the key, which hides nothing from a node and
   refuses to build a public reward ledger.
8. **Timestamps are miner-supplied.** They are bounded (`median_time_past`, `FUTURE_DRIFT`) and
   are not wall-clock truth. A block page shows them because a chain needs a clock, not because
   they are trusted.
9. **Finality is weak subjectivity.** `FINALITY_DEPTH = 100` is node policy, not proof-of-work
   finality. The explorer shows *this node's* chain; above the finalized height a heavier chain
   can replace history. Blocks and transactions are labelled with their depth but never with a
   stronger claim.
10. **The explorer itself is a trust surface.** It renders what the node's chain contains and does
    not independently verify proofs or work. A lying or compromised node lies through this page.
    The API exposes no proof-verification service (S-6's chain tool is the verifier).
11. **The code's own accounting is not a value proof.** The supply block's `consistent` flag
    means the accounting identity holds. A spend that lies about its input value would keep the
    identity true, because the same lie is on both sides — which is why PLAN P0-1 bound value to
    notes in the verifier rather than relying on this identity. Since P0-1 the real verifier
    refuses such a spend, but `consistent: true` is still an accounting fact, not a soundness
    proof (a lie smuggled past a stubbed or broken verifier would still balance the books).
12. **Aggregate metadata is still metadata.** Transaction counts, fee levels, block cadence and
    the mined/empty pattern are visible — any block explorer publishes them. The explorer does not
    join them to identities, and cannot: no address index exists.

Not covered at all by this document: network-level metadata (who submitted what, over which peer,
at what time), which `docs/C-17-STRUCTURAL.md`, `docs/C-10-CONSTANT-TIME.md` and the p2p code
cover separately. A browser fetching this page tells the node's log nothing (`log_message` is
disabled for reads), but the transport does.

---

## 6. The address page: the dangerous one

`GET /api/explorer/address?address=<text>`.

An address page is where an explorer most naturally lies, because "balance" is the obvious thing
to show and it is exactly the thing that cannot be computed. The decision:

### 6.1 Format validation is local and definitive

The text is parsed as either a C-8 **meta-address** (`stealth.MetaAddress.parse`: network token,
strict length, version byte, checksum, canonical payload, ML-KEM-768 viewing public key) or a
**plain address** (`address.parse_address`: network prefix, version, strict length, checksum,
canonical base64url). Malformed text is a `400` carrying the parser's own reason ("checksum
mismatch", "this is a testnet address…", "wrong length", …). Validation is a statement about the
text, not about the chain.

### 6.2 The chain answer is always `not_computable_from_chain`

```json
"chain": {
  "answer": "not_computable_from_chain",
  "computable": false,
  "reason": "…",
  "linkable_only_with": "the viewing key"      // or "the note key" for a plain address
}
```

There is **no `balance`, no `notes` and no `outputs` field** in the chain object — not even
`null`. A `null` would be read by a client as "zero" eventually; the absence plus a machine-
readable `answer` is the refusal.

Why it cannot be computed:

- **Meta-address.** The chain stores one-time output keys and sealed ML-KEM hints. The
  meta-address itself never appears; `P = A·(k + XOF(S))` and `T = T_K + A'·delta` can only be
  tested by a party that can decapsulate the hint and derive `delta` — the view key. A chain-side
  balance would have to invent the link. The wallet holding the view key is the only place the
  total exists.
- **Plain address.** The chain *does* show outputs paid to the key (the key is the address). But
  their sum is what was ever **received**, not a spendable balance: spending is recorded as a tag
  derived from the note, not as a link to the note, so the chain cannot subtract what was spent.
  Presenting the received-sum as a balance would overstate what the chain knows; indexing it
  would build the address→notes index that one-time addressing exists to prevent.

### 6.3 The local wallet view may be shown, under conditions

The address endpoint *may* show what the wallet itself reports — but only when both hold:

1. the address is one of **this node's own wallet accounts** (matched against the account's
   meta-address or its legacy plain address), and
2. the listener's actual socket is bound to **loopback**, checked at request time from
   `server.server_address`, the same way A-2 checks `/api/send`.

Then the response carries:

```json
"wallet": {
  "available": true,
  "source": "this node's wallet (local state, NOT the chain)",
  "matched": "meta-address",
  "account": {"index": 0, "name": "Account 1", "balance": 4000,
              "notes": 1, "spent": false}
}
```

This is the only `balance` an explorer response can contain, it is labelled as local state, and
it is withheld entirely on a network bind:

```json
"wallet": {"available": false, "reason": "the local wallet view is served only on a loopback listener…"}
```

Why the loopback rule: the API is unauthenticated. `/api/accounts` already exposes the node
wallet on any bind (pre-existing; A-3 does not change it), but the explorer must not add a second
route that does the same, and the A-2 rule is the local codebase's line for "this is private to
the machine that owns the wallet". On loopback the operator is the intended caller; the existing
GUI already shows the same numbers.

Why no scan: computing the wallet view by scanning at request time would run ML-KEM decapsulation
plus lattice checks (~130 ms per output per account, ~0.2 ms per decapsulation — `SCAN COST` in
`stealth.py`), which is a denial-of-service lever on a GET route and a timing oracle for "is this
address ours" if ever served off-loopback. The wallet view reads the wallet's already-scanned
state (`account.notes`, `account.balance`, the cached spend tag), the same data `/api/accounts`
serves.

### 6.4 The summary

| Address kind | Format answer | Chain answer | Wallet answer (loopback, own) |
|---|---|---|---|
| malformed | `400` with the parser's reason | — | — |
| valid meta-address | valid, kind, network, version, length | `not_computable_from_chain` (view key) | `available: true`, local state |
| valid plain address | valid, kind, network, version, length | `not_computable_from_chain` (received ≠ balance) | `available: true` (legacy path) |
| valid meta-address, not ours | valid | `not_computable_from_chain` | `available: false`, no wallet holds the key |
| any on a network bind | valid | `not_computable_from_chain` | `available: false`, reason names A-2 |

---

## 7. The API, precisely

All routes are **GET**, read-only, on the unversioned `unauthenticated /api` GUI surface, behind the existing Host-header guard (DNS-rebinding pages cannot read them). The page is `/explorer`.

| Route | Parameters | Success | Errors |
|---|---|---|---|
| `/explorer` | — | `200 text/html` (self-contained page, no build, no dependency) | page missing on disk → `500` |
| `/api/explorer/blocks` | `limit` (1–100, default 20), `before` (exclusive height, default tip+1) | `200 {"chain": …, "blocks": […], "page": {…}}` | `400` bad number/limit |
| `/api/explorer/block` | exactly one of `height` (decimal) or `hash` (64 hex) | `200 {"block": {…, "transactions": […]}}` | `400` neither/both/malformed, `404` no such block |
| `/api/explorer/tx` | `id` (64 hex) | `200 {"transaction": {…}}` | `400` malformed/missing, `404` not in a confirmed block |
| `/api/explorer/search` | `q` (height, block hash, or txid/prefix ≥16 hex) | `200 {"query", "kind": "block"|"transaction", "match", "block"|"transaction"}` | `400` not a height/hash/id, `404` no match, `409` ambiguous + `candidates` |
| `/api/explorer/address` | `address` | `200 {"address", "format", "chain", "wallet"}` | `400` malformed address/missing parameter |

Error bodies are `{"error": "<reason>"}` (plus `candidates` on `409`), matching the rest of the
`/api` surface. Every value is validated in `radix_testnet/explorer.py`; `node.py` only dispatches
and maps `ExplorerError.status` to the HTTP status.

`chain` in the block list is the aggregate summary: `height`, `tip`, `blocks`, `mempool`,
`supply` (from `chain.total_supply()`), `finality` (depth, finalized height/hash, policy) and the
D2 `privacy` report copied from `Node.status()` — one source of truth for the claim.

The block-list response is paged by height, not by an opaque cursor: the chain is a linear height
range, `before` is a number an operator can see in the URL, and `/api` is deliberately not the
A-1 pagination contract.

### Response fields that are deliberately absent

`NEVER_SERVED` (in `explorer.py`, used by the privacy tests): `value`, `values`, `amount`,
`amounts`, `balance`, `balances`, `input_values`, `ring_indices`, `tags`, `signatures`,
`signature`, `key`, `keys`, `hint`, `hints`, `outputs`, `inputs`.

The one sanctioned exception is the loopback wallet view in §6.3, whose `account.balance` is
local state; the test allows it only in that subtree, only for this node's own address, only on a
loopback listener.

---

## 8. The page

`GET /explorer` serves `radix_testnet/static/explorer.html`: one file, no build step, no new
dependency, no external asset, matching the existing wallet GUI's palette and layout. It renders
the overview, the block list (with "load older"), block detail, transaction detail, search,
address lookup and a Policy view that restates this document in the UI. Hash routes
(`#/block/<height>`, `#/tx/<id>`, `#/address/<addr>`, `#/policy`) keep every view linkable
without a round trip.

The page does not fetch `/api/status` or any wallet route: it asks only the explorer endpoints, so
opening the explorer cannot render the node's wallet. The wallet view on an address page is the
one exception, and it is the server that decides (loopback-gated), not the page.

The footer and the transaction page state the two things a reader must not miss: metadata only,
and amounts are public on today's chain.

---

## 9. Security posture of the routes

- **Read-only.** Every route is a `GET`; `STATE_CHANGING_ROUTES` is derived from `RPC_ENDPOINTS`
  and none of these is in it, so a `POST` to an explorer path is `404` after the bounded body
  read. There is no CSRF surface: a cross-origin page can *read* nothing, because the Host guard
  refuses it, and there is nothing to write.
- **Host guard.** The routes are dispatched after `Handler._host_allowed()`, like every `/api`
  route, so a DNS-rebinding page cannot read them (tested).
- **The A-2 rule, extended honestly.** The explorer's chain metadata is served on any bind: it is
  read-only public chain data, the same class as `/api/status` and `/api/blocks`, and an explorer
  that only worked on loopback would be local-only by accident. The **wallet view** is the local
  state, so it is loopback-gated on the same actual-socket test as `/api/send` (tested with a
  wildcard-bound server).
- **No new wallet exposure.** The page does not call wallet routes and the address endpoint adds
  no balance on a network bind. Pre-existing `/api/accounts` exposure is unchanged by A-3 and is
  recorded in §5 rather than fixed here: the authenticated path for remote clients is A-1's
  `/rpc/v1` (bearer token), and leaving `/api/accounts` legacy-exposed is a deployment decision,
  not an explorer change.
- **Bounds.** Block pages are capped at 100; search work is bounded by the chain size (see §11);
  address parsing is strict and length-checked by the parsers; no route runs the prover, the
  verifier or a scan.

---

## 10. Tests

- `tests/test_testnet_explorer.py` — the API: page served and self-contained; block list order
  and pagination; block by height and by hash; transaction detail from a confirmed block; search
  by height, full hash, txid and 16-character txid prefix; every malformed/absent/unknown case
  (`400`/`404`/`409`); `GET`-only and Host-guard behaviour; the route inventory.
- `tests/test_testnet_explorer_privacy.py` — the negatives: no response contains any
  `NEVER_SERVED` field; no amount appears in a block or transaction; the address endpoint returns
  `not_computable_from_chain` and **no `balance` key at all** for a foreign address; the local
  wallet view appears on loopback and is withheld on a wildcard bind; the page states that amounts
  are public today; the A-2 suites still pass.
- The two suites A-3 must not break: `tests/test_testnet_rpc_hardening.py` and
  `tests/test_testnet_rpc_send_binding.py` (46 tests).
- Because the explorer routes join the same listener and the same `RPC_ENDPOINTS` inventory as
  A-1, the A-5 mapping test (`tests/test_testnet_cli.py`) and A-1's own suites
  (`test_testnet_rpc_auth.py`, `rpc_contract.py`, `rpc_limits.py`, `rpc_tls.py`,
  `test_testnet_cli_token.py`) are run with them before A-3 is claimed done.

---

## 11. What this does not do

- **No index.** Search, block lookup and transaction lookup scan the in-memory chain. At testnet
  size that is a fraction of a request; S-3's indexed note set is the right home for an index, and
  a second one maintained by the explorer would be a second thing to get wrong. Stated cost:
  `O(chain)` per search — acceptable for a prototype, not for a mainnet explorer.
- **No mempool browsing.** Deliberate (§2); a per-node unconfirmed set is not chain data.
- **No proof verification or inclusion proofs.** The explorer reports what the node's chain holds;
  S-6's `scripts/chain_tool.py` verifies. A browser cannot verify a lattice proof anyway.
- **No versioned explorer API.** The explorer is on the unversioned, unauthenticated `/api`
  GUI surface, which is where the existing GUI lives. A-1 already ships the versioned,
  authenticated `/rpc/v1` contract (`docs/RPC.md`) for external clients; the explorer routes are
  deliberately not in it, because adding routes to that frozen contract is an A-1 change, not an
  A-3 one, and a browser page cannot carry a bearer token anyway. If an external explorer API is
  wanted, it belongs in the A-1 contract, not in a second ad-hoc surface bolted onto `/api`.
- **No address index and no scan service.** By design, not by omission.
- **No reorg/live-update UI.** The chain has no reorg handling of its own (fork choice replaces a
  whole chain by replay); the page fetches on navigation, and a refresh shows the current tip.
- **No privacy claim.** This document is explicit that amounts leak today. A-3 is "browsable", not
  "private".
