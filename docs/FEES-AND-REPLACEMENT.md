# Fees, replacement (RBF), cancellation, history and labels (PLAN W-8)

> **TESTNET - NO VALUE - NO SECURITY CLAIM.** This document describes a research harness.
> There is no fee market here, and this document does not pretend there is one.

PLAN W-8 asks for "fee estimation, RBF/cancel, history and labels, confirmation UX", with
*a stuck transaction can be replaced* as the testable core. This document states what the chain
actually does, what replacement can and cannot do, and which parts of the item are done.

---

## 1. What actually determines inclusion (read this before "fee estimation")

**Inclusion is decided by being in the mempool when a block is mined, and by nothing else that
a sender controls. It is not decided by the fee.**

The code path is small and there is no hidden auction in it:

* `Chain.mine()` takes `Chain.pending_transactions()`, which is **every** entry in the mempool,
  ordered by `transaction_id` (`chain.py`, PLAN L-2). A block is a function of the set of
  transactions it holds, not of the order they arrived.
* The miner does not select by fee. There is no priority queue, no fee-rate ranking and no
  "next block" versus "later block". The mempool cap is `MEMPOOL_MAX = 64` and the block
  transaction cap is `MAX_TRANSACTIONS = 256`, so at this scale the whole pool fits in one block.
* The fee is used in exactly two places:
  1. **Admission floor.** `MIN_FEE_ATOMS = 1`: a fee below it is refused (`admit`). This stops
     a free transaction, which is a denial of service with extra steps.
  2. **Eviction when the pool is full.** If the mempool already holds `MEMPOOL_MAX` entries, a
     new one is admitted only if its fee *rate* (atoms per canonical payload byte) beats the
     worst rate already queued, and it evicts that worst entry (`admit`). This is a capacity
     rule, not a market: it only fires at the cap and it cannot move an already-admitted
     transaction to an earlier block, because there are no earlier/later positions.

**Consequence, stated plainly:** raising a fee cannot make a transaction confirm sooner. If a
transaction is waiting, the only thing that confirms it is a block that includes it. The reason
to raise a fee in this chain is *policy* (a replacement must pay strictly more than the
transaction it supersedes) or *the miner's revenue*, not priority.

`GET /api/status` (and `/rpc/v1/status`) publishes this as the `fees` object, and `fees` prints
it; `recommended_fee_atoms` is the minimum, because paying more actually buys nothing today.
A "recommended fee" that implied an auction would be a lie, and a lie is worse than no estimate.

---

## 2. What "stuck" means in this chain, and which case applies

| Situation | What happened | What actually helps |
|---|---|---|
| No block is being produced (`auto_mine` off, nobody running `mine`) | The transaction is pending and would be included in the next block. | Mine a block (`mine`, or the GUI's "Mine mempool"). Raising the fee does nothing. |
| The tip moved and the transaction's signed anchor went stale | `_reconcile_mempool` **dropped** it (AUDIT-2 C-2). A transaction anchored to a block that is no longer the tip can never be mined. | Build the spend again against the current tip (`send`/`tx`). Its tag is free, so the new spend is accepted; there is **nothing to replace** because the old payload is no longer pending. |
| The mempool was full and a better fee rate arrived | The transaction was evicted (`admit`). | Submit it again if it still applies; its tag is free. There is nothing to replace. |
| Another block spent the same note (different payload) | The transaction is gone and its note is spent on chain. | Nothing. It is too late. |
| The transaction is pending but you want to change it, or take it back | It is still pending and anchored. | `replace`/cancel — this document, section 3. |

So "a stuck transaction can be replaced" is true **only for a transaction that is still
pending**. That is not a limitation of the implementation; it is what replacement means. A
dropped transaction is not replaced, it is re-created. A mined one cannot be replaced at all.

---

## 3. Replacement (RBF): what it is for, and the rules

### 3.1 What it does

`POST /api/replace` (loopback only) and `POST /rpc/v1/replace` (bearer token) take the id of a
pending transaction and a new transaction that **spends the same note(s)** with a **strictly
higher fee**. The old payload is evicted from the mempool and the new one takes its place; only
one of them can ever be mined, because they carry the same tags and a tag can be spent once.

Because the fee does not order inclusion, the replacement's real job is **replacing the
payload** — one of:

* **correct** a payment: same note, higher fee, smaller change, or a different recipient/amount;
* **raise the fee** for its own sake (the miner receives it, and it satisfies the replacement
  rule if you want to replace again later);
* **cancel**: pay the note back to the sender (section 4).

### 3.2 The rules, all enforced in `Chain.replace`

1. **The id must be pending in this node's mempool.** A transaction that is already mined is
   refused by name: *"too late to replace this transaction: it was already mined in block N"*.
   A replacement for a mined transaction would be a second spend of its tag, i.e. a double
   spend against the chain, not a replacement. An id this node does not have pending is refused
   as unknown (it may have been evicted or dropped; see section 2).
2. **The fee must be strictly higher.** Equal or lower is refused, naming both fees. There is
   no minimum increment beyond this; a higher fee is a policy statement, not a bid for priority.
3. **The tags must be exactly the same.** The tag is the double-spend key derived from the
   secret, so the same note produces the same tag. A different tag set is a different spend:
   while the original is pending, another transaction spending one of its tags would be a double
   spend, and one spending none of its tags is simply a new transaction (`tx`), not a
   replacement. Tag lists are compared, not just sets, so a shorter spend cannot shadow a
   longer one that shares one tag.
4. **The declared `input_values` must be unchanged.** A replacement pays a higher fee out of the
   same inputs, so its outputs are smaller; it does not change what is claimed to be spent.
5. **Every ordinary admission rule still applies**: the same anchor as the current tip, a
   balanced spend, ring members in the pool, and a verifying proof. The replacement is a real
   signed transaction, not an edit to the old one.
6. **The old payload is evicted and only one survives.** The replacement is admitted at
   exactly the pool size the old one occupied, so a replacement can never evict a third
   transaction to make room. `pending_tags` is derived from the mempool, so after the swap it
   names the new payload's tags only — there is exactly one pending claim on the tag.

A failed replacement changes nothing: the old payload stays queued and its tag stays pending.

### 3.3 What replacement does *not* do

* **It does not buy priority.** There is no priority to buy (section 1).
* **It does not resolve a conflicting pending claim across the network.** Since PLAN N-5 a
  replacement is relayed like any other transaction (inventory announcement, and a joining node
  can sync the mempool; see [GOSSIP.md](GOSSIP.md)), but a peer that still has the *original*
  pending refuses the replacement as a double spend: it has no way to know the two are the same
  spend being superseded, because the old id is not in the signed payload. A peer that has not
  seen the original accepts the replacement normally. Network-wide replacement still needs a
  signed replacement marker (not N-5), so replace on every node that matters, or treat RBF as
  "replace it in this node's queue".
* **It does not un-stick a dropped transaction.** A payload dropped for a stale anchor is no
  longer in the mempool, so there is no pending transaction to replace (section 2). Build it
  again with `send`/`tx`; the tag is free.

---

## 4. Cancellation: what it can and cannot be

A blockchain has no "unsend". Only a block spends a tag; a pending transaction has spent
nothing yet, so no node can honestly promise to retract it. In this chain the tag belongs to the
key (`T = A'·s`) and a replacement must spend the same tags, which leaves exactly one meaningful
cancellation:

> **Cancellation is a replacement that pays the note back to the sender.**
> Same note(s), same tags, strictly higher fee, one output: the whole input value (the sum of all
> inputs for a multi-input spend) minus the higher fee, paid to the sender's own meta-address (a
> fresh one-time key, so the returned funds stay spendable). If that replacement is mined, the
> original can never be mined (its tags are spent), and the value returns to the sender less the fee.

`replace --cancel --id TXID --fee N` builds it from the node's wallet. What it cannot promise:

* **There is a race.** Whoever mines first wins. If some other node mines the original first,
  the cancellation is refused as too late, and the payment went through.
* **You pay the higher fee either way** (if the cancellation is mined) — the fee is the price of
  trying.
* **It is node-local**, for the reason in section 3.3.
* **If the original was built from a note this wallet cannot spend** (a different wallet), this
  build cannot build the cancellation and says so; an externally built replacement can be
  submitted with `replace --tx`. A **multi-input** transaction this wallet built *can* be
  cancelled since W-1: the cancellation pays the sum of all its inputs back (less the higher
  fee), and `build_replacement` rebuilds every input from the original's tags.

---

## 5. Fee estimation: what is reported

There is no market to estimate, so the node reports the truth instead of a number that looks
like a market rate:

```json
"fees": {
  "atoms_per_unit": 100,
  "minimum_fee_atoms": 1,
  "recommended_fee_atoms": 1,
  "market": false,
  "inclusion": "every transaction in the mempool is included in the next block this node mines; a fee above the minimum does not buy priority, because there is no priority ordering by fee",
  "ordering": "transaction id, not fee (L-2); there is no fee auction",
  "mempool": {"size": 0, "maximum": 64, "eviction": "only when full, the worst fee rate is evicted"},
  "replacement": {
    "requires": "a strictly higher fee, exactly the same tags, and the same declared input values; the old payload is evicted and only one of the two can be mined",
    "why": "the fee does not determine inclusion here, so a replacement changes the payload (fee, outputs, recipient, or a cancellation back to the owner); it does not outbid another transaction",
    "cancel": "a cancellation is a replacement that pays the note back to the sender through their own meta-address, less the higher fee. A pending transaction cannot be retracted from the chain: only a block spends a tag, and until then nothing has been spent"
  }
}
```

Read it with `fees`. Paying more than the minimum is only useful to (a) pay the miner more,
(b) make the transaction eligible as the *predecessor* of a later replacement, or (c) match a
strictly-higher-fee requirement. It will not change when a block includes it.

When a real fee market is designed (PLAN E-1), this object is where the estimate will live; the
contract shape is additive, so a market can add fields without breaking a client.

---

## 6. History, labels and confirmation UX

### 6.1 History

`/api/history` and `/rpc/v1/history` entries now carry, in addition to the existing fields:

| Field | Meaning |
|---|---|
| `txid` | the full 64-hex transaction id (the existing `id` stays the 16-character short form) |
| `confirmations` | blocks on top of a confirmed transaction; `0` for a pending one |
| `label` | the operator's saved label, or `null` |
| `replaceable` | `true` only for a pending transaction still anchored to the tip |

Confirmation is about depth, not finality: the node's weak-subjectivity policy treats a block
as final after `FINALITY_DEPTH = 100` blocks, and `/api/status` → `finality` publishes the
current finalized height and hash. The GUI's history page shows the confirmations column and
says the depth in its subtitle. There is no proof-of-work finality; this is a node policy
(`docs/FINALITY.md`).

### 6.2 Labels

Labels are keyed by the **full** transaction id and stored in the node's `settings.json` under
`tx_labels`, so they survive a restart and are read back into every history entry:

```bash
python -m radix_testnet.cli label 1f3c0b2a4d5e6f70 "rent"       # 16-char id from `history`
python -m radix_testnet.cli label                                  # list
python -m radix_testnet.cli label 1f3c0b2a4d5e6f70 --clear         # remove
```

The short id is resolved against the node's own mempool and history, and an ambiguous prefix is
refused rather than guessed. A label is carried onto a replacement automatically, because the
transaction id changes and "the same payment, superseded" should keep its name. The label is
node-local metadata; it is not in the signed transaction and never appears in the chain or the
explorer.

### 6.3 Replacement UX

The GUI's History page shows a "Replace…" button on a pending, still-anchored transaction. Its
dialog offers a higher fee, an optional recipient/amount (a corrected payment), or a
cancellation with the recipient/amount left empty, and states the 60–120 s signing cost, the
race, and that raising the fee does not buy priority. `mempool` marks each entry
`replaceable` and how much a replacement must beat; `history` shows confirmations so a
transaction that is already buried is visibly not a replacement candidate.

---

## 7. CLI quick reference

```bash
# What does this chain actually do about fees?
python -m radix_testnet.cli fees

# Which transaction is stuck? (the short id is enough for --id)
python -m radix_testnet.cli mempool
python -m radix_testnet.cli history

# Cancel: pay the note back to this wallet, less the higher fee, if this wins the race.
python -m radix_testnet.cli replace --id 1f3c0b2a4d5e6f70 --cancel --fee 25

# Replace a payment: same note, corrected recipient/amount, higher fee.
python -m radix_testnet.cli replace --id 1f3c0b2a4d5e6f70 \
    --to gramm1... --amount 90 --fee 25

# Submit an externally signed replacement (wire object from spend_to_wire).
python -m radix_testnet.cli replace --id 1f3c0b2a4d5e6f70 --tx replacement.json

# Mine the replacement (or the old transaction, if it wins the race).
python -m radix_testnet.cli mine

# Name the transaction.
python -m radix_testnet.cli label 1f3c0b2a4d5e6f70 "rent"
```

`--id` accepts the full 64-hex id or a unique prefix (the 16-character short id `mempool` and
`history` print). The node resolves prefixes itself and refuses an ambiguous one.

---

## 8. What this item did *not* do

* **No fee market.** There is no auction, no priority, no dynamic minimum and no fee
  estimation in the market sense. That is PLAN E-1 and needs competing miners first. Reporting
  a "recommended rate" that did not exist would have been worse than not estimating; this
  document and the `fees` object say what is true.
* **No network-wide RBF.** A replacement is relayed like any other transaction since PLAN N-5
  (inventory announcement plus mempool sync; see [GOSSIP.md](GOSSIP.md)), but a peer holding
  the original will still refuse the replacement as a double spend, because the old id is not
  in the signed payload. Resolving that needs a signed/announced replacement marker, which N-5
  did not add.
* **Multi-input replacement is supported since PLAN W-1** (and was not when W-8 landed). The
  wallet finds every note whose tag the original publishes, refuses if it does not own all of
  them, rebuilds the same tag list and the same declared `input_values`, and raises the fee out of
  the change. `Chain.replace` had always accepted a multi-input replacement; only the builder was
  missing. An external wallet can still submit one with `replace --tx`.
* **No "cancel" guarantee.** Nothing can guarantee a cancellation wins the race against a miner
  producing a block; the honest interface says so before it signs.
* **No air-gapped/offline replacement workflow of the operator's own.** External replacement is
  accepted over the wire (`--tx`, `/api/tx`-style body), but there is no QR/offline signing
  (PLAN W-10).
* **No automatic re-creation of a dropped transaction.** A stale-anchor drop still requires the
  operator to send it again (`send`/`tx`); the node reports why and `mempool` says
  `not replaceable`.

---

## 9. Tests

* `tests/test_testnet_rbf.py` — the rules, adversarially: lower/equal fee refused and the
  original untouched; different tags refused as a different spend; changed inputs refused;
  replacing an already-mined transaction refused as too late; two replacements of one original
  cannot both be accepted; a replacement can itself be replaced; only one payload and one
  pending tag survive; the node routes (`/api/replace`, `/api/replace` over a wildcard bind,
  `/rpc/v1/replace` with and without a token); the CLI commands; fee policy; history
  `confirmations`/`labels`/`replaceable`; the wallet's replacement/cancellation builder,
  including the multi-input replacement/cancellation added by W-1.
* `tests/test_consensus_audit2_mempool.py` — the pre-existing mempool invariants (pending tags
  derived from the mempool, stale anchors dropped, admission still refuses a double spend).
* `tests/test_testnet_mempool.py` — admission floor and full-pool eviction.
