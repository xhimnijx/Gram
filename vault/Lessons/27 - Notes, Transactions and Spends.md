---
title: Notes, Transactions and Spends
tags: [lesson, module-5]
---

# 27 - Notes, Transactions and Spends

## What you will be able to do

- Define a **note** as a triple $(key, value, hint)$ and explain why the chain never deletes one.
- Write down the **canonical note frame** and say which bytes the key, value and hint contribute.
- Describe a **transaction** as inputs + outputs + fee + anchor and say what each input carries.
- Explain why the wire carries **no statement, no class bits and no proof rings**, and why the verifier re-derives them.
- Show that transactions must balance, and how **tags** — not deletion — prevent a double spend.
- Explain why **canonical encoding is consensus**: the id, the transaction root and the block hash are functions of the payload bytes.

## Before you start

You need [[16 - One-of-Many Without Saying Which]] (what a ring signature hides), [[17 - The Statement, the Tag and the Class Row]] (the matrix $[A; A'; 0]$ and the tag $T = A's$) and [[24 - The Class Row]] (how a declared value becomes a statement). Read the reference notes [[Transactions Outputs and Spends]] and [[The Wire Format]]. This lesson is the money layer on top of those proofs.

## Why this matters

Lessons 16–26 produce a proof that someone holds one of 1,024 keys and that the note opened holds exactly the declared value, without revealing which key. Money needs three more things: a way to say **where value sits** (a note), a way to **move** it (a transaction), and a way to stop it moving twice (a tag). If any are wrong, the proof is an impressive object attached to a system that loses money. This is where the course stops proving and starts accounting.

## The idea in one paragraph

A note is a public key with a number written on it, plus an optional lump of encrypted bytes that helps only the recipient. A transaction takes notes (the *inputs*), creates new notes (the *outputs*), pays the miner a *fee*, and names the block it was built against (the *anchor*). Each input carries a ring signature proving the spender holds it and a tag unique to the signing key. The chain checks that the numbers add up, that no tag has been used, and that every proof verifies; then it stores the new notes and keeps the tag forever. Nothing is deleted, because the signature deliberately does not say which note died — "unspent" is tracked by tags, not by removal.

## A note is (key, value, hint)

An `Output` in `radix_core/candidate_b/lattice/spend.py` has exactly three fields:

```python
@dataclass(frozen=True)
class Output:
    key: tuple[Poly, ...]   # k = 4 polynomials, the recipient's public key
    value: int              # a plain integer, in atoms
    hint: bytes = b""       # optional C-8 one-time-addressing material
```

`key` is a lattice public key: $k = 4$ polynomials of degree $d = 128$, 2,048 bytes encoded. `value` is public, in $[0, \text{MAX\_ATOM})$, where `MAX_ATOM` $= q // 2 = 2{,}147{,}483{,}168$. `hint` is the sealed material that lets a recipient recognise a one-time output; it is at most 2,048 bytes and is committed to the note, never carried beside it. There is no script, address type or expiry: "value sits at a key" is the whole ledger model.

## The canonical note frame

Before a note can be hashed it needs one spelling (`spend.py`, byte-for-byte consensus):

```
note_frame = SPEND_TAG || u16be(2048) || key_bytes || u16be(8) || u64be(value)
                          [|| u16be(len(hint)) || hint]        # only when a hint exists
SPEND_TAG  = b"radix/b/spend/v1"                               # 16 bytes
key_bytes  = encode(poly_1) || ... || encode(poly_k)           # 4 × 512 = 2048 bytes
```

`u16be(n)` is the byte length of the part that follows. An unhinted frame is $16 + 2 + 2{,}048 + 2 + 8 = 2{,}076$ bytes. A hint of the shipped size (1,088-byte ML-KEM-768 ciphertext + 1 type byte + 16-byte AES-GCM tag = 1,105 bytes) adds $2 + 1{,}105$, for 3,183 bytes. The empty-hint case is byte-identical to the pre-hint format so old hashes stay valid ([[The Wire Format]]).

The note's identity is $\text{output\_id} = \mathrm{SHA256}(\text{note\_frame})$, which the state root commits to (Lesson 28). The frame is also inside the signed message, so the ring signature covers the key, the value and the hint: a relay cannot strip a hint without invalidating the proof.

## A transaction is inputs + outputs + fee + anchor

`radix_testnet/tagged.py::TaggedSpend` is the object; the wire form is in `chain.py`. The parts are: `anchor` (32-byte tip block hash), `input_values` (one declared value per input, in $(0,\text{MAX\_ATOM})$), `rings` (one ordered ring of 1,024 key references per input), `outputs`, `fee`, `signatures` (one tagged proof per input) and `tags` (one 512-byte tag per input). The anchor makes a spend non-replayable: it must equal the tip's block hash when the spend is admitted and applied, so a transaction built against one tip cannot be mined onto another. The input values are declarations, but P0-1b binds each one to a real note: the verifier derives a class bit per ring member from the anchor ledger and checks the adjusted statement, so a declaration the opened note does not hold has no witness.

A transaction carries at most **two inputs**. That is arithmetic, not policy: each input carries one 23,296-byte proof (the *tagged proof* budget figure is 23,808 bytes when the published 512-byte tag is included); `MAX_PROOF_BYTES` is 65,536; two proofs are 46,592 and fit, three are 69,888 and do not. `chain.max_inputs` derives 2 from the same constants, so wallet and node cannot disagree.

## What the wire carries — and what it deliberately does not

The version-6 envelope has **exactly eight fields**: `v`, `anchor`, `input_values`, `ring_key_hashes`, `outputs`, `fee`, `signatures`, `tags`. What is *not* on the wire matters as much:

- **No statement.** The ring statement is derived from the referenced keys, the declared values and the anchor ledger; accepting one from the transaction would let a relay choose what the proof is checked against.
- **No class bits or proof rings.** The $b_j \in \{0,1\}$ components on the zero row, and the value-adjusted members the signature binds, are derived from the anchor snapshot (Lesson 24) — never sent.
- **No keys.** A ring is 1,024 × 2,048-byte keys ≈ 2 MB. Rings travel as 12-byte truncated key hashes (96 bits, 16 base64url characters): 12,288 raw bytes and 16,384 JSON characters per input.

On a measured 2-in/2-out spend the envelope is **111,070 bytes**; about 30% is ring references and about 55% is the two proofs (base64url inflates both). A binary encoding of the same fields would be 74,800 bytes, but the shipped p2p body is JSON. A 1 MB block holds 9 such transactions, or 0.075 tx/s at the 120 s interval.

## Transactions must balance

$$
\sum_i \text{input\_values}_i \;=\; \sum_j \text{outputs}_j.\text{value} \;+\; \text{fee}.
$$

Both sides are integers over public values, checked outside the proof. The proof's job is narrower: it binds **each** declared input value to a note that really holds it. Two bounds close the arithmetic: every input value is in $(0,\text{MAX\_ATOM})$ — zero would make the value shift the identity, so any key could open — and every output value and the fee is in $[0,\text{MAX\_ATOM})$. Tags within one transaction must be distinct, or one key's value could be claimed twice while the tag set recorded it once. What is **not** here: amount hiding, range proofs, or a conservation proof over commitments. Amounts are public by decision D9 (Lesson 31).

## Tags prevent double spends

A ring signature hides which member signed, so the chain cannot know which output to delete. Instead each input publishes a tag $T = A' \cdot s$, where $A'$ is the $1 \times 13$ tag matrix and $s$ the secret vector. The tag is a function of the **secret**, not the note. The chain keeps every tag ever seen; a second transaction publishing a known tag is refused as a double spend, and tags are checked first because a stale anchor would otherwise mask the more specific complaint.

Two consequences are load-bearing:

1. **A key is spendable once.** One keypair, one tag. That is why the old wallet had four accounts and moved change between them; one-time addressing (Lesson 30) is the real fix, giving each note its own tag.
2. **The output set never shrinks.** `Chain.outputs` holds every output ever created; there is no unspent set and no pruning of notes. The tag is public but does not name its key without the proof, and cannot be forged without the secret (Lesson 21).

## Canonical encoding is consensus

Two nodes that disagree about bytes disagree about history:

$$
\text{payload bytes} \;\rightarrow\; \text{transaction id} \;\rightarrow\; \text{transaction root} \;\rightarrow\; \text{block hash}.
$$

The id is $\mathrm{SHA256}(\texttt{"radix/txid/v1"} \,\|\, \text{canonical\_json}(\text{payload}))$, where canonical JSON is `json.dumps(..., sort_keys=True, separators=(",", ":"))`. The transaction root is a Merkle root over the canonical JSON of the block's transactions, with leaves sorted by hash (so the root depends on the set, not the producer's ordering). A second spelling of one spend is a second id, a second root and a second block hash — a split over punctuation. Hence the strict rules: exactly eight fields (an extra field is refused), canonical unpadded base64url (one spelling per byte string), fixed lengths (a 12-byte reference is exactly 16 characters), and key-hash references rather than pool positions (a position depends on pool order; two nodes may hold the same keys in different orders).

One recorded dent: ring references are **not** in the signed message, so a relay can re-spell a reference to a member that adjusts to the same statement, changing the transaction id without touching the signature. It cannot change values, outputs, tags or state, and the spent tag still prevents a second spend — malleability, not a soundness break (`docs/CONSENSUS-SPEC.md` §15 note S).

## Fees, conceptually

A fee is atoms the spender gives the block's miner. The floor is **1 atom** (`MIN_FEE_ATOMS`); a free transaction is a denial-of-service with extra steps. Fees go entirely to the miner and are part of the signed message, so a relay cannot shave them.

There is **no fee market** in this revision. The next block a node mines includes every mempool transaction, and pending transactions are ordered by id, not fee: a larger fee cannot push a transaction past another because there is no queue to move in. The fee rate matters only when the 64-slot mempool is full, where the worst rate is evicted. Replacement (RBF) is real but is not an auction: it replaces a payload with the same tags and a strictly higher fee, so a payment can be corrected or cancelled while pending. When emission ends at block 1,000,104 (Lesson 28), fees become the miners' only revenue — that is when a real fee policy would have to exist.

## Worked example

**(a) Sizes.** Two 23,296-byte proofs = 46,592 raw bytes, about 62,123 characters of base64url JSON — the "55%" figure. Ring references: 2,048 entries × 12 = 24,576 raw bytes and 32,768 JSON characters — about 30% of 111,070. Total measured: **111,070 bytes**, inside D7's 120 KB row with 7.4% headroom.

**(b) The input limit.**

$$
2 \times 23{,}296 = 46{,}592 \le 65{,}536 < 3 \times 23{,}296 = 69{,}888.
$$

So `MAX_INPUTS = 2`. A wallet holding five notes needs about $\lceil 5/2 \rceil = 3$ spends to merge them.

**(c) Balance, on toy numbers.** Inputs 1,000 and 400 atoms; output 1,200; fee 7. Then $1{,}400 = 1{,}200 + 193 + 7$, so change is 193 and the spend balances. With two distinct keys there are two distinct tags; using one key for both inputs would publish one tag twice and be refused before the proof ran.

## Exercises

1. Compute the byte length of an unhinted note frame and of a note with a 1,105-byte hint, showing every field.
2. A transaction has one input declaring 500 atoms, three outputs and a 10-atom fee. What must the outputs sum to, and may one be zero?
3. Explain in two or three sentences why the wire does not carry the class bits, and what a relay could do if it did.
4. A 1 MB block fills with 111,070-byte 2-in/2-out spends. How many fit, what is the transaction rate at 120 s per block, and how does that compare with D7's 0.07–0.15 tx/s band?
5. The mempool holds 64 entries. A new transaction pays the 1-atom minimum and is 200,000 bytes; the cheapest existing entry pays 4 atoms and is 100,000 bytes. Compute both rates and say what `admit` does.
6. Run `python -m pytest -q -o addopts="" tests/test_testnet_multi_input.py tests/test_testnet_mempool.py` from `C:\Radix`. Report the pass count and name one rule the multi-input tests exercise that a single-input test cannot.

## Answers

1. Unhinted: 16 + 2 + 2,048 + 2 + 8 = 2,076 bytes. With the hint: 2,076 + 2 + 1,105 = 3,183 bytes.
2. Outputs sum to $500 - 10 = 490$. A zero-value output is legal; the sum, not each value, is fixed by balance.
3. The class bits are derived from the anchor ledger and the declared value, so an honest verifier computes them itself. If the transaction supplied them, a relay could choose the statement checked — for example stamp a planted key as class 0, which is the forger's move that broke P0-1. The verifier therefore derives, never accepts.
4. $1{,}000{,}000 // 111{,}070 = 9$ per block, so $9/120 = 0.075$ tx/s — inside D7's 0.07–0.15 band at its lower end.
5. New $1/200{,}000 = 0.000005$ atoms/byte; cheapest existing $4/100{,}000 = 0.00004$. The new rate is lower, so `admit` refuses it: a full pool accepts only a strictly better rate, and nothing is evicted.
6. The suite reports its own count and should be green. Multi-input-only rule: each input's declared value is bound independently against its own ring and class components, and tags must be distinct across inputs.

## Where this lives in the code

- `radix_core/candidate_b/lattice/spend.py` — `Output`, `Output.encode` (the note frame), `Spend._message` (signed message), `SPEND_TAG`, `MAX_HINT_BYTES`.
- `radix_testnet/tagged.py` — `TaggedSpend`, the real transaction with tags and value binding.
- `radix_testnet/chain.py` — `spend_to_wire`, `spend_from_wire`, `transaction_id`, `canonical_payload`, `MAX_PROOF_BYTES`, `max_inputs`, `admit`, `fee_rate`, `_check_spend`.
- `docs/CONSENSUS-SPEC.md` §7–§8; `docs/WIRE-V5.md` §2–§3.
- Tests: `tests/test_testnet_multi_input.py`, `tests/test_testnet_mempool.py`, `tests/test_testnet_txid.py`, `tests/test_testnet_ring_key_references.py`, `tests/test_testnet_value_binding.py`.

## Checkpoint

1. What are the three fields of a note, and which of them does the signed message commit to?
2. Why can a transaction carry at most two inputs, and which two constants decide that?
3. Why does the wire carry ring references instead of ring keys, and what must a reference have that a pool position lacks?
4. What does the tag identify — the note or the key — and why does that force change to a different key in the old wallet model?
5. Why is a second spelling of one transaction a consensus problem rather than a cosmetic one?
