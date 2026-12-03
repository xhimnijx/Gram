# Binding value to notes (PLAN P0-1): what was built, why it is sufficient, what remains

> **SUPERSEDED 2026-12-03.** This note describes the **retired** construction: a public shift
> `K_j = P_j - g*V`, which an independent review broke
> ([`VALUE-BINDING-REVIEW.md`](VALUE-BINDING-REVIEW.md)). Its replacement, P0-1b, needs no shift and no new
> assumption: the proved matrix is `[A; A'; 0]`, every ring member carries a value class on the zero row, and a
> member the ledger does not record at the declared value has no witness at all.
>
> **The normative rule is [`CONSENSUS-SPEC.md`](CONSENSUS-SPEC.md) section 8.2**, the current design is
> [`DECISIONS.md`](DECISIONS.md) D14's resolution, and the review that changed it is
> [`REVIEWS-2026-12-03.md`](REVIEWS-2026-12-03.md). Read this document as the record of what was built and
> argued first -- the argument below is kept because its *failure* is the useful part.

**Status:** implemented and tested. This note is the design and the soundness argument. It is
**not** an independent review; the security statement is stated as a set of assumptions, and the
part of P0-1 that is *not* built is named at the end rather than implied away.

**Where:** `radix_core/candidate_b/lattice/value_binding.py` (the shift and the adjustment rule),
`radix_testnet/tagged.py` (`proof_rings`, `value_bound`, `build_tagged_spend`),
`radix_testnet/chain.py` (`note_values`, `_check_spend`, `MAX_ATOM`, envelope v4, `max_inputs`),
`radix_testnet/wallet.py` (the wallet passes the ledger's value classes, per input).
**Vectors:** `docs/vectors/consensus-v1.json` § `value_binding`, § `transaction_refusals`.
**Spec:** `docs/CONSENSUS-SPEC.md` §8.2.
**Regressions:** `tests/test_testnet_inflation_regression.py` (slow, both backends, inverted from
S-01), `tests/test_testnet_value_binding.py` (fast), `tests/test_testnet_multi_input.py`
(multi-input composition: fast structural tests plus real-crypto runs in both backends),
`tests/test_ledger_properties.py`.

## 1. The defect

A spend carries one declared `input_value` per input. Before P0-1 nothing connected that number to
the note the ring signature opened: the balance rule was

    sum(input_values) == sum(outputs) + fee

over integers the spender chose. `input_values` are inside the signed message, so the prover signs
the *lie* honestly rather than having it bolted on afterwards, and the arithmetic balances. A
spender who owned a 4,000-atom note declared 1,000,000,000 atoms against it, the chain accepted the
transaction, and the recipient held coins that were never minted. PLAN.md P0-1 / S-01.

The ring is what makes this non-trivial. A ring signature deliberately hides **which** of the 1,024
members is being opened, so a verifier cannot ask "what is that note worth?" — it does not know
which note it is. The `spend.py` docstring used to claim the problem away ("equal-value rings, so
no amount commitment or range proof is needed"), but nothing enforced equal-value rings and nothing
could: the pool mixed notes of every value, and a ring containing the 4,000-atom note plus decoys is
a perfectly ordinary ring.

## 2. The construction

### 2.1 The public value shift

`g` is a public vector of `k = 4` polynomials derived from

    SHAKE256(b"radix/b/value-shift/v1" || u64le(q) || u32le(d) || u32le(k)),

read as little-endian 32-bit words reduced modulo `q`. Nothing-up-my-sleeve: no setup, no trapdoor,
and every node derives the same bytes. `g * V` means scalar multiplication of each polynomial by
the constant `V`; `adjusted(key, delta) = key + delta * g` coefficient by coefficient.

### 2.2 The value-adjusted ring statement

At the anchor state the ledger knows, for every key, the set of values of the notes ever paid to
it. Write `has_note_value(P, V)` for "the ledger records a note of value `V` under key `P`". For one
input declaring value `V`, define the adjusted ring member

    K_j = P_j                      if has_note_value(P_j, V)      (unchanged)
    K_j = P_j - g * V              otherwise                     (shifted)

and verify the spend signature against the **adjusted ring** `(K_1, .., K_n)` instead of the
referenced ring `(P_1, .., P_n)`. The tag block is untouched: the double-spend tag is still
`A' * s`, so linkability is exactly what it was.

Both sides derive `K` the same way from public data: the ring the transaction references (wire key
hashes), the declared `input_values` (inside the signed message), and the anchor state's note
values. `proof_rings` on a locally built spend records what the builder proved; the chain **ignores
it** and recomputes the statement itself (`tagged.value_bound`), so a peer cannot choose the ring its
signature is checked against.

### 2.3 Why that binds the value

The ring signature is knowledge-sound for the relation "there is a short `s` and an index `j` with
`A_ext * s = key_j`" (the existing SMILE assumption, unchanged). A verifying value-bound proof
therefore proves knowledge of a short `s` and an index `j` such that

    A * s  = K_j        and        A' * s = T

with `T` the published tag. Two cases:

1. `has_note_value(P_j, V)`. Then `K_j = P_j` and `s` is a secret that opens a **real ring key**
   whose note the ledger records with value exactly `V`. The declared input value is genuine.
2. `has_note_value(P_j, V)` is false. Then `A * s = P_j - g*V`. The owner of `P_j` (if any) knows a
   short `p` with `A * p = P_j`, so `x = s - p` is a short solution of

       A * x = -g*V        and        A' * x = 0.

   That is an inhomogeneous module-SIS instance with a fixed public target: essentially "invert the
   public key map on `g*V` with a short vector". Finding such an `x`, for any `V != 0`, is the
   hardness assumption this construction adds, and §4 states it. An honest spender with a note of
   value `V` never needs one; a cheater claiming a value their note does not hold must produce one.

The declared value is thus part of what the proof opens, not a number the verifier re-reads. This
is the sense in which each output "carries a value commitment": the note frame already commits to
`(key, value)` (the value is in `Output.encode`, so in the output id, the transaction id, the signed
message and the state root), and P0-1 makes the *proof* respect that commitment.

### 2.4 Why the ledger's value classes are sound

`has_note_value(P, V)` is true iff some output ever paid `P` an amount `V`. A key can only be spent
once — the anti-double-spend tag is per key — so at any state where a key is still spendable, every
note ever paid to it is unspent: a key whose tag is already recorded is refused before the proof is
consulted. "Was paid `V` at some point" and "holds an unspent note of value `V`" therefore coincide,
which is what lets the ring allow the real member to be a key that holds the value without the
verifier tracking per-note spends (which a ring signature cannot support).

### 2.5 What this invalidates

The transaction envelope was **version 4** when this rule landed (it is version 5 now, but only the
*encoding* moved -- see the note below). It has exactly the version 3 fields; the version exists
because the *meaning* changed and every version 3 signature is invalid. Therefore:

* every transaction written before this revision is invalid — not because it is malformed, but
  because its signature is over the unadjusted statement and cannot verify;
* every `chain.json` containing one is invalid. `store.py`'s schema is now **5**, and a v4 database
  carrying a version 3 transaction is refused at load, by name, rather than starting a node that
  cannot accept a successor;
* every pre-P0-1 **signed checkpoint** whose stored tip (or the history a caller supplies with it)
  records a version 3 transaction is refused at restore, because a checkpoint is a trust anchor and
  `replay_from` validates only the suffix — the stale history would otherwise never surface.

> **Update 2026-12-02 (PLAN F-2).** The envelope is now **version 5**, the compact encoding
> (`docs/WIRE-V5.md`). Nothing in this document changes: version 5 has the same fields and the same
> value-adjusted statement, and the proof format and every proof byte are identical. The version
> moved only because the payload bytes — and therefore the transaction id and every block hash —
> changed with the encoding.

### 2.6 Several inputs in one spend (PLAN W-1)

A spend may carry `n` inputs. Each input has its own ring, its own secret, its own tag and its own
proof, and **every input's signature signs the same message** — the whole transaction: all declared
input values, all outputs, the fee (`spend._message`). The chain verifies each input independently:

    for input i:  verify(adjusted_ring_i, tag_i, signature_i, message)
    where         adjusted_ring_i = adjust_ring(ring_i, input_values[i], note_values)

The balance rule stays `sum(input_values) == sum(outputs) + fee`, and it is sound across inputs for
two separate reasons that have to hold together:

1. **Each summand is proven.** The per-input adjustment is unchanged from §2.2: input `i`'s proof
   only opens a member of `adjusted_ring_i`, so its declared `V_i` is the value of a note that input
   opens. There is no aggregated shift and no aggregation of declared values before the statement is
   derived, so an honest input cannot make a forged input's member open: the honest member is left
   alone, the forged input's own member is shifted away from its key, and that input's proof fails.
   This is tested by `test_a_forged_input_value_is_shifted_for_its_own_input_only` (fast, structural)
   and `test_an_honest_input_cannot_carry_a_forged_one` (slow, the real prover signs the lie and the
   real verifier refuses it in both backends).
2. **The summands are distinct notes.** The tags within a transaction must be distinct (§4, item 3).
   Two inputs that opened the same key would publish one tag; the chain refuses that, and if it did
   not, one key's value could be counted twice while the spent-tag set recorded it once. Since the
   tag is a function of the secret alone, distinct tags mean distinct secrets — and opening distinct
   ring members under distinct secrets means the inputs are backed by distinct keys, hence by
   distinct notes. Summing `n` proven values therefore sums `n` real notes, not one note `n` times.

**The input count is bounded, and not by a new field.** Each input carries one encoded tagged proof
(22,528 bytes at these parameters) and `check_limits` refuses a transaction whose proof bytes exceed
`MAX_PROOF_BYTES` (65,536), so at most **two** inputs fit: `chain.max_inputs` derives the same number
from the same two constants, and `_check_spend` refuses a spend over it by name. The envelope stayed
version 4 at that revision (5 since F-2's compact encoding) and no signed or proof byte changes: a
transaction with several inputs was already expressible, and one over the limit was already
unmineable.

What this does **not** change: the security assumptions are still §4's (per input, no aggregation
assumption is added), amounts are still public, and balance is still proven by summing declared
values that are each bound to a note rather than as a relation inside the proof (§5). The wallet-side
selection policy — which notes to combine, in which order, and why — is `docs/COIN-SELECTION.md`.

What is **not** invalidated: the genesis block and the genesis allocation (same bytes, same hash —
the allocation's value rule is enforced when the chain is built, but the shipped allocation was
already within `MAX_ATOM`), the signed message format (§8), the proof encoding, the state-root
formula, and every proof byte. A node with an old database must start from a fresh data directory;
there is no migration because a signature cannot be repaired into a signature over another
statement.

## 3. Why this and not the full commitment + range design

P0-1's sentence names three things: value commitments on outputs, range proofs for outputs, and
balance as a proven relation. Only the first is required by the item's **done-when** (the 10⁹
forgery rejected by the real verifier, S-01 green in both backends), and only the first can be built
soundly today. The rest is C-1, and the repository already documents why it cannot be assembled from
the parts that are lying around:

* **The balance relation does not compose.** `docs/PAPER.md` §8, the honest boundary: the
  binaryness check requires messages constant in each CRT slot, while the base-4 carrying identity
  needs multiplication by `(X-4)` in the coefficient domain, which leaves the slot-constant
  subspace. Each packing is sound alone; they do not compose. The reviewers' trace-pairing route
  (`REVIEW-FINDINGS.md`, ninth pass onward) shows balance *is* provable as a polynomial identity via
  committed paired values and the supply cap, but the remaining bridge — from a committed digit
  polynomial to its paired value — is `Z_q`-linear and not `R`-linear, i.e. outside what this proof
  system can apply to a committed message. That is C-1's open research question, not an
  afternoon's wiring.
* **The range machinery is not wired and its composition is the same open problem.** `range.py`,
  `range_slots.py` and the `range_rows` / `carry_rows` / `LinearRelation` plumbing exist, and the
  two backends agree on them; the paper's honest position is that the amount path is proven in the
  wrong subspace. Wiring it into the spend would *look* finished and would not be sound, which the
  brief explicitly calls worse than not doing it.
* **Amounts are public by design in this revision.** `docs/DECISIONS.md` and `/api/status` report
  `public-amounts`, `confidential: false`. With public amounts, a range proof adds no soundness
  that the ledger's integer bounds do not already give, and a hidden-amount balance relation has no
  purpose yet.

What this design does *not* claim: it does not hide amounts; it does not prove output amounts are
in range with a zero-knowledge range proof (the ledger enforces `0 <= value < MAX_ATOM` as a
plain consensus bound); and it does not make `sum(input_values) == sum(outputs) + fee` a relation
proven inside the proof. That last sentence of P0-1 remains C-1. What it does do is remove the
forgery: a declared input value can no longer exceed the value of the note the input spends,
because the proof will not verify.

### The honest alternative considered and rejected

A ledger check "every note-bearing ring member holds the declared value" would also reject the
forgery, with no cryptography at all. It was rejected because it is not a proof — it checks the
whole ring rather than the member being spent, it cannot tell a note-bearing key from a decoy
without collapsing the anonymity set to one, and it would have to be re-implemented by every
validator as a separate rule. The adjusted-statement construction puts the binding where the
soundness is (the proof) and needs nothing of a verifier that it does not already do: verify a ring
statement.

## 4. Assumptions, stated rather than assumed

1. **Ring-signature knowledge soundness** — the existing SMILE assumption, unchanged by this work:
   an accepting tagged proof yields a short `s` and index with `A_ext * s = (P_j, T)`.
2. **Inhomogeneous module-SIS for the shift** — no efficient algorithm finds a short `x` with
   `A * x = -g*V` and `A' * x = 0` for the public `g` and any `V` in `(0, MAX_ATOM)`. The parameters
   are the existing ones (`q ~ 2^32`, `d = 128`, `k = 4`, `ell = 13`, secret coefficients bounded by
   the proof's response bound); this is a *new* assumption layered on the ring signature's, not a
   consequence of it. It is believed to hold at the same security level as the M-SIS instance the
   ring signature already relies on — the same matrix, a known target — and it is not
   independently reviewed.
3. **Unique tags within a spend.** Two inputs with one key would publish one tag twice; the chain
   refuses that (`the spend uses the same tag twice`), because otherwise one key's value could be
   claimed twice while the tag set, being a set, recorded it once. For a multi-input spend this is
   what makes the summed inputs back *distinct* notes rather than one note counted several times
   (§2.6).
4. **Bounded values.** Input values are in `(0, MAX_ATOM)`, output values in `[0, MAX_ATOM)`, with
   `MAX_ATOM = q/2`. This is not cosmetic: at `V = 0` the shift is the identity and *every* key
   would open; at `V = q` (or any multiple) `g*V = 0` for the same reason. Below `q/2` the integer
   value-class test and the field arithmetic cannot be made to disagree. The supply cap (about
   2^29.1) is far below the bound, so no honest note is affected.
5. **Deterministic anchor-state derivation.** Every node derives the value classes from the same
   anchor state: `_apply` snapshots them before the block's first transaction, so all transactions
   in a block are judged against the same classes. A dishonest proposer cannot use an earlier
   transaction in the block to change a later transaction's statement — the proof was built at the
   anchor, where that output did not exist.

**Known consequence, recorded rather than hidden:** the adjusted statement is not injective in the
raw ring. If `P2 = P1 + g*V` and `P1` holds `V` while `P2` does not, both adjust to `P1`. A relay
can therefore re-spell a ring reference so that the statement — and hence the signature — stays
valid while the transaction id changes. It cannot change the declared value, the outputs, the tags
or the resulting ledger state, and the spent tag still prevents a second spend, so this is a
transaction-identity malleability (relay dedupe nuisance), not a soundness break. Preserving the
S-4 property that references are not in the signed message is what admits it; binding the
references would close it, at another signed-format change, and is recorded as follow-up work.

## 5. What remains (C-1)

* **Amount commitments and hidden amounts.** Outputs still carry their value in the clear, so
  `/api/status` correctly reports `public-amounts`. Replacing the clear value with a commitment is a
  wire, wallet, explorer and proof change, and without the two items below it would *lose* the
  soundness P0-1 just added.
* **A range proof for output amounts.** Needed once amounts are hidden (a commitment to a negative
  amount is indistinguishable from `q - |a|`). The integer bound (`MAX_ATOM`) is the public-amounts
  substitute and is enforced by the ledger.
* **Balance as a relation proven inside the proof.** The reviewers' route is committed paired values
  plus the supply cap (`REVIEW-FINDINGS.md`); the missing bridge from the committed digit polynomial
  to its paired value is `Z_q`-linear, not `R`-linear, and is the open construction.
* **An independent review of assumption 2.** This note is a design argument by its author. The
  existing proof system has not had a professional audit either (C-3), and adding an assumption
  does not improve that.

Until those land, value is bound at the ledger's resolution (atoms, public) rather than hidden; the
inflation defect is closed, and the confidentiality defect is not claimed to be.
