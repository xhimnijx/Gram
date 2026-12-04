# Confidential V2 — mint, fee and no-wrap consensus rules

> **Independent design review (2026-12-04): status unproven.** A fresh external review of this design found the
> issues recorded in [`docs/AUDITS/2026-12-04-confidential-v2-design-review.md`](AUDITS/2026-12-04-confidential-v2-design-review.md);
> the decisive ones are that the amount messages are not forced to be slot-0 only, that the pad can be chosen to
> reveal the index, and that the `c*`-scaled extraction cannot close inside the stated CB-1 margin. No coin-binding,
> value-binding, confidentiality or anonymity claim is supported by this document as it stands. Findings are
> tracked as PLAN C-25..C-33.

> **Review remediation (2026-12-04).** Findings F1, F3, F4, F5, F6 and F8 of that review are closed in this
> document and marked `(review F#)` in place; F2 (review F2) and F7 (review F7) were closed in the tree
> (`radix_testnet/v2_conservation.py`, its tests, and the D16 record in `docs/DECISIONS.md`); F9 and F10 are
> specified in [`docs/CONFIDENTIAL-V2-FORK-PLAN.md`](CONFIDENTIAL-V2-FORK-PLAN.md), with their MINT-side consequences
> (derivation input, per-network magic, note-record reference) updated here. The status banner above stands: these are
> corrections to a design specification, not a claim.

**Status: design specification, workstream B/C of `docs/CONFIDENTIAL-V2.md`; nothing here is implemented, activated,
reviewed or claimed.** It closes risk findings O8/O9 and attack 16 of `docs/CONFIDENTIAL-V2-RISK.md` for the
architecture of `docs/CONFIDENTIAL-V2-DESIGN.md` (note `(P, C, hint)`, one proof per transaction, derived output
coins, public fee, `MAX_ATOM_V2 = 2^30`) and turns caller invariant A7 of `docs/SOUNDNESS-PROOFS.md` into consensus.
Constants are from the tree (`radix_testnet/units.py`, `radix_testnet/chain.py`,
`radix_core/candidate_b/lattice/slot_amounts.py`, `docs/CONSENSUS-SPEC.md`); *formula arithmetic* is computed, not
measured.

## 0. The seam this document closes

V1's mint is public: `Chain._apply` builds `block_reward(height, total_fees)` and `Chain.assert_conservation`
compares public counters — accounting, not soundness (`docs/CONSENSUS-SPEC.md` §13.4). D15 hides values, so the
counters cannot sum them, the coinbase value cannot be read, and the field balance can wrap. Three rules follow.

## 1. The mint rule

### 1.1 Public arithmetic

For a block at height `h > 0` (`INITIAL_REWARD_ATOMS = 2000`, `TAIL_REWARD_ATOMS = 60`,
`DECAY_BLOCKS = 525,600`, `TAIL_END_BLOCKS = 1,000,104`, `TREASURY_BPS = 1000`,
`SUPPLY_CAP_ATOMS = 570,100,000`):

```
E(h)      = emission(h)                                # public, unchanged from V1
T(h)      = E(h) · TREASURY_BPS // 10000 = E(h) // 10  # 10%, burnt (D10)
F(B)      = Σ fee(tx) over B's transactions            # sum of public fees (§2)
E_cb(B)   = E(h) if B.coinbase is non-empty else 0
T(B)      = E(h) // 10 if B.coinbase is non-empty else 0   # treasury exists only when emission is minted
R(B)      = E_cb(B) − T(B) + (F(B) if B.coinbase is non-empty else 0)   # the miner's reward, public
burned(B) = T(B) + (F(B) if B.coinbase is empty else 0)    # empty coinbase: no treasury, fees burned
```

`B.coinbase is non-empty` is the switch for every term above. The corrected reference model is
`radix_testnet/v2_conservation.py::BlockReward.has_coinbase`, returned by
`block_reward_v2(..., has_coinbase=...)` and covered by `tests/test_v2_conservation.py`: with no coinbase it returns
`E_cb = T = R = created = 0`, `burned = F(B)` and `reward_note_written = False` (review F1). The earlier form took
`T` from `E(h)` regardless of the coinbase and so booked `burned = T + F` and `created = −T` on a reachable
empty-coinbase block; that is a wrong burn accounting, not an inflation path, and it is retracted here.

**Correction, retraction (2026-12-04; schedule D16, figures review F3):** the earlier note that the schedule exceeds the cap was **wrong**.
It summed the emission *function* over heights 0..1,000,103 (570,102,000) but genesis mints nothing: the
**minted** path is heights 1..1,000,103, summing to exactly **570,100,000 = the cap**. There is no 2,000-atom
excess and no early halt at height 1,000,070; `check_supply` refuses only `>`, so the cap is reached on the
last tail block. Over the minted path the treasury sum is **56,773,480** and at most **513,326,520** atoms
circulate (plus 4,000 genesis = 513,330,520, matching §3.3). The earlier figures — 56,773,620 treasury and
513,326,380 circulating, a 140-atom error — are retracted; §3.3's 513,330,520 is the same sum with genesis included.
The stale 570,093,820 comments were corrected separately.

### 1.2 The rule

**MINT-1 (one creation path).** Value enters V2 only through (a) the genesis allocation, fixed at
`GENESIS_VALUE · GENESIS_NOTES = 4,000` atoms (§5.3), and (b) the single reward note of a block with a non-empty
coinbase key, worth `R(B)`. Every other note is a transaction output covered by a transaction proof.

**MINT-2 (derive, never accept).** If coinbase key `K` is present and `R(B) > 0`, the ledger writes exactly one note
`(K, C, ε)` with

```
parent_hash = hash of block h-1, i.e. the containing block's `previous` field
rho = Gaussian-to-ring-element(
    SHAKE256(b"radix/cb/v2" || NETWORK_MAGIC_v2 || u64le(h) || encode(K) || parent_hash) )
t_0 = B_c · rho,   u = <b_c, rho> + R(B) · e,   C = (t_0, u)
```

`NETWORK_MAGIC_v2` is the per-network magic (the `radix-{network}-v2` family, not one testnet-only constant), and
`parent_hash` is the branch binding: without it two branches of one network at the same `(h, K, R)` derive the same
reward coin, and one shared magic does the same across networks (review F10; the exact addition, its consensus cost and
the residual same-parent case are in [`docs/CONFIDENTIAL-V2-FORK-PLAN.md`](CONFIDENTIAL-V2-FORK-PLAN.md) §2–§3). The
parent hash is fixed before this block is built, so it is not circular with the state root that commits `C`.

`C` is formed with the note-commitment objects of `docs/CONFIDENTIAL-V2-DESIGN.md` §2: the opening is derived, never
transmitted, and must be the same **short** Gaussian as an honest `rho_coin` (a uniform reduction modulo `q` cannot be
a spend witness). V7 has no coinbase value, commitment or opening field; the verifier recomputes `C` and stores those
bytes, so the block never states the statement it must satisfy (the D14 lesson).

**MINT-3 (fresh key — never had a note, ever).** `K` MUST be a key that has **never had a note, ever**, spent notes
included; the rule is over the key's whole history, not over the currently-unspent set and not over a time window
(review F5). This is what "the ledger refuses an output whose key already appears" (`docs/CONFIDENTIAL-V2-DESIGN.md`
§2) means once it is pinned: "appears" is in the retained note records, and `docs/CONSENSUS-SPEC.md` §12.1's
`outputs` map in V1 already retains every note ever created, so the set is available and V2 MUST retain it too (the
unfiltered ring needs every note, not only the unspent ones). A block paying a used key is invalid; a miner wanting no
reward writes an empty header coinbase, which mints nothing and burns its fees.

*Why the semantics matter.* Under a per-time-window reading, a second note to a key whose first note has been spent
would be creatable but unspendable: its tag is already in `spent_tags`, so the value is a burn no consensus rule
records, and "one tag = one note" fails. That is a griefing surface — a sender reusing an address, or an adversary
paying a key it has seen on the ledger, burns value with no invalid block to point at — so "ever" is the rule.

**MINT-4 (supply cap).** `minted` increases by exactly `E_cb(B)`; `check_supply(minted)` runs after every block and
refuses `minted > SUPPLY_CAP_ATOMS`. `minted` counts emission, not note values. `E_cb(B) = 0` without a coinbase, so
an empty-coinbase block mints nothing even though `emission(h) > 0` for that height (review F1).

**MINT-5 (reward is an amount, with the limits stated).** `0 ≤ R(B) < MAX_ATOM_V2 = 2^30`, for a block that has a
coinbase. With a coinbase this is the block fee-sum cap `F(B) < 2^30 − (E(h) − T(h))`; at height 1,
`F ≤ 1,073,740,023`; at the tail (`h ≥ TAIL_END_BLOCKS`, `E = T = 0`) the cap is exactly `F ≤ M−1 = 1,073,741,823`
(review F4). This keeps the reward inside the range induction A10 of `docs/CONFIDENTIAL-V2-DESIGN.md` §9, but it is
**not a universal backstop**: (a) with no coinbase it is not formed at all and there is no reward to bound; (b) at the
tail a reward of exactly `M−1` passes; (c) it does not by itself stop the §4.3 shape counterexamples — W3 is stopped
only by the output-count rule at every height, and W2 only by the shape rule at the tail. The shape rule (§4.2) is the
load-bearing bound.

**MINT-6 (accounting).** `treasury[h] = T(B)` only when the block has a coinbase and `T(B) > 0`; `burned` rises by
`T(B)` with a coinbase and by `F(B)` when there is no coinbase recipient; with no coinbase nothing is minted and no
reward note is written (review F1). `C` MUST be committed by the V2 state root, whose note entry commits `(P, C, hint)`
rather than V1's `(key, value)` (`Chain.state_root` writes the plaintext value today; the V2 record is specified in
[`docs/CONFIDENTIAL-V2-FORK-PLAN.md`](CONFIDENTIAL-V2-FORK-PLAN.md) §4, review F9). The rule runs at apply time on
every block, including locally mined blocks (`verify_transactions=False`).

### 1.3 What the block carries and what the miner proves

No mint field. Height gives `E` and `T`; the validated fees give `F`; `C` is recomputed from `(h, K, R)` together with
the block's parent hash and the network magic (MINT-2). No fee-total commitment is carried (the paid party must not
choose the statement) and no reward range proof is needed (equality with a recomputation pins the value). The miner
proves nothing about the mint: it picks `K` and the transaction set, and what it is paid follows from them and
consensus constants.

### 1.4 If the rule is missing — the inflation sketch

Accept a miner-stated coinbase commitment without recomputation: the miner opens it to `v' = 2^30 − 1` and later
spends it, and coin binding makes the proof and balance verify against that coin. `created_atoms` cannot sum hidden
values, `minted` rises only by `emission(h) ≤ 2000`, and the cap is never approached — about `2^30` atoms per block,
repeatably. Variants: deriving `C` but not its value (the miner picks `u`); accepting a wire `E` or `F`. In V1 a wrong
coinbase value is caught by the public counter; V2 cannot see hidden values, so the rule and a mutation test must.

## 2. The fee rule and hidden fees

### 2.1 Decision: the fee stays public (option a)

**FEE-1.** The V7 envelope carries `fee` as a public `u64`, `0 ≤ fee < MAX_ATOM_V2`; it is in the signed message and
the transaction id (`docs/CONSENSUS-SPEC.md` §8). `MIN_FEE_ATOMS = 1` remains mempool policy, not block validity.

**FEE-2.** The verifier builds the balance relation with public constant `fee · e` from the wire fee:
`e · ( Σ_i A_in,i − Σ_j A_out,j − fee ) = 0`. The fee is inside the signed message and transcript (A4), so a proof
made with one fee cannot be presented with another.

**FEE-3.** `F(B)` is the public sum of the block's validated fees; the reward uses it (§1.1). No fee total is carried
or committed separately.

**FEE-4.** A block with transactions and no coinbase recipient burns `F(B)` (V1 rule,
`docs/CONSENSUS-SPEC.md` §12.1/§13.3). Replacement stays mempool policy: same tags, strictly higher fee; V1's
`input_values` rule is deleted with the field.

### 2.2 Why not commit the fee, and why not burn it

**Committed fee (b).** Each transaction would carry `C_fee` with a range proof and public blinding; the block would
need the homomorphic sum and a block-level proof that the coinbase commitment equals `(E − T)·G + C_F`, plus a reward
range proof. That is a second proof layer above the one the design cannot close yet (A8/A9), makes the supply
identity proof-only, and hides a number with almost no entropy. **Burnt fee (c)** removes the only income after
`TAIL_END_BLOCKS = 1,000,104` (D8), and a burn must be publicly counted, so it hides nothing.

### 2.3 Privacy and binding consequences

The fee is the one public amount in V2: it reveals the exact `Σ_in − Σ_out` per transaction, the block total and the
miner revenue `E(h) + F(B)`; with `MIN_FEE_ATOMS = 1` it reveals shape and the presence of change, not amounts. This
is a stated leak for `docs/ANONYMITY-V2.md` and the privacy model; binding is benign because the verifier fixes the
public constant.

## 3. Balance and conservation

### 3.1 The per-transaction identity

One proof per transaction (two would need a cross-proof equality rule). With committed `A = v·e`, the canonical-input
relations (E8)–(E9) and output range (E7) of `docs/CONFIDENTIAL-V2-DESIGN.md` reduce the slot-0 balance congruence
(E6) to `Σ_i v_in,i = Σ_j v_out,j + fee` over the integers, because it reads only slot 0 and the shape rule of §4
keeps the residual strictly inside `(−q, q)`. Coin binding (E3)–(E5) makes each input amount the opened coin's message
and each output coin the proof's own bytes, so no wire output commitment enters the statement. Checked at admission
and apply.

### 3.2 The block identity

```
created(h) = R(B) = E_cb(B) + F(B) − burned(B)
burned(B)  = T(B) + (F(B) if B.coinbase is empty else 0)   # T(B)=0 without a coinbase
# Empty-coinbase block: E_cb = T = 0, R = 0, burned = F(B), created = 0. The earlier §1.1 form
# (burned = T + F with T from E even without a coinbase) over-booked a burn by T; fixed 2026-12-04.
```

So `created = emitted + fees − burned` holds by public arithmetic, and every hidden value is inside a transaction
proof that is already balanced — cheap and exact, on every block. With no coinbase, `E_cb = T = R = created = 0` and
the only movement is the fee sum into `burned`; a block cannot book a treasury burn while minting nothing (review F1;
`v2_conservation.BlockReward.has_coinbase` is the executable reference).

### 3.3 The system identity is a theorem, not a counter

V1 checks `notes_ever + treasury + burned − spent_atoms == genesis + minted` over public counters. V2 cannot: output
values are hidden, and the spent coin is hidden by the ring (the tag is a function of the witness, not a public key),
so no running sum over spent values exists. The replacement invariant is

```
Σ_{unspent notes n} v(n)  =  GENESIS_VALUE·GENESIS_NOTES + minted − treasury − fee_burn
# treasury  = Σ T(B) over blocks with a coinbase      (the 10% share, burnt)
# fee_burn  = Σ F(B) over blocks without a coinbase   (fees burnt)
# their sum is the per-block destroyed total burned(B) of §1.1/§3.2 (review F1)
```

which follows by induction: genesis sets it; each transaction removes exactly what it creates plus the public fee, so
the unspent set loses `F(B)`; a coinbase block adds the reward `R = E − T + F` (so its transactions' fee removal and
the reward's fee term cancel, net `+E−T`), `minted` gains `E` and `treasury` gains `T`; an empty-coinbase block adds
no note and moves `F(B)` into `fee_burn`. Every block therefore changes the unspent sum by exactly
`Δminted − Δtreasury − Δfee_burn`, and the induction is conditioned on the same switch as §1.1: `minted` and
`treasury` rise only with a coinbase and an empty-coinbase block touches only `fee_burn`, so a block cannot lose `T`
from circulation without minting the emission `T` is a share of (review F1). **One word, one term:** `burned(B)` in
§1.1/§3.2 is the per-block destroyed total (`T(B)` with a coinbase, `F(B)` without); this invariant splits it into
`treasury + fee_burn`, and `radix_testnet/v2_conservation.py::conservation_residual` takes that sum as its single
`burned_atoms` argument. It is a security claim, not a check. `Chain.total_supply` may publish only the public terms
(`genesis`, `minted`, `treasury`, `fee_burn`, and `genesis + minted − treasury − fee_burn ≤ 513,330,520`);
`assert_conservation` is replaced by §3.2 plus a proof obligation. A green V2 `total_supply` is **not** a conservation
check.

### 3.4 What a peer can attempt, and what stops it

A wrap is stopped by §4; a `q − 1` output by (E7) and the slot-wise `b(b−1)=0` checks; an unbacked amount by coin
binding (A8 — unproven); a rebound output by deriving output coins from proof bytes under the statement digest; a
split balance by one proof per transaction; a mixed pair by the shared witness (A9); a fee substitution by FEE-2. The
uniform-`r` commitment of `radix_testnet/amounts.py` must not become the ledger commitment: with unbounded openings
every value re-opens vacuously (risk O3). M-SIS binding (B0 re-priced) and the range rows make committed messages
readable as amounts; A6, A8, A9 and A10 remain open, so this is conditional. **Input range is mandatory until A10 is
proved** (review F8): the conservative variant range-proves all four amounts (two inputs and two outputs) in the same
proof for an estimated **+30,720 B** over the output-only layout, and it MUST be the rule — the cheaper output-only
variant is not available on the strength of the conservation sketch. The figure is formula arithmetic from the
statement layout, not a measured proof size.

## 4. No-wrap in consensus

### 4.1 From caller invariant to rule

V1's per-amount `MAX_ATOM = q // 2 = 2,147,483,168` is safe only because `Spend.total_in`/`total_out` in
`radix_testnet/tagged.py` are Python integers; A7 says the slot layer's bounds are a caller invariant. V2 makes
balance a field congruence, so the bound must become consensus.

### 4.2 The exact inequality

Let `M = MAX_ATOM_V2 = 2^30`, `q = 4,294,966,337`. Every amount and the fee lie in `[0, M)` (outputs by range proof,
inputs by the conservative range-all-four variant of §3.4 until A10 is proved — mandatory, review F8 — and the reward
by MINT-5). The verifier may accept only when `D = Σ_in v −
Σ_out v − fee ≡ 0 (mod q)` forces the integer `D = 0`. Since `−(n_out + 1)(M − 1) ≤ D ≤ n_in(M − 1)`, the exact
condition is

```
n_in · (M − 1) < q        and        (n_out + 1) · (M − 1) < q
```

i.e. **`n_in ≤ 3` and `n_out ≤ 2`** at these constants (3·(M−1) = 3,221,225,469 < q; 4·(M−1) = q + 955). The
arithmetic maximum is therefore **3-in/2-out**, not 3-in/3-out: the fee is the `(n_out + 1)`-th term, so three outputs
fail the inequality at any fee value (review F6). The risk
review's stricter `max(n_in, n_out)·2^K < q − MAX_ATOM` gives `max ≤ 2` and is also acceptable. Recommended:
**`MAX_INPUTS_V2 = 2`, `MAX_OUTPUTS_V2 = 2`**, matching the design's canonical shape. Only 2-in/2-out has a layout and
a proof-size estimate; 3-in/2-out is inside the arithmetic but has neither, so it is not a shape anyone may choose
until that estimate exists (review F6). The design's §4 "at most 4 amounts each < 2^30" is not strong enough:
three outputs plus a near-maximum fee give 4·(M−1) = q + 955 > q; counts must be split by side, and the fee is the
`+1`.

### 4.3 Test vectors that fail without the rule

* **W1 (proof level, four inputs).** inputs `[M−1, M−1, M−1, 1,073,740,868]` sum to `q`; one zero output, fee 0 →
  `D = +q`, relation verifies. Unfundable end-to-end (all coins total at most 513,330,520 < q), but the relation alone
  is not an integer statement.
* **W2 (reachable, three outputs plus fee).** input 955; outputs `[M−1, M−1, M−1]`; fee `M−1` →
  `D = 955 − 3,221,225,469 − 1,073,741,823 = −q`, creating `q` atoms; also the counterexample to "four amounts is
  safe". At heights with emission MINT-5 refuses this block (`R = E − T + F ≥ M`), but at the tail (`E = T = 0`)
  `R = F = M−1 < M`, so MINT-5 passes there and the shape rule is the only stop (review F4).
* **W3 (reachable, four outputs, zero fee).** input 955; outputs `[M−1]×4 = q + 955`; fee 0 → `D = −q`; only the
  output-count rule sees it — MINT-5 does not refuse it at any height, since `R = E − T < M` (review F4).
* **Positive boundary.** 2-in/2-out at `M−1` gives `|D| = M−1 < q`, with
  `q − 3(M−1) = 1,073,740,868` atoms of headroom.

These are specification arithmetic, not executed tests; each needs an executable negative with a mutation proof.

### 4.4 Withdrawing the size cap makes this worse

Today proof bytes bound the input count: `MAX_PROOF_BYTES = 65,536` over a 23,296-byte proof gives
`max_inputs() = 2`, and `MAX_BLOCK_BYTES = 1,000,000` bounds the output list. D15 withdraws the size target; the
design raises `MAX_PROOF_BYTES` to at least **262,144** (the adopted proof is 163,328 B, so the earlier
131,072 proposal rejects it — review G5) and `MAX_BLOCK_BYTES`, after which shape is
wire-chosen. The count caps replace that bound and double as a DoS bound: shape checks MUST run in the limits step
before proof-of-work and before any proof is verified (`docs/CONSENSUS-SPEC.md` §12 step 2), or a peer can force
seconds of matrix work per refused transaction.

### 4.5 Where it is enforced

Decode/limits (counts and fee bounds, before PoW), admission (`submit`) and block apply (`_apply`), using exactly the
wire `n_in, n_out` and fee; mempool policy and the wallet obey the same constants. Any change to these constants
re-opens the inequality and is a consensus change.

## 5. Tags, reorgs, genesis, tail and treasury

**5.1 Tag and per-key uniqueness.** `T = A'·s` and `spent_tags` are unchanged; tag uniqueness is spend-once. V2
makes one-note-per-key consensus for every output including the coinbase, and the rule is over the key's **whole
history** — a spent key is still used, so a second note to it is refused (review F5; MINT-3). "One tag" therefore means
"one note" and V1's ambiguity (risk attack 7) cannot arise. Payment, change and reward keys are therefore one-time
(`docs/CONSENSUS-SPEC.md` §12.1); tags within a transaction stay distinct; L3 is untouched.

**5.2 Reorgs.** Adopting a branch rebuilds the ledger by replay (`docs/CONSENSUS-SPEC.md` §14); the mint rule runs per
block during replay, so `minted`, `treasury` and `burned` are recomputed, never cached. An orphaned reward disappears
with its block; a reward spent on the losing branch is unspent on the surviving one; the rebuilt tag registry means no
double claim crosses branches. `COINBASE_MATURITY = 100` is the real reward protection, matching
`FINALITY_DEPTH = 100`, which is node policy.

**5.3 Genesis.** Genesis mints nothing from emission: no coinbase recipient, `minted = treasury = burned = 0`, and
`emission(0) = 2000` is not created. The allocation is one note of `4,000` atoms to `burned_key(0)`, whose derivation
has no secret, so it is unspendable; in V2 it carries a derived commitment (public value, short Gaussian opening from
the published seed) and counts as the `genesis` term, not `minted`. The genesis digest MUST cover `(key, C)` in
canonical order under the new per-network seed domain (`radix-{network}-genesis-v2`, testnet
`radix-testnet-genesis-v2`), and the testnet build's `NETWORK_MAGIC` becomes `b"radix-testnet-v2"` as one member of
the per-network family `radix-{network}-v2` (review F10; [`docs/CONFIDENTIAL-V2-FORK-PLAN.md`](CONFIDENTIAL-V2-FORK-PLAN.md)
§2), so old spends cannot replay and V2 networks cannot replay each other's.

**5.4 Tail end.** From `h ≥ TAIL_END_BLOCKS = 1,000,104`, `E = T = 0`, so `R = F`: fees only, and no fees
mean no note. The minted path reaches the cap **exactly** at the last tail block (heights 1..1,000,103 sum to
570,100,000; `check_supply` accepts equality), so the chain is immortal. The post-tail security budget is
fees only, so hiding or burning fees (§2) is a monetary change,

**5.5 Treasury burn.** `T(h) = E(h) // 10` is public, unspendable, per height, not a note, with no key (D10). It is
subtracted from creation, and a coinbase block must book exactly `T(B)`; an empty-coinbase block books no treasury at
all (review F1). Booking less on a coinbase block creates no extra note (because `R` is derived) but makes the public
supply identity wrong. Genesis and tail have `T = 0`.

## 6. What would falsify this

1. An accepted block whose coinbase note is not the derived `C`, whose `R ≠ E − T + F` on a coinbase block, or which
   books a treasury burn without a coinbase (`has_coinbase` false but `treasury` gained `T` — review F1).
2. An accepted transaction with `D ≡ 0 (mod q)` but `D ≠ 0`; any shape outside §4.2 reaching verification.
3. An accepted note that is not a genesis allocation, a derived coinbase note, or a transaction output.
4. An accepted note whose value is not what its commitment opens to (A8); a coin spent without binding its opening.
5. Any amount at or above `MAX_ATOM_V2`, any output not range-proven in the same proof as balance, or `R ≥ 2^30`.
6. A `minted`, `treasury` or `burned` value differing from public recomputation; a `check_supply` bypass.
7. A second note under one key — including a key whose only note has been spent (review F5) — or a coinbase paying a
   used key, or a tag not a function of the opened witness.
8. A fee substitution, or a fee outside `[0, MAX_ATOM_V2)`.
9. A cross-branch or cross-chain replay creating a reward or spending a note twice.
10. A green V2 `total_supply` presented as conservation evidence over hidden values.

## 7. Open items

1. **Fee privacy is a stated leak, not a result.** The privacy model must record the visible difference, block total
   and miner revenue; fee privacy is option (b), a new proof layer.
2. **Shape constants need an owner decision.** 2-in/2-out is recommended; the arithmetic maximum is 3-in/2-out, and
   3 inputs needs the size and verification estimate redone; the size caps must follow the shape (review F6).
3. **Reward-range rule.** MINT-5 and its implied block fee cap are proposed; splitting large rewards conflicts with
   one coinbase key and one-note-per-key and is not proposed. MINT-5 is a bound, not a universal backstop (review F4;
   §1.2).
4. **Coinbase derivation details.** The `rho` domain, Gaussian derivation, state-root encoding and vectors must be
   pinned in `docs/vectors/` and covered by `scripts/check_docs_truth.py`; the opening must lie inside the spend
   proof's witness bound (otherwise `rho` moves to the header — a wire change). The branch binding (parent hash) and
   the per-network magic family are specified in
   [`docs/CONFIDENTIAL-V2-FORK-PLAN.md`](CONFIDENTIAL-V2-FORK-PLAN.md) §2–§3 (review F10).
5. **Fresh-key wallet work.** Every output key one-time, including change and rewards; miner key rotation is W-2 work.
6. **Sibling corrections before vectors freeze.** The design's §4 no-wrap sentence has been corrected in this
   branch to the exact fee-inclusive inequality from §4 above. Replace the old "at most 4 amounts …
   3·2^30 < q" with §4.2; the 570,093,820 comments in `radix_testnet/units.py` and
   `tests/test_testnet_supply_cap.py` quoted 570,093,820. The corrected test pins the minted path (exactly the
   cap) and the emission-function total (570,102,000, including the unminted genesis block); the D16 mismatch
   claim was retracted after review.
7. **Mint tests are partly missing.** The fee-sum cap, the empty-coinbase burn and the genesis no-reward rule are now
   pinned in `tests/test_v2_conservation.py` (review F2). Still missing: a derived coinbase note with its parent-hash
   binding, the V2 genesis allocation, and mutation proofs for each.
8. **A8/A6/A9/A10 remain open.** The mint and no-wrap rules do not depend on them, but the induction behind §3.3
   does, so no conservation claim may be made against a green suite. Until A10 is proved, the conservative
   range-all-four variant is mandatory (review F8; §3.4).
9. **Light-client audit is not addressed.** With hidden amounts only a fully validating node can recompute the supply
   identity; no SPV-style proof is proposed, and the claim must say so.
10. **Fork plan (review F9/F10).** The activation record format, per-network magics, parent-hash reward binding,
    state-root note/eligibility commitment, vector plan and rollback are specified in
    [`docs/CONFIDENTIAL-V2-FORK-PLAN.md`](CONFIDENTIAL-V2-FORK-PLAN.md); they are not claimed here.
