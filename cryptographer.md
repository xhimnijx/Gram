# A review request: is this value-binding construction sound?

**For:** a cryptographer.
**Ask:** one question, answered honestly. Estimated **one to two days**.
**What you get out of it:** a concrete, self-contained construction with a stated new assumption, some evidence it
behaves, and a project that will implement whatever you say.

---

## What this is, in two sentences

Gram is a research prototype for a **post-quantum private payment system**: a spend proves *"I own one of 1,024
keys"* using a lattice ring signature (SMILE, ePrint 2021/564) over `R_q = Z_q[X]/(X^128+1)` with
`q = 4,294,966,337`.

**Everything in it is a careful transcription of published work except one thing:** the value binding, below. That is
the only original cryptographic construction in the project, and nobody has reviewed it.

---

## The defect it fixes

A ring signature proves knowledge of a secret opening *one key in a ring*. It says nothing about **value**. Without
extra structure, a spender can present a genuine, valid proof and simply declare a larger input value than the note
they actually hold. The ledger's conservation identity (`sum(inputs) == sum(outputs) + fee`) is exact arithmetic over
**declared** numbers, so it balances perfectly while coins are created from nothing.

That is the inflation defect. It is closed by the construction below.

## The construction

**A public, nothing-up-my-sleeve shift vector.** `g` is a vector of `k = 4` polynomials derived from

```
SHAKE256(b"radix/b/value-shift/v1" || u64le(q) || u32le(d) || u32le(k))
```

read as little-endian 32-bit words reduced mod `q`. No setup, no trapdoor, every node derives the same bytes.

**Value-adjusted ring statement.** At the block's anchor state the ledger knows, for every key `P`, the set of values
of notes ever paid to it. Let `has_note_value(P, V)` mean "the ledger records a note of value `V` under `P`". For an
input declaring value `V`, the verifier constructs an **adjusted ring**

```
K_j = P_j             if has_note_value(P_j, V)
K_j = P_j - g * V     otherwise
```

and verifies the spend signature against `(K_1, …, K_n)` instead of `(P_1, …, P_n)`. The tag block is untouched
(`A' * s`), so double-spend behaviour and linkability are unchanged.

Both sides derive `K` from public data only; the chain **ignores** any ring the prover claims and recomputes the
statement itself.

**Why the author believes it binds the value.** An accepting proof yields a short `s` and an index `j` with `A * s =
K_j` and `A' * s = T`. If `has_note_value(P_j, V)` holds, `s` opens a real key whose note the ledger records at
exactly `V`. If it does not, then writing `p` for the (possibly unknown) short preimage of `P_j`, `x = s - p` solves

```
A * x = -g * V        and        A' * x = 0
```

— an **inhomogeneous module-SIS instance with a fixed public target**. That is the new assumption. An honest spender
never needs such an `x`; a cheater claiming a value their note does not hold must produce one.

**The ledger half.** `has_note_value(P, V)` is true iff some output ever paid `P` the amount `V`. A key can be spent
only once (the tag is per key), so while a key is spendable, every note ever paid to it is unspent — "was paid `V` at
some point" and "holds an unspent note of `V`" coincide. This is what lets the ring permit the real member to be a key
holding the value without the verifier tracking per-note spends, which a ring signature cannot support.

## The assumption, stated plainly

> **Inhomogeneous module-SIS.** No efficient algorithm finds a short `x` with `A * x = -g * V` and `A' * x = 0`, for
> the public `g` and any `V` in `(0, MAX_ATOM)`.

Parameters are the ring signature's existing ones: `q ~ 2^32`, `d = 128`, `k = 4`, `ell = 13`, challenge dimension
`10`, `MAX_ATOM = q/2 = 2,147,483,168`, secrets bounded by the proof's response bound. This is **a new assumption
layered on the ring signature's**, not a consequence of it. The author believes it holds at the same level as the
M-SIS instance the ring signature already relies on — same matrix, now with a known target — but that belief is
exactly what needs checking.

---

## What we would like you to tell us

Answer each with **yes / no / cannot-determine**, a reason, and what would change your mind.

1. **The reduction.** Does an accepting, value-adjusted signature really yield a short `x` solving `A x = -gV` and
   `A' x = 0` whenever the real member does not hold value `V`? In particular, does the `A'` part follow, or does the
   tag structure let a cheater avoid it?
2. **Is assumption 2 genuine hardness, or is it easy?** Is inhomogeneous M-SIS with a *known* target actually hard at
   these parameters, or is there a trapdoor/shortcut from the fact that `g` is public, from `V` being a small integer,
   or from many acceptable `V` values?
3. **Is the claimed security level right?** Does it really match the ring signature's M-SIS instance, or does adding
   the target weaken it?
4. **Is the ledger argument sound?** Does the "spendable key ⇒ every note paid to it is unspent" equivalence hold
   across all reachable states — including reorgs, checkpoint restore and multi-input spends?
5. **Edge cases.** `V = 0` makes the shift the identity (every key opens); `V = q` makes `gV = 0`; the bound is
   `MAX_ATOM = q/2`. Are these bounds actually sufficient to stop field/integer disagreement?
6. **The known malleability.** Because the map is not injective in the raw ring (`P2 = P1 + gV` can collide), a relay
   can re-spell a ring reference so that the signature stays valid while the transaction id changes. The author
   believes this is transaction-identity malleability only — not a soundness break. Is that right?
7. **The open one.** Is there any way to claim more value than a note holds that the author has not considered?

If the honest answer to any is "this is broken", **that is the most useful possible outcome** and we will say so
publicly rather than reframe it.

---

## What has already been done (so you do not redo it)

- **A forgery built as a genuine proof over the lie is refused**, by the real verifier, in **both** implementations
  (Python and Rust), through the node's real authenticated p2p transport. Tests:
  `tests/test_testnet_consensus_real_proofs.py::test_a_block_that_forges_its_input_value_is_refused`,
  `tests/test_differential_rust.py::test_the_two_verifiers_agree_that_a_forged_input_value_is_refused`.
- **The regression is proved load-bearing by mutation**: reverting the binding makes those tests fail.
- **The accounting identity alone provably cannot catch this** —
  `tests/test_ledger_properties.py::test_the_accounting_identity_alone_cannot_catch_a_forged_input` — which is why
  the binding exists.
- **The binding relation has been priced with a lattice estimator** (`malb/lattice-estimator`, commit `67e4e7d`,
  classical ADPS16): **2^153.9** (+/-15-bit band). That prices **generic** attacks on an unstructured lattice; it does not model this
  ring's module structure, and it says nothing about assumption 2 specifically.

**None of that is a review.** It is evidence the code does what its author intended, which is a different claim.

## Deliverable

A short report — a few pages is plenty:

- a verdict per question above;
- for anything you believe is wrong, the attack or the gap in the argument;
- explicitly: **what you did not look at**;
- the commit you reviewed, dated and signed, so the project can record it as the review of record.

## Practical

- The construction: `radix_core/candidate_b/lattice/value_binding.py` (203 lines).
- Where consensus uses it: `radix_testnet/tagged.py` (`value_bound`) and `radix_testnet/chain.py`.
- The design note with the full argument: **`docs/VALUE-BINDING.md`** — start here.
- Parameters: `radix_core/candidate_b/lattice/params.py`.
- Run the evidence: `python -m pytest -q tests/test_ledger_properties.py tests/test_testnet_consensus_real_proofs.py`
  (the second is slow — real proofs, a minute or two each).

## Honest context

This is a prototype with **no value, no audit and no security claim**. The author of the construction is not a
cryptographer — that is the entire reason for this request. There is no launched network and no user money anywhere
near it, so a finding that it is broken costs nothing today and is worth a great deal tomorrow.

If it helps: the one-line version of what we are asking is *"is this inhomogeneous M-SIS assumption, used this way,
sound at these parameters?"*
