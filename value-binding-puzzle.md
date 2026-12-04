# The value-binding puzzle — a worksheet

**Goal.** Find a way for this chain to enforce *"a spend cannot declare more value than the note it spends holds"*,
without breaking the privacy it already has.

The current construction is broken (see `docs/VALUE-BINDING-REVIEW.md`). This file gives you the field, the adversary,
the constraints, and a checklist to kill your own idea with before you bring it to me.

Write your attempts under §8. Do not edit anything else — the repo is frozen while you and I work.

---

## 1. The field

| | |
|---|---|
| Ring | `R_q = Z_q[X]/(X^128+1)`, `q = 4,294,966,337` |
| Why that `q` | `ord_256(q) = 4`, so `X^128+1` factors into **32 irreducible quartics** — the ring splits into 32 `F_{q^4}` slots. This is load-bearing: it is what makes the challenge differences invertible and the extracted index one-hot. |
| Ring signature | SMILE (ePrint 2021/564), 1,024 members |
| Matrices | `A` is `k × ℓ` = 4 × 13 over `R_q`; `A'` is the tag block (1 row) |
| What a spend proves | short `s` and index `j` with `A·s = P_j` and `A'·s = T` (the per-key double-spend tag) |
| Amounts | **public** — `DECISIONS.md` D9. Hiding them was investigated and does not work at these parameters. |
| Wire budget | ~120 KB per transaction; a 2-in-2-out spend measures 111,070 B |
| `MAX_ATOM` | `q/2 = 2,147,483,168`. Inputs in `(0, MAX_ATOM)`, outputs in `[0, MAX_ATOM)`. |

The prover already commits to a one-hot index vector (BDLOP) and proves bit-decomposition relations through a
range/carry layer (`docs/ALPHA-SLOTS.md`). So there is more machinery inside the proof than the ring statement alone.

## 2. The adversary — read this twice

Anything not in this list is arguably out of scope; anything in it, your design must survive.

1. **Pays any key they like any amount they like, including zero.** There is no ownership check on an output key and no
   cost to adding a key to the ring pool. *The pool is the ring's approval set, and the approval set is open.*
2. **Chooses which keys are in their ring**, from the pool (1,024 distinct pool keys are required).
3. **Knows a short `s` for any key they can compute**, i.e. for any `K = A·s`. They cannot invert `A` on a target they
   did not construct (that is the SIS assumption, and it is not the obstacle).
4. **Chooses the declared input values**, subject only to `sum(inputs) == sum(outputs) + fee`.
5. **May be the miner**, so they choose the coinbase key and can include several transactions in one block.
6. **Can read the ledger**, including which values each key has been paid.

## 3. What is already ruled out, and why

Do not spend time on these — each was checked and failed:

- **Requiring the opened key to be a pool key.** The attacker plants it.
- **Restricting ring members by age.** The attacker waits.
- **Requiring every ring member to hold `V`.** This is the design's own rejected option: it collapses the anonymity
  set. *(But read §4 — the reason it was rejected may have been too quick.)*
- **Making the ring deterministic per block.** An attacker who can pay keys can target any set.
- **Tighter value bounds.** The attack uses legal values.
- **Adjusting ring members by the declared value** (the current construction). The verifier's own derivation hands the
  attacker the statement. This is the failure to avoid repeating.

## 4. The question that decides everything

**The verifier must become convinced that the opened key holds value `V` — without learning which key was opened.**

Those two halves are in tension, and the tension is the whole problem. Note the reframing it suggests: if the ring
signature already proves *"the opened key is one of these 1,024 keys"*, then the natural way to add a value condition
is to change **which set** the ring is drawn from — i.e. prove membership in *the set of keys that hold `V`* rather
than in the whole pool.

Work out for yourself whether that works, and specifically:

- What is the **anonymity set** then — how many keys hold a given value? Quantify it for a realistic chain. What
  happens for an unusual amount? Is there a way to keep it large (denominations? fixed note sizes? something else)?
- Is the value class of a key *stable* enough to be the ring's basis, given reorgs, checkpoints and multi-input
  spends?
- Does the spender leak anything new? Amounts are already public (D9) — is *"this spend's input holds value V"* new
  information, given the input value `V` is already in the clear?

## 5. Why the last attempt failed — the sentence to keep in view

The refuted argument said:

> The owner of `P_j` knows a short `p` with `A·p = P_j`, so `x = s − p` solves `A·x = −g·V` and `A'·x = 0`.

Both halves are wrong, and the second is why the attack is free:

- `A'·x = T − A'·p`, which is zero **only if the prover published the tag of `P_j`** — i.e. only if they knew `p`.
- **The cheater never opens `P_j`.** They open `K = A·s`, and arrange `P = K + g·V` to be a pool key. There is no `x`
  at all.

**The general lesson: if your construction lets the adversary choose a key AFTER choosing the statement, they will
choose a key that makes the statement true. The key must be fixed independently, or the value must be bound to the
witness rather than to the key.**

## 6. The checklist to kill your own idea

Before writing an attempt down, try to break it with these. If any lands, the idea is dead — that is a good outcome,
not a wasted hour.

1. Can the attacker **plant** a key that makes my condition true, since they can pay any key any amount?
2. Does my check depend on **which key was opened**? If yes, the verifier learns it — so what does it learn, and is
   that already public?
3. Does my construction need to express a relation the proof system **cannot express**? The C-1 research
   (`docs/C-1-VALUE-BINDING.md`) argues every relation provable in `R_q` is a **product of per-slot constraint sets**,
   because the ring splits into 32 independent slots. Integer relations (carries between slots) are not product sets.
   Locate your relation on that boundary — is it per-slot or does it need carries?
4. What is the **added proof cost**, in bytes? At the 120 KB budget a 2-in-2-out spend (111,070 B) leaves **13,858 bytes** of headroom.
5. Does it still work for **multi-input** spends, where each input has its own ring and secret?
6. What happens at the **edges**: `V = 0`, `V = MAX_ATOM`, a note paid twice, a note in a reorged branch?
7. If your design needs a **new modulus or a new proof system**, say so plainly — that is a different, bigger answer,
   not a mistake.

## 7. What "success" looks like

A construction stated so that someone can implement it:

- the statement the **prover** proves, and what the **verifier** checks, precisely;
- the soundness argument in about 150 words, against the adversary of §2;
- the added assumption, if any;
- added bytes and prover cost;
- the anonymity set it leaves, quantified;
- and **your own attack on it** — how you would break it if you were the adversary.

"We cannot do this in this architecture, because ___" is a completely acceptable answer and would be genuinely
useful. It would tell us the project needs a different primitive rather than a patch.

## 8. Write your attempts here

*(Your space — nothing below matters until you write something.)*

### Attempt 1

-

### Why I think it works

-

### How I would break it

-

---

### Attempt 2

-

## 9. For me

Take your time. The code is at `radix_core/candidate_b/lattice/value_binding.py` (the broken part) and
`setmembership.py` (the proof), and `docs/VALUE-BINDING.md` is the superseded design note of the retired construction. Nothing is running in the repo
except your thinking; the theory agent is working separately and we will compare answers.

If you want something run, ask — a candidate can be tested against the adversary in §2 in a few minutes, and the
reproduction in `tests/test_value_binding_is_fixed.py (the inverted pin; the vulnerability it used to assert is reproduced in docs/VALUE-BINDING-REVIEW.md and refused in tests/test_testnet_inflation_regression.py)` is the pattern to attack a new construction with.
