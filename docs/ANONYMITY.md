# Anonymity: what is 1,024 and what is not

**One line:** the ring has 1,024 members and the signature does not reveal which one signed. The
**effective** anonymity set is smaller — it is the number of ring members whose note holds the declared
value — and on this chain that number is public, often **1**.

This document exists because the project said "sender anonymity within a ring of 1,024 keys" while the
effective number was never 1,024. Both halves are true; only one of them is the privacy property a user
cares about.

## The structural argument

A spend declares its input value `V` in the clear (amounts are public — `DECISIONS.md` D9). The verifier
derives, for every ring member `P_j`, the class component

```
b_j = 0   if the anchor ledger records a note of value V under P_j
b_j = 1   otherwise
```

and an accepting proof forces `b_ι = 0` for the opened index `ι` (P0-1b: the proved matrix's last row is
identically zero, so a member with `b_j = 1` is outside its image). Every one of those components is a
function of public data: the ring references on the wire, the declared `V`, and the ledger.

So an observer computes the same set the verifier does:

```
effective anonymity set = { j in ring : b_j = 0 }
```

and the signer is one of those members. The signature hides *which* one; public data narrows it to that
set.

## The bound

Each member of that set holds a note worth exactly `V`, and the total supply is `S`. Therefore

```
|effective set| <= |{notes of value V}| <= S / V
```

This is information-theoretic under public amounts. No ring construction, no binding rule and no proof
system change can widen it: to be a candidate signer you must hold a note of that value, and the ledger
says who does.

At the shipped constants (`S = 570,100,000` atoms = 5,701,000 units):

| declared value | at most this many notes can exist | full 1,024-ring possible? |
|---|---:|---|
| 1 unit | 5,701,000 | yes |
| 1,000 units | 5,701 | yes |
| 5,567 units | 1,024 | exactly |
| 10,000 units | 570 | no |
| 100,000 units | 57 | no |

## The measurement

On the shipped genesis construction, measured rather than argued:

```
pool size                     1025   (1024 deterministic decoys + 1 genesis key)
pool keys with a note            1
ring size                     1024
class-0 members in the ring      1   of 1024   for V = 4,000 atoms
```

The decoy pool is deterministic keys that never received a note, so for the ordinary case the effective
set is one member and the proof names the spender.

## Why P0-1b did not cause this

The **retired** construction shifted every non-holder's member by `-g·V`. That member had no witness, so
it could not be the signer either — the effective set was already `{ j : the ledger records V at P_j }`.
P0-1b makes the filter exact instead of hardness-based, but it does not change which members are
candidates. **The effective set was already `n_V` when the project claimed 1,024.**

## What would fix it

Only hiding the amount. If `V` is committed rather than published, an observer cannot compute `b_j` and
the effective set is the ring again. That is C-1's confidential-transaction design, which needs a
commitment scheme plus range proofs plus the coin-binding layer — a different proof system and a new
modulus (`docs/C-1-VALUE-BINDING.md`, `docs/DECISIONS.md` D9).

**Denominations help but do not fix it.** Restricting outputs to a small set of standard values raises
`n_V` for those values, and that is worth doing. It cannot raise it above `S/V`, so it does nothing for
large transfers, and it does not help until a denomination has many notes.

## What the project may honestly claim today

- **Signature level:** 1-of-1,024 — the proof does not reveal which member signed, and the ring digest
  binds the ordered member sequence.
- **Effective:** 1-of-`n_V`, where `n_V` is public and bounded by `S/V`. For an amount only one key
  holds, that is 1.
- **Recipient unlinkability:** this is a separate property (one-time addressing, C-8) and is unaffected.
- **Not claimed:** that an observer cannot identify the sender of a transfer of an unusual amount.

Recorded as `DECISIONS.md` D2's dated correction, and as a limit, not a bug to schedule.
