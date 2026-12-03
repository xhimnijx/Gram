# Independent review of the value binding (P0-1)

> **Dated record.** Review of record, 2026-12-03. The figures are the ones quoted at review time, before P0-1b replaced the construction it breaks; the current B0 estimate is 2^153.9 / 2^179.5 at m = 3968, W = 31.

> **Dated snapshot.** Every figure in this document is the one quoted at review time
> (2026-12-03, before P0-1b). The B0 estimate in particular moved when the class row changed
> the masking width: the current figure is 2^153.9 classical / 2^179.5 MATZOV at
> `m = 3968, W = 31` (`docs/ESTIMATOR.md`). The review's argument and its reproduction are
> unchanged; only the quoted security number is superseded. Records are not rewritten.

**Review of record — the answer to `cryptographer.md`.**

**Reviewed commit:** `c2fb5aacc113fb28e8052927878443cf7c551b48` (branch `agent/d10-treasury`,
clean tree), commit date `2026-12-03 10:54:23 +0000`.
**Review date:** 2026-12-03.
**Reviewer:** the DeepSeek Harness agent `lead` (model `deepseek-flash`), session working
directory `C:\Radix`, at the request of the repository author.
**Signature:** there is no cryptographic signature. I am an AI agent and hold no signing key.
This document, the commit hash above and the reproduction in §2 are the whole of what is
attested. **This is not a substitute for a human professional audit**, and the project should
not describe it as one; it is a detailed technical finding that an auditor can check quickly.

---

## 0. Verdict

**The construction is broken. It does not bind value.** A spend can declare any input value
`V < MAX_ATOM` against a key that holds one atom (or none), produce a proof with the real
prover, and be accepted by the real verifier and by `Chain.submit` and `Chain.mine`. I built
that spend and ran it; the run is reproduced in §2. It needs no lattice computation, no
preimage search, and no break of assumption 2. The inhomogeneous M-SIS assumption is not the
obstacle, and it is not what the security of this construction rests on.

The single sentence that the soundness argument turns on is this, from
`docs/VALUE-BINDING.md` §2.3 case 2:

> The owner of `P_j` (if any) knows a short `p` with `A * p = P_j`, so `x = s - p` is a short
> solution of `A * x = -g*V` and `A' * x = 0`.

Both halves of that sentence fail, and so does the premise underneath them:

1. **`A' * x = 0` does not follow.** `x = s - p` gives `A' * x = T - A' * p`, and
   `T = A' * s` is the tag the prover chose. It is zero only if the prover used the tag of
   `P_j` — i.e. only if they knew `p`. A cheater never needs it.
2. **`p` need not exist.** Decoy keys are `ring.sample_uniform` elements with no known
   preimage, and — the fatal case — the prover can *put their own key* in the ring.
3. **The cheater need not open a fixed key at all.** The ring is chosen by the prover from a
   permissionless pool. The cheater picks a short `s`, computes `K = A * s`, and arranges for
   `P := K + g*V = A * s + g*V` to be a pool key. The verifier then derives
   `K = P - g*V` and checks the proof against exactly the key whose witness the cheater holds.
   There is no `x` anywhere: the cheater did not invert anything, they constructed the
   statement.

The rest of this report states the attack, then answers the seven questions.

---

## 1. The defect in one paragraph

The value class test answers the question *"does this key hold `V`?"* for the key the proof
opens. But the prover chooses which keys are in the ring, and the ledger lets anyone put any
key in the ring pool by paying it an output. So the cheater chooses a key that does **not**
hold `V` and whose *shifted* form `P - g*V` is a key they can open. They open that. The
verifier's own derivation — `K_j = P_j - g*V` for every member without a class — hands them
the statement they already know how to prove.

`_check_spend` constrains the ring to 1,024 distinct **pool** keys
(`radix_testnet/chain.py:1987-2007`), but the pool is extended by every output ever created
(`radix_testnet/chain.py:2811-2813`) and an output key is any canonical `k`-element key. There
is no ownership check on an output key and no age or provenance restriction on a ring member.
The pool is the approval set, and the approval set is open to the attacker.

---

## 2. The attack, and the run

### 2.1 The steps

1. Choose a target `V` in `(0, MAX_ATOM)` — e.g. `1_000_000_000` — and any short secret `s`
   (I used `ring.sample_vector(..., small=True)`, the ordinary keygen distribution).
2. Compute `K = A * s` and the planted key `P = K + g*V` (`value_binding.adjusted(K, V)`).
3. Get `P` into the ring pool by paying it any amount other than `V`. A 0-atom output is
   enough; one atom is a realistic payment. `P` then has value class `{that amount}`, and
   `has_note_value(P, V)` is false.
4. Build an ordinary tagged spend whose ring contains `P` and 1,023 other pool keys, with
   `input_values = (V,)`, an output of `V - 1` to the attacker and `fee = 1`. The "secret" is
   `s` and the "public key" handed to the builder is `P`. `build_tagged_spend` derives the
   adjusted ring, finds that `P` shifts to `K = A * s`, and the prover's own check
   `A * s == statement.keys[index]` (`setmembership.py:664-665`) **passes**, because the
   statement key *is* `A * s`.
5. `Chain.submit` derives the same adjusted ring, the real verifier accepts, and `Chain.mine`
   puts it in a block. The balance rule is exact over declared numbers, so it balances.

Repeat with a fresh `s` and a fresh planted key for each transaction. The per-transaction
ceiling is `MAX_ATOM - 1` atoms, and the accounting cannot notice — see §4.

### 2.2 The observed run

Python reference prover and verifier, `prover.set_backend("python")`, `P.DEPTH = 2`,
`q = 4,294,966,337`, `MAX_ATOM = 2,147,483,168`. Genesis pays the faucet key 4,000 atoms and
the planted key 1 atom:

```
setup: P = A*s + g*V computed; P holds 1 atom at genesis
genesis: pool has planted key: True | class: {1}
proof built in 36.4s
chain-derived statement member for the planted key == A*s: True
real verifier verdict: True
chain.submit ACCEPTED, txid: d9b77e8dec617cae
mined in block 1 | txs in block: 1
created_atoms: 1000004000 | minted: 0 | supply:
  {'notes_ever': 1000004000, 'treasury': 0, 'spent': 1000000000, 'burned': 1,
   'minted': 0, 'genesis': 4001, 'circulating': 4000, 'consistent': True}
```

`created_atoms` went from 4,001 to 1,000,004,000: **999,999,999 atoms created from nothing**,
with `total_supply()['consistent'] == True`. The 36.4 s is the cost of producing a genuine
depth-2 SMILE proof in CPython, not the cost of finding the attack; the attack itself is
instant and consists of one ring addition.

The script that produced this is reproduced in §7. No repository state was modified; the
planted key arrives through an ordinary genesis allocation, which is exactly how an ordinary
1-atom payment would arrive through a block.

### 2.3 Why the existing evidence does not see it

Every cited regression forges against the spender's *own* key: they take a real key `A * p`,
declare a value the note does not hold, and the shift `A * p - g*V` has no witness, so the
prover refuses and the verifier rejects. That is the case the construction does handle. The attack uses a key that
has no witness for its raw form at all, so there is nothing for the shift to take away.

`test_the_builder_binds_the_declared_value_when_it_is_given_the_ledger` is the closest test to
this one, and it passes for the wrong reason: it asserts that the prover raises
`"the secret does not open the claimed ring member"`. In the attack the secret *does* open the
claimed ring member — the claimed member is the adjusted one.

### 2.4 A one-block variant (reasoned, not executed)

`Chain._apply` snapshots the value classes before the block but checks ring membership against
the **live** pool (`chain.py:2811-2813` appends output keys during the same loop, and
`chain.py:2786-2788` resolves references against `self.pool`). So a block can contain
transaction 1 paying a planted key and transaction 2 spending it, with the same anchor classes
throughout. Such a block would be refused by mempool admission of transaction 2 at the tip, but
a miner can build it directly, and `Chain.append(..., verify_transactions=True)` would accept
it. I did not execute this variant; the two-block variant in §2.2 is sufficient and is
executed.

---

## 3. Answers to the seven questions

Verdicts are **yes / no / cannot-determine** as requested.

### 1. The reduction — **No**

An accepting value-adjusted signature does **not** yield a short `x` with `A x = -gV` and
`A' x = 0` when the opened member does not hold `V`.

* **The `A'` part does not follow.** Writing `x = s - p` gives `A x = -gV` but
  `A' x = T - A' p`. `T` is the prover's own tag, `A' s`, so the `A'` condition is satisfied
  only if the prover deliberately published the tag of `P_j` — which requires knowing `p`,
  which is the thing they are assumed not to have. **The tag structure lets a cheater avoid
  it; the assumption carries an extra constraint the reduction cannot deliver.**
* **The `p` step is not available in the cases that matter.** Decoy keys have no short
  preimage by construction, and a planted key `P = A s + gV` need not have one either. The
  reduction needs the *existence* of `p`, not knowledge of it, but existence is exactly what
  the adversary is free to deny.
* **The conclusion is not the one the protocol needs.** What the protocol needs is: no
  accepting proof exists for a declared `V` that is not a value of a note at the opened key.
  The attack exhibits one. The correct extraction statement is: accepting proof ⇒ short `s`,
  index `j`, `A s = K_j`, `A' s = T` — and then the verifier's derivation
  `K_j = P_j - gV` is *satisfiable by construction* whenever `P_j = A s + gV` is a pool key.

**What would change my mind:** a written argument that the ring's members are fixed
independently of the prover and all have short preimages unknown to them; or a consensus rule
that makes the ring an immutable set the spender cannot extend. Neither exists, and the second
cannot exist on a permissionless ledger, since any key can be paid.

### 2. Is assumption 2 genuine hardness? — **No, not as the operative assumption**

For the **fixed-target** problem as stated, the hardness looks genuine: `g` is a SHAKE256
output reduced mod `q` and carries no structure; `V` small is just a scalar multiple of a
known vector, so the target is a pseudorandom coset representative, not a short vector and not
a lattice element; a known target does not make SIS easier for a random target (standard
random self-reducibility of the target). At the verifier's response bound (β ≈ 2^17.8, see
below) the delta model puts it in the same band as the ring signature's own SIS instance.

But the assumption is **not what the construction needs**:

* The cheater may choose `V`, not merely the amount. So the relevant problem is the *joint*
  search for a short `(x, V)` with `A x = -gV` — equivalently a short vector in the kernel of
  the 4-row module `[A | -g]` with `V` a scalar. That is a homogeneous SIS instance of
  essentially the same delta-model size, not a break, but a different instance from the one
  stated and one the 2^154.8/2^158.0 figures do not price.
* "Many acceptable `V`" is therefore a real reduction in the adversary's problem, even if a
  small one. It is not the break; it is a reason the assumption should be restated.
* The break itself needs **none** of this. The attacker constructs `P = A s + gV`; no
  inversion of `A` on any target occurs.

**What would change my mind:** a lattice estimate for the joint problem at this exact bound,
plus a statement of the assumption that quantifies over the adversary's ability to add keys to
the pool — which is not a lattice problem and cannot be fixed by parameters.

### 3. Is the claimed security level right? — **No**

The quoted **2^154.8** is the BDLOP commitment *binding* relation B0 (10 rows, 33 columns,
`docs/ESTIMATOR.md`), and **2^158.0** is relation A (4 rows, 13 columns, SIS with target
2β′ = 193,024) — the ring signature's knowledge-soundness extraction relation. Neither is the
inhomogeneous target of assumption 2, and the design note itself says the estimator "says
nothing about assumption 2 specifically" (`cryptographer.md` line 122). So the number quoted
is not evidence for the new assumption, only for the commitment it inherits.

If the reduction were repaired to a fixed-key statement, the response bound would be
`β = σ·sqrt(2Wd)` with `W = 30` at the tagged statement, σ ≈ 2,541, so β ≈ 222,700 (2^17.8),
within ~0.2 bits of relation A's 2^17.56 target — the "same level" claim would then be
defensible *for that repaired statement*. The deployed construction's level is not 2^154.8; it
is 0. And the variant the reduction actually yields (no `A'` row) is a different instance that
was never priced; the variant the assumption states (`A' x = 0`, five rows) is harder than the
one needed, which is a harmless direction but means the stated instance is not the one the
proof system produces.

**What would change my mind:** an estimator run on the inhomogeneous target at the response
bound, and a soundness reduction that does not require the cheater to open a fixed key.

### 4. Is the ledger argument sound? — **No, though the equivalence itself holds**

The equivalence "a key that is still spendable holds every note ever paid to it unspent" is
true in every reachable state I examined:

* the tag is per key and is checked before the proof (`chain.py:1925-1935`), and a key's tag
  is published once;
* `Chain.rebuild` replays from genesis into a fresh chain, so the classes are re-derived, not
  carried over;
* `Chain.append` snapshots `outputs` and restores it by *replacing the mapping* on a refused
  block (`chain.py:2649`), and `_with_prospective_state_root` does the same; the
  `note_values` cache fingerprint is `(id(outputs), len(outputs))` and the restore path resets
  both id and key, so I found no stale-class path;
* the anchor classes are snapshotted before the first transaction of a block, so an earlier
  transaction in the same block cannot change a later transaction's statement;
* checkpoint restore rebuilds `outputs` from the *all-time* output list and `note_values` is
  derived from it (`checkpoint.py:477-487`), not persisted.

The argument fails for a different reason: **it is irrelevant to the adversary.** The
equivalence says what is true of a key that holds `V`; the cheater opens a key that holds a
different value, and the verifier's value-class test on *that* key is what shifts it into the
statement the cheater can prove. The equivalence is a statement about honest spenders, and
soundness is a statement about dishonest ones.

Two further gaps in the ledger half:

* **Multi-input, item 2 is a non sequitur.** "Distinct tags mean distinct secrets — and
  opening distinct ring members under distinct secrets means the inputs are backed by distinct
  keys" (`docs/VALUE-BINDING.md` §2.6). Distinct tags do mean distinct secrets; distinct
  secrets do **not** mean distinct keys, because `s ↦ A·s` is not injective on short vectors
  (the kernel has dimension `9·128`). The implication needs the assumption that no two short
  secrets open one key — a *homogeneous* SIS assumption for `A`, distinct from the tagged
  assumption, and not stated. It is plausibly hard at these parameters, so this is a gap in
  the argument rather than a break; but the load-bearing "hence distinct notes" does not
  follow from the text.
* **Checkpoint restore does not re-validate note values.** `checkpoint.py:483` takes
  `int(value)` from the checkpoint with no `0 <= value < MAX_ATOM` check, and a state-only
  restore is a documented trust anchor. A malicious or corrupted checkpoint can therefore
  plant a value class directly. That is a trust-boundary issue rather than the P0-1
  construction, but it is on the path this argument relies on.

**What would change my mind:** a proof that the *opened* member must be a key that holds a
note, which is the property the design needs and does not have.

### 5. Edge cases — **Yes, the bounds do what they claim; no, they do not stop the forgery**

The bounds are correct for their stated purpose:

* `MAX_ATOM = q // 2 = 2,147,483,168`; inputs are in `(0, MAX_ATOM)` so the largest declared
  value is `2,147,483,167`; two inputs sum to at most `4,294,966,334 < q = 4,294,966,337`, so
  even the (integer) sum does not wrap;
* `V = 0` is refused for inputs, so the identity shift is unreachable;
* `V = q` and its multiples are above `MAX_ATOM` and therefore unreachable;
* `adjusted()` reduces `delta mod q`, and for every allowed `V` the factor `q - V` is a unit
  and nonzero, so no field/integer disagreement exists for allowed values.

But the bounds do not touch the break:

* an output value of **0** is allowed (`[0, MAX_ATOM)`), and a 0-atom output is enough to put
  a planted key in the pool. The V=0 guard on inputs is not a guard on the pool.
* the maximum is reached per transaction, and the attack uses allowed values only. Nothing in
  the bounds constrains *which* key the vetted value is claimed against.
* minor, and separate: a key whose only note is 0 can never be spent honestly (inputs must be
  positive), so a 0-atom output is a permanently unspendable note — a deflation/usability
  quirk, not a soundness issue.

**What would change my mind:** nothing in this section; the edge cases are handled as
documented. The break is not an edge case.

### 6. The known malleability — **Yes, transaction identity only — with a correction**

`P ↦ P - gV` is not injective, so two rings can adjust to the same statement and a signature
that verifies on one verifies on the other; the ring references are outside the signed message
(S-4), so the transaction id changes while every ledger-relevant field stays the same. That
part of the note is right: it cannot change the declared value, the outputs, the tags or the
state, and the spent tag still prevents a second spend.

The correction: **the description overstates what a relay can do.** The wire carries 12-byte
key references resolved against the node's pool (`chain.py:3045-3061`), so a relay cannot
substitute an arbitrary key — it needs a *colliding key already in the pool*. So the
malleability requires a pair `(P1, P2 = P1 + gV)` in the pool, which only someone who paid the
colliding key can arrange. It is a nuisance, not a general relay capability.

The important correction is the other direction: **this same non-injectivity is the seam of
the forgery.** The note treats the collision as something that "can happen"; the attacker does
not wait for it, they *choose* it (`P2 := A s + gV`). The known consequence and the break are
the same fact, which is why the design note's reassurance is misleading.

**What would change my mind:** a rule that makes colliding pairs unrepresentable in the pool,
which would require binding the raw ring (and would still not stop §2, since the attacker
controls both members of their pair).

### 7. The open one — **Yes: the key-injection forgery**

That is §2. Variants worth recording:

* **Coinbase key.** The miner chooses the coinbase key, so they can set it to
  `A s + gV` and use the matured reward note as the value class. It costs one reward and 100
  blocks, and needs no output transaction.
* **Zero-value output.** No dust is needed at all.
* **Repeatability.** Each iteration needs a fresh planted key and a fresh `s`; the minted
  coins pay for the next plant, and the per-iteration ceiling is `MAX_ATOM - 1`.
* **The one-block variant** of §2.4.
* **Multi-input** doubles the per-transaction ceiling for free (two planted keys, two tags),
  and independently the "distinct tags ⇒ distinct keys" gap of Q4 is the only reason one key
  could not be counted twice.

The common shape: the security argument is about a note that an honest spender holds; the
forgery is about a key the adversary creates. The construction has no mechanism that
distinguishes the two.

**What would change my mind:** a consensus rule that ties the opened member to a note the
adversary cannot mint. I do not believe one exists in this architecture; see §5.

---

## 4. Why the accounting still says "consistent"

`total_supply()` reads `notes_ever = created_atoms` and `spent = spent_atoms`, and reports
consistent when `notes_ever + treasury + burned - spent == genesis + minted`. In the run,
`created_atoms = genesis + input_value - fee` and `spent_atoms = input_value`, so the identity
balances exactly. This is the defect `tests/test_ledger_properties.py` already documents, now
reintroduced through the input side instead of the output side. The conservation identity
cannot be the check here; it was never able to be.

---

## 5. What would fix it, and what would not

**Would not:**

* restricting rings to keys above some age — the attacker waits;
* requiring the opened key to be a pool key — the attacker plants `A·s` too;
* requiring every ring member to hold `V` — collapses the anonymity set and is the check the
  design note correctly rejected;
* making the ring deterministic per block — an attacker who can pay keys can still target the
  set;
* additional value bounds — the attack uses allowed values.

**Would**, if amounts are to stay public: the value must be tied to the *witness*, not to the
key. The note needs to carry a commitment to `(p, V)` and the spend proof must prove that the
same witness opens a commitment whose `V` equals the declared value. The existing proof system
can express `R_q`-linear relations on committed messages; that is the shape this needs, and it
is C-1's coin-binding layer — a research item, not a patch, and it would need its own review.

Until then the honest status is: **P0-1 does not close the inflation defect.** The regression
suite proves the narrow forgery against the spender's own key is refused; it does not prove
value binding.

---

## 6. What I did not look at

* **The SMILE proof system itself.** I did not audit `setmembership.py`, the extraction
  argument, the Fiat–Shamir transform, the rejection sampling or the commitment scheme. The
  reduction in Q1 inherits the SMILE knowledge-soundness argument, which the repository itself
  records as unwritten (`docs/PAPER.md` §8, `audit/AUDIT-1-PROOF.md`). My finding does not
  depend on any of it.
* **The Rust implementation.** I read `rust_backend.py` only. I did not execute the Rust
  prover or verifier: the sandbox has no writable temporary directory and the Rust path spawns
  a subprocess. The attack is in the statement derivation, which is shared; I verified the
  Python reference path end to end.
* **The project's own test suite.** `pytest` and `cryptography` are not installed in this
  environment and the file sandbox is read-only, so the cited regressions were read, not run.
  There is no test that plants a key, so they cannot catch §2 regardless.
* **No new lattice estimate.** The Q2 judgement that the joint problem is roughly the same
  size as relation A is a delta-model extrapolation from `docs/ESTIMATOR.md`, not a run, and I
  did not reproduce the estimator.
* **The wallet, p2p, mempool policy, checkpoint signature scheme, and the C-1 confidential
  amount design** beyond what Q4 needed. I did not examine the fork-choice or finality paths.
* **The one-block variant of §2.4.** Reasoned from `_apply`, not executed.
* **The other review documents** (`REVIEW-FINDINGS.md`, `docs/C-17-STRUCTURAL.md`,
  `audit/AUDIT-1-PROOF.md`) were consulted for context, not audited.

---

## 7. Reproduction

Environment: CPython 3.12.10 on Windows, repository at commit `c2fb5aac`. The environment has
neither `pytest` nor `cryptography`, so `radix_core/__init__.py` cannot run; the script below
installs `radix_core` and `radix_testnet` as namespace packages with `__path__` set, which is
the only deviation from an installed run.

```python
import sys, types, random
for name, path in [("radix_core", r"C:\Radix\radix_core"),
                   ("radix_testnet", r"C:\Radix\radix_testnet")]:
    m = types.ModuleType(name); m.__path__ = [path]; sys.modules[name] = m

from radix_core.candidate_b.lattice import ring, value_binding as VB, ring_signature as RS
from radix_core.candidate_b.lattice.params import SMILE
from radix_core.candidate_b.lattice.spend import Output
from radix_testnet import chain as C, params as P, prover, tagged as T

prover.set_backend("python")
parameters = P.parameters()
V = 1_000_000_000

faucet_secret, faucet_public = RS.keygen(parameters, random.Random(101))
s = ring.sample_vector(random.Random(20261203), SMILE.matrix_cols, small=True)
A_s = tuple(ring.dot(row, s) for row in parameters.matrix)
planted = VB.adjusted(A_s, V)          # P = A*s + g*V

chain = C.Chain(parameters=parameters, depth=P.DEPTH)
chain.genesis([(faucet_public, 4000), (planted, 1)])   # P holds 1 atom, not V

indices = (tuple(chain.ring_for(planted, random.Random(13))),)
ring_keys = tuple(chain.pool[i] for i in indices[0])
forged = T.build_tagged_spend(
    parameters, secrets=(s,), publics=(planted,), rings=(ring_keys,),
    input_values=(V,), outputs=(Output(key=faucet_public, value=V - 1),),
    fee=1, anchor=chain.anchor, rng=random.Random(14), note_values=chain.note_values())

assert T.value_bound(forged, chain.note_values()).rings[0][forged.rings[0].index(planted)] == A_s
assert prover.verify_tagged(chain.parameters, T.value_bound(forged, chain.note_values()))
chain.submit(forged, indices)
chain.mine(timestamp=chain.tip.timestamp + 120)
print(chain.created_atoms, chain.total_supply())   # 1000004000, consistent: True
```

One proof is ~36 s in CPython. The `Chain.genesis` call is the only shortcut: it puts the
planted key in the pool with a note of value 1, exactly as a 1-atom payment in a block would
(`chain.py:2811-2813`). Everything after it is the unmodified consensus path.

---

## 8. Summary

| # | Question | Verdict |
|---|---|---|
| 1 | Does the reduction work? | **No** — `A' x = 0` does not follow, `p` need not exist, and the cheater need not open a fixed key. |
| 2 | Is assumption 2 genuine hardness? | **No, not as deployed** — the fixed-target problem is plausibly hard, but it is not the operative assumption; the joint `(x, V)` problem is a different instance, and the attack uses neither. |
| 3 | Is the claimed level right? | **No** — 2^154.8 prices commitment binding, not this; the deployed level is 0. |
| 4 | Is the ledger argument sound? | **No** — the equivalence holds, the conclusion does not; multi-input's "distinct secrets ⇒ distinct keys" needs an unstated SIS assumption. |
| 5 | Are the edge-case bounds sufficient? | **Yes for their stated purpose; no for soundness** — a 0-atom output is enough to plant a key. |
| 6 | Is the malleability only transaction identity? | **Yes**, with the correction that a relay needs a colliding key already in the pool — and that collision is the same seam as the forgery. |
| 7 | Any unconsidered way to claim more? | **Yes — §2, the key-injection forgery, reproduced.** |

The most useful thing I can say is the one the brief asks for: **this is broken.** The
value-binding construction does not bind value, and the inflation defect it was built to close
is still open. The report should be read together with the note that the same seam
(`P := A·s + g·V`) is the known malleability of Q6, so the fix is not a tightening of the
existing rule but a different binding.
