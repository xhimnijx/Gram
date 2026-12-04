# Zero knowledge: what we have, what blocks confidential amounts, and what would overturn it

**Purpose.** This is an attack brief, not a status report. It states precisely why **confidential amounts** -- hidden
values with a sound range and balance proof -- do not work in this construction, and what a researcher would have to
show to overturn that. It is written so that someone who has not read this repository can start from the obstruction
rather than from the 300 documents around it.

**Status:** the obstruction is proven for the class of proof systems this project uses, and it is executable
(`experiments/value_binding_obstruction.py`). It is **not** a claim that lattice-based zero knowledge is impossible,
and it is not a claim that this chain can never have confidential amounts. It is a claim about *this* proof system and
about what changing it costs.

**Last substantive change:** 2026-12-03. If you find an error here, that is the most useful outcome this document can
have.

---

## 1. First, split the question: "make this ZK" has five meanings

Only one of them is blocked. Saying "ZK is impossible here" without splitting them would be wrong.

| # | What "ZK" could mean | Status in this tree |
|---|---|---|
| **Z1** | **The proof hides its witness** (textbook zero knowledge: there is a simulator) | **Believed yes, unproven here.** The SMILE sigma protocol is witness-hiding; the Fiat-Shamir transform gives NIZK in the random-oracle model. The *argument* (the simulator) is not written in this repository, so this is a belief, not a proof. |
| **Z2** | **The spender is hidden among a ring** | **Yes, in the proof.** A spend proves "one of 1,024 keys" without revealing which. Caveat: the *effective* anonymity set is `n_V`, the number of ring members whose note holds the declared value, which is public and usually 1 (`docs/ANONYMITY.md`). That is a metadata leak, not a ZK failure. |
| **Z3** | **The amount is hidden** (confidential transactions: value commitments, range proof, balance) | **Half blocked, and the halves are separated by measurement.** Balance can be a public check on homomorphic commitments (§5 R2, measured); range/non-negativity is the part this proof system cannot express. |
| **Z4** | **Arbitrary NP statements are provable** | **No.** The system proves one specific relation class (slot-wise commit-and-prove). It is not a general-purpose proof system. |
| **Z5** | **The recipient is hidden / payments unlinkable** | **Yes**, via one-time addresses (`radix_testnet/stealth.py`), independent of the proof system. |

So the honest answer to "can we make this ZK" is: **it already is, for Z1/Z2/Z5; Z3 and Z4 are the real questions, and
Z3 is blocked by an algebraic obstruction rather than by missing implementation.**

---

## 2. The construction we have, in one paragraph

The proof system is SMILE (ePrint 2021/564), transcribed here as a set-membership ring signature over
`R_q = Z_q[X]/(X^128+1)` with `q = 4,294,966,337`. A commitment is BDLOP-style:
`(t; u) = (B; b)·s + (0; m)` with `m` the committed message -- **linear (additively homomorphic) in `m`**, hiding under
Module-LWE, binding under Module-SIS (`radix_core/candidate_b/lattice/bdlop.py`). The verifier checks polynomial
identities over `R_q` among committed messages, public ring elements and the Fiat-Shamir challenges, plus slot-local
predicates on challenges and norm bounds on transmitted elements.

Since D14/P0-1b the chain also proves that a spend's declared value is bound to the note it spends, using an
identically-zero row in the proved matrix. That is **soundness for public amounts**. It does nothing for Z3: hiding the
value is a different problem from binding it.

---

## 3. The obstruction, stated exactly

### 3.1 The lemma

**Lemma (decomposition).** Take any proof system in the SMILE/BDLOP commit-and-prove family: the verifier checks only
`R_q` polynomial identities on committed messages, plus challenge-slot predicates and norm bounds. Then the set of
committed-message tuples for which an accepting proof exists is a **product** `∏_s S_s` of per-slot constraint sets,
where `s` ranges over the 32 quartic slots of `R_q`.

*Why.* `q ≡ 1 mod 4` with `ord_256(q) = 4`, so `R_q ≅ ∏_{s=1..32} F_{q^4}`. Ring multiplication is slot-wise, so every
polynomial identity decomposes: no equation contains two different slots. The prover's masks and responses are
independent of the committed messages, so the honest prover runs on any tuple satisfying the per-slot equations -- the
lemma's converse direction is constructive and needs no extraction argument.

*Conditional on:* SMILE's extraction argument (unwritten here -- `docs/PAPER.md` §8). The constructive direction, which
is all the corollary uses, does not need it.

### 3.2 The corollary: the statements we want are not product sets

The range statement -- "this committed polynomial is a coefficient-domain base-4 digit polynomial" -- has witness set
`H = {Σ_{i<32} d_i X^i : d_i ∈ {0,1,2,3}}`. `H` is **not** a product of per-slot sets: take any two-digit polynomials
and, in each slot, take the slot value from one or the other ("splice"). The CRT map is linear and injective, so the
spliced tuple is a genuine message. **Measured: 200/200 splices are not digit polynomials, and 200/200 pass every
per-slot test.**

The balance relation fails the same way: splice one mask shared by two honestly balanced output pairs; every slot of
the pair looks like a real balanced witness, and the spliced pair is unbalanced (200/200 measured).

Since any product set containing `H` contains the splice, **every** slot-wise constraint set that accepts honest
witnesses also accepts a message the range statement must reject. Adding more polynomial identities cannot help: the
class is closed under slot-wise conjunction.

### 3.3 Two natural escape attempts that do not work

**The trace functional.** There is a public polynomial `w4` with `P(w4, m) = Σ 4^i d_i` on digit messages, recovering
the amount modulo `q`. It cannot be checked: the verifier only ever sees `c·m`, and `P(w4, c·m)` is a *different*
linear functional from `P(w4, m)` for every non-scalar challenge (measured not proportional). Even plain evaluation
`m ↦ m(4)` is a single coefficient of a public ring product, and a ring identity is strictly stronger than a
coefficient condition: for any non-zero public `w` there is an `m` with `m(4) = 0` and `w·m ≠ 0`.

**The one coefficient-wise check in the protocol** (`h[0:4] = 0`) applies to a *transmitted* element pinned by the
equations; it cannot be steered at a coefficient of a hidden message.

### 3.4 The precise missing primitive

The verifier can multiply committed messages by *public ring elements* -- which is **diagonal** in the slot basis. The
relations that confidential amounts need are `Z_q`-**linear** over the *slot-coordinate* vectors, with a public matrix
`M` that is not diagonal (the coefficient-to-slot transform is Vandermonde). A proof system that lets the verifier
impose `v₁ = M·v₂` on committed coordinates escapes the lemma.

That primitive exists in the literature: the **unstructured linear proof (ULP)** of Esgin–Nguyen–Seiler
(ePrint 2020/518). SMILE does not include it -- SMILE is built on BDLOP plus a linear-relation primitive that is
diagonal only. So the bridge is missing *here*, not missing from lattice cryptography.

---

## 4. The five constraints, and why each is not a parameter tweak

1. **The algebra decides what is provable.** The obstruction is a property of the relation class, not of the
   parameters, the digit encoding, or the base. No encoding that couples slots can be enforced; any encoding that does
   not couple slots gives you one amount *per slot* (32 independent asset units) and no proof that they are equal.

2. **The missing primitive must be built, not tuned.** A ULP is a new proof system component: its own soundness
   argument (its extraction uses the weak opening and Galois automorphisms), its own transpilation into this
   repository's two implementations, and its own cost.

3. **A ULP forces a different modulus.** The published ULP/range-proof machinery is stated for **fully splitting**
   rings, `q ≡ 1 mod 256` for `d = 128`. The prototype modulus has `ord_256(q) = 4` -- chosen *because* a challenge
   difference then vanishes in a slot with probability `q^-4`, giving ≈2^-123 over 32 slots. Fully split, the same
   argument gives `q^-1 ≈ 2^-32` per slot unless amplified with Galois automorphisms. So: new modulus, new extraction
   argument, a fresh estimator run (C-2), a fresh automorphism/structural analysis (C-17) for a more structured ring,
   and a rewrite of the soundness accounting. This is a hard fork of the proof system, not a flag.

4. **The size budget.** The 8.3 KB target was **withdrawn by D7**; the operative row is **≤ 120 KB wire per 2-in/2-out spend**, and the shipped envelope is already **2.05x** that row (D11). Against the operative budget:
   - the only in-system construction (amount in slot 0, `K = 30` binary planes per amount, `e`-weighted relations --
     `radix_core/candidate_b/lattice/slot_amounts.py`) is **85,248 B of proof, ≈213 KB on the wire: 1.78x**;
   - the paper's own confidential transaction is a **26.49 KB proof ≈66 KB on the wire, 0.55x** -- inside the budget;
   - the published ULP/range primitives cost ~11.8 KB for a 32-bit range proof on their own.
   (The 25.7x figure in earlier revisions compared against the withdrawn 8.3 KB target; C-1's 2026-12-04 audit corrected it.)

5. **The device, quantum and setup constraints, together.** The architecture decision (`docs/ARCHITECTURE-DECISION.md`)
   measured the transparent hash-based route: a monolithic STARK at production parameters is **2.49 GiB peak for a
   path-only proof and 8.61 GiB for a composed spend proof**, against a phone cap of 1 GiB. Bulletproofs and all
   pairing-based systems are excluded by the post-quantum requirement (they are elliptic-curve). So the remaining
   space is lattice proof systems whose prover memory and proof size must both fit -- and the lattice proof systems
   that fit *sizes* (ULP-based range proofs) are the ones needing the fully-splitting modulus and rewrite above.

**What is *not* a constraint:** verification cost (25–71 ms measured; nodes are fine under every option), and
commitment hiding (the BDLOP layer is hiding under Module-LWE). The constraint is the **spender's device** and the
**expressible relation**.

---

## 5. What would overturn it: five concrete routes

Each route lists what must be *shown*, not what must be hoped. Routes are ordered by how much they preserve the rest
of the system.

### R1 — Add a ULP and a fully-splitting modulus (the paper's own route)

**Claim to establish:** a proof of `Z_q`-linear relations over committed message coordinates, inside a lattice
commit-and-prove system with a fully splitting `R_q`, at a size and prover memory that fit the device budget.

**What must be demonstrated:** a written ULP soundness argument (or a citation to one that applies at these
parameters); a new prime `q ≈ 2^32` with `q ≡ 1 mod 256` and a re-run estimator showing the Module-SIS/Module-LWE
levels hold; a structural/automorphism analysis of the fully-split ring (the HAWK lesson -- structural weaknesses appear
exactly where rings become more structured); a Python statement-level prototype hitting the published sizes; then the
Rust port. Sizes to beat: ~11.8 KB per 32-bit range proof is *already* more than the 8.3 KB wire target.

**This is the most likely route to succeed and the most expensive: months, both languages, audited.**

### R2 — Move balance out of the proof (measured: it works)

**Result: confirmed.** `experiments/confidential_balance_feasibility.py` checks this with the real commitment code
(`radix_core/candidate_b/lattice/bdlop.py`), and `tests/test_confidential_balance_feasibility.py` pins it:

* the BDLOP commitment is **additively homomorphic** in the message row: `commit(v₁) + commit(v₂) = commit(v₁+v₂)`,
  with the masks adding;
* a spender who knows every input's opening can choose output masks that cancel, after which the verifier's check
  `Σ C_in − Σ C_out = fee` is a **public ring-element equality** -- no zero-knowledge proof and no missing primitive;
* a spender who does *not* cancel the masks is caught, so the check is a real constraint rather than a formality;
* the check is a **field equation**: an output of `q − 1` (i.e. `−1`) balances and **mints one unit** (measured: the
  integer difference is exactly `q`). Range and non-negativity are therefore not optional.

So the confidential-amount problem splits cleanly:

| half | status |
|---|---|
| **balance** | a public check on homomorphic commitments; no proof-system change needed |
| **range / non-negativity** | needs the primitive §3.4 says is missing (ULP), or the slot-0 construction, which is conditional and 1.78x over the operative (120 KB) wire budget |

**What R2 does not give you:** binding the value commitment to the note's key. A public balance check says the
*committed values* sum correctly; it does not say a value commitment belongs to the note being spent. That is the
paper's Fig. 12 auxiliary-commitment layer -- a protocol change, not a relation -- and it is required before any of this
is sound. What R2 does is move the wall: it is no longer "prove range and balance together", it is "prove range, and
bind values to coins".

### R3 — Replace the proof system with a lattice proof system that has the primitive

Candidates the repository has already priced or read: **Akita** (lattice polynomial commitment, 58–68 KB proofs,
22–109× faster verification than Greyhound at matched security, sublinear prover memory --
`studies/2026-1983.pdf`, ADR option F), **Greyhound**, **LatticeFold**-family folding schemes, **LaBRADOR**-style
argument systems.

**What must be shown:** a 2-in/2-out confidential transaction -- ring membership over 1,024 members *and* range and
balance *and* quantum safety and transparent setup -- at a proof size and prover memory that a phone can afford.
Published numbers for these systems are for much smaller statements, or for circuits whose size is quoted without the
ring. The draft circuits need writing before any of them can be compared honestly.

### R4 — Weaken the privacy target deliberately

Hide amounts from observers but reveal them to a **view key** (confidential-but-auditable). This does not shrink the
proof-theoretic obstruction, but it can change the threat model enough that a *different* mechanism (e.g., encrypted
values plus public commitments, with the audit path as the only decryption) is acceptable. Worth pricing, not worth
confusing with Z3.

### R5 — Change what is hidden: value classes rather than amounts

The shipped construction already binds a spend to a **declared value class** (an attacker's planted key is stamped
out by the class row). A product-level middle ground: commitments to value *buckets* with public class membership. This
buys some amount privacy at the cost of granularity, and it is compatible with the current proof system -- the class
row is evidence that the shape is expressible. It is not Z3, and it should not be described as it.

---

## 6. Questions to hand to a researcher (each is falsifiable)

Answer any of these with a construction plus the measured numbers, and this document changes.

1. **Does the decomposition lemma have a counter-example?** Exhibit a proof system in the SMILE/BDLOP family whose
   accepting message set is *not* a product of per-slot sets, and whose verifier still only sees `c·m` and polynomial
   identities. (This is the load-bearing lemma.)
2. **Is the splice argument wrong?** Find a slot-wise constraint set that rejects the splice while accepting the honest
   witnesses. Run `experiments/value_binding_obstruction.py` first -- it measures the splice 200/200.
3. ~~Can balance be made public?~~ **Answered: yes** -- measured in `experiments/confidential_balance_feasibility.py`
   and pinned by `tests/test_confidential_balance_feasibility.py`. The sharper follow-up: **what is the smallest
   protocol layer that binds a value commitment to the note key** it belongs to, given the ledger records values
   publicly (P0-1b)? Show the statement, not the sketch.
4. **Is there a range proof for a value in one slot that costs less than 512 B per bit-plane** -- i.e. better than
   `K+1` committed messages per amount at these parameters?
5. **Can a ULP be stated for a non-fully-splitting ring** (`ord_256(q) = 4`, 32 quartic slots) with extraction better
   than `q^-4` per slot *without* changing the modulus?
6. **What is the smallest post-quantum, transparent, EC-free proof for** ring membership (1,024 members) + four range
   proofs + balance, with a *measured* prover peak under 1 GiB and proof under 8.3 KB? Cite the circuit and the
   measurement, not the asymptotics.
7. **Can the ring-membership statement be re-expressed in a lattice proof system with a linear-relation primitive at
   no size penalty?** The current proof pays 23,296 B for the whole spend; a replacement that pays more for membership
   has less left for amounts.
8. **Is there a structural attack** on the fully-splitting ring at `q ≡ 1 mod 256` that makes R1 unsound? (The
   automorphism group is larger; C-17's method applies.)
9. **Does the Fiat-Shamir transform in `setmembership.py` preserve zero knowledge for the class row?** The row is a
   constant per member; check that the simulator can answer the class challenges without the witness.
10. **Is Z1 actually proven anywhere?** If a simulator argument for SMILE exists in the literature, cite it; if not,
    write it -- a claim of zero knowledge that is not written down is the same kind of claim this repository has had to
    retract before.

---

## 7. What we will accept as a refutation

A refutation of this document is not "it might be possible". It is:

1. a written construction or a theorem that breaks §3 for a system that keeps the security properties (post-quantum,
   no trusted setup) and the device envelope;
2. the executable checks updated or refuted -- `experiments/value_binding_obstruction.py`,
   `tests/test_value_binding_obstruction.py` -- with the splice case shown to be rejected;
3. measured sizes and prover memory, not extrapolations, at the parameters proposed;
4. the two-implementation differential harness (`tests/test_differential_rust.py`) extended to the new statements.

Anything less is a lead, and leads are welcome: file it as a question in §6 rather than a conclusion.

---

## 8. What this document does not claim

* It does **not** claim lattice ZK is impossible, or that confidential transactions are impossible on lattices. The
  paper this project follows specifies them, and its own numbers are the ones quoted in §5.
* It does **not** claim Z1 (witness hiding) is proven here. It is believed and unwritten; §6.10 asks for it.
* It does **not** claim the current chain is confidential. It is not: amounts are public, and the effective anonymity
  set is small (`docs/ANONYMITY.md`).
* It does **not** say the tests that pass are sufficient evidence. They are premises, measured, and each one is
  executable by the reader.

---

## 9. Reproduce the obstruction

```powershell
python experiments/value_binding_obstruction.py                 # the report, ~22 s, no proofs
python -m pytest -q tests/test_value_binding_obstruction.py     # the same checks, ~2.6 s
python experiments/confidential_balance_feasibility.py          # the balance half works; range still blocks
python -m pytest -q tests/test_confidential_balance_feasibility.py   # the same, ~5 s
python -m pytest -q tests/test_candidate_b_relation_soundness.py # the multi-relation defect and its repair, real proofs, ~96 s
python -m pytest -q tests/test_candidate_b_slot_amounts.py       # the only in-system construction, real proofs, ~129 s
```

The full argument, with page-level citations and the honest accounting of what it rests on, is
[`C-1-VALUE-BINDING.md`](C-1-VALUE-BINDING.md). The confidential-transaction design the paper specifies, with page
numbers, is [`CONFIDENTIAL-TRANSACTIONS.md`](CONFIDENTIAL-TRANSACTIONS.md). What the system does and does not claim
today is [`../STATUS.md`](../STATUS.md).

## 10. References this brief relies on

* SMILE, ePrint 2021/564 -- `studies/2021-564.pdf`; the proof system and its payment application (Fig. 5, Fig. 9,
  Fig. 12).
* The ULP of Esgin–Nguyen–Seiler, ePrint 2020/518 -- the missing primitive (§3.4).
* BDLOP commitments: Baum–Damgård–Lyubashevsky–Oechsner–Peikert, CRYPTO 2018 -- `radix_core/candidate_b/lattice/bdlop.py`.
* The folded/integer relation work of the SMILE authors that follows from the ULP (`studies/2020-1183.pdf`).
* Akita, lattice polynomial commitments -- `studies/2026-1983.pdf`; ADR option F.
* The architecture decision with the measured STARK peaks -- [`ARCHITECTURE-DECISION.md`](ARCHITECTURE-DECISION.md).

Citation check: the two ePrint numbers are the ones this repository's own documents cite. Verify them before quoting
them anywhere that matters; a wrong citation in an attack brief wastes the reader's first hour.
