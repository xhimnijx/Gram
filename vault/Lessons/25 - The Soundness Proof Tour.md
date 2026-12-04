---
title: The Soundness Proof Tour
tags: [lesson, module-4]
---

# 25 - The Soundness Proof Tour

## What you will be able to do

- State claims S1, S2 and S3 and say which one the shipped spend path actually needs.
- Name assumptions A1–A5 and say which lemma uses each; explain why A3 is the load-bearing external one.
- Trace the reduction L1 → L2 → L3 and the theorem, with the exact form of the relaxed extraction relation.
- Reproduce SMILE's error floor $32\cdot(2^{-31.4})^4 \approx 2^{-120.6}$ and the per-challenge term $\approx 2^{-124}$ by hand, and say why the proven soundness is about 121–124 bits, not 128.
- Reproduce the corrected tag-uniqueness reduction: the honest-tag bound $2^{17.72}$, the both-forged bound $2^{24.56}$, and the ~2.4-bit cost.
- Sort claims into **proven**, **conditional**, **estimated** and **untested**, and list what `docs/SOUNDNESS-PROOFS.md` §8 leaves open — including the reopened C-17 premise.

## Before you start

- [[20 - The Extraction Theorem]] (extraction, forking, the relaxed relation) and [[21 - Tags, Units and Zero Divisors]] (units and zero divisors).
- [[24 - The Class Row]] — L2 is that mechanism stated as a lemma.
- Read `docs/SOUNDNESS-PROOFS.md` alongside this lesson. It is the argument; this lesson is the tour, the arithmetic, and the honest labelling. `docs/ESTIMATOR.md` is the source of the M-SIS prices; `docs/AUDITS/2026-12-04-independent-cryptographer.md` is the source of findings F1 and F2.

## Why this matters

Every module so far has said "the proof is sound". This is where that sentence is unpacked into links that can each be checked, named, and either believed or refused. The point is not to memorise a theorem. It is to learn the difference between four kinds of statement a cryptography project makes: **proven** (follows by written algebra from stated assumptions), **conditional** (true if a named assumption holds, and the assumption is not proved here), **estimated** (a number from a model, with a band and a structural caveat), and **untested** (no implementation, no written argument). A project that blurs these is not lying on purpose; it is how overclaims happen. [[26 - The Fourth Review]] shows an independent review finding exactly such a blur in the proof's error list.

## The idea in one paragraph

The argument has a fixed shape. If a proof verifies, a rewinding extractor produces a witness for the statement. The verifier's extra algebraic checks then constrain that witness. Those constraints have no solution outside the legitimate set, except with negligible probability. The first clause is SMILE's knowledge soundness, and this repository assumes it rather than proving it. Everything else — the class filter, the tag, the error terms — is the project's own written reduction, and it is conditional on that one borrowed theorem.

## What is being proven: S1 and S2

| | Claim | What would break it |
|---|---|---|
| **S1** | **Spend authority** (conditional on A1 and A3): an accepted spend either implies a short secret for the opened member, or yields a solution to the binding relations (the extractor's M-SIS branch, which A1 rules out). Conditioned on that, the opened member is one the anchor ledger records at the declared value. | A proof accepted for a statement where neither the witness relation nor the M-SIS branch can hold — a forgery. |
| **S2** | **One spend per key.** The tag is a function of the same secret, so a second spend of the same key produces the same tag, and the chain refuses a tag it has already recorded. | Two accepted spends of one key with different tags, or a tag decoupled from the opened key. |
| **S3** | **Conservation** of committed amounts (range layer only, **not wired**): a transaction's committed input amounts equal its committed outputs plus the fee, as integers. There is no coin binding: the messages are not tied to the notes they claim to spend. | A spend whose amounts balance modulo $q$ but not as integers. |

S1 is what value binding (P0-1b) is about. S2 is the tag. S3 exists only in the unwired slot-amount layer and is stated for completeness; no shipped path relies on it.

The **general shape**: *if a proof verifies, then an extractor that can rewind the prover outputs a witness for the statement; the verifier's algebraic checks constrain that witness; the constraints have no solution outside the legitimate set except with negligible probability.* The first clause is assumption **A3**. Everything this document adds is the second and third clauses.

## The assumptions, and where each is used

| | Assumption | Used by | Breaks if |
|---|---|---|---|
| **A1** | **M-SIS binding** at two different instances: the key rows $A$ (512×1664, target $2^{17.56}$, **$2^{158.0}$** classical / $2^{182.2}$ MATZOV) for opening uniqueness (L3), and the BDLOP commitment relation B0 (1280×3968, target $2^{27.81}$, **$2^{153.9}$** classical / $2^{179.5}$ MATZOV) for commitment binding (L1's M-SIS branch). They are not interchangeable. | L1 → L2, L3 | A structural attack would void the generic-attack estimates (C-17 studies that risk). |
| **A3** | **SMILE knowledge soundness**: a rewinding extractor yields $s^*$ with $M\cdot s^* = c^*\cdot E_\iota$. **Not proven in this repository** — it is the paper's Theorem B.1. | L1 | Anything that breaks the paper's extraction. **The load-bearing external assumption.** |
| **A4** | **Fiat–Shamir in the random-oracle model** (SHAKE256). | The transcript/challenge derivation, and the extraction's challenge differences | A transcript collision, or a prover/verifier absorption mismatch. |
| **A5** | **Rejection sampling** hides the abort distribution (the paper's lemma). Prover-side only: the verifier is deterministic and never samples, so **soundness does not use A5** — only zero knowledge does. | ZK only | A leak of the abort distribution (a ZK break). |

Two more assumptions belong to the **unwired** slot-amount layer and are not used by S1/S2: **A6**, the α-slot accounting (written in `docs/ALPHA-SLOTS.md`, not audited), and **A7**, the no-wrap arithmetic ($K=30$, amounts below $2^{30}$, sums below $q/2$; consensus currently enforces only `MAX_ATOM` per output, not a per-transaction sum bound). **A2** (M-LWE hiding) is for the ZK claim, not soundness.

**A3 is the honest weak point.** Every claim below is conditional on it, and it is exactly the thing an external cryptographer would have to write or refute. The 2026-12-04 review verified that the paper's extraction relation really is what the code uses, while its F4 precision finding notes that the M-relation with a trailing class component is a row-wise *extension* the paper never prints, and that Fiat–Shamir *knowledge* soundness for arbitrary statements is not the paper's Theorem C.4. So A3 is plausible and partially checked — not proved.

## L1 — extraction, in the corrected form

SMILE's extraction theorem is a forking argument over two pairs of accepting transcripts. It yields

$$M\cdot s^* \;=\; c^*\cdot E_\iota, \qquad c^* = c' - \tilde c'\ \text{(a difference of two distinct first-challenge draws)},$$

where $E_\iota$ is the $\iota$-th proved member. This is the **relaxed** relation: the right-hand side is scaled by $c^*$, not equal to $E_\iota$. The extractor outputs either this relation **or** a solution to M-SIS for the commitment (the paper's B0 branch); A1 excludes the M-SIS branch, and the repository does not re-prove either.

**The prior error, recorded.** An earlier write-up asserted the stronger $M\cdot w = E_\iota$ and concluded that the class row needed "no hardness assumption". Both were wrong (review, 2026-12-03): the relaxation is real, and the bridge from "a proof verifies" to "a witness relation exists" is knowledge soundness, which needs A3. The spec and code comments were corrected. The conclusion survived; the claim about assumptions was reduced. This is the single most important correction in the proof document's history.

## L2 — the class filter is exact

Given L1 and a statement over $M = [A; A'; 0]$ whose class components are constants, the zero block of $M$ multiplies $s^*$ to zero, and the last block of the right-hand side is $c^*\cdot b_\iota$:

$$0 = c^*\cdot b_\iota.$$

Because $b_\iota$ is the constant $0$ or $1$ and $1$ is a unit, $b_\iota = 1$ forces $c^* = 0$; the extractor excludes that event (the project quotes $\approx 2^{-181}$ from the challenge-space size), so $b_\iota = 0$. The filter is exact **given A3** — no new hard problem, but not assumption-free. [[24 - The Class Row]] has the full mechanism and the zero-divisor counterexample that proves the constant requirement is load-bearing.

## L3 — the tag, and the reduction the review corrected

**Statement.** For an accepted tagged spend, the extracted $s^*$ satisfies $A\cdot s^* = c^*\cdot pk_\iota$ and $A'\cdot s^* = c^*\cdot T_\iota$ for the same $\iota$ and $c^*$. **Conditioned on $c^*$ being a unit in every slot**, the tag is a function of the opened key, and the chain's spent-tag registry refuses a second spend. If $c^*$ is a zero divisor — zero in some slot — the tag can differ in those slots.

Why: two accepted spends of one key with different tags $T \ne T'$ give, after subtracting and using the honest secret $s$ with $pk_\iota = A\cdot s$, a relation $A\cdot(s^* - c^*s) = 0$ and a tag equation. If $s^* = c^*s$ then $T' = T$ in every slot where $c^*$ is invertible; a differing tag therefore needs either a zero-divisor $c^*$ or a non-zero short vector in $\ker A$ — an M-SIS solution, which A1 rules out. Opening uniqueness itself needs the $A$ instance (512×1664, $2^{158.0}$), not B0; an earlier version quoted the B0 figure for both.

**The error term.** Two events must be excluded: $c^* = 0$ ($\approx 2^{-181}$) and $c^* \ne 0$ a **zero divisor**. The exact probability of the second depends on SMILE's challenge-space marginal, which the project has **not derived**. Under the uniform-slot heuristic it is $32/q^4 \approx 2^{-123}$ — the same accounting already used elsewhere for class-component unit checks. That is an estimate, not a proof, and it is open item 9 in §8.

**The corrected reduction (finding F2).** The earlier text said the tag-uniqueness step was "M-SIS on the tag rows". That is wrong on two counts: $A'$ is a $1\times 13$ module matrix (128×1664 integers), and SIS on it alone is weak; and the displayed equation $A'\cdot(s^* - c^*s) = c^*\cdot(T'-T)$ is inhomogeneous — not an M-SIS instance in that form. The correct reductions reduce to the **key rows** $A$:

- **Against an honest tag:** $y = s^* - c^*\cdot s \in \ker A$ with

$$\|y\| \le \|s^*\| + \|c^*\cdot s\| \le 2\beta' + 128\cdot\mu\sqrt{\ell d} \approx 2^{17.6} + 2^{14.7} \approx 2^{17.72}.$$

That is within **0.16 bits** of the priced target $2\beta' = 193{,}024 = 2^{17.56}$ of the $A$ instance ($2^{158.0}$), so the priced instance covers it essentially.

- **Both spends forged:** the extracted secrets solve $A\cdot x = 0$ for $x = c_2 s_1 - c_1 s_2 \in \ker A$, worst-case norm

$$\|x\| \le 128(\|s_1\| + \|s_2\|) \le 128\cdot 2\beta' \approx 2^{24.56}$$

(typical $2^{22}$–$2^{23}$). Extrapolating the estimator's own sensitivity (~0.3 bits of cost per bit of target), that is worth up to **~2.4 bits** against the priced $A$ instance: about $2^{155.6}$. Still far above 128 — but the sentence "A1 rules it out" was not correct as written, and the reduction text was under-priced.

## The theorem and its error terms

**Theorem.** Let A1, A3 and A4 hold. Then an accepted spend satisfies S1 and, with the ledger's registry, S2, up to:

- the extractor's $c^* = 0$ event ($\approx 2^{-181}$, used by L2's class row);
- the event that $c^*$ is a non-unit ($\approx 2^{-123}$ under the uniform-slot heuristic; the exact value needs the challenge-space marginal — open item 9);
- the forging probability of M-SIS at the two declared instances: $A$ $2^{158.0}$ classical / $2^{182.2}$ MATZOV, B0 $2^{153.9}$ / $2^{179.5}$.

A5 is not used: soundness has no rejection sampling.

**F1 — the proof-system error floor that was missing.** SMILE's own analysis carries a knowledge-error floor from its extractor. At these parameters the paper's Lemma A.1 gives $p \approx 2^{-31.4}$ for $q \approx 2^{32}$, with exponent $d/\ell = 4$; Theorem B.1 needs $\varepsilon \ge 32\cdot p^{d/\ell}$; and the cheating-prover success is bounded by $2p^{d/\ell} + q^{-d/\ell}$. So:

- knowledge error $32\cdot(2^{-31.4})^4 = 2^{-120.6}$;
- per-challenge soundness error $\approx 2\cdot(2^{-31.4})^4 + q^{-4} \approx 2^{-124}$.

That means the **proven** soundness of the shipped proof system is on the order of **121–124 bits, not 128**. This is finding F1 of the 2026-12-04 review, and it is a claim-level issue, not a lattice-estimate issue: the estimator prices are still what they are. `params.SECURITY_BITS = 128` in `radix_core/candidate_b/lattice/params.py` and the "128-bit" framing need this term stated, or the parameters changed — the project records that as an **open decision**. The reviewer is explicit about the caveat: whether $2^{-120.6}$ caps practical security or is looseness in the paper's proof cannot be settled without the Fiat–Shamir loss accounting that neither the paper's sketch nor this repository does.

**M-SIS prices, with their caveats.** Both prices are **generic-attack estimates only**, with a $\pm 15$-bit band. The estimator and the delta model are covered in [[15 - Hardness and the Estimator]] and `docs/ESTIMATOR.md`. The estimator does not model the module rotation group: C-17's conditional 8-bit isometry saving would move the weakest figure from $2^{153.9}$ to $2^{145.9}$ — still 17.9 bits above 128, and inside the band. C-17 itself is **reopened**: the full automorphism group of $\Lambda^\perp(A)$ was not computed, only scaled analogues plus the intersection group $\langle T\rangle$; the 8-bit bound rests on an unproven premise. So "no structural attack" is an estimate with a conditional input, not a theorem.

## Proven, conditional, estimated, untested

| Category | What it means | Examples in this proof |
|---|---|---|
| **Proven** | Follows by written algebra from stated assumptions; arithmetic checks are machine-checked where applicable | The zero-row implication (a member stamped $1$ is unsatisfiable); the L2 step given L1 (a one-line product argument); L4's per-slot identities given A6/A7; the formal-arithmetic checks in `docs/FORMAL-ARITHMETIC.md` |
| **Conditional** | True if a named assumption holds; the assumption is not proved here | S1 and S2 on A1+A3+A4; L1 on A3; the theorem; "P0-1b adds no new assumption" |
| **Estimated** | A number from a model, with a band, structural caveats, or a heuristic | The two M-SIS prices (generic only, $\pm 15$ bits); the $c^*$-unit heuristic $32/q^4$; F1's $p \approx 2^{-31.4}$ and exponent (the paper's values for $q \approx 2^{32}$, assumed for this modulus); C-17's 8-bit saving |
| **Untested / unwritten** | No implementation, no written argument, or explicitly not audited | A3 (no extractor implemented or mechanised); zero knowledge (simulation argument unwritten); A6 α-slot accounting (unaudited); the raw Rust verifier's class-constancy gap; the exact $c^*$-unit marginal; the full automorphism group for C-17; Fiat–Shamir loss accounting |

"Proven" needs a warning label: it means the project's own written reduction under its assumptions, not an external certification. The document itself says in its header that it is "written, not reviewed"; the 2026-12-04 audit is the first external check of the argument (Scope A/B), it did **not** refute S1/S2, and it is not a certification.

## What is not proven

`docs/SOUNDNESS-PROOFS.md` §8 is the list a reviewer should start from:

- **A3 itself** — the largest gap, external to the repository;
- **A6, the α-slot accounting** — written in `docs/ALPHA-SLOTS.md`, not audited, and it is what turns the range checks into a per-slot soundness claim;
- **the relation-challenge mode is Python-only** — the Rust port still has the summed semantics, and nothing is wired until both agree;
- **the $c^*$-unit distribution in L3** — only the uniform-slot heuristic exists;
- **the raw Rust verifier does not enforce class-component constancy** — the Python wrappers do, and the chain stays safe because it derives the bits itself;
- **no-wrap depends on consensus state** (supply cap, `MAX_ATOM`) — proven for the shipped parameters, not for an arbitrary future emission schedule;
- **L4 has no coin binding**, so it is a range/balance layer, not a confidential transaction;
- **the extraction is not implemented** — nothing in the repository runs an extractor; the lemmas reason about what one would output;
- **zero knowledge is not proven here** — believed and unwritten; `docs/ZK-CONSTRAINTS.md` §1 says so;
- **the document has not been reviewed** as a whole (partially addressed by the 2026-12-04 audit, which did not re-derive A3);
- plus the **reopened C-17 premise** above, which conditions A1's structural caveat.

## Worked example

**(a) The error floor.** Step by step:

$$(2^{-31.4})^4 = 2^{-31.4\cdot 4} = 2^{-125.6}, \qquad 32 = 2^5,$$

$$32\cdot(2^{-31.4})^4 = 2^{-125.6}\cdot 2^{5} = 2^{-120.6}.$$

The per-challenge term:

$$2\cdot p^{d/\ell} = 2^{-124.6}, \qquad q^{-d/\ell} = q^{-4} = (4{,}294{,}966{,}337)^{-4} \approx 2^{-128},$$

$$2^{-124.6} + 2^{-128} \approx 2^{-124}.$$

So the proof system's own terms are around $2^{-121}$ to $2^{-124}$, i.e. **121–124 bits**, while the surrounding lattice estimates are $2^{153.9}$ and $2^{158.0}$. The bottleneck is the proof system's knowledge error, not the lattice. That is why F1 matters to the *claim* even though the lattice numbers are comfortable.

**(b) The $c^*$-unit heuristic.** Under the uniform-slot model, the chance that a challenge difference vanishes in at least one of 32 slots is bounded by

$$32\cdot q^{-4} = 2^5\cdot 2^{-128} = 2^{-123}.$$

This is the same number the project already uses for slot-wise unit checks. It is an estimate: the exact marginal for SMILE's ternary challenge space has not been derived.

**(c) The corrected tag reduction.** The priced target is

$$2\beta' = 2\cdot 96{,}512 = 193{,}024 = 2^{17.56}.$$

The honest-tag reduction gives $2^{17.72}$, which is $17.72 - 17.56 = 0.16$ bits above the priced target — the $A$ instance ($2^{158.0}$) covers it essentially. The both-forged reduction gives

$$128\cdot 2\beta' = 2^7\cdot 2^{17.56} = 2^{24.56},$$

which is $24.56 - 17.56 = 7$ bits above the priced target. At ~0.3 bits of cost per bit of target that is up to $7\cdot 0.3 \approx 2.1$ bits, and the review quotes up to ~2.4 bits; $2^{158.0 - 2.4} = 2^{155.6}$. Still far above 128.

**(d) What to run.** The proof's executable premises:

```powershell
python -m pytest -q tests/test_value_binding_is_fixed.py
python -m pytest -q tests/test_testnet_inflation_regression.py
python -m pytest -q tests/test_candidate_b_relation_soundness.py
python -m pytest -q tests/test_candidate_b_slot_amounts.py
python -m pytest -q tests/test_candidate_b_formal_arithmetic.py
python scripts/check_docs_truth.py
```

The claims about *what is assumed* cannot be tested; they can only be read, which is why §2 of the proof document is a table naming the step that uses each assumption. The estimator has its own reproduction command in `docs/ESTIMATOR.md`.

## Exercises

1. State S1, S2 and S3 in one line each. Which one is about value binding, which about double spending, and which is unwired?
2. Match the assumptions to their uses: A1, A3, A4, A5 — which lemma or check uses each, and which one is not used for soundness at all?
3. Compute $32\cdot(2^{-31.4})^4$ and the per-challenge term $2p^{d/\ell} + q^{-d/\ell}$ by hand. What range of "proven soundness" do they imply, and how does that compare with the $2^{153.9}$ M-SIS figure?
4. Compute the honest-tag reduction bound from $2\beta' = 193{,}024$, the $128\cdot\mu\sqrt{\ell d}$ term and the total; how many bits above the priced target is it, and which M-SIS instance covers it?
5. Compute the both-forged bound $128\cdot 2\beta'$, the number of target bits it is above the priced instance, the ~0.3-bit-per-bit cost, and the resulting figure. Is it a break?
6. Sort these into proven / conditional / estimated / untested: (a) the zero row makes a $b=1$ member unsatisfiable; (b) S1; (c) $A$ is $2^{158.0}$ secure; (d) $32/q^4 \approx 2^{-123}$; (e) A3.
7. The document says "the extraction is not implemented" is an open item, even though the argument is written. Why does that matter, and what would close it?
8. Run `python -m pytest -q tests/test_value_binding_is_fixed.py` and `python scripts/check_docs_truth.py`. Say what each verifies and one thing it does **not** verify.

## Answers

1. **S1** (spend authority): if a spend is accepted, the opened member is one the ledger records at the declared value. **S2** (one spend per key): the tag is a function of the same secret, and the registry refuses a repeat. **S3** (conservation) is the committed-amount range/balance layer, not wired into consensus. S1 is value binding; S2 is the tag; S3 is unwired.
2. **A1** (M-SIS binding, two instances) is used by L1's M-SIS-branch exclusion and by L3's opening uniqueness. **A3** (SMILE knowledge soundness) is used by L1. **A4** (Fiat–Shamir) is used by the transcript/challenge derivation and the extraction's challenge differences. **A5** (rejection sampling) is *not* used for soundness — the verifier never samples — only for zero knowledge.
3. $(2^{-31.4})^4 = 2^{-125.6}$; times $2^5$ gives $2^{-120.6}$. Per-challenge: $2\cdot 2^{-125.6} = 2^{-124.6}$ plus $q^{-4} \approx 2^{-128}$, so about $2^{-124}$. Proven soundness is therefore on the order of 121–124 bits, far below the $2^{153.9}$ generic M-SIS estimate. The lattice is not the bottleneck; the proof system's own knowledge error is.
4. $2\beta' = 193{,}024 = 2^{17.56}$; the second term $128\cdot\mu\sqrt{\ell d} \approx 2^{14.7}$; total $\approx 2^{17.72}$. That is $0.16$ bits above the priced target $2^{17.56}$, and the key-rows instance $A$ ($2^{158.0}$) covers it essentially.
5. $128\cdot 2\beta' = 2^7\cdot 2^{17.56} = 2^{24.56}$, i.e. 7 target bits above $2^{17.56}$. At ~0.3 bits of cost per bit, up to ~2.1–2.4 bits lower: $2^{158.0-2.4} = 2^{155.6}$. Not a break — still far above 128 — but the earlier claim that A1 covers it as stated was too strong.
6. (a) proven (algebra: zero row; no witness); (b) conditional (on A1, A3, A4); (c) estimated (generic attacks, $\pm 15$-bit band, structural caveat); (d) estimated (uniform-slot heuristic, exact marginal unknown); (e) untested/unwritten (assumed, no extractor implemented in this repository).
7. The lemmas reason about what an extractor *would* output, so they prove "if knowledge soundness holds, then ..." — not "a witness can be recovered from an accepted proof". A mechanised or implemented extractor would turn A3 from an external assumption into something tested for this implementation; it would not by itself re-prove the paper's theorem, but it would catch an implementation/statement mismatch. It remains open.
8. `tests/test_value_binding_is_fixed.py` verifies that the forgery cannot be built through the ledger-aware builder and that the class component is a function of the ledger; it does not verify that an arbitrary peer's proof fails, nor anything about the Rust raw verifier. `scripts/check_docs_truth.py` checks that the documents' quoted figures match the code/vectors; it does not check that the proof's assumptions hold, nor that any document is *correct* beyond the numbers it pins.

## Where this lives in the code

- `docs/SOUNDNESS-PROOFS.md` — the argument: §0 claims, §2 assumptions, §3 L1, §4 L2, §5 L3, §6 L4, §7 theorem, §8 open items, §10 reproduction commands.
- `docs/ESTIMATOR.md` and `docs/vectors/estimator-sis.json` — the two M-SIS prices and their caveats.
- `docs/AUDITS/2026-12-04-independent-cryptographer.md` — findings F1 and F2, in their original form.
- `docs/FORMAL-ARITHMETIC.md` — the machine-checked arithmetic the reduction uses; `docs/ALPHA-SLOTS.md` — A6's written-but-unaudited accounting.
- `docs/C-17-STRUCTURAL.md` — the structural analysis and its reopened premise; `docs/ZK-CONSTRAINTS.md` — why zero knowledge is unwritten.
- `radix_core/candidate_b/lattice/params.py` — `SECURITY_BITS = 128` (the constant F1 is about).
- Tests: `tests/test_value_binding_is_fixed.py`, `tests/test_testnet_inflation_regression.py`, `tests/test_candidate_b_relation_soundness.py`, `tests/test_candidate_b_slot_amounts.py`, `tests/test_candidate_b_formal_arithmetic.py`; the docs gate is `scripts/check_docs_truth.py`.

## Checkpoint

1. State S1 and S2 in your own words, and name the assumption everything is conditional on.
2. What is the relaxed relation, why is it relaxed, and why does the class-row argument survive the relaxation?
3. Reproduce the error floor $2^{-120.6}$ and the per-challenge term, and explain why the proven level is 121–124 bits rather than 128.
4. What did finding F2 correct in the tag reduction, and what are the two corrected bounds?
5. Name three things on the "not proven" list, one of which is an implementation gap, one a written-but-unaudited argument, and one an external assumption.
6. Why is it wrong to describe "the zero row is exact algebra" as "value binding needs no assumption"?
