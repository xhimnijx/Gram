---
title: Reading the Soundness Proof
tags: [lesson, module-6]
---

# 37 - Reading the Soundness Proof

## What you will be able to do

- Read `docs/SOUNDNESS-PROOFS.md` in a deliberate order and say why that order is efficient.
- State S1, S2, L1, L2, L3 and the theorem, and say which are conditional.
- Name the assumption each lemma uses and the event that would break it.
- Quote the error terms correctly, including the 2026-12-04 review's corrections F1 and F2.
- Classify any sentence as **proof**, **conditional**, or **claim to check**, and write the §9 attacks.

## Before you start

Read [[25 - The Soundness Proof Tour]] first: it builds intuition for the same document. You need
[[20 - The Extraction Theorem]] for the relaxed relation, [[24 - The Class Row]] for L2, and
[[21 - Tags, Units and Zero Divisors]] for L3. Keep [[Security Analysis]] and [[What Reviewers Found]]
open as the map and the history. Then open `docs/SOUNDNESS-PROOFS.md` beside this lesson.

## Why this matters

This is the document that decides what the project may claim. It is explicitly **written, not
reviewed** at the top, and its own §8 list says what is missing; the 2026-12-04 independent review
then found two claim-level errors (F1 and F2) inside it. If you can read it as a chain of
conditional statements rather than a wall of notation, you can tell a real security argument from a
persuasive one — which is the single most transferable skill in this course.

## The idea in one paragraph

A soundness proof is a machine that turns "a proof verified" into "the attacker must have done
something hard". It is never unconditional: it runs on assumptions you must accept, it has error
terms you must add up, and it has lemmas whose conditions you must check. Reading it well means
asking, for every sentence: is this a proved step, a use of an assumption, a definition, or a claim
that still needs checking? The document is unusually honest about which is which — §8 is the list of
things it does not prove — and the exercise in §9 is to attack it.

Read the file in passes: **scope** (§0–§1: claims, ring, matrices, statement, checks), **the chain**
(§2–§7: A1–A7, L1–L4, the theorem), **the honesty layer** (§8–§10). Read §0–§2 before any lemma, then
§3–§5, §7, §8 as a checklist, §9 as the exercise; read §6 (the unwired range layer) last.

## The claims: S1, S2, S3

**S1 — spend authority.** An accepted spend either implies a short secret for the opened member, or
yields a solution to the binding relations (the extractor's M-SIS branch, which A1 rules out);
conditioned on that, the opened member is one the anchor ledger records at the declared value. The
extracted relation is the **relaxed** one, not $A_{\text{ext}}w=E_\iota$. S1 is *conditional on A1
and A3*.

**S2 — one spend per key.** The tag is a function of the same secret, so a second spend of the same
key produces the same tag, and the chain refuses a tag it has already recorded. "Same key" is exact
only where $c^*$ is invertible — L3's corrected clause.

**S3 — conservation (unwired).** Committed input amounts equal committed output amounts plus the fee,
as integers, with no coin binding; consensus does not call this layer.

## The assumptions: what each one buys

| | Assumption | Operational meaning |
|---|---|---|
| **A1** | M-SIS binding at two instances | opening uniqueness on key rows $A$ (512×1664, **2^158.0** classical); commitment binding on B0 (1280×3968, **2^153.9**). Not interchangeable; generic-attack estimates, ±15-bit band. |
| **A2** | M-LWE hiding | commitment hiding; ZK only, not soundness. |
| **A3** | SMILE knowledge soundness | the rewinding extractor yields $A_{\text{ext}}s^*=c^*E_\iota$; **the load-bearing external gap**. |
| **A4** | Fiat–Shamir, random-oracle model | challenge derivation (V4) and the extractor's challenge differences; breaks on a transcript collision or absorption mismatch. |
| **A5** | rejection sampling | prover-side; hides the abort distribution; ZK only. |
| **A6** | α-slot accounting | per-slot checks (V6) → range soundness; `docs/ALPHA-SLOTS.md`, not audited. |
| **A7** | no-wrap arithmetic | caller invariant of the unwired slot layer ($K=30$, sums below $q/2$); consensus enforces only `MAX_ATOM = q//2`. |

The document says it plainly: "A3 is the honest weak point". Everything below is conditional on it.

## The lemmas, and what each really says

**L1 — extraction yields a witness relation.** SMILE's forking lemma over pairs of accepting
transcripts gives the **relaxed** relation
$$A_{\text{ext}}\cdot s^* = c^*\cdot E_\iota,$$
where $E_\iota$ is the extracted member and $c^*$ a difference of two distinct challenge draws. The
extractor also has an "or a solution to M-SIS" branch; A1 excludes it. A prior error is recorded: an
earlier write-up asserted the stronger $A_{\text{ext}}w=E_\iota$ and claimed no hardness assumption
was needed; both were wrong. The 2026-12-04 review adds that §3's prose described the forking
backwards relative to the paper (p. 34/41), and that Fiat–Shamir *knowledge* soundness for arbitrary
statements is not literally the paper's Theorem C.4. The relation is cited, not proved.

**L2 — the class row binds the declared value.** Suppose L1 holds for a statement using
$A_{\text{ext}}=[A;A';0]$ whose members carry **constant** class components. The zero row gives
$$0 = c^*\cdot b_\iota.$$
A constant is 0 or 1; 1 is a unit in $R_q\cong\prod_i F_{q^4}$, so $b_\iota=1$ forces $c^*=0$, which
the extractor excludes (≈$2^{-181}$). Hence $b_\iota=0$: the opened member is one the ledger records
at the declared value. The fix adds no *new* assumption — it is exact **given** A3, not
assumption-free — and the constant requirement is load-bearing: an arbitrary polynomial could be a
zero divisor and satisfy the equation in a slot without forcing $b_\iota=0$ there.

**L3 — the tag binds the spend to the opened key.** For an accepted tagged spend the same $s^*$
satisfies $A\cdot s^*=c^*pk_\iota$ and $A'\cdot s^*=c^*T_\iota$. **Conditioned on $c^*$ being a unit
in every slot**, the tag is a function of the opened key, and the registry refuses a second spend.
Two events must be excluded: $c^*=0$ (≈$2^{-181}$) and $c^*$ a nonzero zero divisor (heuristic
$32/q^4\approx2^{-123}$; exact marginal open item 9). Opening uniqueness uses the $A$ instance.

**L4 — the unwired slot layer.** The only encoding this system admits is one amount per slot.
Verification forces the range identities, the balance relation and $b_{j,i}(b_{j,i}-1)=0$; with A7
the slot-0 congruence is an integer equality. A real defect was found here: the relation primitive
checked only the *sum* of residuals, so two false relations with opposite residuals verified; the
repair gives each relation its own transcript challenge. There is no coin binding, and consensus does
not call this layer.

## The theorem and its error terms

The theorem (§7): let A1, A3 and A4 hold; then an accepted spend satisfies S1 and, with the ledger's
registry, S2 — up to these terms:

| Term | Value | Status |
|---|---|---|
| $c^*=0$ (used by L2) | ≈$2^{-181}$ | from the challenge-space size, quoted |
| $c^*$ a non-unit (conditions L3) | ≈$2^{-123}$ | **uniform-slot heuristic**, not derived (open item 9) |
| M-SIS, key rows $A$ | 2^158.0 classical | generic attacks only, ±15-bit band |
| M-SIS, B0 | 2^153.9 classical | generic attacks only, ±15-bit band |

A5 is not used: soundness has no rejection sampling. Two corrections from the 2026-12-04
independent review must be applied while reading:

- **F1 — the missing knowledge-error floor.** SMILE's own analysis has a floor the theorem omits:
  $32\cdot p^{d/\ell}\approx2^{-120.6}$ with the paper's $p\approx2^{-31.4}$ and $d/\ell=4$ (the
  *paper's* notation — not this course's $d=128$ and $\ell=13$). The per-challenge term is
  $2p^{d/\ell}+q^{-d/\ell}\approx2^{-124}$. So the **proven** soundness of the proof system is on the
  order of **121–124 bits, not 128**. Whether that caps practical security or is slack in the paper's
  proof cannot be settled without the Fiat–Shamir loss accounting, which neither the paper nor the
  repository does — and the audit says that absence is part of the finding.
- **F2 — the corrected tag reduction.** L3 said a differing tag needs "M-SIS on the tag rows". The
  tag rows are only a $1\times13$ module matrix (128×1664 integers) and the equation is
  inhomogeneous. The correct reductions: against an honest tag, $y=s^*-c^*s\in\ker A$ with
  $\|y\|_2\le2\beta'+128\mu\sqrt{\ell d}\approx2^{17.72}$ — within about 0.16 bits of the priced
  $2\beta'=2^{17.56}$; if **both** spends are forged, $x=c_2s_1-c_1s_2\in\ker A$ with worst-case norm
  $\le128\cdot2\beta'=2^7\cdot2^{17.56}\approx2^{24.56}$ (typical $2^{22}$–$2^{23}$), worth up to about 2.4 bits against
  the priced instance (≈2^155.6). Still far above 128, but "A1 rules it out" was not correct as
  written.

## §8: the not-proven list, with commentary

Read it as a reviewer's to-do list. The file's numbering is not sequential (1, 2, 3, 9, 10, 4, …), so
go by content.

1. **A3 itself** — SMILE's extraction is not proven here; everything is conditional on it. The largest gap, and external.
2. **A6, the α-slot accounting** — written in `docs/ALPHA-SLOTS.md`, not audited; it turns the per-slot checks into range soundness.
3. **The relation-challenge mode is Python-only** — `proof_rust` still has the summed semantics, so nothing is wired until both agree.
4. **The $c^*$-unit distribution in L3** — only the uniform-slot heuristic ($32/q^4$) exists; the true marginal is an audit item (open item 9).
5. **The Rust verifier and the class constant** — the raw binary has no class-row concept and accepts non-constant components; the Python/Rust wrappers now fail closed and the chain derives constants itself. The review found the item's wording stale in both directions (F5d).
6. **No-wrap depends on consensus state** — proven for the shipped parameters, not for a future emission schedule.
7. **L4 has no coin binding** — a range/balance layer, not a confidential transaction, and unwired.
8. **The extraction is not implemented** — nothing *runs* an extractor; the lemmas reason about what one would output.
9. **Zero knowledge is not proven** — believed and unwritten; `docs/ZK-CONSTRAINTS.md` says so.
10. **The document was written, then reviewed in part** — the 2026-12-04 review checked Scope A/B and found F1/F2; C-5 remains open in `PLAN.md`/`docs/BLOCKED.md`.

## §9: how to attack the document

The document's own seven prompts, translated into actions:

1. **Find a step that uses A3 but claims not to.** The class row's selling point is that it adds no *new* assumption; check every repetition of that claim, including the spec and code comments.
2. **Break the constant requirement.** Find any caller that reaches `verify_tagged` with a non-constant component, or any path that bypasses `_members`.
3. **Attack the relaxation.** Is there a reachable $c^*$ that is a zero divisor and still lets the zero row force $b_\iota=0$ while the other rows stay unconstrained?
4. **Attack the tag separation.** Can two different secrets produce the same $(pk,T)$ pair without an M-SIS solution?
5. **Attack A7.** Find a consensus-reachable amount or sum that reaches $q/2$ — a fee, a treasury mint, an emission edge.
6. **Attack the relation repair.** Does independent-challenge mode really give one equation per relation in every slot, with challenges independent of the residual?
7. **Check the transcript.** Does the verifier absorb exactly what the prover absorbed, in the same order, including range and carry commitments, in both languages?

A finding that reproduces belongs in a dated review record plus a regression test — the pattern the
three 2026-12-03 reviews followed.

## Worked example: the error terms, computed

When you read a sentence, label it **P** (proved step), **C** (conditional), **K** (claim to check) or
**D** (definition); the document's own wording usually tells you. Now compute the four error terms.

1. **$c^*=0$.** This is two identical challenge draws. The document quotes ≈$2^{-181}$ from the
   challenge space; take it as a quoted figure, not a derivation.
2. **$c^*$ a non-unit.** In the field regime a slot value is zero with probability about $q^{-4}$; a
   union bound over 32 slots gives $32\cdot q^{-4}$. With $q\approx2^{32}$,
   $\log_2(32\cdot q^{-4})=5-4\cdot32=-123$, so ≈$2^{-123}$ — under the uniform-slot heuristic only.
3. **F1's knowledge floor.** $p\approx2^{-31.4}$ and $d/\ell=4$ (paper's notation), so
   $p^{d/\ell}=(2^{-31.4})^{4}=2^{-125.6}$ and $32\cdot2^{-125.6}=2^{-120.6}$. The per-challenge
   term is $2p^{d/\ell}+q^{-d/\ell}=2^{-124.6}+2^{-128}\approx2^{-124.5}$.
4. **The priced M-SIS targets.** $2\beta'=2\cdot96{,}512=193{,}024=2^{17.56}$; and
   $8d\beta=8\cdot128\cdot230{,}144=235{,}667{,}456=2^{27.81}$.

Put together: the theorem's terms (2^-181, 2^-123, 2^158.0, 2^153.9) are soundness *events* plus two
lattice *hardness* prices, and F1 adds a floor of 2^-120.6 that the theorem omitted. The smallest
soundness figure is ≈2^-120.6, which is why the honest claim is "roughly 121–124 bits, not 128".

## Exercises

1. State S1 and S2 from memory, then check your wording. Which omitted words change the claim?
2. For each of A1–A7, write "if this fails, the conclusion about ___ is void". Which are soundness
   assumptions and which are ZK-only?
3. Run `python -m pytest -q tests/test_value_binding_is_fixed.py`. What does it pin, and which
   assumption still does the work behind it?
4. Re-derive L2 on paper. Where exactly is the "constant" used, and what fails if $b_\iota=X$?
5. Apply F1: compute $32\cdot p^{d/\ell}$ with $p=2^{-31.4}$, $d/\ell=4$; then
   $2p^{d/\ell}+q^{-d/\ell}$ with $q\approx2^{32}$. Why are both below 128?
6. Apply F2: compute $2\beta'+128\mu\sqrt{\ell d}$ with $\beta'=96{,}512$, $\mu=5$, $\ell=13$,
   $d=128$, and compare with $2\beta'=193{,}024$ in bits. Then check the both-forged worst case.
7. Choose one item from §9 and write the experiment or code path you would check, plus the
   observation that would make it a finding.

## Answers

1. Sample wording: "S1: an accepted spend either implies a short secret for the opened member or
   solves the §2 binding relations (ruled out by A1); conditioned on that, the opened member is one
   the anchor ledger records at the declared value." Omitting "relaxed", "conditional on A1 and A3",
   or "the anchor ledger records" makes it false.
2. A1: opening uniqueness and commitment binding; A2: hiding/ZK only; A3: everything — the bridge
   from verification to a witness; A4: challenge derivation and extraction differences; A5: ZK only;
   A6: range soundness; A7: the unwired layer's integer equality. Soundness uses A1, A3, A4 (and
   A6/A7 only for L4); A2 and A5 are ZK-side.
3. It pins that the ledger-derived component for a non-holder is 1, that there is no witness, that
   the builder refuses by name, and that the component is a pure function of the ledger. The
   proof-system step still rests on A3; the test shows the construction, not the extraction.
4. Block-wise the zero row gives $0=c^*b_\iota$; a constant is 0 or 1; 1 is a unit in every field
   slot, so the product forces $c^*=0$, which the extractor excludes. With $b_\iota=X$, a zero-divisor
   $c^*$ can kill the product in one slot without killing $X$ there.
5. $32\cdot2^{-125.6}=2^{-120.6}$; $2\cdot2^{-125.6}+2^{-128}\approx2^{-124.5}$ (quoted as
   "≈2^-124"). Both are below $2^{-128}$, so the *proven* system is 121–124-bit. F1's caveat: the gap
   may be proof slack, and the Fiat–Shamir loss accounting needed to decide is absent.
6. $128\cdot5\cdot\sqrt{13\cdot128}\approx26{,}100$; with $2\beta'=193{,}024$ the sum is ≈219,100,
   recorded as ≈$2^{17.72}$ — within about 0.16 bits of $2\beta'=2^{17.56}$. For both spends forged,
   the recorded worst case is $128\cdot(\|s_1\|+\|s_2\|)\le128\cdot2\beta'\approx2^{24.56}$ (typical
   $2^{22}$–$2^{23}$). Check the review's symbolic line against its own number: the numeric value is
   $2^7\cdot2\beta'$, not literally $2^8\cdot2\beta'$; the one-bit difference leaves the conclusion
   (still far above 128) unchanged, and is the kind of claim to flag rather than copy.
7. Any answer that names a concrete path and a falsifying observation. Example for §9 item 6: run
   `tests/test_candidate_b_relation_soundness.py`, then construct two relations with residuals
   $\rho_1=-\rho_2\neq0$ in independent-challenge mode and require rejection; acceptance would be a
   finding.

## Where this lives in the code

- `docs/SOUNDNESS-PROOFS.md` — the document itself (§0–§10).
- `docs/AUDITS/2026-12-04-independent-cryptographer.md` — findings F1–F8, especially F1 and F2.
- `docs/REVIEWS-2026-12-03.md` §3 — the correction to the extraction argument.
- `docs/ALPHA-SLOTS.md`, `docs/ZK-CONSTRAINTS.md` — the two "not proved" companions.
- `radix_core/candidate_b/lattice/setmembership.py` — `_is_unit`, `_response_bound`, `_members`'s class checks, `_draw_ternary` for `c-prime` and `c`.
- `radix_core/candidate_b/lattice/ring_signature.py` — `_members`, `verify_tagged`, `sign_tagged`.
- `tests/test_value_binding_is_fixed.py`, `tests/test_candidate_b_relation_soundness.py`, `tests/test_candidate_b_slot_amounts.py`, `tests/test_candidate_b_formal_arithmetic.py`.
- `scripts/check_docs_truth.py` — the figures the document quotes.

## Checkpoint

1. Which claim is conditional on A3, and what exactly does A3 assert?
2. Why does the zero row force the opened member's class component to 0, and where is the constant requirement used?
3. State the two events that must be excluded for S2, and say which one is not derived.
4. What is F1, and does it mean the lattice estimates are wrong?
5. What is F2, and does it break S2?
