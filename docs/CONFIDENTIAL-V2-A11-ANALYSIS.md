# A11 analysis — the c*-scaled extraction against the CB-1 margin

**Status: analysis note, 2026-12-04. Not a proof, not a break, not a claim.** It answers the decisive open item of
the independent review (`docs/AUDITS/2026-12-04-confidential-v2-design-review.md`, finding **A2**; PLAN **C-27**): can
assumption **A11** (`docs/CONFIDENTIAL-V2-ASSUMPTIONS.md` §3, A11 row) be closed at the adopted parameters?
It is an adversarial reading of the documents and toys. Every number is **formula arithmetic** or an **exact integer
toy computation**, labelled as such; no lattice reduction, estimator, proof, implementation or measurement was run.
Nothing here upgrades or downgrades a claim, and it is not evidence that CB-1 is false or that the construction is
dead. Reproduction: `python experiments/confidential_v2/a11_extraction.py` (standard library, toy only, exit 0); the
numbers below are its output.

> **Round-2 corrections (2026-12-04, independent round 2, finding E1/Q1).** The second review reproduced this
> note's arithmetic and corrected three route claims, marked **(round-2 correction)** below: route (a)'s "printed
> theorem" is **`B_0`-only**, not the extended anchor block `[B_c;b_c]`; route (e)'s "no division, no exactness"
> is **incomplete**, because `H` is defined through the extracted opening; route (c) is a **costed option**, not
> an impossibility — it repairs the price, not the extraction. The **scaled-down CB-1 experiment** (reduced
> `d`, `q`, same `κ_c/λ_c = 18/21`, three target norms) is named in §5 as the decisive missing artefact. The
> arithmetic (§2), the norm verdict (not viable at these parameters) and the recommendation not to claim A11 are
> unchanged.

---

## 1. The question, and the short answer

A11 is the only bridge from "a proof verifies" to "the ledger coin opens to the amount the balance used". It has to
supply three things the documents treat as one: the relaxed relation `(12) M·w* = c*·E_ι` for the extended statement;
the **exactness** of the BDLOP opening (`T_0,in = B_c·ρ̃*`, `t' = ⟨b_c,ρ̃*⟩ + A_in*`); and a **norm bound on the
extracted opening blocks ρ̃***. Only the third is named in the assumption (COIN-BINDING §7 item 2; ASSUMPTIONS, A11
row). The toys assume the extraction and check the conclusion (`statement.py`, `extract_coin_opening`; module header).

**Short answer: no, not as written.** The algebra of §3.6 is correct and reproduces exactly (§2.1). What fails is a
**norm**, not an equation. Equation (14)'s `h` is `c*` times the *unscaled* coin-opening difference, and multiplying by
`c*` costs a factor whose `ℓ₁` norm is up to `2^8` (median `2^6.58`, operator norm median `2^4.58`). The priced CB-1
instance is `2β′(68) = 2^19.95`; for the produced `h` to stay inside it, the extracted opening block would have to be
bounded by **≈2^11.95**. SMILE supplies `2^18.20` (expected mask-scale pad block) to `2^21.15` (whole commitment
response bound) and **no block-wise bound at all**. The shortfall is 1.75–6.26 bits depending on which multiplier one
uses, and the residual margin against `λ₁(ker B_c) ≈ 2^27.43` (det arithmetic) is 1.2–5.7 bits instead of the quoted
7.5 (COIN-BINDING §4.2).

## 2. The step that fails

### 2.1 The algebra, as written and as reproduced

§3.6 (COIN-BINDING, eqs (12)-(14)) sets `H := ρ_w* + c*·ρ̃*` and `ρ_coin := H/c*`; with (7)-(8) scaled by `c*`
and the commitment equations exact, `B_c·(H/c*) = (t_0 − T_0) + B_c·ρ̃* = t_0` and
`⟨b_c,H/c*⟩ = (u_ι − t') + ⟨b_c,ρ̃*⟩ = u_ι − A_in*`. When `A_in* ≠ v_ι·e` the difference
`h := ρ_w* + c*·(ρ̃* − ρ_ι)` satisfies `B_c·h = 0`, `⟨b_c,h⟩ = c*·(v_ι − A_in*)·e ≠ 0` — equation (14). This is exact
ring algebra; the toys' `extraction_chain` (`coin_binding.py`) and `extract_coin_opening` (`statement.py`) reproduce
it, and the script checks that the honest extracted witness gives `h = 0` exactly.
**Nothing is wrong with the equations.** The whole content of A11 is the size of the objects they mention.

### 2.2 The norm ledger

`β′(W) = σ·√(2Wd)` with `σ = 464·√W` (`setmembership.py:54,129-133,152-155`), so `β′(W) = 464·16·W = 7424·W`
exactly; the project prices extraction against `2β′` (`experiments/estimate_sis.py:130-143`, "extraction against
2*beta'"). `λ₁(ker B_c) ≈ q^{18/21} = 2^27.43` det-heuristic, or `2^31.08` with the Gaussian-heuristic constant
`√(λ_c·d/2πe) = 2^3.65` (DESIGN §4; review G2). **All formula arithmetic:**

| W | β′(W) | 2β′(W) | log₂ 2β′ | det margin vs λ₁ | GH margin |
|---:|---:|---:|---:|---:|---:|
| 34 (one relation) | 252,416 | 504,832 | 18.945 | 8.48 | 12.13 |
| 68 (2-in/2-out witness) | 504,832 | 1,009,664 | 19.945 | 7.48 | 11.13 |
| 157 (2-in/2-out opening) | 1,165,568 | 2,331,136 | 21.153 | 6.28 | 9.93 |

The CB-1 region is the first two rows (`2β′(34) = 2^18.95`, `2β′(68) = 2^19.95`); the last row is the only bound the
extraction convention gives — on the *whole* 157-component response, not on its 21-component pad blocks.

### 2.3 The c* multiplier

The verifier's challenges are ternary (`setmembership.py:117-120`: byte thresholds give 0 with probability 1/2, ±1
with 1/4 each), and extraction's relaxation factor is the first-challenge difference `c* = c' − c~'`, hence
`c* ∈ {−2..2}^128`. **Formula arithmetic:** `E‖c*‖₁ = (3/4)·128 = 96 = 2^6.58`, theoretical maximum `2·128 = 2^8`;
`E‖c*‖₂ = √128 = 2^3.50`. **Sampled (toy experiment, 20,000 draws):** median `‖c*‖₁ = 96` (p05 84, p95 108); L2 mean
11.29; multiplication operator norm `max_k |c*(ζ_k)|` over the roots of `X^128+1` has median 23.87 = `2^4.58`. The
review's "up to `2^8` (~`2^5` typical)" is right about the bound; the typical operator multiplier is `2^4.6` and the
ℓ₁ median `2^6.6`.

### 2.4 The required opening-block bound

`h = ρ_w* + c*·(ρ̃* − ρ_ι)`; `‖ρ_w*‖ ≤ 2β′(68)` already sits at the CB-1 region's edge, so staying inside needs
`‖c*·(ρ̃* − ρ_ι)‖ ≲ 2β′`, i.e. `‖ρ̃* − ρ_ι‖ ≤ 2β′(68)/multiplier`. **Formula arithmetic** (worst-case `‖c*‖₁ = 2^8`,
the review's accounting): `2^19.945 / 2^8 = 2^11.945` — the ≈`2^11.95` of A2 (and `2^10.95` at the 34-component
width). Per multiplier (`a11_extraction.py` §3):

| multiplier | 2β′(68)/multiplier | shortfall of extraction-supplied block vs this |
|---|---:|---:|
| worst-case ‖c*‖₁ = 2^8 | 2^11.95 | 6.26 bits |
| median ‖c*‖₁ = 2^6.58 | 2^13.36 | 4.84 bits |
| median operator norm 2^4.58 | 2^15.37 | 2.83 bits |
| typical ‖c*‖₂ = 2^3.50 | 2^16.45 | 1.75 bits |

What extraction supplies: the expected mask-scale norm of one 21-component pad block is
`464·√157·√(21·128) = 2^18.20`; the whole commitment response is bounded by `2β′(157) = 2^21.15`; and the theorem
has no block-wise bound. So the c*-scaled object is `2^21.70–2^26.20` against `2^19.95` — outside in 12/12 sampled draws (median `2^21.62`).
**Why SMILE cannot supply it:** the verifier's norm checks bound only the responses (`setmembership.py:1030-1044`),
and extraction recovers the opening as a quotient of two responses; the paper's extractor yields a *weak* opening
scaled by a challenge product with an M-SIS escape (review A2, citing `[2021/564 pp.40-41]`). There
is no branch returning an exact, block-bounded opening — the subject of §3.

### 2.5 What it does to the reduction

The bad event must yield a **short** h for CB-1's length bound to apply. The verifier's arithmetic gives
`‖h‖ ≤ 2β′(68) + ‖c*‖₁·2β′(157) = 2^29.15` (formula arithmetic) — inside the priced region only for `‖c*‖₁ ≲ 2^0`,
which is essentially impossible. The paper's other branch (the M-SIS escape) is priced at `8·d·β′(157) = 2^30.15`;
`2^29.15` leaves **1.00 bit** of headroom at the worst case. The toys reproduce the shape without norm discipline
(the `statement.py` module header lists FS/NORMS as unmodelled).

## 3. The exactness claim in §3.6, and why it is not in the SMILE theorem

COIN-BINDING §3.6 states that "the BDLOP commitment yields, exactly, an opening `r_comm*` and the messages
`A*` … (Exactness of the commitment equation is not relaxed: it is the commitment, not the matrix relation.)" This
sentence is load-bearing: it is the only step that turns `B_c(H/c*) = t_0 − T_0` into `B_c(H/c*) = t_0`. It is
**not in A11's statement** (which names only the norm bound, ASSUMPTIONS, A11 row; COIN-BINDING §7 item 2) and
**not in SMILE's theorem**. The theorem used by L1 (SOUNDNESS-PROOFS §3, L1; assumption A3 in §2) is a forking lemma
over accepting transcripts; the commitment opening enters through the BDLOP auxiliary-commitment extraction, and the
review records that this extractor returns a weak opening scaled by a challenge product *or* an M-SIS solution
(review A2). Exactness is an added assumption about the extractor's output, of the same kind as the norm bound:
if the commitment extraction is relaxed by `c̃`, (13) contains `T_0` and the factor `c̃` rather than `t_0`, and "the
ledger coin opens" fails. The design's `H` implicitly assumes the *matrix* relaxation `c*` and the *commitment*
relaxation coincide; nothing in the tree states, derives or even labels that (A9 already has independent per-relation
factors, ASSUMPTIONS, A9 row). Division by `c*` is valid algebra but not norm-preserving: `c*^{-1}` has coefficients
spread over `Z_q`, so `ρ_coin = H/c*` is short only when exactness makes it `ρ_ι`; "the coin opens" therefore does not
give "a **short** opening", which CB-1 needs.

**Round-2 correction.** This is also why route (e) below cannot drop the exactness requirement: its object
`H = ρ_w* + c*·ρ̃*` is defined through the extracted opening, so a weak opening breaks `H` itself (§4 (e)).

## 4. Candidate repairs, with verdicts

Each repair must bring the extracted object inside a stated length bound over a plausible hardness assumption.
Verdicts: **viable**, **not viable at these parameters**, **needs a lemma nobody has**, **costed option**.

**(a) Tighter extraction, or a different anchor equation.** *Algebra/parameter change:* a strengthened extraction
lemma returning the exact opening with `‖ρ̃* − ρ_ι‖ ≤ 2^11.95`; or, instead of exactness, carry the paper's **M-SIS
branch**: a bad amount then yields either an `h` with bound `2^29.15` or an M-SIS solution for `[B_c;b_c]` at
`2^30.15`, and value binding rests on A1 at that instance. *Verdict (round-2 correction):* the exact-opening lemma
**needs a lemma nobody has** and would contradict the paper's extraction shape, so it is not a derivation to be
scheduled. The M-SIS branch is the only one with a printed theorem, but that theorem is the paper's **`B_0`-only**
statement, not a theorem for the extended anchor block `[B_c;b_c]` that V2's extraction actually needs; carrying it
there is another A11-extension assumption. `[B_c;b_c]` has never been priced (C-2 not run, COIN-BINDING §4.3), and
the 1.00 bit of headroom means the anchor-block instance must be priced at a `2^30`-length target before the branch
means anything. **Not viable as stated at these parameters**; route (a) would require a new theorem covering
`[B_c;b_c]` plus that pricing.

**(b) Redesign the pad/anchor so extraction need not be divided by c*.** *Algebra/parameter change:* four shapes:
move the pad block into the opened witness (homogeneous `B_c(ρ_w+ρ̃) = t_0`) — extraction returns the c*-scaled sum,
and recovering the opening still divides by `c*`; a dedicated width-21 pad commitment — response bound
`2β′(21) = 2^18.25`, still 6.3 bits above `2^11.95`, and its opening is again a quotient; a verifier-enforced pad-block
norm — impossible, the pad is secret; restate the message row projectively (`⟨b_c,H⟩ = c*·(u − A*)`) — algebraically
clean and it removes the exactness need for row (8), but it leaves CB-1 on the *scaled* object, i.e. repair (e).
*Verdict:* **not viable at these parameters**; every variant either keeps the division or is the scaled restatement.

**(c) Change the modulus/parameter regime so c*'s operator norm is inside the margin.** *Algebra/parameter
change:* the multiplier is set by the challenge space (`E‖c*‖₁ = 0.75·d`), so it does not shrink with the witness
width; widening the opening relative to the witness recovers only ~1.2 bits (`157/68 = 2.31`), and 6.6 bits needs a
100× width, capped by design F2: hiding needs `κ_c < λ_c`, so the det margin peaks at ≈14.8 bits
(review G6; ASSUMPTIONS, F2 row). Raising `q` by `2^7` raises `λ₁` by `2^6` (formula arithmetic). *Verdict
(round-2 correction):* **a costed option, not an impossibility.** In a hard fork `q` is a design parameter, so a
larger parameter set is available at a price: a new `R_q` and slot structure, every parameter re-derived, C-2/C-17
re-run, new proof size, ZK and consensus change. It repairs the **price** (the margin at which the c*-scaled target
class is hard) but not the **extraction**: the weak-opening/normalisation gap, and the `c*` factor itself, are
unchanged, so route (c) cannot close A11. It is a programme cost, not a soundness route.

**(d) Owner route (ii) / ULP fallback.** *Algebra/parameter change:* a fully-splitting modulus (`q ≡ 1 mod 2d`) with
the amount/coin relation proved as the public `Z_q`-linear relation of the ULP construction (Esgin–Nguyen–Seiler)
instead of a relaxed witness relation. The extracted object is then a witness for an exact linear system over `Z_q`,
the c*-scaled-target problem does not arise, and the pad/anchor invention may become unnecessary. Costs (design §1):
a new `R_q` and slot structure, re-run of C-2/C-17, a new extraction argument (weak opening plus Galois
amplification — still unpriced), two new implementations, new proof size and ZK. *Verdict:* **viable as a programme
route, not as a repair of this construction at these parameters and not costed.** The review already records route
(ii) as the honest option if A11 cannot be fixed (review Q2 and §5 item 4).

**(e) Restate CB-1 at the c*-scaled norm and keep the construction.** *Algebra/parameter change:* state CB-1 on the
scaled object `H = ρ_w* + c*·ρ̃*` with length bound equal to the extraction norm `2^24.8–2^29.2`, dropping the
division by `c*`. *Verdict (round-2 correction):* **incomplete, and not viable as a security claim.** The claim
that this needs "no exactness" is not established: `H` is defined through the extracted opening `ρ̃*`, so if the
extractor returns only a weak opening scaled by a challenge product (the paper's shape, §3), the object the
restated CB-1 is stated about is not the object the argument needs — the definition relocates the exactness
requirement rather than supplying it. As a security claim it also lands inside the region where the project's own
heuristic says short kernel vectors exist, so the claim would be "value binding has no security level". It remains
the honest fallback **record** — an explicit *no security level* statement — if the programme keeps route (i).

## 5. What evidence would settle it, and what the programme should do

The positive evidence that would settle A11 in route (i)'s favour is a **norm-bound lemma**: a written, checkable
derivation (or mechanised proof) that the extracted opening blocks satisfy `‖ρ̃* − ρ_ι‖ ≤ 2^11.95` — equivalently a
branch of SMILE's extractor that is exact and block-bounded. The documentary evidence against it is in the review
record (weak opening, M-SIS escape, `[2021/564 pp.40-41]`), so it would have to contradict the paper's extraction
shape. A **concrete break** would settle it the other way: an explicit short `h` (`B_c·h = 0`, `⟨b_c,h⟩ = c*Δe`) of
norm `≤ 2^24.8`; unreachable at `d = 128`, `q ≈ 2^32`, `λ₁ ≈ 2^27–31`, so the feasible substitute is a scaled-down
instance.

**The decisive missing artefact (round-2 correction): the scaled-down CB-1 experiment.** Reduce `d` and `q` while
keeping `κ_c/λ_c = 18/21`, and search/estimate the kernel-functional problem `B_c·h = 0`, `(⟨b_c,h⟩)_0 ≠ 0` (and its
`c*Δe` extraction-path form) at the **three target norms** already used above: `2^19.95` (the priced CB-1 region),
`2^24.8` (typical c*-scaled object) and `2^29.2` (worst case). It is specified but **not run**, and what would count
as a result either way:

* **Negative for route (i).** If the reduced instance admits a short `h` at the `2^24.8–2^29.2` target class —
  found by search at the smallest reduced parameters, or estimated below the programme's hardness floor — then the
  *scaled* target class is reachable at the extraction norm. That is direct evidence that route (e)'s restated CB-1
  cannot carry a security level and that value binding fails on route (i). Scaling is evidence, not a break at the
  adopted parameters, but it is exactly the negative result the decision needs.
* **Positive for route (i).** If the reduced instance refuses the search down to the smallest parameters where it is
  feasible, and the C-2 estimate at the extraction norm stays above the programme's floor, the negative evidence is
  withdrawn: the only remaining gap is then the extraction lemma (and `[B_c;b_c]` must still be priced at the
  adopted parameters).

Either way the experiment is evidence, not proof. **D17 should not decide between route (ii) and the explicitly
unclaimed prototype without it.**

The companion adopted-parameter estimate is **C-2 on `B_c` (18×21)** and on the anchor-block `[B_c;b_c]` at the same
three target norms: if the estimate at the extraction norm is below the programme's floor, the construction is dead
at these parameters; if it is above, the only remaining gap is the lemma (and, for the M-SIS branch, the
`B_0`→`[B_c;b_c]` extension of route (a)).

**Recommendation.** (1) Record A11 as *quantitatively incompatible with SMILE's extraction and the CB-1 margin as
written*, not as an unwritten derivation to be scheduled. (2) Keep CP unproven; no value-binding, confidentiality or
anonymity claim follows. (3) Put the owner decision — route (ii) vs route (e) as an explicit *no security level*
record — behind the scaled-down CB-1 experiment and C-2, not ahead of them. (4) If route (i) is retained, restate
CB-1 in projected/scaled form with the extraction norm as its length bound — noting the exactness gap of route (e) —
then run C-2 and the scaled experiment before more layout work. Route (c) is a costed parameter change that repairs
the price, not the extraction. (5) Canonicalisation (C-25) and the pad rule (C-30) are necessary and **orthogonal** —
they do not touch A2. (6) Do not quote the 7.5-bit margin as the margin of the reduction A11 needs; it is the margin
of the *unscaled* problem, and the c* factor is exactly what the reduction cannot pay.

## 6. What this document is not

It is **not a proof**, **not a refutation**, **not a break**, **not a parameter estimate, security level or
measurement**, and **not a claim** — in either direction. Every figure is formula arithmetic from transcribed
constants or an exact integer toy computation; no lattice was reduced and no estimator was run. The negative
conclusion is about the *documented reduction chain*: A11 cannot be supplied by the stated theorem at the stated
parameters, and the CB-1 margin quoted in the tree is the margin of a different (unscaled) problem. The construction
may still be viable through route (ii) or a new extraction lemma; nothing here shows that CB-1 is false, that the
pad/anchor idea cannot work, or that V2 is dead. Equally, nothing here supports a coin-binding, value-binding,
confidentiality, anonymity or security claim. The programme status remains **"V2: designed, not implemented, not
proven"**.

## 7. Reproduction

`python experiments/confidential_v2/a11_extraction.py` — standard library; 12 expected checks, exit 0. It prints the
norm ledger (§2.2), the c* distribution (§2.3), the needed-vs-supplied table and both demonstrations (§2.4). Its own
output states its assumptions and makes no security claim. The toy kernel is trivially searchable by design: CB-1 is
an assumption, not a consequence of the algebra.

## Experimental evidence (C-34/C-35, 2026-12-04)

**D17 prerequisite evidence (2026-12-04, C-34/C-35).** The two decisive artefacts now exist and are recorded:

* **Scaled CB-1 experiment** (`experiments/confidential_v2/cb1_scaled.py`,
  `docs/CONFIDENTIAL-V2-CB1-EXPERIMENT.md`): at `d` = 2/4/8 with the same 18/21 row/column ratio, the CB-1 analogue was
  **falsified only at the smallest scaled points and the loosest class** (d=2,q=5: explicit kernel vector with
  non-zero slot-0 functional at norm 6.25 ≤ the loosest bound 13.56; d=4 similarly at 38.72). Nothing was found at
  the 2^19.95 or 2^24.8 classes in any reduced instance, where the Gaussian counts are 2^-328 or lower in every
  case — so the miss is a density fact, not evidence for CB-1. Net: **neither falsifies nor supports CB-1 at V2**;
  it reproduces the review's "reachable at tiny scale" shape and does not transfer.
* **C-2 estimator run** (`docs/vectors/estimator-sis-v2.json`, `docs/CONFIDENTIAL-V2-ESTIMATOR-RUN.md`):
  `B0-V2-C1` (1280×20736, target 2^30.20) **2^122.06 classical / 2^149.06 MATZOV** (generic-attack estimate only,
  ±15-bit band: 2^107.1–2^137.1); `B0-V2-1x1` (1280×11648) 2^131.98 / 2^158.54. `B_c` and `[B_c;b_c]` returned no
  finite Euclidean-SIS cost because the placeholder target `2β′(68)=2^19.95` is ~11 bits below their Gaussian λ₁ —
  they remain unpriced pending the A11 norm (C-27). The shipped rows were reproduced within 0.01 bit before the run.
  **The C-1 mask's central classical estimate is 5.9 bits below 2^128 and 31.8 bits below the shipped B0**, because
  the SIS determinant depends on the 10 row blocks while `β′` grows linearly with response width. That does not say
  the scheme is broken, but **no 128-bit claim survives it**; a future claim decision must confront it.

Outcome for D17: the prerequisites are met and the evidence points the same way as both reviews — route (i) cannot
support a 128-bit claim (generic SIS ≈2^122, A11 structural, A6 ≈2^-119.5), the scaled CB-1 experiment neither
kills nor rescues it, and the C-1 statement should be treated as an unclaimed research prototype. Route (ii)
(ULP/fully-splitting modulus) now needs a costed design brief before adoption. **No claim is made.**
