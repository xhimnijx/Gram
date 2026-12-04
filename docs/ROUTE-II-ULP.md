# Route (ii): the ULP / fully-splitting-modulus costing component

> **Status: costing component only. No construction, no implementation, no measurement, no
> security claim.** This note costs the route-(ii) fallback named in
> [`C-1-VALUE-BINDING.md`](C-1-VALUE-BINDING.md) §5, [`CONFIDENTIAL-V2-A11-ANALYSIS.md`](CONFIDENTIAL-V2-A11-ANALYSIS.md)
> route (d), and D17's "next owner-delegated step is to cost route (ii)" ([`DECISIONS.md`](DECISIONS.md) D17).
> Every number is formula arithmetic or transcribed from [15]/[25]; nothing was measured here.
> The executable companion is [`experiments/route_ii/ulp_relation_model.py`](../experiments/route_ii/ulp_relation_model.py).

## 1. Where route (ii) sits

The current relation class checks `R_q` polynomial identities on committed messages, unit
challenges and norms; after the CRT split `R_q ≅ ∏_{s=1..32} F_{q^4}` every identity is a per-slot
equation, so the accepted message set is a product of per-slot sets (C-1 §2). `b(b−1)=0`
constrains slot values, not coefficients; the one coefficient-wise check (`h[0:4]=0` in
`setmembership.py`) applies to a transmitted element; and no whole-ring identity isolates `ǎ(4)`
(C-1 §2.3). The only in-system construction is slot-0 amounts with `K` binary planes, measured at
**85,248 B proof / 213,120 B wire** for 2-in/2-out, **1.78×** D7's 120 KB row (`slot_amounts.py`;
C-1 §4). Route (ii) replaces the relation class with a fully-splitting modulus plus the
`Z_q`-linear-relation proof of Esgin–Nguyen–Seiler [15], used by Lyubashevsky–Nguyen–Seiler [25]
for the integer machinery the paper's amounts need. A11 route (d) records the expected gain — the
extracted object becomes a witness for an exact `Z_q`-linear system, so the `c*`-scaled-target
problem need not arise — at the price of a new ring, a new extraction argument (weak opening plus
Galois amplification), estimator/structural re-runs, two implementations, new size and ZK. A11
calls it "viable as a programme route, not as a repair ... and not costed"; this is the costing.

## 2. What [15] and [25] provide

[15] is the **unstructured linear proof** (ULP), Esgin–Nguyen–Seiler, ePrint 2020/518: given a
commitment to `m` and a public matrix `A`, prove knowledge of `m` with `A·m = u`. The verifier sends a challenge `γ`; the prover shows
`⟨A·m − u, γ⟩ = 0` through a revealed polynomial `h = f + g` whose first `d/l` coefficients are
checked to vanish, plus a masked opening. In the fully-split case (`l=d`) the check is one
coefficient, soundness is `q^{-1}` per challenge, and `k` Galois-derived challenges give
`q^{-kd/l}` ([25] Appendix A.3/A.4). The opening machinery is [2]'s weak-opening notion.

[25] is Lyubashevsky–Nguyen–Seiler, "Practical Lattice-Based Zero-Knowledge Proofs for Integer
Relations", CCS 2020 / ePrint 2020/1183. It provides the framework the amounts need: for messages
`m`, prove public polynomial constraints `P(m)=0` of degree at most three (the [2] product proof) plus a ULP instance
`A·m = u`, under `t_i = ⟨b_i,r⟩ + NTT^{-1}(m_i)`. It supplies componentwise binaryness;
**integer addition with carries** — binary `a+b+f·(X−2)=c`, or the base-4 analogue `(X−4)` for
digit polynomials; multiplication via the NTT/Vandermonde ULP (not needed for amounts); and the
**relaxed range proof**, which proves a committed vector short without bit decomposition: the
verifier sends a random binary `B`, the prover returns `g = B·f + e`, one norm bound is checked,
and Lemma 2.4 gives soundness `2^{-n}` if `f` is longer than twice the bound. Full splitting also
removes [25]'s "extract over `Z_q`, not `W_q`" caveat (Appendix A.3), which A11 route (d) leans
on. Reported sizes at [25]'s parameters (`q ≈ 2^30`, `d=128`, commitments included): **11.8 KB**
32-bit range, **11.0 KB** 32-bit addition, 26.4 KB 128-bit range and 24.8 KB 128-bit addition
(range table and Fig. 4 of the ePrint; C-1 §5 cites the range table as "Fig. 6" — it is Fig. 10).

One question stays open: C-1 §5 requires `q ≡ 1 mod 256` and this costing uses the fully-split
basis `l=d=128`, `k=4` Galois challenges, `q ≈ 2^32`, `q^{-4} ≈ 2^{-128}`. But [25] also
tabulates a partially split 32-bit row (`l=32`, `d=128` — this tree's quartic-slot structure)
with `q^{-4}` and `k=1`. Whether route (ii)'s coefficient/NTT bridge needs the full split or can
use the cheaper partial instantiation is a prototype design decision, not settled by C-1;
the full-split basis is costed below.

## 3. The primitive set route (ii) needs

**(a) ULP over committed messages.** A new proof component, not a parameter change: public
matrix `A`, challenge `γ`, `f`, a commitment to `g` with the first `d/l` coefficients zero, the
reveal `h = f + g`, the prefix check on `h`, the masked-opening equation, and the challenge
stream. With `d/l=1` and `k=4`, soundness is `q^{-4}` (≈2^-128 at `q≈2^32`, ≈2^-120 at
`q≈2^30`). Extraction uses the weak opening and must be written for this instantiation.

**(b) Coefficient-domain digit/range proofs.** The paper's `ǎ = Σ d_i X^i`, `d_i ∈ {0,1,2,3}`,
needs the *coefficients* to be digits, while this tree's range layer proves slot values binary
(the 2026-11-10 correction in [`CONFIDENTIAL-TRANSACTIONS.md`](CONFIDENTIAL-TRANSACTIONS.md) §1
records the difference). The framework-native route: commit to digit messages and two bit planes
per digit; prove `d = b0 + 2·b1` coefficient-wise (linear); prove `b∘(1−b)=0` componentwise (the
[2] product proof); and prove the Vandermonde/NTT tie `s = V·d` between the committed
polynomial's slot-coordinate vector and the coefficient vector, because the commitment embeds
`NTT^{-1}(m)`. That tie is Vandermonde, not diagonal — exactly the missing primitive of C-1 §2.4.
Quartic membership `d(d−1)(d−2)(d−3)=0` is degree 4, outside [25]'s stated degree-3 framework.
For 30-bit amounts the choice is 15 base-4 digits or 30 bits; the count changes messages and
commitments.

**(c) Integer addition with carries.** The coefficient identity
`Σin − Σout − fee = (X−4)·f` uses multiplication by `(X−4)` — a banded `Z_q`-linear map that the
current relation can state only as a whole `R_q` identity, which is vacuous for balance without
bounds because `(X−4)` is invertible in `R_q` here (the toy forges a carry satisfying it exactly).
The ULP makes the band ordinary rows. The carry is binary for two binary vectors, not for
multi-input base-4 balance (paper p. 54), so it is range-bounded by (d).

**(d) Relaxed range.** `g = B·f + e` for verifier-chosen random binary `B`, checked against one
norm bound; soundness `2^{-n}` by [25] Lemma 2.4. This is what keeps the carry short without `K`
binary planes, and it needs rejection sampling for ZK. The random binary `B` is not a public ring
multiplication, so the current relation cannot express it either.

**(e) The `ǎ(4)` row.** The functional `(4^0, …, 4^{d−1})` as one row of `A`: this is how
"amount = `ǎ(4)`" and the value balance become one `Z_q`-linear equation over committed coefficient
vectors. It is not expressible in the current class (C-1 §2.3; the toy's `X−4` counterexample).

**(f) A fully-splitting modulus.** Prime `q ≈ 2^32`, `q ≡ 1 mod 2d` (256 | `q−1` for `d=128`),
128 scalar slots instead of 32 quartic slots, new challenge space, new commitment parameters
(BDLOP `B0`, `B_c`) and a new extraction argument. Full splitting removes the `W_q` caveat but
changes the extraction margin the current parameters were chosen for: with 128 scalar slots a
challenge difference vanishes in a slot with probability `q^{-1} ≈ 2^{-32}` unless amplified by
the `k` Galois automorphisms (C-1 §5). C-2 and a C-17-style automorphism analysis are required
before any security statement.

**(g) Composition with the coin layer.** V2's ring-membership/tag rows and the Fig. 12
coin-binding layer are separate protocol layers. Route (ii) does not remove them; A11's exactness
problem lives on the coin-binding side, and route (d)'s expectation that exact `Z_q` extraction
removes the `c*`-scaled target is a claim about the composed system, not inherited from
[15]/[25].

## 4. What changes against the current relation and the V2 statement

The relation class moves from "`R_q` identities on committed messages plus challenge/norm checks"
to "that, plus arbitrary public `Z_q`-linear systems over the message coordinates" — the extension
C-1 §2.1 calls outside the class. C-1's product-set obstruction applies to the old class; the
ULP makes these statements *expressible*, not sound.

Against V2's statement ([`CONFIDENTIAL-V2-DESIGN.md`](CONFIDENTIAL-V2-DESIGN.md) §3): the ring
and tag rows (E1/E2) keep their shape; coin-head and coin-binding (E3/E4) remain the separate
Fig. 12 layer; **balance (E6)** becomes the coefficient-domain carry identity plus the `ǎ(4)`
row over committed digit messages, replacing the `e`-weighted slot-0 relation; **range (E7)**
becomes the coefficient-domain digit proof of §3(b), replacing the 30 slot-binary planes;
**canonicalisation (E8/E9)** is retired with slot semantics — the amount message is a coefficient
vector whose support beyond the digit count is zeroed by ULP rows, and the wallet reads the amount
from the digit polynomial rather than slot 0. Matrix blocks, witness and response widths all
change, so D18's adopted route-(i) layout does not carry over. The α-slot accounting
([`ALPHA-SLOTS-V2.md`](ALPHA-SLOTS-V2.md): 203 roots, quartic-slot `q^-4` margin) does not
transfer either: the fully-split unamplified marginal is `q^-1`, the `k` projections and the
product/ULP checks enter the count, and a new A6-style accounting is required. A9's composition
(one instance, two descents, one `c*`) is unchanged in principle but needs its joint extraction
lemma extended to the ULP.

## 5. The toy demonstration

[`experiments/route_ii/ulp_relation_model.py`](../experiments/route_ii/ulp_relation_model.py) is
a standard-library, statement-level model at `q=257`, `d=8` (fully split), base-4 digits and
amounts below 64; it runs 26 checks and exits 0. It is not a proof, a size measurement or a
security claim; commitment binding, weak opening, extraction, the product proof, Galois
amplification and the fully-split transfer are all printed as **ASSUMED**.

On the current-relation side it shows: a slot-binary message accepted by `b(b−1)=0` whose
coefficients are not binary; a splice of two honest digit polynomials passing every per-slot test
while its coefficient vector is not a digit polynomial; a splice of two honestly balanced spends
that all 256 slot masks of the `R_q` balance identity accept while the formal integer balance
fails; and the `X−4` counterexample showing no whole-ring identity pins `ǎ(4)`. On the ULP side:
the honest digit witness (Vandermonde tie, digit identity, binary product constraints) is
accepted; the spliced witness is refused because no two-bit decomposition of the forced
coefficient vector exists; a fixed non-zero residual survives one challenge 27/8192 times
(≈`q^-1`) and zero of 8192 `k=3` draws (`q^-3`); an honest balanced spend is accepted with a
short carry; an unbalanced spend with a carry forged to satisfy the linear system is refused by
the `ǎ(4)` row, and without that row by the relaxed range (0/256 draws, `2^-16` bound), with a
synthetic single-coefficient carry exhibiting `2^{-rows}` (225/4096 at rows=4 vs 256 expected);
and a `q−1` output that balances the congruence (minting 256 units) is refused by the digit
identity. The limits are the toy's: no commitment algebra, no ZK, no real extraction, scalar
rather than quartic slots.

## 6. Soundness: what transfers, what is new

**Transfers as assumptions (not proofs):** M-SIS binding of the BDLOP commitment (a new instance,
to be re-priced); M-LWE hiding; Fiat–Shamir in the random-oracle model; rejection sampling
(prover-side, ZK only); the [2] product proof; and [25]'s integer-relation soundness conditional
on the ULP and product proof.

**New and unproved:** (1) ULP knowledge soundness and extraction — the weak opening, the "over
`Z_q` versus over `W_q`" step (removed when `l=d`), and the Galois amplification argument;
(2) the transfer of [25]'s theorems to this modulus, challenge distribution, encoding and
transcript; (3) exactness of the extracted witness, A11 route (d)'s premise; (4) composition
with SMILE's extraction, tag and Fig. 12 coin binding (A9), including exactness there; (5) the
new A6-style accounting; (6) the C-17 structural analysis of the fully-split (more structured)
ring, where the HAWK lesson applies ([`C-17-STRUCTURAL.md`](C-17-STRUCTURAL.md)); (7) new
Module-SIS/LWE estimates (C-2), including BDLOP; (8) a ZK simulator for the composed proof;
(9) no-wrap/range assumptions for the amount semantics (the A7 analogue) at `q ≈ 2^32`.

## 7. Expected proof size (formula arithmetic, not measured)

At [25]'s parameters, commitments included: 32-bit range **11.8 KB**, 32-bit addition
**11.0 KB**, 128-bit range 26.4 KB, 128-bit addition 24.8 KB. A naive (2,2) amount-layer formula:
four ranges `4 × 11.8 = 47.2 KB` plus two balance additions `2 × 11.0 = 22.0 KB` gives
**69.2 KB**; three additions gives 80.2 KB; output-only range with input induction gives
`2 × 11.8 + 3 × 11.0 = 56.6 KB` (input induction is A10, unproved). [25]'s simultaneous-proof
reuse explains why the **≈50–70 KB** band is the honest order and 69.2–80.2 KB the unamortised
formula. Moving `q` from `2^30` to `2^32` adds about two bits per committed coefficient (the
`log q` terms of [25] eqs. (22)/(46): a few percent), and `k=4` adds response terms.

The existing SMILE ring/tag proof is 21,760 B untagged / 23,808 B
tagged for one input; an additive amount layer puts a 2-in/2-out spend at ≈72–92 KB of proof,
≈180–230 KB on the version-5 hex-JSON envelope — over D7's 120 KB row and D11's 80 KB binary
ceiling. The paper's own 2-in/2-out proof is 26.49 KB (`CONFIDENTIAL-TRANSACTIONS.md` §6),
evidence that integration into one masked opening can collapse the standalone costs, but this
tree has not designed that integration. So: **≈50–70 KB for the amount layer at [25]'s
parameters; ≈125–175 KB on this tree's 2.5× wire envelope if additive; the integrated paper-style
shape could fit D7's 120 KB row, but the integration is unproven.** Route (i)'s slot-0 layer is
cheaper only per proof (85,248 B) and dearer on the wire (213,120 B); route (ii) buys the paper's
semantics and the A11 exact-witness expectation, not yet a budget.

## 8. What a prototype would have to implement, and what could break

Implementation: (1) parameter search (`q ≈ 2^32`, `q ≡ 1 mod 2d`, [25]'s splitting/NTT
conditions), new ring/slot layer (today's `subring.py` assumes quartic slots), C-2 estimator and
C-17 automorphism analysis; (2) commitment and [2] product-proof port at the new parameters;
(3) ULP prover/verifier — `A`, `γ`, `f/g/h`, prefix check, masked-opening equation, `k` Galois
challenges, rejection sampling, transcript; (4) digit layer — digit messages, bit planes,
product constraints, Vandermonde tie, digit count/witness decision; (5) carry layer — `(X−4)`
rows, carry, relaxed range, multi-input carry, `ǎ(4)` row, no-wrap argument; (6) a 2-in/2-out
statement and size measurement against [25]; (7) the soundness writeup (ULP extraction, Galois
amplification, A6 replacement, composition with SMILE/A9/coin binding), then Rust port,
cross-language fixtures and independent review.

What could break, roughly in order: **extraction may not be exact** — a challenge-scaled or
norm-relaxed weak opening puts A11 back (possibly on the coin-binding side), erasing route (d)'s
expected gain; **the Galois argument may not transfer** at the needed `k`/security level, forcing
a larger `q` or more challenges and changing every size; **full splitting may be the wrong
instantiation**, given [25]'s cheaper partial row; **the fully-split ring's extra structure** may
yield a C-17-style weakness; **the digit proof may be dearer than budgeted** (quartic membership
is outside the degree-3 framework; two bits per digit doubles messages); **the carry may not be
provably short** without the relaxed proof, whose rejection sampling interacts with ZK; **the
composition may not share commitments**, making cost additive and over budget; **the parameter
search may fail** the binding/hiding margins; and **two implementations plus transcript parity**
are needed before any fixture.

## 9. No claim

This document is formula arithmetic and a transcribed primitive list. It does not construct,
implement, measure, recommend or claim route (ii); it does not show it secure, sound,
zero-knowledge or within budget at these parameters; it changes no decision (A11, A6, CB-1, A10,
D17) and leaves V2 "designed, not implemented, not proven". It gives the owner's route decision a
costed basis.
