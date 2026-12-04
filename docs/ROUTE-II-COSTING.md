# Route (ii) costing — ULP / fully-splitting modulus

**Status: decision-support document, 2026-12-04. No claim, no activation, no implementation.** This is the
completion of the D17 route-costing step: D17 kept route (i) alive only as an explicitly unclaimed prototype and
required route (ii) — the ULP / fully-splitting-modulus programme — to be costed before adoption. Four workstreams
produced the components:

- [`ROUTE-II-ULP.md`](ROUTE-II-ULP.md) — the proof-system component ([15] Esgin–Nguyen–Seiler unstructured linear
  proof + [25]-style coefficient-domain range/integer relations), with an executable toy
  (`experiments/route_ii/ulp_relation_model.py`);
- [`ROUTE-II-MODULUS.md`](ROUTE-II-MODULUS.md) — the fully-splitting modulus and its extraction/structural
  consequences, with an executable search (`experiments/route_ii/splitting_modulus_check.py`);
- [`ROUTE-II-IMPLEMENTATION.md`](ROUTE-II-IMPLEMENTATION.md) — engineering, fork and audit cost (13 workstreams);
- [`ROUTE-II-CLAIM-FEASIBILITY.md`](ROUTE-II-CLAIM-FEASIBILITY.md) — the claim-level arithmetic and go/no-go
  criteria, with an executable budget (`experiments/route_ii/ulp_claim_budget.py`).

Every number below is formula or heuristic arithmetic, not a measurement; every estimate is labelled `EST`.

## 1. Verdict

**Route (ii) is not a viable 128-bit claim path on today's evidence.** It is the only route that could *in
principle* restore a route-(i)-independent value-binding claim, but:

- **No 128-bit claim survives its own arithmetic on either route.** Route (ii)'s product-proof bound is
  `(3/q)^k`: `2^-113.66` at [25]'s published parameters (`q ≈ 2^30`, `k = 4`), **worse than route (i)'s 2^-119.46**;
  `2^-121.66` at `q ≈ 2^32`, `k = 4`, for one amortised instance. Reaching 128 bits needs the boost to `k = 8` at
  `q ≈ 2^32` (or `k = 4` at `q ≥ 2^33.6`), and the boost multiplies the response width — which pushes the unpriced
  M-SIS instances down (the C-1 mask at W = 162 already estimates 2^122.06 classical; a ×4–8 width could fall below
  2^128 outright).
- **The fully-splitting modulus changes the soundness structure, not just a constant.** Per-slot challenge-difference
  collision goes from `q^-4 = 2^-128` (shipped, 32 quartic slots) to `q^-1 = 2^-32` (128 linear slots); slot
  conjunction drops from `2^-123` to `2^-25`; SMILE's `32p^{d/l}` threshold falls to `32p = 2^-26.4`, so the shipped
  extraction theorem **does not transfer**. The [25] §A.3 exponent boost (`q^{-d/l} → q^{-k·d/l}`, `k ∈ {1,2,4,8,…}`,
  cap 64) restores `32p^4 = 2^-120.6` at `k = 4` with **no margin**, and the transfer of that boost to SMILE's
  extraction and α-slot accounting is unwritten.
- **The ring-size ladder breaks.** With 128 linear slots, `l = 128` and `n = l^m` gives 128 / 16,384 / … — the
  1,024-member ring is off-ladder; 16,384 would mean a 16× ring statement (≈192 MiB per input, formula arithmetic).
  That is a design change, not a parameter tweak.
- **The honest cost is 16–30 months** (central 18–24) across 13 workstreams, two languages, a new proof system, a
  new extraction/soundness argument, a re-priced M-SIS family, a C-17-style structural re-analysis, and two audits —
  with a wire budget that must be renegotiated upward (proof ≈58–72 KB; wire ≈146–180 KB at 2.5×; 1.21–1.50× D7's
  operative 120 KB row, 17.5–21.7× the withdrawn 8.3 KB target).

**Recommendation: stop the V2 claim track.** Keep route (i) as D17's explicitly unclaimed prototype (it is
reproducible and honest at 2^-119.46 with A11/A6 open), record the no-claim outcome for V2, and do **not** authorise
route-(ii) implementation on this arithmetic. The only defensible next spend is a **bounded, no-code feasibility
package** (below) with hard kill criteria — and even that only touches ~121 bits at best, not 128.

## 2. Component summary

| Component | Result | Source |
|---|---|---|
| ULP primitive | Current SMILE relation is slot-diagonal and accepts slot-binary/spliced witnesses that violate coefficient-domain digits, integer balance and `ǎ(4)`; the ULP shape refuses them at toy scale, at the cost of new primitives: unstructured linear proof, coefficient-digit/range proofs, carries, relaxed range, `ǎ(4)` row. Size formula 4×11.8 + 2×11.0 = 69.2 KB (≈50–70 KB band) — formula arithmetic from [25]'s figures, integration unproven. | `ROUTE-II-ULP.md`, `ulp_relation_model.py` |
| Modulus | Primes with `q ≡ 1 mod 256`, `ord_256 = 1` exist (largest under 2^32: **4,294,962,689**, already `params.SPLIT_PROTOTYPE_MODULUS`; others listed in the doc). The shipped q does **not** satisfy it. Amplification: `k = 4` restores `2^-120.6` exactly; `k = 8` gives 2^-246 but moves width/M-SIS; a factor-`|G| = 2^7` reading is 89.2 bits short. The 1,024 ring is off-ladder. C-2 and C-17 must be redone. | `ROUTE-II-MODULUS.md`, `splitting_modulus_check.py` |
| Implementation | 13 workstreams (W0–W12): W1 ULP Python + written extraction XL 12–24 wk; W6 Rust XL 12–24 wk; W11 audit ring XL 12–24 wk elapsed; critical path ≈16–30 months. Verification floor ≥1.0 s desktop/spend; throughput 0.18–0.23 tx/s at 4 MB blocks. C-2/C-17 block parameters; C-15 blocks audit; C-3/C-4 block launch. | `ROUTE-II-IMPLEMENTATION.md` |
| Claim feasibility | Route (i) claim level 119.46 bits; route (ii) no claim, ceiling 121.66 at `q≈2^32,k=4` (one amortised instance), 2^-113.66 at [25]'s tables. Go/no-go gates G1–G9; any failure stops. Dominant terms: `(3/q)^k` boost, then the unwritten ring-membership extraction and unpriced M-SIS. | `ROUTE-II-CLAIM-FEASIBILITY.md`, `ulp_claim_budget.py` |

## 3. Decision matrix (route i vs route ii)

| | Route (i) — slot-0 prototype | Route (ii) — ULP/fully-split |
|---|---|---|
| Best honest claim level | 119.46 bits (formula arithmetic; A6 203-root shape) | No claim; ceiling 121.66 under unpriced assumptions; 2^-113.66 at [25] parameters |
| 128-bit claim | impossible (A11 structural, A6, C-2 2^122.06) | needs boost `k=8`/`q≥2^32`+width, extraction transfer and C-2 — none written |
| Proof size | 165,632–196,352 B proof; ≈414–491 KB wire | ≈58–72 KB proof; ≈146–180 KB wire; budget supersession |
| Assumptions | A1–A7, CB-1/A8, A9, A10, c*-unit, F2; A6 draft | A1/A2/A4 + ULP soundness, boost, [25] relations, Fig. 12 coin binding, membership, accounting, C-17, parity |
| Implementation | exists (unclaimed prototype) | new proof system, both languages, ≈16–30 months |
| Audit surface | reviewed SMILE path; V2 delta | auditor must re-derive [15] and [25]; [15] not in tree |
| Status | D17 unclaimed prototype | not viable on today's evidence |

## 4. What a bounded feasibility package would be (not authorised)

If the owner ever wants a cheap, decisive answer on whether route (ii) could reach ~121–128 bits, the package is
**no-code only**, with hard kill criteria:

1. obtain [15] and pin [25]/Fig. 12; write the statement spec (`EST`: 1–2 months);
2. run the modulus search and the C-17-style structural check for 128 linear slots, plus the C-2 estimator on the
   new instances (`EST`: 1–2 months);
3. write the ULP-extraction + boost note and attack it internally; **kill if** G2 (extraction term ≤2^-128) or G3
   (α/ULP accounting ≤1 amortised instance for ≥121 bits) fails;
4. only then decide on a prototype — and only if the owner also accepts the budget supersession and the audit ring.

Until then, **nothing in V2 is claimed**, and route (ii) is recorded as costed-and-not-chosen.

## 5. What this document does not claim

No proof, measurement, audit or security claim. It does not assert that route (ii) is impossible forever — it records
that on today's evidence it cannot support a 128-bit claim without new theorems and a budget renegotiation, and that
the honest engineering cost is 16–30 months. All figures come from the four component documents and their scripts;
none is a measurement.
