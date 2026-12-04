# Route (ii) — can it carry a value-binding claim?

> **Status: analysis note, 2026-12-04. Not a proof, not a design, not a claim.** This is the
> claim-feasibility half of [D17](DECISIONS.md)'s "cost route (ii) or record the no-claim outcome"
> ([`BLOCKED.md`](BLOCKED.md) §5); the implementation/fork/audit cost is
> [`ROUTE-II-IMPLEMENTATION.md`](ROUTE-II-IMPLEMENTATION.md) and is not repeated here. Every number is
> **formula arithmetic** over transcribed constants, labelled where it is a placeholder; the arithmetic
> is reproduced by [`experiments/route_ii/ulp_claim_budget.py`](../experiments/route_ii/ulp_claim_budget.py)
> (standard library, exit 0, 22 checks). No lattice, estimator, extractor or route-(ii) code was run,
> because none exists. Nothing here upgrades or downgrades any claim, and no security level is stated.
>
> **Short answer.** Route (ii) cannot carry a 128-bit value-binding claim today, and the arithmetic is
> sharper than "unproven": at the cited paper's own table parameters the boosted product-proof bound is
> **2^-113.7**, i.e. *worse* than route (i)'s honest **2^-119.5**; at the cheapest rung that can reach
> the route-(i) extraction line (fully-splitting `q ≈ 2^32`, Galois order `k = 4`) the ceiling is
> **2^-121.7 for one amortised proof instance**, and 128 bits needs the next available order `k = 8`
> (there is no `k = 5, 6, 7`), which roughly doubles the proof. In every branch three required pieces do
> not exist at all: ring membership in the fully split ring, a priced M-SIS instance, and a coin-binding
> layer. **The honest maximum on written terms is 119.5 bits on route (i) and "no claim" on route (ii);
> the recommendation is not to re-route the programme, and to authorise only a no-code feasibility gate
> with hard kill criteria.**

---

## 1. What a route-(ii) value-binding claim would have to rest on

Route (ii) replaces the slot-0 amount layer with a **fully-splitting modulus** (`q ≡ 1 mod 2d`) and the
**unstructured linear proof (ULP)** of Esgin–Nguyen–Seiler (ePrint 2020/518, "[15]") plus the
**integer-relation proofs** of Lyubashevsky–Nguyen–Seiler (ePrint 2020/1183, "[25]"), with the SMILE
paper's Figure-12 layer for coin binding. A claim would rest on **five things, none of them in the
tree**:

1. **ULP soundness.** A written argument that a proof of a public `Z_q`-linear relation `A·m = u` over
   committed coordinates yields knowledge of `m` ([15]; [25] Appendix A.4). This is the primitive that
   makes the coefficient↔slot Vandermonde relation provable at all
   ([`ZK-CONSTRAINTS.md`](ZK-CONSTRAINTS.md) §3.4). Neither paper is transcribed in the tree — [15] is
   not even held.
2. **Weak-opening extraction with Galois amplification.** SMILE's extractor returns a *weak* opening
   scaled by a challenge product ([`SOUNDNESS-PROOFS.md`](SOUNDNESS-PROOFS.md) L1; round-2 review E1).
   Route (ii) must recover the committed messages **and** the opening from it. [25] bounds the failure
   probability by combining `k` Galois conjugates: product proof `(3/q^{d/l})^k`, ULP `q^{-kd/l}`; in
   the fully split ring `d/l = 1`, so `(3/q)^k` and `q^{-k}`. **No composed extraction theorem exists
   for the route-(ii) statement** — the A11 gap is moved into a new lemma, not closed, and [25] states
   its extraction for `m ∈ L_n(pp, ulp)`, not for a tagged one-of-ring statement.
3. **Commitment binding (M-SIS) at the new instances.** Route (i)'s only measured binding number is
   the C-2 row `B0-V2-C1` at **2^122.06** classical (generic attacks, ±15-bit band) — already 5.9 bits
   below 128 ([`CONFIDENTIAL-V2-ESTIMATOR-RUN.md`](CONFIDENTIAL-V2-ESTIMATOR-RUN.md)). Route (ii)
   changes `q`, κ, λ, norms and widths, so **every route-(ii) M-SIS number is a placeholder until C-2
   is re-run**; the script prints the request rows and no costs.
4. **Range/integer-relation soundness.** Route (i)'s β bit-plane layer does not transfer: in the fully
   splitting ring one violated slot survives an unboosted challenge with probability `p ≈ 2^-31.4`, so
   a 128-bit budget allows `S ≤ 2^-128/p = 2^-96.6` root terms — *none*. The relation set must be
   [25]'s relaxed range proof plus exact integer addition/balance, and its per-constraint accounting
   (the A6 analogue) is unwritten. The root-count method maps to a count of **proof instances**: the
   route-(i) **≤87-root** threshold becomes a **≤1-instance** threshold at `k = 4` (script section b).
5. **The coin-binding half.** No route-(ii) construction exists. The ULP proves a relation among
   committed messages; it does not attach the proven amount to the ledger note, and it provides no
   disjunction over a ring. Route (ii) may retire A11's *norm* problem for the amount messages (with
   `l = d` the extracted messages are over `Z_q`), but the challenge-scaled opening and the attachment
   layer remain; Figure 12 is a protocol, not a relation, and is not transcribed.

A6/α-slot accounting, the ZK simulator, Python/Rust parity and a C-17-style structural analysis are
additional inherited-or-new obligations (§5).

## 2. Does the F1 2^-120.6 knowledge floor still bind?

Yes on route (i), and **it does not transfer** to route (ii). F1 is `32 · p^{d/ell}` with `p ≈ 2^-31.4`
and `d/ell = 4` at the quartic-slot ring; the 32 is the number of slot fields and the 4 the extension
degree ([`SOUNDNESS-PROOFS.md`](SOUNDNESS-PROOFS.md) §7). At the fully splitting geometry the same shape
reads `l · p` with `l = 128`, `d/l = 1`:

| geometry | F1-shape term | note |
|---|---:|---|
| route (i), 32 quartic slots, `q ≈ 2^32` | **2^-120.6** | the audited figure; union with A6 → 2^-119.72 / 2^-119.46 |
| fully split, `q ≈ 2^30` ([25] table scale) | 2^-22.42 | formula translation, not a theorem for a ported scheme |
| fully split, `q ≈ 2^32` | 2^-24.42 | same |
| fully split, `q ≈ 2^34` | 2^-26.42 | same |

Three consequences follow, and they are the heart of the claim question:

- **If SMILE is kept for ring membership** over the existing quartic ring, the transaction proof is a
  two-ring hybrid whose composition is undefined; the 2^-120.6 floor would still cap the whole at
  **~120.6 bits**, so no 128-bit claim exists on that branch regardless of the amount layer.
- **If SMILE is ported unboosted** to the fully split ring, the unboosted floor is `128·p` = 2^-24.4 at
  `q ≈ 2^32` — 96 bits worse — and the ULP's Galois boost does not automatically rescue a different
  protocol component.
- **If every extraction component is Galois-boosted**, the floor is replaced by the boosted terms
  `(3/q)^k` and `q^{-k}`, whose level is set by `k`: 2^-113.7 at [25]'s own `q ≈ 2^30, k = 4` tables;
  2^-121.7 at `q ≈ 2^32, k = 4`; 2^-243.3 at `k = 8`, where it stops binding. So F1 is not "still
  2^-120.6" — it is displaced into an **amplification-dependent floor** whose 128-bit rung requires
  `k = 8` at `q ≈ 2^32` (or `k = 4` at `q ≥ 3·2^32 ≈ 2^33.6`), and whose published rung is 113.7 bits.

The ladder is **quantised**: the coefficient-isometry automorphism group for `d = 128` is
`G ≅ Z/64 × Z/2` (order 128; element orders 1, 2, 4, 8, 16, 32, 64;
[`C-17-STRUCTURAL.md`](C-17-STRUCTURAL.md) §2). The [25] boost uses `σ_{2d/k+1}` of order `k`, so the
only choices are powers of two up to 64: **there is no `k = 5, 6, 7`, and `k = 128` does not exist**.
The jump from "misses 128 by 6.3 bits" to "clears it by 115 bits" has no intermediate rung; it costs a
doubling of the response component (≈1.8× proof size by [25]'s formula — an estimate, not a measurement).

## 3. Route (i) vs route (ii)

| | **Route (i)** — slot-0 amounts, unclaimed prototype | **Route (ii)** — ULP/fully-splitting |
|---|---|---|
| **Claim level on written terms** | **119.5 bits** (A6 mandatory 2^-119.46; C-2 binding 122.06; A11 structural). 128/121/120 all fail. | **No claim.** Ceiling 121.7 bits at `k=4, q≈2^32`, **one** amortised instance; 2^-113.7 at [25]'s published parameters; 128 only at `k=8`/`q≥2^33.6` *and* three missing pieces. |
| **What it rests on** | A1–A7 inherited; CB-1(=A8), A11, A9, A10, the `c*`-unit marginal, design-F2; A6 and the ZK simulator unwritten. | A1 at new instances, A2, A4; **new**: ULP soundness, boosted extraction, [25] integer relations, Fig. 12, ring membership, per-constraint accounting, C-17 re-run, parity. Similar count, larger and less familiar kind. |
| **Proof size order** | 163,328–165,632 B adopted proof; **194–196 KB** with mandatory range-all-four; wire ≈408–490 KB (×2.5). | [25] amount layer at `k=4`: 58.2 KB central, 72 KB top (the 11.8 KB row is a *partially* split instance, not fully split); at `k=8` ≈1.8× → ~105–130 KB. Membership and coin binding extra. **Same order; both exceed D7's ≤120 KB wire row.** |
| **Implementation cost** | One new relation layer in the existing system; Python partly built, Rust parity outstanding. | New proof system, modulus, accounting, two implementations, fork: **≈16–30 months elapsed**, 68–132 sequential weeks, fatal exits at W1/W4/W11 ([`ROUTE-II-IMPLEMENTATION.md`](ROUTE-II-IMPLEMENTATION.md) §2). |
| **Audit surface** | Existing reviewed SMILE path, one relation layer, pad/anchor line; two design reviews filed. | New proof system at a new modulus; auditor must re-derive [15]/[25] at the chosen ring, the composed extraction, the boosted floor, the coin layer and both implementations. [15] is **not in the tree**; the route-(i) reviews are not an audit of route (ii). |

One finding belongs to both rows: at [25]'s own `q ≈ 2^30, k = 4` tables the product-proof bound is
2^-113.7, so the papers' "≈128-bit" is a root-Hermite factor target (`δ ≈ 1.0045`), not a
knowledge-soundness level — the same defect class as route (i). **At the three named targets both
routes fail:** route (i) at 128 (F1, C-2, A6, A11), 121 (F1, A6, A11) and 120 (A6 by 0.54 bits, A11);
route (ii) has no claim at any target — the hybrid floor fails 121/128, the pure `k=4` branch allows
0/1/3 amortised instances at 128/121/120, and `k=8` clears extraction only by leaving membership, M-SIS
and coin binding unwritten.

## 4. The budget arithmetic (summary of the script)

- **(a) extraction**: per-slot marginal `q^-1` (≈2^-32 at `q ≈ 2^32`) and the ladder `k ∈
  {1,2,4,8,16,32,64}`; boost terms `(3/q)^k` and `q^{-k}`; resulting terms 2^-113.7 ([25] table
  scale), 2^-121.7 (`q≈2^32, k=4`), 2^-243.3 (`q≈2^32, k=8`), 2^-129.7 (`q≈2^34, k=4`).
- **(b) α/ULP union**: route (i)'s ≤87-root threshold reproduced; route (ii): at `q≈2^32, k=4` a
  128-bit target allows **no** instance, 121 bits **one**, 120 bits three; with the hybrid SMILE
  floor, 121 and 128 fail on the floor alone.
- **(c) M-SIS**: route (i) rows from the committed C-2 artifact; route (ii) request rows only
  (`R2-COM-amount` 1280×5504, placeholder 2^19 target; membership and coin rows unscoped) —
  **explicitly unpriced**.
- **(d) comparison** at 128/121/120: route (i) fails every target (F1, A6, C-2, A11); route (ii)
  passes no target as a claim; its best written variant only shows how far the *arithmetic* could go.
- **(e) sensitivity**: route (i)'s dominant term is the A6 total; route (ii)'s is `(3/q)^k` below `k=8`,
  then the unwritten membership/M-SIS/coin terms.

## 5. Go/no-go decision matrix

Each criterion is a gate. "**Stop**" ends the route-(ii) claim track with a recorded no-claim outcome;
it does not forbid keeping route (i) as the unclaimed prototype per D17.

| # | Criterion (explicit) | Pass condition | If failed |
|---|---|---|---|
| G1 | **Papers and statement pinned** | [15] obtained and read; [25] and Figure 12 pinned; one statement spec (rows, commitment positions, challenge labels, absorb indices) | **Stop** |
| G2 | **Extraction amplification** | Written extraction/soundness for the *composed* statement (membership + tag + amount) with term **≤2^-128**. A slot's marginal is only `q^-1 ≈ 2^-32` (the "q^-32" figure), so amplification must turn it into a full-statement term: with the product proof's `3^k` charged that means **`k = 8` at `q≈2^32` or `k = 4` at `q ≥ 2^33.6`** | **Stop** the claim track; do not build |
| G3 | **α/ULP accounting** | Written per-constraint/instance accounting for the route-(ii) set. At `q≈2^32, k=4`: **≤1 amortised instance for a ≥121-bit claim** (≤3 at 120; **none at 128**), else boost to `k=8`; and it must reach the route-(i)-equivalent 2^-120 line | **Stop** (a route-(i) bit-plane set allows no root term at 128) |
| G4 | **Commitment binding priced** | C-2 on the exact new instances (κ, λ, target, matrix) gives a cost **at or above the chosen claim level** | **Stop** or lower the claim; no old figure may be quoted (D14) |
| G5 | **Ring membership** | Written one-of-N membership in the fully split ring, **or** a written boosted extraction for a ported SMILE; the two-ring hybrid is not a pass | **Stop**: F1 is displaced (`128·p` ≈ 2^-24.4 unboosted), not escaped |
| G6 | **Coin binding** | Written value-attachment construction and reduction under one-of-ring (replacing CB-1), Figure-12 layer transcribed and checked | No value-binding claim (range/balance only is not the claim) |
| G7 | **Structural** | C-17-style analysis of the fully split ring shows no exploitable automorphism/subfield structure | **Stop** (cheapest kill) |
| G8 | **Cost/budget** | Sizes at the chosen `k` and `q` fit a **written** supersession of D7/D11 (wire row, caps, throughput) | **Stop** or lower the claim |
| G9 | **Review** | Independent cryptographer signs the revised claim level and the extraction | No claim |

## 6. Minimum theorem/experiment set before anyone writes code

1. **Statement and papers** (G1) — no code.
2. **Parameter search + C-2 + C-17-style structural analysis** (G4, G7); the estimator artifact must be
   committed, not quoted.
3. **A written composed-extraction note** (G2, G5): ULP extraction + boost + the membership/tag
   composition + the coin layer, with the floor arithmetic of §2.
4. **A written per-constraint accounting** (G3) — the A6 replacement with instance thresholds.
5. **A scaled-down, executable extraction experiment** — the decisive missing artefact, analogous to
   the scaled CB-1 experiment: a fully-split toy ring (`d = 8/16`, small `q ≡ 1 mod 2d`), toy
   prover/verifier, and an **executable extractor** that fails at `k = 1` and returns a witness at the
   predicted `k`, including a cheating prover whose challenge difference vanishes in a slot. Cheapest
   evidence that the amplification does what the bound says; a model, not a proof.
6. **Owner claim-level and budget decision**, then independent review (G9) — still before code.

## 7. Recommendation

**Do not re-route the programme; record the no-claim outcome for both routes at today's evidence, and
authorise only a no-code feasibility gate for route (ii).** Concretely:

- **Route (i)** stays what D17 made it: an explicitly unclaimed prototype. Honest maximum **119.5 bits**;
  A11 is structural; no 128- or 120-bit claim survives.
- **Route (ii)** is **not** better than route (i) at its published parameters (2^-113.7) and reaches
  **121.7 bits** only at the cheapest extra cost (`q≈2^32`, `k=4`, one instance). 128 bits then needs
  `k=8` (≈1.8× sizes), a membership-extraction theorem nobody has written, C-2 pricing, and a
  coin-binding construction. "Proceed" is justified only for G1–G5 as a bounded no-code package; the
  implementation budget (16–30 months) should not be authorised on this evidence.
- **Cost more?** Only in that package: [15], the parameter/C-2/C-17 gate, the composed-extraction note,
  and the scaled toy. If any of G2–G7 fails, stop and keep the no-claim record — a successful outcome.

## 8. What this document does not establish

It does not establish: a parameter set; the fully split ring's structural security; ULP or product-proof
soundness; any extraction (boosted or not); commitment binding at the new instances; the coin-binding
half; the α/ULP accounting; ZK; or any size/performance measurement. It does not re-measure route (i).
**Every unknown is named in the script's ASSUMPTIONS block; the 128/121/120 comparison is arithmetic
over tree-measured route-(i) terms and quoted paper bounds for a construction that does not exist — no
security level and no claim follows at any target.**
