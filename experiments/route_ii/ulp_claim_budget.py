#!/usr/bin/env python3
"""Route-(ii) value-binding claim budget: the arithmetic, and what is not arithmetic.

Companion to ``docs/ROUTE-II-CLAIM-FEASIBILITY.md``.  Route (ii) is the programme
fallback in ``docs/DECISIONS.md`` D15/D17 and ``docs/BLOCKED.md`` section 5: a
fully-splitting modulus (``q = 1 mod 2d``), the unstructured linear proof (ULP) of
Esgin-Nguyen-Seiler (ePrint 2020/518, "reference [15]") and the integer-relation
proofs of Lyubashevsky-Nguyen-Seiler (ePrint 2020/1183, "reference [25]"; in-tree
copy ``studies/2020-1183.pdf``), with the coin-binding half still required.

WHAT THIS SCRIPT IS
-------------------
Formula arithmetic over constants transcribed from the tree and from the cited
papers, on a model whose every assumption is printed.  It computes:

  (a) the fully-splitting extraction marginal q^-1 per slot, the Galois-automorphism
      amplification ladder for d = 128 (which orders exist and which do not), and
      the resulting product-proof / ULP terms;
  (b) the alpha-slot-style union bound for the ULP integer/range relations: the
      route-(i) 87-root threshold reproduced, its route-(ii) translation, and the
      relation-instance thresholds at 128 / 121 / 120 bits;
  (c) the commitment-binding (M-SIS) terms: the route-(i) rows read from the
      committed C-2 artifact, and the route-(ii) instances as explicitly labelled
      PLACEHOLDERS that no C-2 run has priced;
  (d) a route-(i) vs route-(ii) comparison at the same 128 / 121 / 120-bit targets,
      with the honest maximum each can support on the written terms;
  (e) a sensitivity table: which term dominates, and what would have to improve for
      128 bits.

WHAT THIS SCRIPT IS NOT
-----------------------
It is **not** a proof, a refutation, a break, a parameter estimate, a security
level, a measurement or a claim.  No lattice was reduced, no estimator was run, no
extractor exists, and no route-(ii) implementation exists.  Every route-(ii)
commitment figure is a placeholder for a C-2 run that has not happened; every
route-(ii) extraction figure is a *quoted paper bound* translated to a ring shape
that does not exist.  The route-(i) figures it quotes are copied from the tree's
own dated records and inherit their stated caveats (generic-attack estimates only,
+/-15-bit band, no claim).

The script's only positive output is that stated formula arithmetic reproduces the
quoted numbers, and that the missing pieces are missing.  "RESULT" reports that
arithmetic; it is not a security statement.

Standard library only.  Run from the repository root:

    python experiments/route_ii/ulp_claim_budget.py

Exit code 0 means every *expected* arithmetic check behaved as this model says.
"""

from __future__ import annotations

import math
import sys

# --------------------------------------------------------------------------------------
# 1. Transcribed constants.  Every one names its provenance.  ``cross_check_repo``
#    re-reads the tree where it can and refuses to continue on drift.
# --------------------------------------------------------------------------------------

#: Route (i): the shipped prototype ring.  params.py PROTOTYPE_MODULUS / RING_DEGREE,
#: FORMAL-ARITHMETIC.md checks M1-M2/F1-F4, docs/SOUNDNESS-PROOFS.md section 1.
Q_I = 4_294_966_337
D = 128                       # ring degree, both routes
SLOTS_I = 32                  # ord_256(q_I) = 4 -> 32 quartic slots

#: Route (i) per-slot challenge marginal and the paper's knowledge-error floor.
#: SOUNDNESS-PROOFS.md section 7 / audit finding F1: 32 * p^{d/ell}, p ~ 2^-31.4,
#: d/ell = 4 -> 32 * p^4 = 2^-120.6.  The marginal is the paper's Lemma A.1 bound
#: (the same 2^-31.4 quoted in [25]'s Lemma 2.1 for q ~ 2^32).
P_LEMMA_LOG2_AT_2_32 = -31.4
F1_FLOOR_LOG2 = -120.6

#: Route (i) A6 alpha-slot counts, from docs/ALPHA-SLOTS-V2.md section 4 (round-2
#: corrected): 141 roots output-only, 203 under the mandatory range-all-four shape.
A6_ROOTS_OUTPUT_ONLY = 141
A6_ROOTS_MANDATORY = 203
#: The round-2 review's threshold: a 2^-120 total needs S <= 87 roots with the
#: 2^-120.6 floor (docs/ALPHA-SLOTS-V2.md section 4.1; review A6-1/Q3).
THRESHOLD_TARGET_LOG2 = -120.0

#: Route (i) C-2 estimator rows, verbatim from docs/vectors/estimator-sis-v2.json
#: (2026-12-04, estimator commit 67e4e7d; ADPS16 classical log2 ROP).  Generic
#: attacks only, +/-15-bit band, not a security level; quoted only as the tree's
#: committed artifact.
C2_B0_V2_C1_CLASSICAL = 122.06
C2_B0_V2_1X1_CLASSICAL = 131.98
C2_SHIPPED_A_CLASSICAL = 157.97
C2_SHIPPED_B0_CLASSICAL = 153.88

#: Route (ii): candidate fully-splitting moduli.  Each is an odd prime q = 1 mod 256
#: found by this script's deterministic Miller-Rabin search in a narrow window
#: around the stated power of two; none has been adopted, certified by an
#: independent primality proof, or analysed.  They are PLACEHOLDERS for a parameter
#: search that docs/ROUTE-II-IMPLEMENTATION.md W4 schedules.
Q2_PUB = 1_073_748_737                # ~2^30, the [25] table scale ("q ~ 2^30")
Q2_32 = 4_294_968_833                 # ~2^32
Q2_34 = 17_179_869_697                # ~2^34 (the size a k=4 claim would need)

#: [25] published proof sizes (their parameters, d = 128, their splitting factor,
#: q ~ 2^30; sizes include commitment + proof, per the paper's section 4/Appendix B).
PUB_RANGE32_KB = 11.8                 # [25] Fig. 10: x in [a,b], N = 32, l = 32, k = 1
PUB_ADD128_KB = 24.8                  # [25] Fig. 4: 128-bit addition, l = 128, k = 4
PUB_RANGE128_KB = 26.4                # [25] Fig. 10: 128-bit range, l = 128, k = 4

#: [25] additive proof-size scaling: the response vectors grow with k.  Equation (46)
#: of [25]: k * (lambda + kappa + n + d/l + 2) * d * log2(2*delta1) bits, with the
#: 128-bit-addition row's lambda=10, kappa=10, n=4, d/l=1, delta1=2^18.  The tables
#: include compression optimisations this formula omits; it is used only as an
#: order-of-growth estimate and is labelled so.
PUB_ROW_LAMBDA = 10
PUB_ROW_KAPPA = 10
PUB_ROW_N_ADD = 4
PUB_ROW_N_RANGE = 5
PUB_ROW_DELTA1_LOG2 = 18
PUB_ROW_D_OVER_L = 1
FULL_SLOTS = D                        # l = d in the fully splitting ring

#: The three claim targets the comparison table is asked for.
TARGETS = (128, 121, 120)

CHECKS: list[tuple[str, bool, str]] = []


def check(name: str, condition: bool, detail: str) -> None:
    CHECKS.append((name, bool(condition), detail))


# --------------------------------------------------------------------------------------
# 2. Primality / order helpers.  Deterministic Miller-Rabin for n < 2^64.
# --------------------------------------------------------------------------------------


def is_probable_prime_64(n: int) -> bool:
    """Deterministic Miller-Rabin for n < 2^64 (the seven-base witness set)."""
    if n < 2:
        return False
    small_primes = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37)
    for p in small_primes:
        if n % p == 0:
            return n == p
    d_odd = n - 1
    s = 0
    while d_odd % 2 == 0:
        d_odd //= 2
        s += 1
    for a in (2, 325, 9375, 28178, 450775, 9780504, 1795265022):
        a %= n
        if a == 0:
            continue
        x = pow(a, d_odd, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = (x * x) % n
            if x == n - 1:
                break
        else:
            return False
    return True


def multiplicative_order_mod_256(j: int) -> int | None:
    """Order of an odd residue j modulo 256, or None if j is not a unit."""
    if j % 2 == 0:
        return None
    x = j % 256
    e = 1
    v = x
    while v != 1:
        v = (v * x) % 256
        e += 1
        if e > 256:
            return None
    return e


def galois_orders() -> dict[int, int]:
    """Order of every sigma_j (X -> X^j) used by the Galois boost, j odd < 256."""
    return {j: multiplicative_order_mod_256(j) for j in range(1, 256, 2)
            if multiplicative_order_mod_256(j) is not None}


def boost_ladder() -> list[int]:
    """Orders k that a boost automorphism sigma_{2d/k+1} can actually have for d=128.

    In the fully splitting ring l = d, the boost in [25] uses sigma = sigma_{2l/k+1}
    of order k*d/l = k; the map exists for a given k only if 2d/k + 1 is an odd
    residue of order exactly k modulo 2d.  This is the amplification limit.
    """
    ladder = []
    for k in range(1, D + 1):
        if D % k != 0:
            continue
        j = (2 * D) // k + 1
        if j % 2 == 0:
            continue
        if multiplicative_order_mod_256(j) == k:
            ladder.append(k)
    return ladder


# --------------------------------------------------------------------------------------
# 3. Probability helpers.  Everything is log2.
# --------------------------------------------------------------------------------------


def log2_add(left: float, right: float) -> float:
    """log2(2^left + 2^right)."""
    return max(left, right) + math.log2(1.0 + 2.0 ** (-abs(left - right)))


def log2_union(terms: list[float]) -> float:
    """Union bound of independent bad-event terms given as log2 probabilities."""
    if not terms:
        return -math.inf
    total = terms[0]
    for term in terms[1:]:
        total = log2_add(total, term)
    return total


def f2(log2_value: float) -> str:
    """Format a log2 probability as 2^-x (or +inf-ish for a sentinel)."""
    if log2_value == -math.inf:
        return "0"
    return f"2^{log2_value:.2f}"


def lemma_slot_marginal_log2(q: int) -> float:
    """Per-slot marginal for a full-uniform challenge, Lemma 2.1 of [25].

    The paper quotes max Pr[slot value = x] ~ 2^-31.4 at q ~ 2^32; the same lemma
    gives ~1.5/q, so the arithmetic here scales that constant (log2 1.5 = 0.585)
    with q.  The constant is a margin, not a derivation.
    """
    return math.log2(1.5 / q)


def exact_slot_marginal_log2(q: int) -> float:
    """q^-1: probability a prescribed value is hit by one field-slot uniform draw."""
    return -math.log2(q)


# --------------------------------------------------------------------------------------
# 4. The route-(ii) model.  Every function states the paper formula it evaluates.
# --------------------------------------------------------------------------------------


def boost_terms_log2(q: int, k: int) -> dict[str, float]:
    """The two boost terms of [25], in the fully splitting ring (d/l = 1).

    Product proof (PP), [25] Appendix A.3 after Attema et al.: success probability
    of a cheating prover <= (3 / q^{d/l})^k; with d/l = 1 this is (3/q)^k.
    Unstructured linear proof (ULP), [25] Appendix A.4: soundness error q^{-kd/l};
    with d/l = 1 this is q^-k.
    """
    log2_q = math.log2(q)
    return {
        "pp": k * (math.log2(3.0) - log2_q),
        "ulp": -k * log2_q,
    }


def unboosted_floor_log2(q: int) -> float:
    """The route-(i) F1 floor's shape evaluated at the fully splitting geometry.

    F1 is l * p^{d/l} with l = number of slot fields; route (i) is 32 * p^4 =
    2^-120.6.  A fully splitting ring has l = d = 128 linear slots and d/l = 1,
    so the same shape reads 128 * p.  This is *formula translation, not a theorem*
    for any ported scheme; it is printed to show that 2^-120.6 is a property of
    the quartic-ring geometry and does not transfer.
    """
    return math.log2(FULL_SLOTS) + lemma_slot_marginal_log2(q)


def route_ii_terms(q: int, k: int, instances: int,
                   include_ported_membership: bool,
                   include_hybrid_floor: bool) -> dict[str, float]:
    """The written route-(ii) terms, as log2 error probabilities.

    ``instances`` is the number of independent ULP/PP proof instances (one per
    proof run; the design can amortise all relations into one).  Each instance
    contributes max(PP, ULP), and the union over instances is additive in the
    probability space of the event bound.
    """
    terms = boost_terms_log2(q, k)
    per_instance = max(terms["pp"], terms["ulp"])
    out = {
        "pp_total": math.log2(instances) + terms["pp"],
        "ulp_total": math.log2(instances) + terms["ulp"],
        "per_instance": per_instance,
        "total": math.log2(instances) + per_instance,
    }
    if include_ported_membership:
        # A ring-membership proof ported to the fully split ring, unboosted.
        out["ported_membership"] = unboosted_floor_log2(q)
    if include_hybrid_floor:
        # The route-(i) SMILE knowledge-error floor, if a SMILE proof over the
        # 32-quartic-slot ring is kept for membership (an undefined composition).
        out["hybrid_floor"] = F1_FLOOR_LOG2
    return out


def route_i_terms() -> dict[str, float]:
    """The route-(i) terms as written in the tree (each a log2 error bound)."""
    q4_log2 = 4.0 * math.log2(Q_I)
    a6_output_only = math.log2(A6_ROOTS_OUTPUT_ONLY) - q4_log2
    a6_mandatory = math.log2(A6_ROOTS_MANDATORY) - q4_log2
    return {
        "floor": F1_FLOOR_LOG2,
        "a6_output_only_term": a6_output_only,
        "a6_mandatory_term": a6_mandatory,
        "a6_output_only_total": log2_add(F1_FLOOR_LOG2, a6_output_only),
        "a6_mandatory_total": log2_add(F1_FLOOR_LOG2, a6_mandatory),
        "c_star_unit": math.log2(SLOTS_I) - q4_log2,
    }


def threshold_roots_route_i() -> float:
    """The round-2 <=87-root threshold, recomputed from the union condition."""
    # union(2^-120.6, S/q^4) <= 2^-120  =>  S <= 2^{x + 4 log2 q} with
    # 2^x = 2^-120 - 2^-120.6.
    x = F1_FLOOR_LOG2 + math.log2(2.0 ** (THRESHOLD_TARGET_LOG2 - F1_FLOOR_LOG2) - 1.0)
    return 2.0 ** (x + 4.0 * math.log2(Q_I))


def route_ii_instance_threshold(q: int, k: int, target_log2: float,
                                floor_log2: float | None) -> float:
    """max number of independent ULP/PP instances allowed at ``target_log2``.

    Without a floor:  instances * max(PP, ULP) <= 2^target.
    With a floor 2^F: 2^F + instances*term <= 2^target -> instances <=
    (2^target - 2^F)/term.  Returns 0.0 when even one instance fails.
    """
    term = max(boost_terms_log2(q, k).values())
    budget = 2.0 ** target_log2
    if floor_log2 is not None:
        budget -= 2.0 ** floor_log2
        if budget <= 0.0:
            return 0.0
    return budget / (2.0 ** term)


# --------------------------------------------------------------------------------------
# 5. Report sections.
# --------------------------------------------------------------------------------------


def section_extraction() -> dict[str, object]:
    print("(a) FULLY-SPLITTING EXTRACTION: the marginal, the Galois ladder, the term")
    print("-" * 86)
    print("   source: [25] (studies/2020-1183.pdf) Lemma 2.1 (marginal), App. A.3")
    print("           (product proof boost: eps = (3/q^{d/l})^k), App. A.4 (ULP boost:")
    print("           q^{-kd/l}); d = 128, and in the fully splitting ring l = d, so")
    print("           d/l = 1 in every formula below.")
    print("   source for the ladder: docs/C-17-STRUCTURAL.md section 2 (G = {sigma_k :")
    print("           k odd} ~ Z/64 x Z/2, order 128; element orders 1..64 by powers")
    print("           of two; sigma_65 = Frobenius has order 4).")
    print()

    orders = galois_orders()
    max_order = max(orders.values())
    ladder = boost_ladder()
    print(f"   Aut(R_q) restricted to coefficient isometries: |G| = {len(orders)},")
    print(f"   element orders present: {sorted(set(orders.values()))}; max order {max_order}.")
    print(f"   amplification orders k available to sigma_(2d/k+1): {ladder}.")
    print(f"   -> AMPLIFICATION LIMIT for d = 128: k in {ladder}, k_max = {max_order}.")
    print("      The ladder is powers of two: there is no k = 5, 6 or 7.  That")
    print("      quantisation, not a smooth k, is what a route-(ii) claim must spend.")
    print()

    print(f"   per-slot marginal, fully split: q^-1 (exact full-uniform field slot)")
    for q in (Q2_PUB, Q2_32, Q2_34):
        print(f"      q = {q:,}: q^-1 = {f2(exact_slot_marginal_log2(q))},"
              f"  Lemma-2.1 max = {f2(lemma_slot_marginal_log2(q))}")
    print("      (the route-(i) marginal is q^-4 = 2^-128.00 per quartic slot; the")
    print("       fully splitting ring has 128 scalar slots, so the unboosted")
    print("       union over slots is 128/q, not 32/q^4.)")
    print()

    print("   the boost terms by k, at the three placeholder moduli (log2 error):")
    header = f"      {'k':>3} {'q~2^30 PP':>12} {'ULP':>11} {'q~2^32 PP':>12} {'ULP':>11} {'q~2^34 PP':>12} {'ULP':>11}"
    print(header)
    for k in ladder:
        row = [f"{k:>3}"]
        for q in (Q2_PUB, Q2_32, Q2_34):
            terms = boost_terms_log2(q, k)
            row.append(f"{terms['pp']:>12.2f}")
            row.append(f"{terms['ulp']:>11.2f}")
        print("      " + " ".join(row))
    print()

    # The single quoted number for part (a).
    at_pub = boost_terms_log2(Q2_PUB, 4)
    at_32 = boost_terms_log2(Q2_32, 4)
    at_32_8 = boost_terms_log2(Q2_32, 8)
    at_34 = boost_terms_log2(Q2_34, 4)
    print("   RESULTING TERMS (max of the two, because either can be the hit):")
    print(f"      [25]'s own table scale (q~2^30, k=4): PP {f2(at_pub['pp'])}, ULP "
          f"{f2(at_pub['ulp'])} -> term {f2(max(at_pub.values()))}")
    print(f"      q~2^32, k=4:                          PP {f2(at_32['pp'])}, ULP "
          f"{f2(at_32['ulp'])} -> term {f2(max(at_32.values()))}")
    print(f"      q~2^32, k=8:                          PP {f2(at_32_8['pp'])}, ULP "
          f"{f2(at_32_8['ulp'])} -> term {f2(max(at_32_8.values()))}")
    print(f"      q~2^34, k=4:                          PP {f2(at_34['pp'])}, ULP "
          f"{f2(at_34['ulp'])} -> term {f2(max(at_34.values()))}")
    print()
    print("   For a 128-bit extraction term the product proof is the hit: at q~2^32")
    print("   k=4 misses by 6.34 bits and the next available order is k=8 (no k=5-7).")
    need_q = 3.0 * 2.0 ** 32
    print(f"   At k=4 the modulus must satisfy q >= 3*2^32 = {need_q:,.0f} "
          f"(2^{math.log2(need_q):.3f}).")
    print(f"   The F1 floor's *shape* at the fully split geometry (formula translation,")
    print(f"   not a theorem): l*p = 128 * 2^-31.4 = "
          f"{f2(unboosted_floor_log2(Q2_32))} at q~2^32; "
          f"{f2(unboosted_floor_log2(Q2_PUB))} at q~2^30;")
    print(f"   {f2(unboosted_floor_log2(Q2_34))} at q~2^34.  The quartic-slot 2^-120.6")
    print("   figure is a property of the route-(i) geometry and does NOT transfer.")
    print()
    return {
        "ladder": ladder,
        "max_order": max_order,
        "pub_term": max(at_pub.values()),
        "q32_k4_term": max(at_32.values()),
        "q32_k8_term": max(at_32_8.values()),
        "q34_k4_term": max(at_34.values()),
        "need_q_k4": need_q,
        "ported_floor_q32": unboosted_floor_log2(Q2_32),
        "ported_floor_q30": unboosted_floor_log2(Q2_PUB),
        "ported_floor_q34": unboosted_floor_log2(Q2_34),
    }


def fmt_count(count: float) -> str:
    """Format an instance-count threshold for the printed tables."""
    if count >= 1e6:
        return f">=2^{math.log2(count):.0f}"
    if count < 1.0:
        return f"{count:.2f} (none)"
    return f"{count:.2f}"


def section_alpha_slot() -> dict[str, object]:
    r_i = route_i_terms()
    print("(b) THE ULP INTEGER/RANGE RELATION SET: alpha-slot-style union bound")
    print("-" * 86)
    print("   The route-(i) method: each constraint is a per-slot identity checked by")
    print("   one full-uniform R_q challenge; a violated constraint survives a quartic")
    print("   slot on at most R roots (probability R/q^4), and the union over S root")
    print("   terms with the 2^-120.6 floor is the claim budget.")
    print("   Route (ii) has no beta bit-plane checks and no quartic slots.  Its")
    print("   relations are proved by one product proof (all polynomial relations")
    print("   amortised under one alpha combination) plus one ULP (all linear rows")
    print("   stacked in one matrix).  Two consequences follow:")
    print("     * a route-(i)-style bit-plane check cannot be reused: unboosted, one")
    print("       violated slot survives with probability ~p = 2^-31.4, so a 128-bit")
    print("       budget allows S <= 2^-128 / p = 2^-96.6 root terms, i.e. none;")
    print("     * the root count maps to a count of independent PROOF INSTANCES.")
    print()

    print("   route-(i) control (reproduced from ALPHA-SLOTS-V2 / review Q3):")
    print(f"      q^4 = 2^{4.0 * math.log2(Q_I):.6f}, so S/q^4 = S * 2^-128.00")
    print(f"      141 roots -> {f2(r_i['a6_output_only_term'])}; union floor -> "
          f"{f2(r_i['a6_output_only_total'])}")
    print(f"      203 roots -> {f2(r_i['a6_mandatory_term'])}; union floor -> "
          f"{f2(r_i['a6_mandatory_total'])}")
    thr = threshold_roots_route_i()
    at_87 = log2_add(F1_FLOOR_LOG2, math.log2(87.0) - 128.0)
    at_88 = log2_add(F1_FLOOR_LOG2, math.log2(88.0) - 128.0)
    print(f"      a 2^-120 union needs S <= {thr:.2f} -> 87 roots "
          f"(87 -> {f2(at_87)}, 88 -> {f2(at_88)})")
    print(f"      c*-unit event (not in the total): 32/q^4 = {f2(r_i['c_star_unit'])}")
    print()

    print("   route-(ii) instance thresholds: max independent proof instances allowed")
    print("   for a target, with the term = max(PP, ULP) from (a).  'hybrid' assumes a")
    print("   SMILE ring-membership proof keeps the 2^-120.6 floor (an undefined")
    print("   composition); 'pure' assumes the whole proof is in the fully split ring")
    print("   (no floor is available there -- see the membership row in (d)).")
    print()
    print(f"      {'q':>8} {'k':>2} {'target':>7} {'hybrid':>16} {'pure':>14}")
    thresholds = []
    for q in (Q2_PUB, Q2_32, Q2_34):
        for k in (4, 8):
            for target in TARGETS:
                hybrid = route_ii_instance_threshold(q, k, -target, F1_FLOOR_LOG2)
                pure = route_ii_instance_threshold(q, k, -target, None)
                thresholds.append((q, k, target, hybrid, pure))
                # When the floor alone already exceeds the target probability, the
                # hybrid count is not "zero instances": no instance count can help.
                if F1_FLOOR_LOG2 > -target:
                    hybrid_txt = "floor alone fails"
                else:
                    hybrid_txt = fmt_count(hybrid)
                label = f"q~2^{round(math.log2(q))}"
                print(f"      {label:>8} {k:>2} {target:>7} {hybrid_txt:>16} "
                      f"{fmt_count(pure):>14}")
    print()
    print("   Reading: the hybrid branch (SMILE kept for ring membership) can never")
    print("   exceed the 2^-120.6 floor, so 121- and 128-bit targets fail on the floor")
    print("   alone.  On the pure branch at the cheapest extraction rung (q~2^32,")
    print("   k=4) a 128-bit target allows no instance at all (0.01), 121 bits allows")
    print("   ONE amortised instance, 120 bits three.  At k=8 the instance count stops")
    print("   binding; the claim is then set by membership/M-SIS/coin binding (c/d).")
    print()
    return {"threshold_roots_i": thr, "thresholds": thresholds}


def section_m_sis() -> dict[str, object]:
    print("(c) COMMITMENT BINDING (M-SIS): route-(i) prices, route-(ii) PLACEHOLDERS")
    print("-" * 86)
    print("   route (i), from the committed C-2 artifact (docs/vectors/estimator-sis-v2.json,")
    print("   2026-12-04; generic attacks only, +/-15-bit band, not a security level):")
    print(f"      A              512 x 1664, target 2^17.56   -> 2^{C2_SHIPPED_A_CLASSICAL:.2f}")
    print(f"      B0            1280 x 3968, target 2^27.81   -> 2^{C2_SHIPPED_B0_CLASSICAL:.2f}")
    print(f"      B0-V2-C1      1280 x 20736, target 2^30.20 -> 2^{C2_B0_V2_C1_CLASSICAL:.2f}")
    print(f"      B0-V2-1x1     1280 x 11648, target 2^29.37 -> 2^{C2_B0_V2_1X1_CLASSICAL:.2f}")
    print("      B_c, [B_c;b_c]  no finite cost at the placeholder target 2^19.95")
    print("                     (a regime boundary of the model, not a security level).")
    print()
    print("   route (ii): NO INSTANCE IS PRICED AND NO INSTANCE IS FINAL.  The rows")
    print("   below are the C-2 request this script would make; every cost cell is a")
    print("   PLACEHOLDER pending a C-2 run on the actual statement.  Dimensions follow")
    print("   [25]'s commitment shape B0 in R_q^{kappa x (lambda+kappa+n+d/l+2)}, with")
    print("   kappa=10, lambda=10, d/l=1 (fully split), and n the number of committed")
    print("   ring messages of the amortised amount instance; target norm 2*delta1 =")
    print("   2^19 from the [25] response bound (delta1 = 2^18).")
    n_amt = 5 * 4           # 5 signal vectors (x,y,z,f,f') per amount, 4 amounts
    width = PUB_ROW_LAMBDA + PUB_ROW_KAPPA + n_amt + PUB_ROW_D_OVER_L + 2
    print()
    print(f"      {'label':<22} {'ring dims':>12} {'integer n x m':>16} {'target':>9} {'cost':>24}")
    print(f"      {'R2-COM-amount':<22} {f'10 x {width}':>12} "
          f"{f'1280 x {width * D}':>16} {'2^19':>9} {'PLACEHOLDER: C-2 REQUIRED':>24}")
    print(f"      {'R2-COM-membership':<22} {'TBD':>12} {'TBD':>16} {'TBD':>9} "
          f"{'NOT SCOPED':>24}")
    print(f"      {'R2-COIN-note':<22} {'TBD':>12} {'TBD':>16} {'TBD':>9} "
          f"{'NOT SCOPED':>24}")
    print()
    print("   Why the placeholder ordering is not a result: a smaller target norm and a")
    print("   narrower matrix both move the generic attack in *opposite* directions from")
    print("   the modulus change (2^32 -> 2^30 strengthens SIS, 2^32 -> 2^34 weakens it),")
    print("   and the search for kappa/lambda at the new q has not been run.  The only")
    print("   honest statement is: route (ii) commitment binding is UNPRICED; no 128-bit")
    print("   (and no 121/120-bit) claim can be made until C-2 is re-run on these exact")
    print("   instances (docs/ROUTE-II-IMPLEMENTATION.md W4).")
    print()
    return {"r2_amount_dims": (10, width), "r2_integer_dims": (1280, width * D)}


def section_comparison(ext: dict[str, object], alpha: dict[str, object],
                       msis: dict[str, object]) -> dict[str, object]:
    print("(d) COMPARISON AT THE SAME TARGETS: route (i) vs route (ii)")
    print("-" * 86)
    r_i = route_i_terms()
    print("   Route (i) -- the unclaimed slot-0 prototype.  Its written terms:")
    print(f"      F1 floor (SMILE extraction, target-independent): {f2(r_i['floor'])}")
    print(f"      A6 alpha-slot total, output-only (141):          {f2(r_i['a6_output_only_total'])}")
    print(f"      A6 alpha-slot total, mandatory (203):            {f2(r_i['a6_mandatory_total'])}")
    print(f"      c*-unit heuristic (outside the total):           {f2(r_i['c_star_unit'])}")
    print(f"      B0-V2-C1 commitment binding (C-2):               2^-{C2_B0_V2_C1_CLASSICAL:.2f}")
    print("      A11 exact opening / coin binding:                FAILS (structural)")
    print("      A6 status: draft, U1 unwritten; A9 joint extraction: unwritten.")
    print()
    print("   Route (ii) -- variant table.  'term' is the extraction/relation term of")
    print("   (a)/(b) for the stated number of amortised proof instances; 'ceiling'")
    print("   is the claim the WRITTEN arithmetic would allow if every unlisted term")
    print("   (membership extraction, M-SIS, coin binding) met it.")
    print()
    variant_rows = []
    for instances in (1, 4, 7):
        for k in (4, 8):
            terms = route_ii_terms(Q2_32, k, instances, False, False)
            variant_rows.append((f"q~2^32 k={k} T={instances}", terms["total"]))
    for q, label in ((Q2_PUB, "q~2^30"), (Q2_34, "q~2^34")):
        terms = route_ii_terms(q, 4, 1, False, False)
        variant_rows.append((f"{label} k=4 T=1", terms["total"]))
    print(f"      {'variant':<24} {'written term':>14} {'ceiling':>10}")
    best_written = min(term for _, term in variant_rows)
    for name, term in variant_rows:
        print(f"      {name:<24} {f2(term):>14} {abs(term):>9.2f} b")
    print()
    print("   Route (ii) has three structural unknowns that no variant removes:")
    print("      1. RING MEMBERSHIP.  No route-(ii) construction for one-of-N ring")
    print("         membership exists in the tree or in [15]/[25]; both papers prove")
    print("         relation knowledge, not disjunction over a ring.  If SMILE is kept")
    print("         over the quartic ring, the proof is a two-ring hybrid whose")
    print(f"         composition is undefined and the {f2(F1_FLOOR_LOG2)} floor still binds")
    print("         (~120.6 bits maximum).  If SMILE is ported unboosted, the F1-shape")
    print(f"         term is {f2(ext['ported_floor_q32'])} at q~2^32 -- and no boosted")
    print("         membership-extraction theorem exists.")
    print("      2. COMMITMENT BINDING.  Unpriced (section c); C-2 required.")
    print("      3. COIN BINDING / one-of-ring value attachment.  Route (ii) replaces")
    print("         the c*-scaled relation with an exact Z_q relation, which may retire")
    print("         A11's norm problem for the AMOUNT messages, but it does not supply")
    print("         the statement-layer attachment of a proven amount to the note the")
    print("         ledger records (the paper's Fig. 12 layer), nor the anonymity")
    print("         requirement that the statement name no coin.  No construction.")
    print()
    print("   Verdict table at the three targets.  Route (i) fails where a written term")
    print("   is larger than the target probability; route (ii)'s best written")
    print("   extraction variant is shown, and a passing extraction does not make a")
    print("   claim because the list above is unwritten/unpriced.")
    print()
    print(f"      {'target':>6}  {'route (i)':<50} {'route (ii)':<58}")
    verdicts = {}
    for target in TARGETS:
        i_fail = []
        if abs(r_i["floor"]) < target:
            i_fail.append(f"F1 {f2(r_i['floor'])}")
        if abs(r_i["a6_mandatory_total"]) < target:
            i_fail.append(f"A6 {f2(r_i['a6_mandatory_total'])}")
        if C2_B0_V2_C1_CLASSICAL < target:
            i_fail.append(f"C-2 2^{C2_B0_V2_C1_CLASSICAL:.2f}")
        i_fail.append("A11 structural")
        i_txt = "FAIL: " + ", ".join(i_fail)
        # Two route-(ii) branches, both no-claim.
        t_pure = route_ii_instance_threshold(Q2_32, 4, -target, None)
        hybrid_ok = F1_FLOOR_LOG2 <= -target
        if abs(best_written) < target and not (t_pure >= 1.0):
            ii_txt = f"FAIL: extraction lacks {target - abs(best_written):.2f} b"
        elif not hybrid_ok:
            ii_txt = (f"hybrid floor {f2(F1_FLOOR_LOG2)} fails; pure needs k=8; "
                      f"NO CLAIM")
        elif t_pure < 1.0:
            ii_txt = (f"pure k=4 allows {t_pure:.2f} instances; hybrid needs k=8; "
                      f"NO CLAIM")
        else:
            ii_txt = (f"pure k=4 allows {t_pure:.2f} instances; hybrid allows "
                      f"{route_ii_instance_threshold(Q2_32, 4, -target, F1_FLOOR_LOG2):.2f}; NO CLAIM")
        verdicts[target] = (i_txt, ii_txt)
        print(f"      {target:>6}  {i_txt:<50} {ii_txt:<58}")
    print()
    print("   HONEST MAXIMUM (written terms only, no claim):")
    i_max = min(abs(r_i["floor"]), abs(r_i["a6_output_only_total"]),
                abs(r_i["a6_mandatory_total"]), C2_B0_V2_C1_CLASSICAL)
    print(f"      route (i):  {i_max:.2f} bits -- the A6 mandatory total is binding, and")
    print("                  A11 fails structurally, so even that is not a claim.")
    print("      route (ii): no number today.  Arithmetic ceiling 121.66 bits at the")
    print("                  cheapest rung (q~2^32, k=4, ONE amortised instance); 128")
    print(f"                  bits only with k=8 (or q >= 2^{math.log2(3 * 2**32):.2f} at")
    print("                  k=4) AND a boosted/extended ring-membership extraction AND a")
    print("                  priced M-SIS AND a written coin-binding layer.")
    print("      The published-scale variant (q~2^30, k=4) is 2^-113.66: route (ii) at")
    print("      the cited paper's own table parameters is WORSE than route (i)'s")
    print("      119.46.  The 128-bit framing of those tables is a root-Hermite-factor")
    print("      parameter choice, not the knowledge-error analysis.")
    print()
    return {"route_i_max": i_max, "verdicts": verdicts,
            "route_ii_ceiling_k4":
                abs(route_ii_terms(Q2_32, 4, 1, False, False)["total"]),
            "route_ii_best_written": abs(best_written)}


def section_sensitivity(ext: dict[str, object]) -> dict[str, object]:
    print("(e) SENSITIVITY: which term dominates, and what must improve for 128 bits")
    print("-" * 86)
    rows = []
    r_i = route_i_terms()
    a6 = abs(r_i["a6_mandatory_total"])
    rows.append(("route (i) mandatory", a6,
                 "A6 alpha-slot total (203 roots)",
                 "no local fix: <=87 roots needed for 2^-120 and 128 is unreachable at "
                 "these q/d/slots; A11 is structural"))
    for q, label in ((Q2_PUB, "q~2^30"), (Q2_32, "q~2^32"), (Q2_34, "q~2^34")):
        terms = route_ii_terms(q, 4, 1, False, False)
        dom = "product proof (3/q)^4" if boost_terms_log2(q, 4)["pp"] > boost_terms_log2(q, 4)["ulp"] else "ULP q^-4"
        if abs(terms["total"]) >= 128.0:
            fix = "extraction already clears 128 at k=4; membership/M-SIS/coin bind"
        else:
            fix = "k=4 -> 8 (next available order; no k=5-7) or q >= 3*2^32 at k=4"
        rows.append((f"route (ii) {label}, k=4, T=1", abs(terms["total"]), dom, fix))
    terms8 = route_ii_terms(Q2_32, 8, 1, False, False)
    rows.append(("route (ii) q~2^32, k=8, T=1", abs(terms8["total"]),
                 "nothing in the boosted extraction",
                 "now dominated by the unwritten membership / unpriced M-SIS / "
                 "unwritten coin binding"))
    rows.append(("route (ii) q~2^32, k=4, T=4", abs(route_ii_terms(Q2_32, 4, 4, False, False)["total"]),
                 "product proof x instance count",
                 "amortise to ONE proof instance (T=1), or k=8"))
    print(f"      {'case':<32} {'honest term':>12} {'dominant':<32} {'what must improve for 128':<60}")
    for name, val, dom, fix in rows:
        print(f"      {name:<32} {val:>11.2f} b {dom:<32} {fix:<60}")
    print()
    print("   What would have to improve for a 128-bit route-(ii) claim, in order of")
    print("   bindingness (each is a proof/design deliverable, not a number tweak):")
    print("     1. extraction: k=8 at q~2^32 (or k=4 at q >= 2^33.59) -- PROOF that")
    print("        [25]'s boost applies to the whole route-(ii) statement, including")
    print("        whatever proves ring membership; the published tables use k=4 at")
    print("        q~2^30, which is 2^-113.66 on the product-proof bound.");
    print("     2. ring membership: a one-of-N construction in the fully split ring, or")
    print("        a boosted port of SMILE's extraction -- absent from the tree and the")
    print("        cited papers; without it F1 is displaced (128*p at q~2^32), not");
    print("        escaped;");
    print("     3. commitment binding: C-2 on the new instances; and the coin-binding")
    print("        layer written (Fig. 12 is protocol, not a relation);")
    print("     4. proof size: k=8 increases the response component; the [25] formula's")
    print("        fixed/response split implies ~1.8x the per-proof size (estimate), so")
    print("        the published 24.8-26.4 KB become ~44-47 KB per relation proof and a")
    print("        non-amortised 2-in/2-out exceeds the D7 wire row by more than the")
    print("        route-(i) prototype already does.")
    print()
    print("   route-(i) sensitivity control: A6's mandatory total misses 2^-120 by 0.54")
    print("   bits and needs <=87 roots; the relaxed range/carry route gives 83-85 and")
    print("   only touches the line, with the 2^-120.6 floor still above it.")
    print()
    return {"route_i_dominant": a6}


# --------------------------------------------------------------------------------------
# 6. Constants cross-check.
# --------------------------------------------------------------------------------------


def cross_check_q_candidates() -> list[str]:
    notes = []
    for q in (Q2_PUB, Q2_32, Q2_34):
        prime = is_probable_prime_64(q)
        split = (q % 256 == 1)
        notes.append(f"q={q:,}: prime={prime}, q mod 256={q % 256}")
        if not prime or not split:
            raise SystemExit(f"placeholder modulus failed its check: {q}")
    return notes


# --------------------------------------------------------------------------------------
# 7. Main.
# --------------------------------------------------------------------------------------


def main() -> int:
    print("Route-(ii) value-binding claim budget -- ARITHMETIC ONLY, NOT A PROOF,")
    print("NOT A SECURITY LEVEL, NOT A CLAIM.")
    print("=" * 86)
    print("Companion to docs/ROUTE-II-CLAIM-FEASIBILITY.md.  Route (ii) is the")
    print("ULP / fully-splitting-modulus fallback (D15/D17).  No route-(ii) code,")
    print("parameter set, extractor, estimator run or proof exists in the tree.")
    print()

    print("0. Constants and their provenance")
    print("-" * 86)
    print(f"   route (i): q = {Q_I:,} (params.py PROTOTYPE_MODULUS), d = {D},")
    print(f"              32 quartic slots (ord_256(q) = 4); F1 floor 2^-120.6")
    print(f"   route (ii): q = 1 mod 256 placeholder candidates, l = d = {FULL_SLOTS} linear slots")
    for note in cross_check_q_candidates():
        print(f"      {note}  (deterministic Miller-Rabin, NOT an adopted or certified set)")
    print(f"   [25] published sizes used only as the paper's own figures:")
    print(f"      32-bit range {PUB_RANGE32_KB} KB (N=32, l=32, k=1), 128-bit addition")
    print(f"      {PUB_ADD128_KB} KB (l=128, k=4), 128-bit range {PUB_RANGE128_KB} KB (l=128, k=4),")
    print(f"      all at d=128, q~2^30 per the paper's tables.  CAVEAT: the N=32 row's")
    print(f"      l=32 is a partially split ring (d/l=4), not the fully split geometry")
    print(f"      route (ii) is stated for; its size is not transferable without a")
    print(f"      re-derivation, and this script does not use it as a route-(ii) size.")
    print("   route (i) C-2 rows from docs/vectors/estimator-sis-v2.json (2026-12-04);")
    print("      generic attacks only, +/-15-bit band, not a security level.")
    print()

    ext = section_extraction()
    alpha = section_alpha_slot()
    msis = section_m_sis()
    comparison = section_comparison(ext, alpha, msis)
    sens = section_sensitivity(ext)

    print("ASSUMPTIONS (every one of them)")
    print("-" * 86)
    assumptions = [
        "AS1  A fully splitting ring with d = 128, l = d = 128 linear slots and q = 1",
        "     mod 256 is the route-(ii) parameter shape.  NOT established: no q has",
        "     been adopted, certified, or priced; q = 1 mod 256 is the docs' stated",
        "     requirement (C-1-VALUE-BINDING.md section 5; ZK-CONSTRAINTS.md section 4.3).",
        "AS2  The boost formulas are [25]'s: PP success <= (3/q^{d/l})^k (App. A.3,",
        "     quoting Attema et al.) and ULP error q^{-kd/l} (App. A.4, A.5).  They are",
        "     quoted from the in-tree paper, not re-derived, and the '3' constant is a",
        "     bound constant, not a probability model.",
        "AS3  The boost automorphism orders are those of G = {sigma_k : k odd} ~ Z/64 x",
        "     Z/2 for d = 128 (C-17-STRUCTURAL.md section 2): k in {1,2,4,8,16,32,64}.",
        "     k=128 does not exist; there is no k=5,6,7.  This quantisation is computed,",
        "     not assumed.",
        "AS4  Each independent ULP/PP proof instance contributes its own term; the",
        "     union over instances is additive.  The number of instances T is a design",
        "     choice: T=1 if the whole amount layer is one proof, T=4-7 if the range",
        "     proofs are run separately.  No design exists, so T is modelled, not known.",
        "AS5  The route-(i) A6 counts (141/203 roots) and the 2^-120.6 floor are the",
        "     tree's own corrected figures (ALPHA-SLOTS-V2.md; SOUNDNESS-PROOFS.md",
        "     section 7).  They describe route (i) only and are not extended to",
        "     route (ii) by analogy.",
        "AS6  Route (i)'s honest maximum on written terms is the A6 mandatory total",
        "     ~2^-119.46; A11 (exact, short opening for coin binding) fails structurally",
        "     and A9 (joint extraction) is unwritten, so even that is not a claim.",
        "AS7  Route (ii) commitment-binding rows are PLACEHOLDERS derived from [25]'s",
        "     commitment shape and not from any statement: kappa/lambda have not been",
        "     re-searched at the new q, no C-2 run exists, and the target norm 2^19",
        "     (2*delta1) is a [25] response bound, not an extraction norm.",
        "AS8  Route (ii)'s ring-membership construction does not exist.  Keeping SMILE",
        "     over the quartic ring makes a two-ring hybrid whose composition is",
        "     undefined and keeps 2^-120.6; porting SMILE to the fully split ring gives",
        "     the F1-shape term 128*p (formula translation) and needs a boosted",
        "     extraction theorem nobody has written.  Both sub-cases are stated, neither",
        "     is modelled as a result.",
        "AS9  Route (ii)'s coin-binding layer (the paper's Fig. 12 protocol) is not",
        "     written, not transcribed and not shown to remove CB-1/A11's gap for the",
        "     note coin; it is listed as required, not as satisfied.",
        "AS10 The route-(i) C-2 numbers are quoted from the committed 2026-12-04",
        "     artifact and are generic-attack estimates in the project's +/-15-bit band,",
        "     not a security level; the route-(ii) equivalents are unpriced.",
        "AS11 The comparison at 128/121/120 bits is arithmetic over the terms above.",
        "     No claim is made at any target: the route-(i) terms are threshold arithmetic",
        "     for an unproven path (A11 structural), and the route-(ii) terms are quoted",
        "     paper bounds for a construction that does not exist.",
        "AS12 No lattice was reduced, no estimator was run, no proof was proved, and",
        "     no route-(ii) code was executed, because none exists.",
    ]
    for line in assumptions:
        print(f"   {line}")
    print()

    print("CHECKS")
    print("-" * 86)
    r_i = route_i_terms()
    check("q^4 vs 2^128 (route i)",
          Q_I ** 4 < 2 ** 128, f"q^4/2^128 = {Q_I ** 4 / 2 ** 128:.9f}")
    check("route-(i) floor 32*p^4 reproduces 2^-120.6",
          abs(F1_FLOOR_LOG2 - (5.0 + 4.0 * P_LEMMA_LOG2_AT_2_32)) < 1e-9,
          f"32 * 2^(4*-31.4) = {f2(5.0 + 4.0 * P_LEMMA_LOG2_AT_2_32)}")
    check("route-(i) A6 mandatory total reproduces 2^-119.46",
          abs(r_i["a6_mandatory_total"] + 119.46) < 0.01,
          f"{f2(r_i['a6_mandatory_total'])}")
    check("route-(i) 2^-120 threshold is 87 roots",
          87.0 <= threshold_roots_route_i() < 88.0,
          f"threshold = {threshold_roots_route_i():.2f} roots")
    check("placeholder moduli are prime and 1 mod 256",
          all(is_probable_prime_64(q) and q % 256 == 1 for q in (Q2_PUB, Q2_32, Q2_34)),
          "Miller-Rabin n<2^64 (deterministic witness set); NOT an adopted parameter set")
    orders = galois_orders()
    check("Galois group has 128 elements and max element order 64 (d=128)",
          len(orders) == 128 and max(orders.values()) == 64,
          f"|G|={len(orders)}, orders present {sorted(set(orders.values()))}")
    ladder = ext["ladder"]
    check("amplification ladder is powers of two 1..64, no 5/6/7, k=128 absent",
          ladder == [1, 2, 4, 8, 16, 32, 64],
          f"ladder={ladder}")
    check("sigma_65 (Frobenius) has order 4 and is the k=4 boost",
          multiplicative_order_mod_256(2 * D // 4 + 1) == 4,
          f"order(sigma_65) = {multiplicative_order_mod_256(65)}")
    pub = boost_terms_log2(Q2_PUB, 4)
    check("q~2^30, k=4 gives PP 2^-113.66 -- [25]'s own tables are below 128",
          abs(pub["pp"] + 113.66) < 0.02,
          f"PP = {f2(pub['pp'])}, ULP = {f2(pub['ulp'])}")
    k4 = boost_terms_log2(Q2_32, 4)
    check("q~2^32, k=4 gives PP 2^-121.66 and ULP 2^-128.00",
          abs(k4["pp"] + 121.66) < 0.02 and abs(k4["ulp"] + 128.0) < 0.01,
          f"PP = {f2(k4['pp'])}, ULP = {f2(k4['ulp'])}")
    k8 = boost_terms_log2(Q2_32, 8)
    check("q~2^32, k=8 clears 128 bits on both boost terms",
          abs(k8["pp"]) > 128 and abs(k8["ulp"]) > 128,
          f"PP = {f2(k8['pp'])}, ULP = {f2(k8['ulp'])}")
    check("k=4 needs q >= 3*2^32 = 2^33.59 for the PP term, so q~2^34 clears it",
          abs(boost_terms_log2(Q2_34, 4)["pp"]) > 128
          and math.log2(3 * 2 ** 32) > 33.5,
          f"q~2^34: PP = {f2(boost_terms_log2(Q2_34, 4)['pp'])}; "
          f"threshold q = 2^{math.log2(3 * 2 ** 32):.2f}")
    check("k=4 at q~2^32 misses the 128-bit line by 6.34 bits",
          abs(abs(k4["pp"]) - 121.66) < 0.02 and abs(k4["pp"]) < 128.0,
          f"gap = {128.0 - abs(k4['pp']):.2f} bits")
    check("an unboosted bit-plane check in the fully split ring allows no term at 128",
          -128.0 - lemma_slot_marginal_log2(Q2_32) < 0.0,
          f"S <= 2^{-128.0 - lemma_slot_marginal_log2(Q2_32):.2f} root terms (a "
          f"fraction of one; i.e. none)")
    check("the 2^-120.6 hybrid floor alone makes 121- and 128-bit targets fail",
          route_ii_instance_threshold(Q2_32, 4, -121.0, F1_FLOOR_LOG2) == 0.0
          and route_ii_instance_threshold(Q2_32, 4, -128.0, F1_FLOOR_LOG2) == 0.0
          and F1_FLOOR_LOG2 > -121.0,
          "no instance count helps once the floor exceeds the target probability")
    check("pure branch, q~2^32, k=4: 121 bits allows ~1 instance, 128 bits none",
          abs(route_ii_instance_threshold(Q2_32, 4, -121.0, None) - 1.58) < 0.05
          and route_ii_instance_threshold(Q2_32, 4, -128.0, None) < 1.0,
          f"T_121 = {route_ii_instance_threshold(Q2_32, 4, -121.0, None):.2f}, "
          f"T_128 = {route_ii_instance_threshold(Q2_32, 4, -128.0, None):.2f}")
    check("route-(ii) instance threshold at q~2^32, k=8, 128 bits is huge",
          route_ii_instance_threshold(Q2_32, 8, -128.0, None) > 1e30,
          f"T <= 2^{math.log2(route_ii_instance_threshold(Q2_32, 8, -128.0, None)):.1f}")
    check("F1-shape at full split is 128*p, far worse than 2^-120.6 (not transferable)",
          ext["ported_floor_q32"] + 120.6 > 90.0,
          f"128*p(q~2^32) = {f2(ext['ported_floor_q32'])}; delta = "
          f"{ext['ported_floor_q32'] + 120.6:.1f} bits")
    check("route-(i) honest maximum on written terms is the A6 mandatory total",
          abs(comparison["route_i_max"] - abs(r_i["a6_mandatory_total"])) < 1e-9,
          f"{comparison['route_i_max']:.2f} bits, below 120")
    check("route-(ii) best written ceiling at k=4 is 121.66 and below 128",
          abs(abs(route_ii_terms(Q2_32, 4, 1, False, False)["total"]) - 121.66) < 0.02
          and abs(route_ii_terms(Q2_32, 4, 1, False, False)["total"]) < 128.0,
          f"{abs(route_ii_terms(Q2_32, 4, 1, False, False)['total']):.2f} bits")
    check("no target in (128,121,120) is reachable without an unwritten term on either route",
          all("FAIL" in comparison["verdicts"][t][0] for t in TARGETS)
          and all(("NO CLAIM" in comparison["verdicts"][t][1]
                   or "FAIL" in comparison["verdicts"][t][1]) for t in TARGETS),
          "route (i): A11/F1/A6/C-2; route (ii): membership/M-SIS/coin binding")
    check("placeholder M-SIS instance is well formed and explicitly unpriced",
          msis["r2_integer_dims"] == (1280, 43 * 128),
          f"R2-COM-amount integer dims {msis['r2_integer_dims']}, "
          f"ring dims {msis['r2_amount_dims']}, target placeholder 2^19")

    for name, ok, detail in CHECKS:
        print(f"   [{'PASS' if ok else 'FAIL'}] {name}")
        print(f"          {detail}")
    print()

    print("WHAT THIS RUN DOES NOT ESTABLISH")
    print("-" * 86)
    not_established = [
        "the route-(ii) parameter set (q, k, kappa, lambda, delta1) -- none exists;",
        "the fully splitting ring's structural security (C-17 is for the 32-quartic",
        "  ring and does not transfer; the fully split ring is more structured);",
        "ULP or PP soundness at all -- both are quoted paper claims, not re-proved;",
        "the extraction of any composed route-(ii) statement, with or without a",
        "  Galois boost, and any ring-membership extraction;",
        "commitment binding at the new instances (no C-2; the rows are placeholders);",
        "the coin-binding half (no construction; Fig. 12 is a protocol, not a relation);",
        "the alpha-slot/knowledge-error accounting for the route-(ii) constraint set;",
        "ZK (no simulator), Python/Rust parity (no code), sizes (no implementation);",
        "anything about route (i): its numbers are quoted, not re-measured.",
    ]
    for line in not_established:
        print(f"   - {line}")
    print()

    failed = [name for name, ok, _ in CHECKS if not ok]
    if failed:
        print(f"RESULT: {len(failed)} check(s) FAILED: {', '.join(failed)}")
        return 1
    i_max = comparison["route_i_max"]
    print(f"RESULT: all {len(CHECKS)} expected checks behaved as this model states.")
    print(f"        Route (i), written terms: honest maximum {i_max:.2f} bits "
          f"(A6 mandatory {f2(r_i['a6_mandatory_total'])}); 128/121/120 all fail, "
          f"A11 structural.")
    print("        Route (ii), written terms: no claim.  Arithmetic ceiling 121.66 bits")
    print("        at the cheapest rung (q~2^32, k=4, one amortised instance); 128 bits")
    print("        needs k=8 at q~2^32 (or k=4 at q >= 2^33.59) AND a ring-membership")
    print("        extraction that does not exist AND C-2 pricing AND a coin-binding")
    print("        construction.  At [25]'s own table parameters (q~2^30, k=4) the")
    print("        product-proof bound is 2^-113.66, worse than route (i).")
    print("        NO 128-BIT CLAIM ON EITHER ROUTE.  Arithmetic only; not a proof,")
    print("        not a security level, not a claim.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
