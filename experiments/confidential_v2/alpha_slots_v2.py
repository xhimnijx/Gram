#!/usr/bin/env python3
"""The alpha-slot accounting arithmetic for Confidential V2 (review C1/C2/C3).

Companion to ``docs/ALPHA-SLOTS-V2.md``.  The independent review of 2026-12-04 found that the
alpha-slot argument (assumption A6) was cited as written but existed nowhere in the tree, and
that the design's constraint counts were wrong: the review's own C2 arithmetic is quoted in
``docs/AUDITS/2026-12-04-confidential-v2-design-review.md`` but was not itself in the
repository.  This script reproduces that arithmetic so the numbers in the draft argument can
be checked, and recomputes it for the V2 constraint set after canonicalisation.

What is reproduced, with its provenance:

  * q = 4,294,966,337 and the 32 quartic slots (``radix_core/candidate_b/lattice/params.py``);
  * the per-constraint collision probability for a full-uniform R_q challenge, q^-4, and the
    project's 32/q^4 ~ 2^-123 heuristic for the ``c*``-unit event;
  * the paper's own challenge marginal p ~ 2^-31.4 and p^4 ~ 2^-125.6 (Lemma A.1, quoted at
    ``docs/AUDITS/2026-12-04-independent-cryptographer.md`` lines 56-60);
  * the V2 counts: 60 beta checks (120 in the range-all-four conservative variant), 9 eta
    relation challenges after the canonicalisation relations (7 before), and 4
    transcript-drawn omega weights for the anchor zero-sum relations;
  * the zero-sum relation ``sum_{r=1..18} omega^r m_r = 0``: degree <= 18, omega = 0 is
    always a root, the bound is a conjunction over the 32 slots (18/q^4, not 32*18/q^4), and
    the union over 4 relations is 72/q^4;
  * the union bounds 67/q^4 (the review's 60 beta + 7 eta) and 72/q^4 (zero-sum), the
    corrected 137/q^4 for the canonicalised V2 set, and the resulting totals with the
    2^-120.6 knowledge-error floor under both marginals;
  * a negative control: under the unfavourable (paper) marginal the total crosses above the
    2^-120.6 floor, and even under the optimistic marginal it crosses above a 2^-120 claim;
  * a sensitivity check: the zero-sum accounting needs a full-uniform omega draw.  Under the
    project's ternary challenge draw, omega's slot value is zero with probability 2^-4, which
    makes the relation vacuous in that slot -- a ~120-bit regression.  The script prints it;
    it does not use it in the budget.

WHAT THIS IS NOT
----------------
It is **not** a soundness proof, a derivation of either marginal, a lattice computation or a
security estimate.  It is arithmetic over transcribed constants: the probability model it
evaluates (one bad challenge slot value per constraint) is an assumption of the draft, and
the draft says so repeatedly.  Nothing here may be quoted as a measurement or a proof.

Standard library only.  Run from the repository root:

    python experiments/confidential_v2/alpha_slots_v2.py

Exit code 0 means every *expected* check behaved as the draft says it should.
"""

from __future__ import annotations

import math
import re
import sys
from pathlib import Path

# --------------------------------------------------------------------------------------
# 1. Constants, transcribed from the tree.  ``cross_check_repo`` re-reads params.py when the
#    tree is present and refuses to continue on drift.
# --------------------------------------------------------------------------------------

Q = 4_294_966_337            # params.py PROTOTYPE_MODULUS
RING_DEGREE = 128            # params.py RING_DEGREE
SLOTS = 32                   # params.py SUBRING_DIMENSION; ord_256(q) = 4 -> 32 quartics

#: The 32 quartic slots are fields, so 1/q^4 is the probability that a full-uniform R_q
#: challenge has one prescribed slot value (params.py lines 25-30 motivate the property).
Q4_LOG2 = 4.0 * math.log2(Q)

#: The proof system's own knowledge-error floor: 32 * p^{d/ell} = 32 * p^4 with p ~ 2^-31.4.
#: docs/SOUNDNESS-PROOFS.md section 7 (audit finding F1); docs/CONFIDENTIAL-V2-DESIGN.md
#: section 4 keeps it for V2 because q, d and the 32 slots are unchanged.
FLOOR_LOG2 = -120.6
P_LOG2 = -31.4
P4_LOG2 = 4.0 * P_LOG2

#: Counts of the V2 constraint set.
#:   beta checks: docs/CONFIDENTIAL-V2-DESIGN.md section 4 = 2 outputs x 30 planes = 60;
#:                120 if the conservative range-all-four variant is taken (+30,720 B).
#:   eta challenges: same paragraph = 9 after the canonicalisation relations E8/E9 (7 before:
#:                2 range + 1 balance + 4 anchor zero-sum, coin-binding section 3.4/3.7).
#:   omega draws: docs/CONFIDENTIAL-V2-COIN-BINDING.md section 3.4 eq (11); one per coin
#:                group, i.e. 4 for 2-in/2-out (the review's "+4 omega weight draws").
BETA_CHECKS = 60
BETA_CHECKS_CONSERVATIVE = 120
ETA_PRE_CANONICALISATION = 7
ETA_AFTER_CANONICALISATION = 9
ZERO_SUM_RELATIONS = 4
OMEGA_DRAWS = 4
#: Relation (11) is sum_{r=1..18} omega^r m_r.  As a polynomial in omega it has degree <= 17
#: after factoring out the always-present root omega = 0, so a nonzero residual has at most
#: 1 + 17 = 18 roots in a slot.  The doc's "degree 17" omits the zero root.
ZERO_SUM_ZERO_ROOT = 1
ZERO_SUM_FACTORED_DEGREE = 17
ZERO_SUM_ROOTS = ZERO_SUM_ZERO_ROOT + ZERO_SUM_FACTORED_DEGREE

ETA_ORDINARY = ETA_AFTER_CANONICALISATION - ZERO_SUM_RELATIONS      # 5  (2 range + 1 balance + 2 canonicalisation)
AUDIT_PAIRS = BETA_CHECKS + ETA_PRE_CANONICALISATION                # 67 (the review's count, pre-canonicalisation)
ZERO_SUM_UNION = ZERO_SUM_RELATIONS * ZERO_SUM_ROOTS                # 72 (18 per relation, union over 4)
V2_SUBTOTAL = BETA_CHECKS + ETA_ORDINARY + ZERO_SUM_UNION           # 137 (canonicalised V2 set)
AUDIT_SUBTOTAL = AUDIT_PAIRS + ZERO_SUM_UNION                       # 139 (review's split, double counts 4 eta)
CONSERVATIVE_SUBTOTAL = (BETA_CHECKS_CONSERVATIVE + ETA_ORDINARY
                         + ZERO_SUM_UNION)                          # 197 (range all four amounts)

CHECKS: list[tuple[str, bool, str]] = []


def check(name: str, condition: bool, detail: str) -> None:
    CHECKS.append((name, bool(condition), detail))


def cross_check_repo(root: Path) -> list[str]:
    """Read params.py and refuse to continue if the transcribed constants drifted."""
    params = root / "radix_core" / "candidate_b" / "lattice" / "params.py"
    if not params.exists():
        return ["params.py not found: constant cross-check skipped"]
    text = params.read_text(encoding="utf-8", errors="replace")
    wanted = {
        "PROTOTYPE_MODULUS": Q,
        "RING_DEGREE": RING_DEGREE,
        "SUBRING_DIMENSION": SLOTS,
    }
    notes: list[str] = []
    for name, expected in wanted.items():
        match = re.search(rf"^{name}\s*=\s*(\d+)", text, re.MULTILINE)
        if match is None:
            raise SystemExit(f"constant drift: {name} not found in params.py")
        found = int(match.group(1))
        if found != expected:
            raise SystemExit(f"constant drift: {name} = {found} in params.py, {expected} here")
        notes.append(f"{name} = {found}")
    return notes


# --------------------------------------------------------------------------------------
# 2. The arithmetic.  All probabilities are log2 values.
# --------------------------------------------------------------------------------------


def log2_fraction(numerator: int | float, denominator_log2: float) -> float:
    """log2(numerator) - denominator_log2, for 'numerator' roots against a q^4-sized slot."""
    return math.log2(numerator) - denominator_log2


def per_root_q4(roots: int | float) -> float:
    """The project's optimistic marginal: a random full-uniform R_q slot value, q^-4."""
    return log2_fraction(roots, Q4_LOG2)


def per_root_p4(roots: int | float) -> float:
    """The paper's own marginal: p^4 = 2^-125.6 per collision."""
    return math.log2(roots) + P4_LOG2


def log2_add(left: float, right: float) -> float:
    """log2(2^left + 2^right), i.e. a union/OR of two independent bad-event bounds."""
    return max(left, right) + math.log2(1.0 + 2.0 ** (-abs(left - right)))


def run_accounting() -> dict[str, float]:
    """Every quantity the draft argument quotes, in log2 form."""
    values: dict[str, float] = {}

    # The probability space: one constraint, one full-uniform challenge slot value.
    values["slot_collision"] = per_root_q4(1)
    values["project_32_slots"] = per_root_q4(SLOTS)          # 32/q^4 ~ 2^-123 heuristic
    values["paper_p4"] = P4_LOG2
    values["paper_32_p4"] = math.log2(SLOTS) + P4_LOG2

    # Beta and ordinary eta challenges: one root each (one bad challenge slot value).
    values["beta_60"] = per_root_q4(BETA_CHECKS)
    values["beta_120"] = per_root_q4(BETA_CHECKS_CONSERVATIVE)
    values["eta_ordinary"] = per_root_q4(ETA_ORDINARY)

    # The zero-sum relation: up to 18 roots in a slot, one relation per coin group.
    values["zero_sum_one"] = per_root_q4(ZERO_SUM_ROOTS)
    values["zero_sum_union"] = per_root_q4(ZERO_SUM_UNION)

    # Union bounds, optimistic (q^-4) and paper (p^4).
    for name, count in (
        ("subtotal_v2", V2_SUBTOTAL),
        ("subtotal_audit", AUDIT_SUBTOTAL),
        ("subtotal_conservative", CONSERVATIVE_SUBTOTAL),
        ("pairs_67", AUDIT_PAIRS),
        ("pairs_72", ZERO_SUM_UNION),
    ):
        values[f"{name}_q4"] = per_root_q4(count)
        values[f"{name}_p4"] = per_root_p4(count)

    # Totals: the union of the knowledge-error floor with the constraint terms.
    for name in ("subtotal_v2", "subtotal_audit", "subtotal_conservative"):
        values[f"total_{name}_q4"] = log2_add(FLOOR_LOG2, values[f"{name}_q4"])
        values[f"total_{name}_p4"] = log2_add(FLOOR_LOG2, values[f"{name}_p4"])

    # The review's split: 67 pairs at q^-4 and 72 roots for the zero-sum union, added.
    values["total_audit_split_q4"] = log2_add(
        log2_add(FLOOR_LOG2, values["pairs_67_q4"]), values["pairs_72_q4"]
    )
    values["total_audit_split_p4"] = log2_add(
        log2_add(FLOOR_LOG2, values["pairs_67_p4"]), values["pairs_72_p4"]
    )
    return values


def f2(log2_value: float) -> str:
    """Format a log2 probability as 2^-x."""
    return f"2^{log2_value:.2f}"


def main() -> int:
    root = Path(__file__).resolve().parents[2]
    values = run_accounting()

    print("Confidential V2 - alpha-slot accounting arithmetic (review C1/C2/C3)")
    print("=" * 78)
    print("Companion to docs/ALPHA-SLOTS-V2.md.  ARITHMETIC ONLY, NOT A PROOF:")
    print("the per-constraint model below is an assumption of the draft, not a derivation.")
    print()

    print("1. Constants and the probability space")
    print("-" * 78)
    print(f"   q = {Q:,} (params.py PROTOTYPE_MODULUS); 32 quartic slots, so q^4 = 2^{Q4_LOG2:.6f}")
    print("   provenance: params.py lines 25-30/34; docs/SOUNDNESS-PROOFS.md section 1")
    for line in cross_check_repo(root):
        print(f"   cross-check: {line}")
    print(f"   one prescribed slot value of a full-uniform R_q challenge: "
          f"{f2(values['slot_collision'])}")
    print(f"   project heuristic for a 32-slot event (the c*-unit band): "
          f"32/q^4 = {f2(values['project_32_slots'])}")
    print(f"   paper's own marginal p^4 (Lemma A.1, p ~ 2^-31.4): "
          f"{f2(values['paper_p4'])}")
    print(f"   gap between the two marginals: "
          f"{Q4_LOG2 + P4_LOG2:.2f} bits")
    print()

    print("2. Counts of the V2 constraint set")
    print("-" * 78)
    print("   provenance: docs/CONFIDENTIAL-V2-DESIGN.md section 4 (counts; 9 eta after E8/E9);")
    print("               docs/CONFIDENTIAL-V2-COIN-BINDING.md section 3.4/3.7 (relations, eq 11);")
    print("               radix_core/candidate_b/lattice/v2_statement.py lines 50, 210-212;")
    print("               setmembership.py lines 819, 828-831 (beta and eta draws).")
    print(f"   beta checks (2 outputs x 30 planes):      {BETA_CHECKS}")
    print(f"   beta checks, range-all-four variant:      {BETA_CHECKS_CONSERVATIVE}")
    print(f"   eta relation challenges (pre-canon.):     {ETA_PRE_CANONICALISATION} "
          f"(2 range + 1 balance + {ZERO_SUM_RELATIONS} zero-sum)")
    print(f"   eta relation challenges (canonicalised):  {ETA_AFTER_CANONICALISATION} "
          f"(adds E8/E9)")
    print(f"   ordinary eta (one root each):             {ETA_ORDINARY}")
    print(f"   zero-sum relations:                       {ZERO_SUM_RELATIONS}")
    print(f"   omega weight draws (one per coin group):  {OMEGA_DRAWS}")
    print()

    print("3. The zero-sum relation  sum_{r=1..18} omega^r m_r = 0")
    print("-" * 78)
    print("   provenance: docs/CONFIDENTIAL-V2-COIN-BINDING.md section 3.4 eq (11);")
    print("               review C2, docs/AUDITS/2026-12-04-confidential-v2-design-review.md")
    print("               lines 127-136.")
    print(f"   degree after the zero root:  17;  omega = 0 is always a root: 1")
    print(f"   roots per relation per slot: {ZERO_SUM_ROOTS} (= 1 + 17)")
    print("   the check must hold in all 32 slots, so the per-slot bounds are CONJOINED:")
    print("   the pass probability is at most the bound for one violated slot -- the")
    print(f"   per-relation bound is {ZERO_SUM_ROOTS}/q^4 = {f2(values['zero_sum_one'])}, not")
    print(f"   {SLOTS}*{ZERO_SUM_ROOTS}/q^4 (a union over slots is the wrong shape).")
    print(f"   union over {ZERO_SUM_RELATIONS} relations: "
          f"{ZERO_SUM_UNION}/q^4 = {f2(values['zero_sum_union'])}")
    print()

    print("4. Union bounds and totals against the 2^-120.6 floor")
    print("-" * 78)
    print("   provenance: floor docs/SOUNDNESS-PROOFS.md section 7 (audit F1, 32*p^4);")
    print("               review C2 lines 131-136 and answer 6 (lines 303-307).")
    print(f"   slot collision q^-4:                        {f2(values['slot_collision'])}")
    print(f"   60 beta:                                    {f2(values['beta_60'])}")
    print(f"   5 ordinary eta:                             {f2(values['eta_ordinary'])}")
    print(f"   72 zero-sum roots (4 x 18):                 {f2(values['zero_sum_union'])}")
    print(f"   V2 subtotal 60+5+72 = {V2_SUBTOTAL}/q^4:              {f2(values['subtotal_v2_q4'])}")
    print(f"   review's split 67/q^4 and 72/q^4:           "
          f"{f2(values['pairs_67_q4'])} and {f2(values['pairs_72_q4'])}")
    print(f"   conservative subtotal {CONSERVATIVE_SUBTOTAL}/q^4:     "
          f"{f2(values['subtotal_conservative_q4'])}")
    print()
    print(f"   FLOOR = {f2(FLOOR_LOG2)};  totals under the two marginals:")
    print(f"   optimistic (q^-4), V2 {V2_SUBTOTAL}/q^4:  {f2(values['total_subtotal_v2_q4'])}")
    print(f"   paper marginal (p^4), V2 {V2_SUBTOTAL}:  {f2(values['total_subtotal_v2_p4'])}")
    print(f"   optimistic, review split (67+72):    {f2(values['total_audit_split_q4'])}")
    print(f"   paper marginal, review split:        {f2(values['total_audit_split_p4'])}")
    print(f"   optimistic, conservative {CONSERVATIVE_SUBTOTAL}:      "
          f"{f2(values['total_subtotal_conservative_q4'])}")
    print(f"   paper marginal, conservative:        "
          f"{f2(values['total_subtotal_conservative_p4'])}")
    print()

    print("5. Negative control: where the totals cross the floor and the claim")
    print("-" * 78)
    delta_paper = values["total_subtotal_v2_p4"] - FLOOR_LOG2
    delta_opt = values["total_subtotal_v2_q4"] - FLOOR_LOG2
    delta_120_paper = values["total_subtotal_v2_p4"] - (-120.0)
    delta_120_opt = values["total_subtotal_v2_q4"] - (-120.0)
    print(f"   optimistic total exceeds the floor by {delta_opt:.2f} bits: "
          f"{f2(values['total_subtotal_v2_q4'])} vs {f2(FLOOR_LOG2)}")
    print(f"   paper total exceeds the floor by     {delta_paper:.2f} bits: "
          f"{f2(values['total_subtotal_v2_p4'])} vs {f2(FLOOR_LOG2)}")
    print(f"   a 2^-120 claim fails under both: optimistic by {delta_120_opt:.2f} bits, "
          f"paper by {delta_120_paper:.2f} bits")
    print(f"   => NO 2^-120-level claim survives (review C2: no, with margin).")
    print()
    ternary_zero_slot = -4.0  # (1/2)^4 with the project's _draw_ternary coefficients
    print("   sensitivity of the zero-sum hook (not part of the budget above):")
    print(f"   a full-uniform omega draw has P(omega_s = 0) = q^-4 = {f2(-Q4_LOG2)};")
    print(f"   the project's ternary _draw_ternary has P(omega_s = 0) = {f2(ternary_zero_slot)},")
    print("   and that slot's relation is then vacuous -- a ~124-bit regression.  The hook")
    print("   MUST draw omega as a full uniform R_q element, not from the ternary stream.")
    print()

    print("6. Checks")
    print("-" * 78)
    check("q^4 vs 2^128", Q ** 4 < 2 ** 128, f"q^4/2^128 = {Q ** 4 / 2 ** 128:.9f}")
    check("q^-4 is 2^-128 to the quoted precision",
          abs(values["slot_collision"] + 128.0) < 0.01,
          f"{f2(values['slot_collision'])}")
    check("32/q^4 reproduces the project's 2^-123 heuristic",
          abs(values["project_32_slots"] + 123.0) < 0.01,
          f"32/q^4 = {f2(values['project_32_slots'])}")
    check("p^4 is 2^-125.6",
          abs(values["paper_p4"] + 125.6) < 1e-9,
          f"p^4 = {f2(values['paper_p4'])}")
    check("zero-sum roots are 18, not 17 (the omega = 0 root is counted)",
          ZERO_SUM_ROOTS == 18 and ZERO_SUM_ZERO_ROOT + ZERO_SUM_FACTORED_DEGREE == 18,
          f"1 + 17 = {ZERO_SUM_ROOTS}")
    check("18/q^4 reproduces the review's 2^-123.8",
          abs(values["zero_sum_one"] + 123.8) < 0.05,
          f"18/q^4 = {f2(values['zero_sum_one'])}")
    check("72/q^4 reproduces the review's 2^-121.8 union",
          abs(values["zero_sum_union"] + 121.8) < 0.05,
          f"72/q^4 = {f2(values['zero_sum_union'])}")
    check("67/q^4 reproduces the review's 2^-121.9 pairs",
          abs(values["pairs_67_q4"] + 121.9) < 0.05,
          f"67/q^4 = {f2(values['pairs_67_q4'])}")
    check("conjunction over 32 slots is NOT 32x",
          values["slot_collision"] < values["project_32_slots"],
          "one violated slot bounds the conjunction at 1/q^4; 32/q^4 would be a union")
    check("paper marginal total crosses above the 2^-120.6 floor",
          values["total_subtotal_v2_p4"] > FLOOR_LOG2,
          f"{f2(values['total_subtotal_v2_p4'])} > {f2(FLOOR_LOG2)}")
    check("optimistic total also crosses above the floor",
          values["total_subtotal_v2_q4"] > FLOOR_LOG2,
          f"{f2(values['total_subtotal_v2_q4'])} > {f2(FLOOR_LOG2)}")
    check("no 2^-120 claim under either marginal",
          values["total_subtotal_v2_q4"] > -120.0 and values["total_subtotal_v2_p4"] > -120.0,
          f"{f2(values['total_subtotal_v2_q4'])} and {f2(values['total_subtotal_v2_p4'])} "
          f"are both worse than 2^-120")
    check("the ternary omega draw would make the relation vacuous per slot",
          abs(ternary_zero_slot - (-4.0)) < 1e-12 and ternary_zero_slot > values["slot_collision"],
          "P(omega_s = 0) = 2^-4 under _draw_ternary vs q^-4 under a full-uniform draw")
    for name, ok, detail in CHECKS:
        print(f"   [{'PASS' if ok else 'FAIL'}] {name}")
        print(f"          {detail}")
    print()

    print("7. What this run does NOT establish")
    print("-" * 78)
    print("   - the per-constraint model (one bad challenge slot value per constraint) is an")
    print("     assumption of the draft, not a derivation from the verifier equation;")
    print("   - neither marginal is derived for the V2 transcript; p^4 is the paper's own, q^-4")
    print("     is the project's uniform-slot heuristic, and the actual V2 challenge marginal is")
    print("     open item 9 of docs/SOUNDNESS-PROOFS.md section 8 (it is not in the tree);")
    print("   - extraction (A3/A11), commitment binding (A1/CB-1), the c*-unit marginal, the")
    print("     zero-sum relation's implementation and its transcript hook are all outside this")
    print("     arithmetic, and none of them is in the tree as a proof;")
    print("   - this is not a security estimate and no claim may be quoted from it.")
    print()

    failed = [name for name, ok, _ in CHECKS if not ok]
    if failed:
        print(f"RESULT: {len(failed)} check(s) FAILED: {', '.join(failed)}")
        return 1
    print(f"RESULT: all {len(CHECKS)} expected checks behaved as stated.")
    print(f"        V2 alpha-slot total (floor + {V2_SUBTOTAL}/q^4) = "
          f"{f2(values['total_subtotal_v2_q4'])} optimistic; "
          f"{f2(values['total_subtotal_v2_p4'])} under the paper's marginal.")
    print("        NO 2^-120-level claim survives.  Arithmetic only; not a proof.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
