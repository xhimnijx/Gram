#!/usr/bin/env python3
"""The alpha-slot accounting arithmetic for Confidential V2 (review C1/C2/C3, round-2 A6-1/Q3).

Companion to ``docs/ALPHA-SLOTS-V2.md``.  The independent review of 2026-12-04 found that the
alpha-slot argument (assumption A6) was cited as written but existed nowhere in the tree, and
that the design's constraint counts were wrong: the review's own C2 arithmetic is quoted in
``docs/AUDITS/2026-12-04-confidential-v2-design-review.md`` but was not itself in the
repository.  This script reproduces that arithmetic so the numbers in the draft argument can
be checked, and recomputes it for the V2 constraint set after canonicalisation.

ROUND-2 CORRECTIONS (2026-12-04, independent round 2, finding A6-1/Q3).  The second review
found the draft's arithmetic wrong in both directions; this script now reproduces the
corrected book:

  * each zero-sum relation has TWO challenge dependencies: the full-uniform omega draw
    (18 roots: the always-present omega = 0 plus at most 17 roots) AND the de-synchronising
    relation eta (one root, eta = 0), so a relation is bounded by 19/q^4, not 18/q^4, and the
    four-relation union is 76/q^4, not 72/q^4;
  * therefore the output-only V2 root count is 141 = 60 beta + 5 ordinary eta + 4*19, and
    the mandatory range-all-four count is 203 = 120 beta + 7 ordinary eta + 4*19
    (the earlier 137 and 197 omitted the eta root per zero-sum relation, and 197 also
    omitted the mandatory shape's two extra range eta);
  * the "paper-marginal p^4" column is a CATEGORY ERROR and is no longer a total.  alpha,
    beta, eta and omega are full-uniform ``_draw`` challenges with exact q^-4 = 2^-128.
    The paper's p^4 = 2^-125.6 belongs to the TERNARY c/c'/c* streams, and 32*p^4 = 2^-120.6
    is already the knowledge-error floor.  The script prints p^4 only as a labelled
    "not applicable" control, never as a total; there is no pessimistic total;
  * the honest maximum is 2^-119.72 output-only and 2^-119.46 under the mandatory
    range-all-four shape, and no 2^-120 claim survives;
  * a 2^-120 line would need the alpha-slot term to fall to <= 87 roots; the only visible
    route is the relaxed range/carry proof of the paper's reference [25]
    (``radix_core/candidate_b/lattice/relaxed.py`` exists, the linear proof is
    unimplemented), giving ~83-85 roots, still bounded by the 2^-120.6 floor.  That is a
    different range layer; the script prints it as an estimate, not as a total.

WHAT THIS IS NOT
----------------
It is **not** a soundness proof, a derivation of the marginal, a lattice computation or a
security estimate.  It is arithmetic over transcribed constants: the probability model it
evaluates (one bad challenge slot value per constraint) is an assumption of the draft, and
the draft says so repeatedly.  Nothing here may be quoted as a measurement or a proof.

Standard library only.  Run from the repository root:

    python experiments/confidential_v2/alpha_slots_v2.py

Exit code 0 means every *expected* check behaved as the corrected draft says it should.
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
#:                120 if the conservative range-all-four variant is taken (+30,720 B); the
#:                mandatory shape is 120 (round-2 correction, MINT section 4).
#:   eta challenges: same paragraph = 9 after the canonicalisation relations E8/E9 (7 before:
#:                2 range + 1 balance + 4 anchor zero-sum, coin-binding section 3.4/3.7);
#:                11 under the mandatory range-all-four shape (two extra range relations).
#:   omega draws: docs/CONFIDENTIAL-V2-COIN-BINDING.md section 3.4 eq (11); one per coin
#:                group, i.e. 4 for 2-in/2-out (the review's "+4 omega weight draws").
BETA_CHECKS = 60
BETA_CHECKS_CONSERVATIVE = 120
ETA_PRE_CANONICALISATION = 7
ETA_AFTER_CANONICALISATION = 9
ETA_MANDATORY = 11
ZERO_SUM_RELATIONS = 4
OMEGA_DRAWS = 4

#: Relation (11) is sum_{r=1..18} omega^r m_r.  As a polynomial in omega it has degree <= 17
#: after factoring out the always-present root omega = 0, so a nonzero residual has at most
#: 1 + 17 = 18 roots in a slot.  The doc's "degree 17" omits the zero root.
ZERO_SUM_ZERO_ROOT = 1
ZERO_SUM_FACTORED_DEGREE = 17
ZERO_SUM_OMEGA_ROOTS = ZERO_SUM_ZERO_ROOT + ZERO_SUM_FACTORED_DEGREE   # 18
#: ROUND-2 CORRECTION: the relation is also one of the independent eta-scaled relations, so a
#: violated residual is invisible when its de-synchronising eta is zero -- one more root.
ZERO_SUM_ETA_ROOT = 1
ZERO_SUM_ROOTS = ZERO_SUM_OMEGA_ROOTS + ZERO_SUM_ETA_ROOT             # 19 (round-2 correction)

ETA_ORDINARY = ETA_AFTER_CANONICALISATION - ZERO_SUM_RELATIONS        # 5  (output-only)
ETA_ORDINARY_MANDATORY = ETA_MANDATORY - ZERO_SUM_RELATIONS           # 7  (range-all-four)
AUDIT_PAIRS = BETA_CHECKS + ETA_PRE_CANONICALISATION                 # 67 (review's count)
ZERO_SUM_UNION = ZERO_SUM_RELATIONS * ZERO_SUM_ROOTS                 # 76 (18+1 per relation)
V2_SUBTOTAL = BETA_CHECKS + ETA_ORDINARY + ZERO_SUM_UNION            # 141 (round-2 correction)
MANDATORY_SUBTOTAL = (BETA_CHECKS_CONSERVATIVE + ETA_ORDINARY_MANDATORY
                      + ZERO_SUM_UNION)                              # 203 (round-2 correction)
AUDIT_SPLIT_ROOTS = AUDIT_PAIRS + ZERO_SUM_UNION                     # 143 review split, double counts

#: A 2^-120 total claim: union(floor, S/q^4) <= 2^-120.  With F = FLOOR_LOG2 the alpha-slot
#: term must satisfy 2^x = 2^-120 - 2^F, i.e. x = F + log2(2^(-120 - F) - 1); solving
#: S = 2^(x + 4*log2 q) gives S <= 87.06 -> 87 roots.
THRESHOLD_ROOTS = 2.0 ** (
    FLOOR_LOG2 + math.log2(2.0 ** (-120.0 - FLOOR_LOG2) - 1.0) + Q4_LOG2
)
RELAXED_ROOTS_LOW = V2_SUBTOTAL - BETA_CHECKS + 2                    # 83 (round-2 review estimate)
RELAXED_ROOTS_HIGH = V2_SUBTOTAL - BETA_CHECKS + 4                   # 85 (round-2 review estimate)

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
    """The one applicable marginal: a random full-uniform R_q slot value, exact q^-4."""
    return log2_fraction(roots, Q4_LOG2)


def log2_add(left: float, right: float) -> float:
    """log2(2^left + 2^right), i.e. a union/OR of two independent bad-event bounds."""
    return max(left, right) + math.log2(1.0 + 2.0 ** (-abs(left - right)))


def union_total(subtotal_roots: int | float) -> float:
    """The union of the knowledge-error floor with the alpha-slot term S/q^4."""
    return log2_add(FLOOR_LOG2, per_root_q4(subtotal_roots))


def run_accounting() -> dict[str, float]:
    """Every quantity the corrected draft argument quotes, in log2 form."""
    values: dict[str, float] = {}

    # The probability space: one constraint, one full-uniform challenge slot value.
    values["slot_collision"] = per_root_q4(1)
    values["project_32_slots"] = per_root_q4(SLOTS)          # 32/q^4 ~ 2^-123 heuristic
    values["paper_p4"] = P4_LOG2                             # control only: NOT a total

    # Beta and ordinary eta challenges: one root each (one bad challenge slot value).
    values["beta_60"] = per_root_q4(BETA_CHECKS)
    values["beta_120"] = per_root_q4(BETA_CHECKS_CONSERVATIVE)
    values["eta_ordinary"] = per_root_q4(ETA_ORDINARY)
    values["eta_ordinary_mandatory"] = per_root_q4(ETA_ORDINARY_MANDATORY)

    # The zero-sum relation: 18 omega roots plus the de-synchronising eta's one root.
    values["zero_sum_omega"] = per_root_q4(ZERO_SUM_OMEGA_ROOTS)
    values["zero_sum_one"] = per_root_q4(ZERO_SUM_ROOTS)
    values["zero_sum_union"] = per_root_q4(ZERO_SUM_UNION)

    # The two corrected subtotals and the review's split (not a separate total).
    values["subtotal_v2"] = per_root_q4(V2_SUBTOTAL)
    values["subtotal_mandatory"] = per_root_q4(MANDATORY_SUBTOTAL)
    values["pairs_67"] = per_root_q4(AUDIT_PAIRS)
    values["audit_split"] = union_total(AUDIT_SPLIT_ROOTS)

    # Totals: the union of the knowledge-error floor with the alpha-slot terms.
    values["total_v2"] = union_total(V2_SUBTOTAL)
    values["total_mandatory"] = union_total(MANDATORY_SUBTOTAL)

    # The 2^-120 threshold, and the relaxed range/carry route's estimated roots.
    values["threshold_roots"] = THRESHOLD_ROOTS
    values["total_at_85"] = union_total(RELAXED_ROOTS_HIGH)
    values["total_at_83"] = union_total(RELAXED_ROOTS_LOW)
    return values


def f2(log2_value: float) -> str:
    """Format a log2 probability as 2^-x."""
    return f"2^{log2_value:.2f}"


def main() -> int:
    root = Path(__file__).resolve().parents[2]
    values = run_accounting()

    print("Confidential V2 - alpha-slot accounting arithmetic (review C1/C2/C3, round-2 A6-1)")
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
          f"{f2(values['paper_p4'])}  <-- NOT APPLICABLE, see section 5")
    print()

    print("2. Counts of the V2 constraint set (round-2 corrections marked)")
    print("-" * 78)
    print("   provenance: docs/CONFIDENTIAL-V2-DESIGN.md section 4 (counts; 9 eta after E8/E9);")
    print("               docs/CONFIDENTIAL-V2-MINT.md section 4 (range-all-four mandatory ->");
    print("               120 beta and 11 relations);")
    print("               docs/CONFIDENTIAL-V2-COIN-BINDING.md section 3.4/3.7 (relations, eq 11);")
    print("               radix_core/candidate_b/lattice/v2_statement.py lines 50, 210-212;")
    print("               setmembership.py lines 819, 828-831 (beta and eta draws).")
    print(f"   beta checks (2 outputs x 30 planes):      {BETA_CHECKS}")
    print(f"   beta checks, range-all-four variant:      {BETA_CHECKS_CONSERVATIVE} "
          f"(mandatory shape)")
    print(f"   eta relation challenges (pre-canon.):     {ETA_PRE_CANONICALISATION} "
          f"(2 range + 1 balance + {ZERO_SUM_RELATIONS} zero-sum)")
    print(f"   eta relation challenges (canonicalised):  {ETA_AFTER_CANONICALISATION} "
          f"(adds E8/E9)")
    print(f"   eta relation challenges (range-all-four): {ETA_MANDATORY} (adds 2 range)")
    print(f"   ordinary eta, output-only (one root each): {ETA_ORDINARY}")
    print(f"   ordinary eta, mandatory shape:            {ETA_ORDINARY_MANDATORY}")
    print(f"   zero-sum relations:                       {ZERO_SUM_RELATIONS}")
    print(f"   omega weight draws (one per coin group):  {OMEGA_DRAWS}")
    print(f"   root counts (round-2 correction): output-only {V2_SUBTOTAL} "
          f"= {BETA_CHECKS} + {ETA_ORDINARY} + {ZERO_SUM_UNION};")
    print(f"                                     mandatory {MANDATORY_SUBTOTAL} "
          f"= {BETA_CHECKS_CONSERVATIVE} + {ETA_ORDINARY_MANDATORY} + {ZERO_SUM_UNION}.")
    print(f"   the earlier 137/197 are withdrawn: both omitted the eta root per zero-sum")
    print(f"   relation, and 197 also omitted the mandatory shape's two extra range eta.")
    print()

    print("3. The zero-sum relation  sum_{r=1..18} omega^r m_r = 0  (two dependencies)")
    print("-" * 78)
    print("   provenance: docs/CONFIDENTIAL-V2-COIN-BINDING.md section 3.4 eq (11);")
    print("               setmembership.py lines 820-924 (independent relation challenges).")
    print(f"   omega dependency:  degree after the zero root 17; omega = 0 is always a root 1")
    print(f"                      -> {ZERO_SUM_OMEGA_ROOTS} omega roots per relation per slot")
    print(f"   eta dependency:    the relation is eta-scaled, so a violated residual is")
    print(f"                      invisible when its de-synchronising eta = 0"
          f" -> {ZERO_SUM_ETA_ROOT} root")
    print(f"   total:              {ZERO_SUM_ROOTS} roots per relation per slot "
          f"({ZERO_SUM_OMEGA_ROOTS} + {ZERO_SUM_ETA_ROOT}; round-2 correction, was 18)")
    print("   the check must hold in all 32 slots, so the per-slot bounds are CONJOINED:")
    print("   the pass probability is at most the bound for one violated slot -- the")
    print(f"   per-relation bound is {ZERO_SUM_ROOTS}/q^4 = {f2(values['zero_sum_one'])}, not")
    print(f"   {SLOTS}*{ZERO_SUM_ROOTS}/q^4 (a union over slots is the wrong shape).")
    print(f"   union over {ZERO_SUM_RELATIONS} relations: "
          f"{ZERO_SUM_UNION}/q^4 = {f2(values['zero_sum_union'])} "
          f"(round-2 correction, was 72/q^4)")
    print()

    print("4. The table and the totals against the 2^-120.6 floor")
    print("-" * 78)
    print("   provenance: floor docs/SOUNDNESS-PROOFS.md section 7 (audit F1, 32*p^4).")
    print(f"   slot collision q^-4:                        {f2(values['slot_collision'])}")
    print(f"   60 beta (output-only):                      {f2(values['beta_60'])}")
    print(f"    5 ordinary eta:                            {f2(values['eta_ordinary'])}")
    print(f"   {ZERO_SUM_UNION} zero-sum roots (4 x {ZERO_SUM_ROOTS}):               "
          f"{f2(values['zero_sum_union'])}")
    print(f"   output-only subtotal {V2_SUBTOTAL}/q^4:                "
          f"{f2(values['subtotal_v2'])}")
    print(f"   mandatory subtotal {MANDATORY_SUBTOTAL}/q^4:                 "
          f"{f2(values['subtotal_mandatory'])}")
    print(f"   review's split 67/q^4:                     {f2(values['pairs_67'])}")
    print()
    print(f"   FLOOR = {f2(FLOOR_LOG2)}; single marginal (full-uniform _draw q^-4):")
    print(f"   total, output-only ({V2_SUBTOTAL} roots):        "
          f"{f2(values['total_v2'])}   <-- honest maximum (output-only)")
    print(f"   total, mandatory range-all-four ({MANDATORY_SUBTOTAL} roots): "
          f"{f2(values['total_mandatory'])}   <-- honest maximum (mandatory shape)")
    print(f"   review's split (67 + {ZERO_SUM_UNION}) as a control:  "
          f"{f2(values['audit_split'])}   (double counts 4 eta, omits 2)")
    print()

    print("5. Controls: the p^4 category error, the 2^-120 threshold, the relaxed route")
    print("-" * 78)
    print(f"   p^4 = {f2(values['paper_p4'])} is NOT a marginal for alpha/beta/eta/omega:")
    print("   those are full-uniform _draw challenges with exact q^-4 = 2^-128.  p^4 is the")
    print(f"   paper's marginal for the ternary c/c'/c* streams, and 32*p^4 = {f2(FLOOR_LOG2)}")
    print("   is ALREADY the knowledge-error floor.  The previous p^4 column and its totals")
    print("   (2^-118.5 / 2^-118.2 / 2^-117.76) are withdrawn as a category error; there is")
    print("   no pessimistic total, and pessimistic = optimistic.")
    print()
    print(f"   a 2^-120 total would need the alpha-slot term <= 2^-121.55, i.e. <= "
          f"{values['threshold_roots']:.2f} roots -> <= 87 roots.")
    print(f"   87 roots reaches {f2(union_total(87))}; 88 roots gives {f2(union_total(88))} "
          f"and fails.")
    print(f"   141/203 roots are far above that; the only visible route is the relaxed")
    print(f"   range/carry proof (paper [25]; relaxed.py exists, the linear proof is")
    print(f"   unimplemented), estimated at ~{RELAXED_ROOTS_LOW}-{RELAXED_ROOTS_HIGH} roots:")
    print(f"   at {RELAXED_ROOTS_HIGH} roots the total is {f2(values['total_at_85'])} -- the")
    print(f"   line is only touched, and the {f2(FLOOR_LOG2)} floor still dominates.  That is")
    print("   a different range layer; its carry/challenge-matrix R term (2^-n) is booked")
    print("   separately and is not in this table.")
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
    check("zero-sum omega roots are 18, not 17 (the omega = 0 root is counted)",
          ZERO_SUM_OMEGA_ROOTS == 18 and ZERO_SUM_ZERO_ROOT + ZERO_SUM_FACTORED_DEGREE == 18,
          f"1 + 17 = {ZERO_SUM_OMEGA_ROOTS}")
    check("zero-sum roots are 19: 18 omega roots + 1 de-synchronising eta root",
          ZERO_SUM_ROOTS == 19 and ZERO_SUM_OMEGA_ROOTS + ZERO_SUM_ETA_ROOT == 19,
          f"{ZERO_SUM_OMEGA_ROOTS} + {ZERO_SUM_ETA_ROOT} = {ZERO_SUM_ROOTS} (round-2 correction)")
    check("19/q^4 is 2^-123.75",
          abs(values["zero_sum_one"] + 123.75) < 0.01,
          f"19/q^4 = {f2(values['zero_sum_one'])}")
    check("76/q^4 is the four-relation union 2^-121.75",
          abs(values["zero_sum_union"] + 121.75) < 0.01,
          f"76/q^4 = {f2(values['zero_sum_union'])}")
    check("67/q^4 reproduces the review's 2^-121.9 pairs",
          abs(values["pairs_67"] + 121.9) < 0.05,
          f"67/q^4 = {f2(values['pairs_67'])}")
    check("output-only subtotal is 141 roots, not 137",
          V2_SUBTOTAL == 141 and V2_SUBTOTAL == BETA_CHECKS + ETA_ORDINARY + ZERO_SUM_UNION,
          f"60 + 5 + 76 = {V2_SUBTOTAL} (round-2 correction)")
    check("mandatory range-all-four subtotal is 203 roots, not 197",
          MANDATORY_SUBTOTAL == 203
          and MANDATORY_SUBTOTAL == BETA_CHECKS_CONSERVATIVE + ETA_ORDINARY_MANDATORY + ZERO_SUM_UNION,
          f"120 + 7 + 76 = {MANDATORY_SUBTOTAL} (round-2 correction)")
    check("conjunction over 32 slots is NOT 32x",
          values["slot_collision"] < values["project_32_slots"],
          "one violated slot bounds the conjunction at 1/q^4; 32/q^4 would be a union")
    check("output-only total is 2^-119.72 and worse than the floor",
          abs(values["total_v2"] + 119.72) < 0.01 and values["total_v2"] > FLOOR_LOG2,
          f"{f2(values['total_v2'])} vs floor {f2(FLOOR_LOG2)}")
    check("mandatory total is 2^-119.46 and worse than output-only",
          abs(values["total_mandatory"] + 119.46) < 0.01
          and values["total_mandatory"] > values["total_v2"],
          f"{f2(values['total_mandatory'])} (mandatory) > "
          f"{f2(values['total_v2'])} (output-only)")
    check("no 2^-120 claim under either shape",
          values["total_v2"] > -120.0 and values["total_mandatory"] > -120.0,
          f"{f2(values['total_v2'])} and {f2(values['total_mandatory'])} are both worse "
          f"than 2^-120")
    check("the p^4 column is not applicable: 32*p^4 is already the floor",
          abs(math.log2(32) + P4_LOG2 - FLOOR_LOG2) < 1e-9
          and "paper_p4" in values,
          "p^4 = 2^-125.6 belongs to the ternary streams; 32*p^4 = 2^-120.6 = the floor. "
          "It is printed as a control, never as a total (round-2 correction)")
    check("a 2^-120 line needs <= 87 roots; 87 reaches it and 88 does not",
          87.0 <= values["threshold_roots"] < 88.0
          and union_total(87) <= -120.0 < union_total(88),
          f"threshold = {values['threshold_roots']:.2f} roots; "
          f"87 -> {f2(union_total(87))}, 88 -> {f2(union_total(88))}")
    check("relaxed range/carry route (~85 roots) only touches 2^-120, floor dominates",
          values["total_at_85"] <= -120.0 and values["total_at_85"] > FLOOR_LOG2 + 0.55,
          f"~85 roots -> {f2(values['total_at_85'])}, still above the "
          f"{f2(FLOOR_LOG2)} floor in probability (i.e. worse than it)")
    for name, ok, detail in CHECKS:
        print(f"   [{'PASS' if ok else 'FAIL'}] {name}")
        print(f"          {detail}")
    print()

    print("7. What this run does NOT establish")
    print("-" * 78)
    print("   - the per-constraint model (one bad challenge slot value per constraint) is an")
    print("     assumption of the draft, not a derivation from the verifier equation;")
    print("   - the marginal q^-4 is exact only if the counted challenges are the full-uniform")
    print("     _draw draws the code makes; the V2 transcript does not exist yet;")
    print("   - extraction (A3/A11), commitment binding (A1/CB-1), the c*-unit marginal, the")
    print("     zero-sum relation's implementation, its transcript hook, and the relaxed")
    print("     range/carry layer are all outside this arithmetic, and none is in the tree as")
    print("     a proof;")
    print("   - this is not a security estimate and no claim may be quoted from it.")
    print()

    failed = [name for name, ok, _ in CHECKS if not ok]
    if failed:
        print(f"RESULT: {len(failed)} check(s) FAILED: {', '.join(failed)}")
        return 1
    print(f"RESULT: all {len(CHECKS)} expected checks behaved as stated.")
    print(f"        V2 alpha-slot total = {f2(values['total_v2'])} output-only "
          f"({V2_SUBTOTAL} roots); {f2(values['total_mandatory'])} under the mandatory "
          f"range-all-four shape ({MANDATORY_SUBTOTAL} roots).")
    print("        NO 2^-120-level claim survives.  Arithmetic only; not a proof.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
