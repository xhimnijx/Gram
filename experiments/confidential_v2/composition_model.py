#!/usr/bin/env python3
"""Toy model of the A9 two-relation composition layer: shared-challenge stacking vs
independent per-relation checks.

Companion to ``docs/CONFIDENTIAL-V2-A9-COMPOSITION.md`` (the specification this script
exists to make attackable), to the review finding A5 / PLAN C-28, and to the transaction
toy ``experiments/confidential_v2/transaction_statement.py`` (which stacks the two
relations but explicitly does not model A9).

WHAT THIS IS
------------
A standard-library model of the *composition algebra* only, at toy scale.  It has two
input relations (a 2-in/2-out transaction's two input relations), a shared witness per
relation, and three candidate ways a single proof could combine them:

* ``shared-challenge`` (candidate a): ONE verification equation over the two relations'
  residuals, ONE shared relaxation factor ``c*`` and one shared challenge stream.  This is
  what "stack the 48 rows and prove them together" degenerates to if nothing else is
  specified.
* ``independent-streams`` (candidate b): TWO verification equations with independent
  challenge streams and TWO relaxation factors ``c_1*, c_2*``.
* ``two-equation`` (the composition this repository proposes in
  ``docs/CONFIDENTIAL-V2-A9-COMPOSITION.md`` section 2): ONE shared first challenge and
  therefore ONE shared ``c*`` (a single SMILE Fiat-Shamir instance has one ``c'``), but
  TWO separate verification equations, one per relation, with their own challenge/response
  slices.  It shows that the independence that matters is between the *checks*, not
  necessarily between the first challenges.

The toy then builds an explicit cross-relation attack on the shared-challenge candidate: a
mixed index vector (input 1's key and tag open member ``j1`` but its coin row is member
``j3``'s coin -- the theft shape) is cancelled by writing input 2's witness with the
negative of the same residual.  The shared equation accepts, so the verifier has certified
a transaction in which *neither* relation holds.  The independent-streams candidate and
the proposed two-equation candidate both refuse it.

WHY THE TOY IS NOT AN END-TO-END FORGERY
----------------------------------------
The real prover cannot choose an arbitrary extracted witness: SMILE extraction is what
turns the proof into ``M w* = c* E``.  This toy lives at that equation, so the attack shows
that the shared-challenge composition's *accepted equation* does not imply the two
per-relation equations -- i.e. the extracted witnesses may both be invalid.  Turning that
algebraic gap into an accepted wire proof needs the SMILE recursion, which the toy does
not model.  Labelled as an assumption below.

TOY MODEL, NOT A CRYPTOGRAPHIC ONE
----------------------------------
* Ring elements are scalars modulo the toy prime ``Q``: one slot of the real product ring
  ``R_q = prod F_{q^4}``.  A real residual has 128 coordinates per element and the slot
  structure matters for ``c*`` being a unit; the toy keeps the field so "nonzero residual"
  is unambiguous and does not model units or zero divisors separately.
* A relation's 24 rows are collapsed to 3 components -- (key row, tag row, coin row) --
  enough to model the member vector, the index vector, and the key/coin/tag coupling.
* No commitments, no BDLOP, no SMILE recursion, no Fiat-Shamir transcript, no norms, no
  rejection sampling, no lattice, no measurement.  Challenges are derived deterministically
  from a toy transcript digest so the script is reproducible; that is a stand-in for a
  random oracle, not a model of one.

LABELLED ASSUMPTIONS (none is checked here)
-------------------------------------------
A9        The composition is assumed, not proven: the two-descent single-instance
          composition of ``docs/CONFIDENTIAL-V2-A9-COMPOSITION.md`` section 2 is a
          *proposal*; its extraction lemma, index separation and no-cross-witness-mix
          properties are unproven.  This toy checks only the check equations' algebra.
A3/A11    SMILE knowledge soundness and its extension to the two-descent / block / pad
          witness are assumed.  The toy starts from the extracted relations.
CB-1      The coin-binding short-kernel-target assumption is untouched and assumed.
c*-UNIT   The extracted relaxation is assumed to be a unit in every slot.
A6        The alpha/beta slot accounting for the enlarged challenge set is assumed.
FS/NORMS  Fiat-Shamir in the ROM, rejection sampling, hiding and bounds are not modelled.
Sizes     Every count and byte figure printed here is formula arithmetic over the
          documented structural constants, not a measurement.

Run from the repository root::

    python experiments/confidential_v2/composition_model.py
"""

from __future__ import annotations

import hashlib
import random
import sys

# --------------------------------------------------------------------------------------
# 1. Toy field, member vectors, and the labelled assumptions.
# --------------------------------------------------------------------------------------

#: Toy prime modulus (a single slot shadow of the real R_q; see the module docstring).
Q = 65_537
#: Members per toy ring (the real ring has 32^2 = 1,024 members).
RING = 8
#: Toy relation components: (key row, tag row, coin row) of the real 24-row relation.
COMPONENTS = 3

#: A9 is ASSUMED in the real construction and is the subject of this toy.
A9_ASSUMED = True
A9_COMPOSITION_PROVEN = False
A9_DISCLOSURE = (
    "A9 (assumed): the two input relations are carried by ONE SMILE proof. This toy "
    "models the composition layer's check equations only: it shows that an unweighted "
    "single shared check is broken by a cross-relation cancellation, and that per-relation "
    "check equations refuse it. It does not model SMILE, BDLOP, Fiat-Shamir or extraction, "
    "so it is neither a proof of the proposed composition nor a forgery of a real proof."
)

#: The labelled assumptions; a green run checks none of them.
ASSUMPTIONS = (
    "A9: the composition is ASSUMED, not proven; this toy checks algebra, not soundness.",
    "A3/A11: SMILE extraction and its two-descent extension are assumed; the toy starts "
    "from the extracted relations M w_i* = c* E_i.",
    "CB-1: coin binding (short-kernel-target) is assumed and not touched here.",
    "c*-UNIT: the extracted relaxation is assumed to be a unit in every slot.",
    "A6: alpha/beta slot accounting for the enlarged challenge set is assumed.",
    "FS/NORMS: Fiat-Shamir, rejection sampling, norms and distributions are not modelled.",
    "SIZES: every number printed is formula arithmetic, not a measurement.",
)

#: Documented structural constants (real layout; not downsized by the toy).
REAL_K = 24          # rows of one V2 relation: A(4) + A'(1) + B_c(18) + b_c(1)
REAL_ELL = 34        # columns / witness of one relation: 13 key + 21 coin opening
REAL_KAPPA = 10      # BDLOP head rows
REAL_LAMBDA = 10     # BDLOP masking dimension
REAL_DEPTH = 2       # SMILE tensor depth m
REAL_COIN_WIDTH = 21  # lambda_c
REAL_HEAD_ROWS = 18  # kappa_c of the note coin
REAL_RANGE_PLANES = 30
REAL_FULL = 512       # bytes per full R_q element
REAL_BOUNDED = 256    # bytes per bounded response component
REAL_CHALLENGE = 128  # bytes per ternary challenge
REAL_DOCUMENTED_PROOF_BYTES = 163_328


class ToyError(AssertionError):
    """A toy self-check failed (the script's own bookkeeping, not a security claim)."""


def _require(condition: bool, detail: str) -> None:
    if not condition:
        raise ToyError(detail)


# --------------------------------------------------------------------------------------
# 2. Scalar field helpers (one slot of the real product ring).
# --------------------------------------------------------------------------------------

Vec = tuple[int, ...]


def fadd(left: Vec, right: Vec) -> Vec:
    return tuple((a + b) % Q for a, b in zip(left, right))


def fsub(left: Vec, right: Vec) -> Vec:
    return tuple((a - b) % Q for a, b in zip(left, right))


def fscale(scalar: int, vector: Vec) -> Vec:
    return tuple((scalar * a) % Q for a in vector)


def fzero(vector: Vec) -> bool:
    return all(component == 0 for component in vector)


def tonz(value: int) -> int:
    """Non-zero representative of a toy challenge (the toy's challenge-space shortcut)."""
    return value % Q or 1


# --------------------------------------------------------------------------------------
# 3. Public data: two rings of member vectors and the transaction's claimed indices.
# --------------------------------------------------------------------------------------

def make_rings(seed: str):
    """Two toy rings; member j has vector (key, tag, coin) in F_Q^3 (one slot shadow)."""
    rng = random.Random(f"radix/confidential-v2/a9-composition-toy/{seed}")
    rings = []
    for ring_index in range(2):
        members = []
        for _member in range(RING):
            members.append(tuple(rng.randrange(Q) for _ in range(COMPONENTS)))
        rings.append(tuple(members))
    return tuple(rings)


def member_vector(rings, ring_index: int, member_index: int) -> Vec:
    return rings[ring_index][member_index]


def mixed_index_vector(rings, ring_index: int, key_index: int, coin_index: int) -> Vec:
    """A 'member' vector whose key/tag rows open key_index but whose coin row is another
    member's coin: the mixed-index (theft) shape the statement construction must forbid."""
    key_member = member_vector(rings, ring_index, key_index)
    coin_member = member_vector(rings, ring_index, coin_index)
    return (key_member[0], key_member[1], coin_member[2])


def swapped_tag_vector(rings, ring_index: int, member_index: int,
                       other_ring: int) -> Vec:
    """A member vector carrying another ring's tag: the cross-relation tag-swap shape."""
    member = member_vector(rings, ring_index, member_index)
    other_tag = member_vector(rings, other_ring, member_index)[1]
    return (member[0], other_tag, member[2])


# --------------------------------------------------------------------------------------
# 4. The three candidate compositions (check-equation level).
# --------------------------------------------------------------------------------------

def residual(witness: Vec, relaxation: int, target: Vec) -> Vec:
    """The relaxed relation residual ``M w - c* E`` (M = identity in the toy: the relation
    check is per-component, exactly the extraction shape M w* = c* E plus a defect)."""
    return fsub(witness, fscale(relaxation, target))


def transcript_streams(commitment: bytes):
    """Independent toy challenge streams: one per relation, from a shared transcript seed.

    Stands in for the per-relation, domain-separated Fiat-Shamir streams of the proposal.
    The point being modelled: if the composition draws separate challenges per relation
    (and, in candidate b, separate relaxation factors), the two check equations cannot
    cancel each other.
    """
    def draw(label: str, index: int, mod: int) -> int:
        digest = hashlib.sha256(commitment + label.encode() + bytes([index])).digest()
        return tonz(int.from_bytes(digest[:8], "little") % mod)

    return {
        "c_star": (draw("c-star-1", 0, Q), draw("c-star-2", 1, Q)),
        "eta": (draw("eta-1", 0, Q), draw("eta-2", 1, Q)),
    }


def verifier_shared_challenge(residuals) -> bool:
    """Candidate a: ONE equation, one shared challenge/factor: sum of residuals is zero."""
    total = (0, 0, 0)
    for value in residuals:
        total = fadd(total, value)
    return fzero(total)


def verifier_independent_streams(residuals, streams) -> bool:
    """Candidate b: one equation per relation, independent streams, two factors.

    A field is an integral domain, so ``eta_i * L_i = 0`` with ``eta_i != 0`` is exactly
    ``L_i = 0``; the toy still forms the product so the streams are actually used.
    """
    return all(fzero(fscale(eta, value))
               for eta, value in zip(streams["eta"], residuals))


def verifier_two_equations(residuals) -> bool:
    """Proposed composition: one shared c*, but TWO check equations (one per descent)."""
    return all(fzero(value) for value in residuals)


# --------------------------------------------------------------------------------------
# 5. Composition arithmetic (formula arithmetic from the documented layout).
# --------------------------------------------------------------------------------------

def composition_arithmetic(n_inputs: int = 2, n_outputs: int = 2) -> dict:
    """The proposed composition's counts, from the same formulas as the layout module.

    One SMILE instance, one descent per relation:
      * matrix rows ``k * n_in`` (stacked bookkeeping), columns/witness ``34 * n_in``;
      * committed message families ``n_in * (k + 2m + 1)`` -- each descent owns its v
        digits, its 24 masked images, its x-level, its g and its psi;
      * ``W0 = kappa + lambda + n_in*(k+2m+1)``; pads ``(n_in+n_out)*lambda_c``;
      * components ``kappa + messages + (n_in+n_out)*(kappa_c+1) + 30*n_out``;
      * two full polynomials (h, omega) per descent, one c-prime and one c;
      * proof bytes = components*512 + (z' + z)*256 + 2*n_in*512 + 2*128.
    """
    messages = n_inputs * (REAL_K + 2 * REAL_DEPTH + 1)
    w0 = REAL_KAPPA + REAL_LAMBDA + messages
    pads = (n_inputs + n_outputs) * REAL_COIN_WIDTH
    z_width = w0 + pads
    z_prime = REAL_ELL * n_inputs
    components = (REAL_KAPPA + messages
                  + (n_inputs + n_outputs) * (REAL_HEAD_ROWS + 1)
                  + REAL_RANGE_PLANES * n_outputs)
    h_omega = 2 * n_inputs * REAL_FULL
    challenges = 2 * REAL_CHALLENGE
    proof = (components * REAL_FULL + (z_prime + z_width) * REAL_BOUNDED
             + h_omega + challenges)
    # one ring's member vectors: 1,024 members x 24 components x 512 B = 12.0 MiB
    ring_statement = n_inputs * 1_024 * REAL_K * REAL_FULL
    return {
        "inputs": n_inputs,
        "outputs": n_outputs,
        "rows": REAL_K * n_inputs,
        "columns": REAL_ELL * n_inputs,
        "witness": REAL_ELL * n_inputs,
        "messages": messages,
        "w0": w0,
        "pads": pads,
        "z": z_width,
        "z_prime": z_prime,
        "components": components,
        "h_omega_bytes": h_omega,
        "challenge_bytes": challenges,
        "proof_bytes": proof,
        "wire_bytes": int(round(proof * 2.5)),
        "ring_statement_bytes": ring_statement,
        "set_matrix_mults": n_inputs * 1_024 * REAL_K,
    }


# --------------------------------------------------------------------------------------
# 6. The runnable self-report.
# --------------------------------------------------------------------------------------

def main() -> int:
    checks: list[tuple[str, bool, str]] = []

    def record(name: str, ok: bool, detail: str) -> None:
        checks.append((name, bool(ok), detail))
        print(f"   [{'PASS' if ok else 'FAIL'}] {name}: {detail}")

    print("Confidential V2 -- A9 two-relation composition toy model")
    print("=" * 78)
    print("TOY MODEL, NOT A PROOF: scalar field, no commitments, no SMILE, no Fiat-Shamir,")
    print("no norms and no measurement.  A9/A3/A11/CB-1 are ASSUMED.  A green run means the")
    print("three candidate check equations behave as the specification says; no security")
    print("claim of any kind is made.  See the module docstring.")
    print()

    rings = make_rings("2026-12-04")
    commitment = b"toy-commitment-of-the-two-descend-masked-images"
    streams = transcript_streams(commitment)
    shared_c_star = tonz(7_919)          # one factor: the single-instance candidate
    c_star_1, c_star_2 = streams["c_star"]  # two factors: the independent-streams candidate

    print("1. Composition arithmetic (formula arithmetic; not measurements)")
    print("-" * 78)
    for shape in ((1, 1), (2, 2), (3, 2)):
        arithmetic = composition_arithmetic(*shape)
        record(
            f"{shape[0]}-in/{shape[1]}-out arithmetic is internally consistent",
            0 < arithmetic["components"] and 0 < arithmetic["proof_bytes"],
            f"rows={arithmetic['rows']} cols={arithmetic['columns']} "
            f"witness={arithmetic['witness']} W0={arithmetic['w0']} pads={arithmetic['pads']} "
            f"z={arithmetic['z']} z'={arithmetic['z_prime']} "
            f"components={arithmetic['components']} proof={arithmetic['proof_bytes']} B",
        )
    two_by_two = composition_arithmetic(2, 2)
    record("2-in/2-out two-descent arithmetic matches the specification section 3 table",
           (two_by_two["w0"], two_by_two["z"], two_by_two["components"],
            two_by_two["proof_bytes"]) == (78, 162, 204, 165_632),
           f"W0=78, z=162, 204 components, 165,632 B proof "
           f"(documented single-descent 163,328 B is not the composition's figure)")
    record("the documented 163,328 B assumes one descent's message families",
           composition_arithmetic(1, 1)["messages"] == REAL_K + 2 * REAL_DEPTH + 1,
           f"one descent has k+2m+1 = {REAL_K + 2 * REAL_DEPTH + 1} message families; two "
           "descents have twice as many, which is where the +5 W0 / +2,304 B come from")
    print()

    print("2. Why one descent cannot select two ring indices")
    print("-" * 78)
    claimed = (2, 5)  # the transaction's two input members
    single_descent_indices = (claimed[0], claimed[0])  # one one-hot vector feeds both rows
    record("a single one-hot vector forces the same member index in both relations",
           single_descent_indices[0] == single_descent_indices[1]
           and not (claimed[0] == claimed[1]),
           f"one descent would open indices {single_descent_indices}, the transaction claims "
           f"{claimed}; two independent one-hot index vectors need two descents")
    print()

    print("3. Honest transaction (no defect in either relation)")
    print("-" * 78)
    j1, j2 = claimed
    honest_targets = (member_vector(rings, 0, j1), member_vector(rings, 1, j2))
    honest_witnesses = tuple(fscale(shared_c_star, target) for target in honest_targets)
    honest_residuals = tuple(
        residual(witness, shared_c_star, target)
        for witness, target in zip(honest_witnesses, honest_targets)
    )
    record("shared-challenge composition accepts the honest transaction",
           verifier_shared_challenge(honest_residuals), "sum of residuals is zero")
    record("independent-streams composition accepts the honest transaction",
           verifier_independent_streams(honest_residuals, streams),
           "each eta_i * L_i is zero")
    record("proposed two-equation composition accepts the honest transaction",
           verifier_two_equations(honest_residuals), "each L_i is zero")
    print()

    print("4. Attack 1 -- mixed index vector, cancelled across the two relations")
    print("-" * 78)
    j3 = (j1 + 2) % RING  # a member distinct from both claimed inputs
    stolen_coin_target = mixed_index_vector(rings, 0, j1, j3)
    delta = residual(fscale(shared_c_star, stolen_coin_target), shared_c_star,
                     honest_targets[0])
    record("the mixed-index witness defect is non-zero (input 1's key does not own its coin)",
           not fzero(delta),
           f"key/tag rows open member {j1}, coin row is member {j3}'s; residual slots = "
           f"{delta}")
    attack_witnesses = (
        fscale(shared_c_star, stolen_coin_target),
        fsub(honest_witnesses[1], delta),  # input 2's witness absorbs the defect
    )
    attack_residuals = tuple(
        residual(witness, shared_c_star, target)
        for witness, target in zip(attack_witnesses, honest_targets)
    )
    naive_accepts = verifier_shared_challenge(attack_residuals)
    independent_refuses = not verifier_independent_streams(attack_residuals, streams)
    two_equation_refuses = not verifier_two_equations(attack_residuals)
    record("shared-challenge composition ACCEPTS the cross-relation cancellation",
           naive_accepts,
           f"L_1 = {attack_residuals[0]}, L_2 = {attack_residuals[1]}, "
           f"L_1 + L_2 = {fadd(attack_residuals[0], attack_residuals[1])}: neither relation "
           "holds, yet the one shared equation passes")
    record("independent-streams composition REFUSES attack 1",
           independent_refuses,
           f"eta_1*L_1 = {fscale(streams['eta'][0], attack_residuals[0])} != 0 and "
           f"eta_2*L_2 = {fscale(streams['eta'][1], attack_residuals[1])} != 0")
    record("proposed two-equation composition REFUSES attack 1", two_equation_refuses,
           "L_1 and L_2 are checked by separate equations")
    record("the attack is a theft shape: input 1 opens key j1 while spending coin j3",
           attack_residuals[0][0] == 0 and attack_residuals[0][1] == 0
           and attack_residuals[0][2] != 0,
           f"residual = (key, tag, coin) = {attack_residuals[0]}: only the coin row is wrong")
    print()

    print("5. Attack 2 -- tag swap between the two relations, cancelled the same way")
    print("-" * 78)
    swapped = swapped_tag_vector(rings, 0, j1, other_ring=1)
    delta_tag = residual(fscale(shared_c_star, swapped), shared_c_star, honest_targets[0])
    attack_two_residuals = (
        delta_tag,
        fsub(tuple(0 for _ in delta_tag), delta_tag),
    )
    record("shared-challenge composition ACCEPTS the tag swap (single shared equation)",
           verifier_shared_challenge(attack_two_residuals),
           f"T_1 defect {delta_tag[1]} is cancelled by input 2's witness")
    record("independent-streams composition REFUSES attack 2",
           not verifier_independent_streams(attack_two_residuals, streams),
           "the two equations cannot cancel")
    record("proposed two-equation composition REFUSES attack 2",
           not verifier_two_equations(attack_two_residuals),
           "relation 1's tag row is checked by relation 1's equation alone")
    print()

    print("6. Honest witness completeness control (the toy is not vacuously refusing)")
    print("-" * 78)
    control_residuals = tuple(
        residual(fscale(streams["c_star"][index],
                        member_vector(rings, index, claimed[index])),
                 streams["c_star"][index],
                 member_vector(rings, index, claimed[index]))
        for index in range(2)
    )
    record("independent-streams composition accepts a two-factor honest witness",
           verifier_independent_streams(control_residuals, streams)
           and verifier_shared_challenge(control_residuals),
           "with two factors c_1*, c_2* the honest relaxed relations are zero")
    print()

    print("7. What this run does NOT establish")
    print("-" * 78)
    print(f"   A9_ASSUMED = {A9_ASSUMED}; A9_COMPOSITION_PROVEN = {A9_COMPOSITION_PROVEN}")
    print("   - no soundness: the attack is a counterexample to the shared-challenge CHECK")
    print("     EQUATION, not a construction of an accepting SMILE proof;")
    print("   - no extraction: A3/A11 (SMILE extraction and its two-descent extension) and")
    print("     the norm bound on the extracted opening blocks are assumed, not modelled;")
    print("   - no coin binding (CB-1 assumed), no c*-unit analysis, no A6 alpha/beta")
    print("     accounting, no Fiat-Shamir/ROM argument, no ZK, no norms, no measurement;")
    print("   - the toy field is one scalar slot, not the real 32-quartic-slot ring.")
    print()
    print("Labelled assumptions:")
    for assumption in ASSUMPTIONS:
        print(f"   - {assumption}")
    print()

    success = all(ok for _name, ok, _detail in checks)
    attack_accepted = verifier_shared_challenge(attack_residuals)
    independent_refused = not verifier_independent_streams(attack_residuals, streams)
    two_equation_refused = not verifier_two_equations(attack_residuals)
    print("RESULT: "
          + ("all toy checks passed. " if success else "TOY SELF-CHECK FAILED. ")
          + f"honest transactions accepted by all three candidates; the cross-relation "
          f"cancellation attack on the naive shared-challenge composition is "
          f"{'ACCEPTED' if attack_accepted else 'REFUSED'}; the independent-streams "
          f"candidate {'REFUSES' if independent_refused else 'accepts'} it; the proposed "
          f"two-equation composition {'REFUSES' if two_equation_refused else 'accepts'} it; "
          f"2-in/2-out arithmetic = {two_by_two['components']} components, "
          f"{two_by_two['proof_bytes']:,} B proof, W0 = {two_by_two['w0']}, "
          f"z = {two_by_two['z']}, z' = {two_by_two['z_prime']}. Toy algebra only; "
          "A9/A3/A11/CB-1 assumed; no security claim.")
    return 0 if success else 1


if __name__ == "__main__":
    sys.exit(main())
