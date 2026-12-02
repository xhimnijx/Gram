"""The slot-domain set matrix (``docs/PROOF-BUDGET.md`` section 3.1, lever 1).

``setmembership._set_matrix`` used to build every entry as
``slots(neg(mul(c', pk)))``. ``mul`` itself runs the quartic CRT: slot transform ->
32 quartic products -> glue back to coefficient form. The caller then negated the
coefficients and called ``slots`` again, so it paid for the transform, the glue and
a second transform to store the slot vector it had started from.

The replacement computes ``(-slots(c')) (.) slots(pk)`` directly. That is only a
legitimate optimisation if the quartic slot map really is a ring isomorphism, so the
tests below check the actual functions:

* the homomorphism ``slots(a*b) == slots(a) (.) slots(b)`` and
  ``slots(-a) == -slots(a)``, on both the CRT modulus and the NTT modulus;
* the legacy chain and the slot-domain chain agree **coefficient for coefficient**
  for random inputs, through the production ``_set_matrix``;
* the full ``P`` matrix is locked by a sha256 captured from the pre-optimisation
  implementation at HEAD (constant challenge ``c' = 1``), and the build performs no
  ``ring.mul`` calls at all.

Nothing here asserts a proof-format change, because the change makes none: the
integers are identical, so the prover and verifier see exactly what they saw before.
"""

import hashlib
import random

import pytest

from radix_core.candidate_b.lattice import params, ring, setmembership as S, subring

P_ = params.SMILE
P_SPLIT = params.SMILE_SPLIT
DEPTH = 2

#: sha256 over the full P matrix of ``_fixed_statement()`` with ``c' = (1, ...)``:
#: 128 rows x 1,024 columns of quartic residues, 4-byte little-endian, row major.
#: Recorded from the pre-optimisation implementation before ``_set_matrix`` was
#: changed to the slot-domain construction. A single differing integer changes it.
GOLDEN_DIGEST = "7c9b798ea86bdff0fa61798cdb37b485c0bacb364746615b42c9320f8acc08cd"

#: The legacy construction, word for word as HEAD had it. This is the oracle the
#: optimised path must equal; it is kept only for the equality tests.
def _legacy_entry(c_prime, key_component, p=P_):
    return subring.slots(ring.neg(ring.mul(c_prime, key_component, p), p), p)


def _fixed_statement() -> S.Statement:
    """A deterministic depth-2 statement at the full 1,024-member ring.

    The sampling order (matrix first, then the ring keys) is the order the golden
    digest was captured with; changing it changes the digest, which is the point.
    """
    rng = random.Random(15)
    matrix = tuple(
        tuple(ring.sample_uniform(rng, P_) for _ in range(P_.matrix_cols))
        for _ in range(P_.matrix_rows)
    )
    keys = tuple(
        tuple(ring.sample_uniform(rng, P_) for _ in range(P_.matrix_rows))
        for _ in range(1024)
    )
    return S.Statement(matrix=matrix, keys=keys, depth=DEPTH)


def _digest(matrix) -> str:
    md = hashlib.sha256()
    for row in matrix:
        for entry in row:
            for value in entry:
                md.update(int(value).to_bytes(4, "little"))
    return md.hexdigest()


def _random_challenge(seed: int):
    rng = random.Random(seed)
    return tuple(rng.choice((-1, 0, 1)) % P_.modulus for _ in range(P_.ring_degree))


@pytest.fixture(scope="module")
def built():
    """The fixed statement and one matrix per fixed challenge, built once.

    ``ring.MUL_COUNT`` is reset immediately before each build: the whole point of the
    lever is that the hot path costs zero ``ring.mul`` calls (it used to cost 4,096
    for this shape), so the measurement is part of the fixture.
    """
    statement = _fixed_statement()
    challenges = ((1,) * P_.ring_degree, _random_challenge(17))
    matrices = []
    counts = []
    for c_prime in challenges:
        ring.reset_mul_count()
        matrices.append(S._set_matrix(c_prime, statement, P_))
        counts.append(ring.MUL_COUNT)
    return statement, challenges, tuple(matrices), tuple(counts)


# --------------------------------------------------------------------------- identity


@pytest.mark.parametrize("p", [P_, P_SPLIT], ids=["crt-modulus", "ntt-modulus"])
def test_the_quartic_slot_map_is_a_ring_homomorphism(p):
    """slots(a*b) == slots(a) (.) slots(b): the entire justification for lever 1.

    Runs at ``SMILE`` (no 256th root of unity, so ``ring.mul`` goes through the
    quartic CRT) and at ``SMILE_SPLIT`` (where it goes through the NTT), because the
    slot map is the object being moved and it must not care which product was used.
    """
    rng = random.Random(202)
    pairs = (
        (ring.zero(p), ring.zero(p)),
        (ring.constant(1, p), ring.sample_uniform(rng, p)),
        (ring.sample_small(rng, p), ring.sample_small(rng, p)),
        (ring.sample_uniform(rng, p), ring.sample_uniform(rng, p)),
        (ring.sample_uniform(rng, p), ring.zero(p)),
    )
    for left, right in pairs:
        product = ring.mul(left, right, p)
        assert subring.slots(product, p) == subring.slot_multiply(
            subring.slots(left, p), subring.slots(right, p), p
        )
    assert len(subring.slots(ring.sample_uniform(rng, p), p)) == S.SLOTS


@pytest.mark.parametrize("p", [P_, P_SPLIT], ids=["crt-modulus", "ntt-modulus"])
def test_negation_commutes_with_the_slot_map(p):
    """slots(-a) is the coefficientwise negation of slots(a), so no glue is needed."""
    rng = random.Random(203)
    for _ in range(3):
        value = ring.sample_uniform(rng, p)
        expected = tuple(
            tuple((-coefficient) % p.modulus for coefficient in residue)
            for residue in subring.slots(value, p)
        )
        assert subring.slots(ring.neg(value, p), p) == expected


# ------------------------------------------------- legacy equality, coefficient for coefficient


@pytest.mark.parametrize("p", [P_, P_SPLIT], ids=["crt-modulus", "ntt-modulus"])
def test_the_slot_domain_chain_equals_the_legacy_chain_for_random_inputs(p):
    """The exact substitution made by ``_set_matrix``: identical integers, random c' and key."""
    rng = random.Random(204)
    for _ in range(4):
        c_prime = tuple(rng.choice((-1, 0, 1)) % p.modulus for _ in range(p.ring_degree))
        key_component = ring.sample_uniform(rng, p)
        challenge = tuple(
            tuple((-value) % p.modulus for value in residue)
            for residue in subring.slots(c_prime, p)
        )
        modern = subring.slot_multiply(
            challenge, subring.slots(key_component, p), p
        )
        legacy = _legacy_entry(c_prime, key_component, p)
        assert modern == legacy
        assert [len(residue) for residue in modern] == [4] * S.SLOTS


def test_the_optimised_set_matrix_equals_the_legacy_construction(built):
    """Every sampled entry of the production ``_set_matrix`` matches the legacy oracle.

    The challenge is the random ternary one in ``challenges[1]``, so the comparison
    exercises general quartic products rather than multiplication by one. The rest of
    the matrix is locked by the golden digest test below.
    """
    statement, challenges, matrices, _counts = built
    c_prime = challenges[1]
    matrix = matrices[1]
    picker = random.Random(205)
    for key_index in picker.sample(range(1024), 8):
        key = statement.keys[key_index]
        for component in range(P_.matrix_rows):
            expected = _legacy_entry(c_prime, key[component], P_)
            actual = tuple(
                matrix[component * S.SLOTS + slot][key_index] for slot in range(S.SLOTS)
            )
            assert actual == expected, f"entry mismatch at key {key_index}, component {component}"


# ------------------------------------------------------------------- locked full matrix


def test_the_full_set_matrix_is_the_matrix_captured_at_head(built):
    """Full coefficient-for-coefficient lock of the fixed 128 x 1,024 matrix."""
    _statement, _challenges, matrices, _counts = built
    assert len(matrices[0]) == P_.matrix_rows * S.SLOTS
    assert all(len(row) == 1024 for row in matrices[0])
    assert all(len(entry) == 4 for row in matrices[0] for entry in row)
    assert all(
        0 <= value < P_.modulus for row in matrices[0] for entry in row for value in entry
    )
    assert _digest(matrices[0]) == GOLDEN_DIGEST


def test_the_set_matrix_no_longer_costs_ring_multiplications(built):
    """The lever: 4,096 ``mul`` calls became 0 for this shape (5,120 at rows = 5)."""
    _statement, _challenges, _matrices, counts = built
    assert counts == (0, 0)
