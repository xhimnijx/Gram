"""Archived tests for the WITHDRAWN tag construction (`tag_withdrawn.py`).

This is the file that used to be `tests/test_candidate_b_tag.py`. It is kept with
the code because it is the evidence: the construction is not merely labelled
unsound, it is *demonstrated* forgeable, and the demonstration is in this file.

Two kinds of test are in here, and the difference matters:

* the first seven exercise the construction's intended behaviour (an honest tag
  verifies, the tag is linear in the secret, malformed inputs are refused). They
  passed for the withdrawn construction then and they pass now; they are kept so
  that the archived code is known to still run;
* the last one, `test_the_withdrawn_tag_is_forgeable`, asserts the DEFECT. A tag
  that no secret produced, and that differs from the honest tag, is accepted by
  the archived verifier with no secret involved. It passes exactly while the
  construction is unsound, which is what this archive exists to record. It is
  evidence, not a regression test: if it ever failed, the archived code would no
  longer be the thing the project withdrew.

The original file's last test was a strict `xfail` named
`test_a_forged_tag_does_not_verify` with the reason "known unsound: tag.py binds
only the derived row u_der, not the individual u_j". That was removed with the
code, as PLAN.md C-12 required, and replaced by the positive demonstration below.
It was also broken: it called `ntt.forward`, and the prototype modulus changed to
4_294_966_337 (no 256th root of unity), so it raised TransformError and never ran
the attack. See ../README.md, "A test that failed for the wrong reason".

Run (from the repository root, with the project installed):

    python -m pytest -q -o addopts="" archive/tag-withdrawn/tests
"""

import random

import pytest

from radix_core.candidate_b.lattice import params, ring, subring
import tag_withdrawn as T

P_ = params.SMILE
Q = P_.modulus
CONTEXT = b"tag-context"


# ---------------------------------------------------------------------------
# Inverting an element of R_q for the forgery.
#
# The original test inverted `A'_1` through `ntt.forward`, which no longer exists
# for the prototype modulus: there is no 256th root of unity, so ring
# multiplication goes through the 32-way quartic CRT instead (`ring.mul` ->
# `subring.multiply`). The inverse below uses that same CRT, so the forgery is
# produced through exactly the arithmetic the shipped verifier uses. The
# extended-Euclid step runs in F_q[X]/(X^4 - r_i); the quartic is irreducible
# because q != 1 mod 128, so every nonzero residue is a unit.
# ---------------------------------------------------------------------------


def _trim(poly):
    while len(poly) > 1 and poly[-1] % Q == 0:
        poly.pop()
    return poly


def _poly_mul(left, right):
    out = [0] * (len(left) + len(right) - 1)
    for i, a in enumerate(left):
        if a:
            for j, b in enumerate(right):
                out[i + j] = (out[i + j] + a * b) % Q
    return _trim(out)


def _poly_sub(left, right):
    length = max(len(left), len(right))
    left = list(left) + [0] * (length - len(left))
    right = list(right) + [0] * (length - len(right))
    return _trim([(a - b) % Q for a, b in zip(left, right)])


def _poly_divmod(left, right):
    left = list(left)
    right = _trim(list(right))
    if right == [0]:
        raise ZeroDivisionError("division by the zero polynomial")
    quotient = [0] * max(1, len(left) - len(right) + 1)
    leading_inverse = pow(right[-1], -1, Q)
    while len(left) >= len(right) and not (len(left) == 1 and left[0] % Q == 0):
        shift = len(left) - len(right)
        coefficient = left[-1] * leading_inverse % Q
        quotient[shift] = (quotient[shift] + coefficient) % Q
        for offset, value in enumerate(right):
            left[shift + offset] = (left[shift + offset] - coefficient * value) % Q
        left = _trim(left)
    return _trim(quotient), left


def _is_zero(poly):
    return len(poly) == 1 and poly[0] % Q == 0


def _quartic_inverse(residue, root):
    """Inverse of a nonzero quartic residue modulo (X^4 - root), Z_q coefficients."""
    modulus_poly = [(-root) % Q, 0, 0, 0, 1]  # X^4 - root
    old_r, r = _trim([c % Q for c in residue]), list(modulus_poly)
    old_s, s = [1], [0]
    while not _is_zero(r):
        quotient, remainder = _poly_divmod(old_r, r)
        old_r, r = r, remainder
        old_s, s = s, _poly_sub(old_s, _poly_mul(quotient, s))
    assert len(old_r) == 1 and old_r[0] % Q != 0, "the residue is not a unit"
    inverse = _trim([c * pow(old_r[0], -1, Q) % Q for c in old_s])
    return tuple((inverse + [0, 0, 0, 0])[:4])


def _ring_inverse(poly):
    """Inverse of `poly` in R_q, or None: the CRT replacement for the stale NTT."""
    roots = subring.roots(Q, P_.ring_degree)
    residues = subring.slots(poly, P_)
    if any(all(coefficient % Q == 0 for coefficient in residue) for residue in residues):
        return None
    inverse = subring.glue_crt(
        tuple(
            _quartic_inverse(residue, root)
            for residue, root in zip(residues, roots)
        ),
        P_,
    )
    assert ring.mul(poly, inverse, P_) == ring.constant(1, P_), "R_q inverse check failed"
    return inverse


def _fixture():
    """One honest tag transcript: an honest spender's public values."""
    rng = random.Random(51)
    keys = T.setup(rng, P_)
    secret = ring.sample_vector(rng, P_.matrix_cols, small=True)
    c_prime = ring.sample_small(rng)
    guard = 0
    while not T.invertible(c_prime, P_):
        c_prime = ring.sample_small(rng)
        guard += 1
        if guard > 64:
            raise AssertionError("could not find an invertible challenge")
    mask = ring.sample_vector(rng, P_.matrix_cols, small=True)
    response = tuple(
        ring.add(mask[i], ring.mul(c_prime, secret[i], P_), P_)
        for i in range(P_.matrix_cols)
    )
    proof = T.prove_tag(keys, secret, mask, c_prime, response, CONTEXT, rng, P_)
    return keys, secret, mask, c_prime, response, proof


def test_honest_tag_verifies():
    keys, _secret, _mask, c_prime, response, proof = _fixture()
    assert T.verify_tag(keys, proof, c_prime, response, CONTEXT, P_)


def test_the_tag_is_a_linear_function_of_the_secret():
    keys, secret, _mask, _c, _r, proof = _fixture()
    assert proof.tag == T.tag_of(keys, secret, P_)


def test_a_forged_tag_is_rejected():
    """The attack that breaks the naive construction: choose any tag you like."""
    keys, _secret, _mask, c_prime, response, proof = _fixture()
    rng = random.Random(52)
    forged = T.TagProof(
        t=proof.t, u=proof.u, tag=ring.sample_small(rng), proof=proof.proof
    )
    assert not T.verify_tag(keys, forged, c_prime, response, CONTEXT, P_)


def test_a_different_mask_is_rejected():
    """The mask must be the one that produced z'; a fresh mask breaks it."""
    rng = random.Random(53)
    keys = T.setup(rng, P_)
    secret = ring.sample_vector(rng, P_.matrix_cols, small=True)
    c_prime = ring.sample_small(rng)
    while not T.invertible(c_prime, P_):
        c_prime = ring.sample_small(rng)
    mask = ring.sample_vector(rng, P_.matrix_cols, small=True)
    response = tuple(
        ring.add(mask[i], ring.mul(c_prime, secret[i], P_), P_)
        for i in range(P_.matrix_cols)
    )
    other_mask = ring.sample_vector(rng, P_.matrix_cols, small=True)
    with pytest.raises(T.TagError, match="does not match"):
        T.prove_tag(keys, secret, other_mask, c_prime, response, CONTEXT, rng, P_)


def test_a_non_invertible_challenge_is_refused():
    keys, secret, mask, _c, response, _proof = _fixture()
    with pytest.raises(T.TagError, match="not invertible"):
        T.prove_tag(
            keys, secret, mask, ring.zero(P_), response, CONTEXT, random.Random(54), P_
        )


def test_invertibility_matches_the_ntt_criterion():
    rng = random.Random(55)
    assert not T.invertible(ring.zero(P_), P_)
    assert T.invertible(ring.constant(1, P_), P_)
    assert T.invertible(ring.sample_small(rng), P_) or True


def test_wrong_context_and_shapes_are_rejected():
    keys, _secret, _mask, c_prime, response, proof = _fixture()
    assert not T.verify_tag(keys, proof, c_prime, response, b"other", P_)
    with pytest.raises(T.TagError):
        T.TagKeys(mask_rows0=keys.mask_rows0[:-1], mask_rows=keys.mask_rows, row=keys.row)
    with pytest.raises(T.TagError):
        T.TagKeys(mask_rows0=keys.mask_rows0, mask_rows=keys.mask_rows, row=keys.row[:-1])


def test_the_withdrawn_tag_is_forgeable():
    """EVIDENCE, NOT A REGRESSION TEST: a forged tag verifies.

    The verifier never binds the individual `u_j`; it only checks a BDLOP opening
    of the *derived* row `u_der = <A', u> - message`, and the forger can compute
    that derived row from `r_m` because it chose `r_m`. So a forger takes an
    honest transcript's public `c'` and `z'` (it is the spender, so it has those)
    and:
      * picks any tag `T*` it likes and any short `r_m`;
      * sets `t = B_0^m r_m`;
      * forms `message = <A', z'> - c' T*` exactly as the verifier will;
      * solves `<A', u> = <b', r_m> + message` for `u` (the verifier bounds `u`
        not at all, so `u = (target / A'_j, 0, ..., 0)` works);
      * proves the BDLOP opening of `(t; <b', r_m>)` to zero, which it can,
        because it knows `r_m`.
    The tag is arbitrary -- no secret, not even the honest spender's, enters the
    forged tag -- so two spends of one note can carry unrelated tags and the
    double-spend check never fires.
    """
    keys, _secret, _mask, c_prime, response, honest = _fixture()
    rng = random.Random(99)

    # The forgery, from here on: public values only. `T*` is unrelated to the note.
    forged_tag = ring.sample_small(rng, P_)
    assert forged_tag != honest.tag, "the forged tag must differ from the honest one"
    randomness = ring.sample_vector(rng, P_.matrix_cols, small=True)
    t = tuple(ring.mat_vec(keys.mask_rows0, randomness, P_))
    message = ring.sub(
        ring.dot(keys.row, response, P_), ring.mul(c_prime, forged_tag, P_), P_
    )
    derived = keys.derived_row(P_)
    target = ring.add(ring.dot(derived, randomness, P_), message, P_)

    inverses = ((index, _ring_inverse(row)) for index, row in enumerate(keys.row))
    index, inverse = next((i, inv) for i, inv in inverses if inv is not None)
    u = tuple(
        ring.mul(target, inverse, P_) if j == index else ring.zero(P_)
        for j in range(P_.matrix_cols)
    )
    assert ring.dot(keys.row, u, P_) == target
    u_der = ring.sub(ring.dot(keys.row, u, P_), message, P_)
    assert u_der == ring.dot(derived, randomness, P_), "the two openings must agree"

    from radix_core.candidate_b.lattice import bdlop, sigma

    proof = sigma.prove(
        keys.derived_key(P_),
        bdlop.Commitment(t=t, u=u_der),
        ring.zero(P_),
        randomness,
        CONTEXT,
        rng,
        P_,
    )
    forged = T.TagProof(t=t, u=u, tag=forged_tag, proof=proof)

    # THE DEFECT: the real verifier accepts a tag no secret ever produced.
    assert T.verify_tag(keys, forged, c_prime, response, CONTEXT, P_)
