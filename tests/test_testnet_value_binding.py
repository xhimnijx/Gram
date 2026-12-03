"""PLAN P0-1: value binding, fast tests.

The slow, real-cryptography proof that the 10^9-atom forgery is rejected is
`tests/test_testnet_inflation_regression.py` (both backends). This module pins the machinery the
chain and the wallet use, so a regression is caught in the fast gate:

* the public **value shift** is derived deterministically, has the documented shape, and shifting
  by zero is the identity;
* the **adjustment rule** leaves a member that holds the declared value alone and shifts one that
  does not, which is what makes the declared value part of what the proof opens;
* the **chain** derives the statement itself from the ledger (`note_values`) instead of trusting
  a builder's copy, so a peer cannot pick the ring its signature is checked against;
* the **guard rails** that keep the field arithmetic from wrapping: positive, bounded input
  values, bounded output values, and no spend of one key twice;
* the **wire** carries references to the raw pool keys and never the derived statement rings.
"""

from __future__ import annotations

import random

import pytest

from radix_core.candidate_b.lattice import ring
from radix_core.candidate_b.lattice import ring_signature as RS
from radix_core.candidate_b.lattice import setmembership as S
from radix_core.candidate_b.lattice import value_binding as VB
from radix_core.candidate_b.lattice.params import SMILE
from radix_core.candidate_b.lattice.spend import Output
from radix_testnet import chain as C
from radix_testnet import params as P
from radix_testnet.chain import Chain, ChainError
from radix_testnet.tagged import SpendError, TaggedSpend, build_tagged_spend, value_bound

PARAMETERS = P.parameters()


@pytest.fixture(autouse=True)
def stub_proof_codec(monkeypatch):
    """These tests are about the value-binding rules, not lattice arithmetic (see the docstring).

    Stubbed exactly as every other fast ledger harness in this suite does: the signatures are
    placeholder objects and the chain's verifier is a stub, so nothing here claims anything about
    proof soundness -- that is the slow regression module's job.
    """
    monkeypatch.setattr(C, "SIGNATURE_ENCODER", lambda signature: b"")
    monkeypatch.setattr(C, "SIGNATURE_DECODER", lambda blob, depth, rows: None)


def key(fill: int) -> tuple:
    return tuple(tuple([fill] * SMILE.ring_degree) for _ in range(SMILE.matrix_rows))


def synthetic_tag(fill: int) -> tuple:
    return (ring.constant(fill),)


def stub_chain(*, verify=None) -> Chain:
    return Chain(
        parameters=PARAMETERS,
        depth=P.DEPTH,
        verify=verify if verify is not None else (lambda *a, **k: True),
    )


def funded_stub_chain(allocations=None, **kwargs) -> Chain:
    chain = stub_chain(**kwargs)
    chain.genesis(allocations if allocations is not None else [(key(1), 4_000)])
    return chain


def a_spend(chain: Chain, *, value_in: int = 1_000, fee: int = 10, tag_fill: int = 1,
            source: tuple | None = None) -> tuple[TaggedSpend, tuple]:
    """A balanced spend over a real ring from `chain`'s pool, with a caller-chosen claim."""
    source = key(1) if source is None else source
    indices = (tuple(chain.ring_for(source, random.Random(5))),)
    ring_keys = tuple(chain.pool[position] for position in indices[0])
    spend = TaggedSpend(
        anchor=chain.anchor,
        input_values=(value_in,),
        rings=(ring_keys,),
        outputs=(Output(key=key(2), value=value_in - fee),),
        fee=fee,
        signatures=(None,),
        tags=(synthetic_tag(tag_fill),),
    )
    return spend, indices


# ---------------------------------------------------------------- the shift itself


def test_the_shift_is_deterministic_and_has_the_shape_of_a_key():
    shift = VB.shift()
    assert shift == VB.shift()
    assert len(shift) == SMILE.matrix_rows
    assert all(len(poly) == SMILE.ring_degree for poly in shift)
    assert all(0 <= coefficient < SMILE.modulus for poly in shift for coefficient in poly)


def test_a_zero_shift_is_the_identity_and_a_nonzero_shift_is_not():
    subject = key(7)
    assert VB.adjusted(subject, 0) == subject
    assert VB.adjusted(subject, -1_000) != subject
    assert VB.adjusted(subject, -1_000) == VB.adjusted(subject, -1_000)


def test_the_shift_is_scalar_multiplication_of_the_public_vector():
    """`adjusted(key, d)` is `key + d*g` coefficient by coefficient, not some other map."""
    subject = key(3)
    shift = VB.shift()
    adjusted = VB.adjusted(subject, -1_000)
    expected = tuple(
        tuple((a + (-1_000 % SMILE.modulus) * b) % SMILE.modulus for a, b in zip(poly, base))
        for poly, base in zip(subject, shift)
    )
    assert adjusted == expected


def test_the_shift_is_domain_separated_from_the_other_derivations():
    """A value shift that collided with a key or a matrix would be a protocol bug."""
    shift = VB.shift()
    assert shift != tuple(ring.sample_uniform(random.Random(1)) for _ in range(SMILE.matrix_rows))
    # It is a pure function of the parameters: changing q changes the stream.
    from radix_core.candidate_b.lattice.params import SMILE_SPLIT

    assert VB.shift(SMILE_SPLIT) != shift


def test_the_maximum_atom_is_below_half_the_modulus_and_above_the_supply_cap():
    assert 0 < C.MAX_ATOM < SMILE.modulus // 2 + 1
    assert C.MAX_ATOM < SMILE.modulus
    assert C.SUPPLY_CAP_ATOMS < C.MAX_ATOM, (
        "the supply cap must fit inside the range the value binding is sound over"
    )


# ------------------------------------------------------------ the adjustment rule


def test_a_member_holding_the_value_is_unchanged_and_others_are_shifted():
    subject = key(4)
    classes = VB.value_classes([(subject, 4_000)])
    assert VB.adjust_ring((subject,), 4_000, classes)[0] == subject
    assert VB.adjust_ring((subject,), 1_000, classes)[0] == VB.adjusted(subject, -1_000)


def test_a_member_with_no_note_is_shifted_and_never_matches_a_raw_key():
    decoy = key(5)
    classes = VB.value_classes([])
    adjusted = VB.adjust_ring((decoy,), 4_000, classes)[0]
    assert adjusted != decoy


def test_adjust_ring_requires_one_value_per_ring():
    with pytest.raises(VB.ValueBindingError):
        VB.adjust_rings(((),), (1, 2), {})


def test_adjust_ring_refuses_to_guess_without_the_ledger():
    """The value classes are consensus: there is no default that silently proves the raw ring."""
    with pytest.raises(VB.ValueBindingError):
        VB.adjust_ring((key(1),), 1_000, None)


def test_the_class_row_removes_the_witness_for_a_wrong_value():
    """What the prover's pre-flight check sees, without paying for a proof.

    P0-1b: the proved matrix is `[A; A'; 0]`, so the last component of `M * secret` is always the
    zero polynomial. For the honest value the ledger stamps the real member with 0 on that row and
    the two agree; for any other value it stamps 1 and they cannot agree -- the member is simply
    not in the image of M. That inequality is the check `setmembership._prove_once` performs, and
    it is why `build_tagged_spend` refuses the forged spend before sampling a mask.
    """
    secret, public = RS.keygen(PARAMETERS, random.Random(17))
    tag = RS.tag_of(PARAMETERS, secret)
    expected = tuple(ring.dot(row, secret) for row in PARAMETERS.extended)
    zero, one = (0,) * 128, (1,) + (0,) * 127

    honest_bits = VB.class_components((public,), 4_000, VB.value_classes([(public, 4_000)]))
    assert honest_bits[0][0] == zero
    assert public + tag + honest_bits[0] == expected

    forged_bits = VB.class_components(
        (public,), 1_000_000_000, VB.value_classes([(public, 4_000)])
    )
    assert forged_bits[0][0] == one
    assert public + tag + forged_bits[0] != expected


# ------------------------------------------------------------- the chain's use of it


def test_the_chain_derives_the_statement_from_the_ledger_not_from_the_spend():
    """A spend's own `proof_rings` are ignored: the chain rebuilds the statement it verifies."""
    chain = funded_stub_chain()
    spend, indices = a_spend(chain, value_in=1_000)
    tampered = TaggedSpend(
        anchor=spend.anchor,
        input_values=spend.input_values,
        rings=spend.rings,
        outputs=spend.outputs,
        fee=spend.fee,
        signatures=spend.signatures,
        tags=spend.tags,
        # A hostile builder's idea of the statement: the raw ring, so an unadjusted proof
        # would verify. The chain must not look at this field.
        proof_rings=spend.rings,
    )
    seen: list = []
    chain.verify = lambda parameters, candidate: (seen.append(candidate), True)[1]
    chain.submit(tampered, indices)
    candidate = seen[-1]
    expected = value_bound(spend, chain.note_values()).rings
    assert candidate.rings == expected
    assert candidate.proof_rings is None


def test_the_value_bound_statement_stamps_every_member_with_its_class():
    """The chain's statement: 0 for a member the ledger records at the declared value, 1 otherwise.

    No key is altered -- P0-1b alters the *statement*, not the ring -- so the ring references stay
    exactly what the wire carried, and the filter lives in the extra component.
    """
    chain = funded_stub_chain()
    source = key(1)
    spend, _indices = a_spend(chain, value_in=1_000, source=source)
    bound = value_bound(spend, chain.note_values())
    assert bound.rings == spend.rings, "P0-1b must not rewrite the ring references"
    real = spend.rings[0].index(source)
    zero, one = (0,) * 128, (1,) + (0,) * 127
    # The source was funded at 4,000 and this spend declares 1,000, so its component is 1: it does
    # not hold the value it claims. `a_spend` is only accepted because the stub verify is lax.
    assert bound.class_bits[0][real][0] == one
    assert all(bits[0] == one for index, bits in enumerate(bound.class_bits[0]) if index != real)
    assert len(bound.class_bits[0]) == C.DECOYS
    del zero


def test_the_note_values_map_is_a_projection_of_the_ledger():
    chain = funded_stub_chain([(key(1), 4_000), (key(1), 1_000), (key(2), 7)])
    classes = chain.note_values()
    assert classes[key(1)] == {4_000, 1_000}
    assert classes[key(2)] == {7}
    assert key(3) not in classes


# ------------------------------------------------------------------- guard rails


def test_one_key_cannot_be_spent_twice_in_one_spend():
    chain = funded_stub_chain()
    source = key(1)
    indices = (tuple(chain.ring_for(source, random.Random(5))),) * 2
    spend = TaggedSpend(
        anchor=chain.anchor,
        input_values=(4_000, 4_000),
        rings=indices,
        outputs=(Output(key=key(2), value=7_990),),
        fee=10,
        signatures=(None, None),
        tags=(synthetic_tag(1), synthetic_tag(1)),
    )
    with pytest.raises(ChainError, match="same tag twice"):
        chain._check_spend(spend)


@pytest.mark.parametrize(
    "input_values, message",
    [((0,), "outside \\(0, MAX_ATOM\\)"), ((C.MAX_ATOM,), "outside \\(0, MAX_ATOM\\)"),
     ((C.MAX_ATOM + 1,), "outside \\(0, MAX_ATOM\\)")],
)
def test_an_input_value_outside_the_bound_is_refused(input_values, message):
    chain = funded_stub_chain()
    spend, _indices = a_spend(chain, value_in=1_000)
    spend = TaggedSpend(
        anchor=spend.anchor,
        input_values=input_values,
        rings=spend.rings,
        outputs=(Output(key=key(2), value=input_values[0] - 10),),
        fee=10,
        signatures=spend.signatures,
        tags=spend.tags,
    )
    with pytest.raises(ChainError, match=message):
        chain._check_spend(spend)


def test_an_output_value_outside_the_bound_is_refused():
    chain = funded_stub_chain()
    spend, _indices = a_spend(chain, value_in=1_000)
    bad = TaggedSpend(
        anchor=spend.anchor,
        input_values=spend.input_values,
        rings=spend.rings,
        outputs=(Output(key=key(2), value=-1), Output(key=key(3), value=991)),
        fee=10,
        signatures=spend.signatures,
        tags=spend.tags,
    )
    with pytest.raises(ChainError, match="outside \\[0, MAX_ATOM\\)"):
        chain._check_spend(bad)


def test_genesis_refuses_an_allocation_outside_the_bound():
    chain = stub_chain()
    with pytest.raises(ChainError, match="outside \\[0, MAX_ATOM\\)"):
        chain.genesis([(key(1), C.MAX_ATOM + 1)])


# ------------------------------------------------------------------- the wire


def test_the_wire_references_raw_rings_and_never_carries_the_statement():
    chain = funded_stub_chain()
    spend, indices = a_spend(chain, value_in=1_000)
    bound = TaggedSpend(
        anchor=spend.anchor,
        input_values=spend.input_values,
        rings=spend.rings,
        outputs=spend.outputs,
        fee=spend.fee,
        signatures=spend.signatures,
        tags=spend.tags,
        proof_rings=value_bound(spend, chain.note_values()).rings,
    )
    payload = C.spend_to_wire(bound, indices)
    assert "proof_rings" not in payload
    assert payload["ring_key_hashes"][0] == [
        C.b64url_encode(C.ring_key_reference(member)) for member in spend.rings[0]
    ]
    rebuilt, _ = C.spend_from_wire(payload, chain.pool, chain.depth, chain.rows)
    assert rebuilt.proof_rings is None
    assert rebuilt.rings == spend.rings


def test_a_retired_envelope_version_is_refused_by_name():
    chain = funded_stub_chain()
    spend, indices = a_spend(chain, value_in=1_000)
    payload = dict(C.spend_to_wire(spend, indices), v=C.ENVELOPE_V3)
    with pytest.raises(ChainError, match="retired"):
        C.spend_from_wire(payload, chain.pool, chain.depth, chain.rows)


def test_the_builder_binds_the_declared_value_when_it_is_given_the_ledger():
    """No proof is produced here: the pre-flight check is what this pins.

    P0-1b: `build_tagged_spend` looks the declared value up in the anchor ledger's classes before it
    builds anything, and refuses by name when the key being spent does not hold it. That is an
    earlier and clearer failure than the proof system's own "does not open" -- the spender learns
    *why* rather than that a lattice check failed -- and it is the cheap half of the guarantee the
    slow regressions check through the real verifier.
    """
    secret, public = RS.keygen(PARAMETERS, random.Random(23))
    chain = stub_chain()
    chain.genesis([(public, 4_000)])
    indices = (tuple(chain.ring_for(public, random.Random(1))),)
    ring_keys = tuple(chain.pool[position] for position in indices[0])

    from radix_testnet import prover

    original = prover.BACKEND
    prover.set_backend("python")
    try:
        with pytest.raises(SpendError, match="does not hold the value this spend declares"):
            build_tagged_spend(
                PARAMETERS,
                secrets=(secret,),
                publics=(public,),
                rings=(ring_keys,),
                input_values=(1_000_000_000,),
                outputs=(Output(key=key(2), value=1_000_000_000 - 10),),
                fee=10,
                anchor=chain.anchor,
                rng=random.Random(3),
                note_values=chain.note_values(),
            )
    finally:
        prover.set_backend(original.value)
