"""The value-binding forgery, pinned as FIXED: it cannot be built and cannot verify.

**This file used to assert the opposite.** Until 2026-12-03 it was
`tests/test_known_broken_value_binding.py`, and it asserted that the forged spend SUCCEEDED: 999,999,999
atoms created from a 1-atom note, accepted by the real verifier and by `Chain.submit`/`Chain.mine`,
with `total_supply()` still reporting `consistent: true`. That was the honest thing to do at the time
-- a vulnerability that is real must be visible, not xfailed -- and its flip instruction said to
invert this file when the binding was fixed.

It is fixed by P0-1b (`docs/DECISIONS.md` D14, `docs/VALUE-BINDING.md`): the proved matrix is
`M = [A; A'; 0]`, and each ring member carries a component on the zero row -- 0 when the anchor
ledger records a note of the declared value under it, 1 otherwise. `(M w)`'s last component is 0 for
every witness, so a member stamped 1 is **not in the image of M at all**: no witness exists, short or
long, and not because inversion is hard.

What this file pins now, cheaply (no proof is computed):

1. the prover refuses to open a member that the ledger does not record at the declared value --
   the identity the old attack relied on is only satisfiable if the attacker lies about the ledger;
2. the builder refuses the declaration by name before doing any proof work;
3. the class component is a pure function of the anchor ledger, so a peer cannot supply it.

The expensive end -- a genuine proof made over the attacker's own lying statement, refused by the
real verifier under both backends -- is `tests/test_testnet_inflation_regression.py`.

The original finding, kept because it is the reason the construction was rebuilt:
`docs/VALUE-BINDING-REVIEW.md`.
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
from radix_testnet import prover, tagged as T

ZERO = (0,) * 128
ONE = (1,) + (0,) * 127


def _world():
    """A chain where the attacker's key holds ONE atom, and a ring containing it."""
    prover.set_backend("python")
    parameters = P.parameters()
    s = ring.sample_vector(random.Random(20261203), SMILE.matrix_cols, small=True)
    attacker_public = tuple(ring.dot(row, s) for row in P.parameters().matrix)
    recipient_secret, recipient_public = RS.keygen(parameters, random.Random(12))

    chain = C.Chain(parameters=parameters, depth=P.DEPTH)
    chain.genesis([(attacker_public, 1)])
    indices = (tuple(chain.ring_for(attacker_public, random.Random(21))),)
    ring_keys = tuple(chain.pool[i] for i in indices[0])
    return parameters, s, attacker_public, recipient_public, chain, ring_keys, indices


def test_no_witness_exists_for_a_member_the_ledger_does_not_record_at_that_value():
    """The attack needs a member whose class component is 0. For a non-holder, there is none.

    This is the exact inverse of the old break: the attacker used to compute `P = A*s + g*V` so the
    verifier's derivation handed back `A*s`. Now the component comes from the ledger, the attacker's
    key holds one atom, and asking the prover to open it at 10^9 asks for a witness of a statement
    that has none.
    """
    parameters, s, attacker_public, _recipient, chain, ring_keys, _indices = _world()
    declared = 1_000_000_000
    bits = VB.class_components(ring_keys, declared, chain.note_values())
    own = ring_keys.index(attacker_public)
    assert bits[own][0] == ONE, "the attacker's key does not hold the declared value"

    message = T.SP._message(
        chain.anchor, (declared,), (Output(key=_recipient, value=declared - 1),), 1, None
    )
    with pytest.raises(S.SetMembershipError, match="does not open"):
        RS.sign_tagged(
            parameters, s, attacker_public, ring_keys, message, random.Random(31), class_bits=bits
        )


def test_the_builder_refuses_the_declaration_by_name():
    """A wallet wired to the ledger never gets as far as sampling a mask."""
    parameters, s, attacker_public, recipient_public, chain, ring_keys, _indices = _world()
    declared = 1_000_000_000
    with pytest.raises(T.SpendError, match="does not hold the value this spend declares"):
        T.build_tagged_spend(
            parameters,
            secrets=(s,),
            publics=(attacker_public,),
            rings=(ring_keys,),
            input_values=(declared,),
            outputs=(Output(key=recipient_public, value=declared - 1),),
            fee=1,
            anchor=chain.anchor,
            rng=random.Random(31),
            note_values=chain.note_values(),
        )


def test_the_class_component_is_a_function_of_the_ledger_only():
    """A peer cannot choose its own statement: the components are derived from the anchor state."""
    parameters, _s, attacker_public, _recipient, chain, ring_keys, _indices = _world()
    classes = chain.note_values()
    honest = VB.class_components(ring_keys, 1, classes)
    # The attacker's key holds exactly one atom, so declaring 1 is honest: component 0.
    own = ring_keys.index(attacker_public)
    assert honest[own][0] == ZERO
    # Every other member is stamped 1, because the ledger records nothing for them.
    assert all(bits[0] == ONE for index, bits in enumerate(honest) if index != own)

    # The same call with the ledger's map is the only way to obtain components; a forged map has to
    # come from somewhere, and `value_bound` always rebuilds it from the chain's own notes.
    bound = T.value_bound(
        T.TaggedSpend(
            anchor=chain.anchor,
            input_values=(1,),
            rings=(ring_keys,),
            outputs=(Output(key=_recipient, value=0),),
            fee=1,
            signatures=(None,),
            tags=((ZERO,) * SMILE.matrix_rows,),
        ),
        classes,
    )
    assert bound.class_bits is not None
    assert bound.class_bits[0][own][0] == ZERO
