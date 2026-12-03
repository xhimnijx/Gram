"""P0-1 is BROKEN. This test demonstrates the key-injection forgery, and asserts that it SUCCEEDS.

**This test is a pin on a vulnerability, not a claim that the code is correct.**

It asserts the forgery WORKS. When P0-1 is properly fixed, this test will fail, and the failure is the flip
instruction: invert it into "the chain refuses a planted key" and move the reproduction into the fixed-behaviour
tests. That is the pattern this project uses for a known defect (see `test_io_fuzz.py`'s pins), and it is
deliberately NOT an xfail, because an xfail on the project's central security claim is exactly the kind of green
signal this repository has spent its whole history learning to distrust.

Origin: `docs/VALUE-BINDING-REVIEW.md` (independent review, 2026-12-03), reproduced here against the unmodified
consensus path. The reviewer's one-sentence summary is the whole thing:

    the security argument is about a note that an honest spender holds; the forgery is about a key the adversary
    creates, and the construction has no mechanism that distinguishes the two.

Why the existing regression tests do not catch it: every one of them forges against the spender's OWN key, whose
adjusted form has no witness. The attack uses a key with no known preimage whose ADJUSTED form is what the attacker
can open, so the verifier's own derivation hands them the statement.
"""

from __future__ import annotations

import json
import random

import pytest

from radix_core.candidate_b.lattice import ring
from radix_core.candidate_b.lattice import ring_signature as RS
from radix_core.candidate_b.lattice import value_binding as VB
from radix_core.candidate_b.lattice.params import SMILE
from radix_core.candidate_b.lattice.spend import Output
from radix_testnet import chain as C
from radix_testnet import params as P
from radix_testnet import prover, tagged as T

pytestmark = pytest.mark.slow


def test_the_key_injection_forgery_creates_value_from_nothing():
    """KNOWN BROKEN (P0-1): a planted key lets a spend declare any value it likes.

    The steps, all using the ordinary public API:

    1. pick a short `s`, compute `K = A * s`;
    2. plant `P = K + g*V` in the pool by paying it an amount that is not `V` (one atom is enough);
    3. build a genuine tagged spend with `input_values = (V,)`, `publics = (P,)`, `secrets = (s,)`;
    4. `Chain.submit` derives `K_j = P - g*V = A*s` for that member, so the proof verifies;
    5. `Chain.mine` puts it in a block and `created_atoms` rises by `V - fee`.

    Nothing here breaks a lattice assumption: no preimage is inverted and no short vector is found. The attacker
    CONSTRUCTS the statement by choosing the key.
    """
    prover.set_backend("python")
    parameters = P.parameters()
    declared = 1_000_000_000  # well inside (0, MAX_ATOM)

    faucet_secret, faucet_public = RS.keygen(parameters, random.Random(101))
    s = ring.sample_vector(random.Random(20261203), SMILE.matrix_cols, small=True)
    opened = tuple(ring.dot(row, s) for row in parameters.matrix)
    planted = VB.adjusted(opened, declared)  # P = A*s + g*V

    chain = C.Chain(parameters=parameters, depth=P.DEPTH)
    # The planted key arrives with a note of ONE atom -- as any 1-atom payment would. It does NOT hold `declared`.
    chain.genesis([(faucet_public, 4000), (planted, 1)])
    assert chain.note_values().get(planted) == {1}
    assert declared not in chain.note_values().get(planted, set())

    indices = (tuple(chain.ring_for(planted, random.Random(13))),)
    ring_keys = tuple(chain.pool[i] for i in indices[0])

    forged = T.build_tagged_spend(
        parameters,
        secrets=(s,),
        publics=(planted,),
        rings=(ring_keys,),
        input_values=(declared,),
        outputs=(Output(key=faucet_public, value=declared - 1),),
        fee=1,
        anchor=chain.anchor,
        rng=random.Random(14),
        note_values=chain.note_values(),
    )

    # The chain's OWN derivation maps the planted key to exactly the key the attacker can open.
    bound = T.value_bound(forged, chain.note_values())
    at = forged.rings[0].index(planted)
    assert bound.rings[0][at] == opened, "the chain did not derive A*s for the planted key"

    # The real verifier accepts a GENUINE proof over a lie.
    assert prover.verify_tagged(chain.parameters, bound) is True

    before = chain.created_atoms
    chain.submit(forged, indices)
    chain.mine(timestamp=chain.tip.timestamp + 120)
    created = chain.created_atoms - before

    supply = chain.total_supply()
    print(
        "KEY-INJECTION FORGERY REPRODUCED: declared",
        declared,
        "against a 1-atom note; created",
        created,
        "atoms; supply says consistent:",
        supply.get("consistent"),
    )
    print("supply:", json.dumps(supply, default=str))

    # ===== THE VULNERABILITY, ASSERTED =====
    # When P0-1 is fixed this assertion fails; that failure is the flip instruction.
    assert created == declared - 1, f"the forgery did not create value (created {created})"
    assert supply.get("consistent") is True, "the conservation identity did not even notice"


def test_the_existing_regression_only_covers_the_spenders_own_key():
    """Why the suite is green while the construction is broken.

    The cited regression forges against the spender's own key: a real key `A*p` whose note holds a different value.
    Then the adjusted member is `A*p - g*V`, which the honest prover has no witness for, so the prover refuses and
    the verifier rejects. That is a genuine property, and it is the case the construction DOES handle.

    The attack above is a different case: a key with NO known preimage, whose adjusted form is openable. It is
    recorded here so nobody reads the green regression as proof of value binding.
    """
    from radix_core.candidate_b.lattice.params import SMILE as params

    parameters = P.parameters()
    secret, public = RS.keygen(parameters, random.Random(7))
    # A note of value 5 to the spender's own key; declare 1000.
    shifted = VB.adjusted(public, 1000 - 5)
    assert shifted != public
    # The honest witness `secret` opens `public`, not `shifted`: the construction does stop this case.
    opened = tuple(ring.dot(row, secret) for row in parameters.matrix)
    assert opened == public
    assert opened != shifted
