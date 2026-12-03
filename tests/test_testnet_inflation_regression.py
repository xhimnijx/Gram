"""S-01 inverted, twice: the inflation forgery cannot be built and cannot verify.

Until P0-1 this module asserted the opposite. An independent review demonstrated that a spend
claiming a 1,000,000,000-atom input against a 4,000-atom genesis was built by the real prover,
accepted by the real verifier, admitted by `Chain.submit`, and mined into a block.

The first fix (P0-1) shifted ring members by `-g*V`. It was refuted too: an attacker plants
`P = A s + g V` in the pool and the verifier's own derivation hands back `A s`
(`docs/VALUE-BINDING-REVIEW.md`). This module now pins the **P0-1b class row**, where the proved
matrix is `[A; A'; 0]` and every member carries a component on the zero row that is 0 only when the
anchor ledger records a note of the declared value under it.

What this file pins, under **both proof backends**:

1. `test_forged_value_has_no_proof_at_all` -- the attacker builds their own statement, stamping their
   key with component 0 as if it held the value. The prover accepts it, because that statement *is*
   satisfiable -- but the proof is over a statement the chain does not derive, so the real verifier
   refuses it. This is the strongest form: the attacker's best move still fails.
2. `test_the_prover_refuses_a_forgery_it_is_told_the_ledger_about` -- given the ledger's classes, the
   proof is never created: the builder refuses by name before any proof work.
3. `test_the_recipient_ends_up_no_richer_than_the_chain_minted` -- the consequence, numerically.
4. `test_an_honest_spend_still_verifies_under_the_same_backend` -- the negative controls above must
   not pass because verification is simply broken.

The cryptography is real in every test: real proofs, the real verifier, no stubs. Marked `slow`
because one proof costs tens of seconds in Python (about a second with the Rust backend).
"""

import random

import pytest

from radix_core.candidate_b.lattice import ring as ring_lib
from radix_core.candidate_b.lattice import ring_signature as RS
from radix_core.candidate_b.lattice.spend import Output
from radix_testnet import params as P
from radix_testnet import prover, rust_backend
from radix_testnet import tagged as T
from radix_testnet.chain import Chain, ChainError
from radix_testnet.wallet import Wallet, address_of, parse_address

pytestmark = pytest.mark.slow

GENESIS_ATOMS = 4000
FORGED_INPUT = 1_000_000_000
RECIPIENT_ATOMS = 999_999_990
FEE = 10
ZERO = (0,) * 128


@pytest.fixture(scope="module", params=["python", "rust"])
def backend(request):
    """Run this module twice: the reference prover/verifier and the Rust port."""
    name = request.param
    if name == "rust":
        if not rust_backend.available():
            reason = rust_backend.stale()
            pytest.skip(f"the Rust backend is not built{': ' + reason if reason else ''}")
    original = prover.BACKEND
    assert prover.set_backend(name).value == name
    try:
        yield name
    finally:
        prover.set_backend(original.value)


@pytest.fixture(scope="module")
def forged_world(backend):
    """A genesis-sized wallet and the attacker's best forgery under the class row.

    The attacker controls their own statement. They build the proof over a statement that stamps
    their key with class component 0 -- the lie "the ledger says I hold this value". That statement
    is satisfiable (their witness opens it), so the prover produces a genuine proof. The chain
    derives the components itself from the anchor ledger, gets 1, and refuses.
    """
    parameters = P.parameters()
    faucet = Wallet(seed=P.faucet_seed(), parameters=parameters)
    recipient = Wallet(seed=b"radix-testnet-forgery-recipient", parameters=parameters)
    chain = Chain(parameters=parameters, depth=P.DEPTH)  # the real verifier

    chain.genesis([(faucet.accounts[0].public, GENESIS_ATOMS)])
    faucet.scan(chain)
    assert faucet.balance == GENESIS_ATOMS, "the fixture must start poor"

    source = faucet.accounts[0]
    generator = random.Random(2026)
    indices = (tuple(chain.ring_for(source.public, generator)),)
    ring_keys = tuple(chain.pool[index] for index in indices[0])

    outputs = (
        Output(
            key=parse_address(address_of(recipient.accounts[0].public)),
            value=RECIPIENT_ATOMS,
        ),
    )
    message = T.SP._message(chain.anchor, (FORGED_INPUT,), outputs, FEE, None)
    # The lie: every member holds the declared value, so every class component is 0. The attacker's
    # own member is then openable, which is exactly why the prover will sign it.
    lying_bits = tuple((ZERO,) for _ in ring_keys)
    proof, tag = T._sign(
        parameters, source.secret, source.public, ring_keys, message, random.Random(7), lying_bits
    )
    spend = T.TaggedSpend(
        anchor=chain.anchor,
        input_values=(FORGED_INPUT,),
        rings=(ring_keys,),
        outputs=outputs,
        fee=FEE,
        signatures=(proof,),
        tags=(tag,),
    )
    return parameters, chain, spend, indices, recipient, faucet


def test_a_forged_value_has_no_proof_the_chain_will_accept(forged_world):
    """The attacker's own statement, honestly proved, is refused by the real verifier.

    The proof is genuine and its statement is internally consistent -- the attacker lied to
    themselves about the ledger, and the prover had no way to know. The chain derives the class
    components from the anchor state, gets 1 for the spender's member, and the statement it checks
    is not the one the proof was made over. The refusal is the verifier's, not a bookkeeping check
    that a balanced lie could have fooled.
    """
    parameters, chain, spend, indices, _recipient, _faucet = forged_world

    assert sum(spend.input_values) == sum(note.value for note in spend.outputs) + spend.fee
    assert spend.input_values[0] > GENESIS_ATOMS * 1000

    height_before = chain.height
    with pytest.raises(ChainError, match="the ring signature does not verify"):
        chain.submit(spend, indices)  # REFUSED, by the real verifier
    assert chain.mempool == {}, "a refused transaction entered the mempool"
    assert chain.height == height_before
    assert chain.spent_tags == set()

    # The verifier's own verdict is False against the statement the chain derives.
    bound = T.value_bound(spend, chain.note_values())
    assert prover.verify_tagged(parameters, bound) is False
    # And the statement it derived stamps the spender out: component 1 on every member.
    own = spend.rings[0].index(_faucet.accounts[0].public)
    assert bound.class_bits[0][own][0] == (1,) + (0,) * 127


def test_the_prover_refuses_a_forgery_it_is_told_the_ledger_about(forged_world):
    """The stronger form: given the ledger's classes, the proof is never created.

    `build_tagged_spend` checks the declared value against the anchor ledger before it samples
    anything, so a wallet wired to the ledger cannot produce the lie at all -- there is nothing to
    submit. This is the cheap end of the same guarantee the test above checks through the verifier.
    """
    _parameters, chain, spend, _indices, _recipient, faucet = forged_world
    source = faucet.accounts[0]
    with pytest.raises(T.SpendError, match="does not hold the value this spend declares"):
        T.build_tagged_spend(
            chain.parameters,
            secrets=(source.secret,),
            publics=(source.public,),
            rings=spend.rings,
            input_values=(FORGED_INPUT,),
            outputs=spend.outputs,
            fee=spend.fee,
            anchor=chain.anchor,
            rng=random.Random(11),
            note_values=chain.note_values(),
        )


def test_the_recipient_ends_up_no_richer_than_the_chain_minted(forged_world):
    """The consequence, numerically: a rejected forgery leaves the recipient with nothing."""
    _parameters, chain, spend, indices, recipient, _faucet = forged_world
    try:
        chain.submit(spend, indices)
    except ChainError:
        pass
    recipient.scan(chain)
    assert recipient.balance == 0, "a refused transaction credited the recipient"


def test_an_honest_spend_still_verifies_under_the_same_backend(forged_world):
    """The negative control: the refusals above must not be because verification is broken."""
    parameters, chain, spend, _indices, recipient, faucet = forged_world
    source = faucet.accounts[0]
    honest_outputs = (Output(key=parse_address(address_of(recipient.accounts[0].public)), value=GENESIS_ATOMS - FEE),)
    honest = T.build_tagged_spend(
        parameters,
        secrets=(source.secret,),
        publics=(source.public,),
        rings=spend.rings,
        input_values=(GENESIS_ATOMS,),
        outputs=honest_outputs,
        fee=FEE,
        anchor=chain.anchor,
        rng=random.Random(13),
        note_values=chain.note_values(),
    )
    bound = T.value_bound(honest, chain.note_values())
    assert prover.verify_tagged(parameters, bound) is True
