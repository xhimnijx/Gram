"""P0-8: one canonical transaction id.

Before this, the same transaction had two identities: `submit` hashed `str(payload)` and
`transaction_key` hashed canonical JSON. `str` of a dict depends on insertion order, so even one
path was unstable across processes — two nodes could relay the same transaction and disagree about
whether they had seen it.

The id is now `SHA3-256("radix/txid/v1" || canonical_json)`, produced by `chain.transaction_id`,
and everything that needs an id or a size uses `chain.canonical_payload`.

A pinned vector is included because a cross-implementation id must be checkable: if another
implementation disagrees, this test is the thing that says so.
"""

import pathlib
import tempfile

import pytest

from radix_testnet import chain as C
from radix_testnet import params as P
from radix_testnet.node import Node

PAYLOAD = {"v": 1, "anchor": "00" * 32, "input_values": [1000], "fee": 10}

#: Pinned so a change to the encoder is a visible, deliberate act.
EXPECTED_CANONICAL = (
    b'{"anchor":"0000000000000000000000000000000000000000000000000000000000000000",'
    b'"fee":10,"input_values":[1000],"v":1}'
)
EXPECTED_ID = "7000ddd4e32fdcefc0fb359f98c59efaba61aa57c0682e2f90c5a1102424ce39"


def test_the_vector_is_pinned():
    assert C.canonical_payload(PAYLOAD) == EXPECTED_CANONICAL
    assert C.transaction_id(PAYLOAD).hex() == EXPECTED_ID


def test_key_order_does_not_change_the_id():
    """The defect: `str(dict)` depends on insertion order, so this could differ per process."""
    shuffled = {
        "fee": 10,
        "v": 1,
        "input_values": [1000],
        "anchor": "00" * 32,
    }
    assert C.transaction_id(shuffled) == C.transaction_id(PAYLOAD)


def test_nested_key_order_does_not_change_the_id():
    first = {"v": 1, "inner": {"a": 1, "b": 2}}
    second = {"inner": {"b": 2, "a": 1}, "v": 1}
    assert C.transaction_id(first) == C.transaction_id(second)


def test_a_different_payload_gets_a_different_id():
    other = dict(PAYLOAD, fee=11)
    assert C.transaction_id(other) != C.transaction_id(PAYLOAD)


def test_the_node_and_the_chain_agree_on_the_id():
    """The whole point: one encoder, not two that happen to match today."""
    calls = []

    def verifier(*args, **kwargs):
        calls.append(args)
        return True

    node = Node(data_dir=pathlib.Path(tempfile.mkdtemp()), persist=True, peers=[])
    node.chain.verify = verifier

    assert node.transaction_key(PAYLOAD) == C.transaction_id(PAYLOAD).hex()


def test_the_mempool_key_is_the_canonical_id():
    """A submitted transaction must be stored under the id the rest of the system computes."""
    from radix_core.candidate_b.lattice.spend import Output
    from radix_testnet import tagged as T
    from radix_testnet.wallet import Wallet, address_of, parse_address
    import random

    parameters = P.parameters()
    faucet = Wallet(seed=P.faucet_seed(), parameters=parameters)
    recipient = Wallet(seed=b"txid-recipient", parameters=parameters)
    chain = C.Chain(parameters=parameters, depth=2, verify=lambda *a, **k: True)
    chain.genesis([(faucet.accounts[0].public, 4000)])
    faucet.scan(chain)

    source = faucet.accounts[0]
    indices = (tuple(chain.ring_for(source.public, random.Random(2))),)
    ring_keys = tuple(chain.pool[index] for index in indices[0])
    spend = T.build_tagged_spend(
        parameters,
        secrets=(source.secret,),
        publics=(source.public,),
        rings=(ring_keys,),
        input_values=(source.notes[0].value,),
        outputs=(
            Output(key=parse_address(address_of(recipient.accounts[0].public)), value=100),
            Output(key=source.public, value=source.notes[0].value - 110),
        ),
        fee=10,
        anchor=chain.anchor,
        rng=random.Random(3),
    )

    identifier = chain.submit(spend, indices)
    assert identifier in chain.mempool, "the mempool is not keyed by the canonical id"
    assert identifier == C.transaction_id(chain.mempool[identifier])
