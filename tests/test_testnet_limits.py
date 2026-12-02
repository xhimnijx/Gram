"""L-1: block size, transaction count and proof-size limits.

A limit that is not enforced is a suggestion, and an unbounded block is a way to make a node do
unbounded work before it decides the block is invalid. So the check runs **first** in `append`,
before the height, the link, the target or any proof — a hostile peer should not be able to make
this node verify a signature inside a block it was always going to refuse.

Three limits, each with its own error so a refusal says which one was broken:

    MAX_TRANSACTIONS   256
    MAX_BLOCK_BYTES    1,000,000
    MAX_PROOF_BYTES    64 KiB per transaction

`MAX_PROOF_BYTES` sits well above the measured tagged proof (~23–32 KB) so a valid proof is never
refused for being near the line; it exists to bound a single transaction, not to price one.
"""

import dataclasses
import pathlib
import tempfile

import pytest

from radix_testnet import chain as C
from radix_testnet import params as P
from radix_testnet.chain import Block, Chain, ChainError
from radix_testnet.node import Node


def fresh_chain():
    parameters = P.parameters()
    chain = Chain(parameters=parameters, depth=2, verify=lambda *a, **k: True)
    chain.genesis(P.genesis_allocations(parameters))
    return chain


def next_block(chain, transactions=(), nonce=0):
    tip = chain.tip
    return Block(
        height=tip.height + 1,
        previous=tip.block_hash(),
        anchor=chain.anchor,
        transactions=tuple(transactions),
        nonce=nonce,
        timestamp=tip.timestamp + C.TARGET_INTERVAL,
        target=chain.next_target(),
        coinbase=tip.coinbase,
        state_root=b"",
    )


def test_too_many_transactions_is_refused_with_its_own_error():
    chain = fresh_chain()
    block = next_block(chain, [{"v": 1, "n": index} for index in range(C.MAX_TRANSACTIONS + 1)])

    with pytest.raises(ChainError, match="257 transactions, over the limit of 256"):
        C.check_limits(block)
    with pytest.raises(ChainError, match="transactions, over the limit"):
        chain.append(block)


def test_an_oversized_block_is_refused_with_its_own_error():
    chain = fresh_chain()
    # One transaction whose canonical payload is bigger than a whole block.
    huge = {"v": 1, "blob": "a" * (C.MAX_BLOCK_BYTES + 10)}
    block = next_block(chain, [huge])

    with pytest.raises(ChainError, match="over the limit of 1000000"):
        C.check_limits(block)


def test_an_oversized_proof_is_refused_with_its_own_error():
    chain = fresh_chain()
    # Version 5 carries proofs as unpadded base64url: 4 characters per 3 bytes.
    oversized = C.b64url_encode(b"\xab" * (C.MAX_PROOF_BYTES + 1))
    block = next_block(chain, [{"v": 1, "signatures": [oversized]}])

    with pytest.raises(ChainError, match="proof bytes, over the limit"):
        C.check_limits(block)


def test_a_block_at_the_limits_is_accepted():
    """The limits must not refuse something legitimate: exactly at the boundary is legal."""
    chain = fresh_chain()
    block = next_block(chain, [{"v": 1, "n": index} for index in range(C.MAX_TRANSACTIONS)])
    C.check_limits(block)          # must not raise

    proof = C.b64url_encode(b"\xab" * C.MAX_PROOF_BYTES)
    block = next_block(chain, [{"v": 1, "signatures": [proof]}])
    C.check_limits(block)          # must not raise


def test_a_normal_block_passes():
    chain = fresh_chain()
    block = next_block(chain, [{"v": 1, "fee": 3}])
    C.check_limits(block)


def test_the_limit_check_runs_before_the_expensive_checks():
    """A block that is both over the limit and badly linked must fail on the limit.

    If the order were reversed a peer could make the node do work before refusing it.
    """
    chain = fresh_chain()
    block = next_block(chain, [{"v": 1, "n": index} for index in range(C.MAX_TRANSACTIONS + 1)])
    broken_link = dataclasses.replace(block, previous=b"\xff" * 32)

    with pytest.raises(ChainError, match="over the limit"):
        chain.append(broken_link)


def test_the_sizes_are_measured_not_guessed():
    """The reported size must be the serialised size, header included."""
    chain = fresh_chain()
    block = next_block(chain, [{"v": 1, "fee": 3}])
    expected = len(block.header()) + len(
        C.canonical_payload({"v": 1, "fee": 3})
    )
    assert C.block_byte_size(block) == expected
    # Version 5 proof blobs are unpadded base64url: 4 characters carry 3 bytes, not 2.
    assert C.transaction_proof_bytes(
        {"signatures": [C.b64url_encode(b"abcd"), C.b64url_encode(b"ef")]}
    ) == 6


def test_a_received_oversized_block_is_refused_over_the_wire():
    """The same check on the path a peer actually takes."""
    from radix_testnet import p2p

    sender = Node(data_dir=pathlib.Path(tempfile.mkdtemp()), persist=True, peers=[])
    receiver = Node(data_dir=pathlib.Path(tempfile.mkdtemp()), persist=True, peers=[])
    sender.chain.verify = lambda *a, **k: True
    receiver.chain.verify = lambda *a, **k: True

    server = p2p.Server(receiver, host="127.0.0.1", port=0)
    port = server.start()
    try:
        block = next_block(
            sender.chain,
            [{"v": 1, "n": index} for index in range(C.MAX_TRANSACTIONS + 1)],
        )
        with pytest.raises(p2p.PeerError, match="over the limit"):
            p2p.Peer.parse(f"127.0.0.1:{port}").call(
                {"type": "block", "block": block.to_wire()}
            )
        assert receiver.chain.height == 0
    finally:
        server.stop()
