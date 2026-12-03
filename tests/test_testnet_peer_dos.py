"""AUDIT-3 H-2: a peer cannot make the node do unbounded proof-verification work.

N-2 (peer identity) already caps what a *stranger* can make this node read: no frame beyond
8 KiB is read before the handshake completes, and a peer not on the allowlist is refused before
the server signs anything. But open enrollment is the default policy -- an arbitrary key can
complete the handshake cheaply -- and the relayed-``tx`` path then runs the real 1024-member proof
verifier under ``node.lock``: ~100-200 ms of CPU per crafted spend (AUDIT-3 H-2 measured 1.26 s
for six messages, and ``/api/mine`` latency rising from 0.05 s to 0.30 s while a peer held the
lock). The transport cannot bound that without dropping relay for every peer, so the node bounds
it: peer-triggered verifications pass through a token bucket BEFORE the expensive work, and the
operator's own submissions are not rate-limited by it.

The verifier is stubbed and counted here. A real tagged proof costs about a minute to generate
and the property under test is how many verifications are *started*, not that one succeeds.
"""

import random
import time

import pytest

from radix_core.candidate_b.lattice import ring
from radix_core.candidate_b.lattice.spend import Output
from radix_testnet import chain as C
from radix_testnet.node import PEER_VERIFY_BURST, Node, _TokenBucket
from radix_testnet.tagged import TaggedSpend

from support import fund_node


@pytest.fixture
def frozen_budget_clock(monkeypatch):
    """Hold `time.monotonic` still for the node's token buckets.

    The budget is time-based by design (8 units / 20 s), so a test that submits more messages than the burst and
    expects the extras to be refused must not race the refill. On a slow CI runner the loop takes long enough for a
    token to come back and the assertion fails on a machine that is merely slower, which is a property of the test
    rather than of the node.
    """
    import radix_testnet.node as node_module

    # Capture the real clock so the constant is not BELOW any bucket's `_updated` (which would make
    # elapsed negative and admit nothing); returning this constant means no time passes during the
    # test, so the burst cannot refill.
    frozen = {"now": time.monotonic()}

    def monotonic() -> float:
        return frozen["now"]

    # The buckets read `time.monotonic()` through the module's `time` reference.
    monkeypatch.setattr(node_module.time, "monotonic", monotonic, raising=False)
    return frozen



@pytest.fixture
def node(tmp_path, monkeypatch):
    """A node whose signature codec is stubbed, so a wire spend can be built in milliseconds."""
    monkeypatch.setattr(C, "SIGNATURE_ENCODER", lambda signature: b"")
    monkeypatch.setattr(C, "SIGNATURE_DECODER", lambda blob, depth, rows: None)
    node = Node(data_dir=tmp_path, persist=True, peers=[])
    fund_node(node)
    return node


def crafted_payloads(node, count):
    """`count` distinct balanced wire spends that reach the real verifier.

    This is the audit's crafted-spend shape: every cheap pre-check passes (tag not spent, anchor
    is the tip, the spend balances, 1024 distinct ring members, distinct transaction ids), and
    only the expensive proof verification can refuse it. Verification fails before admission, so
    no tag is spent and every message reaches the verifier -- which is what made the work
    unbounded.
    """
    account = node.faucet.accounts[0]
    indices = node.chain.ring_for(account.public, random.Random(3))
    ring_keys = tuple(node.chain.pool[index] for index in indices)
    payloads = []
    for offset in range(count):
        spend = TaggedSpend(
            anchor=node.chain.anchor,
            input_values=(1000,),
            rings=(ring_keys,),
            outputs=(Output(key=node.faucet.accounts[1].public, value=900 - offset),),
            fee=100 + offset,
            signatures=(None,),
            tags=((ring.constant(1),),),
        )
        payloads.append(C.spend_to_wire(spend, (indices,)))
    return payloads


def counting_verifier(calls, verdict=False):
    def verify(parameters, spend):
        calls.append(spend)
        return verdict

    return verify


def test_a_peer_cannot_make_the_node_verify_unbounded_crafted_spends(node, frozen_budget_clock):
    """The audit's six crafted messages verify at most `PEER_VERIFY_BURST` times, not six.

    PLAN N-8 made the budget a work-unit budget (one transaction = 1 unit, a block = one unit
    per transaction) with BOTH a node-wide bound and a per-peer share. A direct in-process call
    has no authenticated peer, so it is accounted under the shared ``unknown`` key and the
    per-peer bucket (8 units / 20 s) is the one that refuses here -- one unit per message means
    it runs out exactly when the node-wide burst does. What the test pins is unchanged: the
    real verifier started exactly `PEER_VERIFY_BURST` times, and every later message was
    refused CHEAPLY with a retryable error before any proof work.
    """
    calls = []
    node.chain.verify = counting_verifier(calls)
    payloads = crafted_payloads(node, PEER_VERIFY_BURST + 6)

    replies = [node.handle_p2p({"type": "tx", "payload": payload}) for payload in payloads]

    assert len(calls) == PEER_VERIFY_BURST, (
        f"{len(calls)} real verifications were started for {len(payloads)} peer messages; "
        "the rate must be bounded before the expensive work"
    )
    assert all(reply["type"] == "error" for reply in replies)
    throttled = [reply for reply in replies if "retry shortly" in reply["reason"]]
    assert len(throttled) == len(payloads) - PEER_VERIFY_BURST
    assert node.chain.mempool == {}, "a crafted spend must not be admitted"


def test_a_throttled_relay_is_cheap_and_retries_later(node, frozen_budget_clock):
    """Throttling must not be a permanent ban: the key is not marked seen on a refusal."""
    from radix_testnet.node import _PeerBudgets, _TokenBucket

    calls = []
    node.chain.verify = counting_verifier(calls)
    payloads = crafted_payloads(node, PEER_VERIFY_BURST + 1)
    for payload in payloads[:-1]:
        node.handle_p2p({"type": "tx", "payload": payload})

    last = payloads[-1]
    assert node.handle_p2p({"type": "tx", "payload": last})["type"] == "error"
    assert node.transaction_key(last) not in node.seen_txs

    # Once the budget refills, the same transaction is accepted for processing again. Both
    # the node-wide bucket and the per-peer ledger have to be reset: the refusal came from
    # whichever bound ran out first (N-8 checks the per-peer share first).
    node.peer_verify_budget = _TokenBucket(1, 0.05)
    node.peer_budgets = _PeerBudgets()
    calls.clear()
    node.handle_p2p({"type": "tx", "payload": last})
    assert len(calls) == 1, "a throttled transaction was never retried"


def test_the_operators_own_submission_is_not_rate_limited(node):
    """The budget is about REMOTE work; the local wallet/API path must keep working."""
    calls = []
    node.chain.verify = counting_verifier(calls)
    payloads = crafted_payloads(node, PEER_VERIFY_BURST + 4)
    while node.peer_verify_budget.take():
        pass  # drain the peer budget

    for payload in payloads:
        with pytest.raises(C.ChainError):
            node.submit_raw(payload)

    assert len(calls) == len(payloads)


def test_the_token_bucket_refills_monotonically():
    bucket = _TokenBucket(burst=1, interval=0.05)
    assert bucket.take() is True
    assert bucket.take() is False
    time.sleep(0.1)
    assert bucket.take() is True, "the bucket never refilled"
    assert bucket.take() is False
