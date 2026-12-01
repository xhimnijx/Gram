"""L-2: the block is a function of the mempool's contents, not of arrival order.

The mempool is a dict keyed by the canonical transaction id, and `mine` used `mempool.values()`,
which is insertion order. So two nodes that received the same transactions in different orders
built *different blocks* from the same mempool — different transaction roots, different hashes,
and a fork out of nothing but network jitter.

`Chain.pending_transactions` is now the one place the order is decided, and it sorts by transaction
id. The tests exercise that method directly rather than mining, because applying a block requires
real signed spends and every existing test used a single transaction — which is exactly how a
consensus-ordering defect survives a green suite.
"""

from radix_testnet import chain as C
from radix_testnet import params as P
from radix_testnet.chain import Block, Chain

PAYLOADS = [
    {"v": 1, "fee": 3, "tag": "alpha"},
    {"v": 1, "fee": 7, "tag": "beta"},
    {"v": 1, "fee": 1, "tag": "gamma"},
    {"v": 1, "fee": 9, "tag": "delta"},
]


def fresh_chain():
    parameters = P.parameters()
    chain = Chain(parameters=parameters, depth=2, verify=lambda *a, **k: True)
    chain.genesis(P.genesis_allocations(parameters))
    return chain


def fill(chain, payloads):
    for payload in payloads:
        chain.mempool[C.transaction_id(payload)] = payload
    return chain


def test_opposite_arrival_orders_produce_the_same_transaction_order():
    forwards = fill(fresh_chain(), PAYLOADS).pending_transactions()
    backwards = fill(fresh_chain(), list(reversed(PAYLOADS))).pending_transactions()

    assert forwards == backwards, (
        "the two nodes ordered the same transactions differently, so they will fork"
    )


def test_a_shuffled_mempool_gives_the_same_order():
    # An explicit permutation: `random.Random(11).shuffle` happened to be the identity on this
    # four-element list, and the guard below caught it rather than letting the test pass vacuously.
    shuffled = [PAYLOADS[2], PAYLOADS[0], PAYLOADS[3], PAYLOADS[1]]
    assert shuffled != PAYLOADS, "the permutation did not change the order; the test proves nothing"

    assert fill(fresh_chain(), PAYLOADS).pending_transactions() == fill(
        fresh_chain(), shuffled
    ).pending_transactions()


def test_the_order_is_by_transaction_id():
    """Not by fee, not by size, not by insertion: by the canonical id, which is stable."""
    ordered = fill(fresh_chain(), PAYLOADS).pending_transactions()
    ids = [C.transaction_id(payload) for payload in ordered]
    assert ids == sorted(ids)


def test_the_same_order_gives_the_same_transaction_root():
    """The consequence that matters: identical blocks from the same set."""
    forwards = fill(fresh_chain(), PAYLOADS).pending_transactions()
    backwards = fill(fresh_chain(), list(reversed(PAYLOADS))).pending_transactions()

    chain = fresh_chain()
    tip = chain.tip
    fields = dict(
        height=tip.height + 1,
        previous=tip.block_hash(),
        anchor=chain.anchor,
        nonce=0,
        timestamp=tip.timestamp + C.TARGET_INTERVAL,
        target=tip.target,
        coinbase=tip.coinbase,
        state_root=b"\x11" * 32,
    )
    first = Block(transactions=forwards, **fields)
    second = Block(transactions=backwards, **fields)
    assert first.transaction_root() == second.transaction_root()
    assert first.block_hash() == second.block_hash()


def test_different_contents_still_differ():
    """Sorting must not make every block look the same."""
    first = fill(fresh_chain(), PAYLOADS[:2]).pending_transactions()
    second = fill(fresh_chain(), PAYLOADS[2:]).pending_transactions()
    assert first != second


def test_an_empty_mempool_yields_nothing():
    assert fresh_chain().pending_transactions() == ()
