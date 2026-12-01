"""Shared test helpers.

The genesis allocation is **burned**: it pays keys derived by hash-to-key, for which no secret
exists, so the coins it holds are unmovable. That is a deliberate design decision, recorded in
`docs/GENESIS.md`, and it means a node starts with an **empty faucet**.

Tests that need to spend therefore have to fund a node explicitly, which is what `fund_node` does.
It lives here, in the test tree, rather than in production code on purpose: the burn must be
unconditional in anything shipped, so the escape hatch for tests must not be reachable from the
node itself.
"""

import pathlib
import tempfile

from radix_testnet import chain as C
from radix_testnet import params as P
from radix_testnet.node import Node


def fund_node(node: Node, value: int | None = None) -> Node:
    """Re-genesis `node` so that its own faucet holds spendable coins.

    Replaces the chain rather than mutating it: a genesis is a statement about a whole history, and
    rebuilding is the only honest way to change one. The node's wallet object is unchanged, so
    everything that refers to `node.faucet` keeps working.
    """
    parameters = node.parameters
    allocations = P.spendable_allocations(node.faucet, value)

    chain = C.Chain(parameters=parameters, depth=P.DEPTH, verify=node.chain.verify)
    chain.genesis(allocations)

    node.chain = chain
    # `scan` recomputes the wallet's notes against a chain. A fresh wallet derived from the same
    # phrase has no notes to clear, so scanning the new chain is enough.
    node.faucet.scan(chain)
    return node


def funded_node(peers=None, value: int | None = None, data_dir: pathlib.Path | None = None) -> Node:
    """A node whose faucet can spend. Local state only, no persistence unless a directory is given."""
    node = Node(
        data_dir=data_dir or pathlib.Path(tempfile.mkdtemp()),
        persist=data_dir is not None,
        peers=peers or [],
    )
    return fund_node(node, value)
