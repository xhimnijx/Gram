"""Shared test helpers.

The genesis allocation is **burned**: it pays keys derived by hash-to-key, for which no secret
exists, so the coins it holds are unmovable. That is a deliberate design decision, recorded in
`docs/GENESIS.md`, and it means a node starts with an **empty faucet**.

Tests that need to spend therefore have to fund a node explicitly, which is what `fund_node` does.
It lives here, in the test tree, rather than in production code on purpose: the burn must be
unconditional in anything shipped, so the escape hatch for tests must not be reachable from the
node itself.
"""

import os
import pathlib
import tempfile

from radix_testnet import chain as C
from radix_testnet import params as P
from radix_testnet.node import Node

#: PLAN W-3: a persisted node's wallet is an encrypted keystore and cannot be created or
#: unlocked without a passphrase. Tests run unattended, so they use the same two-key
#: unattended path an automated testnet uses -- `RADIX_TESTNET_UNATTENDED=1` acknowledges that
#: it is less safe than a typed passphrase, and only then is `RADIX_WALLET_PASSPHRASE` read.
#: `tests/conftest.py` sets this for every test module; the mirror here is for a test that
#: imports `support` as a library and constructs a `Node` through it. There is deliberately no
#: plaintext or no-passphrase test mode: the suite must exercise the real keystore path.
os.environ.setdefault("RADIX_TESTNET_UNATTENDED", "1")
os.environ.setdefault(
    "RADIX_WALLET_PASSPHRASE", "pytest-unattended-wallet-passphrase-not-a-secret"
)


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
