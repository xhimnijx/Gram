"""T-6: deterministic chaos tests -- partitions, reorganisations, crashes, a full disk,
clock skew and a byzantine peer.

**Why this file exists.** PLAN.md T-6 asks for each chaos scenario to be automated. A chaos
test that flakes is worse than no chaos test, so the determinism contract is explicit and
enforced here:

* No wall-clock dependence. The wall-clock reads consensus makes are ``Chain.mine``'s
  default timestamp and ``Chain.append``'s ``FUTURE_DRIFT`` bound. Every test here runs
  under ``frozen_chain_clock``, which replaces exactly that reference with a fixed value,
  and every block timestamp is derived from ``GENESIS_TIME`` and ``TARGET_INTERVAL``,
  never from the real clock.
* Seeded randomness only. Ring sampling uses ``random.Random(seed)``; no unseeded
  ``random`` or ``os.urandom`` value influences an assertion.
* No sleeps and no scheduler races. The p2p transport is synchronous request/response
  (``Peer.call``), a listener is stopped/started rather than raced, and every wait is a
  blocking socket call with its own timeout -- not a ``sleep`` that hopes the other side
  got there in time.
* Temporary directories only. Data directories and snapshots live under pytest's
  ``tmp_path``; no test touches the default data directory or a real chain.

**What is stubbed, and why.** A few seams are substituted, all established patterns in this
suite:

* ``chain.verify`` is stubbed to accept in the deep-reorg test, because producing a real
  tagged proof costs 40-90 s and re-verifying one costs ~100 ms; the scenario under test is
  the ledger rebuild, not the proof system. ``test_testnet_peer_block_verification.py``
  and the slow T-1 suite cover verification itself.
* ``chain.SIGNATURE_ENCODER`` / ``SIGNATURE_DECODER`` are stubbed for the same test, so
  transactions are structurally real ``TaggedSpend`` envelopes with ``None`` signatures --
  exactly the technique ``test_consensus_audit2_medium.py`` uses. A transaction's tag,
  anchor, ring and output set are still real values flowed through ``spend_to_wire`` /
  ``spend_from_wire``.
* The deep-reorg chains run at regtest difficulty (``GENESIS_TARGET`` temporarily set to
  ``MAX_TARGET``) so twelve headers with 1024-index transactions cost ~1 s instead of
  ~15 s. Every target, proof-of-work and header rule is still evaluated; difficulty itself
  is covered by ``test_testnet_difficulty*.py``.

**Scenarios that are only partly covered are named in the test that covers them**, rather
than being papered over: see the notes on packet loss (there is no gossip loop to lose
packets in), on filesystem-level torn writes (we interrupt at the atomic-write boundary and
separately assert the torn-file consequence), and on the "forged coinbase" refusal (the
coinbase is an address, not a signature, so only malformed encodings can be refused).

**A defect this suite exposed, and the fix it produced.** The valid-JSON-truncation probe in
section 3 was a strict ``xfail``: such a ``chain.json`` was caught by
``scripts/chain_tool.py check`` but loaded silently by the node. Node startup now applies the same
check, so the marker is gone and the test asserts the refusal.
"""

from __future__ import annotations

import socket
import copy
import dataclasses
import errno
import json
import os
import pathlib
import random
import subprocess
import sys

import pytest

from radix_core.candidate_b.lattice import ring
from radix_core.candidate_b.lattice.params import SMILE
from radix_core.candidate_b.lattice.spend import Output
from radix_testnet import chain as C
from radix_testnet import p2p
from radix_testnet import params as P
from radix_testnet import store
from radix_testnet import tagged as T
from radix_testnet.chain import GENESIS_TIME, TARGET_INTERVAL, Block, Chain
from radix_testnet.node import Node, StateError

ROOT = pathlib.Path(__file__).resolve().parent.parent
CHAIN_TOOL = ROOT / "scripts" / "chain_tool.py"

#: The fixed instant every test treats as "now". Later than any block this module mines
#: (which are ``GENESIS_TIME + n * TARGET_INTERVAL``) so nothing honest is in the future of
#: it, while the clock-skew tests move a node's clock away from it by a fixed amount.
HONEST_NOW = GENESIS_TIME + 10_000_000

#: Deterministic identities. `matrix_rows` polynomials per key, every coefficient in [0, q).
MINER_A = tuple(tuple([5] * SMILE.ring_degree) for _ in range(SMILE.matrix_rows))
MINER_B = tuple(tuple([7] * SMILE.ring_degree) for _ in range(SMILE.matrix_rows))
MINER_C = tuple(tuple([9] * SMILE.ring_degree) for _ in range(SMILE.matrix_rows))
LOSER_MINER = tuple(tuple([11] * SMILE.ring_degree) for _ in range(SMILE.matrix_rows))
WINNER_MINER = tuple(tuple([13] * SMILE.ring_degree) for _ in range(SMILE.matrix_rows))
BASE_MINER = tuple(tuple([3] * SMILE.ring_degree) for _ in range(SMILE.matrix_rows))

#: A recipient key no wallet holds. It exists only to give a fabricated transaction an output.
DESTINATION = tuple(tuple([17] * SMILE.ring_degree) for _ in range(SMILE.matrix_rows))

#: The encoded bytes of one coinbase key, which is what a block header carries.
ONE_COINBASE_KEY_BYTES = SMILE.matrix_rows * SMILE.ring_degree * 4

_ACCEPT_EVERYTHING = lambda *args, **kwargs: True  # noqa: E731 - a test seam, not library code


# --------------------------------------------------------------------------- determinism


class _FrozenChainClock:
    """The clock as ``chain.py`` sees it: one attribute, no real time.

    ``chain.append`` reads ``int(time.time())`` for the future-drift rule. Replacing the
    module-level ``time`` reference (not ``time.time`` globally) freezes consensus without
    freezing pytest, logging or socket timeouts.
    """

    def __init__(self, now: int) -> None:
        self.now = int(now)

    def time(self) -> int:
        return self.now


@pytest.fixture(autouse=True)
def frozen_chain_clock(monkeypatch):
    """No test in this module can depend on the wall clock."""
    clock = _FrozenChainClock(HONEST_NOW)
    monkeypatch.setattr(C, "time", clock)
    return clock


@pytest.fixture(scope="module")
def template_faucet():
    """One deterministic genesis wallet, deep-copied for each in-memory node.

    ``Node()`` derives a wallet from the recovery phrase on every construction (~0.8 s).
    The chaos suite builds many in-memory nodes, so it derives one and copies it: each node
    still gets its own wallet object because ``scan`` mutates the notes.
    """
    return P.genesis_wallet(P.parameters())


# ------------------------------------------------------------------------------- helpers



def _unreachable_address() -> str:
    """A loopback address with nothing listening.

    Bind to port 0, read the port the OS assigned, close the socket. Nothing is listening there afterwards, so a
    connection is refused rather than served -- which is what "no request can be delivered" means for a
    request/response protocol. This is deliberately not `Server.stop()`: closing a listening socket does not
    reliably stop an accept that is already blocked, and the two platforms disagree about it.
    """
    probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        probe.bind(("127.0.0.1", 0))
        return f"127.0.0.1:{probe.getsockname()[1]}"
    finally:
        probe.close()

def in_memory_node(data_dir, faucet, miner_key=None, chain=None):
    """A non-persistent node on the protocol's burned genesis, its own wallet copy.

    ``persist=False`` means no keystore, no state file and no writes at all: the node is a
    chain plus a p2p identity. Two such nodes share block zero, which is what a real
    network does; two nodes created with independent random wallets would not.

    ``chain`` starts the node on a chain it did not build in this process -- the *restart*
    path of a test that wrote a ledger with :func:`store.save_chain` and loads it back with
    :func:`store.load_chain`. The same ``Node`` construction is used, so the restored
    ledger gets the same startup validation a persisted node's does (a tip whose committed
    state root does not match the ledger refuses to start).
    """
    node = Node(
        data_dir=pathlib.Path(data_dir),
        persist=False,
        peers=[],
        faucet=copy.deepcopy(faucet),
        chain=chain,
    )
    if miner_key is not None:
        node.chain.miner_key = miner_key
    return node


def mine_empty(chain, miner_key, timestamp=None):
    """Mine one empty block, with an explicit timestamp (never the real clock)."""
    chain.miner_key = miner_key
    when = chain.tip.timestamp + TARGET_INTERVAL if timestamp is None else timestamp
    return chain.mine(timestamp=when, allow_empty=True)


def start_listener(node):
    """Start a real socket listener for ``node``; return (server, address)."""
    server = p2p.Server(node, host="127.0.0.1", port=0)
    port = server.start()
    return server, f"127.0.0.1:{port}"


def encoded_key(key):
    """A public key as the bytes a block header carries as its coinbase."""
    return b"".join(ring.encode(poly, SMILE) for poly in key)


def fresh_chain(verify=_ACCEPT_EVERYTHING):
    """An empty chain on the protocol's burned genesis."""
    chain = Chain(parameters=P.parameters(), depth=P.DEPTH, verify=verify)
    chain.genesis(P.genesis_allocations(P.parameters()))
    return chain


def mine_nonce(block):
    """Search the nonce until the header meets its proof-of-work target."""
    while not block.meets_power():
        block = dataclasses.replace(block, nonce=block.nonce + 1)
        if block.nonce > 1 << 32:  # pragma: no cover - a target this chain never sets
            raise AssertionError("could not mine the probe block")
    return block


def next_block(chain, **overrides):
    """A block shaped exactly like a successor of ``chain``, before mining its nonce.

    Every field a successor needs is filled in from the chain, so an override is the only
    thing that can be wrong -- which is the byzantine peer's whole technique.
    """
    fields = dict(
        height=chain.height + 1,
        previous=chain.anchor,
        anchor=chain.anchor,
        transactions=(),
        nonce=0,
        timestamp=chain.tip.timestamp + TARGET_INTERVAL,
        target=chain.next_target(),
        coinbase=b"",
        state_root=chain.state_root(),
    )
    fields.update(overrides)
    return Block(**fields)


def run_chain_tool(*args):
    """Run ``scripts/chain_tool.py`` the way an operator does: as a subprocess."""
    result = subprocess.run(
        [sys.executable, str(CHAIN_TOOL), *[str(argument) for argument in args]],
        capture_output=True,
        text=True,
        timeout=180,
    )
    return result.returncode, result.stdout + result.stderr


def chain_fingerprint(node):
    """Everything a refused peer message must leave unchanged, as one comparable value."""
    chain = node.chain
    return {
        "height": chain.height,
        "tip": chain.tip.block_hash().hex(),
        "state_root": chain.state_root().hex(),
        "outputs": tuple(sorted(identifier.hex() for identifier in chain.outputs)),
        "spent_tags": tuple(sorted(tag.hex() for tag in chain.spent_tags)),
        "supply": json.dumps(chain.total_supply(), sort_keys=True),
        "mempool": len(chain.mempool),
    }


# =====================================================================================
# 1. Network partition
# =====================================================================================


def test_a_partition_converges_on_the_heavier_branch_and_discards_the_loser(tmp_path, template_faucet):
    """Two nodes stop hearing each other, each extends its own chain, then reconnect.

    Determinism: the partition is two stopped listeners, not packet loss; both nodes mine
    with explicit timestamps and distinct deterministic miner keys, so the two branches are
    guaranteed to differ; ``sync_from`` is a synchronous request/response call.

    *Partial coverage note:* this node has no background gossip loop, so "partition" means
    "no request can be delivered" -- stopping the listeners is a total partition, and it is
    the only kind this protocol can experience. Latency, partial connectivity and message
    reordering are not modelled because there is no asynchronous message stream to model.
    """
    first = in_memory_node(tmp_path / "first", template_faucet, MINER_A)
    second = in_memory_node(tmp_path / "second", template_faucet, MINER_B)
    assert first.chain.blocks[0].block_hash() == second.chain.blocks[0].block_hash(), (
        "the two nodes are not on the same genesis, so nothing below would mean anything"
    )

    first_server, first_address = start_listener(first)
    second_server, second_address = start_listener(second)
    try:
        # Connected: one block crosses the wire, so the partition starts from a shared tip.
        first.peers = [second_address]
        second.peers = [first_address]
        shared = mine_empty(first.chain, MINER_A)
        assert first.broadcast_block(shared, wait=True) == {second_address: "ok"}
        assert second.chain.height == 1
        assert second.chain.tip.block_hash() == shared.block_hash()

        # PARTITION. Both listeners are gone: neither node can deliver anything to the other.
        first_server.stop()
        second_server.stop()
        first_only = [mine_empty(first.chain, MINER_A) for _ in range(2)]
        second_only = [mine_empty(second.chain, MINER_B) for _ in range(3)]
        assert (first.chain.height, second.chain.height) == (3, 4)
        # PLAN N-8: the shipped call is non-blocking; ask for the blocking form to read the
        # per-peer outcome at a point in time.
        # "Partition" here means no request can be delivered (see this test's docstring). Assert it
        # against an address nothing listens on, rather than relying on a stopped listener refusing
        # connections -- closing a listening socket does not reliably stop a blocked accept, and
        # Linux and Windows disagree about it.
        dead_for_first = _unreachable_address()
        first.peers = [dead_for_first]
        assert "unreachable" in first.broadcast_block(first_only[0], wait=True)[dead_for_first]
        dead_for_second = _unreachable_address()
        second.peers = [dead_for_second]
        assert "unreachable" in second.broadcast_block(second_only[0], wait=True)[dead_for_second]
        assert second.chain.cumulative_work() > first.chain.cumulative_work(), (
            "the fixture did not build a strictly heavier branch on the second node"
        )

        # RECONNECT. Fork choice is cumulative work, so the heavier chain must win even
        # though the two branches fork immediately after the shared block.
        first_server, first_address = start_listener(first)
        second_server, second_address = start_listener(second)
        first.peers, second.peers = [second_address], [first_address]
        result = first.sync_from(second_address)
        assert result["adopted"] is True, result
        assert result["height"] == 4

        # They converged on the heavier branch.
        assert first.chain.height == second.chain.height == 4
        assert first.chain.tip.block_hash() == second.chain.tip.block_hash()
        assert first.chain.cumulative_work() == second.chain.cumulative_work()
        assert [block.block_hash() for block in first.chain.blocks] == [
            block.block_hash() for block in second.chain.blocks
        ]

        # The loser's blocks are DISCARDED, not merged: none of them survives adoption.
        adopted = {block.block_hash() for block in first.chain.blocks}
        assert not adopted & {block.block_hash() for block in first_only}, (
            "a block from the abandoned branch was merged into the adopted chain"
        )
        # ...and the same is true ledgers-deep, not merely at the block list: the abandoned
        # branch paid MINER_A three times, the adopted history pays it once (the shared
        # block). A merge would leave coins from both branches in `outputs`.
        assert first.chain.outputs == second.chain.outputs
        assert first.chain.spent_tags == second.chain.spent_tags
        assert first.chain.state_root() == first.chain.tip.state_root
        assert first.chain.state_root() == second.chain.state_root()
        assert first.chain.total_supply() == second.chain.total_supply()
        assert sum(1 for note in first.chain.outputs.values() if note.key == MINER_A) == 1
        assert sum(1 for note in first.chain.outputs.values() if note.key == MINER_B) == 3

        # And the node that already had the heavy branch does not adopt the light one.
        outcome = second.sync_from(first_address)
        assert outcome["adopted"] is False
        assert second.chain.tip.block_hash() == first.chain.tip.block_hash()
    finally:
        first_server.stop()
        second_server.stop()


# =====================================================================================
# 2. Deep reorg
# =====================================================================================


@pytest.fixture
def stubbed_proof_codec(monkeypatch):
    """No proof is produced or decoded; the reorg is what this test is about.

    ``test_consensus_audit2_medium.py`` establishes this exact seam: structurally real
    ``TaggedSpend`` objects with ``None`` signatures. ``test_testnet_peer_block_verification``
    and the slow T-1 suite cover the verifier itself.
    """
    monkeypatch.setattr(C, "SIGNATURE_ENCODER", lambda signature: b"")
    monkeypatch.setattr(C, "SIGNATURE_DECODER", lambda blob, depth, rows: None)


def _burned_key():
    """The protocol genesis key, which is in every chain's ring pool by construction."""
    return P.genesis_allocations(P.parameters())[0][0]


def fake_transfer(chain, tag_fill):
    """A balanced, structurally valid tagged spend payload (a P0-1 value-binding gap remains).

    The input value is declared rather than proven, which is the known P0-1 gap
    (`test_testnet_conservation.py::test_the_forgery_does_NOT_trip_this_invariant`). The
    accounting identity still has to hold, which is what makes this usable to test a
    ledger rebuild without paying for a real proof.
    """
    indices = (tuple(chain.ring_for(_burned_key(), random.Random(5))),)
    rings = tuple(tuple(chain.pool[position] for position in ring_) for ring_ in indices)
    spend = T.TaggedSpend(
        anchor=chain.anchor,
        input_values=(100,),
        rings=rings,
        outputs=(Output(key=DESTINATION, value=99),),
        fee=1,
        signatures=(None,),
        tags=((ring.constant(tag_fill),),),
    )
    return C.spend_to_wire(spend, indices)


def mine_with_transaction(chain, payload, miner_key, timestamp=None):
    """Mine a block containing exactly ``payload``, via the mempool path the node uses."""
    chain.miner_key = miner_key
    chain.mempool[C.transaction_id(payload)] = payload
    when = chain.tip.timestamp + TARGET_INTERVAL if timestamp is None else timestamp
    return chain.mine(timestamp=when, allow_empty=False)


def clone_chain(chain):
    """An independent copy with the same ledger, through the real persistence round-trip."""
    clone = store.chain_from_dict(store.chain_to_dict(chain), chain.parameters, chain.verify)
    assert clone.state_root() == chain.state_root(), "the clone does not have the same ledger"
    return clone


def test_a_deep_reorg_rebuilds_the_ledger_and_never_repeats_a_transaction(
    tmp_path, template_faucet, stubbed_proof_codec, monkeypatch
):
    """A 7-block node is handed a 9-block competing chain that forks 3 blocks below its tip.

    The fork is at height 5, far below the tip, and it is allowed because the node's
    finality depth (100 blocks) has not been reached -- this is an ordinary deep reorg, not
    a long-range finality violation. The reorg is a rebuild from genesis, so the assertions
    are that the rebuilt ledger matches the winner's exactly (state root, supply, notes,
    spent tags) and that the adopted history contains each transaction exactly once.

    Determinism: both branches are built from the same seeded genesis, mine with explicit
    timestamps and deterministic miner keys, and sample rings with a seeded RNG. The
    competing chain is served over a real socket and adopted by ``Node.sync_from``.

    *Partial coverage note:* the proof codec is stubbed (see ``stubbed_proof_codec``), so
    this test does not cover a reorg carrying real proofs. That costs 40-90 s per proof to
    produce and is covered by the slow suite; the subject here is the ledger rebuild.

    The chain runs at a regtest difficulty for this test only: ``GENESIS_TARGET`` is set to
    the maximum representable target so every rule is still evaluated but a nonce is found
    almost immediately. Without it, each 1024-index transaction makes every header
    re-serialise a ~6 KB transaction root per attempt, and twelve headers cost ~15 s. The
    difficulty rule itself is covered exhaustively by ``test_testnet_difficulty*.py``.
    """
    monkeypatch.setattr(C, "GENESIS_TARGET", C.MAX_TARGET)

    # A shared prefix of four blocks. Every block is really mined.
    base = fresh_chain()
    for _ in range(4):
        mine_empty(base, BASE_MINER)
    assert base.height == 4

    # One transaction included in BOTH branches. If the node merged branches instead of
    # rebuilding, this transaction would appear twice.
    shared_tx = fake_transfer(base, tag_fill=101)

    abandoned = clone_chain(base)
    winning = clone_chain(base)
    abandoned_fork = mine_with_transaction(abandoned, shared_tx, LOSER_MINER)
    winning_fork = mine_with_transaction(winning, shared_tx, WINNER_MINER)
    assert abandoned_fork.block_hash() != winning_fork.block_hash(), (
        "the two branches produced the same block, so this is not a fork at all"
    )
    assert abandoned_fork.transactions == winning_fork.transactions == (shared_tx,)
    assert abandoned.blocks[5].block_hash() != winning.blocks[5].block_hash()

    # The branches diverge: one transaction only in the loser, one only in the winner.
    abandoned_only_tx = fake_transfer(abandoned, tag_fill=202)
    mine_with_transaction(abandoned, abandoned_only_tx, LOSER_MINER)
    mine_empty(abandoned, LOSER_MINER)                     # tip 7

    winning_only_tx = fake_transfer(winning, tag_fill=303)
    mine_with_transaction(winning, winning_only_tx, WINNER_MINER)
    for _ in range(3):
        mine_empty(winning, WINNER_MINER)                  # tip 9

    assert (abandoned.height, winning.height) == (7, 9)
    assert winning.cumulative_work() > abandoned.cumulative_work(), (
        "the competing chain must carry more cumulative work for adoption to be expected"
    )
    # The competing chain forks above the finality depth, so the finality policy is not what
    # decides this test -- the work comparison is.
    assert abandoned.finalized_height() == 0
    assert 4 > abandoned.finalized_height()

    loser_node = in_memory_node(tmp_path / "loser", template_faucet, LOSER_MINER)
    winner_node = in_memory_node(tmp_path / "winner", template_faucet, WINNER_MINER)
    loser_node.chain, winner_node.chain = abandoned, winning
    loser_node.chain.verify = _ACCEPT_EVERYTHING
    winner_node.chain.verify = _ACCEPT_EVERYTHING

    server, address = start_listener(winner_node)
    try:
        result = loser_node.sync_from(address)
    finally:
        server.stop()
    assert result["adopted"] is True, result

    adopted_chain = loser_node.chain
    assert adopted_chain.height == winning.height == 9
    assert adopted_chain.tip.block_hash() == winning.tip.block_hash()
    assert [block.block_hash() for block in adopted_chain.blocks] == [
        block.block_hash() for block in winning.blocks
    ]

    # The ledger is REBUILT, not patched: the tip's commitment, the supply, every note and
    # every spent tag agree with the winner's own ledger.
    assert adopted_chain.tip.state_root == adopted_chain.state_root() == winning.state_root()
    assert adopted_chain.total_supply() == winning.total_supply()
    assert adopted_chain.total_supply()["consistent"] is True
    assert adopted_chain.minted == sum(
        C.emission(height) for height in range(1, winning.height + 1)
    )
    assert adopted_chain.outputs == winning.outputs
    assert adopted_chain.spent_tags == winning.spent_tags

    # The abandoned branch's private transaction is gone, tag included...
    abandoned_tag = C.payload_tags(abandoned_only_tx)[0]
    assert abandoned_tag not in adopted_chain.spent_tags
    # ...and the winner's transaction is spent, once.
    winning_tag = C.payload_tags(winning_only_tx)[0]
    assert winning_tag in adopted_chain.spent_tags
    # ...and the abandoned branch's reward notes are gone: the ledger was not merged.
    assert sum(1 for note in adopted_chain.outputs.values() if note.key == LOSER_MINER) == 0
    assert sum(1 for note in adopted_chain.outputs.values() if note.key == WINNER_MINER) == 5
    assert abandoned_fork.block_hash() not in {
        block.block_hash() for block in adopted_chain.blocks
    }

    # No transaction appears twice in the adopted history, and the shared transaction --
    # the one that was in BOTH branches -- appears exactly once.
    identifiers = [
        C.transaction_id(payload)
        for block in adopted_chain.blocks
        for payload in block.transactions
    ]
    assert len(identifiers) == len(set(identifiers)), (
        "the adopted history contains the same transaction twice"
    )
    assert identifiers.count(C.transaction_id(shared_tx)) == 1
    assert C.transaction_id(abandoned_only_tx) not in identifiers
    assert identifiers.count(C.transaction_id(winning_only_tx)) == 1

    # The rebuilt ledger also survives a restart unchanged: what is in memory is what the
    # store writes and reads back, so the consistency is not an artefact of one object.
    reload_dir = tmp_path / "reloaded"
    store.save_chain(adopted_chain, reload_dir)
    reloaded = store.load_chain(reload_dir, P.parameters(), _ACCEPT_EVERYTHING)
    assert reloaded is not None
    assert reloaded.state_root() == winning.state_root()
    assert reloaded.outputs == winning.outputs
    assert reloaded.total_supply() == winning.total_supply()
    assert [
        C.transaction_id(payload) for block in reloaded.blocks for payload in block.transactions
    ] == identifiers


# =====================================================================================
# 3. Crash mid-write
# =====================================================================================
#
# PLAN S-1 moved the state to a SQLite database in WAL mode, so the crash contract changed from
# "a torn JSON file" to "an interrupted transaction". These tests exercise the real thing rather
# than an exception raised in place of it: a **child process is killed with TerminateProcess**
# while it is inside the store's write transaction (the child parks on a marker *inside* the
# transaction so the kill lands there deterministically), and a second child is killed during the
# JSON -> database migration. The parent then opens the directory and asserts it recovered to a
# consistent previous state. There is no `except` that unwinds, no `KeyboardInterrupt`, no
# simulated power loss: the OS tears the process down and SQLite's own WAL recovery runs on reopen.


def persisted_node(data_dir, miner_key=MINER_A):
    """A real persisted node at height 1, its ledger already on disk."""
    node = Node(data_dir=pathlib.Path(data_dir), persist=True, peers=[])
    mine_empty(node.chain, miner_key)
    node._persist()
    return node


def _child_script(tmp_path, name, source):
    path = pathlib.Path(tmp_path) / name
    path.write_text(source, encoding="utf-8")
    return path


def _run_until_marker_and_kill(script, argument, marker):
    """Start a child, wait for `marker` on stdout, kill it, return every line read before the kill.

    The kill is ``TerminateProcess`` on Windows / SIGKILL on POSIX -- the process cannot run a
    cleanup handler, cannot flush a Python buffer, cannot close a transaction politely. That is the
    point: whatever is on disk is what the storage engine made durable.
    """
    process = subprocess.Popen(
        [sys.executable, str(script), str(argument), str(ROOT)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    lines: list[str] = []
    try:
        while True:
            line = process.stdout.readline()
            if not line:
                break
            lines.append(line.rstrip("\r\n"))
            if line.strip() == marker:
                break
        assert lines and lines[-1] == marker, (
            f"the child never reached {marker!r}; stdout={lines!r} "
            f"stderr={(process.stderr.read() if process.poll() is not None else '(still running)')!r}"
        )
        process.kill()
        process.wait(timeout=60)
    finally:
        if process.poll() is None:  # pragma: no cover - the marker/timeout path already killed it
            process.kill()
            process.wait(timeout=60)
    return lines


_CRASH_WRITER = """
import pathlib
import sys
import time

sys.path.insert(0, sys.argv[2])

from radix_testnet import store
from radix_testnet.node import Node

data_dir = pathlib.Path(sys.argv[1])
node = Node(data_dir=data_dir, persist=True, peers=[])
node.chain.miner_key = tuple(tuple([5] * 128) for _ in range(4))
node.chain.mine(timestamp=node.chain.tip.timestamp + 120, allow_empty=True)
print(
    "STATE",
    node.chain.height,
    node.chain.tip.block_hash().hex(),
    node.chain.state_root().hex(),
    flush=True,
)

# Fault-injection layer: park INSIDE the open write transaction, after the delta has been written
# and before COMMIT, so the parent's kill lands mid-commit rather than merely mid-save.
original_write_meta = store._write_meta


def park_before_commit(connection, chain, **kwargs):
    print("MID-WRITE", flush=True)
    time.sleep(120)
    return original_write_meta(connection, chain, **kwargs)


store._write_meta = park_before_commit
node._persist()
print("COMMITTED", flush=True)
"""

_CRASH_MIGRATOR = """
import pathlib
import sys
import time

sys.path.insert(0, sys.argv[2])

from radix_testnet import params as P
from radix_testnet import store

# Park with the replacement database fully written and fsynced but NOT yet renamed over the
# legacy JSON file: the narrowest window in which the migration could lose the original.
original_fsync = store._fsync_file


def park_before_install(path):
    print("MID-MIGRATION", flush=True)
    time.sleep(120)
    return original_fsync(path)


store._fsync_file = park_before_install
chain = store.load_chain(
    pathlib.Path(sys.argv[1]), P.parameters(), lambda *arguments, **keywords: True
)
print("LOADED", chain.height, chain.tip.block_hash().hex(), flush=True)
"""


def test_a_process_killed_inside_the_write_recovers_a_consistent_tip(tmp_path):
    """Kill the writing process mid-transaction; the next open must show the previous tip or the
    new one, and never a mixture.

    The child mines one block, prints the state it is about to persist, and parks inside the
    ``BEGIN IMMEDIATE ... COMMIT`` window. The parent kills it there. On reopen SQLite either
    replays the WAL tail (if the commit record made it) or discards it (if it did not); either
    outcome is a complete state, and the test accepts both while refusing anything in between.
    """
    node = persisted_node(tmp_path / "data")
    data_dir = node.data_dir
    saved_height = node.chain.height
    saved_tip = node.chain.tip.block_hash()
    saved_root = node.chain.state_root()

    script = _child_script(tmp_path, "crash-writer.py", _CRASH_WRITER)
    lines = _run_until_marker_and_kill(script, data_dir, "MID-WRITE")
    state_line = next(line for line in lines if line.startswith("STATE "))
    _tag, expected_height, expected_tip, expected_root = state_line.split()
    expected_height = int(expected_height)
    assert expected_height == saved_height + 1

    # The directory is loadable and is one of the two complete states, never a half-applied one.
    loaded = store.load_chain(data_dir, P.parameters(), _ACCEPT_EVERYTHING)
    assert loaded is not None
    assert loaded.height in (saved_height, expected_height)
    if loaded.height == expected_height:
        assert loaded.tip.block_hash().hex() == expected_tip
        assert loaded.state_root().hex() == expected_root
    else:
        assert loaded.tip.block_hash() == saved_tip
        assert loaded.state_root() == saved_root
    # Whichever tip survived, the ledger it carries is the one that tip committed to.
    assert loaded.state_root() == loaded.tip.state_root

    code, output = run_chain_tool("check", data_dir)
    assert code == 0, output
    assert "PASS" in output
    assert f"height    {loaded.height}" in output
    assert loaded.tip.block_hash().hex() in output

    # A restart of the node agrees with the store's own answer.
    restarted = Node(data_dir=data_dir, persist=True, peers=[])
    assert restarted.chain.height == loaded.height
    assert restarted.chain.tip.block_hash() == loaded.tip.block_hash()
    assert restarted.chain.state_root() == loaded.state_root()


def test_a_process_killed_during_the_migration_leaves_the_old_file_intact(tmp_path):
    """Kill the JSON -> database migration before the rename; the directory must still load.

    The migration builds the database at a temporary name, fsyncs it, keeps the JSON as
    ``chain.json.v8.bak`` and only then renames the database over ``chain.json``. The child is
    killed in the window where the new database is complete but not yet installed. The original
    JSON must be untouched (it is the migration's undo), the backup must exist, and the next
    start must migrate again and reproduce the same ledger.
    """
    data_dir = tmp_path / "legacy"
    data_dir.mkdir()
    chain = fresh_chain()
    chain.miner_key = MINER_A
    mine_empty(chain, MINER_A)
    store.save_chain_document(chain, data_dir)  # the legacy whole-document writer
    original_json = (data_dir / store.STATE_FILE).read_bytes()
    assert store.state_file_format(data_dir / store.STATE_FILE) == "legacy-json"
    expected_tip = chain.tip.block_hash()
    expected_root = chain.state_root()

    script = _child_script(tmp_path, "crash-migrator.py", _CRASH_MIGRATOR)
    _run_until_marker_and_kill(script, data_dir, "MID-MIGRATION")

    # The kill landed before the rename: the legacy JSON is still the state file, byte for byte.
    assert store.state_file_format(data_dir / store.STATE_FILE) == "legacy-json"
    assert (data_dir / store.STATE_FILE).read_bytes() == original_json
    assert (data_dir / store.MIGRATION_BACKUP_FILE).read_bytes() == original_json

    # The next start migrates again, from the untouched original, and lands on the same ledger.
    loaded = store.load_chain(data_dir, P.parameters(), _ACCEPT_EVERYTHING)
    assert loaded is not None
    assert loaded.height == chain.height
    assert loaded.tip.block_hash() == expected_tip
    assert loaded.state_root() == expected_root
    info = store.state_info(data_dir)
    assert info["format"] == "state-database-wal"
    assert info["schema_version"] == store.STATE_VERSION
    assert (data_dir / store.MIGRATION_BACKUP_FILE).read_bytes() == original_json
    code, output = run_chain_tool("check", data_dir)
    assert code == 0, output


def test_a_truncated_database_is_refused_by_the_tool_and_the_node(tmp_path):
    """A genuinely half-written state file must be refused loudly, never loaded.

    This is the other branch of the recovery contract: when the file itself is torn (a filesystem
    that does not give SQLite's atomic page writes, or a hand-truncated file), neither the node nor
    the operator tool may present it as a consistent ledger. The file must also be left exactly as
    found, so the operator can restore a backup from it.
    """
    node = persisted_node(tmp_path / "data")
    state_file = node.data_dir / store.STATE_FILE
    payload = state_file.read_bytes()
    state_file.write_bytes(payload[: len(payload) // 2])
    truncated = state_file.read_bytes()

    code, output = run_chain_tool("check", node.data_dir)
    assert code == 1, output
    assert "FAIL" in output
    assert "corrupt" in output.lower() or "not a database" in output.lower()

    with pytest.raises(StateError) as caught:
        Node(data_dir=node.data_dir, persist=True, peers=[])
    message = str(caught.value)
    assert "could not be read" in message
    assert "left untouched" in message
    assert state_file.read_bytes() == truncated, (
        "a failed start rewrote the corrupt ledger instead of leaving it for the operator"
    )


def test_a_truncated_legacy_json_file_is_refused_by_the_tool_and_the_node(tmp_path):
    """The pre-S-1 form of the same contract: a torn JSON file must not be silently upgraded."""
    data_dir = tmp_path / "legacy"
    data_dir.mkdir()
    chain = fresh_chain()
    store.save_chain_document(chain, data_dir)
    state_file = data_dir / store.STATE_FILE
    payload = state_file.read_bytes()
    state_file.write_bytes(payload[: len(payload) // 2])

    code, output = run_chain_tool("check", data_dir)
    assert code == 1, output
    assert "not valid JSON" in output
    assert "Restore from a backup" in output

    with pytest.raises(StateError) as caught:
        Node(data_dir=data_dir, persist=True, peers=[])
    assert "could not be read" in str(caught.value)


def test_a_tampered_ledger_is_not_loaded_silently(tmp_path):
    """A syntactically valid database whose blocks and ledger disagree must be refused.

    The file opens, every row parses, and the tip's committed state root no longer describes the
    ledger the store hands back -- the exact shape of a partial restore, a copy from another data
    directory, or a row edited by hand. ``chain_tool check`` catches it by design, and node startup
    applies the same check, so it cannot be loaded silently and then rewritten by ``_persist``,
    which would make the corruption permanent.
    """
    import sqlite3

    node = persisted_node(tmp_path / "data")
    mine_empty(node.chain, MINER_A)
    node._persist()
    assert node.chain.height == 2
    saved_tip = node.chain.tip.block_hash()

    state_file = node.data_dir / store.STATE_FILE
    with sqlite3.connect(state_file) as connection:
        connection.execute(
            "DELETE FROM blocks WHERE height = (SELECT MAX(height) FROM blocks)"
        )
        connection.commit()

    code, output = run_chain_tool("check", node.data_dir)
    assert code == 1, output
    # The store's own metadata/row consistency check catches this before the state-root comparison
    # even runs: the recorded tip is no longer the hash of the last block the database carries.
    assert "records tip" in output or "state root does not match" in output

    with pytest.raises(StateError):
        Node(data_dir=node.data_dir, persist=True, peers=[])
    assert saved_tip  # the fixture had a committed tip to lose


# =====================================================================================
# 4. Disk full
# =====================================================================================


def test_a_full_disk_leaves_the_ledger_consistent_and_the_delta_retried(tmp_path, monkeypatch):
    """Make SQLite answer ``SQLITE_FULL`` and assert the committed state did not move.

    The failure is injected where a real full filesystem produces it: ``PRAGMA max_page_count`` is
    pinned to the database's current page count, so the next transaction that needs to grow the
    file returns ``SQLITE_FULL`` from the VFS layer -- a real storage-engine failure, not an
    exception raised in place of one. The store must translate it to ``OSError(ENOSPC)`` (the errno
    an operator's tooling already understands), leave the last committed tip intact, keep the
    unpersisted delta owed, and succeed on the retry when space is available.
    """
    node = persisted_node(tmp_path / "data")
    data_dir = node.data_dir
    saved_height = node.chain.height
    saved_tip = node.chain.tip.block_hash()
    saved_root = node.chain.state_root()

    # A newer ledger in memory that cannot be written. Enough blocks that the write must allocate
    # new pages rather than fit in existing free space.
    for _ in range(30):
        mine_empty(node.chain, MINER_A, timestamp=node.chain.tip.timestamp + TARGET_INTERVAL)
    in_memory_height = node.chain.height
    assert in_memory_height > saved_height
    assert bool(node.chain._ledger_journal), "the fixture must have a delta to persist"

    real_open = store._open_database

    def no_growth(path):
        connection = real_open(path)
        page_count = int(connection.execute("PRAGMA page_count").fetchone()[0])
        connection.execute(f"PRAGMA max_page_count={page_count}")
        return connection

    monkeypatch.setattr(store, "_open_database", no_growth)
    with pytest.raises(OSError) as caught:
        node._persist()
    assert caught.value.errno == errno.ENOSPC, caught.value

    # 1. The ledger on disk is the previous committed one, consistent and complete.
    on_disk = store.load_chain(data_dir, P.parameters(), _ACCEPT_EVERYTHING)
    assert on_disk.height == saved_height
    assert on_disk.tip.block_hash() == saved_tip
    assert on_disk.state_root() == saved_root
    code, output = run_chain_tool("check", data_dir)
    assert code == 0, output
    assert f"height    {saved_height}" in output

    # 2. The delta is still owed, so nothing the node accepted was silently dropped on disk.
    assert bool(node.chain._ledger_journal)

    # 3. The node still serves reads from memory while writes are failing.
    status = node.status()
    assert status["height"] == in_memory_height
    served = node.handle_p2p({"type": "getchain"})
    assert served["type"] == "chain"
    assert len(served["blocks"]) == in_memory_height + 1

    # 4. When space comes back, the same node persists the retained delta in one transaction.
    monkeypatch.undo()
    node._persist()
    after = store.load_chain(data_dir, P.parameters(), _ACCEPT_EVERYTHING)
    assert after.height == in_memory_height
    assert after.tip.block_hash() == node.chain.tip.block_hash()
    assert after.state_root() == node.chain.state_root()
    assert not node.chain._ledger_journal
    assert not list(data_dir.glob(".tmp-*")), "a failed save leaked a temporary file"


# =====================================================================================
# 5. Clock skew
# =====================================================================================


def honest_block(chain, timestamp):
    """A block an honest miner would produce at ``timestamp``, mined for real.

    The coinbase is set, so the state root has to be computed prospectively exactly as
    ``Chain.mine`` does; the nonce is then searched. Only the clock is skewed -- everything
    else about this block is valid, which is what makes it a test of the drift window alone.
    """
    block = Block(
        height=chain.height + 1,
        previous=chain.anchor,
        anchor=chain.anchor,
        transactions=(),
        nonce=0,
        timestamp=int(timestamp),
        target=chain.next_target(),
        coinbase=encoded_key(MINER_C),
        state_root=b"",
    )
    block = chain._with_prospective_state_root(block)
    return mine_nonce(block)


@pytest.mark.parametrize(
    ("label", "clock_skew"),
    [
        ("node clock ahead of the honest miner", C.FUTURE_DRIFT - 60),
        ("node clock behind the honest miner", -(C.FUTURE_DRIFT - 60)),
    ],
)
def test_an_honest_block_inside_the_drift_window_is_accepted(
    tmp_path, template_faucet, frozen_chain_clock, label, clock_skew
):
    """A node whose clock is nearly the whole drift window away from the miner accepts it.

    Determinism: "the node's clock" is the frozen ``chain.time`` reference; the honest
    miner's timestamp is the fixed ``HONEST_NOW``. No real time is involved, so the two
    cases sit at a fixed 7000-second skew rather than wherever the test machine's clock
    happens to be.
    """
    frozen_chain_clock.now = HONEST_NOW + clock_skew
    node = in_memory_node(tmp_path / "node", template_faucet, MINER_C)
    assert node.chain.height == 0

    block = honest_block(node.chain, HONEST_NOW)
    reply = node.handle_p2p({"type": "block", "block": block.to_wire()})
    assert reply.get("type") == "ok", f"{label}: an honest block was refused: {reply}"
    assert node.chain.height == 1
    assert node.chain.tip.block_hash() == block.block_hash()


@pytest.mark.parametrize(
    ("label", "clock_skew", "block_offset"),
    [
        # The miner posts a timestamp beyond FUTURE_DRIFT ahead of an honest node.
        ("a miner posting beyond the drift window", 0, C.FUTURE_DRIFT + 1),
        # The node's own clock lags so far behind that an honest block is beyond its window.
        ("a node clock lagging beyond the drift window", -(C.FUTURE_DRIFT + 60), 0),
    ],
)
def test_a_block_outside_the_drift_window_is_refused(
    tmp_path, template_faucet, frozen_chain_clock, label, clock_skew, block_offset
):
    """The boundary is usable inside and enforced outside, with the specific refusal."""
    frozen_chain_clock.now = HONEST_NOW + clock_skew
    node = in_memory_node(tmp_path / "node", template_faucet, MINER_C)

    block = honest_block(node.chain, HONEST_NOW + block_offset)
    reply = node.handle_p2p({"type": "block", "block": block.to_wire()})
    assert reply.get("type") == "error", f"{label}: an out-of-window block was accepted"
    assert "too far in the future" in reply["reason"], reply
    assert node.chain.height == 0, f"{label}: the refused block was applied anyway"


# =====================================================================================
# 6. Byzantine peer
# =====================================================================================


@pytest.fixture
def byzantine_target(tmp_path, template_faucet):
    """An honest node at height 2 with a real listener for the byzantine peer to dial."""
    node = in_memory_node(tmp_path / "node", template_faucet, MINER_A)
    mine_empty(node.chain, MINER_A)
    mine_empty(node.chain, MINER_A)
    assert node.chain.height == 2
    server, address = start_listener(node)
    try:
        yield node, address
    finally:
        server.stop()


def push_block(address, block):
    """Send a block to a listener exactly as a peer does, over the authenticated transport."""
    return p2p.Peer.parse(address).call({"type": "block", "block": block.to_wire()})


def test_a_peer_block_with_a_bad_state_root_is_refused(byzantine_target):
    """A valid-looking block whose header lies about the ledger it produces."""
    node, address = byzantine_target
    before = chain_fingerprint(node)
    liar = mine_nonce(next_block(node.chain, state_root=b"\x00" * 32))

    with pytest.raises(p2p.PeerError, match="state root does not match the ledger it produces"):
        push_block(address, liar)

    assert chain_fingerprint(node) == before, "a refused block changed the node's chain"


def test_a_peer_block_with_the_wrong_target_is_refused(byzantine_target):
    """A block that claims a different difficulty from the one the chain requires."""
    node, address = byzantine_target
    before = chain_fingerprint(node)
    expected = node.chain.next_target()
    wrong = expected // 2 if expected > C.MIN_TARGET else expected * 2
    assert wrong != expected

    with pytest.raises(p2p.PeerError, match="block claims target") as caught:
        push_block(address, next_block(node.chain, target=wrong))
    assert str(expected) in str(caught.value), "the refusal must name the target it requires"

    assert chain_fingerprint(node) == before, "a refused block changed the node's chain"


def test_a_peer_block_with_a_forged_coinbase_is_refused(byzantine_target):
    """A block reward addressed by a malformed coinbase key.

    *Partial coverage note:* the coinbase is an **address, not a signature** -- a miner
    legitimately names any recipient, so there is no such thing as "claiming a reward that
    is not yours" to refuse at the block level. What can be refused is a coinbase that is
    not one well-formed key, and both shapes are covered here: the length the limits rule
    names, and a right-length encoding that is not canonical.
    """
    node, address = byzantine_target
    before = chain_fingerprint(node)

    # Wrong length: refused by `check_limits` by name, before any hashing.
    with pytest.raises(
        p2p.PeerError, match=f"coinbase key must be empty or {ONE_COINBASE_KEY_BYTES} bytes"
    ):
        push_block(address, next_block(node.chain, coinbase=b"\x00" * 512))

    # Right length, non-canonical coefficients: refused after proof-of-work, during apply.
    # The refusal comes from the key decoder as a `ValueError`, so it names the encoding
    # defect rather than the coinbase field -- see the T-6 report for this observation.
    non_canonical = b"\xff" * ONE_COINBASE_KEY_BYTES
    with pytest.raises(p2p.PeerError, match="non-canonical coefficient encoding"):
        push_block(address, mine_nonce(next_block(node.chain, coinbase=non_canonical)))

    assert chain_fingerprint(node) == before, "a refused block changed the node's chain"


def test_a_replayed_block_is_acknowledged_but_never_reapplied(byzantine_target):
    """A block this node already has, re-sent: idempotent acknowledgement, never a second apply.

    N-5 made duplicate block delivery ordinary -- two peers can announce the same block -- so
    the answer to a block whose hash is already in the dedup window is ``ok`` with
    ``known: true`` rather than a refusal. The safety property the old assertion encoded is
    kept and asserted directly: the block never reaches `Chain.append` again, the chain
    fingerprint is unchanged, and a replay of a block that is *not* in the window is still
    refused as a non-successor instead of being applied.
    """
    node, address = byzantine_target
    # A real node records every accepted block; this fixture mines straight into the chain, so
    # record the tip the way `handle_p2p`/`broadcast_block` would have.
    node._remember_block(node.chain.tip)
    before = chain_fingerprint(node)
    appended = []
    original_append = node.chain.append

    def counting_append(block, *args, **kwargs):
        result = original_append(block, *args, **kwargs)
        appended.append(block.block_hash().hex())
        return result

    node.chain.append = counting_append
    try:
        reply = push_block(address, node.chain.tip)
        assert reply.get("type") == "ok", reply
        assert reply.get("known") is True, reply

        # An older block that has fallen out of the dedup window is still refused by the
        # successor rule rather than silently applied.
        with pytest.raises(p2p.PeerError, match="does not follow our tip"):
            push_block(address, node.chain.blocks[1])
    finally:
        node.chain.append = original_append

    assert appended == [], "a replayed block reached the chain"
    assert chain_fingerprint(node) == before, "a replayed block changed the node's chain"

    # The listener survived both replies and still reports the unchanged chain.
    hello = p2p.Peer.parse(address).call({"type": "hello"})
    assert hello["height"] == before["height"]
    assert hello["tip"] == before["tip"]
