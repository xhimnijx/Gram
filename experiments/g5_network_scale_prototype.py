"""G-5 prototype: the 100-node fork / partition / reorg / restart flow, measured.

This is the executable draft of ``tests/test_network_scale.py``. It builds a real
100-node network in one process (100 ``Node`` objects, 100 real loopback listeners,
real authenticated sockets) and runs the four G-5 properties in order, printing a
per-phase timing so the test module can be budgeted against a measured number instead
of a guess.

Run it from the repository root (stderr carries the nodes' JSON logs):

    python experiments/g5_network_scale_prototype.py 2> build/g5-prototype.log

It is *not* imported by the suite; the assertions it makes are the ones the test
module makes, so a failure here is a real finding, not a prototype artefact.
"""

from __future__ import annotations

import copy
import json
import pathlib
import sys
import time

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import pytest  # noqa: E402  (imported by the reused test_chaos module anyway)

from radix_core.candidate_b.lattice.params import SMILE  # noqa: E402
from radix_testnet import chain as C  # noqa: E402
from radix_testnet import params as P  # noqa: E402
from radix_testnet import prover  # noqa: E402
from radix_testnet import store  # noqa: E402
from radix_testnet.chain import TARGET_INTERVAL  # noqa: E402
from radix_testnet.node import Node  # noqa: E402

# Reuse the T-6 helpers verbatim: one node-construction path, one listener path.
from test_chaos import (  # noqa: E402
    HONEST_NOW,
    _FrozenChainClock,
    in_memory_node,
    mine_empty,
    start_listener,
)

#: The fixed clock the whole run uses; see test_chaos.frozen_chain_clock.
C.time = _FrozenChainClock(HONEST_NOW)

BUILD = ROOT / "build" / "g5-network-scale"
NODES = 100
HUBS = 4
LEAVES = NODES - HUBS  # 96, 24 per hub

#: Deterministic miner identities (the chaos-suite technique: constant polynomials in [0, q)).
def miner(fill: int):
    return tuple(tuple([fill] * SMILE.ring_degree) for _ in range(SMILE.matrix_rows))


MINE_BASE = miner(3)
MINE_FORK_A = miner(5)
MINE_FORK_B = miner(7)
MINE_PART_A = miner(9)
MINE_PART_B = miner(11)
MINE_REORG_A = miner(13)
MINE_REORG_B = miner(15)
MINE_RESTART_A = miner(17)
MINE_RESTART_B = miner(19)


# --------------------------------------------------------------------------- timing


class Phase:
    """A named section with a wall-clock bracket and a print on exit."""

    def __init__(self, name):
        self.name = name

    def __enter__(self):
        self.started = time.perf_counter()
        return self

    def __exit__(self, *exc_info):
        elapsed = time.perf_counter() - self.started
        print(f"[time] {self.name}: {elapsed:.2f} s", flush=True)
        return False


# --------------------------------------------------------------------------- network


class Network:
    """100 real nodes and 100 real listeners on loopback."""

    def __init__(self, root: pathlib.Path, faucet):
        self.root = root
        self.faucet = faucet
        self.nodes: list[Node] = []
        self.servers = []
        self.addresses: list[str] = []

    # -- construction -------------------------------------------------------

    def build(self):
        for index in range(NODES):
            node = in_memory_node(
                self.root / f"node-{index:03d}", self.faucet, MINE_BASE
            )
            server, address = start_listener(node)
            self.nodes.append(node)
            self.servers.append(server)
            self.addresses.append(address)
        # Every node is on the same genesis before anything else happens.
        assert len({node.chain.blocks[0].block_hash() for node in self.nodes}) == 1

    def stop(self, indices=None):
        for index in indices if indices is not None else range(len(self.nodes)):
            self.servers[index].stop()

    # -- topology -----------------------------------------------------------

    @staticmethod
    def leaf_hub(leaf_index: int) -> int:
        """Leaf index 0..95 -> hub 0..3 (24 leaves each)."""
        return leaf_index // 24

    def leaf_owner(self, node_index: int) -> int:
        return self.leaf_hub(node_index - HUBS)

    def mesh_topology(self):
        """The whole network: 4 hubs, fully linked to each other and to their 24 leaves.

        Hub degree is 3 + 24 = 27, below the block relay queue's capacity of 32, so a
        hub can announce one block to every peer without a single queue drop.
        """
        for index in range(NODES):
            self.nodes[index].peers = []
        for hub in range(HUBS):
            peers = [other for other in range(HUBS) if other != hub]
            for leaf in range(LEAVES):
                if self.leaf_hub(leaf) == hub:
                    peers.append(HUBS + leaf)
            self.nodes[hub].peers = [self.addresses[p] for p in peers]
        for leaf in range(LEAVES):
            node_index = HUBS + leaf
            self.nodes[node_index].peers = [self.addresses[self.leaf_hub(leaf)]]

    def partition_topology(self):
        """Two halves that share no edge: {hub0, hub1, leaves 0..47} and {hub2, hub3, leaves 48..95}."""
        self.mesh_topology()
        for hub in range(HUBS):
            peers = [other for other in range(HUBS) if other != hub]
            for leaf in range(LEAVES):
                if self.leaf_hub(leaf) == hub:
                    peers.append(HUBS + leaf)
            self.nodes[hub].peers = [
                self.addresses[p]
                for p in peers
                if (p < HUBS and (p // 2) == (hub // 2))  # only the sibling hub survives
                or (p >= HUBS and (p - HUBS) // 48 == hub // 2)  # only same-half leaves survive
            ]

    def group(self, half: int) -> list[int]:
        """Node indices in partition half 0 or 1."""
        return [index for index in range(NODES) if (index < HUBS and index // 2 == half)
                or (index >= HUBS and (index - HUBS) // 48 == half)]

    # -- network operations -------------------------------------------------

    def sync(self, targets, source: int, *, expect_adopted: bool | None = True) -> list[dict]:
        results = []
        for index in targets:
            if index == source:
                continue
            result = self.nodes[index].sync_from(self.addresses[source])
            if expect_adopted is not None:
                assert result["adopted"] is expect_adopted, (index, result)
            results.append(result)
        return results

    def wait_until(self, predicate, timeout: float = 120.0, what: str = "condition") -> None:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if predicate():
                return
            # Drain relay queues so a queued hop is not mistaken for a stalled one.
            for node in self.nodes:
                node.wait_for_relay(timeout=0.2)
            time.sleep(0.01)
        heights = {index: node.chain.height for index, node in enumerate(self.nodes)}
        print(f"[diagnostic] heights at timeout: {heights}", flush=True)
        raise AssertionError(f"timed out after {timeout:.0f} s waiting for {what}")

    def wait_heights(self, expected: dict[int, int], timeout: float = 120.0, what="") -> None:
        self.wait_until(
            lambda: all(self.nodes[i].chain.height == h for i, h in expected.items()),
            timeout=timeout,
            what=what or f"heights {expected}",
        )

    def propagate(self, source: int, block, *, targets=None, expected_heights: dict[int, int] | None = None,
                  timeout: float = 120.0) -> dict[str, str]:
        """Announce one block from ``source`` and wait until the targets have it.

        ``wait=True`` on the broadcast makes every direct edge synchronous, so a direct
        peer that was reached reports ``ok``/``known``; downstream relays are asynchronous
        and are awaited by ``wait_heights``.
        """
        outcomes = self.nodes[source].broadcast_block(block, wait=True)
        for address, outcome in outcomes.items():
            assert outcome in ("ok", "known"), (source, address, outcome)
        if expected_heights:
            self.wait_heights(expected_heights, timeout=timeout)
        return outcomes

    # -- assertions ---------------------------------------------------------

    def fingerprint(self, index: int) -> dict:
        chain = self.nodes[index].chain
        return {
            "height": chain.height,
            "tip": chain.tip.block_hash().hex(),
            "work": chain.cumulative_work(),
            "state_root": chain.state_root().hex(),
            "committed_root": chain.tip.state_root.hex(),
            "outputs": sorted(
                (identifier.hex(), repr(note.key), note.value)
                for identifier, note in chain.outputs.items()
            ),
            "spent_tags": sorted(tag.hex() for tag in chain.spent_tags),
            "supply": json.dumps(chain.total_supply(), sort_keys=True),
            "blocks": [block.block_hash().hex() for block in chain.blocks],
            "transactions": [
                C.transaction_id(payload)
                for block in chain.blocks
                for payload in block.transactions
            ],
        }

    def assert_all_agree(self, *, tip: str | None = None, label: str = "") -> dict:
        fingerprints = [self.fingerprint(index) for index in range(NODES)]
        first = fingerprints[0]
        for index, fingerprint in enumerate(fingerprints[1:], start=1):
            assert fingerprint == first, f"{label}: node {index} disagrees with node 0"
        if tip is not None:
            assert first["tip"] == tip, f"{label}: tip {first['tip']} != {tip}"
        assert first["state_root"] == first["committed_root"], (
            f"{label}: the tip does not commit to the ledger the node holds"
        )
        return first

    def assert_blocks_absent(self, blocks, label: str = "") -> None:
        abandoned = {block.block_hash().hex() for block in blocks}
        for index, node in enumerate(self.nodes):
            present = {block.block_hash().hex() for block in node.chain.blocks} & abandoned
            assert not present, f"{label}: node {index} kept an abandoned block {present}"

    def assert_node_blocks_absent(self, index: int, blocks, label: str = "") -> None:
        abandoned = {block.block_hash().hex() for block in blocks}
        present = {block.block_hash().hex() for block in self.nodes[index].chain.blocks}
        assert not (present & abandoned), (
            f"{label}: node {index} kept an abandoned block {present & abandoned}"
        )

    def coin_count(self, index: int, key) -> int:
        return sum(1 for note in self.nodes[index].chain.outputs.values() if note.key == key)

    def assert_coin_count(self, key, expected: int, label: str = "") -> None:
        counts = {self.coin_count(index, key) for index in range(NODES)}
        assert counts == {expected}, f"{label}: coin counts {counts} != {{{expected}}}"

    def clone_tip_chain(self, index: int = 1):
        """A real serialisation round-trip of a chain (the chaos suite's `clone_chain`)."""
        chain = self.nodes[index].chain
        clone = store.chain_from_dict(
            store.chain_to_dict(chain), chain.parameters, chain.verify
        )
        assert clone.tip.block_hash() == chain.tip.block_hash()
        return clone


# --------------------------------------------------------------------------- phases


def phase_fork(network: Network, timings: dict):
    """Property 1: two miners fork from a shared tip; every node ends on the heavier branch."""
    with Phase("fork") as phase:
        mine_n = 3
        fork_a = []
        for _ in range(mine_n):
            fork_a.append(mine_empty(network.nodes[0].chain, MINE_FORK_A))
        fork_b = []
        for _ in range(mine_n + 1):
            fork_b.append(mine_empty(network.nodes[1].chain, MINE_FORK_B))
        base_height = fork_a[0].height - 1
        assert network.nodes[0].chain.cumulative_work() < network.nodes[1].chain.cumulative_work()

        adopters_a = list(range(2, 51))
        adopters_b = list(range(51, NODES))
        network.sync(adopters_a, 0)
        network.sync(adopters_b, 1)
        assert {network.nodes[i].chain.tip.block_hash() for i in adopters_a} == {
            fork_a[-1].block_hash()
        }
        assert {network.nodes[i].chain.tip.block_hash() for i in adopters_b} == {
            fork_b[-1].block_hash()
        }

        # Heal: the losing half reorgs onto the heavier branch; the winning half keeps it.
        network.sync(adopters_a, 1)
        network.sync([0], 1)
        network.sync(adopters_b, 1, expect_adopted=False)
        result = network.assert_all_agree(
            tip=fork_b[-1].block_hash().hex(), label="fork"
        )
        assert result["height"] == base_height + mine_n + 1
        network.assert_blocks_absent(fork_a, "fork")
        network.assert_coin_count(MINE_FORK_A, 0, "fork")
        network.assert_coin_count(MINE_FORK_B, mine_n + 1, "fork")
    timings["fork"] = time.perf_counter() - phase.started


def phase_partition(network: Network, timings: dict):
    """Property 2: two disconnected halves mine different heights; on heal all 100 converge."""
    with Phase("partition") as phase:
        base_height = network.nodes[0].chain.height
        network.partition_topology()
        half_a, half_b = network.group(0), network.group(1)
        # Prove the partition is total: no configured peer of one half is in the other.
        allowed = {index: set(half_a if index in half_a else half_b) for index in range(NODES)}
        for index, node in enumerate(network.nodes):
            for address in node.peers:
                peer = network.addresses.index(address)
                assert peer in allowed[index], f"partition leaked an edge {index}->{peer}"

        side_a = []
        for _ in range(2):
            block = mine_empty(network.nodes[0].chain, MINE_PART_A)
            side_a.append(block)
            network.propagate(0, block, expected_heights={
                index: block.height for index in half_a
            }, timeout=120)
        side_b = []
        for _ in range(3):
            block = mine_empty(network.nodes[2].chain, MINE_PART_B)
            side_b.append(block)
            network.propagate(2, block, expected_heights={
                index: block.height for index in half_b
            }, timeout=120)

        assert {network.nodes[i].chain.height for i in half_a} == {base_height + 2}
        assert {network.nodes[i].chain.height for i in half_b} == {base_height + 3}
        assert network.nodes[0].chain.tip.block_hash() != network.nodes[2].chain.tip.block_hash()

        # Heal. The halves were never re-pointed at each other's nodes; the operator
        # restores the full mesh and every node catches up from the heavier half.
        network.mesh_topology()
        network.sync(half_a, 2)
        result = network.assert_all_agree(tip=side_b[-1].block_hash().hex(), label="partition")
        assert result["height"] == base_height + 3
        network.assert_blocks_absent(side_a, "partition")
        network.assert_coin_count(MINE_PART_A, 0, "partition")
        network.assert_coin_count(MINE_PART_B, 3, "partition")
    timings["partition"] = time.perf_counter() - phase.started


def phase_reorg(network: Network, timings: dict):
    """Property 3: all nodes adopt branch A, then a heavier branch B reorgs them under load."""
    with Phase("reorg") as phase:
        base_height = network.nodes[0].chain.height
        # Two miners fork from the shared tip. B builds in the dark; A is announced first.
        losing_block = mine_empty(network.nodes[4].chain, MINE_REORG_A)
        winning_blocks = [mine_empty(network.nodes[5].chain, MINE_REORG_B) for _ in range(5)]
        assert network.nodes[4].chain.cumulative_work() < network.nodes[5].chain.cumulative_work()

        # Branch A reaches the whole network by real relay, one block at a time.
        network.propagate(
            4, losing_block,
            expected_heights={index: base_height + 1 for index in range(NODES) if index != 5},
        )
        losing_block_2 = mine_empty(network.nodes[4].chain, MINE_REORG_A)
        network.propagate(
            4, losing_block_2,
            expected_heights={index: base_height + 2 for index in range(NODES) if index != 5},
        )
        # ...except node 5, which is on its own longer branch.
        assert network.nodes[5].chain.height == base_height + 5

        # "Under load": the losing miner keeps producing while the reorg is injected.
        losing_block_3 = mine_empty(network.nodes[4].chain, MINE_REORG_A)
        network.nodes[4].broadcast_block(losing_block_3, wait=False)
        network.sync(list(range(NODES)), 5)

        result = network.assert_all_agree(
            tip=winning_blocks[-1].block_hash().hex(), label="reorg"
        )
        assert result["height"] == base_height + 5
        network.assert_blocks_absent(
            [losing_block, losing_block_2, losing_block_3], "reorg"
        )
        network.assert_coin_count(MINE_REORG_A, 0, "reorg")
        network.assert_coin_count(MINE_REORG_B, 5, "reorg")
    timings["reorg"] = time.perf_counter() - phase.started


def phase_restart(network: Network, timings: dict):
    """Property 4: stopped nodes resync; a node restarted mid-reorg does not return on the loser."""
    with Phase("restart") as phase:
        base_height = network.nodes[0].chain.height
        # A' (later abandoned) and B' (later adopted) fork from the shared tip: B' is
        # built in the dark first, so the losing-branch announcement below cannot drag
        # node 7 onto A' before it has produced the winning branch.
        winning_blocks = [mine_empty(network.nodes[7].chain, MINE_RESTART_B) for _ in range(4)]
        losing_blocks = []
        for number in range(1, 3):
            block = mine_empty(network.nodes[6].chain, MINE_RESTART_A)
            losing_blocks.append(block)
            # Everyone sees A' first: the persisted losing branch, announced and relayed
            # one block at a time so every node's tip advances in the same order.
            network.propagate(
                6, block,
                expected_heights={
                    index: base_height + number
                    for index in range(NODES)
                    if index not in (6, 7)
                },
            )
        assert network.nodes[6].chain.cumulative_work() < network.nodes[7].chain.cumulative_work()

        # Persist the restart subset on A' and stop them.
        restarting = list(range(10, 20))
        persisted = {}
        for index in restarting:
            data_dir = network.nodes[index].data_dir
            data_dir.mkdir(parents=True, exist_ok=True)
            store.save_chain(network.nodes[index].chain, data_dir)
            persisted[index] = data_dir
            network.servers[index].stop()
        # A stopped node is not dialled: drop it from every peer list.
        for node in network.nodes:
            node.peers = [address for address in node.peers
                          if address not in {network.addresses[i] for i in restarting}]

        # The network begins to reorg: the hub half adopts B' while the rest still holds A'.
        hub_half = [
            index
            for index in list(range(0, HUBS)) + list(range(HUBS, 52))
            if index not in restarting and index != 7
        ]
        network.sync(hub_half, 7)
        assert {network.nodes[i].chain.tip.block_hash() for i in hub_half} == {
            winning_blocks[-1].block_hash()
        }
        assert network.nodes[60].chain.tip.block_hash() == losing_blocks[-1].block_hash()

        def restart(indices):
            for index in indices:
                loaded = store.load_chain(
                    persisted[index], P.parameters(), prover.verify_tagged
                )
                assert loaded is not None
                assert loaded.tip.block_hash() == losing_blocks[-1].block_hash(), (
                    f"the persisted state of node {index} is not the losing branch"
                )
                node = in_memory_node(
                    persisted[index].parent / f"restarted-{index:03d}", network.faucet,
                    MINE_BASE, chain=loaded,
                )
                server, address = start_listener(node)
                network.nodes[index] = node
                network.servers[index] = server
                network.addresses[index] = address
            # Re-point the leaves and their hubs at the restarted identities.
            network.mesh_topology()

        # First batch restarts while the network is still split between A' and B'.
        restart(restarting[:5])
        network.sync(restarting[:5], 7)
        for index in restarting[:5]:
            assert network.nodes[index].chain.tip.block_hash() == winning_blocks[-1].block_hash()
            network.assert_node_blocks_absent(index, losing_blocks, "restart mid-reorg")

        # The rest of the network finishes the reorg.
        stragglers = [
            index
            for index in range(NODES)
            if index not in hub_half and index not in restarting and index != 7
        ]
        network.sync(stragglers, 7)

        # Second batch restarts into an already-converged network.
        restart(restarting[5:])
        network.sync(restarting[5:], 7)

        result = network.assert_all_agree(
            tip=winning_blocks[-1].block_hash().hex(), label="restart"
        )
        assert result["height"] == base_height + 4
        network.assert_blocks_absent(losing_blocks, "restart")
        network.assert_coin_count(MINE_RESTART_A, 0, "restart")
        network.assert_coin_count(MINE_RESTART_B, 4, "restart")
    timings["restart"] = time.perf_counter() - phase.started


# --------------------------------------------------------------------------- driver


def main():
    BUILD.mkdir(parents=True, exist_ok=True)
    print(f"python={sys.version.split()[0]} platform={sys.platform}", flush=True)
    overall = time.perf_counter()
    timings = {}

    with Phase("build 100 nodes + 100 listeners") as phase:
        import psutil

        faucet = P.genesis_wallet(P.parameters())
        network = Network(BUILD, faucet)
        network.build()
        network.mesh_topology()
        print(f"rss after build: {psutil.Process().memory_info().rss / 1048576:.0f} MiB", flush=True)
    timings["build"] = time.perf_counter() - phase.started

    with Phase("common tip") as phase:
        for _ in range(3):
            mine_empty(network.nodes[0].chain, MINE_BASE)
        network.sync(range(1, NODES), 0)
        network.assert_all_agree(label="common-tip")
        print(f"rss after common tip: {psutil.Process().memory_info().rss / 1048576:.0f} MiB")
    timings["common-tip"] = time.perf_counter() - phase.started

    phase_fork(network, timings)
    phase_partition(network, timings)
    phase_reorg(network, timings)
    phase_restart(network, timings)

    total = time.perf_counter() - overall
    print("\n=== timings ===", flush=True)
    for name, seconds in timings.items():
        print(f"{name:12s} {seconds:7.2f} s", flush=True)
    print(f"{'total':12s} {total:7.2f} s", flush=True)
    print("all properties held", flush=True)
    network.stop()


if __name__ == "__main__":
    main()
