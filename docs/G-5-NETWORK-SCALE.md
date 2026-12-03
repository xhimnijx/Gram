# G-5: fork, partition, reorg and restart on a 100-node network

**Status: done-when met.** PLAN.md G-5 asks that "fork, partition, reorg and restart tests
pass on a 100-node network (P0-4, T-6)". The tests are
[`../tests/test_network_scale.py`](../tests/test_network_scale.py): four tests, one per
property, each running against a network of **100 real nodes and 100 real loopback
listeners** in one process. They are part of the normal suite (not marked `slow`) and run
on every push.

T-6 ([`../tests/test_chaos.py`](../tests/test_chaos.py)) proves the same properties
pairwise; this document is the evidence that they still hold when 100 independently running
nodes each have to reach the decision over sockets and end with *one* ledger.

---

## 1. What is built

For each pytest worker that runs any of the four tests, `Network.build()` in the test
module creates:

* **100 `radix_testnet.node.Node` objects**, each with its own chain, wallet copy,
  p2p identity key and verification/relay work queues;
* **100 `radix_testnet.p2p.Server` listeners** bound to `127.0.0.1:0` (the OS assigns the
  port), so every block, announcement, sync and header exchange in this module crosses an
  authenticated, encrypted socket;
* a shared three-block history mined on node 0 and synchronised to the other 99 nodes over
  those listeners, so every property forks from a non-genesis tip.

Nothing is mocked. The blocks are real proof-of-work over real headers; the ledgers are
rebuilt by the real `Chain.rebuild`; fork choice is the real P0-4 cumulative-work rule
including the tie-break.

### Topology

```
                    +--------+          +--------+
                    | hub 0  |<-------->| hub 1  |          half 0 of the partition
                    +--------+          +--------+
                     /  ...  \           /  ...  \
                 24 leaves   \         /   24 leaves
                 (nodes 4-27) \       /    (nodes 28-51)
                              \     /
                               \   /
                                X       <- the 4 hub-hub edges between the halves are
                               /   \      removed by `partition_topology()`
                              /     \
                    +--------+       +--------+
                    | hub 2  |<----->| hub 3  |              half 1 of the partition
                    +--------+       +--------+
                     /  ...  \           /  ...  \
                 24 leaves    \         /   24 leaves
                 (nodes 52-75) \       /    (nodes 76-99)
```

* **102 undirected edges:** 6 hub-hub + 96 hub-leaf. Hub degree 27 (3 hubs + 24 leaves),
  leaf degree 1.
* A **full mesh** (4950 undirected edges) is deliberately *not* used. The shipped block
  relay queue is bounded at `node.BLOCK_RELAY_QUEUE_MAX = 32` items and a broadcast to more
  peers than that drops the excess (`dropped: relay queue full`). Measured in
  [`../experiments/g5_network_probe.py`](../experiments/g5_network_probe.py): a fan-out to
  50 peers delivered **35 of 50** announcements and dropped 15. A 100-node mesh would
  therefore test a known, documented drop path rather than propagation. The shipped
  topology keeps every configured edge inside the bound, so every edge in the partition and
  fork tests is actually used -- and a hub topology with 24 leaves is a real deployment
  shape, not a test fixture.
* The partition test **proves** the split is total instead of assuming it: for every node
  in half 0 it checks that none of its configured peer addresses belongs to half 1, and
  vice versa.

---

## 2. Determinism (the contract that keeps a 100-node test from flaking)

The T-6 determinism contract is reused, not re-invented:

* **No wall clock.** `chain.time` is frozen at `HONEST_NOW`, per test, exactly as
  `test_chaos.frozen_chain_clock` freezes it. Every timestamp is
  `GENESIS_TIME + n * TARGET_INTERVAL`; no assertion depends on real time.
* **Seeded / fixed keys.** Miner identities are deterministic constant polynomials (the
  T-6 technique), one distinct key per property and per side. The genesis wallet is derived
  once per worker and deep-copied per node, so node construction does not pay the ~0.9 s
  wallet derivation 100 times.
* **Deterministic mining.** The nonce search starts at zero over identical bytes, so the
  same chain state produces the same block hashes on every run.
* **Bounded condition waits, not sleeps.** Asynchronous relay is awaited by polling the
  property itself (target heights/tips) with a 120 s failure bound, draining the relay
  queues each pass. A timeout fails loudly with every node's height; it cannot silently
  pass.
* **No test depends on another's state.** Each test starts with `network.reset()`, which
  restores the full mesh and (if a previous test failed) catches the network up the way a
  monitor would, then asserts that all 100 nodes agree.

The four tests passed five consecutive `-n auto` runs and two serial `-n 0` runs with no
retries during G-5 development.

---

## 3. The four properties and what is asserted across all 100 nodes

Every property ends with `Network.assert_all_agree()`, which checks, **for each of the 100
nodes against node 0**:

* the same chain height, tip hash and cumulative work;
* the same `state_root` -- and that the node's own tip commits to the root it computes
  (`chain.tip.state_root == chain.state_root()`);
* identical `outputs` (every UTXO id and note), `spent_tags`, `total_supply()`, block-hash
  list and transaction-id list.

A node that merged an abandoned branch, rebuilt a ledger differently, or is one block
behind fails on at least one of these.

### 3.1 Fork

Two miners extend competing branches from the shared tip: branch A is 3 blocks from
node 0, branch B is 4 blocks from node 1. The 98 remaining nodes are split: 49 are told
about A first and 49 about B first, so both branches exist on the network before the
decision. The losing half then catches up from B, the losing miner reorgs too, and the
winning nodes are asked to adopt B again (an equal-work pull must answer `adopted: false`,
which also exercises P0-4's tie-break path).

Asserted beyond ledger identity: no block of A exists on any of the 100 nodes; A's miner
owns **0** coinbase notes on every ledger and B's owns exactly **4**.

### 3.2 Partition

The network is split into two 50-node halves with no shared edge (proven, see above). Half
A mines 2 blocks and half B mines 3, each propagated only inside its own half over real
sockets. The halves are then reconnected (full mesh restored) and the light half catches up
from the heavy half.

Asserted beyond ledger identity: the lighter side's blocks are **discarded, not merged** --
no node keeps any of them; the lighter miner has 0 coinbase notes; the heavier miner has
exactly 3; and `state_root`, `outputs`, `spent_tags` (empty here) and `total_supply` are
identical on all 100 nodes.

### 3.3 Reorg under load

Branch B (5 blocks) is built in the dark on node 5. Branch A is then announced over the
real relay, one block at a time, so the whole network adopts A; node 5 refuses the
non-successor blocks and stays on B. While the reorg is injected, the losing miner keeps
producing: a third A block is broadcast without waiting, so the reorg runs with competing
relay traffic in flight. Every node then catches up from node 5.

Asserted beyond ledger identity: every A block -- including the one mined during the
reorg -- is absent everywhere; A's miner has 0 coinbase notes on every node; B's has
exactly 5; the final tip is B's tip.

### 3.4 Restart

Branch A' reaches the whole network by real relay; branch B' (4 blocks) is built in the
dark on node 7. Ten nodes then **write their A' ledger to the real SQLite store**, stop
their listeners and are removed from every peer list. The network starts reorging: the hub
half adopts B' while the rest holds A'.

* The first **five restart mid-reorg**: each reloads its persisted A' ledger through
  `store.load_chain`, is rebuilt by the same `Node` constructor path (which re-validates the
  tip's committed state root), gets a **new p2p identity** (asserted -- it is a real
  restart), catches up from node 7, and must land on B' **with no A' block left**.
* The remaining nodes finish the reorg, then the other five restart into a converged
  network and are asserted the same way.

Asserted beyond ledger identity: no A' block survives anywhere; A' miner has 0 coinbase
notes on all 100 nodes; B' miner's 4 notes are present on all of them; the restarted nodes'
loaded ledgers were A' before sync (asserted) and B' after.

---

## 4. Measured runtime and where it runs in CI

Development machine: Python 3.12, Windows, one process. Measurements are from
[`../experiments/g5_network_scale_prototype.py`](../experiments/g5_network_scale_prototype.py)
and [`../experiments/g5_network_probe.py`](../experiments/g5_network_probe.py); the test
module reuses the same flow.

| What | Measured |
|---|---|
| Build 100 nodes (in-memory, shared genesis wallet) | 5.8-7.4 s for all 100 (44-58 ms median each) |
| Start 100 loopback listeners | 0.04 s for all 100 |
| One broadcast edge (handshake + `inv` + `getdata` + block + peer verification) | 5.0-7.2 ms |
| `sync_from` a 10-block chain | 9-19 ms |
| `sync_from` a 30-block chain | 38-98 ms |
| Mine one empty block (real `GENESIS_TARGET` proof-of-work) | 52-140 ms median |
| 50-peer fan-out, one announcement | 176 ms; 35 delivered, 15 dropped by the 32-item relay queue |
| Persisted node, clean first start / restart | 1.2 s / 1.1 s each (the encrypted-wallet KDF dominates) |
| Resident memory, 100 nodes | ~424 MiB (445 MiB after network activity) |
| **Test module, serial (`-n 0`)** | **24.0-24.8 s** across runs (one network, four tests) |
| **Test module, `-n auto`, five runs** | **15.6-17.1 s wall** (~450 MiB per worker that builds a network) |

CI placement: the module is **not** marked `slow`, so it runs in the push gate's
`python -m pytest -q -m "not slow"` matrix jobs (45-minute timeout) on every push and pull
request, not only in the scheduled slow job. Under `-n auto` the four tests may share a
worker (one built network) or spread to up to four workers (each builds its own); the worst
case is about four times the CPU and the same wall clock, with a peak of roughly 1.8 GiB
for four concurrent networks. That is the budget this module was designed against; if a
future change pushes it past it, mark it `pytestmark = pytest.mark.slow` (which moves it to
the scheduled slow job) and record the new number here -- do not shrink the network, because
100 nodes is the item's done-when.

---

## 5. What was traded away, and why the property is still tested

1. **No encrypted-keystore node startup 100 times.** A persisted node's first start costs
   the wallet KDF on top of the ledger (measured 1.2 s mean on a clean directory; the
   earlier development run measured up to 7.5 s under load). One hundred of them would make
   this a multi-minute test whose subject is wallet KDF cost, not G-5. The nodes here use
   the T-6 in-memory mode (`persist=False`), and the restart test persists the selected
   nodes' ledgers through the **real SQLite store** and reloads them with
   `store.load_chain` into a fresh `Node` -- the ledger restart path, including the
   startup state-root check. The encrypted-wallet startup path is covered by T-6's crash
   tests, which restart persisted nodes; it is not a network property.
2. **No transaction-bearing blocks.** One real tagged proof costs 40-90 s to produce and
   ~100 ms to verify, so a 100-node reorg carrying real spends is not affordable in a suite
   test. The reorg here is a real ledger reorg (abandoned coinbase notes gone, abandoned
   blocks discarded, `state_root`/`outputs`/`spent_tags`/supply identical on all 100), but
   its blocks carry no spends, so `spent_tags` is empty everywhere. Transaction-carrying
   deep reorgs with the proof codec stubbed are T-6's
   `test_a_deep_reorg_rebuilds_the_ledger_and_never_repeats_a_transaction`; real-proof
   verification is the slow T-1 suite.
3. **Gossip is best effort; convergence is finished with `sync_from`.** The shipped
   protocol relays blocks without waiting and a node that has fallen behind catches up with
   `sync_from`; that is the protocol's own recovery mechanism. The announcement phases use
   real relay; the reorg and catch-up phases use real `sync_from` over the same listeners --
   exactly what an operator's monitor or a peer bootstrap does.
4. **A 4-hub topology instead of a full mesh** -- see section 1: the relay queue bound of
   32 makes a 100-node full mesh a test of the drop path, not of propagation.

---

## 6. What was observed about the node

No consensus or fork-choice defect was found: fork choice, ledger rebuild, block discard
and restart recovery all held on 100 nodes, and the final ledgers were byte-identical in
their commitments (state root, outputs, spent tags, supply, block list).

Two documented limitations were observed from the outside, and neither is a G-5 failure:

* **A node cannot announce one block to more than `BLOCK_RELAY_QUEUE_MAX` (32) peers.** The
  excess is dropped and reported per peer (`dropped: relay queue full`), by design (N-8
  best-effort relaying). It is why this module's topology has degree 27, and it is why the
  probe's 50-peer fan-out delivered 35 of 50.
* **A competing (non-successor) block does not itself trigger a catch-up.** A node on
  branch A refuses branch-B blocks as "does not follow our tip" until something calls
  `sync_from`; the node.py comment on `BLOCK_RELAY_RETRY_DELAYS` already states this. The
  restart/reorg tests therefore drive convergence with `sync_from`, which is what the
  protocol provides today; an automatic "peer has more work, sync" loop does not exist and
  is not part of G-5.

---

## 7. Reproduce

```bash
# the tests (serial: one network for all four, ~25 s)
python -m pytest -q tests/test_network_scale.py -o addopts="" -p no:cacheprovider

# the same tests the way CI runs them (parallel workers)
python -m pytest -q tests/test_network_scale.py

# the cost measurements and the topology decision
python experiments/g5_network_probe.py
python experiments/g5_network_scale_prototype.py
```

The tests use only `tmp_path_factory` directories and loopback sockets; they never touch the
default data directory or a real chain.
