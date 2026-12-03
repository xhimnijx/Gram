"""F-4: block propagation latency and mempool throughput -- targets, and measurements.

This script is the evidence behind `docs/LATENCY.md`. It exists because N-5 measured a
block crossing a 50-node line in 469 ms and that number had nothing to be measured
*against*: no latency target existed anywhere in the repository. F-4 is the item that
states the targets, derives them from the chain's own parameters, and measures them.

What it measures, on the real code paths (no simulated timers):

* **components** -- the per-hop cost of a block, decomposed: wire decode and ring
  resolution, ring-membership hashing, value-binding ring adjustment, proof
  verification (Rust subprocess), and the fixed ledger work. Plus the transport floor
  (handshake, frame seal/open) and the Rust/Python verifier contrast.
* **mempool** -- admission rate for the operator's own path (`Node.submit_raw`), the
  peer-relayed path (with its `PEER_VERIFY_BURST`/`PEER_VERIFY_INTERVAL` budget),
  mempool sync between two nodes, and one Python-backend verification.
* **propagation** -- end-to-end block propagation across real loopback listeners at
  50 nodes (line, hub/star and balanced-tree topologies) and smaller lines, with
  per-node arrival times and per-hop append times, for empty blocks, one-spend blocks
  and a full block (8 one-input spends, ~1 MB wire).

What it does NOT measure, stated up front because the doc repeats it: machines and
networks. Every node is an object in one Python process on loopback; there are no
cross-host links, no latency, no packet loss and no competing CPU. These are the
costs of THIS implementation's own code on THIS machine; `docs/LATENCY.md` says so
wherever it quotes a number.

Run:
    python experiments/f4_latency.py components
    python experiments/f4_latency.py mempool
    python experiments/f4_latency.py propagation --topology line --nodes 50
    python experiments/f4_latency.py all

Results are written as JSON to `experiments/f4-results/` and printed as a summary.
"""

from __future__ import annotations

import argparse
import atexit
import copy
import hashlib
import json
import pathlib
import platform
import random
import shutil
import statistics
import subprocess
import sys
import tempfile
import threading
import time

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from radix_testnet import chain as C  # noqa: E402
from radix_testnet import params as P  # noqa: E402
from radix_testnet import p2p  # noqa: E402
from radix_testnet import prover  # noqa: E402
from radix_testnet import rust_backend  # noqa: E402
from radix_testnet import tagged as T  # noqa: E402
from radix_testnet.node import Node  # noqa: E402
from radix_testnet.wallet import Wallet  # noqa: E402

RESULTS_DIR = ROOT / "experiments" / "f4-results"

#: Non-persistent node data directories live in the system temp directory, not beside the
#: evidence: a result file should not drag a node.log with it.
_TEMP_DIRS: list[pathlib.Path] = []


def temp_workdir(prefix: str) -> pathlib.Path:
    path = pathlib.Path(tempfile.mkdtemp(prefix=prefix))
    _TEMP_DIRS.append(path)
    return path


def _cleanup_temp_dirs() -> None:
    for path in _TEMP_DIRS:
        shutil.rmtree(path, ignore_errors=True)


atexit.register(_cleanup_temp_dirs)

#: The machine the numbers are from, printed into every result file. A target measured on
#: a laptop is a laptop's target, and saying which laptop is part of the deliverable.
MODULES = (
    "radix_testnet/chain.py",
    "radix_testnet/node.py",
    "radix_testnet/p2p.py",
    "radix_testnet/prover.py",
    "radix_testnet/rust_backend.py",
    "radix_testnet/tagged.py",
)


# ------------------------------------------------------------------------------------- utils
def digest(path: pathlib.Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def machine_report() -> dict:
    """What every measured number below is a property of.

    Also samples total CPU utilisation, because this machine is a developer desktop and other
    work running beside the measurement changes the numbers by tens of percent. A number whose
    test machine is 40 % busy is that machine's number, and the doc says so.
    """
    load = None
    try:
        import psutil  # noqa: PLC0415 - optional, only for the provenance field

        load = psutil.cpu_percent(interval=0.5)
    except Exception:  # noqa: BLE001 - provenance must never break a measurement
        load = None
    binaries = {}
    for name in ("prove_request", "verify_request"):
        path = ROOT / "proof_rust" / "target" / "release" / f"{name}.exe"
        if not path.exists():
            path = ROOT / "proof_rust" / "target" / "release" / name
        binaries[name] = {
            "exists": path.exists(),
            "bytes": path.stat().st_size if path.exists() else None,
            "mtime": time.strftime(
                "%Y-%m-%dT%H:%M:%S", time.localtime(path.stat().st_mtime)
            )
            if path.exists()
            else None,
        }
    return {
        "os": platform.platform(),
        "python": sys.version.split()[0],
        "cpu": "AMD Ryzen 5 5500GT (6 cores / 12 threads, 3.6 GHz)",
        "ram_gib": round(15.9, 1),
        "cpu_utilisation_sample_percent": load,
        "process": "one Python process; every node an object, every link a loopback socket",
        "rust_backend": {
            "available": rust_backend.available(),
            "stale": rust_backend.stale(),
            "binaries": binaries,
        },
        "modules": {
            name: digest(ROOT / name) for name in MODULES if (ROOT / name).exists()
        },
    }


def pct(values: list[float], q: float) -> float | None:
    """Nearest-rank percentile (the method docs/LATENCY.md declares)."""
    if not values:
        return None
    ordered = sorted(values)
    index = min(len(ordered) - 1, max(0, round(q * (len(ordered) - 1))))
    return ordered[index]


def stats(values: list[float], digits: int = 1) -> dict:
    if not values:
        return {"n": 0}
    return {
        "n": len(values),
        "min": round(min(values), digits),
        "p50": round(statistics.median(values), digits),
        "p95": round(pct(values, 0.95), digits),
        "max": round(max(values), digits),
        "mean": round(statistics.mean(values), digits),
    }


def new_wallet(seed: bytes, accounts: int) -> Wallet:
    wallet = Wallet(seed=seed, parameters=P.parameters())
    wallet.extend(accounts)
    return wallet


def funded_chain(accounts: int, base: int = 1000) -> tuple[Wallet, C.Chain]:
    """A chain whose genesis pays account i exactly `base + i`, so each note is spendable once.

    The shipped genesis is burned (`params.genesis_allocations`), so a measurement that needs
    a real spend has to fund accounts explicitly -- the same thing `tests/support.py` does.
    Distinct values make coin selection deterministic: an exact target can only be one note.
    """
    wallet = new_wallet(b"radix-f4-funded-wallet-v1", accounts)
    allocations = [(wallet.accounts[i].public, base + i) for i in range(accounts)]
    chain = C.Chain(parameters=P.parameters(), depth=P.DEPTH)  # real verifier
    chain.genesis(allocations)
    wallet.scan(chain)
    return wallet, chain


def clone_chain(chain: C.Chain) -> C.Chain:
    """An independent chain object on the same ledger (shared immutable ring keys)."""
    clone = copy.copy(chain)
    for attribute in (
        "blocks", "outputs", "allocations", "spent_tags", "pending_tags",
        "mempool", "pool", "treasury", "immature", "genesis_allocations",
    ):
        value = getattr(chain, attribute)
        setattr(clone, attribute, value.copy() if hasattr(value, "copy") else list(value))
    assert clone.state_root() == chain.state_root(), "the clone does not have the same ledger"
    return clone


def make_node(directory: pathlib.Path, name: str, chain: C.Chain, wallet: Wallet) -> Node:
    """A non-persistent node on a clone of `chain`, with its own wallet copy and p2p key."""
    return Node(
        data_dir=directory / name,
        persist=False,
        peers=[],
        faucet=copy.deepcopy(wallet),
        chain=clone_chain(chain),
        config={"log_level": "error"},
    )


def start_servers(nodes: list[Node]) -> tuple[list, list[str]]:
    servers, addresses = [], []
    for node in nodes:
        server = p2p.Server(node, host="127.0.0.1", port=0)
        addresses.append(f"127.0.0.1:{server.start()}")
        servers.append(server)
    return servers, addresses


def stop_servers(servers: list) -> None:
    for server in servers:
        try:
            server.stop()
        except Exception:  # noqa: BLE001 - a stopped listener must not fail a measurement
            pass


def next_timestamp(chain: C.Chain) -> int:
    return chain.tip.timestamp + C.TARGET_INTERVAL


# --------------------------------------------------------------------- real spends and blocks
class SpendFactory:
    """Builds real tagged spends (Rust prover) against a chain, one per funded account.

    Account i's genesis note is `1000 + i` atoms, and a spend pays `note - fee` to a fixed
    recipient, so the target equals the note value exactly and selection cannot pick another
    account's note. That matters for measurement: every payload is independently valid and
    later blocks cannot accidentally reuse a spent note.
    """

    def __init__(self, wallet: Wallet, chain: C.Chain):
        self.wallet = wallet
        self.chain = chain
        self.recipient = Wallet(
            seed=b"radix-f4-recipient-wallet-v1", parameters=P.parameters()
        ).receiving_address(0)
        self.used = 0
        self.build_times: list[float] = []

    def build(self, fee: int = 1) -> dict:
        account = self.used
        self.used += 1
        note_value = 1000 + account
        started = time.perf_counter()
        spend, indices = self.wallet.build_spend(
            self.chain,
            self.recipient,
            note_value - fee,
            fee,
            random.Random(7000 + account),
        )
        self.build_times.append((time.perf_counter() - started) * 1000)
        return C.spend_to_wire(spend, indices)


def fast_mine(chain: C.Chain, transactions: tuple, timestamp: int | None = None) -> C.Block:
    """Mine a block without paying `Block.transaction_root()` once per nonce attempt.

    `Chain.mine` recomputes the transaction Merkle root -- canonical-JSON-encoding every
    transaction body -- on every nonce candidate. An empty block header is ~350 bytes and that
    is affordable; a 1 MB block body makes each attempt ~30 ms, and the bootstrap target needs
    ~2^14 attempts, so mining a full block through `Chain.mine` takes minutes. This does the
    same work once (prospective state root, transaction root) and then hashes just the header
    bytes per attempt.

    Used ONLY to prepare blocks for propagation measurements; the block is byte-identical to
    what `Chain.mine` would produce for the same nonce, and the receiver path under
    measurement (`Chain.append`) is the real one. The result records which blocks used it.
    """
    block = C.Block(
        height=chain.height + 1,
        previous=chain.anchor,
        anchor=chain.anchor,
        transactions=tuple(transactions),
        nonce=0,
        timestamp=int(time.time()) if timestamp is None else timestamp,
        target=chain.next_target(),
        coinbase=b"",
    )
    block = chain._with_prospective_state_root(block)
    transaction_root = block.transaction_root()
    prefix = b"".join(
        [
            block.version.to_bytes(2, "little"),
            block.height.to_bytes(8, "little"),
            block.previous,
            block.anchor,
        ]
    )
    suffix = b"".join(
        [
            block.timestamp.to_bytes(8, "little"),
            block.target.to_bytes(8, "little"),
            block.coinbase,
            transaction_root,
            block.state_root,
        ]
    )
    nonce = 0
    while True:
        candidate = hashlib.sha256(prefix + nonce.to_bytes(8, "little") + suffix).digest()
        if int.from_bytes(candidate[:8], "big") < block.target:
            break
        nonce += 1
        if nonce > 1 << 32:
            raise RuntimeError("no nonce found")
    mined = C.Block(
        height=block.height,
        previous=block.previous,
        anchor=block.anchor,
        transactions=block.transactions,
        nonce=nonce,
        timestamp=block.timestamp,
        target=block.target,
        coinbase=block.coinbase,
        state_root=block.state_root,
    )
    chain.append(mined, verify_transactions=False)
    return mined


def prepare_blocks(
    wallet: Wallet, chain: C.Chain, one_input_counts: list[int]
) -> tuple[list[C.Block], dict]:
    """Build a sequence of real blocks (each a list of one-input spends) on `chain` itself.

    The chain evolves so every block is built against the tip its transactions are anchored to.
    Returns the blocks plus the proof-build distribution, because building 11 real proofs is
    itself part of the wall time a reproduction pays and should not look like measurement noise.
    """
    factory = SpendFactory(wallet, chain)
    blocks, prepared = [], []
    for count in one_input_counts:
        transactions = []
        submit_ms = []
        for _ in range(count):
            payload = factory.build()
            spend, indices = C.spend_from_wire(
                payload, chain.pool, chain.depth, chain.rows
            )
            started = time.perf_counter()
            chain.submit(spend, indices)  # real verification, as the node's own submit does
            submit_ms.append((time.perf_counter() - started) * 1000)
            transactions.append(payload)
        started = time.perf_counter()
        block = fast_mine(chain, transactions, next_timestamp(chain))
        mine_ms = (time.perf_counter() - started) * 1000
        blocks.append(block)
        prepared.append(
            {
                "height": block.height,
                "transactions": count,
                "wire_bytes": len(json.dumps(block.to_wire(), separators=(",", ":"))),
                "block_byte_size": C.block_byte_size(block),
                "submit_ms": stats(submit_ms),
                "prepare_mine_ms": round(mine_ms, 1),
            }
        )
    return blocks, {
        "proof_build_ms": stats(factory.build_times),
        "blocks": prepared,
    }


def frame_seal_open_ms(wire: dict, iterations: int = 5) -> list[float]:
    """The real transport cost of moving one message body: AES-GCM seal + open."""
    key = b"k" * 32
    transcript = b"t" * 32
    message = {"type": "block", "block": wire}
    times = []
    for sequence in range(1, iterations + 1):
        started = time.perf_counter()
        sealed = p2p._seal_frame(key, transcript, sequence, message)
        opened = p2p._open_frame(
            key, transcript, sequence, sealed[p2p.HEADER.size + p2p.SEQUENCE_BYTES :]
        )
        times.append((time.perf_counter() - started) * 1000)
        assert opened["type"] == "block"
    return times


# ===================================================================== components
def section_components(out_dir: pathlib.Path, include_python: bool = True) -> dict:
    """Decompose the per-hop cost, and measure the transport floor."""
    prover.set_backend("rust")
    directory = temp_workdir("f4-components-")
    directory.mkdir(parents=True, exist_ok=True)
    wallet, template = funded_chain(2)
    bob = Wallet(seed=b"radix-f4-recipient-wallet-v1", parameters=P.parameters())

    result: dict = {
        "machine": machine_report(),
        "parameters": {
            "TARGET_INTERVAL_s": C.TARGET_INTERVAL,
            "MAX_BLOCK_BYTES": C.MAX_BLOCK_BYTES,
            "MAX_TRANSACTIONS": C.MAX_TRANSACTIONS,
            "MAX_PROOF_BYTES": C.MAX_PROOF_BYTES,
            "MEMPOOL_MAX": C.MEMPOOL_MAX,
            "DECOYS": C.DECOYS,
            "PROTOCOL_VERSION": C.PROTOCOL_VERSION,
            "GENESIS_TARGET": C.GENESIS_TARGET,
            "PEER_VERIFY_BURST": p2p_verify_burst(),
            "PEER_VERIFY_INTERVAL_s": 10.0,
        },
    }

    # One real spend: build, then time each stage of the node's admission path.
    factory = SpendFactory(wallet, template)
    payload = factory.build()
    spend, indices = C.spend_from_wire(payload, template.pool, template.depth, template.rows)
    result["transaction"] = {
        "wire_bytes": len(C.canonical_payload(payload)),
        "proof_bytes": C.transaction_proof_bytes(payload),
        "input_count": len(payload["input_values"]),
        "build_ms": round(factory.build_times[0], 1),
    }
    decoded = []
    bound = []
    verify = []
    check = []
    submit = []
    for _ in range(4):
        chain = clone_chain(template)
        started = time.perf_counter()
        decoded_spend, resolved = C.spend_from_wire(
            payload, chain.pool, chain.depth, chain.rows
        )
        decoded.append((time.perf_counter() - started) * 1000)
        note_values = chain.note_values()
        started = time.perf_counter()
        bound_spend = T.value_bound(decoded_spend, note_values)
        bound.append((time.perf_counter() - started) * 1000)
        started = time.perf_counter()
        assert chain.verify(PARAMETERS, bound_spend) is True
        verify.append((time.perf_counter() - started) * 1000)
        started = time.perf_counter()
        chain._check_admission(decoded_spend, resolved)
        check.append((time.perf_counter() - started) * 1000)
        chain = clone_chain(template)
        started = time.perf_counter()
        chain.submit(decoded_spend, resolved)
        submit.append((time.perf_counter() - started) * 1000)
    result["admission_stages_ms"] = {
        "wire_decode_and_ring_resolution": stats(decoded),
        "value_binding_ring_adjustment": stats(bound),
        "proof_verification_rust_subprocess": stats(verify),
        "check_admission_total": stats(check),
        "chain_submit_total": stats(submit),
    }

    # Where the 239 ms "verifier" stage goes: Python serialising the 2.97 MB request versus the
    # Rust binary actually verifying. Both are measured on the same proof; this is what makes
    # "the lattice arithmetic is not the bottleneck" a measurement rather than an intuition.
    from radix_core.candidate_b.lattice import setmembership as S  # noqa: PLC0415

    extended_matrix = PARAMETERS.matrix + PARAMETERS.tag_matrix
    tag = bound_spend.tags[0]
    extended_ring = tuple(key + tag for key in bound_spend.rings[0])
    statement = S.Statement(matrix=extended_matrix, keys=extended_ring, depth=PARAMETERS.depth)
    verify_work = temp_workdir("f4-verify-split-")
    request_path = verify_work / "request.bin"
    proof_path = verify_work / "proof.bin"
    proof_path.write_bytes(bound_spend.signatures[0].encode())
    request_times, subprocess_times = [], []
    for _ in range(4):
        started = time.perf_counter()
        request = rust_backend.build_request(
            PARAMETERS.keys, statement, rust_backend._zero_secret(), 0, bound_spend.message()
        )
        request_times.append((time.perf_counter() - started) * 1000)
        request_path.write_bytes(request)
        started = time.perf_counter()
        outcome = subprocess.run(
            [str(rust_backend.verify_binary_path()), str(request_path), str(proof_path)],
            capture_output=True,
            check=False,
        )
        subprocess_times.append((time.perf_counter() - started) * 1000)
        assert outcome.returncode == 0, outcome.stderr[-500:]
    result["verifier_split_ms"] = {
        "request_serialisation_python": stats(request_times),
        "rust_binary_subprocess": stats(subprocess_times),
    }

    # Ledger work per append: empty block, one-tx block with verification stubbed out, and
    # one-tx block with the real verifier. The difference is the proof-verification share.
    prover.set_backend("rust")
    _, genesis_template = funded_chain(2)
    empty_chain = clone_chain(genesis_template)
    empty = empty_chain.mine(timestamp=next_timestamp(empty_chain), allow_empty=True)

    one_tx_chain = clone_chain(genesis_template)
    factory_two = SpendFactory(wallet, one_tx_chain)
    one_tx_payloads = [factory_two.build()]
    spend_two, indices_two = C.spend_from_wire(
        one_tx_payloads[0], one_tx_chain.pool, one_tx_chain.depth, one_tx_chain.rows
    )
    one_tx_chain.submit(spend_two, indices_two)
    one_tx_block = fast_mine(one_tx_chain, one_tx_payloads, next_timestamp(one_tx_chain))

    result["block_sizes"] = {
        "empty_wire_bytes": len(json.dumps(empty.to_wire(), separators=(",", ":"))),
        "empty_block_byte_size": C.block_byte_size(empty),
        "one_tx_wire_bytes": len(json.dumps(one_tx_block.to_wire(), separators=(",", ":"))),
        "one_tx_block_byte_size": C.block_byte_size(one_tx_block),
        "one_tx_transaction_bytes": len(C.canonical_payload(one_tx_payloads[0])),
    }
    result["append_ms"] = {}
    empty_times, stub_times, real_times = [], [], []
    for _ in range(5):
        chain = clone_chain(genesis_template)
        started = time.perf_counter()
        chain.append(empty)
        empty_times.append((time.perf_counter() - started) * 1000)
    for _ in range(4):
        chain = clone_chain(genesis_template)
        chain.verify = lambda *a, **k: True
        started = time.perf_counter()
        chain.append(one_tx_block)
        stub_times.append((time.perf_counter() - started) * 1000)
    for _ in range(4):
        chain = clone_chain(genesis_template)
        started = time.perf_counter()
        chain.append(one_tx_block)
        real_times.append((time.perf_counter() - started) * 1000)
    result["append_ms"]["empty_block"] = stats(empty_times)
    result["append_ms"]["one_tx_stub_verifier"] = stats(stub_times)
    result["append_ms"]["one_tx_real_verifier"] = stats(real_times)
    if real_times and stub_times:
        result["append_ms"]["one_tx_verification_share_ms"] = round(
            statistics.median(real_times) - statistics.median(stub_times), 1
        )

    # Transport floor: a session handshake (X25519+ML-KEM, Ed25519) and one 120 KB frame.
    node_a = make_node(directory, "a", genesis_template, wallet)
    node_b = make_node(directory, "b", genesis_template, wallet)
    servers, addresses = start_servers([node_a, node_b])
    try:
        node_a.peers = [addresses[1]]
        handshakes = []
        for _ in range(10):
            started = time.perf_counter()
            connection, _session = node_a._peer(addresses[1]).session()
            connection.close()
            handshakes.append((time.perf_counter() - started) * 1000)
        result["handshake_ms"] = stats(handshakes)
        result["frame_seal_open_ms_one_tx_block"] = stats(
            frame_seal_open_ms(one_tx_block.to_wire())
        )
        result["frame_seal_open_ms_empty_block"] = stats(
            frame_seal_open_ms(empty.to_wire())
        )
    finally:
        stop_servers(servers)

    # One protocol transaction through the real admission path, with the Python reference
    # verifier: the number that says whether the slow backend can run a node at all.
    if include_python:
        prover.set_backend("python")
        try:
            chain = clone_chain(genesis_template)
            started = time.perf_counter()
            chain.submit(*C.spend_from_wire(payload, chain.pool, chain.depth, chain.rows))
            result["python_backend_submit_ms"] = round((time.perf_counter() - started) * 1000, 1)
        finally:
            prover.set_backend("rust")

    # Derived capacities, from the measured numbers rather than restated assumptions.
    tx_bytes = result["transaction"]["wire_bytes"]
    per_block = C.MAX_BLOCK_BYTES // tx_bytes
    result["derived"] = {
        "transactions_per_max_block_at_measured_wire_size": per_block,
        "design_throughput_tx_per_s_current_wire": round(per_block / C.TARGET_INTERVAL, 4),
        "D7_upper_tx_per_s_requires_binary_wire": 0.15,
        "proofs_per_max_block": per_block,
        "per_hop_validation_ms_1_tx_p50": result["append_ms"]["one_tx_real_verifier"]["p50"],
        "per_hop_budget_ms_for_6s_over_49_edges": round(6000 / 49, 1),
    }
    return result


def p2p_verify_burst() -> int:
    from radix_testnet import node as N

    return N.PEER_VERIFY_BURST


# ===================================================================== mempool
def section_mempool(out_dir: pathlib.Path, tx_count: int = 12) -> dict:
    """Admission throughput: owner path, peer-relayed path, mempool sync, Python backend."""
    prover.set_backend("rust")
    directory = temp_workdir("f4-mempool-")
    directory.mkdir(parents=True, exist_ok=True)
    wallet, template = funded_chain(tx_count)
    factory = SpendFactory(wallet, template)
    payloads = [factory.build() for _ in range(tx_count)]

    result: dict = {
        "machine": machine_report(),
        "transactions": tx_count,
        "proof_build_ms": stats(factory.build_times),
        "payload_bytes": len(C.canonical_payload(payloads[0])),
        "targets": {
            "block_equivalent_txs": 8,
            "block_equivalent_budget_s": 12.0,
            "mempool_resync_budget_s": C.TARGET_INTERVAL,
            "MEMPOOL_MAX": C.MEMPOOL_MAX,
            "required_tx_per_s_block_equivalent": round(8 / 12.0, 3),
            "required_tx_per_s_resync": round(C.MEMPOOL_MAX / C.TARGET_INTERVAL, 3),
        },
    }

    # 1. The operator's own path: Node.submit_raw, real verifier, under the node lock.
    node = make_node(directory, "owner", template, wallet)
    submit_ms = []
    for payload in payloads:
        started = time.perf_counter()
        node.submit_raw(payload)
        submit_ms.append((time.perf_counter() - started) * 1000)
    result["owner_path"] = {
        "submit_ms": stats(submit_ms),
        "tx_per_s": round(1000 / statistics.median(submit_ms), 3),
        "mempool": len(node.chain.mempool),
    }

    # 2. The peer-relayed path. The shipped nodes bound it BEFORE verification with a token
    #    bucket (`PEER_VERIFY_BURST` per `PEER_VERIFY_INTERVAL`). First attempt: what one
    #    announcement batch costs with no retry; then the same batch driven to completion by
    #    retrying the way a client would.
    peer_node = make_node(directory, "peer", template, wallet)
    first_pass = []
    admitted = 0
    started_first = time.perf_counter()
    for payload in payloads[:8]:
        outcome = peer_node._accept_relayed_transaction(payload, "f4-measurement")
        first_pass.append(outcome)
        if outcome.get("type") == "ok" and not outcome.get("known"):
            admitted += 1
    first_pass_ms = (time.perf_counter() - started_first) * 1000

    retry_node = make_node(directory, "retry", template, wallet)
    admitted_at = {}
    retry_failures = 0
    started_retry = time.perf_counter()
    deadline = started_retry + 180.0
    while len(admitted_at) < 8 and time.perf_counter() < deadline:
        for index, payload in enumerate(payloads[:8]):
            if index in admitted_at:
                continue
            outcome = retry_node._accept_relayed_transaction(payload, "f4-measurement")
            if outcome.get("type") == "ok":
                admitted_at[index] = (time.perf_counter() - started_retry) * 1000
            else:
                retry_failures += 1
        if len(admitted_at) < 8:
            time.sleep(0.2)
    retry_total = (time.perf_counter() - started_retry) * 1000
    result["peer_relay"] = {
        "first_batch_admitted": admitted,
        "first_batch_refused": len(first_pass) - admitted,
        "first_batch_ms": round(first_pass_ms, 1),
        "retried_admitted": len(admitted_at),
        "retried_total_s": round(retry_total / 1000, 2),
        "retry_attempts_while_refused": retry_failures,
        "admission_completion_ms_sorted": {
            str(index): round(value, 1) for index, value in sorted(admitted_at.items())
        },
        "sustained_tx_per_s_8_txs": round(
            8000 / retry_total, 3
        ) if retry_total else None,
    }

    # 3. Mempool sync between two nodes: one call as shipped, then retried to completion.
    #    Two node-wide budgets govern this path and both bite: the receiver verifies at most
    #    PEER_VERIFY_BURST payloads per PEER_VERIFY_INTERVAL, and the server serves at most
    #    PEER_DATA_BURST `getdata` replies per PEER_DATA_INTERVAL. The retry loop therefore
    #    has to tolerate `PeerError` as a normal answer, which is itself the finding.
    source = make_node(directory, "source", template, wallet)
    syncer = make_node(directory, "syncer", template, wallet)
    servers, addresses = start_servers([source])
    try:
        for payload in payloads[:8]:
            source.submit_raw(payload)
        started = time.perf_counter()
        first_sync = syncer.sync_mempool(addresses[0])
        first_sync_ms = (time.perf_counter() - started) * 1000
        if len(syncer.chain.mempool) >= 8:
            # PLAN N-8's budget changes made a full 8-transaction resync fit in the first
            # call's burst; there is then no retry loop to time, and reporting a rate derived
            # from a zero-length retry would be a division artefact rather than a measurement.
            full_sync_ms = first_sync_ms
            rounds = 1
            refused_rounds = 0
        else:
            started = time.perf_counter()
            rounds = 1
            refused_rounds = 0
            deadline = started + 240.0
            while len(syncer.chain.mempool) < 8 and time.perf_counter() < deadline:
                try:
                    syncer.sync_mempool(addresses[0])
                except Exception:  # noqa: BLE001 - a throttled reply is data, not a crash
                    refused_rounds += 1
                rounds += 1
                if len(syncer.chain.mempool) < 8:
                    time.sleep(0.2)
            full_sync_ms = (time.perf_counter() - started) * 1000 + first_sync_ms
        result["mempool_sync"] = {
            "source_pending": len(source.chain.mempool),
            "first_call_fetched": first_sync.get("fetched"),
            "first_call_ms": round(first_sync_ms, 1),
            "rounds_to_full_8": rounds,
            "refused_rounds": refused_rounds,
            "full_8_sync_s": round(full_sync_ms / 1000, 2),
            "syncer_pending": len(syncer.chain.mempool),
            "sustained_tx_per_s": round(8000 / full_sync_ms, 3) if full_sync_ms else None,
        }
    finally:
        stop_servers(servers)

    # 4. What the Python reference verifier costs through the same node path.
    prover.set_backend("python")
    try:
        py_node = make_node(directory, "python", template, wallet)
        started = time.perf_counter()
        py_node.submit_raw(payloads[-1])
        python_ms = (time.perf_counter() - started) * 1000
        result["python_backend"] = {
            "submit_ms": round(python_ms, 1),
            "tx_per_s": round(1000 / python_ms, 4),
        }
    finally:
        prover.set_backend("rust")

    # Derived from the SHIPPED budget rather than a copied constant (PLAN N-8): the node-wide
    # verification budget is `PEER_VERIFY_BURST` units per `PEER_VERIFY_INTERVAL` seconds, one
    # unit per transaction, so a full mempool costs (MEMPOOL_MAX - burst) / rate seconds after
    # the burst. The node's constants are read, not restated.
    from radix_testnet import node as N

    verify_rate = N.PEER_VERIFY_BURST / N.PEER_VERIFY_INTERVAL
    result["derived"] = {
        "block_validation_duty_at_8_txs": round(
            8 * result["owner_path"]["submit_ms"]["p50"] / (C.TARGET_INTERVAL * 1000), 4
        ),
        "mempool_resync_64_txs_estimated_s_at_shipped_budget": round(
            max(0, C.MEMPOOL_MAX - N.PEER_VERIFY_BURST) / verify_rate, 1
        ),
        "shipped_verify_burst_units": N.PEER_VERIFY_BURST,
        "shipped_verify_rate_units_per_s": round(verify_rate, 3),
    }
    return result


# ===================================================================== propagation
class Recorder:
    """Arrival and append-time instrumentation on real nodes, without touching the code.

    Every number here comes from `time.perf_counter()` around the real `Chain.append` that a
    receiver ran and the real `Node.broadcast_block` it ran afterwards. Nothing is modelled.
    """

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.appends: list[dict] = []
        self.broadcasts: list[dict] = []

    def instrument(self, index: int, node: Node) -> None:
        original_append = node.chain.append

        def watched_append(block, *args, **kwargs):
            started = time.perf_counter()
            result = original_append(block, *args, **kwargs)
            finished = time.perf_counter()
            with self.lock:
                self.appends.append(
                    {
                        "node": index,
                        "height": block.height,
                        "hash": block.block_hash().hex(),
                        "start": started,
                        "end": finished,
                    }
                )
            return result

        node.chain.append = watched_append
        original_broadcast = node.broadcast_block

        def watched_broadcast(block):
            started = time.perf_counter()
            result = original_broadcast(block)
            with self.lock:
                self.broadcasts.append(
                    {
                        "node": index,
                        "hash": block.block_hash().hex(),
                        "start": started,
                        "end": time.perf_counter(),
                        "result": result,
                    }
                )
            return result

        node.broadcast_block = watched_broadcast


def wire_topology(nodes: list[Node], addresses: list[str], topology: str) -> None:
    """Wire the network shape. Every node knows only its neighbours."""
    if topology == "line":
        for index, node in enumerate(nodes):
            peers = []
            if index:
                peers.append(addresses[index - 1])
            if index + 1 < len(nodes):
                peers.append(addresses[index + 1])
            node.peers = peers
    elif topology == "star":
        hub = nodes[0]
        hub.peers = list(addresses[1:])
        for index in range(1, len(nodes)):
            nodes[index].peers = [addresses[0]]
    elif topology == "tree":
        for index, node in enumerate(nodes):
            peers = []
            parent = (index - 1) // 2
            if index:
                peers.append(addresses[parent])
            for child in (2 * index + 1, 2 * index + 2):
                if child < len(nodes):
                    peers.append(addresses[child])
            node.peers = peers
    else:
        raise ValueError(f"unknown topology {topology!r}")


def run_trial(
    recorder: Recorder,
    nodes: list[Node],
    miner: int,
    block,
    wait_seconds: float,
) -> dict:
    """Broadcast one prepared block from `miner` and record every receiver's arrival time.

    PLAN N-8 made `Node.broadcast_block` a queue submission: `broadcast_call_ms` below is now
    the time to ENQUEUE the flood, not the time to finish it, so it is a floor on the
    announcing node's blocking time rather than the propagation time. `last_arrival_ms` is the
    propagation measurement and is what the F-4 target is judged on.
    """
    expected_height = block.height
    before = len(recorder.appends)
    started = time.perf_counter()
    outcome = nodes[miner].broadcast_block(block)
    call_ms = (time.perf_counter() - started) * 1000
    timed_out = False
    while any(node.chain.height < expected_height for node in nodes):
        if time.perf_counter() - started > wait_seconds:
            timed_out = True
            break
        time.sleep(0.1)
    finished_all = time.perf_counter()
    with recorder.lock:
        appends = recorder.appends[before:]
    arrivals = []
    per_hop = []
    by_node = {}
    for record in appends:
        if record["height"] != expected_height:
            continue
        if record["node"] == miner:
            continue
        arrival = (record["end"] - started) * 1000
        arrivals.append(arrival)
        per_hop.append((record["end"] - record["start"]) * 1000)
        by_node.setdefault(record["node"], []).append(arrival)
    return {
        "height": expected_height,
        "transactions": len(block.transactions),
        "wire_bytes": len(json.dumps(block.to_wire(), separators=(",", ":"))),
        "relay_mode": "async-enqueue (PLAN N-8)",
        "broadcast_call_ms": round(call_ms, 1),
        "broadcast_result": {key: str(value) for key, value in outcome.items()},
        "all_nodes_height": [node.chain.height for node in nodes],
        "all_nodes_same_tip": len({node.chain.tip.block_hash() for node in nodes}) == 1,
        "tipped_out_waiting": timed_out,
        "propagation_ms": stats(arrivals),
        "last_arrival_ms": round(max(arrivals), 1) if arrivals else None,
        "per_hop_append_ms": stats(per_hop),
        "per_hop_append_ms_values": [round(value, 1) for value in per_hop],
        "arrival_ms_values": [round(value, 1) for value in arrivals],
        "receiver_append_counts": {
            str(node): len(values) for node, values in sorted(by_node.items())
        },
        "arrival_ms_by_node": {str(node): round(values[0], 1) for node, values in sorted(by_node.items())},
        "trial_wall_s": round(finished_all - started, 2),
    }


def section_propagation(
    out_dir: pathlib.Path,
    topology: str,
    node_count: int,
    empty_trials: int,
    one_tx_trials: int,
    full_trials: int,
    tx_relay_trials: int,
) -> dict:
    """End-to-end block and transaction propagation across real loopback listeners."""
    prover.set_backend("rust")
    accounts = max(one_tx_trials + 8 * full_trials + 2 + tx_relay_trials, 4)
    directory = temp_workdir(f"f4-propagation-{topology}-")
    directory.mkdir(parents=True, exist_ok=True)
    wallet, genesis = funded_chain(accounts)
    result: dict = {
        "machine": machine_report(),
        "topology": topology,
        "nodes": node_count,
        "trials": {
            "empty": empty_trials,
            "one_tx": one_tx_trials,
            "full_8_tx": full_trials,
            "transaction_relay": tx_relay_trials,
        },
        "blocks": [],
        "empty": [],
        "one_tx": [],
        "full": [],
        "transaction_relay": [],
    }

    # Prepare the real blocks on a template chain, in height order, so every block is built
    # against the tip its transactions are anchored to. The same blocks are replayed on every
    # network built from the same funded genesis, so the proofs are paid for once.
    tx_counts = [1] * one_tx_trials + [8] * full_trials
    blocks: list[C.Block] = []
    if tx_counts:
        template_wallet, template = funded_chain(accounts)
        blocks, prepared = prepare_blocks(template_wallet, template, tx_counts)
        result["block_preparation"] = prepared

    nodes = [make_node(directory, f"node{index}", genesis, wallet) for index in range(node_count)]
    servers, addresses = start_servers(nodes)
    recorder = Recorder()
    for index, node in enumerate(nodes):
        recorder.instrument(index, node)
    wire_topology(nodes, addresses, topology)
    result["topology_edges"] = sum(len(node.peers) for node in nodes) // 2
    used_accounts = sum(tx_counts)
    hop_ms = {"one_tx": [], "full": []}
    try:
        # Real blocks first, then empty blocks mined live: empty blocks after a real block
        # must extend the same tip, so the order is fixed by height.
        for block in blocks:
            nodes[0].chain.append(block, verify_transactions=False)  # as if mined locally
            trial = run_trial(recorder, nodes, 0, block, wait_seconds=600.0)
            bucket = "one_tx" if len(block.transactions) == 1 else "full"
            result[bucket].append(trial)
            result["blocks"].append(
                {
                    "height": block.height,
                    "transactions": len(block.transactions),
                    "wire_bytes": trial["wire_bytes"],
                }
            )
            # Recover the raw per-hop values (the summary is for the JSON; the raw list lets
            # the doc report one distribution across every receiver in every trial).
            hop_ms[bucket].extend(trial["per_hop_append_ms_values"])

        for _ in range(empty_trials):
            block = nodes[0].chain.mine(timestamp=next_timestamp(nodes[0].chain), allow_empty=True)
            trial = run_trial(recorder, nodes, 0, block, wait_seconds=300.0)
            result["empty"].append(trial)

        # One transaction announced at one end, admitted at every node before any block
        # includes it: the mempool/relay path, measured with the real verifier.
        for _ in range(tx_relay_trials):
            factory = SpendFactory(wallet, nodes[0].chain)
            factory.used = used_accounts
            payload = factory.build()
            used_accounts += 1
            txid = C.transaction_id(payload).hex()
            received = {}
            started = time.perf_counter()
            nodes[0].relay_tx(payload)
            relay_call_ms = (time.perf_counter() - started) * 1000
            while time.perf_counter() - started < 180.0:
                for index, node in enumerate(nodes):
                    if index not in received and txid in {
                        key.hex() for key in node.chain.mempool
                    }:
                        received[index] = (time.perf_counter() - started) * 1000
                if len(received) == node_count:
                    break
                time.sleep(0.05)
            result["transaction_relay"].append(
                {
                    "relay_call_ms": round(relay_call_ms, 1),
                    "nodes_with_tx": len(received),
                    "arrival_ms": stats(list(received.values())),
                    "last_arrival_ms": round(max(received.values()), 1) if received else None,
                }
            )
    finally:
        stop_servers(servers)

    result["per_hop_append_ms_all_receivers"] = {
        bucket: stats(values) for bucket, values in hop_ms.items() if values
    }
    result["derived"] = {
        "edges": result["topology_edges"],
        "serial_hop_budget_ms_for_6s": round(6000 / max(1, result["topology_edges"]), 1),
        "measured_per_hop_ms_p50": (
            result["per_hop_append_ms_all_receivers"]["one_tx"]["p50"]
            if "one_tx" in result["per_hop_append_ms_all_receivers"]
            else None
        ),
        "measured_per_hop_ms_p50_full_block": (
            result["per_hop_append_ms_all_receivers"]["full"]["p50"]
            if "full" in result["per_hop_append_ms_all_receivers"]
            else None
        ),
    }
    return result


# ===================================================================== printing / main
def print_summary(name: str, result: dict) -> None:
    print(f"\n== {name} ==")
    print(json.dumps(result, indent=2, sort_keys=True)[:12000])
    print(f"== end {name} ==\n")


def write_result(name: str, result: dict, out_dir: pathlib.Path) -> pathlib.Path:
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / f"{name}.json"
    path.write_text(json.dumps(result, indent=2, sort_keys=True), encoding="utf-8")
    return path


def main(argv: list[str] | None = None) -> int:
    global PARAMETERS
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("section", choices=["components", "mempool", "propagation", "all"])
    parser.add_argument("--out", type=pathlib.Path, default=RESULTS_DIR)
    parser.add_argument("--topology", choices=["line", "star", "tree"], default="line")
    parser.add_argument("--nodes", type=int, default=50)
    parser.add_argument("--empty-trials", type=int, default=5)
    parser.add_argument("--one-tx-trials", type=int, default=0)
    parser.add_argument("--full-trials", type=int, default=0)
    parser.add_argument("--tx-relay-trials", type=int, default=0)
    parser.add_argument("--no-python", action="store_true", help="skip the slow Python verifier")
    args = parser.parse_args(argv)

    PARAMETERS = P.parameters()
    out_dir = args.out if args.out.is_absolute() else ROOT / args.out
    started = time.perf_counter()

    if args.section in ("components", "all"):
        result = section_components(out_dir, include_python=not args.no_python)
        write_result("components", result, out_dir)
        print_summary("components", result)
    if args.section in ("mempool", "all"):
        result = section_mempool(out_dir)
        write_result("mempool", result, out_dir)
        print_summary("mempool", result)
    if args.section in ("propagation", "all"):
        name = f"propagation_{args.topology}_{args.nodes}"
        result = section_propagation(
            out_dir,
            args.topology,
            args.nodes,
            args.empty_trials,
            args.one_tx_trials,
            args.full_trials,
            args.tx_relay_trials,
        )
        write_result(name, result, out_dir)
        print_summary(name, result)

    print(f"total wall time: {time.perf_counter() - started:.1f} s")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
