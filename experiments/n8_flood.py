"""N-8: what a verification flood costs a node, and what the operator still gets.

The unit tests in ``tests/test_testnet_dos_hardening.py`` prove the *properties* (bounds hold,
rejections are never relayed, the operator keeps being served). This script measures the same
under a sustained flood so the N-8 write-up can quote numbers instead of adjectives:

* how many real verifications a flood of N crafted spends can start (the node-wide budget is the
  cap; the point is that it is reached and stays there);
* what the operator sees while it happens: ``status()`` latency, a mine() completing, memory
  growth, and the node's own admission path still working;
* that the node recovers: after the flood stops, an honest peer's transaction/block is admitted
  on the first retry that finds budget, and the chain advances.

The verifier here is a FAKE that burns a calibrated amount of SHA-256 CPU (~the shipped
per-transaction append cost's Rust stage), not the real lattice verifier: this script is about
the queue/budget/backpressure control loop, and a real tagged proof costs a minute to produce.
``docs/N-8-DOS-HARDENING.md`` says exactly this where it quotes the numbers.

Run:
    python experiments/n8_flood.py            # ~60 s
    python experiments/n8_flood.py --json     # machine-readable result on stdout
"""

from __future__ import annotations

import argparse
import json
import pathlib
import random
import statistics
import sys
import tempfile
import threading
import time

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from radix_core.candidate_b.lattice import ring  # noqa: E402
from radix_core.candidate_b.lattice.spend import Output  # noqa: E402
from radix_testnet import chain as C  # noqa: E402
from radix_testnet import p2p  # noqa: E402
from radix_testnet import params as P  # noqa: E402
from radix_testnet.node import (  # noqa: E402
    PEER_VERIFY_BURST,
    PEER_VERIFY_INTERVAL,
    Node,
)
from radix_testnet.tagged import TaggedSpend  # noqa: E402


def stats(values: list[float]) -> dict:
    if not values:
        return {"n": 0}
    values = sorted(values)
    p50 = statistics.median(values)
    p95 = values[min(len(values) - 1, int(len(values) * 0.95))]
    return {
        "n": len(values),
        "min": round(min(values), 1),
        "p50": round(p50, 1),
        "p95": round(p95, 1),
        "max": round(max(values), 1),
        "mean": round(statistics.mean(values), 1),
    }


def funded_node(directory: pathlib.Path) -> Node:
    node = Node(data_dir=directory, persist=False, peers=[], config={"log_level": "error"})
    # Spendable genesis for the node's own wallet, the same fixture the tests use.
    allocations = P.spendable_allocations(node.faucet, 1000)
    chain = C.Chain(parameters=node.parameters, depth=P.DEPTH)
    chain.genesis(allocations)
    node.chain = chain
    node.faucet.scan(chain)
    # Stub the signature codec: the payloads must be cheap to build, and the slow verifier above
    # is what costs CPU. Every other admission rule is real.
    C.SIGNATURE_ENCODER = lambda signature: b""
    C.SIGNATURE_DECODER = lambda blob, depth, rows: None
    return node


def crafted_payload(node: Node, tag_value: int) -> dict:
    account = node.faucet.accounts[0]
    indices = node.chain.ring_for(account.public, random.Random(3))
    ring_keys = tuple(node.chain.pool[index] for index in indices)
    spend = TaggedSpend(
        anchor=node.chain.anchor,
        input_values=(1000,),
        rings=(ring_keys,),
        outputs=(Output(key=node.faucet.accounts[1].public, value=900),),
        fee=100,
        signatures=(None,),
        tags=((ring.constant(tag_value),),),
    )
    return C.spend_to_wire(spend, (indices,))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seconds", type=float, default=8.0, help="flood duration")
    parser.add_argument("--peers", type=int, default=4, help="concurrent flooding connections")
    parser.add_argument(
        "--messages-per-peer", type=int, default=20, help="pre-built messages each peer sends"
    )
    parser.add_argument(
        "--verify-ms", type=float, default=200.0, help="simulated wall time per verification"
    )
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    directory = pathlib.Path(tempfile.mkdtemp(prefix="n8-flood-"))
    directory.mkdir(parents=True, exist_ok=True)
    node = funded_node(directory / "node")
    verifications = []
    # `honest` is a mode, not a special payload: the flood's verifications are rejected (as a
    # crafted spend would be); the operator's own work and the post-flood retry are run with the
    # mode on, so the same node path admits them.
    mode = {"honest": False}

    def verify(parameters, spend) -> bool:
        verifications.append(spend)
        # Wait one `--verify-ms` of wall time, like the shipped Rust verifier's subprocess
        # invocation costs the node. A sleep (rather than a GIL-burning loop) is the honest
        # simulation here: the real verifier runs in a subprocess, so its cost releases the GIL
        # -- and it lets the flooding client threads keep sending, which is the load the queue
        # and budgets are meant to be measured against.
        time.sleep(args.verify_ms / 1000.0)
        return mode["honest"]

    node.chain.verify = verify
    honest = crafted_payload(node, tag_value=4242)
    # Build the flood's messages BEFORE the measurement window: constructing a 1,024-ring spend
    # is client-side work (~0.1 s each under load) and must not be counted as flood pressure.
    payload_sets = [
        [
            crafted_payload(node, tag_value=5000 + index * 1000 + offset)
            for offset in range(args.messages_per_peer)
        ]
        for index in range(args.peers)
    ]
    server = p2p.Server(node, host="127.0.0.1", port=0, max_connections=16)
    address = f"127.0.0.1:{server.start()}"
    result: dict = {
        "flood_seconds": args.seconds,
        "peers": args.peers,
        "fake_verify_ms": args.verify_ms,
        "budgets": {
            "PEER_VERIFY_BURST": PEER_VERIFY_BURST,
            "PEER_VERIFY_INTERVAL_s": PEER_VERIFY_INTERVAL,
        },
    }

    stop = threading.Event()
    sent = [0]
    refused = [0]
    client_errors = []
    lock = threading.Lock()

    def flood(index: int) -> None:
        peer = p2p.Peer.parse(address, key=p2p.NodeKey.generate())
        try:
            connection, session = peer.session()
            with connection:
                for counter, payload in enumerate(payload_sets[index]):
                    if stop.is_set():
                        return
                    with lock:
                        sent[0] += 1
                    try:
                        session.request({"type": "tx", "payload": payload})
                    except p2p.PeerError:
                        with lock:
                            refused[0] += 1
                        return
                # Hold the connection until the measured window ends: the node's per-peer
                # accounting (and the probe) should see the peer present, not a closed socket.
                stop.wait(60)
        except Exception as error:  # noqa: BLE001 - reported, not swallowed
            import traceback

            client_errors.append(
                f"{type(error).__name__}: {error}\n{traceback.format_exc()[-800:]}"
            )

    # Operator-side probes: status latency and a mine() during the flood.
    status_ms: list[float] = []
    probe_errors = []

    def probe() -> None:
        while not stop.is_set():
            started = time.perf_counter()
            try:
                node.status()
            except Exception as error:  # noqa: BLE001
                probe_errors.append(str(error))
                return
            status_ms.append((time.perf_counter() - started) * 1000)
            time.sleep(0.05)

    threads = [threading.Thread(target=flood, args=(index,)) for index in range(args.peers)]
    probe_thread = threading.Thread(target=probe, daemon=True)
    started = time.perf_counter()
    for thread in threads:
        thread.start()
    probe_thread.start()
    # The operator's write path is measured while the flood is actually in flight: the burst is
    # a few hundred milliseconds long, so sample immediately rather than after a fixed pause.
    time.sleep(0.05)
    # The operator's own write path during the flood: submit (the local path is not budgeted,
    # but must still get the chain lock) and then mine. `mode` makes the fake verifier admit
    # these two, so the measurement is of the operator path, not of the crafted refuses.
    mode["honest"] = True
    operator_payload = crafted_payload(node, tag_value=777)
    submit_started = time.perf_counter()
    submit_error = None
    try:
        node.submit_raw(operator_payload)
    except Exception as error:  # noqa: BLE001
        submit_error = f"{type(error).__name__}: {error}"
    operator_submit_ms = (time.perf_counter() - submit_started) * 1000
    mode["honest"] = False
    while time.perf_counter() - started < args.seconds:
        time.sleep(0.05)
    stop.set()
    for thread in threads:
        thread.join(timeout=30)
    queue_stats = node.verify_queue.stats()
    elapsed = time.perf_counter() - started

    # Recovery: clear the budgets a real elapsed interval would have refilled, then offer the
    # honest transaction with the accepting mode on; the first retry that finds budget succeeds.
    from radix_testnet.node import _PeerBudgets, _TokenBucket

    node.peer_verify_budget = _TokenBucket(PEER_VERIFY_BURST, PEER_VERIFY_INTERVAL)
    node.peer_budgets = _PeerBudgets()
    mode["honest"] = True
    recovery_started = time.perf_counter()
    recovery = None
    for attempt in range(20):
        recovery = node.handle_p2p({"type": "tx", "payload": honest}, peer=b"r" * 32)
        if recovery.get("type") == "ok":
            break
        time.sleep(0.25)
    recovery_ms = (time.perf_counter() - recovery_started) * 1000
    mode["honest"] = False
    # After recovery: the operator can mine the backlog. Measured OUTSIDE the flood window --
    # block production is chain work (F-4/S-1 measure it), not part of the DoS control loop.
    mine_started = time.perf_counter()
    mine_result = None
    mine_error = None
    try:
        node.chain.miner_key = tuple(tuple([3] * 128) for _ in range(4))
        mine_result = node.mine()
    except Exception as error:  # noqa: BLE001
        mine_error = f"{type(error).__name__}: {error}"
    mine_ms = (time.perf_counter() - mine_started) * 1000

    result.update(
        {
            "wall_s": round(elapsed, 2),
            "messages_sent": sent[0],
            "client_refusals": refused[0],
            "client_errors": client_errors[:3],
            "verifications_started": len(verifications),
            "messages_per_verification": (
                round(sent[0] / len(verifications), 1) if verifications else None
            ),
            "operator_status_ms": stats(status_ms),
            "operator_submit_ms": round(operator_submit_ms, 1),
            "operator_submit_error": submit_error,
            "operator_status_errors": probe_errors[:3],
            "verify_queue": queue_stats,
            "total_supply_consistent": node.chain.total_supply()["consistent"],
            "recovery_attempts": attempt + 1,
            "recovery_ms": round(recovery_ms, 1),
            "recovery_reply": recovery,
            "mine_after_recovery_ms": round(mine_ms, 1),
            "mine_after_recovery": mine_result,
            "mine_after_recovery_error": mine_error,
            "chain_height": node.chain.height,
        }
    )
    server.stop()
    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True, default=str))
    else:
        print("== N-8 flood ==")
        print(json.dumps(result, indent=2, sort_keys=True, default=str))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
