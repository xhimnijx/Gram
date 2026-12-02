"""N-10: the sync redesign, measured -- headers-first sync, bounded messages, checkpoints.

This script is the evidence behind `docs/N-10-SYNC.md`. It answers the measured showstopper
directly: `handle_p2p` used to answer `getchain` with the whole chain in ONE message, capped at
`p2p.MAX_MESSAGE` (64 MiB), so at the measured 55,860 wire bytes per one-transaction block a
node could not sync a chain older than ~1,201 blocks (1.67 days at 720 blocks/day) -- see
`docs/HARDWARE.md` section 5.

What is measured, on a REAL chain
---------------------------------
A miner node really mines 300 empty blocks (proof of work each, ~1.5 min on the reference
machine) and takes a **signed** checkpoint at height 200. Three syncs are then measured against
a real p2p listener, with every encrypted frame recorded at `p2p._seal_frame` (the one place a
session frame becomes bytes):

1. **full sync**: a fresh node with no checkpoint policy syncs all 300 blocks. The run counts
   requests, headers, bodies, total frame bytes, the largest single frame, and wall time, and
   asserts the synced node's tip / state root / supply / every block hash match the miner's.
2. **checkpoint sync**: a fresh node configured with the miner's checkpoint signer public key
   syncs the same chain. It must report `from_checkpoint=True` and a suffix length; the prefix
   state comes from the verified snapshot, the suffix is replayed through `Chain.append`.
3. **incremental sync**: a node holding the miner's first 300 blocks syncs the one-block
   extension; it must fetch exactly one header and one body, not the chain it has.

What is estimated, and labelled so
----------------------------------
A 1,000,000-block chain cannot be mined here (and cannot exist in this implementation: the
whole-file store and the O(n log n) state root are S-1's problem, measured in HARDWARE.md).
The per-message bounds are STRUCTURAL -- no message grows with the chain -- so the message
counts and byte volumes for 1,000,000 blocks are arithmetic on the measured sizes, and the
time projections use the published 10 Mbit/s link and the N-8 serving budget. Every such
number is under a key containing "projection"/"estimate".

Run:
    python experiments/n10_sync.py
Writes:
    experiments/n10-results/sync.json
"""

from __future__ import annotations

import contextlib
import io
import json
import pathlib
import sys
import tempfile
import time

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from radix_testnet import p2p  # noqa: E402
from radix_testnet.chain import TARGET_INTERVAL  # noqa: E402
from radix_testnet.node import Node  # noqa: E402

RESULTS_DIR = ROOT / "experiments" / "n10-results"

CHAIN_BLOCKS = 300
CHECKPOINT_HEIGHT = 200

#: The published v5 wire cost of one one-transaction block, from `docs/HARDWARE.md` section 3
#: (the same number the old 64 MiB `getchain` ceiling was computed from).
WIRE_BYTES_PER_TX_BLOCK = 55_860

#: `docs/HARDWARE.md`'s chain rate, for turning block counts into days of chain.
BLOCKS_PER_DAY = 720

#: The bandwidth floor from the hardware document, and the N-8 per-peer serving budget that
#: bounds how fast a node is allowed to SERVE one syncing peer.
LINK_BITS_PER_SECOND = 10 * 1000 * 1000
SERVING_BYTES_PER_SECOND = 1024 * 1024


def mine_empty_chain(chain, count, start_key=1):
    stamp = chain.tip.timestamp
    chain.miner_key = tuple(tuple([start_key % 250 + 1] * 128) for _ in range(4))
    for _ in range(count):
        stamp += TARGET_INTERVAL
        chain.mine(timestamp=stamp, allow_empty=True)
    return chain


def fresh_node(**kwargs):
    node = Node(data_dir=pathlib.Path(tempfile.mkdtemp()), persist=False, peers=[], **kwargs)
    # Keep the experiment's log noise out of the measurement output.
    node.log.event = lambda *args, **fields: None
    return node


def serve(node):
    server = p2p.Server(node, host="127.0.0.1", port=0)
    port = server.start()
    return server, f"127.0.0.1:{port}"


@contextlib.contextmanager
def recorded_frames():
    """Record (direction-agnostic) wire length of every post-handshake frame sealed."""
    sizes = []
    original = p2p._seal_frame

    def wrapper(*args, **kwargs):
        frame = original(*args, **kwargs)
        sizes.append(len(frame))
        return frame

    p2p._seal_frame = wrapper
    try:
        yield sizes
    finally:
        p2p._seal_frame = original


def same_chain(left, right) -> bool:
    return (
        left.height == right.height
        and left.tip.block_hash() == right.tip.block_hash()
        and left.state_root() == right.state_root()
        and left.total_supply() == right.total_supply()
        and [block.block_hash() for block in left.blocks]
        == [block.block_hash() for block in right.blocks]
    )


def measure_sync(label, synced, address):
    started = time.perf_counter()
    with recorded_frames() as frames:
        result = synced.sync_from(address)
    elapsed = time.perf_counter() - started
    return {
        "label": label,
        "adopted": result.get("adopted"),
        "path": result.get("path"),
        "from_checkpoint": result.get("from_checkpoint"),
        "elapsed_s": round(elapsed, 3),
        "requests": result.get("sync", {}).get("requests"),
        "headers": result.get("sync", {}).get("headers"),
        "body_rounds": result.get("sync", {}).get("body_rounds"),
        "suffix_blocks": result.get("sync", {}).get("suffix_blocks"),
        "frames": len(frames),
        "frame_bytes_total": sum(frames),
        "frame_bytes_peak": max(frames) if frames else 0,
        "result": {key: value for key, value in result.items() if key != "sync"},
    }


def main() -> int:
    print("N-10 sync measurement: really mining", CHAIN_BLOCKS, "blocks ...")
    key = p2p.NodeKey.generate()
    miner = fresh_node(node_key=key, checkpoint_signers=[key.public])
    started = time.perf_counter()
    mine_empty_chain(miner.chain, CHECKPOINT_HEIGHT)
    miner.refresh_checkpoint()
    signed_checkpoint = dict(miner._checkpoint)
    mine_empty_chain(miner.chain, CHAIN_BLOCKS - CHECKPOINT_HEIGHT, start_key=2)
    mine_seconds = time.perf_counter() - started
    print(f"  mined in {mine_seconds:.1f} s; tip {miner.chain.tip.block_hash().hex()[:16]}")

    header_wire_bytes = [
        len(json.dumps(p2p.encode_header(block), separators=(",", ":")).encode("utf-8"))
        for block in miner.chain.blocks[1:]
    ]
    header_wire_mean = sum(header_wire_bytes) / len(header_wire_bytes)
    wire_body_bytes = [
        len(json.dumps(block.to_wire(), separators=(",", ":")).encode("utf-8"))
        for block in miner.chain.blocks[1:]
    ]
    body_wire_mean = sum(wire_body_bytes) / len(wire_body_bytes)

    server, address = serve(miner)
    runs = {}
    try:
        # 1. full sync, no checkpoint trust configured.
        full = fresh_node()
        runs["full_sync"] = measure_sync("full headers-first sync", full, address)
        runs["full_sync"]["identical"] = same_chain(full.chain, miner.chain)

        # 2. checkpoint sync: verify a signed snapshot, replay the suffix only.
        checkpointed = fresh_node(checkpoint_signers=[key.public])
        runs["checkpoint_sync"] = measure_sync(
            "checkpoint sync (signed, suffix replayed)", checkpointed, address
        )
        runs["checkpoint_sync"]["identical"] = same_chain(checkpointed.chain, miner.chain)
        runs["checkpoint_sync"]["suffix_blocks_expected"] = (
            CHAIN_BLOCKS - CHECKPOINT_HEIGHT
        )

        # 3. incremental: a node that has the history fetches only the missing tail.
        almost = fresh_node()
        almost.chain.blocks = list(miner.chain.blocks[:CHAIN_BLOCKS])
        runs["incremental_sync"] = measure_sync(
            "incremental sync (one block behind)", almost, address
        )
        runs["incremental_sync"]["identical"] = same_chain(almost.chain, miner.chain)
    finally:
        server.stop()

    identity = {
        label: run.pop("identical", None) for label, run in runs.items()
    }
    assert all(identity.values()), identity
    assert runs["full_sync"]["path"] == "headers"
    assert runs["checkpoint_sync"]["from_checkpoint"] is True
    assert runs["incremental_sync"]["requests"] == 3

    peak = max(run["frame_bytes_peak"] for run in runs.values())
    assert peak < p2p.MAX_MESSAGE // 8, peak

    # ---- structural bounds and the projection to one million blocks -------------------
    old_max_blocks = p2p.MAX_MESSAGE // WIRE_BYTES_PER_TX_BLOCK
    header_batch_bytes = p2p.SYNC_HEADER_MAX * header_wire_mean
    body_batch_bytes = p2p.GETDATA_MAX_BYTES
    projection_blocks = 1_000_000
    header_batches = (projection_blocks + p2p.SYNC_HEADER_MAX - 1) // p2p.SYNC_HEADER_MAX
    body_batches = (projection_blocks + p2p.GETDATA_MAX_BLOCKS - 1) // p2p.GETDATA_MAX_BLOCKS
    projected_header_bytes = projection_blocks * header_wire_mean
    projected_body_bytes = projection_blocks * WIRE_BYTES_PER_TX_BLOCK
    projected_bytes = projected_header_bytes + projected_body_bytes
    projection = {
        "blocks": projection_blocks,
        "estimated": True,
        "header_wire_bytes_per_block_measured": round(header_wire_mean, 1),
        "body_wire_bytes_per_tx_block_documented": WIRE_BYTES_PER_TX_BLOCK,
        "header_batches": header_batches,
        "body_batches_lower_bound": body_batches,
        "requests_lower_bound": header_batches + body_batches + 2,
        "header_bytes": round(projected_header_bytes),
        "body_bytes": round(projected_body_bytes),
        "total_bytes": round(projected_bytes),
        "transfer_hours_at_10mbit": round(
            projected_bytes * 8 / LINK_BITS_PER_SECOND / 3600, 1
        ),
        "transfer_hours_at_per_peer_serving_budget": round(
            projected_bytes / SERVING_BYTES_PER_SECOND / 3600, 1
        ),
        "replay": (
            "NOT included and NOT achievable in this implementation: Chain.append recomputes "
            "the O(n log n) state root, so replaying a million blocks is superlinear (HARDWARE.md "
            "measures 73 CPU-days for one year, 262,800 blocks). N-10 removes the TRANSPORT cap; "
            "the replay and memory limits are S-1/S-5, and the whole-file store is a third."
        ),
    }
    old_ceiling = {
        "max_message_bytes": p2p.MAX_MESSAGE,
        "wire_bytes_per_tx_block": WIRE_BYTES_PER_TX_BLOCK,
        "max_syncable_blocks_before": old_max_blocks,
        "max_syncable_days_before": round(old_max_blocks / BLOCKS_PER_DAY, 2),
        "max_syncable_blocks_now": None,
        "why_now_unbounded": (
            "no message carries the chain: a headers reply is bounded by SYNC_HEADER_MAX headers, "
            "a body reply by GETDATA_MAX_BYTES, and getchain refuses by name over "
            f"{p2p.GETCHAIN_MAX_BLOCKS} blocks / {p2p.GETCHAIN_MAX_BYTES} bytes"
        ),
    }

    report = {
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "platform": sys.platform,
        "python": sys.version.split()[0],
        "chain_blocks": CHAIN_BLOCKS,
        "checkpoint_height": CHECKPOINT_HEIGHT,
        "mining_seconds": round(mine_seconds, 1),
        "measured": {
            "runs": runs,
            "header_wire_bytes_mean": round(header_wire_mean, 1),
            "body_wire_bytes_mean": round(body_wire_mean, 1),
            "peak_frame_bytes": peak,
            "max_message_bytes": p2p.MAX_MESSAGE,
            "protocol_version": p2p.PROTOCOL_VERSION,
        },
        "bounds": {
            "sync_header_max": p2p.SYNC_HEADER_MAX,
            "getdata_max_blocks": p2p.GETDATA_MAX_BLOCKS,
            "getdata_max_bytes": p2p.GETDATA_MAX_BYTES,
            "getchain_max_blocks": p2p.GETCHAIN_MAX_BLOCKS,
            "getchain_max_bytes": p2p.GETCHAIN_MAX_BYTES,
            "checkpoint_max_bytes": p2p.CHECKPOINT_MAX_BYTES,
            "header_batch_bytes_measured": round(header_batch_bytes, 1),
            "body_batch_bytes_bound": body_batch_bytes,
            "old_getchain_ceiling": old_ceiling,
        },
        "projection_1m_blocks": projection,
    }
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    for label, run in runs.items():
        run["identical_state"] = identity[label]
    path = RESULTS_DIR / "sync.json"
    path.write_text(json.dumps(report, indent=1) + "\n", encoding="utf-8")

    print("\n== measured (300 real blocks, signed checkpoint at 200) ==")
    for label, run in runs.items():
        print(
            f"  {label:22s} path={run['path']:8s} requests={run['requests']:>3} "
            f"peak_frame={run['frame_bytes_peak']:>9,} B total_frames="
            f"{run['frame_bytes_total']:>10,} B time={run['elapsed_s']:.2f} s "
            f"checkpoint={run['from_checkpoint']}"
        )
    print(f"  header wire: {header_wire_mean:.0f} B/block; body wire: {body_wire_mean:.0f} B/block")
    print("\n== the old ceiling ==")
    print(
        f"  64 MiB getchain / {WIRE_BYTES_PER_TX_BLOCK:,} B per 1-tx block = "
        f"{old_max_blocks:,} blocks = {old_max_blocks / BLOCKS_PER_DAY:.2f} days of chain"
    )
    print("\n== projection to 1,000,000 blocks (estimated, see JSON) ==")
    print(
        f"  {projection['requests_lower_bound']:,} requests, "
        f"{projection['total_bytes'] / 1024**3:.1f} GiB, "
        f"{projection['transfer_hours_at_10mbit']:.1f} h at 10 Mbit/s, "
        f"{projection['transfer_hours_at_per_peer_serving_budget']:.1f} h at the 1 MiB/s "
        "per-peer serving budget"
    )
    print(f"written: {path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
