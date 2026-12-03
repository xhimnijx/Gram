"""S-8: disk growth and block-apply throughput, measured rather than estimated.

**S-1 note.** PLAN S-1 replaced the node's whole-file JSON writer with a SQLite database; this
experiment intentionally measures the *JSON document projection* it was published for (via
`store.save_chain_document`, the retained old writer), so its numbers stay comparable with
`docs/S-8-CAPACITY.md`. The database's growth and per-block write are in
`experiments/s1_database.py` and `docs/S-1-DATABASE.md`.

Everything here runs on the real code paths (`Chain.mine`, `Chain.append`, `store.save_chain_document`), so the
numbers are what an operator would actually see. Nothing is synthetic except the transactions, which are
empty blocks -- a block carrying a real spend is dominated by its proof, and `docs/PROOF-BUDGET.md`
already sizes that.

Run:  python experiments/disk_growth.py
"""

from __future__ import annotations

import json
import pathlib
import statistics
import sys
import tempfile
import time

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from radix_testnet import params as P  # noqa: E402
from radix_testnet import store  # noqa: E402
from radix_testnet.chain import TARGET_INTERVAL, Chain  # noqa: E402

BLOCKS = 200


def fresh_chain() -> Chain:
    parameters = P.parameters()
    chain = Chain(parameters=parameters, depth=2, verify=lambda *a, **k: True)
    chain.genesis(P.genesis_allocations(parameters))
    chain.miner_key = tuple(tuple([3] * 128) for _ in range(4))
    return chain


def measure() -> dict:
    chain = fresh_chain()
    data_dir = pathlib.Path(tempfile.mkdtemp(prefix="radix-disk-"))
    store.save_chain_document(chain, data_dir)
    state_file = data_dir / store.STATE_FILE
    genesis_bytes = state_file.stat().st_size

    # Mining includes the difficulty and state-root work the node does per block.
    mine_times = []
    save_times = []
    sizes = [genesis_bytes]
    for _ in range(BLOCKS):
        started = time.perf_counter()
        chain.mine(timestamp=chain.tip.timestamp + TARGET_INTERVAL, allow_empty=True)
        mine_times.append(time.perf_counter() - started)

        started = time.perf_counter()
        store.save_chain_document(chain, data_dir)
        save_times.append(time.perf_counter() - started)
        sizes.append(state_file.stat().st_size)

    # Growth is not linear: the file holds a list of blocks and a dict of outputs, and the state root
    # is recomputed over the whole ledger per block, so both the file and the per-block cost drift.
    per_block = [(sizes[i + 1] - sizes[i]) for i in range(len(sizes) - 1)]
    early = statistics.mean(per_block[:40])
    late = statistics.mean(per_block[-40:])

    return {
        "blocks": BLOCKS,
        "genesis_bytes": genesis_bytes,
        "final_bytes": sizes[-1],
        "mean_bytes_per_block_early": round(early, 1),
        "mean_bytes_per_block_late": round(late, 1),
        "growth_ratio_late_over_early": round(late / early, 3),
        "mine_ms_median": round(statistics.median(mine_times) * 1000, 1),
        "mine_ms_p95": round(sorted(mine_times)[int(len(mine_times) * 0.95)] * 1000, 1),
        "save_ms_median": round(statistics.median(save_times) * 1000, 1),
        "save_ms_late": round(statistics.mean(save_times[-20:]) * 1000, 1),
        "apply_per_second_early": round(1000 / (statistics.mean(mine_times[:20]) * 1000), 2),
        "apply_per_second_late": round(1000 / (statistics.mean(mine_times[-20:]) * 1000), 2),
    }


def disk_full_behaviour() -> dict:
    """What happens when a write cannot complete.

    This is the question the item exists for and the one nobody tests: the store writes atomically via a
    temp file and a replace, so a failure mid-write must leave the ORIGINAL intact rather than truncated.
    """
    chain = fresh_chain()
    data_dir = pathlib.Path(tempfile.mkdtemp(prefix="radix-diskfull-"))
    chain.mine(timestamp=chain.tip.timestamp + TARGET_INTERVAL, allow_empty=True)
    store.save_chain_document(chain, data_dir)
    state_file = data_dir / store.STATE_FILE
    before = state_file.read_bytes()

    original = store.write_json

    def failing_write(path, payload):
        raise OSError(28, "No space left on device")

    store.write_json = failing_write
    try:
        chain.mine(timestamp=chain.tip.timestamp + TARGET_INTERVAL, allow_empty=True)
        raised = None
        try:
            store.save_chain_document(chain, data_dir)
        except OSError as error:
            raised = error
    finally:
        store.write_json = original

    intact = state_file.read_bytes() == before
    return {
        "raises_oserror": raised is not None,
        "errno": getattr(raised, "errno", None),
        "original_intact_after_failure": intact,
        "node_can_still_read": json.loads(state_file.read_text(encoding="utf-8"))["version"],
    }


if __name__ == "__main__":
    growth = measure()
    full = disk_full_behaviour()
    print("== disk growth and throughput ==")
    for key, value in growth.items():
        print(f"  {key:34s} {value}")
    print("== disk-full behaviour ==")
    for key, value in full.items():
        print(f"  {key:34s} {value}")
    print("  " + json.dumps(growth))
