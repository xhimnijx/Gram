"""S-3: the cost of a ring lookup, the growth of the pool and the note set, and the index.

Three questions, each measured rather than estimated:

1. **`resolve`** -- what does one transaction's ring resolution cost as the pool grows?
   The pre-S-3 path rebuilt a digest map over the whole pool (`pool_key_index`) and
   re-derived 1,024 key hashes for membership; the index (PLAN S-3) is a dict lookup.
   Both paths are timed here on the same pools, so the delta is measurable on any build:
   pass a plain list to `spend_from_wire` and you get the old path, pass a `KeyPool` and
   you get the new one.
2. **`growth`** -- how fast does the chain's state grow per block, split into block bodies,
   outputs, ring pool and spent tags? Real `Chain.submit`/`Chain.mine`/`store.save_chain`
   paths; the only synthetic part is the proof blob, which is a correctly-sized placeholder
   (`SIGNATURE_ENCODER` returns 22,528 zero bytes, the measured tagged-proof size), so the
   transaction is the same size on the wire as a real one without spending minutes per proof.
3. **`memory`** -- what the pool, its index, the outputs and the spent-tag set cost per
   entry, and what that projects to for a year of blocks.

Run:  python experiments/s3_index.py [resolve|growth|memory|all]
Writes: experiments/s3-results/index_measurements.json

**S-1 note.** Since PLAN S-1 the node stores its state as a SQLite database; this experiment measures the *JSON document projection* of the same history (the format S-3's byte figures were published in), via `store.save_chain_document`/`load_chain_document`. That keeps the numbers comparable with `docs/S-3-INDEXING.md`; the database's own bytes are measured in `experiments/s1_database.py` and `docs/S-1-DATABASE.md`.
"""

from __future__ import annotations

import json
import pathlib
import random
import statistics
import sys
import tempfile
import time
import tracemalloc

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from radix_core.candidate_b.lattice import ring  # noqa: E402
from radix_core.candidate_b.lattice.params import SMILE  # noqa: E402
from radix_core.candidate_b.lattice.spend import Output  # noqa: E402
from radix_testnet import chain as C  # noqa: E402
from radix_testnet import params as P  # noqa: E402
from radix_testnet import store  # noqa: E402
from radix_testnet.tagged import TaggedSpend  # noqa: E402

OUT_DIR = ROOT / "experiments" / "s3-results"
RING = C.DECOYS
#: The measured tagged-proof size at this revision (docs/LATENCY.md, docs/CONSENSUS.md).
PROOF_BYTES = 22_528
#: Free bytes in a 120 s block at one transaction per block, from docs/CONSENSUS.md section 1.
BLOCKS_PER_DAY = 720
DAYS_PER_YEAR = 365


# --------------------------------------------------------------------- utilities
def pct(values, fraction):
    if not values:
        return 0.0
    ordered = sorted(values)
    index = min(len(ordered) - 1, int(len(ordered) * fraction))
    return ordered[index]


def timed(function, samples=3):
    """Median milliseconds of `samples` calls, plus p95 and n."""
    times = []
    for _ in range(samples):
        started = time.perf_counter()
        function()
        times.append((time.perf_counter() - started) * 1000)
    return {
        "n": samples,
        "p50_ms": round(statistics.median(times), 3),
        "p95_ms": round(pct(times, 0.95), 3),
        "min_ms": round(min(times), 3),
    }


def cheap_key(index: int, template) -> tuple:
    """A SMILE-shaped key that is unique per index but shares most of its polynomial storage.

    Only the service time of hashing/resolution is measured, so the key material does not
    need to be independent random coefficients; the encoding cost is the same for any 128-int
    polynomial tuple.
    """
    return (template[0], template[1], template[2], (index,) + template[3][1:])


def make_pool(size: int) -> list:
    decoys = C.deterministic_decoys()
    template = decoys[0]
    return [*decoys, *(cheap_key(index, template) for index in range(size - len(decoys)))]


def wire_payload(ring_keys) -> dict:
    """A version-5 payload naming `ring_keys`, with a placeholder proof and no outputs."""
    return {
        "v": C.ENVELOPE_VERSION,
        "anchor": "00" * 32,
        "input_values": [1],
        "ring_key_hashes": [
            [C.b64url_encode(C.ring_key_reference(key)) for key in ring_keys]
        ],
        "outputs": [],
        "fee": 0,
        "signatures": [""],
        "tags": [""],
    }


def deep_size(value, seen=None) -> int:
    """An approximate resident size of a nested Python object, counted once per object."""
    seen = set() if seen is None else seen
    identifier = id(value)
    if identifier in seen:
        return 0
    seen.add(identifier)
    size = sys.getsizeof(value)
    if isinstance(value, dict):
        for key, item in value.items():
            size += deep_size(key, seen) + deep_size(item, seen)
    elif isinstance(value, (list, tuple, set, frozenset)):
        for item in value:
            size += deep_size(item, seen)
    elif hasattr(value, "__dict__"):
        for item in vars(value).values():
            size += deep_size(item, seen)
    elif hasattr(value, "__slots__"):
        for slot in value.__slots__:
            if isinstance(slot, str) and hasattr(value, slot):
                size += deep_size(getattr(value, slot), seen)
    return size


# ---------------------------------------------------------------------- resolve
def section_resolve() -> dict:
    """The cost of one transaction's ring resolution, old path vs indexed path."""
    C.SIGNATURE_ENCODER = lambda signature: b"\x00" * PROOF_BYTES
    C.SIGNATURE_DECODER = lambda blob, depth, rows: None
    result: dict = {"ring_size": RING, "sizes": []}
    template = C.deterministic_decoys()[0]

    for size in (C.DECOYS + 1, 4_096, 16_384, 32_768):
        pool = make_pool(size)
        ring_keys = tuple(pool[index] for index in range(0, len(pool), len(pool) // RING))[:RING]
        payload = wire_payload(ring_keys)

        legacy_build = timed(lambda: C.pool_key_index(pool), samples=2)
        index_build = timed(lambda: C.KeyPool(pool).by_hash, samples=2)

        legacy_resolve = timed(
            lambda: C.spend_from_wire(payload, list(pool), 2, 4), samples=2
        )
        indexed_pool = C.KeyPool(pool)
        indexed_pool.by_hash  # build once, as a running node would have it
        indexed_resolve = timed(
            lambda: C.spend_from_wire(payload, indexed_pool, 2, 4), samples=3
        )
        indexed_resolve_no_positions = timed(
            lambda: C.spend_from_wire(payload, indexed_pool, 2, 4, with_positions=False),
            samples=3,
        )

        legacy_membership = timed(
            lambda: [key for key in ring_keys if C.ring_key_hash(key) not in {}], samples=2
        )
        indexed_pool._ensure()
        indexed_membership = timed(
            lambda: [key for key in ring_keys if key not in indexed_pool], samples=3
        )

        entry = {
            "pool_size": len(pool),
            "legacy_index_build": legacy_build,
            "index_build": index_build,
            "legacy_resolution": legacy_resolve,
            "indexed_resolution": indexed_resolve,
            "indexed_resolution_no_positions": indexed_resolve_no_positions,
            "legacy_membership": legacy_membership,
            "indexed_membership": indexed_membership,
            "legacy_us_per_key": round(legacy_build["p50_ms"] * 1000 / len(pool), 2),
            "indexed_us_per_key": round(index_build["p50_ms"] * 1000 / len(pool), 2),
        }
        result["sizes"].append(entry)
        print(
            f"  pool {len(pool):>6}  resolution: legacy {legacy_resolve['p50_ms']:>9.1f} ms"
            f"  indexed {indexed_resolve['p50_ms']:>7.2f} ms"
            f"  (no positions {indexed_resolve_no_positions['p50_ms']:>6.2f} ms)"
        )
        print(
            f"            membership: legacy {legacy_membership['p50_ms']:>9.1f} ms"
            f"  indexed {indexed_membership['p50_ms']:>7.2f} ms"
            f"  | index build {index_build['p50_ms']:>8.1f} ms"
            f"  (legacy scan {legacy_build['p50_ms']:>8.1f} ms)"
        )
        del pool

    # One transaction hits the old full-pool map TWICE (decode and membership), so the
    # per-transaction cost is twice the one-pass figure. Extrapolate the measured slope.
    slopes = []
    for entry in result["sizes"]:
        slope = (entry["legacy_resolution"]["p50_ms"]) / entry["pool_size"]
        slopes.append(slope)
    per_key_ms = statistics.mean(slopes)
    result["legacy_slope_ms_per_key"] = round(per_key_ms, 6)
    result["projection"] = {
        "one_tx_legacy_ms_at_pool": {
            str(size): round(per_key_ms * size * 2, 1)
            for size in (1_025, 10_000, 100_000, 1_000_000)
        },
        "note": (
            "legacy = two full-pool passes per transaction (spend_from_wire and _check_spend); "
            "projected from the measured linear slope"
        ),
    }
    return result


# ----------------------------------------------------------------------- growth
def new_chain(parameters):
    chain = C.Chain(parameters=parameters, depth=P.DEPTH, verify=lambda *args, **kwargs: True)
    chain.genesis([(P.burned_key(0), 10_000)])
    return chain


def real_tag(rng) -> tuple:
    return (tuple(rng.randrange(SMILE.modulus) for _ in range(SMILE.ring_degree)),)


def one_spend(chain, source, value_in, output_keys, rng, tag_fill):
    indices = chain.ring_for(source, rng)
    rings = (tuple(chain.pool[position] for position in indices),)
    # One atom to a fresh recipient, the rest back as change (also a fresh key), fee 1: the
    # change is what the next block spends, so values stay positive for the whole run.
    outputs = (
        Output(key=output_keys[0], value=1),
        Output(key=output_keys[1], value=value_in - 2),
    )
    spend = TaggedSpend(
        anchor=chain.anchor,
        input_values=(value_in,),
        rings=rings,
        outputs=outputs,
        fee=1,
        signatures=(None,),
        tags=(real_tag(rng),),
    )
    return spend, (indices,)


def json_bytes(value) -> int:
    return len(json.dumps(value, separators=(",", ":")))


def section_growth(transactions: int = 24) -> dict:
    """Real submit/mine/save paths, one 1-in/2-out transaction per block."""
    C.SIGNATURE_ENCODER = lambda signature: b"\x00" * PROOF_BYTES
    C.SIGNATURE_DECODER = lambda blob, depth, rows: None
    parameters = P.parameters()
    rng = random.Random(20261202)
    chain = new_chain(parameters)
    data_dir = pathlib.Path(tempfile.mkdtemp(prefix="radix-s3-growth-"))
    store.save_chain_document(chain, data_dir)
    state_file = data_dir / store.STATE_FILE
    sizes = [state_file.stat().st_size]
    submit_ms, mine_ms, save_ms, tx_bytes = [], [], [], []

    source = P.burned_key(0)
    value_in = 10_000
    # `Chain.mine` hashes the header -- and therefore re-encodes every transaction body -- on
    # every nonce attempt. At the bootstrap target that is ~2^14 attempts over a 122 KB
    # transaction, which is minutes per block. The target is lifted for this measurement only;
    # block *size* is what is being measured, not difficulty, and the real append path is
    # untouched (f4_latency.py does the same with its `fast_mine`).
    original_target = C.GENESIS_TARGET
    C.GENESIS_TARGET = C.MAX_TARGET
    try:
        for index in range(transactions):
            outputs = (P.burned_key(1_000 + index), P.burned_key(2_000 + index))
            spend, indices = one_spend(chain, source, value_in, outputs, rng, index + 1)
            payload = C.spend_to_wire(spend, indices, pool=chain.pool)
            tx_bytes.append(len(C.canonical_payload(payload)))

            # The node's own admission path: every rule, then the payload enters the mempool.
            started = time.perf_counter()
            chain.submit(spend, indices)
            submit_ms.append((time.perf_counter() - started) * 1000)

            started = time.perf_counter()
            block = chain.mine(timestamp=chain.tip.timestamp + C.TARGET_INTERVAL)
            mine_ms.append((time.perf_counter() - started) * 1000)

            started = time.perf_counter()
            store.save_chain_document(chain, data_dir)
            save_ms.append((time.perf_counter() - started) * 1000)
            sizes.append(state_file.stat().st_size)
            assert block.height == index + 1

            # Spend the change output next; both outputs are fresh keys, so the pool grows by two.
            source = outputs[1]
            value_in = spend.outputs[1].value
    finally:
        C.GENESIS_TARGET = original_target

    payload_dict = store.chain_to_dict(chain)
    categories = {
        "blocks": json_bytes(payload_dict["blocks"]),
        "outputs": json_bytes(payload_dict["outputs"]),
        "extra_pool": json_bytes(payload_dict["extra_pool"]),
        "spent_tags": json_bytes(payload_dict["spent_tags"]),
        "mempool": json_bytes(payload_dict["mempool"]),
    }
    accounted = sum(categories.values())
    compact_total = json_bytes(payload_dict)
    categories["other"] = compact_total - accounted
    file_total = sizes[-1]

    early = statistics.mean((sizes[i + 1] - sizes[i]) for i in range(min(8, len(sizes) - 1)))
    late = statistics.mean(
        (sizes[i + 1] - sizes[i]) for i in range(max(0, len(sizes) - 9), len(sizes) - 1)
    )
    blocks = categories["blocks"]
    state_only = compact_total - blocks
    compact_per_block = compact_total / (transactions + 1)
    blocks_per_block = blocks / transactions
    state_per_block = state_only / transactions
    blocks_per_year = blocks_per_block * BLOCKS_PER_DAY * DAYS_PER_YEAR
    state_per_year = state_per_block * BLOCKS_PER_DAY * DAYS_PER_YEAR
    file_per_year = late * BLOCKS_PER_DAY * DAYS_PER_YEAR

    distinct = len(set(chain.pool))
    result = {
        "transactions": transactions,
        "wire_bytes_per_tx_median": int(statistics.median(tx_bytes)),
        "state_file_bytes_final": file_total,
        "state_file_bytes_per_block_early": round(early, 1),
        "state_file_bytes_per_block_late": round(late, 1),
        "growth_ratio_late_over_early": round(late / early, 3),
        "compact_json_bytes_total": compact_total,
        "compact_json_bytes_per_block": round(compact_per_block, 1),
        "categories_bytes": categories,
        "category_share": {
            name: round(value / compact_total, 4) for name, value in categories.items()
        },
        "pool_len": len(chain.pool),
        "pool_distinct": distinct,
        "year_projection": {
            "blocks_per_year": BLOCKS_PER_DAY * DAYS_PER_YEAR,
            "state_file_gib_per_year": round(file_per_year / 1024**3, 2),
            "compact_state_gb_per_year": round(compact_per_block * BLOCKS_PER_DAY * DAYS_PER_YEAR / 1e9, 1),
            "block_bodies_gb_per_year": round(blocks_per_year / 1e9, 1),
            "block_bodies_gib_per_year": round(blocks_per_year / 1024**3, 2),
            "ledger_state_gb_per_year": round(state_per_year / 1e9, 1),
            "ledger_state_gib_per_year": round(state_per_year / 1024**3, 2),
            "distinct_pool_keys_per_year": 2 * BLOCKS_PER_DAY * DAYS_PER_YEAR,
        },
        "timing_ms": {
            "submit": round(statistics.median(submit_ms), 1),
            "submit_median_first_8": round(statistics.mean(submit_ms[:8]), 1),
            "submit_median_last_8": round(statistics.mean(submit_ms[-8:]), 1),
            "mine": round(statistics.median(mine_ms), 1),
            "save": round(statistics.median(save_ms), 1),
            "save_last_8": round(statistics.mean(save_ms[-8:]), 1),
        },
    }

    # The same file through the real loader, so load cost is measured, not modelled.
    started = time.perf_counter()
    loaded = store.load_chain_document(data_dir, parameters, chain.verify)
    result["timing_ms"]["load"] = round((time.perf_counter() - started) * 1000, 1)
    result["load_pool_index_matches"] = loaded.pool.by_hash == chain.pool.by_hash
    result["load_state_root_matches"] = loaded.state_root() == chain.state_root()

    # What the persisted references save: a v5-shaped load would run one digest pass over the
    # whole pool to rebuild the index. Measured on this pool, not extrapolated.
    avoided = timed(lambda: C.pool_key_index(chain.pool), samples=1)
    result["load_avoided_pool_index_ms"] = avoided["p50_ms"]
    print(
        f"  {transactions} one-tx blocks: state file {file_total} B, "
        f"{late:.0f} B/block late (x{late / early:.3f} early); "
        f"compact state {compact_total} B ({compact_per_block:.0f} B/block)"
    )
    print(
        "  categories: "
        + ", ".join(f"{name} {value}" for name, value in categories.items())
    )
    print(
        f"  projection: file {file_per_year / 1024**3:.1f} GiB/year as written; "
        f"compact {compact_per_block * BLOCKS_PER_DAY * DAYS_PER_YEAR / 1e9:.1f} GB/year "
        f"({blocks_per_block * BLOCKS_PER_DAY * DAYS_PER_YEAR / 1e9:.1f} block bodies, "
        f"{state_per_block * BLOCKS_PER_DAY * DAYS_PER_YEAR / 1e9:.1f} ledger state)"
    )
    return result


# -------------------------------------------------------------------- construct
def section_construct() -> dict:
    """What a chain costs to build now that the deterministic decoys are shared (PLAN S-3)."""
    params = P.parameters()
    started = time.perf_counter()
    C.deterministic_decoys()  # the one-time cost: sample 1,024 keys and hash them
    decoy_cache_ms = (time.perf_counter() - started) * 1000
    tracemalloc.start()
    started = time.perf_counter()
    chains = []
    for _ in range(10):
        chains.append(C.Chain(parameters=params, depth=2, verify=lambda *a, **k: True))
    warm_ms = (time.perf_counter() - started) * 1000
    traced = tracemalloc.get_traced_memory()[0]
    tracemalloc.stop()
    first_key = chains[0].pool[0]
    shared = all(chain.pool[0] is first_key for chain in chains)
    result = {
        "decoy_cache_ms_once": round(decoy_cache_ms, 1),
        "warm_chain_ms_per_chain": round(warm_ms / len(chains), 3),
        "traced_bytes_for_10_chains": traced,
        "traced_mib_per_extra_chain": round(traced / len(chains) / 1024**2, 3),
        "decoys_shared_between_chains": shared,
        "decoys": RING,
    }
    print(
        f"  decoy cache {decoy_cache_ms:.1f} ms once; then "
        f"{warm_ms / len(chains):.2f} ms and {traced / len(chains) / 1024**2:.2f} MiB per chain"
    )
    return result


# ----------------------------------------------------------------------- memory
def section_memory() -> dict:
    """Per-entry resident cost of the pool, its index, the outputs and the spent tags."""
    template = C.deterministic_decoys()[0]
    sample = 128

    keys = [P.burned_key(index) for index in range(sample)]
    per_key = deep_size(keys) / sample
    del keys

    # Index memory: build only the index, on top of keys that are already counted.
    keys = [cheap_key(index, template) for index in range(sample)]
    pool = C.KeyPool(keys)
    tracemalloc.start()
    before = tracemalloc.get_traced_memory()[0]
    pool.by_hash
    after = tracemalloc.get_traced_memory()[0]
    tracemalloc.stop()
    index_bytes = after - before

    # Spent-tag set: real tag bytes are k' * 128 * 4 = 512 B at this revision.
    rng = random.Random(3)
    tags = [b"".join(ring.encode(poly, SMILE) for poly in real_tag(rng)) for _ in range(sample)]
    tag_set = set(tags)
    per_tag = deep_size(tag_set) / sample
    lookup = timed(lambda: [tag in tag_set for tag in tags], samples=3)

    # Outputs dict: the note key is a full 2,048-byte key in memory (Python ints, so ~20 KiB).
    outputs = {}
    for index in range(32):
        note = Output(key=P.burned_key(index), value=1_000 + index)
        outputs[C.output_id(note)] = note
    per_output = deep_size(outputs) / len(outputs)

    result = {
        "sample": sample,
        "pool_key_python_bytes": round(per_key, 1),
        "pool_key_encoded_bytes": SMILE.matrix_rows * SMILE.ring_degree * 4,
        "index_bytes_per_key": round(index_bytes / sample, 1),
        "spent_tag_bytes": round(per_tag, 1),
        "spent_tag_lookup_us": round(lookup["p50_ms"] * 1000 / sample, 3),
        "output_note_python_bytes": round(per_output, 1),
        "year_projection": {
            "pool_keys_per_year": 2 * BLOCKS_PER_DAY * DAYS_PER_YEAR,
            "pool_gib_per_year": round(
                2 * BLOCKS_PER_DAY * DAYS_PER_YEAR * per_key / 1024**3, 2
            ),
            "index_gib_per_year": round(
                2 * BLOCKS_PER_DAY * DAYS_PER_YEAR * index_bytes / sample / 1024**3, 3
            ),
            "spent_tags_per_year": BLOCKS_PER_DAY * DAYS_PER_YEAR,
            "spent_tags_gib_per_year": round(
                BLOCKS_PER_DAY * DAYS_PER_YEAR * per_tag / 1024**3, 2
            ),
            "notes_per_year": 2 * BLOCKS_PER_DAY * DAYS_PER_YEAR,
            "notes_gib_per_year": round(
                2 * BLOCKS_PER_DAY * DAYS_PER_YEAR * per_output / 1024**3, 2
            ),
        },
    }
    print(
        f"  pool key {per_key:,.0f} B in memory ({result['pool_key_encoded_bytes']} B encoded)"
        f" | index +{index_bytes / sample:,.0f} B/key"
    )
    print(
        f"  spent tag {per_tag:,.0f} B, lookup {result['spent_tag_lookup_us']} us"
        f" | output note {per_output:,.0f} B"
    )
    print(
        f"  one year of 2-output blocks: pool {result['year_projection']['pool_gib_per_year']} GiB,"
        f" notes {result['year_projection']['notes_gib_per_year']} GiB,"
        f" tags {result['year_projection']['spent_tags_gib_per_year']} GiB"
    )
    return result


# ------------------------------------------------------------------------- main
def main() -> dict:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    section = sys.argv[1] if len(sys.argv) > 1 else "all"
    result = {
        "when": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "ring_size": RING,
        "proof_bytes": PROOF_BYTES,
    }
    # Construction goes first: its "one-time decoy cache" figure is only meaningful before any
    # other section has built the cache.
    if section in ("construct", "all"):
        print("== chain construction with the shared decoy cache ==")
        result["construct"] = section_construct()
    if section in ("resolve", "all"):
        print("== ring resolution cost vs pool size ==")
        result["resolve"] = section_resolve()
    if section in ("growth", "all"):
        print("== chain growth, one 1-in/2-out transaction per block ==")
        result["growth"] = section_growth()
    if section in ("memory", "all"):
        print("== memory cost per entry ==")
        result["memory"] = section_memory()

    out = OUT_DIR / "index_measurements.json"
    out.write_text(json.dumps(result, indent=1, sort_keys=True), encoding="utf-8")
    print(f"wrote {out}")
    return result


if __name__ == "__main__":
    main()
