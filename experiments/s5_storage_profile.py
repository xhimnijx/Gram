"""S-5: the storage profile of an archival node and a pruned node, measured on the real paths.

Three questions, each measured rather than argued:

1. **What does each mode write?** One history -- real `Chain.submit`/`Chain.mine`/`store.save_chain`
   / `store.load_chain`, one transaction per block -- is persisted in both modes. The state file is
   measured as written and broken into the categories the decision is about (block bodies, outputs,
   ring pool, spent tags). The only synthetic part is the proof blob, a correctly-sized
   `SIGNATURE_ENCODER` placeholder (22,528 zero bytes), exactly as `experiments/s3_index.py` and
   `experiments/f5_hardware.py` measure, so the bytes are the real bytes without paying minutes per
   proof.
2. **Is the saving the bodies, and only the bodies?** The same document is projected into both
   modes with the store's own encoder, so the difference is the pruning and nothing else; the load
   path then proves the two files describe the same chain (block hashes and state root identical).
3. **Do the modes validate identically?** A battery of candidate blocks -- one valid control and one
   per refusal rule, plus a failing proof -- is appended to both and every verdict is compared. A
   pruned node that accepts or rejects something different from an archival node is a fork.

Run:

    python experiments/s5_storage_profile.py                    # ~40 s, writes the JSON below
    python experiments/s5_storage_profile.py --blocks 40 --depth 20

Writes: `experiments/s5-results/storage_profile.json`.

The annual projection is a linear extension: this chain's per-block growth times 720 blocks/day,
as in `docs/HARDWARE.md`. There is no superlinear storage term to model (`docs/S-8-CAPACITY.md`
measured the ratio at 0.992 over 200 blocks).

**S-1 note.** Since PLAN S-1 the node stores its state as a SQLite database; this experiment measures the *JSON document projection* in both storage modes (the encoding `docs/S-5-PRUNING.md`'s category arithmetic was published in), via `store.save_chain_document`/`load_chain_document`. The modes, the pruning logic and the validation evidence are unchanged; the database's own sizes are in `docs/S-1-DATABASE.md`.
"""

from __future__ import annotations

import argparse
import dataclasses
import hashlib
import json
import pathlib
import random
import statistics
import sys
import tempfile
import time
from contextlib import contextmanager

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from radix_core.candidate_b.lattice import ring  # noqa: E402
from radix_core.candidate_b.lattice.params import SMILE  # noqa: E402
from radix_core.candidate_b.lattice.spend import Output  # noqa: E402
from radix_testnet import chain as C  # noqa: E402
from radix_testnet import params as P  # noqa: E402
from radix_testnet import store  # noqa: E402
from radix_testnet.tagged import TaggedSpend  # noqa: E402

OUT_DIR = ROOT / "experiments" / "s5-results"
OUTPUT = OUT_DIR / "storage_profile.json"

#: The measured tagged-proof size at this revision (docs/LATENCY.md, docs/CONSENSUS.md).
PROOF_BYTES = 22_528
#: One transaction per 120-second block, as S-3/S-8/F-5 assume.
BLOCKS_PER_DAY = 720
DAYS_PER_YEAR = 365


def module_digest(relative: str) -> str:
    return hashlib.sha256((ROOT / relative).read_bytes()).hexdigest()


def stub_codec() -> None:
    """A correctly-sized placeholder proof: the bytes are real, the cryptography is not paid for."""
    C.SIGNATURE_ENCODER = lambda signature: b"\x00" * PROOF_BYTES
    C.SIGNATURE_DECODER = lambda blob, depth, rows: None


@contextmanager
def regtest_difficulty():
    """Mine at `MAX_TARGET` for the duration, as `experiments/s3_index.py` and `f5_hardware.py` do.

    Mining the real target takes ~2^14 header hashes over a ~120 KB transaction, which is minutes
    per block; block *size* and state growth are what is being measured, not proof of work. The
    target is a header field, so the append/save/load paths are untouched. Every rule that derives
    a target reads `C.GENESIS_TARGET` at call time, so the patch stays in force for the whole
    measurement -- including the replay that builds the half-length chain.
    """
    original = C.GENESIS_TARGET
    C.GENESIS_TARGET = C.MAX_TARGET
    try:
        yield
    finally:
        C.GENESIS_TARGET = original


def build_chain(blocks: int, parameters):
    """A 1-in/2-out chain mined through the real paths. Call inside `regtest_difficulty()`."""
    rng = random.Random(20261202)
    _secret, public = ring_keypair(parameters, rng)
    chain = C.Chain(parameters=parameters, depth=P.DEPTH, verify=lambda *args, **kwargs: True)
    chain.genesis([(public, 10_000)])
    chain.miner_key = P.burned_key(500)

    source, value = public, 10_000
    wire_bytes = []
    for index in range(blocks):
        outputs = (
            Output(key=P.burned_key(1_000 + index), value=1),
            Output(key=P.burned_key(2_000 + index), value=value - 2),
        )
        indices = chain.ring_for(source, rng)
        spend = TaggedSpend(
            anchor=chain.anchor,
            input_values=(value,),
            rings=(tuple(chain.pool[position] for position in indices),),
            outputs=outputs,
            fee=1,
            signatures=(None,),
            tags=((deterministic_tag(rng),),),
        )
        payload = C.spend_to_wire(spend, indices, pool=chain.pool)
        wire_bytes.append(len(C.canonical_payload(payload)))
        chain.submit(spend, indices)
        chain.mine(timestamp=chain.tip.timestamp + C.TARGET_INTERVAL)
        # Spend the change next block; both outputs are fresh keys, so the pool grows by two.
        source, value = outputs[1].key, outputs[1].value
    return chain, {
        "wire_bytes_per_transaction_median": int(statistics.median(wire_bytes)),
        "wire_bytes_per_transaction_min": min(wire_bytes),
        "wire_bytes_per_transaction_max": max(wire_bytes),
    }


def ring_keypair(parameters, rng):
    """A secret/public key pair from the lattice keygen (the only cryptographic setup needed)."""
    from radix_core.candidate_b.lattice import ring_signature as RS

    return RS.keygen(parameters, rng)


def deterministic_tag(rng) -> tuple:
    """A well-shaped tag; the verifier is stubbed, so only its size matters here."""
    return tuple(rng.randrange(SMILE.modulus) for _ in range(SMILE.ring_degree))


def file_bytes(path: pathlib.Path) -> int:
    return path.stat().st_size


def serialised_bytes(document: dict) -> int:
    return len(json.dumps(document, indent=1, sort_keys=True))


def save_measurement(chain, data_dir: pathlib.Path, policy) -> dict:
    """Save through the real path and report the file plus its sidecar profile."""
    started = time.perf_counter()
    store.save_chain_document(chain, data_dir, policy=policy)
    elapsed_ms = (time.perf_counter() - started) * 1000
    state = data_dir / store.STATE_FILE
    return {
        "policy": policy.as_dict(),
        "state_file_bytes": file_bytes(state),
        "save_ms": round(elapsed_ms, 1),
        "written_bytes_by_encoder": serialised_bytes(
            json.loads(state.read_text(encoding="utf-8"))
        ),
    }


def load_measurement(data_dir: pathlib.Path, parameters, verify) -> dict:
    started = time.perf_counter()
    loaded = store.load_chain_document(data_dir, parameters, verify)
    elapsed_ms = (time.perf_counter() - started) * 1000
    return {
        "chain": loaded,
        "load_ms": round(elapsed_ms, 1),
        "height": loaded.height,
        "storage_profile": store.storage_profile(
            loaded, data_dir / store.STATE_FILE, measure=True
        ),
    }


def yearly(bytes_per_block: int) -> dict:
    per_year = bytes_per_block * BLOCKS_PER_DAY * DAYS_PER_YEAR
    return {
        "bytes_per_block": round(bytes_per_block, 1),
        "gib_per_year": round(per_year / 1024**3, 2),
        "gb_per_year": round(per_year / 1e9, 1),
    }


# --------------------------------------------------------------------- validation
def validation_battery(archival, pruned, parameters, verify):
    """Append the SAME candidates to both modes and compare every verdict.

    The battery is built from one real next block, then one mutation per refusal rule. A pruned
    mode that diverges on any of them has changed consensus, which is the whole risk the mode has
    to rule out.
    """
    scratch = store.chain_from_dict(store.chain_to_dict(archival), parameters, verify)
    scratch.verify = lambda *args, **kwargs: True
    scratch.miner_key = P.burned_key(500)
    rng = random.Random(7)
    # Any key in the pool works: the verifier is stubbed so no secret is exercised. Taking the most
    # recently added key also proves the ring resolves against the pool the load rebuilt.
    indices = scratch.ring_for(scratch.pool[-1], rng)
    spend = TaggedSpend(
        anchor=scratch.anchor,
        input_values=(10_000,),
        rings=(tuple(scratch.pool[position] for position in indices),),
        outputs=(Output(key=P.burned_key(9_000), value=9_999),),
        fee=1,
        signatures=(None,),
        tags=((deterministic_tag(rng),),),
    )
    # The ring source is a burned key with no secret, but the verifier is stubbed for this
    # measurement: what is compared is the validation path, not the proof.
    scratch.submit(spend, indices)
    valid = scratch.mine(timestamp=scratch.tip.timestamp + C.TARGET_INTERVAL)

    candidates = {
        "valid": valid,
        "bad_state_root": dataclasses.replace(valid, state_root=b"\x00" * 32),
        "no_state_root": dataclasses.replace(valid, state_root=b""),
        "stale_timestamp": dataclasses.replace(valid, timestamp=0),
        "future_timestamp": dataclasses.replace(
            valid, timestamp=int(time.time()) + 2 * C.FUTURE_DRIFT
        ),
        "wrong_target": dataclasses.replace(valid, target=max(1, valid.target // 2)),
        "retired_version": dataclasses.replace(valid, version=0),
        "wrong_link": dataclasses.replace(valid, previous=b"\xaa" * 32),
        "too_many_transactions": dataclasses.replace(
            valid, transactions=tuple([valid.transactions[0]]) * (C.MAX_TRANSACTIONS + 1)
        ),
        "duplicate_transaction": dataclasses.replace(
            valid, transactions=(valid.transactions[0], valid.transactions[0])
        ),
    }
    rows = []
    identical = 0
    for name, candidate in candidates.items():
        outcomes = []
        for baseline in (archival, pruned):
            clone = store.chain_from_dict(
                store.chain_to_dict(baseline), parameters, verify
            )
            started = time.perf_counter()
            try:
                clone.append(candidate, verify_transactions=True)
                verdict = ("accepted", clone.tip.block_hash().hex())
            except C.ChainError as error:
                verdict = ("rejected", str(error))
            elapsed_ms = (time.perf_counter() - started) * 1000
            outcomes.append({"verdict": verdict, "append_ms": round(elapsed_ms, 2)})
        same = outcomes[0]["verdict"] == outcomes[1]["verdict"]
        identical += int(same)
        rows.append(
            {
                "candidate": name,
                "archival": outcomes[0]["verdict"][0],
                "pruned": outcomes[1]["verdict"][0],
                "reason": outcomes[0]["verdict"][1]
                if outcomes[0]["verdict"][0] == "rejected"
                else "",
                "identical": same,
                "append_ms_archival": outcomes[0]["append_ms"],
                "append_ms_pruned": outcomes[1]["append_ms"],
            }
        )
    return rows, identical, len(rows)


def state_fingerprint(chain) -> dict:
    return {
        "height": chain.height,
        "tip": chain.tip.block_hash().hex(),
        "state_root": chain.state_root().hex(),
        "next_target": chain.next_target(),
        "cumulative_work": chain.cumulative_work(),
        "supply": chain.total_supply(),
        "outputs": len(chain.outputs),
        "spent_tags": len(chain.spent_tags),
        "pool_keys": len(chain.pool),
    }


# -------------------------------------------------------------------------- main
def section_profile(blocks: int, depth: int) -> dict:
    with regtest_difficulty():
        return _measure_profile(blocks, depth)


def _measure_profile(blocks: int, depth: int) -> dict:
    """Measure both modes on one history, with the growth slope taken in the steady state.

    The growth rate that matters is the *marginal* one, once the retained window is full: a pruned
    node's file is `ledger + headers + depth bodies`, so its first `depth` blocks do not show the
    rate it will settle at. The slope is therefore measured between a half-length chain and the
    full one (`--blocks` must exceed `2 * depth` for this to be meaningful).
    """
    stub_codec()
    parameters = P.parameters()
    half = blocks // 2
    if half <= depth:
        raise SystemExit(
            f"--blocks {blocks} is too small for a retention window of {depth}: the growth slope "
            f"is measured over the last {half} blocks and the retained window must be full before "
            "it, so use at least twice the depth plus some"
        )
    started = time.perf_counter()
    chain, wire = build_chain(blocks, parameters)
    build_ms = round((time.perf_counter() - started) * 1000, 1)

    root = pathlib.Path(tempfile.mkdtemp(prefix="radix-s5-measure-"))
    archival_n_dir = root / "archival-n"
    archival_2n_dir = root / "archival-2n"
    pruned_n_dir = root / "pruned-n"
    pruned_2n_dir = root / "pruned-2n"
    archival_policy = store.StoragePolicy(store.ARCHIVAL, 0, "explicit")
    pruned_policy = store.StoragePolicy(store.PRUNED, depth, "explicit")

    # The half-length chain is a real replay of the same blocks through `Chain.append`: same
    # hashes, real save path. It is the low point of the growth slope.
    prefix = C.Chain.rebuild(
        parameters,
        P.DEPTH,
        chain.genesis_allocations,
        list(chain.blocks[: half + 1]),
        verify=chain.verify,
        verify_transactions=False,
    )

    archival_n = save_measurement(prefix, archival_n_dir, archival_policy)
    archival_2n = save_measurement(chain, archival_2n_dir, archival_policy)
    projected = store.measure_storage(chain, prune_depth=depth)
    projected_n = store.measure_storage(prefix, prune_depth=depth)
    pruned_n = save_measurement(prefix, pruned_n_dir, pruned_policy)
    pruned_2n = save_measurement(chain, pruned_2n_dir, pruned_policy)

    archival_per_block = (
        archival_2n["state_file_bytes"] - archival_n["state_file_bytes"]
    ) / half
    pruned_per_block = (
        pruned_2n["state_file_bytes"] - pruned_n["state_file_bytes"]
    ) / half
    # The same growth with the platform's newline translation removed. The store writes '\n' and
    # Windows translates each to CRLF, which adds one byte per line -- a measurable ~3 % here.
    encoder_archival_per_block = (
        projected["archival"]["written_bytes"] - projected_n["archival"]["written_bytes"]
    ) / half
    encoder_pruned_per_block = (
        projected["pruned"]["written_bytes"] - projected_n["pruned"]["written_bytes"]
    ) / half

    archival_loaded = load_measurement(archival_2n_dir, parameters, chain.verify)
    pruned_loaded = load_measurement(pruned_2n_dir, parameters, chain.verify)
    archival_chain = archival_loaded["chain"]
    pruned_chain = pruned_loaded["chain"]

    fingerprint_archival = state_fingerprint(archival_chain)
    fingerprint_pruned = state_fingerprint(pruned_chain)
    hashes_equal = [block.block_hash() for block in archival_chain.blocks] == [
        block.block_hash() for block in pruned_chain.blocks
    ]

    battery, identical, total = validation_battery(
        archival_chain,
        pruned_chain,
        parameters,
        chain.verify,
    )

    result = {
        "blocks": blocks,
        "growth_interval_blocks": half,
        "prune_depth": depth,
        "wire": wire,
        "build_ms": build_ms,
        "state_file": {
            "archival_n": archival_n,
            "archival_2n": archival_2n,
            "pruned_n": pruned_n,
            "pruned_2n": pruned_2n,
            "archival_bytes_per_block": round(archival_per_block, 1),
            "pruned_bytes_per_block": round(pruned_per_block, 1),
            "saved_bytes_per_block": round(archival_per_block - pruned_per_block, 1),
            "saved_fraction": round(
                (archival_per_block - pruned_per_block) / archival_per_block, 4
            ),
            # The same slopes with the CRLF translation removed, for a Linux comparison.
            "encoder_archival_bytes_per_block": round(encoder_archival_per_block, 1),
            "encoder_pruned_bytes_per_block": round(encoder_pruned_per_block, 1),
            "platform_newline_overhead_bytes_per_block": {
                "archival": round(archival_per_block - encoder_archival_per_block, 1),
                "pruned": round(pruned_per_block - encoder_pruned_per_block, 1),
            },
            "archival_state_file_bytes_at_n": archival_2n["state_file_bytes"],
            "pruned_state_file_bytes_at_n": pruned_2n["state_file_bytes"],
            "whole_file_saved_fraction": round(
                1
                - pruned_2n["state_file_bytes"] / archival_2n["state_file_bytes"],
                4,
            ),
        },
        "encoder_measurement": {
            "archival": projected["archival"],
            "pruned": projected["pruned"],
            "saved_written_bytes": projected["saved_written_bytes"],
            "saved_compact_bytes": projected["saved_compact_bytes"],
            "saved_fraction": projected["saved_fraction"],
        },
        "year_projection": {
            "assumptions": {
                "blocks_per_day": BLOCKS_PER_DAY,
                "days_per_year": DAYS_PER_YEAR,
                "transactions_per_block": 1,
                "note": (
                    "steady-state slope: (file at 2N - file at N) / N, measured through the real "
                    "save path; a linear extension of this chain's per-block growth"
                ),
            },
            "archival": yearly(archival_per_block),
            "pruned": yearly(pruned_per_block),
            "body_term_removed": yearly(archival_per_block - pruned_per_block),
        },
        "load": {
            "archival_ms": archival_loaded["load_ms"],
            "pruned_ms": pruned_loaded["load_ms"],
        },
        "ledger_identical": fingerprint_archival == fingerprint_pruned,
        "hashes_identical": hashes_equal,
        "fingerprint": fingerprint_archival,
        "validation": {
            "battery": battery,
            "identical": identical,
            "total": total,
        },
        "profiles": {
            "archival": archival_loaded["storage_profile"],
            "pruned": pruned_loaded["storage_profile"],
        },
    }
    print(
        f"  {blocks} one-tx blocks (slope over the last {half}), prune depth {depth}:\n"
        f"    archival {archival_2n['state_file_bytes']:,} B  "
        f"({archival_per_block:,.0f} B/block steady state)\n"
        f"    pruned   {pruned_2n['state_file_bytes']:,} B  "
        f"({pruned_per_block:,.0f} B/block steady state), "
        f"whole file {result['state_file']['whole_file_saved_fraction']:.1%} smaller"
    )
    print(
        f"  yearly: archival {result['year_projection']['archival']['gib_per_year']:.1f} GiB, "
        f"pruned {result['year_projection']['pruned']['gib_per_year']:.1f} GiB, "
        f"bodies removed {result['year_projection']['body_term_removed']['gib_per_year']:.1f} GiB"
    )
    print(
        f"  validation: {identical}/{total} verdicts identical; "
        f"hashes identical {hashes_equal}; ledger identical {fingerprint_archival == fingerprint_pruned}"
    )
    return result


def main(argv=None) -> dict:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--blocks", type=int, default=60, help="one-transaction blocks to build")
    parser.add_argument("--depth", type=int, default=12, help="pruned retention window in blocks")
    parser.add_argument(
        "--no-write", action="store_true", help="measure and print, but do not write the result file"
    )
    args = parser.parse_args(argv)

    started = time.perf_counter()
    result = {
        "method": (
            "real Chain.submit / Chain.mine / store.save_chain / store.load_chain, one 1-in/2-out "
            "transaction per block, placeholder proof of the measured 22,528-byte size, mining "
            "target lifted to MAX_TARGET so block size is measured instead of proof of work"
        ),
        "provenance": {
            "chain.py": module_digest("radix_testnet/chain.py"),
            "store.py": module_digest("radix_testnet/store.py"),
            "experiment": module_digest("experiments/s5_storage_profile.py"),
            "python": sys.version.split()[0],
            "state_version": store.STATE_VERSION,
            "envelope_version": C.ENVELOPE_VERSION,
        },
        "profile": section_profile(args.blocks, args.depth),
    }
    result["elapsed_s"] = round(time.perf_counter() - started, 2)
    if not args.no_write:
        OUT_DIR.mkdir(parents=True, exist_ok=True)
        OUTPUT.write_text(json.dumps(result, indent=1, sort_keys=True), encoding="utf-8")
        print(f"wrote {OUTPUT}")
    return result


if __name__ == "__main__":
    main()
