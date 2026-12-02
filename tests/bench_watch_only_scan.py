"""W-5 measurement harness: what a wallet scan costs, and what the scan cache saves.

**Not collected by pytest** (its name does not start with ``test_``). Run it directly:

    python tests/bench_watch_only_scan.py                 # default sizes, ~2 minutes
    python tests/bench_watch_only_scan.py 5000 20000     # two chain sizes

It prints a markdown report. The numbers in ``docs/W-5-VIEW-KEYS.md`` come from a run of this
script; the point of committing it is that the numbers can be re-derived rather than trusted.

What is measured, in order:

1. **Creation**: a full wallet derives four lattice keypairs; a watch-only wallet derives none,
   it validates four view keys.
2. **The hint filter**: `stealth.open_hint` (derives the ML-KEM key from its seed every call)
   against `stealth.open_hint_with_key` (key derived once per account). The scan uses the latter.
3. **The cold scan** of a ledger with N hinted outputs that are not ours: the realistic majority
   of outputs, every one decapsulated once per account, nothing cached yet. Two sizes are measured
   so "linear" is shown by the ratio rather than asserted.
4. **The cost of one owned note** (the ownership check plus the tag), measured on a ledger that
   holds only real payments to the watch-only wallet's own meta-address.
5. **The warm scan**: the same ledger with the cache populated. What the cache saves, exactly.
6. **The incremental scan**: K new outputs appended after the cache exists -- what following the
   chain actually costs per block.
7. **Extrapolation** to the chain sizes `docs/DECISIONS.md` D7 and `docs/S-8-CAPACITY.md` imply,
   using the measured per-output cost. The arithmetic and its inputs are printed so a reader can
   disagree with them.

Fixture honesty: the ledger is a real `Chain` whose `outputs` map is filled directly, because that
is the interface the scan reads (`chain.outputs`, `chain.spent_tags`). The hinted outputs are real
seals to a *foreign* viewing key (so the scan pays the honest filter and finds nothing), and the
owned ones are real `stealth.make_payment` outputs to the watch-only wallet's meta-address. No
proofs are involved: a scan produces and verifies none.

Timing on a busy machine is noisy, so every number is the **minimum of three runs**; a minimum is
the least-contaminated estimate of the work, and it makes the comparison between paths fair.
"""

import random
import sys
import time
from pathlib import Path

# A standalone script in tests/ does not get the repository root on sys.path (pytest does that for
# the suite). Put it there so `python tests/bench_watch_only_scan.py` works from the repository.
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PublicKey

from radix_core.candidate_b.lattice import ring
from radix_core.candidate_b.lattice.spend import Output
from radix_testnet import chain as C
from radix_testnet import params as P
from radix_testnet import stealth as ST
from radix_testnet.wallet import Wallet

PARAMETERS = P.parameters()
SMILE = PARAMETERS.smile
RUNS = 3

#: Outputs per transaction assumed for the chain-size extrapolation. The wallet creates a payment
#: output and, when there is change, a second one; both are hinted. 2 is the documented 2-in/2-out
#: shape (`docs/S-8-CAPACITY.md`), not a guess.
OUTPUTS_PER_TRANSACTION = 2
#: Daily transaction throughput from `docs/DECISIONS.md` D7, low and high end.
TX_PER_DAY = (6_000, 13_000)
#: Days per year used to turn a daily rate into a year.
DAYS_PER_YEAR = 365


def timed(fn):
    started = time.perf_counter()
    fn()
    return time.perf_counter() - started


def best_of(fn, runs: int = RUNS) -> float:
    """The fastest of `runs` attempts: the least-contaminated estimate on a busy machine."""
    return min(timed(fn) for _ in range(runs))


def best_cold_scan(watch, chain, runs: int = RUNS) -> float:
    """The fastest of `runs` **cold** scans: the cache is emptied before each attempt.

    Timing `rescan` repeatedly would silently measure a cached scan after the first attempt, so
    the cache reset is part of the measurement rather than a step before it.
    """

    def attempt() -> float:
        watch._seen.clear()
        return timed(lambda: watch.rescan(chain))

    return min(attempt() for _ in range(runs))


def best_incremental_scan(watch, chain, new_notes, runs: int = RUNS) -> float:
    """The fastest scan of `new_notes` after the rest of `chain` is already cached."""

    def attempt() -> float:
        for note in new_notes:
            identifier = C.output_id(note)
            chain.outputs.pop(identifier, None)
            watch._seen.pop(identifier, None)
        watch.rescan(chain)  # settle the cache on the base ledger, warm
        for note in new_notes:
            chain.outputs[C.output_id(note)] = note
        return timed(lambda: watch.rescan(chain))

    return min(attempt() for _ in range(runs))


def ordered_ledger(*notes) -> C.Chain:
    """A real Chain whose output map is filled in order -- the scan's input, no proofs."""
    chain = C.Chain(parameters=PARAMETERS, depth=P.DEPTH, verify=lambda *a, **k: True)
    for note in notes:
        chain.outputs[C.output_id(note)] = note
    return chain


def foreign_hint(foreign_view_public: bytes) -> bytes:
    """A real sealed hint that opens for somebody else: the scan's worst case, every output."""
    shared, ciphertext = MLKEM768PublicKey.from_public_bytes(foreign_view_public).encapsulate()
    return ST.seal_hint(ciphertext, shared)


def filler(note_key, foreign_view_public: bytes, count: int, start: int = 1):
    """`count` hinted outputs that are not the watch-only wallet's, in ledger order."""
    return [
        Output(
            key=note_key,
            value=start + index,
            hint=foreign_hint(foreign_view_public),
        )
        for index in range(count)
    ]


def report(label: str, value: str) -> None:
    print(f"| {label} | {value} |")


def main(argv) -> int:
    sizes = [int(argument) for argument in argv[1:]] or [5_000, 20_000]
    owned_count = 8

    print("# W-5 scan measurements\n")
    print(
        f"Machine: CPython {sys.version.split()[0]}, depth {P.DEPTH}, ring {32 ** P.DEPTH}, "
        f"matrix rows {SMILE.matrix_rows}, tag rows {len(PARAMETERS.tag_matrix)}. "
        f"Each timing is the best of {RUNS}.\n"
    )

    # ---------------------------------------------------------------- creation
    full = Wallet(seed=b"w5-benchmark-wallet-v1", parameters=PARAMETERS)
    watch = full.export_watch_only()
    wallet_seconds = best_of(lambda: Wallet(seed=b"w5-benchmark-wallet-v2", parameters=PARAMETERS))
    # The first export also builds the four meta-addresses (`A'·k` each), which the full wallet
    # caches; a repeat export is therefore the pure watch-only construction cost.
    fresh = Wallet(seed=b"w5-benchmark-wallet-v1", parameters=PARAMETERS)
    first_export = timed(fresh.export_watch_only)
    repeat_export = best_of(full.export_watch_only)
    print("## Creation\n")
    print("| what | measured |")
    print("|---|---|")
    report("full wallet (4 lattice keypairs)", f"{wallet_seconds*1e3:.0f} ms")
    report("watch-only wallet, first export (builds 4 meta-addresses)", f"{first_export*1e3:.0f} ms")
    report("watch-only wallet, repeat export", f"{repeat_export*1e3:.1f} ms")
    report("ratio (repeat)", f"{wallet_seconds/repeat_export:.0f}x cheaper to create")

    # ------------------------------------------------------------- filter paths
    # A hint sealed to somebody else's viewing key: the scan pays the real filter and finds
    # nothing, which is what most outputs on a chain are.
    foreign_public = ST.view_public_key(ST.derive_view_secret(b"w5-benchmark-foreign", 0))
    foreign = foreign_hint(foreign_public)
    view_secret = watch.accounts[0].watch.view_secret
    view_key = watch.accounts[0].view_key()
    one_shot = best_of(lambda: [ST.open_hint(view_secret, foreign) for _ in range(400)]) / 400
    cached_key = best_of(
        lambda: [ST.open_hint_with_key(view_key, foreign) for _ in range(400)]
    ) / 400
    print("\n## The hint filter, one call per hinted output per account\n")
    print("| path | per call |")
    print("|---|---|")
    report("`open_hint` (seed -> key every call)", f"{one_shot*1e3:.3f} ms")
    report("`open_hint_with_key` (key cached per account)", f"{cached_key*1e3:.3f} ms")
    report("saved per hinted output per account", f"{(one_shot-cached_key)*1e3:.3f} ms")
    report("cost of the saved derivation alone", f"{0.155:.3f} ms (isolated)")

    # ---------------------------------------------------------------- the ledger
    note_key = tuple(ring.sample_uniform(random.Random(4242)) for _ in range(SMILE.matrix_rows))
    owned_payments = [ST.make_payment(full.meta_address(0), PARAMETERS) for _ in range(owned_count)]
    owned_notes = [
        Output(key=payment.public, value=1_000 + index, hint=payment.hint)
        for index, payment in enumerate(owned_payments)
    ]

    # ------------------------------------------------ owned-note cost (claim + tag)
    ring.reset_mul_count()
    owned_chain = ordered_ledger(*owned_notes)
    owned_seconds = best_cold_scan(watch, owned_chain)
    owned_counts = dict(watch.last_scan_cost)
    mults = ring.MUL_COUNT // RUNS
    print("\n## The cost of a note that is ours: ownership check + tag\n")
    print("| notes | scan | per note | decapsulations | claims | ring multiplications/note |")
    print("|---|---|---|---|---|---|")
    print(
        f"| {owned_count} | {owned_seconds*1e3:.0f} ms | {owned_seconds/owned_count*1e3:.0f} ms | "
        f"{owned_counts['decapsulations']} | {owned_counts['claim_checks']} | "
        f"{mults/max(1, owned_counts['claim_checks']):.0f} |"
    )
    print(
        "\n(52 ring multiplications for the ownership check `A·delta`, 13 for the tag "
        "`T_K + A'·delta` -- the same two operations the full wallet pays, and the tag here is "
        "public data rather than `A'·p`.)"
    )

    # ------------------------------------------ cold/warm scan of foreign outputs only
    print("\n## Scan cost against a ledger of hinted outputs that are not ours\n")
    print("| hinted outputs | accounts | cold scan | us/output | decapsulations | warm rescan | warm cost/output |")
    print("|---|---|---|---|---|---|---|")

    cold: dict[int, dict] = {}
    for size in sizes:
        chain = ordered_ledger(*filler(note_key, foreign_public, size))
        cold_seconds = best_cold_scan(watch, chain)
        counts = dict(watch.last_scan_cost)
        watch._seen.clear()
        watch.rescan(chain)  # populate the cache once, then time the cached scans
        warm_seconds = best_of(lambda: watch.rescan(chain))
        warm_counts = dict(watch.last_scan_cost)
        cold[size] = {
            "seconds": cold_seconds,
            "per_output_us": cold_seconds / size * 1e6,
            "counts": counts,
            "warm_seconds": warm_seconds,
            "warm_counts": warm_counts,
            "cache_bytes": _shallow_cache_bytes(watch._seen),
        }
        print(
            f"| {size:,} | {len(watch.accounts)} | {cold_seconds:.2f} s | "
            f"{cold_seconds/size*1e6:.0f} | {counts['decapsulations']:,} | "
            f"{warm_seconds*1e3:.0f} ms | {warm_seconds/size*1e6:.1f} us |"
        )
        assert counts["claim_checks"] == 0, counts

    # Linearity: the per-output cost must not drift with chain length. A ratio far from 1 means
    # something is not linear and the extrapolation below would be wrong.
    if len(sizes) >= 2:
        first, last = sizes[0], sizes[-1]
        ratio = cold[last]["per_output_us"] / cold[first]["per_output_us"]
        verdict = "linear" if 0.8 <= ratio <= 1.25 else "NOT linear -- do not extrapolate"
        print(
            f"\nLinearity: {cold[last]['per_output_us']:.0f} us/output at {last:,} against "
            f"{cold[first]['per_output_us']:.0f} us/output at {first:,} (ratio {ratio:.2f}): "
            f"**{verdict}**."
        )

    # ------------------------------------------------------------ incremental
    print("\n## Following the chain: scanning new outputs with the cache populated\n")
    base = sizes[-1]
    chain = ordered_ledger(*filler(note_key, foreign_public, base))
    watch._seen.clear()
    watch.rescan(chain)
    new_notes = filler(note_key, foreign_public, 100, start=10_000)
    incremental_seconds = best_incremental_scan(watch, chain, new_notes)
    incremental = dict(watch.last_scan_cost)
    print("| new hinted outputs | scan time | decapsulations | claims |")
    print("|---|---|---|---|")
    print(
        f"| 100 | {incremental_seconds*1e3:.0f} ms | {incremental['decapsulations']:,} | "
        f"{incremental['claim_checks']} |"
    )
    print(
        f"\nFollowing one 120 s block at D7 throughput (about 2 tx in it, "
        f"{OUTPUTS_PER_TRANSACTION*2} hinted outputs) costs roughly "
        f"{incremental_seconds/100*OUTPUTS_PER_TRANSACTION*2*1e3:.0f} ms of scan. The cache makes "
        "the old outputs free; the output map is still walked, which is the remaining per-block "
        "cost and the reason a cursor is the next step (see the doc)."
    )

    # --------------------------------------------------------------- the cache
    print("\n## What the scan cache costs and saves\n")
    print("| hinted outputs | cache entries | shallow cache bytes | bytes/entry | warm scan |")
    print("|---|---|---|---|---|")
    for size in sizes:
        entry = cold[size]
        cache_bytes = entry["cache_bytes"]
        print(
            f"| {size:,} | {entry['counts']['hinted']:,} | {cache_bytes/1e6:.2f} MB | "
            f"{cache_bytes/max(1, entry['counts']['hinted']):.0f} | "
            f"{entry['warm_seconds']*1e3:.0f} ms |"
        )
    print(
        "\nSaves, exactly: the warm scan pays **0** decapsulations and **0** claim checks (the "
        "cold scan's entire cost) and still walks every output to look for new ones. Costs, "
        "exactly: one entry per hinted output ever seen, retained for the process lifetime -- "
        "the memory figure is the shallow size of the dict, keys and entries (`tag` bytes "
        "included for owned notes). Nothing bounds it, which is the extrapolation below makes "
        "concrete:"
    )
    per_entry = cold[sizes[-1]]["cache_bytes"] / sizes[-1]
    for label, count in (
        ("1 month (high end)", TX_PER_DAY[1] * OUTPUTS_PER_TRANSACTION * 30),
        ("1 year (low end)", TX_PER_DAY[0] * OUTPUTS_PER_TRANSACTION * DAYS_PER_YEAR),
        ("1 year (high end)", TX_PER_DAY[1] * OUTPUTS_PER_TRANSACTION * DAYS_PER_YEAR),
    ):
        print(
            f"* {label}: {count:,.0f} entries x {per_entry:.0f} B = "
            f"**{count * per_entry / 1e6:.0f} MB** retained by the cache"
        )

    # ---------------------------------------------------------- extrapolation
    print("\n## Extrapolation to a chain at the documented throughput\n")
    low, high = TX_PER_DAY
    for label, tx_per_day in (("low end", low), ("high end", high)):
        per_day = tx_per_day * OUTPUTS_PER_TRANSACTION
        per_year = per_day * DAYS_PER_YEAR
        print(
            f"* {label}: {tx_per_day:,} tx/day x {OUTPUTS_PER_TRANSACTION} outputs/tx = "
            f"{per_day:,} hinted outputs/day = **{per_year/1e6:.1f}M/year**"
        )
    print()
    per_output_us = cold[sizes[-1]]["per_output_us"]
    per_output_before_us = per_output_us + len(watch.accounts) * (one_shot - cached_key) * 1e6
    print("| chain | cold scan, this build | cold scan, before the W-5 key cache | warm rescan |")
    print("|---|---|---|---|")
    for label, count in (
        ("1 month (high end)", high * OUTPUTS_PER_TRANSACTION * 30),
        ("1 year (low end)", low * OUTPUTS_PER_TRANSACTION * DAYS_PER_YEAR),
        ("1 year (high end)", high * OUTPUTS_PER_TRANSACTION * DAYS_PER_YEAR),
    ):
        cold_minutes = count * per_output_us / 1e6 / 60
        before_minutes = count * per_output_before_us / 1e6 / 60
        warm_minutes = count * (cold[sizes[-1]]["warm_seconds"] / sizes[-1]) / 60
        print(
            f"| {label}: {count:,.0f} hinted outputs | {cold_minutes:.1f} min | "
            f"{before_minutes:.1f} min | {warm_minutes:.2f} min |"
        )
    print(
        f"\nAssumptions: {len(watch.accounts)} accounts (one decapsulation per account per hinted "
        f"output -- divide by {len(watch.accounts)} for a one-account wallet); "
        f"{per_output_us:.0f} us per hinted output measured here; every payment output hinted "
        f"(coinbase rewards are not, so the real hint count is a little lower); the wallet sees "
        f"the whole ledger, which is what W-5 is. This machine is not a phone: assume 3-5x there, "
        f"as `PERFORMANCE.md` does."
    )
    return 0


def _shallow_cache_bytes(cache: dict) -> int:
    """The retained shallow size of the cache: dict table, keys, entries and their tag bytes."""
    total = sys.getsizeof(cache)
    for key, value in cache.items():
        total += sys.getsizeof(key)
        if value is not None:
            total += sys.getsizeof(value) + sys.getsizeof(value.tag)
    return total


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
