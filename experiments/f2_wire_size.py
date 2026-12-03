"""F-2: measure the transaction envelope in both encodings, and the reference truncation bound.

PLAN F-2 asks whether the proof size and verification cost fit the budget stated in
`docs/DECISIONS.md` §D7. This script measures the *size* half on a **real** spend -- real wallet,
real proofs, real outputs -- and does not extrapolate:

* the version 4 envelope (hex and decimal JSON), reconstructed from the spend by `legacy_v4_wire`,
  which is a frozen copy of the pre-F-2 encoder so the comparison stays reproducible at any HEAD;
* the version 5 envelope the chain writes (`chain.spend_to_wire`) as canonical JSON;
* the same envelope as a **compact binary encoding** (`encode_binary`), which is the "≤ 60 KB
  binary" column D7 anticipated. This is measured by an actual encoder, not estimated: every field
  is written as its raw bytes with a fixed layout, and the size is the byte count.

It also prints the collision arithmetic behind the 12-byte ring reference: the birthday bound over
a pool of `N` keys for candidate widths, and the work a directed second-preimage search costs. The
figures are used verbatim in `docs/WIRE-V5.md` and the D7 amendment.

Run:
    python experiments/f2_wire_size.py                 # measure (real Rust prover if built)
    python experiments/f2_wire_size.py --prover python # same with the reference prover (slower)
    python experiments/f2_wire_size.py --json out.json # also write the measured numbers
"""

from __future__ import annotations

import argparse
import json
import math
import random
import statistics
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from radix_testnet import chain as C  # noqa: E402
from radix_testnet import params as P  # noqa: E402
from radix_testnet import prover, rust_backend  # noqa: E402
from radix_testnet.tagged import TaggedSpend  # noqa: E402
from radix_testnet.wallet import Wallet, address_of  # noqa: E402

#: Fixed seeds, so a re-run produces the same spend and therefore the same byte count.
ALICE_SEED = b"radix-f2-wire-alice-v1"
BOB_SEED = b"radix-f2-wire-bob-v1"
SPEND_SEED = 3
ALICE_NOTES = (3_000, 4_000)

#: The two statements F-2 reports: the wallet default (stealth outputs, so a hint is present) and
#: a plain-address payment (no hint). Both are real spends; the plain one is what the pre-S-4
#: PROOF-BUDGET figure measured.
CASES = (
    ("2-in/2-out, stealth outputs", 6_000, True),
    ("2-in/2-out, plain outputs", 6_000, False),
    ("1-in/2-out, stealth outputs", 2_000, True),
)


# ------------------------------------------------------------------ spends


def build_spends(backend: str):
    """Real spends from a real chain, built by the real wallet and prover."""
    if backend == "rust":
        if not rust_backend.available():
            reason = rust_backend.stale()
            raise SystemExit(f"the Rust prover is not built: {reason}")
        prover.set_backend("rust")
    else:
        prover.set_backend("python")

    alice = Wallet(seed=ALICE_SEED, parameters=P.parameters())
    bob = Wallet(seed=BOB_SEED, parameters=P.parameters())
    chain = C.Chain(parameters=P.parameters(), depth=P.DEPTH)
    chain.genesis([(alice.accounts[index].public, value) for index, value in enumerate(ALICE_NOTES)])
    alice.scan(chain)

    spends = {}
    for name, amount, stealth in CASES:
        payee = bob.receiving_address(0) if stealth else address_of(bob.accounts[0].public)
        spend, indices = alice.build_spend(chain, payee, amount, 10, random.Random(SPEND_SEED))
        spends[name] = (spend, indices)
    return chain, spends


# ------------------------------------------------------- version 4 (frozen)


def legacy_v4_wire(spend: TaggedSpend) -> dict:
    """The version 4 envelope, byte for byte as the pre-F-2 encoder produced it.

    Frozen here rather than imported: `chain.spend_to_wire` is version 5 now, and the point of
    F-2 is a before/after on the same spend. This follows `git`'s version of the function exactly:
    anchor hex, full 32-byte key hashes as lowercase hex, output keys as `k x d` integer lists,
    the C-8 hint as hex, proof bytes as hex, tags as polynomial lists, and the redundant params.
    """
    return {
        "v": 4,
        "anchor": spend.anchor.hex(),
        "input_values": list(spend.input_values),
        "ring_key_hashes": [
            [C.ring_key_hash(key).hex() for key in ring_keys] for ring_keys in spend.rings
        ],
        "outputs": [
            {
                "key": [list(poly) for poly in note.key],
                "value": note.value,
                **({"hint": note.hint.hex()} if note.hint else {}),
            }
            for note in spend.outputs
        ],
        "fee": spend.fee,
        "signatures": [C._encode_signature(signature).hex() for signature in spend.signatures],
        "tags": [[list(poly) for poly in tag] for tag in spend.tags],
        "params": {"ring_degree": C.SMILE.ring_degree},
    }


# ------------------------------------------------- binary encoding (measured)


def _u8(value: int) -> bytes:
    return int(value).to_bytes(1, "little")


def _u16(value: int) -> bytes:
    return int(value).to_bytes(2, "little")


def _u64(value: int) -> bytes:
    return int(value).to_bytes(8, "little")


def _reference(key, width: int) -> bytes:
    """A ring reference at an arbitrary width, for the candidate-encoding comparison.

    `chain.ring_key_reference` is fixed at the shipped 12 bytes; the wider rows of the table are
    the *retired* forms (32 bytes) and the unsound-but-informative 6/8-byte candidates, so this
    takes a prefix of the full key hash directly.
    """
    return C.ring_key_hash(key)[:width]


def encode_binary(spend: TaggedSpend, reference_bytes: int = C.RING_REFERENCE_BYTES) -> bytes:
    """The version 5 envelope as raw bytes.

    Layout (little-endian integers, no padding):

    ```
    magic        8   b"RDXTX005"
    anchor       32
    n_in         1
    per input:   reference_bytes * DECOYS        ring references, proof order
                 u64                            declared value
    n_out        1
    per output:  k*d*4                            encoded public key
                 u64                            value
                 u16 + bytes                    hint (length 0 when absent)
    fee          u64
    n_sig        1
    per input:   exactly the proof bytes a valid proof encodes to (22,528 here; the shape is a
                 function of the envelope version and parameters, so no length prefix is needed)
    per input:   tag rows * d * 4                tag bytes
    ```

    This is the *floor* the JSON envelope's 4/3 base64 and quoting overhead sits above. Every
    field is required by the proof or by consensus; the only compressible one is the reference,
    which is why the truncation argument matters.
    """
    out = bytearray()
    out += b"RDXTX005"
    out += spend.anchor
    out += _u8(len(spend.input_values))
    for ring_keys, value in zip(spend.rings, spend.input_values):
        for key in ring_keys:
            out += _reference(key, reference_bytes)
        out += _u64(value)
    out += _u8(len(spend.outputs))
    for note in spend.outputs:
        out += C.encode_key(note.key)
        out += _u64(note.value)
        out += _u16(len(note.hint))
        out += note.hint
    out += _u64(spend.fee)
    out += _u8(len(spend.signatures))
    for signature in spend.signatures:
        out += C._encode_signature(signature)
    for tag in spend.tags:
        out += C.tag_to_bytes(tag)
    return bytes(out)


def binary_breakdown(spend: TaggedSpend, reference_bytes: int) -> dict:
    fields = {
        "ring_references": len(spend.input_values) * C.DECOYS * reference_bytes,
        "output_keys": sum(C.SMILE.matrix_rows * C.SMILE.full_element_bytes for _ in spend.outputs),
        "output_hints": sum(len(note.hint) for note in spend.outputs),
        "proofs": sum(len(C._encode_signature(signature)) for signature in spend.signatures),
        "tags": sum(len(C.tag_to_bytes(tag)) for tag in spend.tags),
    }
    total = len(encode_binary(spend, reference_bytes))
    fields["header_and_counts"] = total - sum(fields.values())
    fields["total"] = total
    assert sum(size for name, size in fields.items() if name != "total") == fields["total"], (
        "the breakdown does not add up to the encoder's own byte count"
    )
    return fields


# --------------------------------------------------- field breakdown (JSON)


def json_breakdown(payload: dict) -> dict:
    """Exact bytes each envelope field contributes to the canonical JSON, no estimates.

    The field encodings are measured with `json.dumps(..., separators=(",", ":"))`, and the
    difference between their sum and the whole payload is the object's own punctuation and key
    names, reported as `structure`.
    """
    parts = {
        name: len(json.dumps(value, separators=(",", ":")))
        for name, value in payload.items()
    }
    whole = len(C.canonical_payload(payload))
    parts["structure"] = whole - sum(parts.values())
    parts["total"] = whole
    return parts


# ---------------------------------------------------------------- collision


def birthday_probability(pool_keys: float, reference_bytes: int) -> float:
    """Probability that at least two of `pool_keys` keys share one reference.

    Uniform-reference approximation: `1 - exp(-N(N-1) / (2 * 2^b))`. Exact enough for every case
    here (the exponent is < 1e-3 even at the largest pool).
    """
    bits = 8 * reference_bytes
    exponent = pool_keys * (pool_keys - 1) / 2 / (2**bits)
    return 1 - math.exp(-exponent)


def collision_table() -> list[dict]:
    """Birthday probability and directed-search cost for each candidate reference width.

    Pool sizes are derived from the chain's own limits, not invented: a block carries at most one
    coinbase key and (at 2 outputs per transaction) two keys per transaction; `MAX_BLOCK_BYTES` at
    the measured version 5 size admits 9 two-input transactions, so at most 19 keys per block,
    i.e. 570 keys/hour = 5.0e6 keys/year. The rows cover a small testnet (1e4), a decade at that
    maximum (5e7) and a 10^8-key horizon, which is above anything this chain's stated throughput
    can reach in a decade.
    """
    rows = []
    for width in (4, 5, 6, 8, 10, 12, 16):
        bits = 8 * width
        row = {
            "reference_bytes": width,
            "reference_bits": bits,
            "json_chars_per_reference": math.ceil(width * 4 / 3),
            "directed_search_hashes": 2.0**bits,
            "directed_search_gpu_years_1e10_per_s": 2.0**bits / 1e10 / 31_536_000,
            "birthday": {
                f"{int(pool):.0e}": birthday_probability(pool, width)
                for pool in (1e4, 1e5, 1e6, 1e7, 5e7, 1e8)
            },
        }
        rows.append(row)
    return rows


def pool_growth(two_input_spend_bytes: int = 109_022) -> dict:
    """Where the pool sizes in the collision table come from, so the number is reproducible.

    The default is the measured version 5 stealth 2-in/2-out envelope size; the caller passes the
    value measured in this run.
    """
    parameters = P.parameters()
    per_input = C.encoded_proof_bytes(parameters)
    spends_per_block = C.MAX_BLOCK_BYTES // two_input_spend_bytes
    keys_per_block = 1 + 2 * spends_per_block
    keys_per_hour = keys_per_block * (3600 // C.TARGET_INTERVAL)
    return {
        "max_block_bytes": C.MAX_BLOCK_BYTES,
        "target_interval_s": C.TARGET_INTERVAL,
        "proof_bytes_per_input": per_input,
        "measured_two_input_spend_bytes": two_input_spend_bytes,
        "two_input_spends_per_block": spends_per_block,
        "keys_per_block": keys_per_block,
        "keys_per_hour": keys_per_hour,
        "keys_per_year": keys_per_hour * 24 * 365,
        "keys_per_decade": keys_per_hour * 24 * 365 * 10,
    }


# ------------------------------------------------------------------- report


def percent(part: int, whole: int) -> float:
    return 100.0 * part / whole


def print_case(name: str, spend: TaggedSpend, pool) -> dict:
    state = {
        "ins": len(spend.input_values),
        "outs": len(spend.outputs),
        "hint_bytes": [len(note.hint) for note in spend.outputs],
    }
    legacy_payload = legacy_v4_wire(spend)
    legacy_size = len(C.canonical_payload(legacy_payload))
    payload = C.spend_to_wire(spend, pool=pool)
    json_size = len(C.canonical_payload(payload))

    print(f"\n{name}")
    print(f"  inputs={state['ins']} outputs={state['outs']} hint_bytes={state['hint_bytes']}")
    print(f"  version 4 (hex/decimal JSON): {legacy_size:>9,} B")
    print(f"  version 5 (base64url JSON):   {json_size:>9,} B   "
          f"({legacy_size / json_size:.2f}x smaller)")
    print("    field breakdown (v5):")
    for field, size in json_breakdown(payload).items():
        print(f"      {field:<18} {size:>9,} B  {percent(size, json_size):5.1f}%")

    binary = {}
    for width in (32, 16, 12, 8, 6):
        encoded = encode_binary(spend, width)
        binary[width] = len(encoded)
        print(f"  binary, {width:>2}-byte references:      {len(encoded):>9,} B")
    breakdown = binary_breakdown(spend, C.RING_REFERENCE_BYTES)
    print("    field breakdown (binary, 12-byte references):")
    for field, size in breakdown.items():
        if field != "total":
            print(f"      {field:<18} {size:>9,} B  {percent(size, breakdown['total']):5.1f}%")

    return {
        "name": name,
        "inputs": state["ins"],
        "outputs": state["outs"],
        "hint_bytes": state["hint_bytes"],
        "version4_json_bytes": legacy_size,
        "version5_json_bytes": json_size,
        "version5_json_fields": json_breakdown(payload),
        "version5_binary_bytes": binary,
        "version5_binary_fields_12byte": breakdown,
        "json_reduction_factor": legacy_size / json_size,
    }


def main(argv: list[str]) -> int:
    if hasattr(sys.stdout, "reconfigure"):  # Windows consoles default to cp1252
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--prover", choices=("rust", "python"), default="rust")
    parser.add_argument("--json", type=Path, default=None, help="write the measured numbers here")
    args = parser.parse_args(argv[1:])

    chain, spends = build_spends(args.prover)
    print(f"prover backend: {args.prover}; every proof below is real ({P.DEPTH}-deep, tagged)")
    results = [print_case(name, spend, chain.pool) for name, (spend, _) in spends.items()]

    growth = pool_growth(results[0]["version5_json_bytes"])
    print("\npool growth (from the chain's own limits):")
    for name, value in growth.items():
        print(f"  {name:<34} {value:,.0f}" if isinstance(value, (int, float)) else f"  {name}: {value}")

    print("\nring-reference collision bound (birthday over the pool, and directed search):")
    table = collision_table()
    print("  {:<6} {:>9} {:>12} {:>14} {:>14} {:>14}".format(
        "bytes", "bits", "json chars", "N=1e6", "N=1e7", "N=1e8"))
    for row in table:
        print("  {:<6} {:>9} {:>12} {:>14.2e} {:>14.2e} {:>14.2e}".format(
            row["reference_bytes"], row["reference_bits"], row["json_chars_per_reference"],
            # CodeQL: This prints a collision-probability table; there is no sensitive value in the expression.
            # codeql[py/clear-text-logging-sensitive-data]
            row["birthday"]["1e+06"], row["birthday"]["1e+07"], row["birthday"]["1e+08"]))
    print("  directed search cost (2^b SHA-256, years at 1e10 hashes/s):")
    for row in table:
        print("    {:>2} bytes: {:>8.2e} hashes, {:>10.3e} years".format(
            row["reference_bytes"], row["directed_search_hashes"],
            row["directed_search_gpu_years_1e10_per_s"]))

    print("\nD7 budget (§DECISIONS): wire ≤ 120,000 B, binary ≤ 60,000 B")
    for result in results:
        print(f"  {result['name']}: JSON {result['version5_json_bytes']:,} B "
              f"({'MET' if result['version5_json_bytes'] <= 120_000 else 'MISSED'} 120 KB), "
              f"binary {result['version5_binary_bytes'][C.RING_REFERENCE_BYTES]:,} B "
              f"({'MET' if result['version5_binary_bytes'][C.RING_REFERENCE_BYTES] <= 60_000 else 'MISSED'} 60 KB)")

    if args.json is not None:
        args.json.write_text(
            json.dumps(
                {
                    "prover": args.prover,
                    "cases": results,
                    "pool_growth": growth,
                    "collision": table,
                    "verification_cost_reference": {
                        "measured_desktop_ms_per_input": 118.7,
                        "source": "docs/BATCH-VERIFICATION.md; docs/PROOF-BUDGET.md §3.1 lever not in Rust yet",
                        "phone_projection_2x_3x_ms": [2 * 118.7, 3 * 118.7],
                    },
                },
                indent=2,
                sort_keys=True,
            )
            + "\n",
            encoding="utf-8",
        )
        print(f"\nwrote {args.json}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
