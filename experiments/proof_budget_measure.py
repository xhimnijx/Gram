"""Measure proof size components and verification cost, for C-13.

This is a scratch measurement script for `docs/PROOF-BUDGET.md`. It writes nothing
persistent except temporary request/proof files; every number it prints is measured
from the shipped code and the shipped binaries, not from the paper.

Modes
-----
`bytes`   parse the real fixtures and the sizes of the shapes the code can produce,
          and measure the transaction envelope the testnet actually serialises.
`rust`    time `proof_rust/target/release/verify_request.exe` on real proofs, split
          into stages by making a proof fail at each successive check (the process
          stops at the first check it fails, so differences are stage costs).
`python`  run the Python reference verifier once with `ring.mul` instrumented, to
          count ring multiplications by call site (the operation counts are what the
          Rust cost model is calibrated with).

Run:  python experiments/proof_budget_measure.py bytes rust python
"""

from __future__ import annotations

import collections
import dataclasses
import inspect
import json
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))
sys.path.insert(0, str(REPO / "experiments"))

from port_vectors import uniform_from  # noqa: E402

from radix_core.candidate_b.lattice import ring, setmembership as S  # noqa: E402
from radix_core.candidate_b.lattice.params import SMILE  # noqa: E402
from radix_core.candidate_b.lattice.spend import Output  # noqa: E402
from radix_testnet import rust_backend  # noqa: E402
from radix_testnet.chain import spend_to_wire  # noqa: E402
from radix_testnet.codec import decode_proof  # noqa: E402
from radix_testnet.tagged import TaggedSpend  # noqa: E402

FIXTURES = REPO / "proof_rust" / "tests" / "fixtures"
VERIFY_BIN = REPO / "proof_rust" / "target" / "release" / "verify_request.exe"
PROVE_BIN = REPO / "proof_rust" / "target" / "release" / "prove_request.exe"

DEPTH = 2
COLS = SMILE.matrix_cols
HONEST = 7
RING = SMILE.subring_dimension**DEPTH  # 1024


# ---------------------------------------------------------------- statement rigs


def stream(label: bytes, count: int, stride: int = 1) -> tuple[tuple[int, ...], ...]:
    return tuple(uniform_from(label, index * stride) for index in range(count))


def rig(ext_rows: int, public: tuple[tuple[int, ...], ...] | None = None):
    """Keys, matrix A_ext, secret, ring and public key for an `ext_rows`-high A.

    Everything is derived from the same `uniform_from` generator the Rust side uses,
    so the Rust binaries can rebuild the statement from a request file. When
    `public` is given it is grafted into the ring (used to load a fixture proof);
    otherwise the public key is A_ext * secret.
    """
    width = S.masking_width(DEPTH, SMILE, ext_rows)
    rows0 = tuple(
        tuple(stream(b"K0", SMILE.challenge_dim * width)[row * width : (row + 1) * width])
        for row in range(SMILE.challenge_dim)
    )
    b_rows = tuple(
        tuple(stream(b"K1", (ext_rows + 2 * DEPTH + 1) * width)[row * width : (row + 1) * width])
        for row in range(ext_rows + 2 * DEPTH + 1)
    )
    keys = S.Keys(rows0=rows0, rows=b_rows, depth=DEPTH, row_count=ext_rows)

    matrix = tuple(
        tuple(stream(b"A", ext_rows * COLS)[row * COLS : (row + 1) * COLS])
        for row in range(ext_rows)
    )
    secret = tuple(ring.constant((index % 7) - 3, SMILE) for index in range(COLS))
    if public is None:
        public = tuple(ring.dot(row, secret, SMILE) for row in matrix)

    pool = stream(b"pk", RING * ext_rows)
    ring_keys = [
        tuple(pool[key * ext_rows + component] for component in range(ext_rows))
        for key in range(RING)
    ]
    ring_keys[HONEST] = public
    statement = S.Statement(matrix=matrix, keys=tuple(ring_keys), depth=DEPTH)
    return keys, statement, secret, public


def load_fixture(name: str, rows: int):
    """Proof bytes and honest public key from a committed fixture."""
    blob = (FIXTURES / name).read_bytes()
    public_bytes = rows * SMILE.ring_degree * 4
    proof_bytes = blob[: len(blob) - public_bytes]
    size = SMILE.ring_degree * 4
    public = tuple(
        ring.decode(blob[len(blob) - public_bytes + i * size : len(blob) - public_bytes + (i + 1) * size], SMILE)
        for i in range(rows)
    )
    return proof_bytes, public


# ---------------------------------------------------------------- byte accounting


def component_table(proof_bytes: bytes, commitment_count: int, response_prime: int, width: int) -> dict:
    """Slice a real encoded proof according to the codec layout and name every field."""
    poly = SMILE.ring_degree * 4
    bounded = SMILE.ring_degree * 2
    challenge = SMILE.ring_degree
    expected = (commitment_count + 2) * poly + response_prime * bounded + width * bounded + 2 * challenge
    assert len(proof_bytes) == expected, (len(proof_bytes), expected)
    cursor = 0

    def take(name: str, count: int, width_bytes: int) -> dict:
        nonlocal cursor
        start = cursor
        cursor += count * width_bytes
        return {"name": name, "count": count, "each": width_bytes, "bytes": count * width_bytes}

    fields = [take("commitment t", commitment_count, poly), take("h", 1, poly), take("omega", 1, poly)]
    fields.append(take("response z'", response_prime, bounded))
    fields.append(take("response z", width, bounded))
    fields.append(take("challenge c", 1, challenge))
    fields.append(take("challenge c'", 1, challenge))
    assert cursor == len(proof_bytes)
    return {"total": len(proof_bytes), "fields": fields}


def print_component_table(label: str, table: dict) -> None:
    total = table["total"]
    print(f"\n  {label}: {total:,} bytes")
    print("    {:<16} {:>6} {:>7} {:>10} {:>7}".format("field", "count", "each", "bytes", "share"))
    for field in table["fields"]:
        print(
            "    {:<16} {:>6} {:>7} {:>10,} {:>6.1f}%".format(
                field["name"], field["count"], field["each"], field["bytes"],
                100.0 * field["bytes"] / total,
            )
        )


# ---------------------------------------------------------------- Rust timing


def build_verify_files(keys, statement, proof, message: bytes, work: Path, tag: str):
    request = rust_backend.build_request(
        keys, statement, rust_backend._zero_secret(), 0, message, relations=()
    )
    request_path = work / f"{tag}_request.bin"
    request_path.write_bytes(request)
    proof_path = work / f"{tag}_proof.bin"
    proof_path.write_bytes(proof.encode())
    return request_path, proof_path


def prove_with_rust(keys, statement, secret, index: int, message: bytes, seed: int) -> S.Proof:
    """Run the release prover on a request in the layout the binary actually reads.

    `prove_request.rs` reads eight u32 header fields; `rust_backend.build_request`
    writes nine (the ninth being `len(carry_rows)`), so the shipped binary misreads
    every field after `message_len` and cannot consume a request from the current
    Python. Measured with the shipped binary, and worked around here by dropping the
    field the binary does not read. Recorded as a finding in docs/PROOF-BUDGET.md;
    nothing in this script depends on the workaround for the verifier numbers.
    """
    import struct

    request = rust_backend.build_request(keys, statement, secret, index, message, relations=())
    assert len(keys.range_rows) == len(keys.carry_rows) == 0
    header = struct.unpack("<9I", request[:36])
    assert header[7] == header[8] == 0
    request = request[:32] + request[36:]  # drop the carry_count u32 the reader skips
    work = Path(tempfile.mkdtemp(prefix="radix-prove-"))
    request_path = work / "request.bin"
    proof_path = work / "proof.bin"
    request_path.write_bytes(request)
    result = subprocess.run(
        [str(PROVE_BIN), str(request_path), str(proof_path), str(seed)],
        capture_output=True, check=False, timeout=600,
    )
    if result.returncode != 0:
        raise RuntimeError(f"Rust prover failed: {result.stderr.decode(errors='replace')}")
    return decode_proof(proof_path.read_bytes(), depth=keys.depth, rows=len(statement.matrix))


def tamper(proof: S.Proof, kind: str) -> S.Proof:
    """Produce a proof that fails at one specific verifier stage."""
    if kind == "bounds":
        response = list(proof.response)
        poly = list(response[0])
        # 32,000 is above the 12*sigma limit (~29,988 at W=29) but still fits the
        # 16-bit bounded response encoding (a larger value is unrepresentable).
        poly[0] = 32_000
        response[0] = tuple(poly)
        return dataclasses.replace(proof, response=tuple(response))
    if kind == "c-prime":
        # A head commitment is absorbed before c' is drawn. Changing it changes c',
        # so the verifier stops at the c' comparison, after w and the ring digest.
        commitment = list(proof.commitment)
        poly = list(commitment[0])
        poly[0] = (poly[0] + 1) % SMILE.modulus
        commitment[0] = tuple(poly)
        return dataclasses.replace(proof, commitment=tuple(commitment))
    raise ValueError(kind)


def time_process(args, rounds: int = 9) -> dict:
    """Wall-clock time of a subprocess, warmed once. Reports median and min."""
    subprocess.run(args, capture_output=True, check=False)  # warm the file cache
    samples = []
    codes = set()
    for _ in range(rounds):
        start = time.perf_counter()
        result = subprocess.run(args, capture_output=True, check=False)
        samples.append((time.perf_counter() - start) * 1000.0)
        codes.add(result.returncode)
    return {
        "median_ms": statistics.median(samples),
        "min_ms": min(samples),
        "codes": sorted(codes),
    }


def stage_table(keys, statement, proof, message: bytes, work: Path, tag: str, rounds: int) -> dict:
    """Timing for the full verifier and for proofs that fail at each stage."""
    request_path, valid_path = build_verify_files(keys, statement, proof, message, work, tag)
    decode_path = work / f"{tag}_decode_fail.bin"
    decode_path.write_bytes(proof.encode()[:-1])
    bounds_path = work / f"{tag}_bounds_fail.bin"
    bounds_path.write_bytes(tamper(proof, "bounds").encode())
    cprime_path = work / f"{tag}_cprime_fail.bin"
    cprime_path.write_bytes(tamper(proof, "c-prime").encode())
    missing = work / "no_such_request.bin"

    rows = {
        "startup only (request missing)": time_process([str(VERIFY_BIN), str(missing), str(valid_path)], rounds),
        "decode fail (proof truncated)": time_process([str(VERIFY_BIN), str(request_path), str(decode_path)], rounds),
        "bounds fail": time_process([str(VERIFY_BIN), str(request_path), str(bounds_path)], rounds),
        "c-prime fail": time_process([str(VERIFY_BIN), str(request_path), str(cprime_path)], rounds),
        "full verify (accept)": time_process([str(VERIFY_BIN), str(request_path), str(valid_path)], rounds),
    }
    return rows


def print_stage_table(label: str, rows: dict) -> None:
    print(f"\n  {label}: Rust verifier process, wall clock per invocation (median of 9; min)")
    print("    {:<34} {:>10} {:>10}  exit".format("variant", "median ms", "min ms"))
    for name, result in rows.items():
        print(
            "    {:<34} {:>10.1f} {:>10.1f}  {}".format(
                name, result["median_ms"], result["min_ms"], result["codes"]
            )
        )
    median = {name: result["median_ms"] for name, result in rows.items()}
    startup = median["startup only (request missing)"]
    decode = median["decode fail (proof truncated)"]
    bounds = median["bounds fail"]
    cprime = median["c-prime fail"]
    full = median["full verify (accept)"]
    print("    buckets derived from the medians:")
    print(f"      start process                     {startup:8.1f} ms")
    print(f"      read + parse request + read proof {decode - startup:8.1f} ms")
    print(f"      decode proof + bounds/units       {bounds - decode:8.1f} ms")
    print(f"      w + ring digest + c' transcript   {cprime - bounds:8.1f} ms")
    print(f"      all remaining algebra + checks    {full - cprime:8.1f} ms")
    print(f"      TOTAL                             {full:8.1f} ms")


def measure_rust() -> None:
    work = Path(tempfile.mkdtemp(prefix="radix-proof-budget-"))
    print(f"Rust binaries: {VERIFY_BIN}")
    print(f"scratch dir:   {work}")

    # Untagged fixture proof (rows=4, ring 1024, message "hello from python").
    proof_bytes, public = load_fixture("python_proof.bin", rows=4)
    keys, statement, _secret, _public = rig(4, public)
    proof = decode_proof(proof_bytes, depth=DEPTH, rows=4)
    rows = stage_table(keys, statement, proof, b"hello from python", work, "rows4", rounds=9)
    print_stage_table("untagged, rows=4, W=29, 21,760 B", rows)

    deployed_start = time.perf_counter()
    ok = rust_backend.verify(keys, statement, proof, b"hello from python")
    deployed = (time.perf_counter() - deployed_start) * 1000.0
    print(f"    deployed subprocess path (rust_backend.verify): {deployed:.0f} ms, accepted={ok}")

    # Tagged shape (rows=5: A + one tag row, W=30), proved with the Rust prover.
    keys5, statement5, secret5, public5 = rig(5)
    start = time.perf_counter()
    proof5 = prove_with_rust(keys5, statement5, secret5, HONEST, b"tagged bench", seed=7)
    print(f"\n  tagged proof: {proof5.size_bytes:,} B proof + {SMILE.ring_degree * 4:,} B tag = "
          f"{proof5.size_bytes + SMILE.ring_degree * 4:,} B   (prove {1000 * (time.perf_counter() - start):.0f} ms, Rust)")
    rows = stage_table(keys5, statement5, proof5, b"tagged bench", work, "rows5", rounds=9)
    print_stage_table("tagged, rows=5, W=30, 22,528 B proof + 512 B tag", rows)

    # Historical k'=4 tagged shape (rows=8, W=33), for the scaling fit.
    keys8, statement8, secret8, public8 = rig(8)
    start = time.perf_counter()
    proof8 = prove_with_rust(keys8, statement8, secret8, HONEST, b"tagged bench", seed=7)
    print(f"\n  rows=8 proof: {proof8.size_bytes:,} B   (prove {1000 * (time.perf_counter() - start):.0f} ms, Rust)")
    rows = stage_table(keys8, statement8, proof8, b"tagged bench", work, "rows8", rounds=5)
    print_stage_table("rows=8 (k'=4 historical shape), W=33, 24,832 B", rows)

    print("\n  component tables")
    print_component_table("untagged rows=4 (fixture, " + str(len(proof_bytes)) + " B)",
                          component_table(proof_bytes, 19, COLS, 29))
    print_component_table("tagged rows=5 (Rust prover)", component_table(proof5.encode(), 20, COLS, 30))
    print_component_table("rows=8 (Rust prover)", component_table(proof8.encode(), 23, COLS, 33))

    # Envelope the testnet actually serialises: proof is hex, everything else is
    # decimal JSON. Measured with the real codec, a real tagged proof and real tags.
    tag = (public5[4],)  # A' s is the last component of the extended public key
    output_key = stream(b"output", 4)
    spend = TaggedSpend(
        anchor=bytes(32),
        input_values=(1_000,),
        rings=(statement5.keys,),
        outputs=(Output(key=tuple(output_key), value=900), Output(key=tuple(output_key), value=90)),
        fee=10,
        signatures=(proof5,),
        tags=(tag,),
    )
    wire = spend_to_wire(spend, (tuple(range(RING)),))
    envelope = json.dumps(wire, separators=(",", ":")).encode()
    print(f"\n  wire envelope for this one-input, two-output tagged spend: {len(envelope):,} bytes"
          f"  ({len(envelope) / proof5.size_bytes:.2f}x the {proof5.size_bytes:,}-byte proof)")
    print(f"    json.dumps of the codec dict; largest fields: signatures hex "
          f"{len(wire['signatures'][0]):,} chars, ring indices "
          f"{sum(len(str(i)) + 1 for i in range(RING)):,} chars, tags "
          f"{sum(len(str(v)) + 1 for poly in tag for v in poly):,} chars, outputs "
          f"{sum(len(str(v)) + 1 for note in wire['outputs'] for poly in note['key'] for v in poly):,} chars")
    binary = proof5.size_bytes + 512 + 2 * 4 * 512 + 32 + 8 + RING * 2 + 64
    print(f"    a binary codec at the same shape would be about {binary:,} bytes "
          f"(proof + tag + 2 output keys + 2-byte ring indices), saving {len(envelope) - binary:,} B "
          f"({100 * (1 - binary / len(envelope)):.0f}%) with no cryptographic change")


# ---------------------------------------------------------------- Python counts


def measure_python() -> None:
    proof_bytes, public = load_fixture("python_proof.bin", rows=4)
    keys, statement, _secret, _public = rig(4, public)
    proof = decode_proof(proof_bytes, depth=DEPTH, rows=4)

    counts = collections.Counter()
    original = ring.mul

    def counting(left, right, parameters=None):
        frame = inspect.currentframe().f_back
        code = frame.f_code
        counts[(Path(code.co_filename).name, frame.f_lineno, code.co_name)] += 1
        return original(left, right, parameters)

    ring.mul = counting
    start = time.perf_counter()
    try:
        ok = S.verify(keys, statement, proof, b"hello from python")
    finally:
        ring.mul = original
    elapsed = time.perf_counter() - start
    total = sum(counts.values())
    print(f"\nPython reference verify: accepted={ok}, {elapsed:.1f} s, {total:,} ring multiplications")
    print("    {:<12} {:>7} {:>6} {:>8}".format("file", "line", "count", "share"))
    for (filename, line, function), count in counts.most_common():
        print(f"    {filename:<12} {line:>7} {count:>6} {100.0 * count / total:>7.1f}%  ({function})")

    # Classify into verifier stages by the source lines above.
    stages = collections.Counter()
    for (filename, line, _function), count in counts.items():
        if filename != "setmembership.py":
            stages["other module"] += count
        elif line <= 510:
            stages["set matrix P (dominant)"] += count
        elif line <= 990:
            stages["w = B0 z - c t0"] += count
        elif line <= 1018:
            stages["a_z = A z'"] += count
        elif line <= 1030:
            stages["f = <b_i,z> - c t_i"] += count
        elif line <= 1100:
            stages["descent + final_x + total"] += count
        else:
            stages["range/carry + final equation"] += count
    print("    stage totals:")
    for name, count in stages.most_common():
        print(f"      {name:<34} {count:>6} {100.0 * count / total:>6.1f}%")


def measure_bytes() -> None:
    print("\ncommitted fixtures")
    for name in ("python_proof.bin", "rust_proof.bin"):
        blob = (FIXTURES / name).read_bytes()
        proof_bytes = blob[: len(blob) - 4 * SMILE.ring_degree * 4]
        print(f"  {name}: {len(blob):,} B = {len(proof_bytes):,} B proof + "
              f"{4 * SMILE.ring_degree * 4:,} B honest public key")
    print("  proof shape for rows=4: 19 commitments + h + omega (21 x 512) + "
          "13 z' (x 256) + 29 z (x 256) + 2 challenges (x 128)")
    print_component_table("untagged rows=4 (python_proof.bin)", component_table(
        (FIXTURES / "python_proof.bin").read_bytes()[:21_760], 19, COLS, 29))


def measure_python_fresh() -> None:
    """Prove with the current Python prover, then count the verifier's operations.

    The committed fixtures predate the `t-range`/`t-carry` transcript absorbs, so the
    current Python verifier rejects them (the Rust verifier in `proof_rust/target` does
    not have those absorbs, so it still accepts them -- a cross-language divergence,
    recorded in docs/PROOF-BUDGET.md). A proof made now is the only object that the
    current Python verifier will process to the end, so the multiplication counts are
    taken from one.
    """
    keys, statement, secret, _public = rig(4)
    message = b"hello from budget"
    print("proving with the Python reference (minutes)...")
    start = time.perf_counter()
    proof = S.prove(keys, statement, secret, HONEST, message, __import__("random").Random(99))
    prove_seconds = time.perf_counter() - start
    print(f"  prove: {prove_seconds:.1f} s, proof {proof.size_bytes:,} B")

    counts = collections.Counter()
    original = ring.mul

    def counting(left, right, parameters=None):
        frame = inspect.currentframe().f_back
        code = frame.f_code
        counts[(Path(code.co_filename).name, frame.f_lineno, code.co_name)] += 1
        return original(left, right, parameters)

    ring.mul = counting
    start = time.perf_counter()
    try:
        ok = S.verify(keys, statement, proof, message)
    finally:
        ring.mul = original
    elapsed = time.perf_counter() - start
    total = sum(counts.values())
    print(f"  verify: accepted={ok}, {elapsed:.1f} s, {total:,} ring multiplications")
    stages = collections.Counter()
    for (filename, line, _function), count in counts.items():
        if filename != "setmembership.py":
            stages["other module"] += count
        elif line <= 510:
            stages["set matrix P"] += count
        elif line <= 990:
            stages["w = B0 z - c t0"] += count
        elif line <= 1018:
            stages["a_z = A z'"] += count
        elif line <= 1030:
            stages["f = <b_i,z> - c t_i"] += count
        elif line <= 1100:
            stages["descent + final_x + total"] += count
        else:
            stages["range/carry + final equation"] += count
    for name, count in stages.most_common():
        print(f"    {name:<30} {count:>6} {100.0 * count / total:>6.1f}%")
    for (filename, line, function), count in counts.most_common(8):
        print(f"    call site {filename}:{line} ({function}): {count}")

    # Would the shipped Rust verifier accept a proof the current Python verifier makes?
    work = Path(tempfile.mkdtemp(prefix="radix-crosscheck-"))
    request_path, proof_path = build_verify_files(keys, statement, proof, message, work, "fresh")
    result = subprocess.run([str(VERIFY_BIN), str(request_path), str(proof_path)], capture_output=True)
    print(f"  shipped Rust verifier on the current-Python proof: exit {result.returncode}"
          f"  (0 = accepted; 1 = rejected)")


MODES = {
    "bytes": measure_bytes,
    "rust": measure_rust,
    "python": measure_python,
    "python-fresh": measure_python_fresh,
}


def main(argv: list[str]) -> int:
    modes = argv[1:] or list(MODES)
    for mode in modes:
        if mode not in MODES:
            print(f"unknown mode {mode}; choose from {sorted(MODES)}", file=sys.stderr)
            return 2
        print(f"\n================ {mode} ================")
        MODES[mode]()
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
