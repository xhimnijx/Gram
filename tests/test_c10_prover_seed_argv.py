"""C-10 C1: the prover's mask stream must never travel on the child's command line.

The finding: the Rust prover drew every mask from an `xoshiro256++` stream seeded by a 64-bit value the
parent passed as `argv[3]`. `/proc/<pid>/cmdline` is world-readable on POSIX, and a captured seed plus a
published proof recovers the spend secret (`s = c'^-1 (z' - y')`, confirmed with `A s = pk`). The seed was
exactly as sensitive as the secret.

The fix: the child derives the stream from the request itself (`Rng::from_transcript` over SHAKE256), so
there is no seed to pass at all. These tests pin the boundary, not the implementation:

* the child is invoked with exactly two arguments -- the request path and the proof path;
* no argument is a bare integer that could be a seed;
* the production RNG has no seeded constructor to reach for.
"""

from __future__ import annotations

import pathlib
import random
import re
import subprocess

import pytest

from radix_core.candidate_b.lattice import ring_signature as RS
from radix_core.candidate_b.lattice import setmembership as S
from radix_testnet import params as P
from radix_testnet import rust_backend

REPO = pathlib.Path(__file__).resolve().parent.parent
PROVER_SOURCE = REPO / "proof_rust" / "src" / "prover.rs"
PROVE_REQUEST = REPO / "proof_rust" / "src" / "bin" / "prove_request.rs"


def _a_statement():
    """A valid statement for the shipped parameters, so the seam reaches the subprocess call."""
    parameters = P.parameters()
    secret, public = RS.keygen(parameters, random.Random(31))
    tag = RS.tag_of(parameters, secret)
    zero = (0,) * parameters.smile.ring_degree
    # A tagged member is (pk, tag, class component); the class row is the zero row.
    member = public + tag + (zero,)
    ring_keys = tuple(member for _ in range(parameters.ring_size))
    statement = S.Statement(
        matrix=parameters.extended, keys=ring_keys, depth=parameters.depth
    )
    return parameters, statement, secret


def test_the_prover_child_gets_two_arguments_and_no_seed(monkeypatch):
    """The argv the seam builds is exactly `[binary, request, proof]`."""
    if not rust_backend.available():
        pytest.skip(f"the Rust prover is not built: {rust_backend.stale() or 'missing'}")

    captured: dict = {}

    def spy(args, *rest, **kwargs):
        captured["args"] = list(args)
        raise rust_backend.RustProverError("stopped before running the real prover")

    monkeypatch.setattr(subprocess, "run", spy)
    parameters, statement, secret = _a_statement()
    try:
        rust_backend.prove(parameters.keys, statement, secret, 0, b"argv pin")
    except rust_backend.RustProverError:
        pass

    argv = captured.get("args")
    assert argv is not None, "the prover seam never called subprocess.run"
    assert len(argv) == 3, (
        f"the prover child must receive exactly [binary, request, proof]; got {len(argv)} arguments "
        f"({argv[1:]!r}). A third argument is where the mask seed used to travel, and a captured seed "
        "recovers the spend secret (C-10 C1)."
    )
    for argument in argv[1:]:
        assert not re.fullmatch(r"\d{3,}", str(argument)), (
            f"argument {argument!r} looks like a seed; nothing secret may cross on argv"
        )


def test_the_production_rng_has_no_seeded_constructor():
    """`Rng::from_transcript` is the only way to get a mask stream on the production path."""
    source = PROVER_SOURCE.read_text(encoding="utf-8")
    assert "from_transcript" in source, "the transcript-keyed constructor is gone"
    assert "pub fn new(" not in source, "a generic `Rng::new` is back; use from_transcript"
    assert "from_seed_for_tests" in source, "tests need a deterministic stream; it must be labelled"


def test_the_prover_binary_reads_no_third_argument():
    """The binary must not parse argv[3], so a caller cannot smuggle a seed back in."""
    source = PROVE_REQUEST.read_text(encoding="utf-8")
    assert source.count("args.next()") == 2, (
        "prove_request reads more than two arguments; the third was the mask seed"
    )
    assert "Rng::from_transcript" in source, "the binary must key its stream by the request"
