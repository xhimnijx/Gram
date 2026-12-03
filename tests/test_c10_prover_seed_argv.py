"""C-10 C1: the prover's mask stream must never travel on the child's command line.

The finding: the Rust prover drew every mask from an `xoshiro256++` stream seeded by a 64-bit value the
parent passed as `argv[3]`. `/proc/<pid>/cmdline` is world-readable on POSIX, and a captured seed plus a
published proof recovers the spend secret (`s = c'^-1 (z' - y')`, confirmed with `A s = pk`). The seed was
exactly as sensitive as the secret.

The fix: the child derives the stream from the request itself (`Rng::from_transcript` over SHAKE256), so
there is no seed to pass at all. These tests pin the boundary, not the implementation:

* the child is invoked with exactly one path -- the proof output; the request is piped on stdin (M2/M3);
* no argument is a bare integer that could be a seed, and no file holds the request;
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


def test_the_prover_child_gets_one_path_and_no_seed(monkeypatch):
    """The argv the seam builds is exactly `[binary, proof]`, and the request arrives on stdin.

    Two separate fixes meet here: C-10 C1 removed the mask seed from argv, and M2/M3 removed the request
    (which holds the spend secret in the clear) from the filesystem altogether.
    """
    if not rust_backend.available():
        pytest.skip(f"the Rust prover is not built: {rust_backend.stale() or 'missing'}")

    captured: dict = {}

    def spy(args, *rest, **kwargs):
        captured["args"] = list(args)
        captured["kwargs"] = kwargs
        raise rust_backend.RustProverError("stopped before running the real prover")

    monkeypatch.setattr(subprocess, "run", spy)
    parameters, statement, secret = _a_statement()
    try:
        rust_backend.prove(parameters.keys, statement, secret, 0, b"argv pin")
    except rust_backend.RustProverError:
        pass

    argv = captured.get("args")
    assert argv is not None, "the prover seam never called subprocess.run"
    assert len(argv) == 2, (
        f"the prover child must receive exactly [binary, proof]; got {len(argv)} arguments "
        f"({argv[1:]!r}). A second path was the request file, and a third argument was where the mask "
        "seed used to travel (C-10 C1); the request must go on stdin (M2/M3)."
    )
    for argument in argv[1:]:
        assert not re.fullmatch(r"\d{3,}", str(argument)), (
            f"argument {argument!r} looks like a seed; nothing secret may cross on argv"
        )

    # The request is a pipe, not a path: `input=` carries the bytes and nothing is written to disk.
    assert captured["kwargs"].get("input"), (
        "the request must be piped to the child on stdin; the seam passed no input"
    )


def test_the_request_never_exists_as_a_file(monkeypatch, tmp_path):
    """C-10 M2/M3: no file on disk ever contains the spend secret while proving."""
    if not rust_backend.available():
        pytest.skip(f"the Rust prover is not built: {rust_backend.stale() or 'missing'}")

    written: list[pathlib.Path] = []

    original_write = pathlib.Path.write_bytes

    def spy_write(self, data):
        written.append(self)
        return original_write(self, data)

    monkeypatch.setattr(pathlib.Path, "write_bytes", spy_write)

    def refuse(args, *rest, **kwargs):
        raise rust_backend.RustProverError("stopped before running the real prover")

    monkeypatch.setattr(subprocess, "run", refuse)
    parameters, statement, secret = _a_statement()
    try:
        rust_backend.prove(parameters.keys, statement, secret, 0, b"no files")
    except rust_backend.RustProverError:
        pass

    names = [path.name for path in written]
    assert not any("request" in name for name in names), (
        f"a request file was written ({names}); the spend secret must not touch the disk"
    )


def test_the_production_rng_has_no_seeded_constructor():
    """`Rng::from_transcript` is the only way to get a mask stream on the production path."""
    source = PROVER_SOURCE.read_text(encoding="utf-8")
    assert "from_transcript" in source, "the transcript-keyed constructor is gone"
    assert "pub fn new(" not in source, "a generic `Rng::new` is back; use from_transcript"
    assert "from_seed_for_tests" in source, "tests need a deterministic stream; it must be labelled"


def test_the_prover_binary_reads_one_argument_and_stdin():
    """The binary takes the proof path on argv and the request on stdin, and reads nothing else from argv."""
    source = PROVE_REQUEST.read_text(encoding="utf-8")
    # One argv value (the proof path) plus one guard that refuses a second argument. Counting calls is not the
    # property; the property is that no REQUEST PATH is read, because a request path means a request file.
    assert "request_path" not in source, (
        "the binary still reads a request path; that was the file holding the spend secret (C-10 M2/M3)"
    )
    assert source.count("args.next()") <= 2, "prove_request reads more than one path plus a guard"
    assert "stdin" in source and "read_to_end" in source, (
        "the binary must read the request from stdin"
    )
    assert "Rng::from_transcript" in source, "the binary must key its stream by the request"
