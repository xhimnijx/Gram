"""O-3 probe: what does the Rust prover subprocess receive, and what is left on disk?

Two things a least-privilege audit has to answer for the one child process the node starts:

1. Does the wallet secret cross the process boundary in ARGUMENTS (visible in a process
   listing) or in a FILE (not visible, but on disk and possibly left behind)?
2. Does the child inherit the node's environment -- including `RADIX_WALLET_PASSPHRASE` and
   `RADIX_RPC_TOKEN` if those are set?

This probe intercepts `subprocess.run`; the request serialisation is the real
`rust_backend.build_request`. No proof is computed and no Rust binary is executed.

Run:  python experiments/o3-audit/probe_prover_subprocess.py
"""

from __future__ import annotations

import os
import stat
import struct
import sys
import tempfile
import types
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

SECRET_COEFFICIENT = 0x0BADC0DE


def fake_shapes():
    """The attribute shapes `rust_backend.build_request` actually reads, nothing more."""
    from radix_core.candidate_b.lattice.params import SMILE

    poly = tuple(SECRET_COEFFICIENT for _ in range(SMILE.ring_degree))
    public = tuple(0 for _ in range(SMILE.ring_degree))
    depth, rows, row_count = 2, 1, 1
    keys = types.SimpleNamespace(
        depth=depth,
        row_count=row_count,
        rows0=tuple((public,) for _ in range(SMILE.challenge_dim)),
        rows=tuple((public,) for _ in range(rows + 2 * depth + 1)),
        range_rows=(),
        carry_rows=(),
    )
    statement = types.SimpleNamespace(
        matrix=tuple((public,) for _ in range(rows)),
        keys=((public,),),
        depth=depth,
    )
    return keys, statement, (poly,)


def main() -> int:
    from radix_testnet import rust_backend as R

    keys, statement, secret = fake_shapes()
    seen = {}

    def fake_run(argv, **kwargs):
        seen["argv"] = list(argv)
        seen["env"] = kwargs.get("env", "<inherited>")
        request_path = Path(argv[1])
        seen["request_path"] = request_path
        seen["request_bytes"] = request_path.read_bytes()
        seen["request_mode"] = stat.S_IMODE(request_path.stat().st_mode)
        seen["temp_dir"] = request_path.parent
        seen["temp_dir_mode"] = stat.S_IMODE(request_path.parent.stat().st_mode)
        Path(argv[2]).write_bytes(b"not-a-proof")
        return types.SimpleNamespace(returncode=1, stdout=b"", stderr=b"probe")

    binary_dir = tempfile.TemporaryDirectory(prefix="o3-probe-bin-")
    binary = Path(binary_dir.name) / "prove_request-fake"
    binary.write_bytes(b"")
    real_binary_path = R.binary_path
    real_run = R.subprocess.run
    os.environ["RADIX_WALLET_PASSPHRASE"] = "o3-probe-env-passphrase"
    R.binary_path = lambda: binary
    R.subprocess.run = fake_run
    try:
        R.prove(keys, statement, secret, 0, b"probe-message")
    except Exception as error:  # the fake prover "fails"; the capture is the point
        seen["raised"] = f"{type(error).__name__}: {error}"
    finally:
        R.binary_path = real_binary_path
        R.subprocess.run = real_run
        binary_dir.cleanup()
        os.environ.pop("RADIX_WALLET_PASSPHRASE", None)

    marker = struct.pack("<I", SECRET_COEFFICIENT)
    print(f"raised                       {seen.get('raised')}")
    print(f"argv                         {seen.get('argv')}")
    print(f"temp dir                     {seen.get('temp_dir')}")
    if "temp_dir_mode" in seen:
        print(f"temp dir mode                {seen['temp_dir_mode']:o}")
    if "request_mode" in seen:
        print(f"request.bin mode             {seen['request_mode']:o}")
    print(f"request.bin contains secret  "
          f"{marker in seen.get('request_bytes', b'')}")
    print(f"request.bin size             {len(seen.get('request_bytes', b''))}")
    print(f"secret in argv?              "
          f"{any(str(SECRET_COEFFICIENT) in part for part in seen.get('argv', []))}")
    print(f"env passed to child          {seen.get('env')}")
    print(f"temp dir still exists        "
          f"{seen['temp_dir'].exists() if 'temp_dir' in seen else 'not created'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
