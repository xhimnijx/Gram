"""O-3 probe: bind a real node with `serve()`'s DEFAULTS and report the sockets it holds.

The measurement runs in a **child process** (`tests/o3_serve_probe.py`) on purpose: on Linux a
real `serve()` leaves a p2p `accept()` thread blocked, and the child's exit releases the default
ports instead of leaking them into the caller. The probe prints the same JSON the audit test
asserts on.

The child is started with every `RADIX_*` variable removed, so no test-session environment can
configure the "default" run.

Run:  python experiments/o3-audit/probe_ports.py
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
PROBE = REPO / "tests" / "o3_serve_probe.py"


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="o3-probe-ports-") as work:
        data_dir = Path(work) / "data"
        out = Path(work) / "probe.json"
        environment = {
            name: value for name, value in os.environ.items() if not name.startswith("RADIX_")
        }
        environment["PYTHONDONTWRITEBYTECODE"] = "1"
        result = subprocess.run(
            [sys.executable, str(PROBE), str(REPO), str(data_dir), str(out)],
            capture_output=True,
            text=True,
            timeout=180,
            env=environment,
            check=False,
        )
        if result.returncode != 0:
            print(result.stdout, result.stderr, sep="\n", file=sys.stderr)
            return 1
        record = json.loads(out.read_text(encoding="utf-8"))

        print(f"child process started a real node at {data_dir}")
        print(f"http  bound socket    {tuple(record['http'])}")
        print(f"p2p   bound socket    {tuple(record['p2p'])}")
        print(f"node.address (p2p)    {record['node_address']}")
        print(f"every bind() call     {[tuple(a) for a in record['binds']]}")
        print(f"every connect() call  {[tuple(a) for a in record['connects']]}")
        ports = [address[1] for address in record["binds"]]
        print(f"privileged (<1024)?   {[port for port in ports if port < 1024]}")
        print(
            "non-loopback?         "
            f"{[tuple(a) for a in record['binds'] if a[0] not in ('127.0.0.1', '::1')]}"
        )
        print(
            "files created:        "
            f"{sorted(path.name for path in data_dir.iterdir())}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
