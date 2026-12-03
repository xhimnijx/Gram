"""Start a real testnet node + p2p listener and print its address; for manual interop runs.

    python wire/devnode.py            # prints `127.0.0.1:PORT`, then serves until Ctrl-C

This is a convenience for driving `wire/js/interop.mjs` by hand. The pytest interop test builds
the same node in-process instead of using this script.
"""

from __future__ import annotations

import pathlib
import sys
import tempfile
import time

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from radix_testnet import p2p  # noqa: E402
from radix_testnet.node import Node  # noqa: E402


def main() -> None:
    data_dir = pathlib.Path(tempfile.mkdtemp(prefix="radix-wire-devnode-"))
    node = Node(data_dir=data_dir, persist=False, peers=[])
    server = p2p.Server(node, port=0)
    port = server.start()
    node.address = f"127.0.0.1:{port}"
    print(f"127.0.0.1:{port}", flush=True)
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        server.stop()


if __name__ == "__main__":
    main()
