"""Diagnose why the real p2p listener's port is still bound after `serve()` returns on Linux.

On Linux, closing a listening socket from another thread does not necessarily release the port
while that thread is blocked in `accept()`: the blocked syscall still holds a reference to the
listening file description. Windows' `closesocket` does unblock `accept`, which is why the audit
tests passed there first. This script measures the Linux behaviour so the audit helper can clean
up deterministically.
"""

from __future__ import annotations

import os
import socket
import sys
import tempfile
import threading
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))


def can_bind(port: int) -> bool:
    probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        probe.bind(("127.0.0.1", port))
        return True
    except OSError as error:
        print(f"  bind {port}: {error}")
        return False
    finally:
        probe.close()


def main() -> int:
    import radix_testnet.node as N

    with tempfile.TemporaryDirectory(prefix="o3-port-probe-") as work:
        data_dir = Path(work) / "data"
        node = N.Node(data_dir=data_dir, persist=True, wallet_passphrase=b"probe-passphrase")
        real = N.BoundedThreadingHTTPServer.serve_forever

        def fake(server):
            raise KeyboardInterrupt

        N.BoundedThreadingHTTPServer.serve_forever = fake
        try:
            N.serve(node=node)
        finally:
            N.BoundedThreadingHTTPServer.serve_forever = real

        peer_thread = getattr(node.p2p_server, "_thread", None)
        print(f"after serve(): http free 8642? {can_bind(8642)}")
        print(f"after serve(): p2p  free 8643? {can_bind(8643)}")
        print(f"peer thread alive? {peer_thread.is_alive() if peer_thread else 'none'}")

        # Attempt 1: a connection to the port unblocks accept if the listener is still queuing.
        connected = False
        for _ in range(5):
            try:
                with socket.create_connection(("127.0.0.1", 8643), timeout=0.5):
                    connected = True
                break
            except OSError:
                time.sleep(0.05)
        print(f"poked 8643 with a connection: {connected}")
        if peer_thread is not None:
            peer_thread.join(timeout=2.0)
            print(f"peer thread alive after join? {peer_thread.is_alive()}")
        print(f"after poke:    p2p  free 8643? {can_bind(8643)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
