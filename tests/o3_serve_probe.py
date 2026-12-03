"""Child process for the O-3 default-port test: bind a real node with `serve()`'s defaults.

Run by `tests/test_testnet_least_privilege.py` in a **separate process**:

    python tests/o3_serve_probe.py <repo-root> <data-dir> <json-out>

Why a separate process rather than an in-process bind: on Linux, closing a listening socket
from another thread does not release the port while that thread is blocked in `accept()` (the
blocked syscall holds the listening file description). The real `serve()` starts exactly such a
thread, so an in-process test would leak 127.0.0.1:8643 for the rest of the pytest worker and
the next test that binds it would fail for the wrong reason. A child process exits, so the
kernel releases everything -- and it is a better piece of evidence: the sockets were held by a
real node process, not a test harness.

The child writes what it observed to a JSON file (stdout is the node's startup banner). The
wallet passphrase is supplied programmatically because a non-tty child cannot answer the W-3
prompt; the passphrase source has no effect on which sockets are bound.
"""

from __future__ import annotations

import json
import socket
import sys
from pathlib import Path


class RecordingSocket(socket.socket):
    """Records every bind/connect, so the JSON says what the process really did."""

    binds: list = []
    connects: list = []

    def bind(self, address):  # noqa: D102 - socket override
        RecordingSocket.binds.append(tuple(address))
        return super().bind(address)

    def connect(self, address):  # noqa: D102 - socket override
        RecordingSocket.connects.append(tuple(address))
        return super().connect(address)


def main(argv: list[str]) -> int:
    repo, data_dir, out = Path(argv[0]), Path(argv[1]), Path(argv[2])
    sys.path.insert(0, str(repo))

    import radix_testnet.node as N

    node = N.Node(
        data_dir=data_dir,
        persist=True,
        wallet_passphrase=b"o3-default-port-probe-passphrase",
    )
    real_socket = socket.socket
    real_serve_forever = N.BoundedThreadingHTTPServer.serve_forever
    record: dict = {}

    def fake_serve_forever(server):
        record["http"] = tuple(server.socket.getsockname())
        record["server_address"] = list(server.server_address)
        peer = getattr(node, "p2p_server", None)
        peer_socket = getattr(peer, "_socket", None) if peer is not None else None
        record["p2p"] = tuple(peer_socket.getsockname()) if peer_socket is not None else None
        record["node_address"] = node.address
        record["binds"] = [list(address) for address in RecordingSocket.binds]
        record["connects"] = [list(address) for address in RecordingSocket.connects]
        # `serve()` handles KeyboardInterrupt as Ctrl+C and returns after its teardown.
        raise KeyboardInterrupt

    socket.socket = RecordingSocket
    N.BoundedThreadingHTTPServer.serve_forever = fake_serve_forever
    try:
        N.serve(node=node)  # no host/port/p2p_port: the function's own defaults run
    finally:
        socket.socket = real_socket
        N.BoundedThreadingHTTPServer.serve_forever = real_serve_forever

    out.write_text(json.dumps(record), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
