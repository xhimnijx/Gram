"""AUDIT-3 H-4: the local HTTP RPC is for the local GUI, not for any web page.

The auditor changed settings and the address book from a cross-origin page with a
``Content-Type: text/plain`` POST (a CORS-simple request, so no preflight), and ``/api/send`` is
the fund-moving route. These tests send the same shapes through a real socket and require a
refusal; the controls drive the API the way the GUI and the CLI do and must still work.

Also covered, because they were part of the same finding: the request bounds that were absent
(body size read before any bound, negative ``Content-Length`` reading to EOF, no deadline on a
promised body, one unbounded thread per connection) and the Host-header guard against DNS
rebinding -- without it a rebinding page can READ the loopback API even if writes are refused.
"""

import json
import socket
import threading
import time
import urllib.error
import urllib.request

import pytest

from radix_testnet.node import (
    MAX_REQUEST_BODY,
    REQUEST_TIMEOUT,
    BoundedThreadingHTTPServer,
    Handler,
    Node,
    make_server,
)


# --------------------------------------------------------------------- helpers


def start_server(node, **kwargs):
    server, node = make_server("127.0.0.1", 0, node=node, **kwargs)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, node


@pytest.fixture
def served(tmp_path):
    node = Node(data_dir=tmp_path, persist=True, peers=[])
    server, node = start_server(node)
    port = server.server_address[1]
    try:
        yield port, node, server
    finally:
        server.shutdown()
        server.server_close()


def raw_exchange(port, request, timeout=10.0, send=True):
    """Send raw bytes and read the reply until the (HTTP/1.0) server closes."""
    with socket.create_connection(("127.0.0.1", port), timeout=timeout) as connection:
        if send:
            connection.sendall(request)
        chunks = []
        while True:
            chunk = connection.recv(65536)
            if not chunk:
                break
            chunks.append(chunk)
    return b"".join(chunks)


def status_of(reply):
    """The HTTP status code, or None if the connection was closed without a reply."""
    if not reply:
        return None
    return int(reply.split(b" ", 2)[1])


def request_head(port, method, path, headers=None, host=None):
    lines = [f"{method} {path} HTTP/1.1", f"Host: {host or f'127.0.0.1:{port}'}", "Connection: close"]
    for name, value in (headers or {}).items():
        if name.lower() == "host":
            continue
        lines.append(f"{name}: {value}")
    return lines


def raw_post(port, path, body, headers=None, send_body=True, host=None):
    data = body if isinstance(body, bytes) else json.dumps(body).encode()
    lines = request_head(port, "POST", path, headers, host=host)
    if not any(line.lower().startswith("content-length:") for line in lines):
        lines.append(f"Content-Length: {len(data)}")
    head = ("\r\n".join(lines) + "\r\n\r\n").encode()
    return raw_exchange(port, head + (data if send_body else b""))


def raw_get(port, path, host=None):
    lines = [f"GET {path} HTTP/1.1", f"Host: {host or f'127.0.0.1:{port}'}", "Connection: close"]
    return raw_exchange(port, ("\r\n".join(lines) + "\r\n\r\n").encode())


def post_json(port, path, payload, headers=None):
    request = urllib.request.Request(
        f"http://127.0.0.1:{port}{path}",
        data=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json", **(headers or {})},
        method="POST",
    )
    with urllib.request.urlopen(request, timeout=10) as response:
        return response.status, json.loads(response.read())


def get_json(port, path):
    with urllib.request.urlopen(f"http://127.0.0.1:{port}{path}", timeout=10) as response:
        return response.status, json.loads(response.read())


# ------------------------------------------------------- the audit reproduction


def test_a_cross_origin_state_change_is_refused(served):
    """The auditor's exact request: Origin evil, Content-Type text/plain, JSON body -> 403."""
    port, node, _server = served
    before = dict(node.settings)

    reply = raw_post(
        port,
        "/api/settings",
        {"auto_open_browser": False},
        {"Origin": "http://evil.example", "Content-Type": "text/plain"},
    )

    assert status_of(reply) == 403, reply[:200]
    assert node.settings == before, "a cross-origin page changed settings"
    # The reason names the defence, so an operator can tell why the GUI is refused.
    assert b"cross-origin" in reply or b"cross-site" in reply


def test_a_cross_origin_address_book_write_is_refused(served):
    port, node, _server = served
    reply = raw_post(
        port,
        "/api/addressbook",
        {"name": "evil", "address": "gram1attacker"},
        {"Origin": "http://evil.example", "Content-Type": "text/plain"},
    )
    assert status_of(reply) == 403
    assert all(entry["address"] != "gram1attacker" for entry in node.addressbook)


def test_a_cross_origin_fund_moving_request_is_refused(served):
    """`/api/send` is the route that matters; it must be refused before any work."""
    port, node, _server = served
    reply = raw_post(
        port,
        "/api/send",
        {"to": "gram1whatever", "amount": 1, "fee": 1},
        {"Origin": "http://evil.example", "Content-Type": "text/plain"},
    )
    assert status_of(reply) == 403
    assert node.chain.mempool == {}


def test_an_evil_origin_is_refused_even_with_a_json_content_type(served):
    """Content-Type is a second layer; Origin alone must already refuse."""
    port, node, _server = served
    reply = raw_post(
        port,
        "/api/settings",
        {"theme": "light"},
        {"Origin": "http://evil.example", "Content-Type": "application/json"},
    )
    assert status_of(reply) == 403
    assert node.settings == {}


def test_sec_fetch_site_cross_site_is_refused(served):
    """A browser that reports a cross-site caller is refused even without an Origin header."""
    port, node, _server = served
    reply = raw_post(
        port,
        "/api/settings",
        {"theme": "light"},
        {"Sec-Fetch-Site": "cross-site", "Content-Type": "application/json"},
    )
    assert status_of(reply) == 403
    assert node.settings == {}


def test_a_simple_text_plain_body_is_refused(served):
    """`text/plain` is the no-preflight bypass; without it a JSON body is required."""
    port, node, _server = served
    reply = raw_post(
        port, "/api/settings", {"theme": "light"}, {"Content-Type": "text/plain"}
    )
    assert status_of(reply) == 415, reply[:200]
    assert node.settings == {}


# ------------------------------------------------------------- controls: still work


def test_the_same_origin_gui_can_still_drive_the_api(served):
    """The control: the browser GUI sends Origin + JSON and is the intended caller."""
    port, node, _server = served
    reply = raw_post(
        port,
        "/api/settings",
        {"theme": "light"},
        {
            "Origin": f"http://127.0.0.1:{port}",
            "Sec-Fetch-Site": "same-origin",
            "Content-Type": "application/json",
        },
    )
    assert status_of(reply) == 200, reply[:200]
    assert node.settings["theme"] == "light"

    reply = raw_post(
        port,
        "/api/addressbook",
        {"name": "Alice", "address": "gram1alice"},
        {"Origin": f"http://127.0.0.1:{port}", "Content-Type": "application/json"},
    )
    assert status_of(reply) == 200
    assert node.addressbook[-1]["address"] == "gram1alice"


def test_the_cli_can_still_drive_the_api(served):
    """The control for a non-browser client: no Origin and no Sec-Fetch headers."""
    port, node, _server = served
    status, body = post_json(port, "/api/settings", {"theme": "dark"})
    assert status == 200
    assert body["settings"]["theme"] == "dark"
    status, body = get_json(port, "/api/status")
    assert status == 200
    assert body["height"] == 0


# --------------------------------------------------------------- request bounds


def test_an_oversized_body_is_refused_before_it_is_read(served):
    """The audit sent a 20 MiB body to an unknown route and the server read all of it."""
    port, _node, _server = served
    lines = request_head(
        port,
        "POST",
        "/api/settings",
        {"Content-Type": "application/json", "Content-Length": str(20 * 1024 * 1024)},
    )
    started = time.monotonic()
    reply = raw_exchange(port, ("\r\n".join(lines) + "\r\n\r\n").encode())
    elapsed = time.monotonic() - started
    assert status_of(reply) == 413, reply[:200]
    assert elapsed < 3.0, f"the server waited {elapsed:.1f}s on a body it refused"
    assert elapsed < REQUEST_TIMEOUT


def test_an_unknown_route_cannot_force_a_large_read(served):
    port, _node, _server = served
    lines = request_head(
        port,
        "POST",
        "/api/nope",
        {"Content-Type": "application/json", "Content-Length": str(MAX_REQUEST_BODY + 1)},
    )
    reply = raw_exchange(port, ("\r\n".join(lines) + "\r\n\r\n").encode())
    assert status_of(reply) == 413, reply[:200]


def test_a_negative_content_length_is_refused(served):
    """`rfile.read(-1)` used to read until EOF; a negative length is not a body length."""
    port, _node, _server = served
    lines = request_head(
        port, "POST", "/api/settings", {"Content-Type": "application/json", "Content-Length": "-1"}
    )
    reply = raw_exchange(port, ("\r\n".join(lines) + "\r\n\r\n").encode())
    assert status_of(reply) == 400, reply[:200]


def test_a_post_without_content_length_is_refused(served):
    port, _node, _server = served
    lines = request_head(port, "POST", "/api/settings", {"Content-Type": "application/json"})
    reply = raw_exchange(port, ("\r\n".join(lines) + "\r\n\r\n").encode())
    assert status_of(reply) == 411, reply[:200]


def test_a_body_that_never_arrives_releases_the_worker(tmp_path):
    """Slowloris: a promised body that is never sent must not hold a thread indefinitely."""
    node = Node(data_dir=tmp_path, persist=True, peers=[])
    handler = type("ImpatientHandler", (Handler,), {"node": node, "timeout": 0.4})
    server = BoundedThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        port = server.server_address[1]
        lines = request_head(
            port,
            "POST",
            "/api/settings",
            {"Content-Type": "application/json", "Content-Length": "100"},
        )
        started = time.monotonic()
        reply = raw_exchange(
            port, ("\r\n".join(lines) + "\r\n\r\n").encode() + b"{", timeout=5.0
        )
        elapsed = time.monotonic() - started
        assert status_of(reply) == 408, reply[:200]
        assert elapsed < 5.0, "the handler thread was held by a body that never arrived"
    finally:
        server.shutdown()
        server.server_close()


def test_concurrent_connections_are_capped(tmp_path):
    """A handful of half-open connections must not become an unbounded number of threads."""
    node = Node(data_dir=tmp_path, persist=True, peers=[])
    server, _node = start_server(node, max_connections=2)
    port = server.server_address[1]
    held = []
    try:
        # Two idle connections occupy the cap (they hold their slots until the timeout).
        for _ in range(2):
            held.append(socket.create_connection(("127.0.0.1", port), timeout=5.0))
        time.sleep(0.3)
        with socket.create_connection(("127.0.0.1", port), timeout=5.0) as extra:
            extra.sendall(
                (f"GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n").encode()
            )
            try:
                reply = extra.recv(4096)
            except OSError:
                reply = b""
        assert reply == b"", f"a connection beyond the cap was served: {reply[:100]!r}"

        # Closing the held sockets releases their slots; the server accepts again.
        for connection in held:
            connection.close()
        held = []
        deadline = time.monotonic() + 5.0
        status = None
        while time.monotonic() < deadline:
            try:
                status = status_of(raw_get(port, "/api/status"))
            except OSError:
                status = None
            if status == 200:
                break
            time.sleep(0.1)
        assert status == 200, "the server did not recover after a connection was released"
    finally:
        for connection in held:
            connection.close()
        server.shutdown()
        server.server_close()


# ------------------------------------------------------- DNS rebinding (Host check)


def test_a_rebinding_host_header_cannot_read_the_api(served):
    """A rebinding page reaches the loopback listener with an attacker Host header."""
    port, _node, _server = served
    reply = raw_get(port, "/api/status", host="evil.example")
    assert status_of(reply) == 403, reply[:200]
    assert b'"height"' not in reply, "the loopback API answered a rebinding Host header"


def test_a_rebinding_host_header_cannot_write_the_api(served):
    port, node, _server = served
    reply = raw_post(
        port,
        "/api/settings",
        {"theme": "light"},
        {"Content-Type": "application/json"},
        host="evil.example",
    )
    assert status_of(reply) == 403, reply[:200]
    assert node.settings == {}


def test_a_loopback_host_name_is_accepted(served):
    """The guard must not break the ordinary localhost aliases."""
    port, _node, _server = served
    reply = raw_get(port, "/api/status", host=f"localhost:{port}")
    assert status_of(reply) == 200, reply[:200]
