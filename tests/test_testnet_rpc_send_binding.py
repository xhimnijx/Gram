"""PLAN A-2: `/api/send` is unreachable from any deployment not bound to loopback.

The earlier hardening pass (``tests/test_testnet_rpc_hardening.py``) refused cross-origin
state changes -- Origin, Sec-Fetch-Site, a foreign Host header and a non-JSON Content-Type --
but it left the deployment question open: a node started with ``--host 0.0.0.0`` served the
unauthenticated spend route to the whole network, and the CSRF checks do not apply to a
non-browser caller such as ``curl``. The rule implemented here is that ``/api/send`` is
served only by a listener whose socket is actually bound to a loopback address; anything
else refuses the route before reading a body or signing anything.

It is a policy, not an opt-in flag. The risk is theft of the node's wallet and the API has no
authentication to opt into, so a flag that re-enables the route would be the vulnerability.

These tests exercise the decision three ways: the pure predicate, a real wildcard-bound
socket (a local caller is refused too -- this is a property of the deployment, not of who
connects), and the loopback control where the route must still work.
"""

import json
import socket
import threading
import time
import urllib.error
import urllib.request

import pytest

from radix_testnet import node as N


# --------------------------------------------------------------------- helpers


def start_server(host, node):
    server, node = N.make_server(host, 0, node=node)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


@pytest.fixture
def wildcard(tmp_path):
    """A node whose HTTP listener is bound to every interface, reached over loopback."""
    node = N.Node(data_dir=tmp_path, persist=True, peers=[])
    server = start_server("0.0.0.0", node)
    try:
        yield server.server_address[1], node, tmp_path
    finally:
        server.shutdown()
        server.server_close()


@pytest.fixture
def loopback(tmp_path):
    node = N.Node(data_dir=tmp_path, persist=True, peers=[])
    server = start_server("127.0.0.1", node)
    try:
        yield server.server_address[1], node, tmp_path
    finally:
        server.shutdown()
        server.server_close()


def async_json(port, path, payload=None, headers=None):
    """A GET (payload None) or JSON POST, returning (status, decoded body) even on refusal."""
    data = None if payload is None else json.dumps(payload).encode()
    request = urllib.request.Request(
        f"http://127.0.0.1:{port}{path}",
        data=data,
        headers={
            **({"Content-Type": "application/json"} if data else {}),
            **(headers or {}),
        },
        method="POST" if data is not None else "GET",
    )
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            return response.status, json.loads(response.read())
    except urllib.error.HTTPError as error:
        return error.code, json.loads(error.read())


# ------------------------------------------------------- the rule, without a socket


@pytest.mark.parametrize(
    "bound",
    ["127.0.0.1", "127.0.0.2", "::1", "localhost", "[::1]", "::ffff:127.0.0.1"],
)
def test_a_loopback_bind_address_keeps_the_route(bound):
    assert N.is_loopback_bind(bound) is True
    assert N.send_route_refusal((bound, 8642)) is None


@pytest.mark.parametrize(
    "bound",
    [
        "0.0.0.0",           # wildcard IPv4
        "::",                # wildcard IPv6
        "",                  # empty host == every interface to bind()
        "192.168.1.10",      # LAN
        "10.0.0.5",          # private network
        "100.101.102.103",   # what the Tailscale deployment in DEPLOY.md uses
        "8.8.8.8",           # public
        "node.example",      # a name could resolve anywhere, so fail closed
        "localhost.example", # a lookalike is not loopback
    ],
)
def test_a_non_loopback_bind_address_disables_the_route(bound):
    assert N.is_loopback_bind(bound) is False
    refusal = N.send_route_refusal((bound, 8642))
    assert refusal is not None, f"{bound!r} was treated as a loopback listener"
    assert "/api/send" in refusal
    assert "loopback" in refusal
    assert "disabled" in refusal


@pytest.mark.parametrize("address", [None, (), [], object()])
def test_an_unreadable_bind_address_fails_closed(address):
    """A server that cannot prove its address is loopback must not get the route."""
    assert N.send_route_refusal(address) is not None


# ---------------------------------------------------- the rule, over a real socket


def test_a_wildcard_bound_node_reports_send_as_disabled(wildcard):
    port, _node, _tmp = wildcard

    status, body = async_json(port, "/api/status")

    assert status == 200
    assert body["rpc"]["bind"] == "0.0.0.0"
    assert body["rpc"]["send"]["enabled"] is False
    assert "loopback" in body["rpc"]["send"]["refusal"]


def test_the_spend_route_is_refused_on_a_wildcard_bound_node(wildcard):
    """Bound to 0.0.0.0, the route is gone even for a caller from 127.0.0.1.

    That is the point of checking the deployment rather than the peer address: the listener
    is reachable from the network, so a local request proves nothing about who else can call.
    """
    port, node, _tmp = wildcard

    status, body = async_json(
        port, "/api/send", {"to": "gram1whatever", "amount": 1, "fee": 1}
    )

    assert status == 403, body
    assert "/api/send" in body["error"]
    assert "loopback" in body["error"]
    assert node.chain.mempool == {}, "a refused request still put a spend in the mempool"


def test_a_query_string_does_not_bypass_the_refusal(wildcard):
    port, _node, _tmp = wildcard
    status, body = async_json(
        port, "/api/send?bypass=1", {"to": "gram1whatever", "amount": 1, "fee": 1}
    )
    assert status == 403, body


def test_browser_headers_cannot_re_enable_the_route(wildcard):
    """A same-origin-looking request is still refused: this is not a CSRF decision."""
    port, _node, _tmp = wildcard
    status, _body = async_json(
        port,
        "/api/send",
        {"to": "gram1whatever", "amount": 1, "fee": 1},
        headers={
            "Origin": f"http://127.0.0.1:{port}",
            "Sec-Fetch-Site": "same-origin",
        },
    )
    assert status == 403


def test_a_refused_spend_does_not_read_the_request_body(wildcard):
    """The refusal precedes body handling: a promised body that never arrives gets 403, not 408.

    The old route would read a bounded body and only then run checks; a network caller should
    not be able to make the node read anything at all on a spend route it cannot use.
    """
    port, _node, _tmp = wildcard
    started = time.monotonic()
    with socket.create_connection(("127.0.0.1", port), timeout=10) as connection:
        connection.sendall(
            b"POST /api/send HTTP/1.1\r\n"
            + f"Host: 127.0.0.1:{port}\r\n".encode()
            + b"Content-Type: application/json\r\n"
            + b"Content-Length: 100000\r\n"
            + b"Connection: close\r\n\r\n"
        )
        reply = b""
        while True:
            chunk = connection.recv(65536)
            if not chunk:
                break
            reply += chunk
    elapsed = time.monotonic() - started

    assert reply.split(b" ", 2)[1] == b"403", reply[:200]
    assert elapsed < 5.0, "the handler waited on a body it was always going to refuse"
    assert time.monotonic() - started < N.REQUEST_TIMEOUT


def test_a_loopback_bound_node_still_serves_the_route(loopback):
    """The control: on 127.0.0.1 the route is reached (and refuses its own bad input)."""
    port, node, _tmp = loopback

    status, body = async_json(port, "/api/status")
    assert status == 200
    assert body["rpc"]["send"] == {"enabled": True, "refusal": None}

    # A zero amount fails inside `Wallet.build_spend` before any proof work. The 400 (rather
    # than the deployment 403) is what shows the route itself is reachable.
    status, body = async_json(port, "/api/send", {"to": "gram1whatever", "amount": 0, "fee": 0})
    assert status == 400, body
    assert "amount must be positive" in body["error"]
    assert node.chain.mempool == {}


# -------------------------------------------------------------- startup remains loud


def test_a_network_bind_logs_why_send_is_disabled(tmp_path):
    node = N.Node(data_dir=tmp_path, persist=True, peers=[])
    server, _node = N.make_server("0.0.0.0", 0, node=node)
    server.server_close()

    events = [
        json.loads(line) for line in (tmp_path / "node.log").read_text(encoding="utf-8").splitlines()
    ]
    disabled = [event for event in events if event["event"] == "rpc.send_disabled"]
    assert disabled, "a network bind did not record that /api/send is disabled"
    assert disabled[-1]["route"] == "/api/send"
    assert disabled[-1]["bind"] == "0.0.0.0"
    assert "loopback" in disabled[-1]["reason"]


def test_a_loopback_bind_does_not_log_the_disabled_warning(tmp_path):
    node = N.Node(data_dir=tmp_path, persist=True, peers=[])
    server, _node = N.make_server("127.0.0.1", 0, node=node)
    server.server_close()

    events = [
        json.loads(line) for line in (tmp_path / "node.log").read_text(encoding="utf-8").splitlines()
    ]
    assert not [event for event in events if event["event"] == "rpc.send_disabled"]


def _stop_serve_immediately(monkeypatch):
    """Make `serve()` return as if Ctrl+C had been pressed before the blocking loop."""

    def fake_serve_forever(_self):
        raise KeyboardInterrupt

    monkeypatch.setattr(N.BoundedThreadingHTTPServer, "serve_forever", fake_serve_forever)


def test_the_node_launcher_prints_a_warning_for_a_network_bind(tmp_path, monkeypatch, capsys):
    """The operator must be told at startup, not only by a later refusal from the GUI/CLI."""
    _stop_serve_immediately(monkeypatch)
    node = N.Node(data_dir=tmp_path, persist=True, peers=[])

    N.serve(host="0.0.0.0", port=0, node=node, p2p_port=0)

    printed = capsys.readouterr().out
    assert "WARNING" in printed
    assert "/api/send is DISABLED" in printed
    assert "loopback" in printed


def test_the_node_launcher_says_nothing_about_a_loopback_bind(tmp_path, monkeypatch, capsys):
    _stop_serve_immediately(monkeypatch)
    node = N.Node(data_dir=tmp_path, persist=True, peers=[])

    N.serve(host="127.0.0.1", port=0, node=node, p2p_port=0)

    assert "/api/send is DISABLED" not in capsys.readouterr().out
