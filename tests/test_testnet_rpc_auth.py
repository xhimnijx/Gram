"""PLAN A-1: the versioned RPC authenticates, and an unauthenticated caller cannot use it.

`/rpc/v1` is the external contract (docs/RPC.md). These tests pin the auth half of it:

* the contract descriptor is the only route answered without a credential, and it carries
  no chain/wallet/mempool data;
* every other route answers 401 without a usable `Authorization: Bearer` header, and 503
  when the operator has configured no token at all (fail closed, never "serve it anyway");
* the token is re-read per request, so rotation is a file edit rather than a restart;
* the token never lands in a URL and never lands in a log line;
* a malformed `rpc.json` or token file refuses to start instead of silently disabling auth;
* the A-2 rule for the legacy `/api/send` is unchanged, and the *authenticated*
  `/rpc/v1/send` is reachable on a network bind -- the explicit A-1 decision.

`tests/test_testnet_rpc_send_binding.py` and `tests/test_testnet_rpc_hardening.py` remain
the authority for the unversioned surface; nothing here relaxes them.
"""

import json
import os
import socket
import time

import pytest

import rpc_support
from radix_testnet import node as N


# ----------------------------------------------------------------------- fixtures


@pytest.fixture
def authed(tmp_path):
    """A node with a token configured: the normal deployment."""
    rpc_support.configure_token(tmp_path)
    node = rpc_support.node_in(tmp_path)
    with rpc_support.served(node) as (server, node):
        yield server, node


@pytest.fixture
def open_node(tmp_path):
    """A node with no token configured: loopback GUI use only, the RPC fails closed."""
    node = rpc_support.node_in(tmp_path)
    with rpc_support.served(node) as (server, node):
        yield server, node


def error_code(body) -> str:
    assert isinstance(body, dict), body
    assert isinstance(body.get("error"), dict), body
    return body["error"]["code"]


def assert_no_data(body) -> None:
    """The descriptor and every refusal must not leak chain or wallet state."""
    text = json.dumps(body)
    for leaked in ("faucet", "mempool\"", "accounts\"", "settings\"", "addressbook\""):
        assert leaked not in text, f"a refusal leaked {leaked!r}: {text[:300]}"


# ------------------------------------------------------------ the open descriptor

DATA_ROUTES = (
    "/rpc/v1/status",
    "/rpc/v1/blocks",
    "/rpc/v1/mempool",
    "/rpc/v1/history",
    "/rpc/v1/accounts",
    "/rpc/v1/addressbook",
    "/rpc/v1/settings",
)


def test_the_descriptor_is_the_only_route_without_a_token(authed):
    server, _node = authed
    status, body, headers = rpc_support.call(server, "/rpc/v1")

    assert status == 200, body
    assert headers["X-Radix-RPC-Version"] == "1"
    assert body["contract"]["name"] == N.RPC_CONTRACT
    assert body["contract"]["version"] == N.RPC_VERSION
    assert body["contract"]["path"] == "/rpc/v1"
    assert body["auth"]["configured"] is True
    # It says what is served; it does not leak any of it.
    assert "routes" in body and body["routes"]
    for leaked in ("height", "tip", "faucet", "mempool", "accounts", "settings", "addressbook"):
        assert leaked not in body, f"the descriptor leaked {leaked!r}"


def test_the_descriptor_works_before_a_token_is_configured(open_node):
    server, _node = open_node
    status, body, _headers = rpc_support.call(server, "/rpc/v1")
    assert status == 200
    assert body["auth"]["configured"] is False


# ------------------------------------------------------------- unauthenticated use


@pytest.mark.parametrize("path", DATA_ROUTES)
def test_an_unauthenticated_get_cannot_read_anything(authed, path):
    server, _node = authed
    status, body, headers = rpc_support.call(server, path)

    assert status == 401, body
    assert error_code(body) == "unauthenticated"
    assert headers["WWW-Authenticate"].startswith("Bearer")
    assert_no_data(body)


@pytest.mark.parametrize(
    "path, method, payload",
    [
        ("/rpc/v1/settings", "POST", {"theme": "light"}),
        ("/rpc/v1/addressbook", "POST", {"name": "evil", "address": "gram1evil"}),
        ("/rpc/v1/mine", "POST", {}),
        ("/rpc/v1/send", "POST", {"to": "gram1whatever", "amount": 1, "fee": 1}),
        ("/rpc/v1/tx", "POST", {"v": 1, "anchor": "00", "signatures": []}),
    ],
)
def test_an_unauthenticated_post_cannot_change_anything(authed, path, method, payload):
    server, node = authed
    node.settings = {}
    node.addressbook = []
    status, body, _headers = rpc_support.call(server, path, method=method, body=payload)

    assert status == 401, body
    assert error_code(body) == "unauthenticated"
    # Nothing happened.
    assert node.settings == {}
    assert node.addressbook == []
    assert node.chain.mempool == {}
    assert node.chain.height == 0


def test_an_unauthenticated_post_does_not_read_its_body(authed):
    """The refusal must precede body handling: no unbounded read for a caller who cannot use it."""
    server, _node = authed
    port = server.server_address[1]
    started = time.monotonic()
    with socket.create_connection(("127.0.0.1", port), timeout=10) as connection:
        connection.sendall(
            b"POST /rpc/v1/send HTTP/1.1\r\n"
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

    assert rpc_support.status_of(reply) == 401, reply[:300]
    assert elapsed < 5.0, "the handler waited on a body it was always going to refuse"


@pytest.mark.parametrize("bad", [rpc_support.TOKEN + "x", "short", "x" * 46])
def test_a_wrong_token_is_refused(authed, bad):
    server, _node = authed
    status, body, headers = rpc_support.call(server, "/rpc/v1/status", token=bad)
    assert status == 401, body
    assert error_code(body) == "invalid_token"
    assert headers["WWW-Authenticate"].startswith("Bearer")


def test_a_non_bearer_scheme_is_unauthenticated(authed):
    server, _node = authed
    status, body, _headers = rpc_support.call(
        server, "/rpc/v1/status", headers={"Authorization": "Basic dXNlcjpwYXNz"}
    )
    assert status == 401
    assert error_code(body) == "unauthenticated"


def test_the_bearer_scheme_name_is_case_insensitive(authed):
    server, _node = authed
    status, body, _headers = rpc_support.call(
        server, "/rpc/v1/status", headers={"Authorization": f"bearer {rpc_support.TOKEN}"}
    )
    assert status == 200, body


def test_a_token_in_the_query_string_is_refused(authed):
    """A URL is logged, cached and shared; the token only travels in the header."""
    server, _node = authed
    for parameter in ("token", "access_token", "api_key", "password"):
        status, body, _headers = rpc_support.call(
            server, f"/rpc/v1/status?{parameter}={rpc_support.TOKEN}"
        )
        assert status == 400, (parameter, body)
        assert error_code(body) == "token_in_url", (parameter, body)


# -------------------------------------------------------------- the authenticated use


def test_a_valid_token_gets_the_real_data(authed):
    server, _node = authed
    status, body, headers = rpc_support.call(
        server, "/rpc/v1/status", token=rpc_support.TOKEN
    )
    assert status == 200, body
    assert "height" in body and "faucet" in body
    assert body["api"]["version"] == "v1"
    assert body["api"]["contract"] == N.RPC_VERSION
    assert body["api"]["auth"]["configured"] is True
    assert body["api"]["tls"]["enabled"] is False
    assert body["rpc"]["send"]["enabled"] is True
    assert body["rpc"]["send"]["route"] == "/rpc/v1/send"
    assert headers["X-Radix-RPC-Version"] == "1"
    assert headers["X-Request-Id"]


def test_every_authenticated_read_route_answers(authed):
    server, _node = authed
    for path in DATA_ROUTES:
        status, body, _headers = rpc_support.call(server, path, token=rpc_support.TOKEN)
        assert status == 200, (path, body)


def test_the_authenticated_send_route_is_reachable(authed):
    """A zero amount fails inside the wallet, which is the proof the route was reached."""
    server, node = authed
    status, body, _headers = rpc_support.call(
        server,
        "/rpc/v1/send",
        method="POST",
        token=rpc_support.TOKEN,
        body={"to": "gram1whatever", "amount": 0, "fee": 0},
    )
    assert status == 400, body
    assert error_code(body) == "rejected"
    assert "amount must be positive" in body["error"]["message"]
    assert node.chain.mempool == {}


def test_the_a2_decision_is_made_explicit(tmp_path):
    """The A-2 rule stays for `/api/send`; the authenticated `/rpc/v1/send` is reachable.

    This is the decision A-1 records in docs/RPC.md: the legacy route has no credential, so
    the deployment rule remains its access control, and the versioned route has one, so a
    network bind is legitimate for it. Both are asserted here in one place so a reader can
    see that the second did not silently relax the first.
    """
    rpc_support.configure_token(tmp_path)
    node = rpc_support.node_in(tmp_path)
    with rpc_support.served(node, host="0.0.0.0") as (server, _node):
        legacy_status, legacy_body, _headers = rpc_support.call(
            server, "/api/send", method="POST", body={"to": "gram1x", "amount": 1, "fee": 1}
        )
        assert legacy_status == 403, legacy_body
        assert "/api/send" in legacy_body["error"]
        assert "loopback" in legacy_body["error"]

        status, body, _headers = rpc_support.call(
            server,
            "/rpc/v1/send",
            method="POST",
            token=rpc_support.TOKEN,
            body={"to": "gram1x", "amount": 0, "fee": 0},
        )
        assert status == 400, body
        assert error_code(body) == "rejected"
        assert "amount must be positive" in body["error"]["message"]


def test_a_network_bind_without_a_token_still_refuses_the_versioned_route(tmp_path):
    node = rpc_support.node_in(tmp_path)
    with rpc_support.served(node, host="0.0.0.0") as (server, _node):
        status, body, _headers = rpc_support.call(
            server,
            "/rpc/v1/send",
            method="POST",
            token=rpc_support.TOKEN,
            body={"to": "gram1x", "amount": 1, "fee": 1},
        )
        assert status == 503, body
        assert error_code(body) == "auth_not_configured"


# ------------------------------------------------------------- no token configured


def test_a_node_without_a_token_serves_no_data(open_node):
    """The missing-token case fails closed: no descriptor-only downgrade to open access."""
    server, _node = open_node
    for path in DATA_ROUTES:
        status, body, _headers = rpc_support.call(server, path, token=rpc_support.TOKEN)
        assert status == 503, (path, body)
        assert error_code(body) == "auth_not_configured"
    assert_no_data(body)


def test_the_refusal_says_how_to_configure_a_token(open_node):
    server, _node = open_node
    status, body, _headers = rpc_support.call(server, "/rpc/v1/status")
    assert status == 503
    message = body["error"]["message"].lower()
    # The operator has to be able to fix it from the refusal alone.
    assert "token" in message
    assert "rpc.json" in message or "token_file" in message


# ------------------------------------------------------------------- token rotation


def test_rotating_the_token_file_takes_effect_without_a_restart(authed, tmp_path):
    server, _node = authed
    assert rpc_support.call(server, "/rpc/v1/status", token=rpc_support.TOKEN)[0] == 200

    rpc_support.write_token_file(tmp_path, rpc_support.TOKEN_2)  # the rotation

    status, body, _headers = rpc_support.call(
        server, "/rpc/v1/status", token=rpc_support.TOKEN
    )
    assert status == 401, "the old token still worked after rotation"
    assert error_code(body) == "invalid_token"

    status, body, _headers = rpc_support.call(
        server, "/rpc/v1/status", token=rpc_support.TOKEN_2
    )
    assert status == 200, body


def test_two_tokens_overlap_during_a_rotation(authed, tmp_path):
    server, _node = authed
    rpc_support.write_token_file(tmp_path, rpc_support.TOKEN, rpc_support.TOKEN_2)
    for token in (rpc_support.TOKEN, rpc_support.TOKEN_2):
        status, body, _headers = rpc_support.call(server, "/rpc/v1/status", token=token)
        assert status == 200, (token, body)


def test_a_token_file_that_disappears_fails_closed(authed, tmp_path):
    server, _node = authed
    (tmp_path / "rpc-token").unlink()
    status, body, _headers = rpc_support.call(
        server, "/rpc/v1/status", token=rpc_support.TOKEN
    )
    assert status == 503, body
    assert error_code(body) == "auth_unavailable"


def test_an_empty_token_file_fails_closed_rather_than_authenticating_everyone(authed, tmp_path):
    server, _node = authed
    rpc_support.write_token_file(tmp_path)  # no tokens
    for token in (None, rpc_support.TOKEN, ""):
        status, body, _headers = rpc_support.call(server, "/rpc/v1/status", token=token)
        assert status in (401, 503), body
        assert status != 200


# ------------------------------------------------------------- config, and its refusals


def test_the_env_token_authenticates(tmp_path, monkeypatch):
    monkeypatch.setenv(N.RPC_TOKEN_ENV, rpc_support.TOKEN)
    node = rpc_support.node_in(tmp_path)
    assert node.rpc.auth_configured is True
    with rpc_support.served(node) as (server, _node):
        status, _body, _headers = rpc_support.call(
            server, "/rpc/v1/status", token=rpc_support.TOKEN
        )
        assert status == 200


def test_configuring_both_an_env_token_and_a_file_is_refused(tmp_path, monkeypatch):
    monkeypatch.setenv(N.RPC_TOKEN_ENV, rpc_support.TOKEN_2)
    rpc_support.configure_token(tmp_path)
    with pytest.raises(N.StateError) as error:
        rpc_support.node_in(tmp_path)
    message = str(error.value).lower()
    assert "both" in message or "one" in message


@pytest.mark.parametrize(
    "name, payload",
    [
        ("not json", None),
        ("unknown key", {"token_file": "rpc-token", "bogus": 1}),
        ("missing file", {"token_file": "no-such-token-file"}),
        ("wrong type", {"token_file": 42}),
        ("tls alone", {"tls": {"cert_file": "a.pem"}}),
        ("tls unknown key", {"tls": {"cert_file": "a.pem", "key_file": "b.pem", "x": 1}}),
    ],
)
def test_a_malformed_rpc_config_refuses_to_start(tmp_path, name, payload):
    if payload is None:
        (tmp_path / "rpc.json").write_text("{not json", encoding="utf-8")
    else:
        rpc_support.write_rpc_config(tmp_path, payload)
    with pytest.raises(N.StateError):
        rpc_support.node_in(tmp_path)


@pytest.mark.parametrize(
    "content",
    [
        "",                      # empty file
        "\n\n",                  # only blank lines
        "too-short\n",           # below the minimum length
        "a" * 31 + "\n",         # one below the minimum
        "has a space in the middle of a token\n",
        "tökén-with-unicode-characters-" + "a" * 10 + "\n",
    ],
)
def test_a_malformed_token_file_refuses_to_start(tmp_path, content):
    (tmp_path / "rpc-token").write_text(content, encoding="utf-8")
    if os.name != "nt":
        os.chmod(tmp_path / "rpc-token", 0o600)
    rpc_support.write_rpc_config(tmp_path, {"token_file": "rpc-token"})
    with pytest.raises(N.StateError):
        rpc_support.node_in(tmp_path)


@pytest.mark.skipif(os.name == "nt", reason="POSIX file modes do not exist on Windows")
def test_a_group_readable_token_file_refuses_to_start(tmp_path):
    rpc_support.write_token_file(tmp_path, rpc_support.TOKEN, mode=0o644)
    rpc_support.write_rpc_config(tmp_path, {"token_file": "rpc-token"})
    with pytest.raises(N.StateError) as error:
        rpc_support.node_in(tmp_path)
    message = str(error.value)
    assert "chmod 600" in message
    assert "rpc-token" in message


# ------------------------------------------------------------------ the log is clean


def test_the_token_never_reaches_the_log(tmp_path):
    """The log is the thing operators paste into bug reports; a token in it is a leaked token."""
    rpc_support.configure_token(tmp_path)
    node = rpc_support.node_in(tmp_path, persist=True)
    with rpc_support.served(node) as (server, _node):
        # one success, one bad token, one token-in-URL attempt
        rpc_support.call(server, "/rpc/v1/status", token=rpc_support.TOKEN)
        rpc_support.call(server, "/rpc/v1/status", token="not-the-token-" + "x" * 30)
        rpc_support.call(server, f"/rpc/v1/status?token={rpc_support.TOKEN}")

    log_text = (tmp_path / "node.log").read_text(encoding="utf-8")
    assert rpc_support.TOKEN not in log_text, "the bearer token was written to node.log"
    assert "Authorization" not in log_text
    assert "Bearer" not in log_text


def test_a_token_scope_refusal_logs_an_id_not_the_token(tmp_path, monkeypatch):
    """A rate-limit line may identify which token was used, but only by hash."""
    import hashlib

    monkeypatch.setattr(N, "RPC_TOKEN_BURST", 1)
    monkeypatch.setattr(N, "RPC_TOKEN_PER_MINUTE", 60)
    monkeypatch.setattr(N, "RPC_IP_BURST", 1000)
    monkeypatch.setattr(N, "RPC_IP_PER_MINUTE", 60000)
    rpc_support.configure_token(tmp_path)
    node = rpc_support.node_in(tmp_path, persist=True)
    with rpc_support.served(node) as (server, _node):
        call = rpc_support.call
        assert call(server, "/rpc/v1/status", token=rpc_support.TOKEN)[0] == 200
        assert call(server, "/rpc/v1/status", token=rpc_support.TOKEN)[0] == 429

    events = [
        json.loads(line)
        for line in (tmp_path / "node.log").read_text(encoding="utf-8").splitlines()
    ]
    throttled = [event for event in events if event["event"] == "rpc.rate_limited"]
    assert throttled, "a token-scope refusal was not logged"
    token_id = hashlib.sha256(rpc_support.TOKEN.encode()).hexdigest()[:16]
    assert throttled[-1]["token_id"] == token_id
    log_text = (tmp_path / "node.log").read_text(encoding="utf-8")
    assert rpc_support.TOKEN not in log_text
