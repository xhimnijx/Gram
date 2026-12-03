"""PLAN A-1: the contract is versioned, discoverable, and a deprecated route says so.

docs/RPC.md section 2: the version is in the path (`/rpc/v1`), every reply carries
`X-Radix-RPC-Version`, `GET /rpc/v1` lists what is served, an unknown version lists the
served versions instead of returning a bare 404, and `/rpc/v0` is the deprecated alias of
the unversioned `/api` surface -- it keeps answering, with `Deprecation` and `Link` headers.

These tests also keep the document and the route table from drifting apart.
"""

import json
import pathlib

import pytest

import rpc_support
from radix_testnet import node as N

REPO = pathlib.Path(__file__).resolve().parent.parent
RPC_DOC = REPO / "docs" / "RPC.md"
CLI_DOC = REPO / "docs" / "CLI.md"


@pytest.fixture
def client(tmp_path):
    rpc_support.configure_token(tmp_path)
    node = rpc_support.node_in(tmp_path)
    with rpc_support.served(node) as (server, node):
        yield server, node


@pytest.fixture
def wildcard_node(tmp_path):
    node = rpc_support.node_in(tmp_path)
    with rpc_support.served(node, host="0.0.0.0") as (server, node):
        yield server, node


def error_code(body) -> str:
    assert isinstance(body.get("error"), dict), body
    return body["error"]["code"]


def client_call(server, path, **kwargs):
    return rpc_support.call(server, path, token=rpc_support.TOKEN, **kwargs)


def expected_routes() -> dict:
    return {
        f"/rpc/v1{suffix}": route for suffix, route in N.RPC_V1_ROUTES.items()
    }


# ---------------------------------------------------------------- the route table


def test_the_descriptor_lists_exactly_the_route_table(client):
    server, _node = client
    status, body, _headers = rpc_support.call(server, "/rpc/v1")
    assert status == 200, body

    listed = {entry["path"]: entry for entry in body["routes"]}
    expected = expected_routes()
    assert set(listed) == set(expected)
    for path, route in expected.items():
        entry = listed[path]
        assert entry["methods"] == list(route["methods"]), path
        assert entry["auth"] is route["auth"], path
        assert entry["paginated"] is route["paginated"], path
        assert entry["purpose"] == route["purpose"], path
    required = {path for path, route in expected.items() if route["auth"]}
    optional = {path for path, route in expected.items() if not route["auth"]}
    assert set(body["auth"]["required"]) == required
    assert set(body["auth"]["optional"]) == optional


def test_the_route_table_and_the_handler_dispatch_agree(client):
    """Every listed route must actually be dispatched -- the table cannot lie about the code."""
    server, _node = client
    failures = []
    for suffix, route in N.RPC_V1_ROUTES.items():
        path = f"/rpc/v1{suffix}"
        for method in route["methods"]:
            status, body, _headers = client_call(
                server, path, method=method, body={} if method == "POST" else None
            )
            # 400/200 are both "reached the route"; 404/405/401/429/503 are not.
            if status in (401, 404, 405, 429, 503):
                failures.append((method, path, status, body))
    assert not failures, failures


# ------------------------------------------------------------------ version headers


def test_every_v1_reply_carries_the_contract_version(client):
    server, _node = client
    checks = [
        ("/rpc/v1", 200),
        ("/rpc/v1/status", 200),
        ("/rpc/v1/status/", 200),
        ("/rpc/v1/nope", 404),
        ("/rpc/v1/send", 405),
        ("/rpc/v1/does-not-exist", 404),
    ]
    for path, expected_status in checks:
        status, body, headers = client_call(server, path)
        assert status == expected_status, (path, status, body)
        assert headers["X-Radix-RPC-Version"] == str(N.RPC_VERSION), path
        assert headers["X-Request-Id"], path


def test_an_unauthenticated_refusal_carries_the_version_too(client):
    server, _node = client
    status, _body, headers = rpc_support.call(server, "/rpc/v1/status")
    assert status == 401
    assert headers["X-Radix-RPC-Version"] == str(N.RPC_VERSION)


def test_the_unversioned_api_does_not_claim_to_be_versioned(client):
    server, _node = client
    status, _body, headers = rpc_support.call(server, "/api/status")
    assert status == 200
    assert "X-Radix-RPC-Version" not in headers
    assert "Deprecation" not in headers


# --------------------------------------------------------------- unknown versions


@pytest.mark.parametrize("path", ["/rpc/v2/status", "/rpc/v1beta/status", "/rpc/"])
def test_an_unknown_version_lists_what_is_served(client, path):
    server, _node = client
    status, body, headers = rpc_support.call(server, path)
    assert status == 404, (path, body)
    assert error_code(body) == "unknown_version"
    text = json.dumps(body)
    assert "v1" in text
    assert set(body["error"]["versions"]) >= {"v1", "v0"}
    assert headers["X-Radix-RPC-Version"] == str(N.RPC_VERSION)


def test_a_wrong_path_under_v1_is_not_a_version_error(client):
    server, _node = client
    status, body, _headers = client_call(server, "/rpc/v1/no-such-route")
    assert status == 404
    assert error_code(body) == "not_found"


# ------------------------------------------------------------ the deprecated alias


def test_the_deprecated_alias_answers_the_unversioned_payload(client):
    server, _node = client
    status, deprecated_body, deprecated_headers = rpc_support.call(server, "/rpc/v0/status")
    other_status, api_body, _headers = rpc_support.call(server, "/api/status")
    assert status == other_status == 200
    assert deprecated_body == api_body, "/rpc/v0/status must be /api/status under a version name"
    assert deprecated_headers["Deprecation"] == "true"
    assert deprecated_headers["X-Radix-RPC-Version"] == "0"
    assert '</rpc/v1>; rel="successor-version"' in deprecated_headers["Link"]


def test_the_deprecated_alias_can_still_write(client):
    server, node = client
    status, body, headers = rpc_support.call(
        server, "/rpc/v0/settings", method="POST", body={"theme": "dark"}
    )
    assert status == 200, body
    assert node.settings["theme"] == "dark"
    assert headers["Deprecation"] == "true"


def test_an_unknown_deprecated_path_is_refused_but_still_says_deprecated(client):
    server, _node = client
    status, body, headers = rpc_support.call(server, "/rpc/v0/nope")
    assert status == 404, body
    assert headers["Deprecation"] == "true"


def test_the_deprecated_alias_keeps_the_a2_spend_rule(wildcard_node):
    """`/rpc/v0/send` is `/api/send`: the loopback rule still applies through the alias."""
    server, _node = wildcard_node
    status, body, _headers = rpc_support.call(
        server, "/rpc/v0/send", method="POST", body={"to": "gram1x", "amount": 1, "fee": 1}
    )
    assert status == 403, body
    assert "loopback" in body["error"]
    assert _node.chain.mempool == {}


# --------------------------------------------------------------- methods and paths


def test_a_wrong_method_is_405_with_an_allow_header(client):
    server, _node = client
    status, body, headers = client_call(server, "/rpc/v1/send")
    assert status == 405, body
    assert error_code(body) == "method_not_allowed"
    assert "POST" in headers["Allow"]

    status, body, headers = client_call(server, "/rpc/v1/status", method="POST", body={})
    assert status == 405, body
    assert "GET" in headers["Allow"]


def test_a_trailing_slash_is_tolerated(client):
    server, _node = client
    status, body, _headers = client_call(server, "/rpc/v1/status/")
    assert status == 200, body


# --------------------------------------------------------- document contract checks


def test_the_document_covers_every_route():
    assert RPC_DOC.exists(), "docs/RPC.md is the A-1 contract document"
    document = RPC_DOC.read_text(encoding="utf-8")
    for path in expected_routes():
        assert f"`{path}`" in document, f"docs/RPC.md does not document {path}"


def test_the_document_states_the_constants_the_build_enforces():
    """A contract whose numbers are only in code is not a contract a client can rely on."""
    document = RPC_DOC.read_text(encoding="utf-8")
    for value in (
        N.RPC_TOKEN_ENV,
        N.RPC_CONFIG_FILE,
        str(N.RPC_DEFAULT_LIMIT),
        str(N.RPC_MAX_LIMIT),
        str(N.RPC_MAX_CURSOR),
        str(N.RPC_IP_BURST),
        str(N.RPC_IP_PER_MINUTE),
        str(N.RPC_TOKEN_BURST),
        str(N.RPC_TOKEN_PER_MINUTE),
        str(N.RPC_TOKEN_MIN_LENGTH),
        "X-Radix-RPC-Version",
        "Retry-After",
        "rate_limited",
        "invalid_cursor",
        "token_in_url",
        "Deprecation",
    ):
        assert value in document, f"docs/RPC.md does not state {value!r}"


def test_the_cli_document_points_at_the_contract():
    document = CLI_DOC.read_text(encoding="utf-8")
    assert "docs/RPC.md" in document or "RPC.md" in document
    assert "--token-file" in document
    assert N.RPC_TOKEN_ENV in document
