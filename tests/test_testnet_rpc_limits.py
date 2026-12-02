"""PLAN A-1: per-token and per-IP rate limits, with a stated budget and a real 429.

The contract (docs/RPC.md section 6): two continuous token buckets, no fixed-window burst.
A refused request is never silently dropped -- it gets `429` with `Retry-After` and the
rate-limit headers, and the client can wait and retry. The tests shrink the budgets through
the module constants so the behaviour is exercised in milliseconds rather than minutes:
`make_server` reads them when it builds the server, which is the same code path an operator
gets with the shipped values.
"""

import json

import pytest

import rpc_support
from radix_testnet import node as N


def tighten(monkeypatch, *, ip_burst=None, ip_per_minute=None,
            token_burst=None, token_per_minute=None):
    """Shrink the budgets before the server is built."""
    if ip_burst is not None:
        monkeypatch.setattr(N, "RPC_IP_BURST", ip_burst)
    if ip_per_minute is not None:
        monkeypatch.setattr(N, "RPC_IP_PER_MINUTE", ip_per_minute)
    if token_burst is not None:
        monkeypatch.setattr(N, "RPC_TOKEN_BURST", token_burst)
    if token_per_minute is not None:
        monkeypatch.setattr(N, "RPC_TOKEN_PER_MINUTE", token_per_minute)


@pytest.fixture
def authed_server(tmp_path, monkeypatch):
    """A token-configured node with generous IP limits by default."""
    tighten(monkeypatch, ip_burst=1000, ip_per_minute=60000)
    rpc_support.configure_token(tmp_path)
    node = rpc_support.node_in(tmp_path)
    with rpc_support.served(node) as (server, node):
        yield server, node


def error_code(body) -> str:
    assert isinstance(body.get("error"), dict), body
    return body["error"]["code"]


def test_the_descriptor_states_the_rate_limit_budget(authed_server):
    server, _node = authed_server
    _status, body, _headers = rpc_support.call(server, "/rpc/v1")
    rate = body["limits"]["rate"]
    assert rate["ip"]["burst"] == N.RPC_IP_BURST
    assert rate["ip"]["per_minute"] == N.RPC_IP_PER_MINUTE
    assert rate["token"]["burst"] == N.RPC_TOKEN_BURST
    assert rate["token"]["per_minute"] == N.RPC_TOKEN_PER_MINUTE


def test_an_authenticated_response_reports_the_token_budget(authed_server):
    server, _node = authed_server
    status, _body, headers = rpc_support.call(
        server, "/rpc/v1/status", token=rpc_support.TOKEN
    )
    assert status == 200
    assert headers["RateLimit-Scope"] == "token"
    assert headers["RateLimit-Limit"] == str(N.RPC_TOKEN_PER_MINUTE)
    assert headers["RateLimit-Policy"] == f"{N.RPC_TOKEN_PER_MINUTE};w=60"
    first = int(headers["RateLimit-Remaining"])

    _status, _body, headers = rpc_support.call(
        server, "/rpc/v1/status", token=rpc_support.TOKEN
    )
    assert int(headers["RateLimit-Remaining"]) < first, "the budget did not decrease"


def test_an_unauthenticated_request_reports_the_ip_budget(authed_server):
    server, _node = authed_server
    status, _body, headers = rpc_support.call(server, "/rpc/v1/status")
    assert status == 401
    assert headers["RateLimit-Scope"] == "ip"
    assert headers["RateLimit-Limit"] == str(N.RPC_IP_PER_MINUTE)


def test_exceeding_the_token_budget_refuses_with_429_and_a_retry_after(
    tmp_path, monkeypatch
):
    tighten(monkeypatch, token_burst=2, token_per_minute=60)
    rpc_support.configure_token(tmp_path)
    node = rpc_support.node_in(tmp_path)
    with rpc_support.served(node) as (server, _node):
        for _ in range(2):
            assert rpc_support.call(
                server, "/rpc/v1/status", token=rpc_support.TOKEN
            )[0] == 200

        status, body, headers = rpc_support.call(
            server, "/rpc/v1/status", token=rpc_support.TOKEN
        )

    assert status == 429, body
    assert error_code(body) == "rate_limited"
    assert headers["RateLimit-Scope"] == "token"
    assert headers["RateLimit-Remaining"] == "0"
    retry_after = int(headers["Retry-After"])
    assert retry_after >= 1
    assert body["error"]["retry_after"] == retry_after
    assert f"{retry_after} s" in body["error"]["message"]


def test_the_refusal_is_a_response_not_a_silent_drop(tmp_path, monkeypatch):
    """A count of replies, not just of successful ones: a 429 must arrive as an HTTP reply."""
    tighten(monkeypatch, token_burst=1, token_per_minute=60)
    rpc_support.configure_token(tmp_path)
    node = rpc_support.node_in(tmp_path)
    with rpc_support.served(node) as (server, _node):
        statuses = [
            rpc_support.call(server, "/rpc/v1/status", token=rpc_support.TOKEN)[0]
            for _ in range(3)
        ]
    assert statuses[0] == 200
    assert statuses[1] == 429 and statuses[2] == 429


def test_a_throttled_client_that_waits_is_served_again(tmp_path, monkeypatch):
    # One token a second: two back-to-back loopback requests cannot refill the bucket, so the
    # denial is certain; after a sleep longer than the refill interval the client is served.
    tighten(monkeypatch, token_burst=1, token_per_minute=60)
    rpc_support.configure_token(tmp_path)
    node = rpc_support.node_in(tmp_path)
    with rpc_support.served(node) as (server, _node):
        assert rpc_support.call(
            server, "/rpc/v1/status", token=rpc_support.TOKEN
        )[0] == 200
        assert rpc_support.call(
            server, "/rpc/v1/status", token=rpc_support.TOKEN
        )[0] == 429
        import time

        time.sleep(1.1)
        status, body, _headers = rpc_support.call(
            server, "/rpc/v1/status", token=rpc_support.TOKEN
        )
    assert status == 200, body


def test_the_ip_budget_bounds_an_unauthenticated_flood(tmp_path, monkeypatch):
    """401 attempts must cost something, or a token-guessing loop is free."""
    tighten(monkeypatch, ip_burst=2, ip_per_minute=60)
    rpc_support.configure_token(tmp_path)
    node = rpc_support.node_in(tmp_path)
    with rpc_support.served(node) as (server, _node):
        for _ in range(2):
            assert rpc_support.call(server, "/rpc/v1/status")[0] == 401
        status, body, headers = rpc_support.call(server, "/rpc/v1/status")

    assert status == 429, body
    assert error_code(body) == "rate_limited"
    assert headers["RateLimit-Scope"] == "ip"


def test_each_token_has_its_own_budget(tmp_path, monkeypatch):
    tighten(monkeypatch, token_burst=1, token_per_minute=60)
    rpc_support.configure_token(tmp_path, rpc_support.TOKEN, rpc_support.TOKEN_2)
    node = rpc_support.node_in(tmp_path)
    with rpc_support.served(node) as (server, _node):
        assert rpc_support.call(
            server, "/rpc/v1/status", token=rpc_support.TOKEN
        )[0] == 200
        assert rpc_support.call(
            server, "/rpc/v1/status", token=rpc_support.TOKEN
        )[0] == 429
        # The other token is a different principal with its own budget.
        status, body, _headers = rpc_support.call(
            server, "/rpc/v1/status", token=rpc_support.TOKEN_2
        )
    assert status == 200, body


def test_a_throttled_write_does_not_change_state(tmp_path, monkeypatch):
    tighten(monkeypatch, token_burst=1, token_per_minute=60)
    rpc_support.configure_token(tmp_path)
    node = rpc_support.node_in(tmp_path)
    with rpc_support.served(node) as (server, _node):
        status, body, _headers = rpc_support.call(
            server,
            "/rpc/v1/settings",
            method="POST",
            token=rpc_support.TOKEN,
            body={"theme": "dark"},
        )
        assert status == 200, body
        assert node.settings["theme"] == "dark"

        status, body, _headers = rpc_support.call(
            server,
            "/rpc/v1/settings",
            method="POST",
            token=rpc_support.TOKEN,
            body={"theme": "light"},
        )
        assert status == 429, body
    assert node.settings["theme"] == "dark", "a throttled request still changed state"


def test_only_the_first_denial_in_a_burst_is_logged(tmp_path, monkeypatch):
    """An attacker must not be able to turn the limiter into a log amplifier."""
    tighten(monkeypatch, token_burst=1, token_per_minute=60)
    rpc_support.configure_token(tmp_path)
    node = rpc_support.node_in(tmp_path, persist=True)
    with rpc_support.served(node) as (server, _node):
        for _ in range(4):
            rpc_support.call(server, "/rpc/v1/status", token=rpc_support.TOKEN)

    events = [
        json.loads(line)
        for line in (tmp_path / "node.log").read_text(encoding="utf-8").splitlines()
    ]
    denied = [
        event
        for event in events
        if event["event"] == "rpc.rate_limited" and event.get("scope") == "token"
    ]
    assert len(denied) == 1, f"every refusal was logged ({len(denied)} lines)"
    assert denied[0]["first_denial"] is True


def test_the_limiter_tracks_a_bounded_number_of_buckets():
    """An attacker-chosen source address must not grow the table without limit."""
    limiter = N._RateLimiter(burst=1, per_minute=60, max_keys=8)
    for index in range(100):
        limiter.check(f"client-{index}")
    assert limiter.tracked_keys <= 8


def test_the_limiter_refills_at_the_stated_rate():
    import time

    limiter = N._RateLimiter(burst=1, per_minute=600)  # 10 tokens a second
    assert limiter.check("client").allowed is True
    assert limiter.check("client").allowed is False
    time.sleep(0.15)
    assert limiter.check("client").allowed is True


def test_a_denied_decision_reports_a_whole_second_retry():
    limiter = N._RateLimiter(burst=1, per_minute=60)  # one token a second
    limiter.check("client")
    decision = limiter.check("client")
    assert decision.allowed is False
    assert decision.retry_after >= 1
    assert decision.remaining == 0
