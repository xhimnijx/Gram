"""PLAN A-1: the shipped CLI speaks the authenticated, versioned contract.

`docs/CLI.md` maps the unversioned `/api` surface to commands. With `--token-file` (or
`RADIX_RPC_TOKEN`) every command switches to `/rpc/v1`: same command, same output shape,
but the request carries `Authorization: Bearer ...` and uses the versioned path. Without a
token the CLI is byte-for-byte the legacy client it always was -- `tests/test_testnet_cli.py`
is the authority for that, and it must keep passing unchanged.

Two CLI rules are asserted here because they are security properties, not conveniences:
the token never goes into a URL, and the CLI refuses to send a token over cleartext HTTP to
a non-loopback host.
"""

import json

import pytest

import radix_testnet.cli as cli
import rpc_support
from radix_testnet import TESTNET_BANNER
from radix_testnet import node as N


@pytest.fixture(autouse=True)
def restore_prover_backend():
    from radix_testnet import prover

    before = prover.BACKEND
    try:
        yield
    finally:
        prover.BACKEND = before


@pytest.fixture
def token_file(tmp_path):
    return rpc_support.write_token_file(tmp_path, rpc_support.TOKEN)


@pytest.fixture
def authed_node(tmp_path):
    rpc_support.configure_token(tmp_path)
    node = rpc_support.node_in(tmp_path)
    with rpc_support.served(node) as (server, node):
        yield rpc_support.base_url(server), node


def run(capsys, *arguments):
    code = cli.main(["--backend", "python", *arguments])
    captured = capsys.readouterr()
    return code, captured.out.split(TESTNET_BANNER, 1)[-1].strip(), captured.err


def payload_of(output):
    return json.loads(output[output.index("{"):])


def test_the_cli_and_the_node_agree_on_the_token_variable_name():
    """`cli.py` spells the name itself (to avoid importing the node for a variable name)."""
    assert cli.RPC_TOKEN_ENV == N.RPC_TOKEN_ENV


# ------------------------------------------------------- the switch in the behaviour


def test_a_token_file_switches_the_cli_to_the_versioned_contract(authed_node, token_file, capsys):
    base, _node = authed_node
    code, output, _ = run(capsys, "--url", base, "--token-file", str(token_file), "--json", "status")

    assert code == 0
    payload = payload_of(output)
    # The `api` block exists only on /rpc/v1/status: this proves the CLI used the versioned path.
    assert payload["api"]["version"] == "v1"
    assert payload["api"]["auth"]["configured"] is True


def test_the_environment_token_works_too(authed_node, monkeypatch, capsys):
    base, _node = authed_node
    monkeypatch.setenv(N.RPC_TOKEN_ENV, rpc_support.TOKEN)
    code, output, _ = run(capsys, "--url", base, "--json", "status")
    assert code == 0
    assert payload_of(output)["api"]["version"] == "v1"


def test_the_token_file_flag_wins_over_the_environment(authed_node, token_file, monkeypatch, capsys):
    base, _node = authed_node
    monkeypatch.setenv(N.RPC_TOKEN_ENV, "wrong-token-" + "x" * 30)
    code, _output, _ = run(capsys, "--url", base, "--token-file", str(token_file), "status")
    assert code == 0


def test_a_wrong_token_is_reported_as_a_refusal(authed_node, tmp_path, capsys):
    base, _node = authed_node
    wrong = rpc_support.write_token_file(tmp_path, "wrong-token-" + "x" * 30, name="wrong-token")
    with pytest.raises(SystemExit) as error:
        run(capsys, "--url", base, "--token-file", str(wrong), "status")
    message = str(error.value)
    assert "refused" in message
    assert "token" in message


def test_a_node_without_a_token_explains_the_configuration(open_node, token_file, capsys):
    base, _node = open_node
    with pytest.raises(SystemExit) as error:
        run(capsys, "--url", base, "--token-file", str(token_file), "status")
    message = str(error.value)
    assert "refused" in message
    assert "token" in message


@pytest.fixture
def open_node(tmp_path):
    node = rpc_support.node_in(tmp_path)
    with rpc_support.served(node) as (server, node):
        yield rpc_support.base_url(server), node


# -------------------------------------------------------------- the URL is not a place


class _Reply:
    def __init__(self, payload):
        self._payload = payload

    def read(self):
        return json.dumps(self._payload).encode()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def test_the_token_travels_in_the_authorization_header_not_the_url(
    token_file, monkeypatch, capsys
):
    seen = {}

    def fake_urlopen(request, timeout=None, **_kwargs):
        seen["url"] = request.full_url
        seen["headers"] = dict(request.header_items())
        # A complete-enough /rpc/v1/status payload for command_status to render.
        return _Reply(
            {
                "height": 0,
                "tip": "00",
                "mempool": 0,
                "outputs": 0,
                "pool": 0,
                "faucet": {"balance": 0, "notes": 0, "address": "a", "full_address": "b"},
                "backend": "python",
                "parameters": {"q": 1, "depth": 2, "ring": 1024, "tag_rows": 1},
                "api": {"version": "v1", "contract": 1, "auth": {"configured": True}},
            }
        )

    monkeypatch.setattr(cli.urllib.request, "urlopen", fake_urlopen)
    code, _output, _ = run(
        capsys, "--url", "http://127.0.0.1:8642", "--token-file", str(token_file), "status"
    )

    assert code == 0
    assert seen["url"] == "http://127.0.0.1:8642/rpc/v1/status"
    assert rpc_support.TOKEN not in seen["url"]
    assert "token" not in seen["url"].lower()
    authorization = {name.lower(): value for name, value in seen["headers"].items()}
    assert authorization["authorization"] == f"Bearer {rpc_support.TOKEN}"


def test_a_cleartext_remote_url_is_refused_before_any_request(token_file, monkeypatch, capsys):
    def explode(*_args, **_kwargs):  # pragma: no cover - it must not be reached
        raise AssertionError("the CLI sent a token over cleartext HTTP to a remote host")

    monkeypatch.setattr(cli.urllib.request, "urlopen", explode)
    with pytest.raises(SystemExit) as error:
        run(capsys, "--url", "http://10.1.2.3:8642", "--token-file", str(token_file), "status")

    message = str(error.value).lower()
    assert "https" in message
    assert "token" in message


def test_the_local_cleartext_url_is_allowed(authed_node, token_file, capsys):
    """Loopback is the one place a plaintext token is acceptable; the GUI already runs there."""
    base, _node = authed_node
    assert base.startswith("http://127.0.0.1:")
    code, _output, _ = run(capsys, "--url", base, "--token-file", str(token_file), "status")
    assert code == 0


# ------------------------------------------------------------------ token file checks


def test_a_missing_token_file_is_refused(tmp_path, authed_node, capsys):
    base, _node = authed_node
    with pytest.raises(SystemExit) as error:
        run(capsys, "--url", base, "--token-file", str(tmp_path / "nope"), "status")
    assert "token" in str(error.value).lower()


def test_an_empty_token_file_is_refused(tmp_path, authed_node, capsys):
    base, _node = authed_node
    empty = tmp_path / "empty-token"
    empty.write_text("", encoding="utf-8")
    with pytest.raises(SystemExit) as error:
        run(capsys, "--url", base, "--token-file", str(empty), "status")
    assert "token" in str(error.value).lower()


# ------------------------------------------------------------------- pagination passthrough


def test_limit_and_cursor_are_sent_to_the_versioned_route(token_file, monkeypatch, capsys):
    seen = {}

    def fake_urlopen(request, timeout=None, **_kwargs):
        seen["url"] = request.full_url
        return _Reply(
            {"blocks": [], "page": {"limit": 2, "count": 0, "has_more": False,
                                    "next_cursor": None, "max_limit": 200}}
        )

    monkeypatch.setattr(cli.urllib.request, "urlopen", fake_urlopen)
    code, _output, _ = run(
        capsys,
        "--url",
        "http://127.0.0.1:8642",
        "--token-file",
        str(token_file),
        "blocks",
        "--limit",
        "2",
        "--cursor",
        "abc",
    )

    assert code == 0
    parsed = rpc_support.query(seen["url"])
    assert rpc_support.path_of(seen["url"]) == "/rpc/v1/blocks"
    assert parsed["limit"] == "2"
    assert parsed["cursor"] == "abc"


def test_a_cursor_without_a_token_is_refused(monkeypatch, capsys):
    def explode(*_args, **_kwargs):  # pragma: no cover - it must not be reached
        raise AssertionError("a cursor was sent to the unversioned /api surface")

    monkeypatch.setattr(cli.urllib.request, "urlopen", explode)
    with pytest.raises(SystemExit) as error:
        run(capsys, "--url", "http://127.0.0.1:8642", "blocks", "--cursor", "abc")
    message = str(error.value).lower()
    assert "--cursor" in message
    assert "token" in message


# ------------------------------------------------------------------- remote spend, via OS


def test_the_cli_can_send_to_a_network_bound_node_with_a_token(tmp_path, token_file, capsys):
    """The A-1 story end to end: authenticated remote spend is legitimate; unauthenticated is not.

    The node is bound to 0.0.0.0 (as a server on another machine would be), reached over
    loopback only because that is where the test runs. A zero amount fails inside the
    wallet on the versioned route, which proves the route was reached; the legacy route on
    the same listener is refused by the A-2 deployment rule.
    """
    rpc_support.configure_token(tmp_path)
    node = rpc_support.node_in(tmp_path)
    with rpc_support.served(node, host="0.0.0.0") as (server, _node):
        base = rpc_support.base_url(server)
        with pytest.raises(SystemExit) as error:
            run(
                capsys,
                "--url",
                base,
                "--token-file",
                str(token_file),
                "send",
                "--to",
                "gramm1x",
                "--amount",
                "0",
            )
        assert "amount must be positive" in str(error.value)

        with pytest.raises(SystemExit) as error:
            run(capsys, "--url", base, "send", "--to", "gramm1x", "--amount", "1")
        assert "loopback" in str(error.value)


def test_a_throttled_request_is_refused_with_the_retry_text(tmp_path, token_file, monkeypatch, capsys):
    monkeypatch.setattr(N, "RPC_TOKEN_BURST", 1)
    monkeypatch.setattr(N, "RPC_TOKEN_PER_MINUTE", 60)
    monkeypatch.setattr(N, "RPC_IP_BURST", 1000)
    monkeypatch.setattr(N, "RPC_IP_PER_MINUTE", 60000)
    rpc_support.configure_token(tmp_path)
    node = rpc_support.node_in(tmp_path)
    with rpc_support.served(node) as (server, _node):
        base = rpc_support.base_url(server)
        assert run(capsys, "--url", base, "--token-file", str(token_file), "status")[0] == 0
        with pytest.raises(SystemExit) as error:
            run(capsys, "--url", base, "--token-file", str(token_file), "status")
    message = str(error.value).lower()
    assert "refused" in message
    assert "retry" in message
