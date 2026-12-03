"""PLAN A-5: every RPC action has a CLI equivalent.

`node.RPC_ENDPOINTS` is the inventory that makes this claim checkable. These tests fail if:
a route is dispatched by the handler without a table entry (or the reverse); a table entry
names a CLI command the parser does not have; a GUI-only route does not say why it is
GUI-only; or the human-facing mapping in `docs/CLI.md` stops covering a route.

The command tests drive `cli.main` against a faked `_request`, so they test the command's
arguments, output and HTTP payload without a node. One integration test then drives the real
socket, because a fake cannot catch a URL that does not exist.
"""

import argparse
import ast
import io
import json
import pathlib
import threading
import urllib.parse

import pytest

import radix_testnet.cli as cli
from radix_testnet import TESTNET_BANNER
from radix_testnet import node as N

REPO = pathlib.Path(__file__).resolve().parent.parent
NODE_SOURCE = (REPO / "radix_testnet" / "node.py").read_text(encoding="utf-8")
CLI_DOC = REPO / "docs" / "CLI.md"


# --------------------------------------------------------------- the inventory


@pytest.fixture(autouse=True)
def restore_prover_backend():
    """`cli.main` sets the process-global prover backend; leave it as it was."""
    from radix_testnet import prover

    before = prover.BACKEND
    try:
        yield
    finally:
        prover.BACKEND = before


def route_literals(function_name):
    """The path literals a Handler method dispatches on, read from the real source."""
    tree = ast.parse(NODE_SOURCE)
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) and node.name == function_name:
            return {
                item.value
                for item in ast.walk(node)
                if isinstance(item, ast.Constant)
                and isinstance(item.value, str)
                and item.value.startswith("/")
            }
    raise AssertionError(f"Handler.{function_name} not found in node.py")


def subcommands():
    parser = cli.build_parser()
    action = next(
        item for item in parser._actions if isinstance(item, argparse._SubParsersAction)
    )
    return set(action.choices)


def test_the_endpoint_table_matches_the_handler_dispatch():
    for method, function_name in (("GET", "do_GET"), ("POST", "do_POST")):
        expected = {
            path for path, endpoint in N.RPC_ENDPOINTS.items() if method in endpoint["methods"]
        }
        assert route_literals(function_name) == expected, (
            f"the {method} routes in node.py and RPC_ENDPOINTS disagree; the endpoint table "
            "must list every route the handler serves"
        )


def test_every_endpoint_declares_a_cli_command_or_a_reason_why_not():
    commands = subcommands()
    for path, endpoint in N.RPC_ENDPOINTS.items():
        assert endpoint.get("methods"), f"{path} declares no method"
        assert "cli" in endpoint, f"{path} does not say which CLI command covers it"
        if endpoint["cli"] is None:
            assert endpoint.get("why"), f"{path} is GUI-only but does not say why"
        else:
            assert endpoint["cli"] in commands, (
                f"{path} points at CLI command {endpoint['cli']!r}, which the parser does not have"
            )
            assert endpoint.get("purpose"), f"{path} has a CLI command but no purpose"


def test_the_spend_route_is_marked_loopback_only_and_has_send():
    send = N.RPC_ENDPOINTS[N.SEND_ROUTE]
    assert send["loopback_only"] is True, "the A-2 rule must be visible in the endpoint table"
    assert send["cli"] == "send"


def test_the_documented_mapping_covers_every_endpoint():
    assert CLI_DOC.exists(), "PLAN A-5 needs docs/CLI.md as the endpoint-to-command mapping"
    document = CLI_DOC.read_text(encoding="utf-8")
    missing = [path for path in N.RPC_ENDPOINTS if f"`{path}`" not in document]
    assert not missing, f"docs/CLI.md does not document: {missing}"


def test_the_documented_mapping_names_every_cli_command():
    document = CLI_DOC.read_text(encoding="utf-8")
    missing = [
        endpoint["cli"]
        for endpoint in N.RPC_ENDPOINTS.values()
        if endpoint["cli"] is not None and f"`{endpoint['cli']}`" not in document
    ]
    assert not missing, f"docs/CLI.md does not name the command(s): {sorted(set(missing))}"


# --------------------------------------------------------------- the commands

CANNED = {
    "/api/status": {
        "height": 7,
        "tip": "ab" * 32,
        "mempool": 1,
        "outputs": 9,
        "pool": 40,
        "faucet": {"balance": 4000, "notes": 2, "address": "gramm1short", "full_address": "gramm1full"},
        "backend": "python",
        "parameters": {"q": 4294966337, "depth": 2, "ring": 1024, "tag_rows": 1},
        "rpc": {"bind": "127.0.0.1", "send": {"enabled": True, "refusal": None}},
    },
    "/api/blocks": {
        "blocks": [
            {"height": 7, "hash": "aa" * 32, "nonce": 3, "transactions": 2, "timestamp": 1700000000},
            {"height": 6, "hash": "bb" * 32, "nonce": 4, "transactions": 0, "timestamp": 1699999000},
        ]
    },
    "/api/mempool": {
        "mempool": [{"id": "cc" * 8, "fee": 10, "outputs": 2, "value": 190}]
    },
    "/api/accounts": {
        "accounts": [
            {
                "index": 0,
                "name": "Account 1",
                "short": "gramm1short0",
                "address": "gramm1" + "a" * 200,
                "balance": 4000,
                "notes": 1,
                "spent": False,
            },
            {
                "index": 1,
                "name": "Account 2",
                "short": "gramm1short1",
                "address": "gramm1" + "b" * 200,
                "balance": 0,
                "notes": 0,
                "spent": False,
            },
        ]
    },
    "/api/history": {
        "history": [
            {
                "status": "pending",
                "height": None,
                "timestamp": None,
                "fee": 10,
                "value": 100,
                "outputs": 2,
                "id": "c" * 16,
            },
            {
                "status": "confirmed",
                "height": 7,
                "timestamp": 1700000000,
                "fee": 10,
                "value": 100,
                "outputs": 2,
                "id": "d" * 16,
            },
        ]
    },
    "/api/addressbook": {"addressbook": [{"name": "Alice", "address": "gramm1alice"}]},
    "/api/settings": {"settings": {"theme": "dark"}},
    "/api/mine": {"height": 8, "hash": "ee" * 32, "transactions": 1},
    "/api/send": {"id": "ff" * 8, "fee": 10, "amount": 100},
    "/api/tx": {"id": "11" * 8},
}


@pytest.fixture
def calls(monkeypatch):
    """Record every RPC the CLI would make and answer from CANNED."""
    recorded = []

    def fake_request(url, payload=None):
        recorded.append({"url": url, "path": urllib.parse.urlsplit(url).path, "payload": payload})
        return json.loads(json.dumps(CANNED[urllib.parse.urlsplit(url).path]))

    monkeypatch.setattr(cli, "_request", fake_request)
    return recorded


def run(capsys, *arguments):
    """Run the CLI and return (exit code, stdout without the banner, stderr)."""
    code = cli.main(["--backend", "python", *arguments])
    captured = capsys.readouterr()
    return code, captured.out.split(TESTNET_BANNER, 1)[-1].strip(), captured.err


def payload_of(output):
    """The JSON object a --json command printed, ignoring the banner."""
    return json.loads(output[output.index("{") :])


def test_blocks_lists_the_chain_from_the_tip_down(calls, capsys):
    code, output, _ = run(capsys, "blocks")

    assert code == 0
    assert calls[0]["path"] == "/api/blocks"
    assert calls[0]["payload"] is None, "a query must not send a body"
    assert "aa" in output and "bb" in output
    assert output.index("aa") < output.index("bb"), "blocks must be listed newest first"
    assert "2 tx" in output


def test_blocks_limit_shows_the_newest_and_says_how_many_are_hidden(calls, capsys):
    _code, output, _ = run(capsys, "blocks", "--limit", "1")

    assert "aa" in output and "bb" not in output
    assert "1 older block(s)" in output


def test_blocks_json_is_the_raw_reply(calls, capsys):
    _code, output, _ = run(capsys, "--json", "blocks")

    assert payload_of(output) == CANNED["/api/blocks"]


def test_mempool_lists_pending_transactions(calls, capsys):
    code, output, _ = run(capsys, "mempool")

    assert code == 0
    assert calls[0]["path"] == "/api/mempool"
    assert "cc" in output
    assert "fee 10" in output
    assert "value 190" in output


def test_mempool_says_so_when_it_is_empty(monkeypatch, capsys):
    monkeypatch.setattr(cli, "_request", lambda url, payload=None: {"mempool": []})
    _code, output, _ = run(capsys, "mempool")
    assert "mempool is empty" in output


def test_accounts_lists_balances_and_short_addresses(calls, capsys):
    code, output, _ = run(capsys, "accounts")

    assert code == 0
    assert calls[0]["path"] == "/api/accounts"
    assert "Account 1" in output
    assert "4000" in output
    assert "gramm1short0" in output
    assert "a" * 200 not in output, "--full was not asked for, so full addresses must not print"
    assert "funded" in output and "empty" in output


def test_accounts_full_prints_the_full_address(calls, capsys):
    _code, output, _ = run(capsys, "accounts", "--full")
    assert "a" * 200 in output


def test_history_lists_pending_and_confirmed(calls, capsys):
    code, output, _ = run(capsys, "history")

    assert code == 0
    assert calls[0]["path"] == "/api/history"
    assert "pending" in output and "confirmed" in output
    assert "block     -" in output, "a pending transaction has no height and must not print one"
    assert "block     7" in output


def test_history_limit_hides_older_entries(calls, capsys):
    _code, output, _ = run(capsys, "history", "--limit", "1")
    assert "pending" in output and "confirmed" not in output
    assert "1 older transaction(s)" in output


def test_addressbook_lists_contacts(calls, capsys):
    code, output, _ = run(capsys, "addressbook")

    assert code == 0
    assert calls[0]["path"] == "/api/addressbook"
    assert calls[0]["payload"] is None
    assert "Alice" in output and "gramm1alice" in output


def test_addressbook_saves_a_contact(calls, capsys):
    code, output, _ = run(capsys, "addressbook", "Bob", "gramm1bob")

    assert code == 0
    assert calls[0]["path"] == "/api/addressbook"
    assert calls[0]["payload"] == {"name": "Bob", "address": "gramm1bob"}
    assert "saved Bob -> gramm1bob" in output


def test_addressbook_refuses_half_a_contact(calls, capsys):
    with pytest.raises(SystemExit):
        cli.main(["--backend", "python", "addressbook", "Bob"])
    assert calls == []


def test_settings_prints_stored_settings(calls, capsys):
    code, output, _ = run(capsys, "settings")

    assert code == 0
    assert calls[0]["path"] == "/api/settings"
    assert json.loads(output) == {"theme": "dark"}


def test_settings_set_posts_a_string_value(calls, capsys):
    code, output, _ = run(capsys, "settings", "--set", "theme=light")

    assert code == 0
    assert calls[0]["payload"] == {"theme": "light"}
    assert "saved 1 setting(s): theme" in output


def test_settings_set_parses_json_values(calls, capsys):
    """`--set auto_mine=true` must store a boolean, not the string "true"."""
    run(capsys, "settings", "--set", "auto_mine=true", "--set", "auto_mine_interval=2.5")
    assert calls[0]["payload"] == {"auto_mine": True, "auto_mine_interval": 2.5}


def test_settings_set_rejects_a_malformed_assignment(calls, capsys):
    with pytest.raises(SystemExit):
        cli.main(["--backend", "python", "settings", "--set", "theme"])
    assert calls == []


def test_tx_submits_a_wire_transaction_from_a_file(calls, tmp_path, capsys):
    wire = {"v": 1, "anchor": "00", "signatures": []}
    path = tmp_path / "spend.json"
    path.write_text(json.dumps(wire), encoding="utf-8")

    code, output, _ = run(capsys, "tx", "--file", str(path))

    assert code == 0
    assert calls[0]["path"] == "/api/tx"
    assert calls[0]["payload"] == wire
    assert "submitted" in output


def test_tx_can_read_standard_input(calls, monkeypatch, capsys):
    wire = {"v": 2, "anchor": "11", "signatures": []}
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps(wire)))

    _code, _output, _ = run(capsys, "tx", "--file", "-")

    assert calls[0]["path"] == "/api/tx"
    assert calls[0]["payload"] == wire


def test_tx_refuses_a_file_that_is_not_a_transaction(calls, tmp_path):
    path = tmp_path / "bad.json"
    path.write_text("[]", encoding="utf-8")
    with pytest.raises(SystemExit):
        cli.main(["--backend", "python", "tx", "--file", str(path)])
    assert calls == []


def test_send_posts_the_spend_the_gui_posts(calls, capsys):
    code, output, _ = run(capsys, "send", "--to", "gramm1x", "--amount", "100", "--fee", "10")

    assert code == 0
    assert calls[0]["path"] == "/api/send"
    assert calls[0]["payload"] == {"to": "gramm1x", "amount": 100, "fee": 10}
    assert "1-2 minutes" in output, "the CLI must warn that signing is slow"
    assert "submitted" in output


def test_mine_posts_and_prints_the_block(calls, capsys):
    code, output, _ = run(capsys, "mine")

    assert code == 0
    assert calls[0]["path"] == "/api/mine"
    assert calls[0]["payload"] == {}
    assert "block 8" in output


def test_status_reports_height_and_the_send_policy(calls, capsys):
    code, output, _ = run(capsys, "status")

    assert code == 0
    assert calls[0]["path"] == "/api/status"
    assert "height        7" in output
    assert "send          enabled" in output


def test_address_prints_short_and_full(calls, capsys):
    code, output, _ = run(capsys, "address")

    assert code == 0
    assert calls[0]["path"] == "/api/status"
    assert "gramm1short" in output and "gramm1full" in output


def test_json_flag_is_the_raw_reply_for_a_query(calls, capsys):
    _code, output, _ = run(capsys, "--json", "status")
    assert payload_of(output)["rpc"]["send"]["enabled"] is True


# ------------------------------------------------------- against a real socket


@pytest.fixture
def live_node(tmp_path):
    node = N.Node(data_dir=tmp_path, persist=True, peers=[])
    server, node = N.make_server("127.0.0.1", 0, node=node)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}", node
    finally:
        server.shutdown()
        server.server_close()


def test_the_queries_drive_a_real_node(live_node, capsys):
    base, node = live_node
    argv = ["--url", base, "--backend", "python"]

    assert cli.main([*argv, "accounts"]) == 0
    assert "Account 1" in capsys.readouterr().out

    assert cli.main([*argv, "status"]) == 0
    status_out = capsys.readouterr().out
    assert "send          enabled" in status_out

    assert cli.main([*argv, "blocks", "--limit", "1"]) == 0
    assert "0 tx" in capsys.readouterr().out

    assert cli.main([*argv, "history"]) == 0
    assert "no transactions" in capsys.readouterr().out

    assert cli.main([*argv, "mempool"]) == 0
    assert "mempool is empty" in capsys.readouterr().out


def test_the_writes_drive_a_real_node(live_node, capsys):
    base, node = live_node
    argv = ["--url", base, "--backend", "python"]

    assert cli.main([*argv, "addressbook", "Alice", "gramm1alice"]) == 0
    assert node.addressbook[0] == {"name": "Alice", "address": "gramm1alice"}

    assert cli.main([*argv, "settings", "--set", "theme=light"]) == 0
    assert node.settings["theme"] == "light"

    assert cli.main([*argv, "addressbook"]) == 0
    assert "Alice" in capsys.readouterr().out


def test_the_cli_explains_the_a2_refusal(tmp_path, capsys):
    """A node bound to a network address refuses `send`, and the CLI repeats why."""
    node = N.Node(data_dir=tmp_path, persist=True, peers=[])
    server, node = N.make_server("0.0.0.0", 0, node=node)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{server.server_address[1]}"
    try:
        assert cli.main(["--url", base, "--backend", "python", "status"]) == 0
        assert "DISABLED" in capsys.readouterr().out

        with pytest.raises(SystemExit) as error:
            cli.main(
                ["--url", base, "--backend", "python", "send", "--to", "gramm1x", "--amount", "1"]
            )
        assert "disabled" in str(error.value)
        assert "loopback" in str(error.value)
    finally:
        server.shutdown()
        server.server_close()
