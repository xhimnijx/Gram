"""First coins, first wallet: the bootstrap path a fresh instance actually walks.

The genesis allocation is **burned** (``params.genesis_allocations``), so a fresh
data directory owns no coins. This module pins the product's answer to "where do
my first coins come from?" end to end:

* a node can mine a **coinbase-only block** on an empty mempool (`allow_empty`),
  which is consensus-valid (`Chain.mine(allow_empty=True)`) and is the only way a
  fresh chain produces block 1;
* the HTTP route accepts that flag on testnet/devnet only, from the JSON body or
  the query string, and refuses it elsewhere -- the product CLI cannot widen it;
* `gram miner` is the user-facing path: it mines block 1 with a printed warning,
  and `--no-empty` restores strict mempool-only mining;
* the block-1 reward is a real coinbase note, and it becomes **selectable for a
  spend** once `COINBASE_MATURITY` blocks have passed *and* no newer reward has
  frozen the key (the chain's maturity rule is per key, `chain._immature_keys`);
* `gram node` on a fresh data directory creates a **random, private** wallet
  (CSPRNG mnemonic), never the public repository genesis phrase; the genesis
  phrase wallet is refused by default (testnet/devnet escape hatch with a loud
  warning; always refused on stagenet/mainnet);
* SIGTERM/--stop-after shuts the node down cleanly and the persisted chain
  reloads.

No real spend proof is produced here (that is the slow smoke test's job): the
maturity check ends at "the wallet selects the note", so this module stays in the
fast tier. Everything it runs is real proof of work and the real chain.
"""

from __future__ import annotations

import json
import os
import pathlib
import socket
import subprocess
import sys
import threading
import urllib.error
import urllib.request

import pytest

import radix_testnet.app as app_module
from radix_testnet import chain as C
from radix_testnet import entry, mnemonic as M, params as P, prover, store
from radix_testnet import node as node_module
from radix_testnet.node import Node
from radix_testnet.wallet import read_wallet_keystore, write_wallet_keystore

REPO = pathlib.Path(__file__).resolve().parent.parent
PASSPHRASE_ENV = "RADIX_WALLET_PASSPHRASE"


def _passphrase() -> bytes:
    value = os.environ.get(PASSPHRASE_ENV)
    assert value, "the test suite's unattended passphrase fixture is missing"
    return value.encode()


def _wallet_phrase(data_dir, passphrase: bytes | None = None) -> str:
    text = read_wallet_keystore(pathlib.Path(data_dir), passphrase or _passphrase())
    phrase, _version = M.split_wallet_file(text)
    return phrase


def _is_genesis_phrase(phrase: str) -> bool:
    return M.normalise(phrase) == M.normalise(P.genesis_phrase())


class _FakeTime:
    """A launcher clock whose first sleep is Ctrl+C, so app.main returns immediately."""

    @staticmethod
    def sleep(_seconds):
        raise KeyboardInterrupt

    @staticmethod
    def monotonic():
        return 0.0


class _FakeServer:
    def serve_forever(self):
        pass

    def shutdown(self):
        pass

    def server_close(self):
        pass


def _launcher_argv(tmp_path, *extra: str) -> list[str]:
    return [
        "--data-dir",
        str(tmp_path),
        "--backend",
        "python",
        "--no-browser",
        "--p2p-port",
        "-1",
        *extra,
    ]


@pytest.fixture()
def launcher(monkeypatch):
    """Patch the launcher's blocking seams: no real socket, no real loop."""
    monkeypatch.setattr(app_module, "time", _FakeTime)
    monkeypatch.setattr(
        app_module, "make_server", lambda host, port, node=None: (_FakeServer(), node)
    )
    return app_module


def _start_http(node):
    server, node = node_module.make_server("127.0.0.1", 0, node=node)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    host, port = server.server_address[:2]
    return server, f"http://{host}:{port}"


def _post(url: str, payload=None) -> tuple[int, dict]:
    data = json.dumps(payload or {}).encode()
    request = urllib.request.Request(
        url, data=data, headers={"Content-Type": "application/json"}, method="POST"
    )
    try:
        with urllib.request.urlopen(request, timeout=60) as response:
            return response.status, json.loads(response.read())
    except urllib.error.HTTPError as error:
        return error.code, json.loads(error.read())


# ---------------------------------------------------------------- node.mine flag


def test_node_mine_allow_empty_mines_block_one_and_pays_the_wallet(tmp_path):
    node = Node(data_dir=tmp_path, persist=True)
    result = node.mine(allow_empty=True)

    assert result["height"] == 1
    assert result["transactions"] == 0
    assert result["coinbase_only"] is True
    assert node.chain.height == 1
    assert len(node.chain.immature) == 1, "the new reward must start immature"
    identifier = next(iter(node.chain.immature))
    note = node.chain.outputs[identifier]
    assert note.key == node.faucet.accounts[0].public, "the block did not pay this wallet"
    assert note.value == C.block_reward(1, 0)[0]

    # A persisted coinbase-only block reloads; the default stays strict.
    reloaded = store.load_chain(tmp_path, P.parameters(), prover.verify_tagged)
    assert reloaded.height == 1
    with pytest.raises(C.ChainError, match="nothing to mine"):
        node.mine()


def test_a_matured_coinbase_reward_becomes_selectable_for_a_spend(tmp_path):
    """101 real blocks: block 1's reward matures and the wallet can select it.

    Blocks 2..101 pay a DIFFERENT account, as they would on a network where other
    miners take the rewards. That matters: maturity is a property of the KEY, so a
    newer reward to account 0 would keep its key frozen even after 100 blocks.
    Timestamps advance by TARGET_INTERVAL so the LWMA keeps the cheap genesis
    target instead of driving it to MIN_TARGET (a wall-clock race).
    """
    node = Node(data_dir=tmp_path, persist=True)
    node.mine(allow_empty=True)
    node.chain.miner_key = node.faucet.accounts[2].public
    for _ in range(C.COINBASE_MATURITY):
        node.chain.mine(timestamp=node.chain.tip.timestamp + C.TARGET_INTERVAL, allow_empty=True)
    node.faucet.scan(node.chain)

    reward, _treasury = C.block_reward(1, 0)
    account = node.faucet.accounts[0]
    assert node.chain.height == C.COINBASE_MATURITY + 1
    assert len(node.chain.immature) == C.COINBASE_MATURITY, "the newer rewards are still immature"
    assert account.balance == reward, "block 1's reward is not the account's balance"
    assert account.public in node.chain.pool, "the matured reward key is not ring-eligible"
    selection = node.faucet.select_notes(reward - 1, 1)
    assert selection.total_in == reward
    assert selection.notes[0].account == 0

    node.save_state()
    reloaded = store.load_chain(tmp_path, P.parameters(), prover.verify_tagged)
    assert reloaded.height == C.COINBASE_MATURITY + 1


# ---------------------------------------------------------------- HTTP surface


def test_http_mine_allow_empty_is_available_on_testnet_from_body_and_query(tmp_path):
    node = Node(data_dir=tmp_path, persist=True)
    server, url = _start_http(node)
    try:
        status, body = _post(url + "/api/mine", {"allow_empty": True})
        assert status == 200, body
        assert body["height"] == 1 and body["coinbase_only"] is True

        status, body = _post(url + "/api/mine?allow_empty=true", {})
        assert status == 200, body
        assert body["height"] == 2 and body["coinbase_only"] is True
    finally:
        server.shutdown()
        server.server_close()


def test_http_mine_allow_empty_is_refused_off_testnet(tmp_path, monkeypatch):
    monkeypatch.setenv(node_module.NETWORK_ENV, "stagenet")
    node = Node(data_dir=tmp_path, persist=True)
    server, url = _start_http(node)
    try:
        status, body = _post(url + "/api/mine", {"allow_empty": True})
        assert status == 400, body
        message = body["error"]["message"] if isinstance(body["error"], dict) else body["error"]
        assert "testnet/devnet" in message
        assert "stagenet" in message
        # And the strict path still works exactly as before.
        status, body = _post(url + "/api/mine", {})
        assert status == 400, body
    finally:
        server.shutdown()
        server.server_close()


def test_gram_miner_once_mines_the_first_block_and_no_empty_restores_strictness(
    tmp_path, capsys
):
    node = Node(data_dir=tmp_path, persist=True)
    server, url = _start_http(node)
    try:
        code = entry.main(["miner", "--once", "--url", url])
        captured = capsys.readouterr()
        assert code == 0, captured.err
        assert "coinbase-only" in captured.out
        assert "spendable after 100" in captured.out
        assert node.chain.height == 1

        code = entry.main(["miner", "--once", "--no-empty", "--url", url])
        captured = capsys.readouterr()
        assert code == 1
        assert "--allow-empty" in captured.err
        assert node.chain.height == 1, "the strict mode must not have mined a block"
    finally:
        server.shutdown()
        server.server_close()


# ---------------------------------------------------------------- first wallet


def test_a_fresh_data_directory_gets_a_random_wallet_not_the_genesis_phrase(
    tmp_path, launcher, capsys
):
    code = launcher.main(_launcher_argv(tmp_path))
    captured = capsys.readouterr()
    assert code == 0, captured.err
    assert "NEW WALLET" in captured.out
    assert "random wallet" in captured.out
    phrase = _wallet_phrase(tmp_path)
    assert not _is_genesis_phrase(phrase)
    assert phrase not in captured.out, "the recovery phrase reached stdout without --print-phrase"
    assert (tmp_path / node_module.WALLET_KEYSTORE_FILE).is_file()


def test_the_genesis_wallet_is_refused_by_default_and_needs_an_explicit_escape(
    tmp_path, launcher, monkeypatch, capsys
):
    write_wallet_keystore(
        tmp_path,
        M.format_wallet_file(P.genesis_phrase(), M.DERIVATION_VERSION),
        _passphrase(),
        replace=True,
    )

    code = launcher.main(_launcher_argv(tmp_path))
    captured = capsys.readouterr()
    assert code == 2
    assert "genesis" in (captured.out + captured.err).lower()

    code = launcher.main(_launcher_argv(tmp_path, "--allow-genesis-wallet"))
    captured = capsys.readouterr()
    assert code == 0, captured.err
    assert "GENESIS" in (captured.out + captured.err)
    assert "no privacy" in (captured.out + captured.err).lower()

    # Never on stagenet/mainnet, even with the flag.
    monkeypatch.setenv(node_module.NETWORK_ENV, "stagenet")
    code = launcher.main(_launcher_argv(tmp_path, "--allow-genesis-wallet"))
    captured = capsys.readouterr()
    assert code == 2
    assert "stagenet" in (captured.out + captured.err)


def test_print_phrase_is_explicit_and_prints_exactly_once(tmp_path, launcher, capsys):
    code = launcher.main(_launcher_argv(tmp_path, "--print-phrase"))
    captured = capsys.readouterr()
    assert code == 0, captured.err
    assert "RECOVERY PHRASE" in captured.out
    phrase = _wallet_phrase(tmp_path)
    assert phrase in captured.out, "the explicitly requested phrase was not printed"

    # A restart with an existing wallet is not a first run: nothing to print.
    code = launcher.main(_launcher_argv(tmp_path, "--print-phrase"))
    captured = capsys.readouterr()
    assert code == 0, captured.err
    assert phrase not in captured.out


# ---------------------------------------------------------------- clean shutdown


def _free_tcp_port() -> int:
    probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]
    finally:
        probe.close()


def test_gram_node_stop_after_is_a_clean_stop_that_persists(tmp_path):
    """SIGTERM/--stop-after path: RPC+peer closed, ledger stored, exit 0.

    Windows cannot deliver SIGTERM through ``terminate()`` (it maps to
    TerminateProcess), so the deterministic ``--stop-after`` hook is used here;
    it runs the exact shutdown branch the SIGTERM handler sets off.
    """
    data_dir = tmp_path / "node"
    data_dir.mkdir()
    (data_dir / "config.json").write_text(json.dumps({"port": 0}), encoding="utf-8")
    env = dict(os.environ)
    env["PYTHONPATH"] = str(REPO) + os.pathsep + env.get("PYTHONPATH", "")
    env["RADIX_TESTNET_UNATTENDED"] = "1"
    child_passphrase = "first-coins-test-passphrase-not-a-secret"
    env[PASSPHRASE_ENV] = child_passphrase
    completed = subprocess.run(
        [
            sys.executable,
            "-m",
            "radix_testnet.entry",
            "node",
            "--no-browser",
            "--p2p-port",
            "-1",
            "--stop-after",
            "2",
            "--port",
            str(_free_tcp_port()),
            "--data-dir",
            str(data_dir),
        ],
        cwd=REPO,
        env=env,
        capture_output=True,
        text=True,
        timeout=180,
    )
    combined = completed.stdout + completed.stderr
    assert completed.returncode == 0, combined
    assert "stopped cleanly" in completed.stdout
    assert (data_dir / store.STATE_FILE).is_file(), "clean stop did not persist the ledger"
    reloaded = store.load_chain(data_dir, P.parameters(), prover.verify_tagged)
    assert reloaded is not None
    assert reloaded.height == 0
    phrase = _wallet_phrase(data_dir, child_passphrase.encode())
    assert not _is_genesis_phrase(phrase), "a fresh first run must not use the genesis phrase"
