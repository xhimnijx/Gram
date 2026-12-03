"""PLAN A-6: the testnet faucet.

The faucet exists because the shipped genesis is burned (`docs/GENESIS.md`): a fresh node has
zero spendable coins and cannot mine an empty mempool, so without a disbursement path a
developer gets a wallet and nothing else. These tests pin the parts a developer and an operator
depend on:

* a **fresh node** whose wallet is empty receives its first coin from the faucet as a real,
  confirmed transaction, and can then send it onward (the developer-shaped flow, end to end);
* the payout is a real tagged-ring-signature spend, mined into a block, not a stub;
* the rate limit refuses with `429` and a `Retry-After`, and the budget refuses with `503`;
* the per-address cooldown refuses, while the documentation says plainly that it is bypassable;
* the faucet refuses to start on a network that is not testnet/devnet, and re-checks per request;
* a node without `faucet.json` (or with `enabled: false`) has no faucet route at all;
* a malformed `faucet.json` is a startup refusal, not a silently weakened policy;
* an empty faucet says "empty" (`503`) instead of failing in a confusing way.

The two tests that produce a real proof need the Rust prover (the Python reference prover takes
1-2 minutes per transaction). They skip loudly if it is not built, the same way
`tests/test_sdk_python.py` does; the fast tests cover everything that does not need a proof.
"""

from __future__ import annotations

import json
import time
import types

import pytest

import rpc_support
from radix_core.candidate_b.lattice import spend as SP
from radix_core.candidate_b.lattice.params import SMILE
from radix_testnet import chain as C
from radix_testnet import cli
from radix_testnet import faucet as F
from radix_testnet import params as P
from radix_testnet import prover, rust_backend
from radix_testnet.node import Node, StateError
from radix_testnet.wallet import Wallet

#: Expensive to build and immutable, so one copy per test process.
PARAMETERS = P.parameters()

#: The payout used throughout. One proof each, so it is deliberately small.
PAYOUT = 1000

#: A block reward key that belongs to no wallet in these tests. Without this, `Node.mine` pays
#: the node's own wallet an (immature) coinbase reward, and the "fresh node balance" assertions
#: would be measuring the miner, not the faucet.
FOREIGN_MINER_KEY = tuple(tuple([7] * SMILE.ring_degree) for _ in range(SMILE.matrix_rows))


def require_rust() -> None:
    if not rust_backend.available():
        pytest.skip(
            "the Rust prover is not built, so a real payout would take 1-2 minutes per proof; "
            "build it with: cd proof_rust && cargo build --release --bin prove_request "
            "--bin verify_request"
        )


def write_faucet_json(data_dir, payload: dict) -> None:
    (data_dir / "faucet.json").write_text(json.dumps(payload), encoding="utf-8")


def enabled_config(**overrides) -> dict:
    """`faucet.json` with the test defaults; `use_node_wallet` keeps the tests self-contained."""
    payload = {
        "enabled": True,
        "use_node_wallet": True,
        "payout_atoms": PAYOUT,
        "fee_atoms": 1,
        "budget_atoms": 100_000,
        "per_ip_requests": 5,
        "per_address_cooldown_seconds": 0,
    }
    payload.update(overrides)
    return payload


def funded_operator_chain(source: Wallet, value: int = 100_000) -> C.Chain:
    """The chain the operator already has money on, with its coins in the faucet wallet.

    This is the TEST-ONLY genesis escape hatch (`params.spendable_allocations`, the same helper
    `tests/support.py::fund_node` uses), standing in for the operator having received coins on a
    live testnet and paid them to the faucet's meta-address. It is deliberately NOT a faucet
    feature: the shipped genesis stays burned and no production code path calls this.
    """
    chain = C.Chain(parameters=PARAMETERS, depth=P.DEPTH, verify=prover.verify_tagged)
    chain.genesis(P.spendable_allocations(source, value))
    return chain


@pytest.fixture
def operator(tmp_path):
    """A node with the faucet enabled and a separate, pre-funded source wallet.

    The node's OWN wallet is fresh and empty: that is the developer in this scenario. The
    faucet's source is a distinct wallet whose phrase is in `faucet-phrase.txt` (the
    `source_phrase_file` deployment), so a payout cannot touch anything the node itself owns.
    """
    require_rust()
    previous_backend = prover.BACKEND
    prover.BACKEND = prover.ProverBackend.RUST
    try:
        source = Wallet.generate(PARAMETERS)
        (tmp_path / "faucet-phrase.txt").write_text(source.phrase + "\n", encoding="utf-8")
        write_faucet_json(
            tmp_path,
            enabled_config(
                use_node_wallet=False,
                source_phrase_file="faucet-phrase.txt",
                per_address_cooldown_seconds=0,
            ),
        )
        node = Node(
            chain=funded_operator_chain(source),
            data_dir=tmp_path,
            persist=True,
            peers=[],
        )
        node.chain.miner_key = FOREIGN_MINER_KEY
        with rpc_support.served(node) as (server, node):
            yield server, node, source
    finally:
        prover.BACKEND = previous_backend


# --------------------------------------------------------------------- the policy


def test_faucet_json_is_opt_in_and_refuses_unknown_or_incomplete_policies(tmp_path):
    """The config file is a policy, so a typo or a half-written policy must not start."""
    (tmp_path / "faucet.json").write_text("{}", encoding="utf-8")
    with pytest.raises(F.FaucetError, match="enabled"):
        F.FaucetConfig.load(tmp_path)

    write_faucet_json(tmp_path, {"enabled": True, "use_node_wallet": True, "payout_atoms": 10, "typo": 1})
    with pytest.raises(F.FaucetError, match="unknown key"):
        F.FaucetConfig.load(tmp_path)

    write_faucet_json(tmp_path, {"enabled": True})
    with pytest.raises(F.FaucetError, match="funded source"):
        F.FaucetConfig.load(tmp_path)

    write_faucet_json(
        tmp_path,
        {"enabled": True, "use_node_wallet": True, "source_phrase_file": "x.txt"},
    )
    with pytest.raises(F.FaucetError, match="exactly one"):
        F.FaucetConfig.load(tmp_path)

    write_faucet_json(
        tmp_path,
        {"enabled": True, "use_node_wallet": True, "payout_atoms": 500, "budget_atoms": 100},
    )
    with pytest.raises(F.FaucetError, match="smaller than payout"):
        F.FaucetConfig.load(tmp_path)

    write_faucet_json(tmp_path, {"enabled": "yes", "use_node_wallet": True})
    with pytest.raises(F.FaucetError, match="true or false"):
        F.FaucetConfig.load(tmp_path)


def test_a_malformed_faucet_json_refuses_to_start_the_node(tmp_path):
    write_faucet_json(tmp_path, {"enabled": True, "use_node_wallet": True, "per_ip_requests": True})
    with pytest.raises(StateError, match="faucet"):
        Node(data_dir=tmp_path, persist=False, peers=[])


def test_a_missing_source_phrase_file_refuses_to_start(tmp_path):
    write_faucet_json(
        tmp_path,
        {"enabled": True, "source_phrase_file": "missing-phrase.txt", "payout_atoms": 10},
    )
    with pytest.raises(StateError, match="phrase file"):
        Node(data_dir=tmp_path, persist=False, peers=[])


# ------------------------------------------------------------- the network gate


@pytest.mark.parametrize(
    "magic", [b"radix-mainnet-v1", b"radix-stagenet-v1", b"radix-something-else-v1"]
)
def test_the_faucet_refuses_to_start_on_a_network_that_matters(tmp_path, monkeypatch, magic):
    """A faucet is a chain-funding primitive: it runs on testnet/devnet or it does not run."""
    write_faucet_json(tmp_path, enabled_config())
    monkeypatch.setattr(SP, "NETWORK_MAGIC", magic)
    with pytest.raises(StateError, match="faucet|testnet|devnet"):
        Node(data_dir=tmp_path, persist=False, peers=[])


def test_devnet_is_allowed(tmp_path, monkeypatch):
    """The positive control for the gate: devnet is an explicitly funded-development network."""
    write_faucet_json(tmp_path, enabled_config())
    monkeypatch.setattr(SP, "NETWORK_MAGIC", b"radix-devnet-v1")
    node = Node(data_dir=tmp_path, persist=False, peers=[])
    assert node.testnet_faucet is not None
    assert node.testnet_faucet.status()["network"] == "devnet"


def test_the_network_is_rechecked_on_every_request(tmp_path, monkeypatch):
    """Startup is not enough: the gate is evaluated per request, not cached in a flag."""
    write_faucet_json(tmp_path, enabled_config())
    node = Node(data_dir=tmp_path, persist=False, peers=[])
    with rpc_support.served(node) as (server, node):
        address = node.faucet.accounts[0].address
        status, body, _ = rpc_support.call(
            server, "/api/faucet", method="POST", body={"address": address}
        )
        # The source is empty on the burned genesis, so the first answer is 503 empty -- the
        # point here is only that the route is reachable while the network is testnet.
        assert status == 503, body
        monkeypatch.setattr(SP, "NETWORK_MAGIC", b"radix-mainnet-v1")
        status, body, _ = rpc_support.call(
            server, "/api/faucet", method="POST", body={"address": address}
        )
        assert status == 403, body
        assert body["error"]["code"] == "not_testnet"
        status, body, _ = rpc_support.call(server, "/api/faucet")
        assert status == 403 and body["error"]["code"] == "not_testnet"


# ---------------------------------------------------------------- the route itself


def test_an_absent_faucet_json_means_no_faucet_route(tmp_path):
    node = Node(data_dir=tmp_path, persist=False, peers=[])
    assert node.testnet_faucet is None
    with rpc_support.served(node) as (server, node):
        status, body, _ = rpc_support.call(server, "/api/faucet")
        assert status == 404, body
        status, body, _ = rpc_support.call(
            server, "/api/faucet", method="POST", body={"address": "gramm1nope"}
        )
        assert status == 404, body
        status, body = rpc_support.call(server, "/api/status")[:2]
        assert status == 200
        assert body["testnet_faucet"]["enabled"] is False
        assert "faucet.json" in body["testnet_faucet"]["why"]


def test_an_empty_faucet_refuses_honestly_instead_of_pretending(tmp_path):
    """A fresh burned-genesis node with `use_node_wallet` has no coins: say so, do not 500."""
    write_faucet_json(tmp_path, enabled_config())
    node = Node(data_dir=tmp_path, persist=False, peers=[])
    with rpc_support.served(node) as (server, node):
        status, body, _ = rpc_support.call(
            server, "/api/faucet", method="POST", body={"address": node.faucet.accounts[0].address}
        )
        assert status == 503, body
        assert body["error"]["code"] == "empty"
        assert "fund" in body["error"]["message"]


def test_the_rate_limit_refuses_with_429_and_retry_after(tmp_path):
    """One request per IP: a typo consumes the slot, so a second request is throttled.

    Deliberately an invalid first address: this test is about the request budget, and a typo
    must not be free -- otherwise a caller can make the faucet do address work without spending
    the budget. No proof is produced, so the test is fast.
    """
    write_faucet_json(tmp_path, enabled_config(per_ip_requests=1, per_ip_window_seconds=3600))
    node = Node(data_dir=tmp_path, persist=False, peers=[])
    with rpc_support.served(node) as (server, node):
        status, body, _ = rpc_support.call(
            server, "/api/faucet", method="POST", body={"address": "not-an-address"}
        )
        assert status == 400 and body["error"]["code"] == "invalid_address"
        status, body, headers = rpc_support.call(
            server, "/api/faucet", method="POST", body={"address": node.faucet.accounts[0].address}
        )
        assert status == 429, body
        assert body["error"]["code"] == "rate_limited"
        assert headers.get("Retry-After") is not None
        assert int(headers["Retry-After"]) >= 1


def test_the_faucet_accepts_only_an_address(tmp_path):
    write_faucet_json(tmp_path, enabled_config())
    node = Node(data_dir=tmp_path, persist=False, peers=[])
    with rpc_support.served(node) as (server, _node):
        status, body, _ = rpc_support.call(
            server,
            "/api/faucet",
            method="POST",
            body={"address": node.faucet.accounts[0].address, "amount": 1_000_000},
        )
        assert status == 400, body
        assert "unknown faucet parameter" in body["error"]


# --------------------------------------------------- the limits, without a proof


def _fake_faucet(tmp_path, node, **overrides):
    """A Faucet whose `_send` is replaced: the limit bookkeeping is what is under test.

    A real payout costs one proof; these limits are pure policy and do not need one. The
    `_send` seam is the single place the payout is produced, so replacing it cannot change what
    is being asserted (which is whether a request is allowed at all).
    """
    config = F.FaucetConfig(
        enabled=True,
        use_node_wallet=True,
        payout_atoms=PAYOUT,
        fee_atoms=0,
        budget_atoms=overrides.pop("budget_atoms", 100_000),
        budget_window_seconds=overrides.pop("budget_window_seconds", 3600),
        per_ip_requests=overrides.pop("per_ip_requests", 10),
        per_ip_window_seconds=overrides.pop("per_ip_window_seconds", 3600),
        per_address_cooldown_seconds=overrides.pop("per_address_cooldown_seconds", 0),
        auto_mine=False,
        **overrides,
    )
    clock = types.SimpleNamespace(now=time.time())
    faucet = F.Faucet(
        node, config, node.faucet, source_kind="supplied", clock=lambda: clock.now
    )
    faucet._send = lambda address, amount, fee: {
        "id": "0" * 16,
        "txid": "ab" * 32,
        "fee": fee,
        "amount": amount,
    }
    return faucet, clock


def test_the_budget_refuses_a_payout_it_cannot_afford(tmp_path):
    node = Node(data_dir=tmp_path, persist=False, peers=[])
    faucet, _clock = _fake_faucet(tmp_path, node, budget_atoms=1500, per_address_cooldown_seconds=0)
    first = faucet.request(node.faucet.accounts[0].address, "127.0.0.1")
    assert first["amount"] == PAYOUT
    with pytest.raises(F.FaucetRefused) as refused:
        faucet.request(node.faucet.accounts[1].address, "127.0.0.1")
    assert refused.value.code == "budget_exhausted"
    assert refused.value.status == 503
    assert refused.value.retry_after and refused.value.retry_after >= 1


def test_the_address_cooldown_refuses_the_same_address(tmp_path):
    node = Node(data_dir=tmp_path, persist=False, peers=[])
    faucet, _clock = _fake_faucet(
        tmp_path, node, per_address_cooldown_seconds=3600, per_ip_requests=10
    )
    address = node.faucet.accounts[0].address
    faucet.request(address, "127.0.0.1")
    with pytest.raises(F.FaucetRefused) as refused:
        faucet.request(address, "127.0.0.1")
    assert refused.value.code == "address_cooldown"
    assert refused.value.status == 429
    # ...and the cooldown is not a claim about identity: a DIFFERENT address is allowed.
    assert faucet.request(node.faucet.accounts[1].address, "127.0.0.1")["address"]


def test_the_budget_survives_a_restart(tmp_path):
    """The persisted counter is the real drain cap: a restart must not refill it."""
    node = Node(data_dir=tmp_path, persist=True, peers=[])
    config = F.FaucetConfig(
        enabled=True,
        use_node_wallet=True,
        payout_atoms=PAYOUT,
        fee_atoms=0,
        budget_atoms=100_000,
        per_ip_requests=10,
        auto_mine=False,
    )
    first = F.Faucet(node, config, node.faucet, source_kind="supplied")
    first._send = lambda address, amount, fee: {"id": "0" * 16, "txid": "ab" * 32}
    first.request(node.faucet.accounts[0].address, "127.0.0.1")

    state = json.loads((tmp_path / F.FAUCET_STATE_FILE).read_text(encoding="utf-8"))
    assert state["version"] == F.STATE_VERSION
    assert state["budget_window_spent"] == PAYOUT
    assert state["total_spent_atoms"] == PAYOUT

    second = F.Faucet(node, config, node.faucet, source_kind="supplied")
    assert second.status()["budget"]["spent_in_window_atoms"] == PAYOUT


def test_a_corrupt_state_file_refuses_to_start(tmp_path):
    (tmp_path / F.FAUCET_STATE_FILE).write_text("{not json", encoding="utf-8")
    config = F.FaucetConfig(enabled=True, use_node_wallet=True)
    stub = types.SimpleNamespace(persist=True, data_dir=tmp_path)
    with pytest.raises(F.FaucetError, match="could not be read"):
        F.Faucet(stub, config, None)


# ------------------------------------------------- the developer flow, end to end


def test_a_fresh_node_gets_its_first_coin_and_can_spend_it(operator):
    """fresh data dir -> node -> empty wallet -> faucet -> balance -> send -> mine -> confirm.

    One test for the whole first session, because each proof and each transaction-carrying
    mined block is expensive in this prototype (the Python block-application path decodes the
    proof, which is seconds-to-tens-of-seconds). It asserts the policy, the real payout, the
    resulting balance, that the coin is spendable, and the confirmation -- the claims A-6
    exists to make.
    """
    server, node, _source = operator

    accounts = rpc_support.call(server, "/api/accounts")[1]["accounts"]
    assert [account["balance"] for account in accounts] == [0, 0, 0, 0], (
        "the shipped genesis is burned; a fresh node's wallet must start empty"
    )

    status, faucet_status, _ = rpc_support.call(server, "/api/faucet")
    assert status == 200, faucet_status
    assert faucet_status["enabled"] is True
    assert faucet_status["testnet_only"] is True
    assert "NO VALUE" in faucet_status["banner"]
    assert faucet_status["what_this_does_not_stop"], "the honest limits must be published"
    assert faucet_status["source"]["kind"] == "phrase_file"

    deposit_address = accounts[0]["address"]
    before_height = node.chain.height
    before_outputs = len(node.chain.outputs)
    before_tags = len(node.chain.spent_tags)
    # Timeout is generous: auto_mine builds a block here, and this prototype's block
    # application of a transaction-carrying block is seconds-to-tens-of-seconds.
    status, receipt, _ = rpc_support.call(
        server, "/api/faucet", method="POST", body={"address": deposit_address}, timeout=300
    )
    assert status == 200, receipt
    assert receipt["amount"] == PAYOUT
    assert receipt["confirmed"] is True, (
        "auto_mine should have mined the payout; an unconfirmed first coin is a bad first session"
    )
    assert receipt["txid"] and receipt["height"] is not None

    # The payout is a real transaction: exactly one block, the transaction in it, a published
    # tag, new outputs, and the chain's own confirmation arithmetic.
    assert node.chain.height == before_height + 1
    block = node.chain.blocks[receipt["height"]]
    assert receipt["txid"] in [C.transaction_id(p).hex() for p in block.transactions]
    assert block.meets_power(), "the block carrying the payout does not meet its target"
    assert len(node.chain.spent_tags) > before_tags
    assert len(node.chain.outputs) > before_outputs
    assert receipt["confirmations"] == node.chain.height - receipt["height"] + 1
    node.chain.assert_conservation()

    # The fresh node's wallet now sees the coin. This is the balance a developer would read.
    node.faucet.scan(node.chain)
    assert node.faucet.accounts[0].balance == PAYOUT

    # ...and it is spendable: a real spend of the received (one-time-addressed) note.
    recipient = node.faucet.accounts[1].address
    sent = node.send(recipient, 500, 1)
    mined = node.mine()
    node.faucet.scan(node.chain)
    assert node.faucet.accounts[1].balance == 500, "the faucet coin could not be spent onward"

    history = rpc_support.call(server, "/api/history")[1]["history"]
    by_txid = {entry["txid"]: entry for entry in history if entry["status"] == "confirmed"}
    payout = by_txid[receipt["txid"]]
    assert payout["height"] == receipt["height"]
    assert by_txid[sent["txid"]]["height"] == mined["height"]


# ------------------------------------------------------------------------- the CLI


def test_the_cli_reports_the_faucet_policy(tmp_path, capsys):
    write_faucet_json(tmp_path, enabled_config())
    node = Node(data_dir=tmp_path, persist=False, peers=[])
    with rpc_support.served(node) as (server, _node):
        assert (
            cli.main(["--url", rpc_support.base_url(server), "--backend", "python", "faucet"])
            == 0
        )
    output = capsys.readouterr().out
    assert "faucet        ENABLED" in output
    assert "testnet" in output.lower()
    assert "payout" in output
    assert "ask for one" in output


def test_the_cli_requests_a_payout(tmp_path, capsys, monkeypatch):
    """The CLI's request path: real HTTP + the shipped command. The payout itself is stubbed
    here so the test is about the command's request/formatting, not another proof; the real
    payout is covered end to end by `test_a_fresh_node_gets_its_first_coin_and_can_spend_it`."""
    write_faucet_json(tmp_path, enabled_config(auto_mine=False))
    node = Node(data_dir=tmp_path, persist=False, peers=[])
    address = node.faucet.accounts[3].address
    monkeypatch.setattr(
        node.testnet_faucet,
        "_send",
        lambda recipient, amount, fee: {
            "id": "ab" * 8,
            "txid": "ab" * 32,
            "fee": fee,
            "amount": amount,
        },
    )
    with rpc_support.served(node) as (server, _node):
        assert (
            cli.main(
                [
                    "--url",
                    rpc_support.base_url(server),
                    "--backend",
                    "python",
                    "faucet",
                    "--to",
                    address,
                ]
            )
            == 0
        )
    output = capsys.readouterr().out
    assert f"paid {PAYOUT} atoms" in output
    assert "pending" in output
    assert "TESTNET ONLY" in output
