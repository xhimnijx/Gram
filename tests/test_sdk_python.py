"""PLAN A-4/A-8: the Python reference SDK against a **real node**, not a mock.

One node is started in-process with `tests/rpc_support.py` (a real HTTP server,
the real chain and the real wallet), funded with `tests/support.py::fund_node`, and
given a bearer token. The tests then exercise the SDK the way the quickstart does:

* descriptor, status, accounts, pagination and the contract constants;
* local address verification against the node's own published meta-address;
* a real signed spend: `send` asks the node to build/sign/submit, the test polls
  `mempool`/`history`, mines, and reads the confirmation;
* the deposit flow (balance watch) and the error/rate-limit handling;
* `examples/quickstart.py` - the documented first session - is executed end to end
  against the same node, so the document cannot drift from the code.

The Rust prover is selected for the spend; without it the Python reference prover
would take 1-2 minutes per proof, which would make this test a timeout rather than
a test. The module skips loudly if the Rust prover is not built.
"""

from __future__ import annotations

import json
import os
import pathlib
import subprocess
import sys

import pytest

import rpc_support
import support
from radix_testnet import chain as C
from radix_testnet import node as N
from radix_testnet import prover, rust_backend

REPO = pathlib.Path(__file__).resolve().parent.parent
SDK_ROOT = REPO / "sdk" / "python"
if str(SDK_ROOT) not in sys.path:
    sys.path.insert(0, str(SDK_ROOT))

from radix_sdk import (  # noqa: E402 - after the path setup above
    AddressFormatError,
    AuthenticationError,
    BadRequestError,
    Deposit,
    OperationRejectedError,
    RadixClient,
    RadixError,
    RateLimitedError,
    StaleCursorError,
    receive_address,
    send_and_confirm,
    verify_address,
    wait_for_confirmation,
    wait_for_deposit,
)

TOKEN = rpc_support.TOKEN


class LiveNode:
    """A served, funded node plus a client for it."""

    def __init__(self, client, node, server, data_dir: pathlib.Path):
        self.client = client
        self.node = node
        self.server = server
        self.data_dir = data_dir
        self.base_url = rpc_support.base_url(server)
        self.token_file = data_dir / rpc_support.TOKEN_FILE

    def mine_empty(self, count: int) -> None:
        for _ in range(count):
            self.node.chain.mine(
                timestamp=self.node.chain.tip.timestamp + C.TARGET_INTERVAL,
                allow_empty=True,
            )


@pytest.fixture(scope="module")
def live(tmp_path_factory):
    if not rust_backend.available():
        pytest.skip(
            "the Rust prover is not built, so a real spend would take 1-2 minutes; "
            "build it with: cd proof_rust && cargo build --release --bin prove_request "
            "--bin verify_request"
        )
    previous_backend = prover.BACKEND
    prover.BACKEND = prover.ProverBackend.RUST
    data_dir = tmp_path_factory.mktemp("sdk-python-live")
    rpc_support.configure_token(data_dir)
    node = rpc_support.node_in(data_dir)
    support.fund_node(node)
    with rpc_support.served(node) as (server, node):
        client = RadixClient.from_token_file(
            str(data_dir / rpc_support.TOKEN_FILE),
            rpc_support.base_url(server),
            timeout=120.0,
        )
        harness = LiveNode(client, node, server, data_dir)
        # No blocks are mined here: with `-n auto` every xdist worker that touches
        # this module gets its own node, so setup must stay cheap. A test that needs
        # more blocks mines them itself.
        try:
            yield harness
        finally:
            prover.BACKEND = previous_backend


# ------------------------------------------------------------------ the contract


def test_the_descriptor_is_the_real_contract(live):
    descriptor = live.client.descriptor()
    assert descriptor.contract_name == "radix-rpc"
    assert descriptor.contract_version == N.RPC_VERSION
    assert descriptor.path == "/rpc/v1"
    assert descriptor.auth_configured is True
    assert descriptor.tls_enabled is False

    documented = {route.path for route in descriptor.routes}
    expected = {f"/rpc/v1{suffix}" for suffix in N.RPC_V1_ROUTES}
    assert documented == expected

    by_path = {route.path: route for route in descriptor.routes}
    for suffix, route in N.RPC_V1_ROUTES.items():
        entry = by_path[f"/rpc/v1{suffix}"]
        assert entry.methods == tuple(route["methods"]), entry.path
        assert entry.auth is route["auth"], entry.path
        assert entry.paginated is route["paginated"], entry.path
        assert entry.purpose == route["purpose"], entry.path
    assert by_path["/rpc/v1/send"].spends_from_wallet is True

    # The descriptor's limits are the build's constants, not a hard-coded copy.
    assert descriptor.page_default == N.RPC_DEFAULT_LIMIT
    assert descriptor.page_max == N.RPC_MAX_LIMIT
    assert descriptor.cursor_max_bytes == N.RPC_MAX_CURSOR
    assert descriptor.request_body_bytes == N.MAX_REQUEST_BODY
    assert descriptor.rate_ip.burst == N.RPC_IP_BURST
    assert descriptor.rate_ip.per_minute == N.RPC_IP_PER_MINUTE
    assert descriptor.rate_token.burst == N.RPC_TOKEN_BURST
    assert descriptor.rate_token.per_minute == N.RPC_TOKEN_PER_MINUTE


def test_status_is_the_versioned_payload(live):
    status = live.client.status()
    assert status.height >= 0
    assert status.api.version == "v1"
    assert status.api.contract == N.RPC_VERSION
    assert status.api.auth_configured is True
    assert status.rpc.send.enabled is True
    assert status.rpc.replace.enabled is True
    # The module's node is funded; another test on the same xdist worker may already
    # have spent from it, so assert funded, not an exact genesis balance.
    assert status.faucet.balance > 0
    assert status.privacy["confidential"] is False
    assert status.fees["market"] is False
    # The primary account's published address verifies as a meta-address.
    verified = verify_address(status.faucet.full_address)
    assert verified.kind == "meta"


def test_accounts_publish_verifiable_addresses_and_short_ids_are_not_addresses(live):
    accounts = live.client.accounts()
    assert len(accounts) >= 2
    assert [account.index for account in accounts] == list(range(len(accounts)))
    for account in accounts:
        verified = verify_address(account.address)
        assert verified.kind == "meta"
        # 5-character meta prefix + separator + version + 5001-char payload + 12-char checksum
        assert len(account.address) == 5011
        assert account.name.startswith("Account ")

    receiving = receive_address(live.client, 0)
    assert receiving.address == accounts[0].address
    with pytest.raises(AddressFormatError):
        verify_address(accounts[0].short)
    tampered = accounts[0].address[:-1] + ("A" if accounts[0].address[-1] != "A" else "B")
    with pytest.raises(AddressFormatError, match="checksum"):
        verify_address(tampered)
    with pytest.raises(ValueError):
        receive_address(live.client, 99)


# ------------------------------------------------------------------ real spend


def drain_mempool(client) -> None:
    """Mine whatever is pending, so each spending test starts from a clean queue.

    These tests share one node on purpose (a real node is the point); the helper
    keeps the sharing from turning a failed assertion in one test into a
    "double spend: this tag is already pending" in the next.
    """
    for _ in range(20):
        if not client.mempool(limit=1).items:
            return
        client.mine()


def test_send_asks_the_node_to_sign_and_then_confirms(live):
    """`send` is the RPC that makes the node sign. The test proves the whole path."""
    client = live.client
    drain_mempool(client)
    payee = receive_address(client, 1)

    sent = client.send(payee.address, 10, 1)
    assert len(sent.id) == 16
    assert (sent.amount, sent.fee) == (10, 1)

    # The transaction is really pending on the node, with a full txid. The output
    # value covers the payment plus the wallet's change note, so it is at least the
    # amount sent, not equal to it.
    pending = client.mempool(limit=200)
    matches = [entry for entry in pending if entry.id == sent.id]
    assert len(matches) == 1
    pending_entry = matches[0]
    assert len(pending_entry.txid) == 64
    assert pending_entry.value >= 10
    assert pending_entry.outputs >= 2  # recipient note plus the wallet's change
    assert pending_entry.fee == 1
    assert pending_entry.replaceable is True

    # Nothing confirms until a block is mined (this node has no auto-miner).
    mined = client.mine()
    assert mined.transactions >= 1

    confirmed = wait_for_confirmation(client, sent, timeout=30, interval=0.25)
    assert confirmed.status == "confirmed"
    assert confirmed.confirmed is True
    assert confirmed.txid == pending_entry.txid
    assert confirmed.height == mined.height
    assert confirmed.confirmations >= 1

    # Mining made the mempool entry disappear; history keeps it as confirmed.
    assert all(entry.id != sent.id for entry in client.mempool(limit=200))
    history = live.client.history(limit=200)
    assert any(entry.txid == confirmed.txid and entry.confirmed for entry in history)


def test_the_deposit_flow_watches_the_account_balance(live):
    client = live.client
    drain_mempool(client)
    # Account 3 has not received anything in this module, so its baseline is 0 and
    # the assertion is about this deposit, not the module's earlier payments.
    payee = receive_address(client, 3)
    before = client.accounts()[3].balance
    sent = client.send(payee.address, 7, 1)
    client.mine()
    wait_for_confirmation(client, sent, timeout=30, interval=0.25)
    deposit: Deposit = wait_for_deposit(
        client,
        account_index=3,
        minimum_atoms=7,
        since_balance=before,
        timeout=20,
        interval=0.25,
    )
    assert deposit.received >= 7
    assert deposit.address.kind == "meta"
    assert deposit.account.balance >= before + 7


def test_send_and_confirm_returns_the_payment_in_one_call(live):
    client = live.client
    drain_mempool(client)
    payee = receive_address(client, 2)
    payment = send_and_confirm(
        client,
        payee.address,
        5,
        1,
        timeout=60,
        interval=0.25,
        auto_mine=True,  # the helper mines while the transaction is pending
    )
    assert payment.sent.amount == 5
    assert payment.txid == payment.confirmed.txid
    assert payment.confirmed.height is not None


# ----------------------------------------------------------------- pagination


def test_pagination_follows_cursors_without_gaps_or_duplicates(live):
    client = live.client
    live.mine_empty(2)  # this test needs more than one page of blocks
    heights = [block.height for block in client.iter_blocks(page_size=2)]
    assert len(heights) >= 3
    assert heights == sorted(heights, reverse=True)
    assert len(set(heights)) == len(heights)
    first = client.blocks(limit=2)
    assert first.limit == 2
    assert first.max_limit == N.RPC_MAX_LIMIT
    assert first.has_more == (first.next_cursor is not None)
    assert all(len(entry.txid) == 64 for entry in client.history(limit=200) if entry.confirmed)


def test_a_stale_cursor_is_refused_not_silently_shifted(live):
    with pytest.raises(StaleCursorError) as error:
        live.client.blocks(limit=2, cursor="eyJhIjotMSwiayI6ImJsb2NrcyIsInYiOjF9")
    assert error.value.status == 400
    assert error.value.code == "invalid_cursor"


def test_limit_out_of_range_is_the_documented_refusal(live):
    with pytest.raises(BadRequestError):
        live.client.request("GET", "/rpc/v1/blocks", params={"limit": "201"})


# ------------------------------------------------------------ errors and limits


def test_a_wrong_token_is_a_typed_authentication_error(live):
    wrong = RadixClient(live.base_url, "x" * 43)
    with pytest.raises(AuthenticationError) as error:
        wrong.status()
    assert error.value.status == 401
    assert error.value.code == "invalid_token"
    assert error.value.request_id, "the node must send X-Request-Id for correlation"


def test_an_unknown_query_parameter_is_refused(live):
    with pytest.raises(BadRequestError) as error:
        live.client.request("GET", "/rpc/v1/status", params={"limit": "2"})
    assert error.value.code == "unknown_parameter"


def test_mining_an_empty_mempool_is_a_typed_rejection(live):
    client = live.client
    while client.mempool(limit=1).items:  # drain any pending work first
        client.mine()
    with pytest.raises(OperationRejectedError, match="nothing to mine") as error:
        client.mine()
    assert error.value.status == 400


def test_a_rate_limited_client_waits_and_the_sdk_retries(tmp_path, monkeypatch):
    """The 429 path against a real server, with the documented budget shrunk."""
    monkeypatch.setattr(N, "RPC_TOKEN_BURST", 1)
    monkeypatch.setattr(N, "RPC_TOKEN_PER_MINUTE", 60)
    monkeypatch.setattr(N, "RPC_IP_BURST", 1000)
    monkeypatch.setattr(N, "RPC_IP_PER_MINUTE", 60000)
    rpc_support.configure_token(tmp_path)
    node = rpc_support.node_in(tmp_path)
    with rpc_support.served(node) as (server, _node):
        base = rpc_support.base_url(server)
        patient = RadixClient(base, TOKEN, max_retries=2, timeout=30)
        assert patient.status().height == 0
        # The bucket is empty; the SDK sees the 429, sleeps Retry-After (>=1 s) and
        # retries, which succeeds because the bucket refills continuously.
        second = patient.status()
        assert second.height == 0
        assert patient.last_rate_limit is not None
        assert patient.last_rate_limit.scope == "token"

        impatient = RadixClient(base, TOKEN, max_retries=0, timeout=30)
        with pytest.raises(RateLimitedError) as error:
            impatient.status()
        assert error.value.status == 429
        assert error.value.code == "rate_limited"
        assert error.value.retry_after >= 1

        # A token in a URL is refused, never accepted as a convenience.
        unauthenticated = RadixClient(base, None)
        with pytest.raises(BadRequestError) as in_url:
            unauthenticated.request("GET", "/rpc/v1/status", params={"token": TOKEN})
        assert in_url.value.code == "token_in_url"


# ---------------------------------------------------- the documented first session


def test_the_documented_quickstart_script_runs_against_the_real_node(live):
    drain_mempool(live.client)
    script = SDK_ROOT / "examples" / "quickstart.py"
    result = subprocess.run(
        [
            sys.executable,
            str(script),
            "--url",
            live.base_url,
            "--token-file",
            str(live.token_file),
            "--auto-mine",
        ],
        cwd=str(REPO),
        capture_output=True,
        text=True,
        timeout=300,
    )
    combined = result.stdout + result.stderr
    assert result.returncode == 0, combined[-4000:]
    assert "receive address verified locally" in result.stdout
    assert "confirmed in block" in result.stdout
    assert "deposit seen on account 1" in result.stdout
    assert "no secret left" in result.stdout


def test_the_module_cli_reads_status(live):
    """`python -m radix_sdk ... status` is the terminal face of the same client."""
    environment = dict(os.environ)
    environment["PYTHONPATH"] = str(SDK_ROOT) + os.pathsep + environment.get("PYTHONPATH", "")
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "radix_sdk",
            "--url",
            live.base_url,
            "--token-file",
            str(live.token_file),
            "--json",
            "status",
        ],
        cwd=str(REPO),
        env=environment,
        capture_output=True,
        text=True,
        timeout=60,
    )
    output = result.stdout + result.stderr
    assert result.returncode == 0, output[-4000:]
    payload = json.loads(result.stdout)
    assert payload["api"]["version"] == "v1"
    assert payload["api"]["auth"]["configured"] is True


def test_the_sdk_offline_suite_passes():
    """The SDK's own offline tests, run as the SDK's own test directory."""
    result = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "-o", "addopts=", str(SDK_ROOT / "tests")],
        cwd=str(REPO),
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert result.returncode == 0, (result.stdout + result.stderr)[-4000:]
