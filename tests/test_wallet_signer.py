"""PLAN W-4 tier 2: signing happens in a separate process.

The property under test is the one W-4's done-when names, and it is deliberately a
**process** property rather than an encryption property: the wallet secret must be in memory
while a SMILE proof is generated, so the only honest way to move signing out is to move the
process that holds the secret.

What these tests defend, in the order they matter:

1. A full spend -- real ring proof, real verifier, real block -- can be **signed by another
   process** and accepted by a node that could not have signed it. The node process has a
   different wallet with no notes; the signing process is a subprocess with its own pid; every
   local prover entry point in the node process is poisoned to fail if it is used.
2. The channel carries terms and the public wire transaction only: a wrong token is refused
   before any work, a stale chain tip is refused rather than signed against, and unknown
   operations/fields/types are refused by name.
3. A wallet with a signer configured fails closed: an unreachable service is an error, never a
   silent fallback to the local secret.
4. The operator-facing commands exist and wire the pieces: `signer`, `sign`, `node --signer`.

The last test runs `wallet --keychain-store` (tier 1) and the signing process together: the
subprocess unlocks the wallet with DPAPI and no passphrase environment variable or file.

The threat model is in `docs/W-4-OS-KEYSTORE-AND-SIGNER.md`. The short version, stated here so
it cannot be lost: this moves **where** the secret lives, it does not make it disappear. The
signing process is trusted -- it holds the key.
"""

import json
import os
import pathlib
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time

import pytest

import radix_testnet.cli as cli
import radix_testnet.node as node_module
from radix_testnet import chain as C
from radix_testnet import mnemonic as M
from radix_testnet import params as P
from radix_testnet import prover, rust_backend, store
from radix_testnet.node import Node
from radix_testnet.wallet import (
    SIGNER_DESCRIPTOR_FILE,
    SignerClient,
    SignerDescriptor,
    SignerError,
    SignerService,
    Wallet,
    WalletError,
    load_signer_descriptor,
    save_signer_descriptor,
    save_wallet_passphrase_in_os_keystore,
    write_wallet_keystore,
)
import radix_core.candidate_b.lattice.ring_signature as RS
import radix_testnet.tagged as T

REPO = pathlib.Path(__file__).resolve().parent.parent
PASSPHRASE = os.environ["RADIX_WALLET_PASSPHRASE"].encode()


@pytest.fixture(autouse=True)
def restore_prover_backend():
    """`cli.main`/`prover.set_backend` set a process-global; leave it as found."""
    before = prover.BACKEND
    try:
        yield
    finally:
        prover.BACKEND = before


@pytest.fixture(scope="module")
def signer_world():
    """One funded wallet, its keystore and chain on disk, and an in-process signing service."""
    directory = pathlib.Path(tempfile.mkdtemp(prefix="radix-w4-signer-"))
    parameters = P.parameters()
    wallet = Wallet.from_mnemonic(M.new_phrase(128), parameters)
    chain = C.Chain(parameters=parameters, depth=P.DEPTH)
    chain.genesis([(wallet.accounts[0].public, 4000)])
    store.save_chain(chain, directory)
    write_wallet_keystore(
        directory, M.format_wallet_file(wallet.phrase, wallet.version), PASSPHRASE
    )
    service = SignerService(directory, PASSPHRASE, parameters)
    descriptor = service.start()
    try:
        yield {
            "directory": directory,
            "parameters": parameters,
            "wallet": wallet,
            "chain": chain,
            "service": service,
            "descriptor": descriptor,
        }
    finally:
        service.stop()
        shutil.rmtree(directory, ignore_errors=True)


def test_the_service_publishes_a_descriptor_and_removes_it_on_stop(tmp_path):
    """The descriptor is the endpoint + capability; a stopped service must not leave it behind."""
    directory = pathlib.Path(tmp_path)
    parameters = P.parameters()
    wallet = Wallet.from_mnemonic(M.new_phrase(128), parameters)
    chain = C.Chain(parameters=parameters, depth=P.DEPTH)
    chain.genesis([(wallet.accounts[0].public, 1000)])
    store.save_chain(chain, directory)
    write_wallet_keystore(
        directory, M.format_wallet_file(wallet.phrase, wallet.version), PASSPHRASE
    )
    service = SignerService(directory, PASSPHRASE, parameters)
    descriptor = service.start()
    path = directory / SIGNER_DESCRIPTOR_FILE
    try:
        assert path.exists()
        assert path.stat().st_size <= 4096
        if os.name != "nt":
            assert (path.stat().st_mode & 0o077) == 0, "the token file is not owner-only"
        loaded = load_signer_descriptor(path)
        assert loaded == descriptor
    finally:
        service.stop()
    assert not path.exists()
    with pytest.raises(SignerError, match="no signing-service descriptor"):
        load_signer_descriptor(path)


def test_a_second_service_on_one_directory_is_refused(signer_world):
    """Two signers on one wallet would both believe they own the spend path."""
    directory = signer_world["directory"]
    with pytest.raises(SignerError, match="already listening"):
        SignerService(directory, PASSPHRASE, signer_world["parameters"]).start()


def test_the_descriptor_round_trips_through_its_file(signer_world, tmp_path):
    path = save_signer_descriptor(tmp_path / "signer.json", signer_world["descriptor"])
    assert load_signer_descriptor(path) == signer_world["descriptor"]
    # The descriptor is not itself a secret: the token is the capability, and it is only in
    # this 0600 file. Public data (host, port, pid, fingerprint) is readable by design.
    payload = json.loads(path.read_text(encoding="utf-8"))
    assert set(payload) == {"v", "host", "port", "token", "pid", "fingerprint", "height", "tip"}
    assert payload["host"] == "127.0.0.1"
    assert payload["token"] == signer_world["descriptor"].token.hex()


def test_a_descriptor_refuses_a_network_address_and_a_weak_token():
    """A signing service on a routable address is one leaked token away from a network wallet."""
    with pytest.raises(SignerError, match="not loopback"):
        SignerDescriptor(
            host="0.0.0.0", port=1, token=b"x" * 32, pid=1, fingerprint="0123abcd"
        )
    with pytest.raises(SignerError, match="not an IP literal"):
        SignerDescriptor(
            host="localhost", port=1, token=b"x" * 32, pid=1, fingerprint="0123abcd"
        )
    with pytest.raises(SignerError, match="IPv6"):
        SignerDescriptor(
            host="::1", port=1, token=b"x" * 32, pid=1, fingerprint="0123abcd"
        )
    with pytest.raises(SignerError, match="exactly 32 bytes"):
        SignerDescriptor(
            host="127.0.0.1", port=1, token=b"short", pid=1, fingerprint="0123abcd"
        )


def test_a_descriptor_refuses_a_foreign_or_spelled_differently_document(signer_world):
    encoded = dict(signer_world["descriptor"].encode())
    extra = dict(encoded)
    extra["unexpected"] = "field"
    with pytest.raises(SignerError, match="exactly the fields"):
        SignerDescriptor.parse(extra)
    missing = dict(encoded)
    missing.pop("pid")
    with pytest.raises(SignerError, match="exactly the fields"):
        SignerDescriptor.parse(missing)
    wrong_version = dict(encoded)
    wrong_version["v"] = 99
    with pytest.raises(SignerError, match="version 99"):
        SignerDescriptor.parse(wrong_version)
    wrong_host = dict(encoded)
    wrong_host["host"] = "10.0.0.1"
    with pytest.raises(SignerError, match="not loopback"):
        SignerDescriptor.parse(wrong_host)


def test_the_service_answers_status_with_the_wallet_identity(signer_world):
    descriptor = signer_world["descriptor"]
    status = SignerClient(descriptor, timeout=10).status()
    assert status["ok"] is True
    assert status["fingerprint"] == signer_world["wallet"].fingerprint
    assert status["signer_pid"] == descriptor.pid
    # This fixture runs the service in the test process on purpose (protocol tests are cheap
    # without a port hop); the slow tests next door assert a DIFFERENT pid for the real thing.


def test_the_wrong_token_is_refused_before_any_work(signer_world):
    service = signer_world["service"]
    descriptor = signer_world["descriptor"]
    base = {"v": 1, "token": "00" * 32}
    for request in (
        {**base, "op": "status"},
        {
            **base,
            "op": "sign_spend",
            "to": signer_world["wallet"].receiving_address(0),
            "amount": 100,
            "fee": 10,
            "chain_tip": None,
        },
    ):
        answer = service.handle_request(request)
        assert answer["ok"] is False
        assert answer["code"] == "unauthorised"
        assert "token" in answer["error"]
    # The real token still works, so the refusal is about authentication and not the shape.
    assert service.handle_request({"v": 1, "op": "status", "token": descriptor.token.hex()})["ok"]


def test_unknown_operations_and_fields_are_refused_by_name(signer_world):
    service = signer_world["service"]
    token = signer_world["descriptor"].token.hex()
    answer = service.handle_request({"v": 1, "op": "drink", "token": token})
    assert (answer["ok"], answer["code"]) == (False, "bad_request")
    assert "unknown signing-service operation" in answer["error"]
    answer = service.handle_request(
        {"v": 1, "op": "status", "token": token, "extra": 1}
    )
    assert "unknown status request field" in answer["error"]
    answer = service.handle_request(
        {
            "v": 1,
            "op": "sign_spend",
            "token": token,
            "to": signer_world["wallet"].receiving_address(0),
            "amount": 100,
            "fee": 10,
            "chain_tip": None,
            "amount_override": 1_000_000,
        }
    )
    assert answer["code"] == "bad_request"
    assert "unknown sign_spend request field" in answer["error"]


def test_a_stale_chain_tip_is_refused_rather_than_signed_against(signer_world):
    """A signer whose snapshot lags the node must refuse: a spend at an old anchor is invalid."""
    service = signer_world["service"]
    answer = service.handle_request(
        {
            "v": 1,
            "op": "sign_spend",
            "token": signer_world["descriptor"].token.hex(),
            "to": signer_world["wallet"].receiving_address(0),
            "amount": 100,
            "fee": 10,
            "chain_tip": "00" * 32,
        }
    )
    assert (answer["ok"], answer["code"]) == (False, "refused")
    assert "stale anchor" in answer["error"]
    assert "payload" not in answer


def test_amounts_must_be_exact_json_integers(signer_world):
    service = signer_world["service"]
    token = signer_world["descriptor"].token.hex()
    for amount in (True, "100", 100.0):
        answer = service.handle_request(
            {
                "v": 1,
                "op": "sign_spend",
                "token": token,
                "to": signer_world["wallet"].receiving_address(0),
                "amount": amount,
                "fee": 10,
                "chain_tip": None,
            }
        )
        assert (answer["ok"], answer["code"]) == (False, "bad_request"), amount


def _dead_client() -> SignerClient:
    """A client for a loopback port nothing is listening on."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    descriptor = SignerDescriptor(
        host="127.0.0.1", port=port, token=b"a" * 32, pid=1, fingerprint="deadbeef"
    )
    return SignerClient(descriptor, timeout=5)


def _poison_local_signing(monkeypatch):
    """Make every in-process prover entry point explode if a test reaches it."""

    def forbidden(*args, **kwargs):
        raise AssertionError("a LOCAL prover was called; signing did not leave this process")

    poisoned = 0
    for target, names in (
        (RS, ("sign_tagged",)),
        (T, ("_sign", "build_tagged_spend")),
        (rust_backend, ("prove_tagged",)),
    ):
        for name in names:
            if hasattr(target, name):
                monkeypatch.setattr(target, name, forbidden)
                poisoned += 1
    assert poisoned >= 3


def test_a_wallet_with_an_unreachable_signer_fails_closed(monkeypatch):
    """No silent fallback: a configured signer that is gone is an error, not a local proof."""
    parameters = P.parameters()
    wallet = Wallet.from_mnemonic(M.new_phrase(128), parameters)
    recipient = Wallet.from_mnemonic(M.new_phrase(128), parameters).receiving_address(0)
    chain = C.Chain(parameters=parameters, depth=P.DEPTH)
    wallet.signer = _dead_client()
    _poison_local_signing(monkeypatch)
    with pytest.raises(WalletError, match="never falls back to its own secret"):
        wallet.build_spend(chain, recipient, 100, 10)


class _StubSigner:
    """A client stand-in: records the request and returns whatever payload it was given."""

    def __init__(self, payload):
        self.payload = payload
        self.request = None

    def sign_spend(self, recipient, amount, fee, *, chain_tip=None):
        self.request = {
            "to": recipient,
            "amount": amount,
            "fee": fee,
            "chain_tip": chain_tip,
        }
        return self.payload


def _signer_wallet_with_chain():
    parameters = P.parameters()
    wallet = Wallet.from_mnemonic(M.new_phrase(128), parameters)
    recipient = Wallet.from_mnemonic(M.new_phrase(128), parameters).receiving_address(0)
    chain = C.Chain(parameters=parameters, depth=P.DEPTH)
    return wallet, recipient, chain


def test_the_signer_request_carries_the_terms_and_the_chain_tip():
    """The channel must carry the node's tip, or the service could sign at a stale anchor."""
    wallet, recipient, chain = _signer_wallet_with_chain()
    stub = _StubSigner({"v": 5})
    wallet.signer = stub
    with pytest.raises(WalletError):
        # The stub payload is not decodable, but the REQUEST is made first and recorded.
        wallet.build_spend(chain, recipient, 100, 10)
    assert stub.request == {
        "to": recipient,
        "amount": 100,
        "fee": 10,
        "chain_tip": None,  # this chain has no blocks; the key must still be carried
    }


def test_a_signer_that_changes_the_fee_is_refused(monkeypatch):
    """A node asked for a 10-atom fee must not submit a 999-atom one it never agreed to."""
    types = __import__("types")
    wallet, recipient, chain = _signer_wallet_with_chain()
    wallet.signer = _StubSigner({"v": 5})
    monkeypatch.setattr(
        C, "spend_from_wire", lambda *args, **kwargs: (types.SimpleNamespace(fee=999), None)
    )
    with pytest.raises(WalletError, match="fee 999 for a request that asked for 10"):
        wallet.build_spend(chain, recipient, 100, 10)


def test_an_undecodable_signer_payload_is_refused(monkeypatch):
    wallet, recipient, chain = _signer_wallet_with_chain()
    wallet.signer = _StubSigner({"v": 5, "not": "a transaction"})

    def broken(*args, **kwargs):
        raise C.ChainError("the payload is not a transaction")

    monkeypatch.setattr(C, "spend_from_wire", broken)
    with pytest.raises(WalletError, match="cannot decode"):
        wallet.build_spend(chain, recipient, 100, 10)


def test_a_delegated_spend_cannot_choose_a_change_account():
    wallet, recipient, chain = _signer_wallet_with_chain()
    wallet.signer = _StubSigner({"v": 5})
    with pytest.raises(WalletError, match="cannot name a change account"):
        wallet.build_spend(chain, recipient, 100, 10, change_account=2)


def test_replacement_and_cancellation_refuse_when_signing_is_delegated():
    """The v1 service signs fresh spends only; a delegated wallet must not sign locally."""
    parameters = P.parameters()
    wallet = Wallet.from_mnemonic(M.new_phrase(128), parameters)
    recipient = Wallet.from_mnemonic(M.new_phrase(128), parameters).receiving_address(0)
    chain = C.Chain(parameters=parameters, depth=P.DEPTH)
    wallet.signer = _dead_client()
    with pytest.raises(WalletError, match="delegated to the external signing service"):
        wallet.build_replacement(chain, {"fee": 10}, recipient, 100, 20)
    with pytest.raises(WalletError, match="delegated to the external signing service"):
        wallet.cancel_spend(chain, {"fee": 10}, 20)


def test_the_node_command_refuses_a_signer_that_holds_a_different_wallet(
    tmp_path, monkeypatch, capsys
):
    """A mismatch would make /api/send spend the service's wallet instead of the node's."""
    node = Node(data_dir=tmp_path, persist=True)
    fingerprint = node.faucet.fingerprint
    capsys.readouterr()
    monkeypatch.setattr(
        "radix_testnet.wallet.load_signer_descriptor",
        lambda path: SignerDescriptor(
            host="127.0.0.1", port=1, token=b"b" * 32, pid=1, fingerprint="deadbeef"
        ),
    )
    monkeypatch.setattr(
        "radix_testnet.wallet.SignerClient.status",
        lambda self: {"ok": True, "signer_pid": 1, "fingerprint": "deadbeef"},
    )
    calls = {}
    monkeypatch.setattr(node_module, "serve", lambda **kwargs: calls.update(kwargs))
    with pytest.raises(SystemExit) as error:
        cli.main(
            [
                "--data-dir",
                str(tmp_path),
                "--backend",
                "python",
                "node",
                "--signer",
                str(tmp_path / "signer.json"),
            ]
        )
    assert "different wallet" in str(error.value)
    assert fingerprint in str(error.value)
    assert "node" not in calls, "the node must not serve after refusing the signer"


def test_the_node_command_delegates_to_a_matching_signer(tmp_path, monkeypatch, capsys):
    node = Node(data_dir=tmp_path, persist=True)
    fingerprint = node.faucet.fingerprint
    capsys.readouterr()
    monkeypatch.setattr(
        "radix_testnet.wallet.load_signer_descriptor",
        lambda path: SignerDescriptor(
            host="127.0.0.1",
            port=1,
            token=b"b" * 32,
            pid=1,
            fingerprint=fingerprint,
        ),
    )
    monkeypatch.setattr(
        "radix_testnet.wallet.SignerClient.status",
        lambda self: {"ok": True, "signer_pid": 1, "fingerprint": fingerprint},
    )
    calls = {}
    monkeypatch.setattr(node_module, "serve", lambda **kwargs: calls.update(kwargs))
    assert (
        cli.main(
            [
                "--data-dir",
                str(tmp_path),
                "--backend",
                "python",
                "node",
                "--signer",
                str(tmp_path / "signer.json"),
            ]
        )
        == 0
    )
    served = calls["node"]
    assert served.faucet.signer is not None, "the node command did not delegate its wallet"
    assert "delegated to" in capsys.readouterr().out


def test_the_sign_command_refuses_a_missing_descriptor(tmp_path):
    with pytest.raises(SystemExit) as error:
        cli.main(
            [
                "--data-dir",
                str(tmp_path),
                "--backend",
                "python",
                "sign",
                "--to",
                "gramm1not-a-real-address",
                "--amount",
                "100",
            ]
        )
    assert "no signing-service descriptor" in str(error.value)


def test_the_sign_command_submits_the_payload_the_service_signed(
    tmp_path, monkeypatch, capsys
):
    """The CLI is a client: it POSTs the public payload to /api/tx and holds no key."""
    descriptor = SignerDescriptor(
        host="127.0.0.1", port=1, token=b"c" * 32, pid=1, fingerprint="0123abcd"
    )
    canned = {"v": 5, "anchor": "00" * 32}
    monkeypatch.setattr(
        "radix_testnet.wallet.load_signer_descriptor", lambda path: descriptor
    )

    def fake_sign(self, recipient, amount, fee, *, chain_tip=None):
        self.last_response = {"signer_pid": 4242, "fingerprint": "0123abcd", "signed_ms": 7}
        return canned

    monkeypatch.setattr("radix_testnet.wallet.SignerClient.sign_spend", fake_sign)
    calls = {}

    def fake_request(url, payload=None):
        calls["url"], calls["payload"] = url, payload
        return {"id": "abc123"}

    monkeypatch.setattr(cli, "_request", fake_request)
    assert (
        cli.main(
            [
                "--data-dir",
                str(tmp_path),
                "--url",
                "http://127.0.0.1:8642",
                "--backend",
                "python",
                "sign",
                "--to",
                "gramm1recipient",
                "--amount",
                "100",
                "--fee",
                "10",
            ]
        )
        == 0
    )
    printed = capsys.readouterr().out
    assert "signed by the signing service" in printed
    assert "holds no spend key" in printed
    assert calls["url"].endswith("/api/tx")
    assert calls["payload"] == canned


# ---------------------------------------------------------- the real, slow evidence
_SETUP_SCRIPT = r"""
import json, os, pathlib, sys
sys.path.insert(0, os.environ["RADIX_W4_REPO"])
from radix_testnet import chain as C, params as P, mnemonic as M, store
from radix_testnet.wallet import Wallet, write_wallet_keystore

data = pathlib.Path(os.environ["RADIX_W4_DATA"])
passphrase = os.environ["RADIX_W4_PASSPHRASE"].encode()
params = P.parameters()
wallet = Wallet.from_mnemonic(M.new_phrase(128), params)
chain = C.Chain(parameters=params, depth=P.DEPTH)
chain.genesis([(wallet.accounts[0].public, 4000)])
store.save_chain(chain, data)
write_wallet_keystore(
    data, M.format_wallet_file(wallet.phrase, wallet.version), passphrase
)
print(json.dumps({
    "fingerprint": wallet.fingerprint,
    "height": chain.height,
    "tip": chain.blocks[-1].block_hash().hex(),
}))
"""


def _backend() -> str:
    return "rust" if rust_backend.available() else "python"


def _prepare_signer_data(directory: pathlib.Path) -> dict:
    """Create the signer's wallet, keystore and funded chain in a SUBPROCESS.

    The setup runs in a child process on purpose: the test process is the NODE process in the
    slow tests, and it must never hold the signing wallet's phrase. It learns only the public
    fingerprint and tip.
    """
    directory.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ)
    env.pop("RADIX_WALLET_PASSPHRASE", None)
    env.pop("RADIX_TESTNET_UNATTENDED", None)
    env.update(
        {
            "RADIX_W4_REPO": str(REPO),
            "RADIX_W4_DATA": str(directory),
            "RADIX_W4_PASSPHRASE": PASSPHRASE.decode(),
        }
    )
    result = subprocess.run(
        [sys.executable, "-c", _SETUP_SCRIPT],
        cwd=REPO,
        env=env,
        capture_output=True,
        text=True,
        timeout=600,
    )
    assert result.returncode == 0, result.stderr
    return __import__("json").loads(result.stdout.strip().splitlines()[-1])


def _start_signer(directory: pathlib.Path, backend: str):
    """Start the real `signer` command as a subprocess and return (process, descriptor)."""
    argv = [
        sys.executable,
        "-m",
        "radix_testnet.cli",
        "--data-dir",
        str(directory),
        "--backend",
        backend,
        "signer",
    ]
    env = dict(os.environ)
    env.pop("RADIX_WALLET_PASSPHRASE", None)
    env.pop("RADIX_TESTNET_UNATTENDED", None)
    if sys.platform == "win32":
        # PLAN W-4 tier 1: the signing process unlocks with the OS keystore, and there is NO
        # passphrase environment variable or passphrase file in this subprocess.
        save_wallet_passphrase_in_os_keystore(directory, PASSPHRASE)
        argv.append("--wallet-passphrase-keychain")
        assert not (directory / "wallet-passphrase.file").exists()
    else:
        # No OS-keystore backend on this platform in this build; the process boundary is the
        # same and is what this test is about.
        passphrase_file = directory / "wallet-passphrase.file"
        passphrase_file.write_bytes(PASSPHRASE)
        os.chmod(passphrase_file, 0o600)
        argv.extend(["--wallet-passphrase-file", str(passphrase_file)])
    process = subprocess.Popen(
        argv,
        cwd=REPO,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    descriptor_path = directory / SIGNER_DESCRIPTOR_FILE
    deadline = time.monotonic() + 300.0
    while time.monotonic() < deadline:
        if process.poll() is not None:
            output = process.stdout.read() if process.stdout else ""
            raise AssertionError(f"the signing service exited during startup:\n{output[-4000:]}")
        if descriptor_path.exists():
            try:
                return process, load_signer_descriptor(descriptor_path)
            except SignerError:
                pass  # the descriptor is being replaced atomically; retry
        time.sleep(0.1)
    process.terminate()
    raise AssertionError("timed out waiting for the signing-service descriptor")


def _stop_process(process) -> None:
    try:
        process.terminate()
    except OSError:  # pragma: no cover - already gone
        return
    try:
        process.wait(timeout=20)
    except subprocess.TimeoutExpired:  # pragma: no cover - a wedged service
        process.kill()
        process.wait(timeout=20)


@pytest.mark.slow
def test_a_spend_signed_in_another_process_is_accepted_by_a_node(monkeypatch, tmp_path):
    """W-4's done-when, with real cryptography: the node asks a helper process to sign.

    The node process (this test) holds a DIFFERENT wallet with no notes, every local prover
    entry point in it is poisoned, and the signer is a subprocess that generated the funded
    wallet in a third process. The transaction still verifies and mines, which is only possible
    because the proof was produced by the process holding the key.
    """
    data = tmp_path / "signer-data"
    setup = _prepare_signer_data(data)
    backend = _backend()
    process, descriptor = _start_signer(data, backend)
    try:
        parameters = P.parameters()
        prover.set_backend(backend)
        chain = store.load_chain(data, parameters, None)
        assert chain is not None and chain.blocks
        # The node's wallet is a different wallet and owns nothing on this chain.
        node_wallet = Wallet.from_mnemonic(M.new_phrase(128), parameters)
        node = Node(chain=chain, faucet=node_wallet, persist=False)
        assert node.faucet.fingerprint != setup["fingerprint"]
        recipient = Wallet.from_mnemonic(M.new_phrase(128), parameters)
        signer = SignerClient(descriptor)
        node.faucet.signer = signer
        _poison_local_signing(monkeypatch)
        result = node.send(recipient.receiving_address(0), 100, 10)
        # The signature is a valid one over a real statement: the chain accepted and mined it.
        node.mine()
        assert recipient.scan(node.chain) == 1
        assert recipient.balance == 100
        assert node.chain.height == 1
        # Evidence that signing physically happened elsewhere.
        assert signer.last_response["signer_pid"] == descriptor.pid
        assert signer.last_response["signer_pid"] != os.getpid()
        assert signer.last_response["fingerprint"] == setup["fingerprint"]
        assert result["amount"] == 100
    finally:
        _stop_process(process)


@pytest.mark.slow
def test_the_sign_cli_command_gets_a_real_signature_and_a_node_accepts_it(
    monkeypatch, tmp_path, capsys
):
    """The operator-facing path: `sign` (client process) -> `signer` -> node `/api/tx`.

    The CLI process is the node process here; it holds no spend key and its local provers are
    poisoned. The signer subprocess proves the spend, and the node mines the result.
    """
    data = tmp_path / "signer-data"
    setup = _prepare_signer_data(data)
    backend = _backend()
    prover.set_backend(backend)
    process, descriptor = _start_signer(data, backend)
    parameters = P.parameters()
    chain = store.load_chain(data, parameters, None)
    assert chain is not None and chain.blocks
    node_wallet = Wallet.from_mnemonic(M.new_phrase(128), parameters)
    node = Node(chain=chain, faucet=node_wallet, persist=False)
    recipient = Wallet.from_mnemonic(M.new_phrase(128), parameters)
    server, node = node_module.make_server("127.0.0.1", 0, node=node)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        base = f"http://127.0.0.1:{server.server_address[1]}"
        assert node.faucet.fingerprint != setup["fingerprint"]
        _poison_local_signing(monkeypatch)
        code = cli.main(
            [
                "--url",
                base,
                "--backend",
                backend,
                "--data-dir",
                str(data),
                "sign",
                "--to",
                recipient.receiving_address(0),
                "--amount",
                "100",
                "--fee",
                "10",
            ]
        )
        assert code == 0
        printed = capsys.readouterr().out
        assert "signed by the signing service" in printed
        assert "holds no spend key" in printed
        assert "submitted" in printed
        assert len(node.chain.mempool) == 1
        node.mine()
        assert recipient.scan(node.chain) == 1
        assert recipient.balance == 100
        assert descriptor.pid != os.getpid()
    finally:
        server.shutdown()
        server.server_close()
        _stop_process(process)
