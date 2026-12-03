"""PLAN W-3: the wallet is encrypted at rest, migration loses nothing, damage fails closed.

The properties these tests defend, in the order they matter:

1. A fresh node writes ``wallet.keystore`` (scrypt + AES-256-GCM) and a restart reads it back;
   nothing writes a plaintext phrase file any more.
2. A wrong passphrase, a corrupted keystore or a truncated one is a **refusal**, not "start
   fresh": no new wallet is created and the damaged file is left untouched.
3. Migrating a pre-W-3 ``wallet.mnemonic`` preserves the wallet (same fingerprint, addresses and,
   across a funded restart, the same balance) and removes the plaintext file only after the
   keystore has been re-opened and verified.
4. The unattended passphrase path is explicit, two-key, and visibly less safe (stderr warning +
   ``wallet.unattended`` in ``/api/status``).
"""

import io
import os
import pathlib

import pytest

from radix_core.providers import AeadNonceRegistry
from radix_core.wallet_keystore import (
    MAX_WALLET_SECRET_BYTES,
    WalletStoreError,
    open_secret_v1,
    seal_secret_v1,
)
from radix_testnet import cli
from radix_testnet import mnemonic as M
from radix_testnet import params as P
from radix_testnet.node import (
    UNATTENDED_WALLET_ENV,
    WALLET_FILE,
    WALLET_KEYSTORE_FILE,
    WALLET_PASSPHRASE_ENV,
    WALLET_PASSPHRASE_FILE_ENV,
    Node,
    StateError,
)
from radix_testnet.wallet import (
    KEYSTORE_NONCE_FILE,
    KeystoreError,
    Wallet,
    read_wallet_keystore,
    write_wallet_keystore,
)

from support import fund_node

PARAMETERS = P.parameters()
TEST_PASSPHRASE = os.environ[WALLET_PASSPHRASE_ENV].encode()


def unattended_only(monkeypatch):
    """Make the process look like an unattended testnet with the suite passphrase."""
    monkeypatch.setenv(UNATTENDED_WALLET_ENV, "1")
    monkeypatch.setenv(WALLET_PASSPHRASE_ENV, TEST_PASSPHRASE.decode())


def no_terminal(monkeypatch):
    """No interactive prompt can succeed in a test run."""
    monkeypatch.setattr("sys.stdin", io.StringIO(""))


# --------------------------------------------------------------- the envelope
def test_secret_envelope_round_trip_and_refusals(tmp_path):
    registry = AeadNonceRegistry(
        max_entries=None, database_path=tmp_path / "nonces.sqlite3"
    )
    envelope = seal_secret_v1(b"a wallet secret", b"correct passphrase", nonce_registry=registry)

    assert open_secret_v1(envelope, b"correct passphrase") == b"a wallet secret"
    with pytest.raises(WalletStoreError, match="password is incorrect"):
        open_secret_v1(envelope, b"wrong passphrase")

    tampered = bytearray(envelope)
    tampered[20] ^= 1  # inside the ciphertext, not the KDF profile byte
    with pytest.raises(WalletStoreError, match="incorrect|malformed"):
        open_secret_v1(bytes(tampered), b"correct passphrase")
    with pytest.raises(WalletStoreError, match="malformed"):
        open_secret_v1(envelope + b"trailing", b"correct passphrase")
    with pytest.raises(ValueError, match="1\\.\\."):
        seal_secret_v1(b"x" * (MAX_WALLET_SECRET_BYTES + 1), b"p", nonce_registry=registry)
    with pytest.raises(ValueError, match="persistent"):
        seal_secret_v1(
            b"a wallet secret",
            b"p",
            nonce_registry=AeadNonceRegistry(),  # process-local, not durable
        )


def test_secret_envelope_refuses_an_unsupported_kdf_profile(tmp_path):
    """A future KDF profile is refused as 'unsupported', not as a wrong password."""
    registry = AeadNonceRegistry(
        max_entries=None, database_path=tmp_path / "nonces.sqlite3"
    )
    envelope = bytearray(
        seal_secret_v1(b"a wallet secret", b"passphrase", nonce_registry=registry)
    )
    # The one-byte KDF profile. 2 is the CURRENT profile since C-10 M4, so a file that claims it is
    # opened with the current parameters and fails authentication; this test is about a profile the
    # build does not know at all.
    envelope[-1] = 3
    with pytest.raises(WalletStoreError, match="unsupported key-derivation profile"):
        open_secret_v1(bytes(envelope), b"passphrase")


# --------------------------------------------------------------- the node
def test_a_fresh_node_writes_only_an_encrypted_keystore(tmp_path):
    node = Node(data_dir=tmp_path, persist=True)
    assert node.wallet_created is True
    keystore = tmp_path / WALLET_KEYSTORE_FILE
    assert keystore.exists()
    assert not (tmp_path / WALLET_FILE).exists(), "no plaintext phrase file may be written"
    assert node.faucet.phrase.encode("utf-8") not in keystore.read_bytes()
    assert (tmp_path / KEYSTORE_NONCE_FILE).exists(), (
        "a keystore write must reserve its nonce durably"
    )
    status = node.status()["wallet"]
    assert status["fresh"] is True
    assert status["encrypted"] is True
    assert status["keystore_file"] == WALLET_KEYSTORE_FILE

    restarted = Node(data_dir=tmp_path, persist=True)
    assert restarted.wallet_created is False
    assert restarted.faucet.fingerprint == node.faucet.fingerprint
    assert restarted.status()["wallet"]["passphrase_source"] == "passphrase_env"
    assert restarted.status()["wallet"]["unattended"] is True


def test_the_keystore_unlocks_to_the_same_wallet_text(tmp_path):
    node = Node(data_dir=tmp_path, persist=True)
    text = read_wallet_keystore(tmp_path, TEST_PASSPHRASE)
    assert text == M.format_wallet_file(node.faucet.phrase, node.faucet.version)
    phrase, version = M.split_wallet_file(text)
    assert (
        Wallet.from_mnemonic(phrase, PARAMETERS, version or M.DERIVATION_VERSION).fingerprint
        == node.faucet.fingerprint
    )


def test_a_wrong_passphrase_is_refused_and_the_keystore_is_unchanged(tmp_path):
    Node(data_dir=tmp_path, persist=True)
    keystore = tmp_path / WALLET_KEYSTORE_FILE
    before = keystore.read_bytes()

    with pytest.raises(StateError, match="NO new wallet was created"):
        Node(data_dir=tmp_path, persist=True, wallet_passphrase=b"the wrong passphrase")

    assert keystore.read_bytes() == before, "a failed unlock must not modify the keystore"
    assert not (tmp_path / WALLET_FILE).exists()


@pytest.mark.parametrize(
    "damage",
    [
        pytest.param(lambda data: b"", id="empty"),
        pytest.param(lambda data: data[: len(data) // 2], id="truncated"),
        pytest.param(lambda data: data + b"trailing", id="trailing-bytes"),
        pytest.param(lambda data: b"not a radix wallet at all", id="garbage"),
    ],
)
def test_an_unreadable_keystore_refuses_instead_of_creating_a_new_wallet(tmp_path, damage):
    node = Node(data_dir=tmp_path, persist=True)
    keystore = tmp_path / WALLET_KEYSTORE_FILE
    damaged = damage(keystore.read_bytes())
    keystore.write_bytes(damaged)

    with pytest.raises(StateError) as error:
        Node(data_dir=tmp_path, persist=True)

    message = str(error.value)
    assert "NO new wallet was created" in message or "was left untouched" in message
    assert keystore.read_bytes() == damaged, "a refused keystore must not be rewritten"


# ------------------------------------------------------------- migration
def test_migration_preserves_address_and_balance_and_removes_the_plaintext(tmp_path):
    legacy_phrase = M.new_phrase(128)
    legacy = tmp_path / WALLET_FILE
    legacy.write_text(legacy_phrase + "\n", encoding="utf-8")
    expected = Wallet.from_mnemonic(legacy_phrase, PARAMETERS)

    node = Node(data_dir=tmp_path, persist=True)
    assert node.wallet_created is False, "a migrated wallet is loaded, not created"
    assert node.faucet.fingerprint == expected.fingerprint
    assert [a.public for a in node.faucet.accounts] == [a.public for a in expected.accounts]
    assert node.faucet.accounts[0].address == expected.accounts[0].address
    assert not legacy.exists(), "the plaintext wallet must be removed after a verified migration"
    assert (tmp_path / WALLET_KEYSTORE_FILE).exists()

    # Fund the chain, persist it, then restart from the keystore alone: the same wallet must own
    # the same notes and report the same balance.
    fund_node(node, 4_000)
    node._persist()
    node.faucet.scan(node.chain)
    balance = node.faucet.balance
    assert balance > 0

    restarted = Node(data_dir=tmp_path, persist=True)
    assert restarted.wallet_created is False
    assert restarted.faucet.fingerprint == expected.fingerprint
    assert restarted.faucet.accounts[0].address == expected.accounts[0].address
    assert restarted.faucet.balance == balance


def test_migration_refuses_when_both_files_disagree_and_deletes_nothing(tmp_path):
    Node(data_dir=tmp_path, persist=True)  # keystore for the genesis wallet
    other_phrase = M.new_phrase(128)
    legacy = tmp_path / WALLET_FILE
    legacy.write_text(other_phrase + "\n", encoding="utf-8")
    keystore = tmp_path / WALLET_KEYSTORE_FILE
    before = keystore.read_bytes()

    with pytest.raises(StateError, match="different wallet phrases"):
        Node(data_dir=tmp_path, persist=True)

    assert legacy.exists(), "a disagreement must not delete the plaintext wallet"
    assert keystore.read_bytes() == before, "a disagreement must not rewrite the keystore"


def test_an_interrupted_migration_is_finished_when_both_files_agree(tmp_path):
    node = Node(data_dir=tmp_path, persist=True)
    # Simulate the crash window: the keystore is written and verified, the plaintext not removed.
    legacy = tmp_path / WALLET_FILE
    legacy.write_text(node.faucet.phrase + "\n", encoding="utf-8")

    restarted = Node(data_dir=tmp_path, persist=True)
    assert restarted.wallet_created is False
    assert restarted.faucet.fingerprint == node.faucet.fingerprint
    assert not legacy.exists(), "a verified, matching plaintext copy must be removed"
    assert (tmp_path / WALLET_KEYSTORE_FILE).exists()


def test_an_unreadable_keystore_beside_plaintext_refuses_and_keeps_both(tmp_path):
    Node(data_dir=tmp_path, persist=True)
    keystore = tmp_path / WALLET_KEYSTORE_FILE
    damaged = b"corrupted keystore"
    keystore.write_bytes(damaged)
    legacy = tmp_path / WALLET_FILE
    phrase = M.new_phrase(128)
    legacy.write_text(phrase + "\n", encoding="utf-8")

    with pytest.raises(StateError, match="could not be unlocked"):
        Node(data_dir=tmp_path, persist=True)

    assert keystore.read_bytes() == damaged
    assert legacy.exists(), "plaintext must not be deleted while the keystore is unreadable"


# --------------------------------------------------- the unattended path (W-3)
def test_the_unattended_path_is_loud_and_reported(tmp_path, capsys):
    node = Node(data_dir=tmp_path, persist=True)
    printed = capsys.readouterr()
    assert "LESS SAFE" in printed.err
    assert TEST_PASSPHRASE.decode() not in printed.err
    status = node.status()["wallet"]
    assert status["passphrase_source"] == "passphrase_env"
    assert status["unattended"] is True


def test_a_passphrase_file_is_accepted_and_warned(tmp_path, capsys):
    secret_file = tmp_path / "wallet-passphrase.txt"
    secret_file.write_text("passphrase-from-a-file\n", encoding="utf-8")
    if os.name != "nt":
        # PLAN O-3 F4: a group/other-readable passphrase file is REFUSED (pinned in
        # test_testnet_o3_findings.py), so the accepted unattended path is the documented
        # 0600 file. On Windows the mode is a fiction and the inherited ACL applies.
        secret_file.chmod(0o600)
    data_dir = tmp_path / "data"
    node = Node(data_dir=data_dir, persist=True, wallet_passphrase_file=secret_file)
    printed = capsys.readouterr()
    assert node.status()["wallet"]["passphrase_source"] == "passphrase_file"
    assert "LESS SAFE" in printed.err

    restarted = Node(data_dir=data_dir, persist=True, wallet_passphrase_file=secret_file)
    assert restarted.wallet_created is False
    assert restarted.faucet.fingerprint == node.faucet.fingerprint

    with pytest.raises(StateError, match="NO new wallet was created"):
        Node(
            data_dir=data_dir,
            persist=True,
            wallet_passphrase_file=_wrong_passphrase_file(tmp_path),
        )


def _wrong_passphrase_file(tmp_path):
    secret_file = tmp_path / "wrong-passphrase.txt"
    secret_file.write_text("not-the-passphrase\n", encoding="utf-8")
    if os.name != "nt":
        # 0600 so the refusal under test is the WRONG PASSPHRASE, not O3-F4's broad-mode
        # refusal (a separate contract, pinned in test_testnet_o3_findings.py).
        secret_file.chmod(0o600)
    return secret_file


def test_the_environment_passphrase_needs_the_second_key(monkeypatch, tmp_path):
    """A stray RADIX_WALLET_PASSPHRASE alone must be refused, not silently honoured."""
    no_terminal(monkeypatch)
    monkeypatch.delenv(UNATTENDED_WALLET_ENV)
    monkeypatch.delenv(WALLET_PASSPHRASE_FILE_ENV, raising=False)
    monkeypatch.setenv(WALLET_PASSPHRASE_ENV, "a stray production value")

    with pytest.raises(StateError, match=f"{UNATTENDED_WALLET_ENV}=1"):
        Node(data_dir=tmp_path, persist=True)
    assert not (tmp_path / WALLET_KEYSTORE_FILE).exists()


def test_no_passphrase_source_refuses_and_creates_nothing(monkeypatch, tmp_path):
    no_terminal(monkeypatch)
    monkeypatch.delenv(UNATTENDED_WALLET_ENV)
    monkeypatch.delenv(WALLET_PASSPHRASE_ENV)
    monkeypatch.delenv(WALLET_PASSPHRASE_FILE_ENV, raising=False)

    with pytest.raises(StateError, match="passphrase is required"):
        Node(data_dir=tmp_path, persist=True)
    assert not (tmp_path / WALLET_KEYSTORE_FILE).exists()
    assert not (tmp_path / WALLET_FILE).exists()


def test_a_devnull_stdin_is_not_an_interactive_terminal():
    """On Windows `NUL` is a character device, so `isatty()` lies; a service must refuse, not hang.

    Run in a **subprocess** whose real stdin is ``DEVNULL``: monkeypatching ``sys.stdin`` from a
    pytest worker would not change the process's console handle, and the point is exactly the
    handle a service gets. The helper must answer False and must not prompt.
    """
    import subprocess
    import sys

    repo = pathlib.Path(__file__).resolve().parent.parent
    probe = (
        "from radix_testnet.node import _interactive_terminal_available; "
        "print(_interactive_terminal_available())"
    )
    result = subprocess.run(
        [sys.executable, "-c", probe],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        cwd=repo,
        timeout=120,
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "False"


# ------------------------------------------------------------------ the CLI
def test_the_cli_encrypts_a_plaintext_wallet_and_removes_it(tmp_path, capsys):
    phrase = M.new_phrase(128)
    legacy = tmp_path / WALLET_FILE
    legacy.write_text(phrase + "\n", encoding="utf-8")

    assert cli.main(["--data-dir", str(tmp_path), "--backend", "python", "wallet", "--encrypt"]) == 0
    printed = capsys.readouterr()
    assert phrase not in printed.out
    assert not legacy.exists()
    assert (tmp_path / WALLET_KEYSTORE_FILE).exists()
    assert phrase.encode("utf-8") not in (tmp_path / WALLET_KEYSTORE_FILE).read_bytes()


def test_the_cli_refuses_a_wrong_passphrase(tmp_path, capsys):
    Node(data_dir=tmp_path, persist=True)
    capsys.readouterr()
    wrong = _wrong_passphrase_file(tmp_path)

    with pytest.raises(SystemExit) as error:
        cli.main(
            [
                "--data-dir",
                str(tmp_path),
                "--backend",
                "python",
                "wallet",
                "--wallet-passphrase-file",
                str(wrong),
            ]
        )
    assert "cannot unlock" in str(error.value)
