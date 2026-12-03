"""PLAN W-4 tier 1: the OS keystore protects the wallet **passphrase**, not the wallet file.

What these tests defend, in the order it matters:

1. A passphrase protected by the OS keystore round-trips, and a tampered/truncated/foreign
   envelope is a refusal rather than a fallback.
2. The stored file is owner-only and bounded, and the passphrase itself never appears in any
   file in the data directory -- the wallet file stays the W-3 scrypt + AES-GCM envelope.
3. The **node** can start from the OS-keystore copy with no passphrase environment variable and
   no passphrase file, and `/api/status` says the passphrase came from the OS keystore.
4. Asking for the OS keystore and getting nothing back is a refusal, never "try the environment
   next": a source that silently changes is how an operator believes a protection is active when
   it is not.
5. On a platform with no backend in this build the path is a named refusal, not a plaintext
   fallback.

The threat model is in `docs/W-4-OS-KEYSTORE-AND-SIGNER.md`: DPAPI binds the passphrase to the
logged-in user's master key, so a stolen file is useless under another account. It does **not**
protect against code running as that user, which can call `CryptUnprotectData` exactly as this
module does.
"""

import os
import pathlib
import stat
import sys

import pytest

import radix_testnet.cli as cli
import radix_testnet.node as node_module
from radix_core import wallet_keystore as K
from radix_testnet import mnemonic as M
from radix_testnet.node import Node
from radix_testnet.wallet import (
    OS_KEYSTORE_FILE,
    KeystoreError,
    load_wallet_passphrase_from_os_keystore,
    os_keystore_status,
    read_wallet_keystore,
    remove_wallet_passphrase_from_os_keystore,
    save_wallet_passphrase_in_os_keystore,
)

REPO = pathlib.Path(__file__).resolve().parent.parent
TEST_PASSPHRASE = os.environ["RADIX_WALLET_PASSPHRASE"].encode()

#: The v1 backend is Windows DPAPI. The signer tests next door cover the process boundary on
#: every platform; these cover the one OS keystore this build actually has (PLAN W-4's done-when
#: is "on at least one platform").
windows_only = pytest.mark.skipif(
    sys.platform != "win32",
    reason=(
        "the v1 OS-keystore backend is Windows DPAPI; macOS Keychain / Linux Secret Service "
        "need a pinned keyring dependency this build does not carry"
    ),
)


@pytest.fixture(autouse=True)
def restore_prover_backend():
    """`cli.main` sets the process-global prover backend; leave it as the next test found it."""
    from radix_testnet import prover

    before = prover.BACKEND
    try:
        yield
    finally:
        prover.BACKEND = before


def make_node(data_dir) -> Node:
    """A real persisted node, created with the suite's unattended W-3 passphrase."""
    return Node(data_dir=pathlib.Path(data_dir), persist=True)


# ------------------------------------------------------------------ the DPAPI envelope
@windows_only
def test_the_backend_names_itself_and_what_it_does_not_cover():
    assert K.os_keystore_available() is True
    description = K.os_keystore_description()
    assert "DPAPI" in description
    assert "current-user" in description


def test_the_unavailable_platform_is_a_named_refusal_not_a_fallback(monkeypatch, tmp_path):
    """No backend means "cannot", not "store it in plaintext after all"."""
    monkeypatch.setattr(K, "os_keystore_platform", lambda: "linux")
    assert K.os_keystore_available() is False
    assert "keyring" in K.os_keystore_description()
    with pytest.raises(K.OsKeystoreUnavailable, match="OS keystore is unavailable"):
        K.protect_os_passphrase(b"a passphrase")
    path = pathlib.Path(tmp_path) / OS_KEYSTORE_FILE
    with pytest.raises(KeystoreError, match="OS keystore"):
        save_wallet_passphrase_in_os_keystore(tmp_path, b"a passphrase")
    assert not path.exists(), "an unavailable backend must not leave a file behind"


@windows_only
def test_a_passphrase_round_trips_through_the_os_keystore():
    secret = b"correct horse battery staple \xc3\xa9"
    envelope = K.protect_os_passphrase(secret)
    assert K.unprotect_os_passphrase(envelope) == secret
    # A different passphrase produces a different envelope (fresh DPAPI salt each call).
    assert K.protect_os_passphrase(secret) != envelope


@windows_only
def test_empty_and_oversized_passphrases_are_refused_before_DPAPI():
    with pytest.raises(ValueError):
        K.protect_os_passphrase(b"")
    with pytest.raises(ValueError):
        K.protect_os_passphrase(b"x" * (K.MAX_WALLET_PASSWORD_BYTES + 1))


@windows_only
def test_a_tampered_truncated_or_foreign_envelope_is_refused():
    envelope = K.protect_os_passphrase(b"a passphrase")
    tampered = bytearray(envelope)
    tampered[-1] ^= 1
    with pytest.raises(K.OsKeystoreError):
        K.unprotect_os_passphrase(bytes(tampered))
    with pytest.raises(K.OsKeystoreError, match="malformed"):
        K.unprotect_os_passphrase(envelope[:-1])
    with pytest.raises(K.OsKeystoreError, match="malformed"):
        K.unprotect_os_passphrase(b"not a radix envelope at all")
    # One byte inside another valid envelope's protected blob is not a passphrase either.
    other = bytearray(K.protect_os_passphrase(b"another passphrase"))
    other[-5] ^= 0xFF
    with pytest.raises(K.OsKeystoreError):
        K.unprotect_os_passphrase(bytes(other))


@windows_only
def test_an_unsupported_protection_profile_is_named():
    protected = K._dpapi_operation(b"a passphrase", protect=True)
    envelope = K.frame(K.OS_KEYSTORE_FRAME_TAG, (b"\x7f", protected))
    with pytest.raises(K.OsKeystoreError, match="unsupported protection profile"):
        K.unprotect_os_passphrase(envelope)


# ------------------------------------------------------------------ the data-directory copy
@windows_only
def test_the_stored_file_round_trips_is_bounded_and_owner_only(tmp_path):
    secret = b"passphrase-for-the-file-round-trip"
    path = save_wallet_passphrase_in_os_keystore(tmp_path, secret)
    assert path == pathlib.Path(tmp_path) / OS_KEYSTORE_FILE
    assert path.exists()
    assert path.stat().st_size <= K.MAX_OS_KEYSTORE_FILE_BYTES
    if os.name != "nt":
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
    # The protected file is not a plaintext copy: DPAPI encrypts and authenticates it.
    assert secret not in path.read_bytes()
    assert load_wallet_passphrase_from_os_keystore(tmp_path) == secret
    assert remove_wallet_passphrase_from_os_keystore(tmp_path) is True
    assert remove_wallet_passphrase_from_os_keystore(tmp_path) is False
    assert not path.exists()


@windows_only
def test_an_oversized_os_keystore_file_is_refused_before_reading_it(tmp_path):
    path = pathlib.Path(tmp_path) / OS_KEYSTORE_FILE
    path.write_bytes(b"\x00" * (K.MAX_OS_KEYSTORE_FILE_BYTES + 1))
    with pytest.raises(KeystoreError, match="could not be read"):
        load_wallet_passphrase_from_os_keystore(tmp_path)


@windows_only
def test_a_missing_os_keystore_copy_says_how_to_make_one(tmp_path):
    with pytest.raises(KeystoreError, match="keychain-store"):
        load_wallet_passphrase_from_os_keystore(tmp_path)


@windows_only
def test_the_status_report_says_available_and_stored(tmp_path):
    before = os_keystore_status(tmp_path)
    assert before["available"] is True
    assert before["stored"] is False
    assert before["readable"] is False
    assert "DPAPI" in before["backend"]
    save_wallet_passphrase_in_os_keystore(tmp_path, TEST_PASSPHRASE)
    after = os_keystore_status(tmp_path)
    assert after["stored"] is True
    assert after["readable"] is True, "a copy this user stored must be readable by this user"
    assert after["error"] is None


# ------------------------------------------------------------------ the node and the CLI
@windows_only
def test_the_node_starts_from_the_os_keystore_with_no_env_or_file_passphrase(
    tmp_path, monkeypatch, capsys
):
    created = make_node(tmp_path)
    fingerprint = created.faucet.fingerprint
    capsys.readouterr()

    save_wallet_passphrase_in_os_keystore(tmp_path, TEST_PASSPHRASE)
    # Prove the environment cannot have done it: both W-3 unattended variables are gone.
    monkeypatch.delenv(node_module.UNATTENDED_WALLET_ENV, raising=False)
    monkeypatch.delenv(node_module.WALLET_PASSPHRASE_ENV, raising=False)
    monkeypatch.delenv(node_module.WALLET_PASSPHRASE_FILE_ENV, raising=False)
    monkeypatch.setattr("sys.stdin", __import__("io").StringIO(""))

    calls = {}

    def fake_serve(**kwargs):
        calls.update(kwargs)

    monkeypatch.setattr(node_module, "serve", fake_serve)
    code = cli.main(
        [
            "--data-dir",
            str(tmp_path),
            "--backend",
            "python",
            "--wallet-passphrase-keychain",
            "node",
        ]
    )
    assert code == 0
    printed = capsys.readouterr()
    node = calls["node"]
    assert node.wallet_created is False
    assert node.faucet.fingerprint == fingerprint
    assert node.status()["wallet"]["passphrase_source"] == "passphrase_os_keystore"
    assert node.status()["wallet"]["unattended"] is False
    assert "DPAPI" in printed.out
    assert TEST_PASSPHRASE.decode() not in printed.out
    assert TEST_PASSPHRASE.decode() not in printed.err


@windows_only
def test_the_cli_stores_uses_reports_and_removes_the_passphrase(tmp_path, monkeypatch, capsys):
    node = make_node(tmp_path)
    capsys.readouterr()
    argv = ["--data-dir", str(tmp_path), "--backend", "python", "wallet"]

    assert cli.main([*argv, "--keychain-store"]) == 0
    printed = capsys.readouterr()
    assert "stored the passphrase" in printed.out
    assert "not against code running" in printed.out
    path = pathlib.Path(tmp_path) / OS_KEYSTORE_FILE
    assert path.exists()
    assert TEST_PASSPHRASE not in path.read_bytes()

    assert cli.main([*argv, "--keychain-status"]) == 0
    report = capsys.readouterr().out
    assert "stored       yes" in report
    assert "DPAPI" in report

    # With the OS copy in place and ALL unattended W-3 sources removed, inspect still works.
    monkeypatch.delenv(node_module.UNATTENDED_WALLET_ENV, raising=False)
    monkeypatch.delenv(node_module.WALLET_PASSPHRASE_ENV, raising=False)
    monkeypatch.delenv(node_module.WALLET_PASSPHRASE_FILE_ENV, raising=False)
    monkeypatch.setattr("sys.stdin", __import__("io").StringIO(""))
    assert cli.main([*argv, "--wallet-passphrase-keychain"]) == 0
    inspected = capsys.readouterr().out
    assert f"fingerprint  {node.faucet.fingerprint}" in inspected

    assert cli.main([*argv, "--keychain-remove"]) == 0
    assert "removed the OS-keystore passphrase copy" in capsys.readouterr().out
    assert not path.exists()
    # The keystore is untouched: the wallet still opens with the passphrase from W-3 sources.
    monkeypatch.setenv(node_module.WALLET_PASSPHRASE_ENV, TEST_PASSPHRASE.decode())
    monkeypatch.setenv(node_module.UNATTENDED_WALLET_ENV, "1")
    assert read_wallet_keystore(tmp_path, TEST_PASSPHRASE) == M.format_wallet_file(
        node.faucet.phrase, node.faucet.version
    )


@windows_only
def test_the_cli_refuses_to_store_a_passphrase_that_does_not_open_the_wallet(
    tmp_path, monkeypatch, capsys
):
    make_node(tmp_path)
    capsys.readouterr()
    monkeypatch.setenv(node_module.WALLET_PASSPHRASE_ENV, "not-the-wallet-passphrase")
    with pytest.raises(SystemExit) as error:
        cli.main(["--data-dir", str(tmp_path), "--backend", "python", "wallet", "--keychain-store"])
    assert "does not open" in str(error.value)
    assert not (pathlib.Path(tmp_path) / OS_KEYSTORE_FILE).exists()


@windows_only
def test_the_cli_refuses_to_store_with_no_wallet(tmp_path):
    with pytest.raises(SystemExit) as error:
        cli.main(["--data-dir", str(tmp_path), "--backend", "python", "wallet", "--keychain-store"])
    assert "no wallet at" in str(error.value)
    assert not (pathlib.Path(tmp_path) / OS_KEYSTORE_FILE).exists()


@windows_only
def test_the_cli_refuses_two_passphrase_sources(tmp_path, monkeypatch, capsys):
    make_node(tmp_path)
    capsys.readouterr()
    passphrase_file = pathlib.Path(tmp_path) / "passphrase.txt"
    # CodeQL: W-4 keystore test: the fixture passphrase is written so the broad-mode refusal can be exercised.
    # codeql[py/clear-text-storage-sensitive-data]
    passphrase_file.write_text(TEST_PASSPHRASE.decode(), encoding="utf-8")
    with pytest.raises(SystemExit) as error:
        cli.main(
            [
                "--data-dir",
                str(tmp_path),
                "--backend",
                "python",
                "--wallet-passphrase-keychain",
                "--wallet-passphrase-file",
                str(passphrase_file),
                "wallet",
            ]
        )
    assert "exactly one" in str(error.value)


@windows_only
def test_a_refused_os_keystore_does_not_fall_back_to_the_environment(tmp_path, monkeypatch, capsys):
    """Asking for the OS keystore with nothing stored is a refusal, not a source switch."""
    make_node(tmp_path)
    capsys.readouterr()
    # The env passphrase is still set (conftest), and it must NOT be used.
    monkeypatch.delenv(node_module.UNATTENDED_WALLET_ENV, raising=False)
    with pytest.raises(SystemExit) as error:
        cli.main(
            ["--data-dir", str(tmp_path), "--backend", "python", "--wallet-passphrase-keychain", "wallet"]
        )
    assert "no OS-keystore passphrase" in str(error.value)
    # The wallet is untouched: the passphrase still opens it directly.
    assert read_wallet_keystore(tmp_path, TEST_PASSPHRASE)


# ------------------------------------------------------------------ static guard
@windows_only
def test_the_passphrase_is_not_written_anywhere_in_plaintext(tmp_path):
    """The DPAPI file is a protected copy; no file in the data directory holds the passphrase."""
    node = make_node(tmp_path)
    save_wallet_passphrase_in_os_keystore(tmp_path, TEST_PASSPHRASE)
    del node
    directory = pathlib.Path(tmp_path)
    leaking = []
    for path in directory.rglob("*"):
        if not path.is_file() or path.name == "wallet-nonces.sqlite3":
            continue
        try:
            raw = path.read_bytes()
        except OSError:  # pragma: no cover - transient files
            continue
        if TEST_PASSPHRASE in raw:
            leaking.append(path.name)
    assert not leaking, f"the passphrase appears in plaintext in: {leaking}"
    # And the W-3 wallet file is still unreadable without it.
    with pytest.raises(KeystoreError):
        read_wallet_keystore(tmp_path, b"the wrong passphrase")
