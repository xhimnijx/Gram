"""PLAN O-3: prove a **default install** exposes no secret in its data directory.

The claim is negative, so the tests observe a real default install: a persisted node started on a
temporary data directory with **no configuration file, no environment variable and no flags**
(`tests/o3_support.py::first_run`). The wallet passphrase is typed through the real interactive
prompt path; only the console is simulated, because a test process has none.

Three properties are proved, in the order the plan asks for them:

1. **What is created.** The exact file set is asserted against an allowlist. A new file -- above
   all a new *secret* file -- cannot appear without this audit being revisited.
2. **What is exposed.** Every file's BYTES are scanned for the actual secret values in every
   encoding they could leak in (the passphrase, the recovery phrase, the wallet seed and
   entropy, the account spend secret, the p2p node-key seed). This project was already caught by
   a test that checked no field was *named* ``secret`` while the value was published in a
   differently-named field, so a name check is not a check. The one file that legitimately holds
   a secret is ``node.key``, and the test names it explicitly.
3. **What is logged.** The log and the console are scanned for the same values, with a positive
   control (the log really contains the startup events) so a "clean" log cannot be an empty one.

The prompt emulation is the only test double. `resolve_wallet_passphrase`, the keystore
envelope, the file modes, the persistence and the log are the shipped code.
"""

from __future__ import annotations

import json
import os
import pathlib
import threading
import urllib.request

import pytest
import o3_support as S

from radix_testnet import mnemonic as M
from radix_testnet import node as N
from radix_testnet.wallet import KEYSTORE_FILE, KeystoreError, read_wallet_keystore


# --------------------------------------------------------------- 1. the default-install inventory


def test_a_default_first_run_creates_exactly_the_known_files(tmp_path, monkeypatch):
    """The inventory is an allowlist: the test fails when a file appears that nobody classified."""
    data_dir = pathlib.Path(tmp_path) / "data"
    node = S.first_run(monkeypatch, data_dir)

    assert S.files_in(data_dir) == S.DEFAULT_INSTALL_FILES, (
        "the default install created a different file set than the audited inventory: "
        f"{sorted(S.files_in(data_dir))}"
    )
    # The wallet exists, and it is the encrypted keystore -- never the pre-W-3 plaintext file.
    assert (data_dir / KEYSTORE_FILE).is_file()
    assert not (data_dir / S.LEGACY_PHRASE_FILE).exists(), (
        "a default install must never write the plaintext recovery phrase"
    )
    # The opt-in files are absent: no RPC token, no signing-service descriptor, no OS-keystore
    # passphrase copy, no faucet/webhook config. A default install configures none of them.
    for absent in ("wallet-passphrase.dpapi", "signer.json", "rpc.json", "rpc-token",
                   "faucet.json", "webhooks.json", "chain.json-wal", "chain.json-shm"):
        assert not (data_dir / absent).exists(), f"{absent} was created by a default install"
    # The secrets that exist are the p2p identity and the encrypted wallet.
    assert S.DEFAULT_INSTALL_SECRET_FILES <= S.files_in(data_dir)
    assert node.faucet.phrase, "the wallet must have a recovery phrase"


def test_a_default_first_run_writes_no_secret_value_in_plaintext_anywhere(tmp_path, monkeypatch):
    """The central negative claim: no file contains any secret VALUE, searched as bytes.

    The scan reports *which* files contain each value, so a leak is named. Three values are
    allowed to exist anywhere, and each is named exactly: the negative result is a claim about
    the whole directory, not about a list of interesting files.
    """
    data_dir = pathlib.Path(tmp_path) / "data"
    node = S.first_run(monkeypatch, data_dir)
    needles = S.secret_values(node, S.PASSPHRASE)

    hits = S.byte_scan(data_dir, needles)

    # Allowed: the p2p private seed is stored (as hex) in its own 0600 file and nowhere else.
    # That file *is* the protected copy; the value must not be published anywhere else.
    assert hits["p2p node-key seed (hex)"] == ["node.key"], (
        "the p2p node-key seed must exist only in node.key; found in "
        f"{hits['p2p node-key seed (hex)']}"
    )
    assert hits["p2p node-key seed (raw)"] == []

    # Everything else is a plaintext leak of a secret if it appears in ANY file.
    for label in (
        "wallet passphrase (utf-8)",
        "recovery phrase (utf-8)",
        "BIP-39 entropy (raw)",
        "wallet seed (raw)",
        "wallet seed (hex)",
        "account spend secret (encoded polynomials)",
        "account viewing secret (raw)",
    ):
        assert hits[label] == [], f"the {label} appears in plaintext in {hits[label]}"

    # Positive controls: the scan is looking at a real, populated install, and the wallet file
    # really is the encrypted envelope (not, say, an empty file that trivially leaks nothing).
    keystore = (data_dir / KEYSTORE_FILE).read_bytes()
    assert b"radix/wallet-secret-file/v1" in keystore, "the keystore is not the W-3 envelope"
    assert len(keystore) > 200
    log = (data_dir / "node.log").read_bytes()
    assert b"wallet.keystore_created" in log, "the log did not record the keystore creation"
    assert node.faucet.fingerprint.encode() in log, "the log is missing the wallet fingerprint"
    assert S.read_all(data_dir), "the directory scan found no files"


def test_the_default_log_and_console_output_never_contain_a_secret(tmp_path, monkeypatch, capsys):
    """The log is what an operator pastes into a bug report; the console is the journal."""
    data_dir = pathlib.Path(tmp_path) / "data"
    node = S.first_run(monkeypatch, data_dir)
    printed = capsys.readouterr()
    captured = (printed.out + printed.err).encode("utf-8")
    needles = S.secret_values(node, S.PASSPHRASE)

    for label, needle in needles.items():
        assert needle not in captured, f"the {label} reached stdout/stderr during a default start"
        assert needle not in (data_dir / "node.log").read_bytes(), (
            f"the {label} was written to node.log"
        )
    # Positive control: the default start does log, and it is the file that was just scanned.
    assert "node.start" in printed.err or "node.start" in printed.out
    assert b"node.start" in (data_dir / "node.log").read_bytes()


def test_posix_default_install_secret_files_are_owner_only(tmp_path, monkeypatch):
    """On POSIX the two secret files are 0600. (Windows has no POSIX mode; see findings doc.)"""
    if os.name == "nt":
        pytest.skip(
            "POSIX mode bits are not enforced on Windows; the Windows ACL check needs a Linux "
            "run (this test runs on the ubuntu-latest CI job)"
        )
    data_dir = pathlib.Path(tmp_path) / "data"
    S.first_run(monkeypatch, data_dir)

    for name in sorted(S.DEFAULT_INSTALL_SECRET_FILES):
        mode = S.posix_mode(data_dir / name)
        assert mode is not None
        assert S.is_owner_only(mode), f"{name} is {mode:o}, not 0600 (group/other can read it)"
    # The directory itself must not be writable by group or other: another user who can write
    # the directory can replace a secret file, which is as bad as reading one.
    directory_mode = S.posix_mode(data_dir)
    assert directory_mode is not None
    assert not directory_mode & 0o022, (
        f"the data directory is {directory_mode:o}; group/other can write it"
    )


# ------------------------------------------------------- 2. the no-terminal default install


def test_a_default_first_run_with_no_terminal_refuses_and_creates_no_wallet(
    tmp_path, monkeypatch
):
    """W-3's refusal-not-fallback rule, observed on the default (no-config) path.

    A service manager has no terminal. The node must refuse rather than create a wallet nobody
    can unlock, and it must not leave a secret behind while doing so. It still creates its p2p
    identity first -- recorded here because "a refused first start is not an empty directory".
    """
    data_dir = pathlib.Path(tmp_path) / "data"
    S.unset_default_install_environment(monkeypatch)
    monkeypatch.setattr(N, "_interactive_terminal_available", lambda: False)

    with pytest.raises(N.StateError) as error:
        N.Node(data_dir=data_dir, persist=True)
    assert "no terminal" in str(error.value)
    assert "passphrase" in str(error.value)

    assert S.files_in(data_dir) == S.REFUSED_FIRST_RUN_FILES
    assert not (data_dir / KEYSTORE_FILE).exists(), (
        "a refused first run must not create a wallet keystore it cannot unlock"
    )
    # The identity it DID create is a secret, and must not be published beside itself.
    seed = S._node_key_seed(data_dir)
    assert seed.hex().encode() in (data_dir / "node.key").read_bytes()
    assert seed.hex().encode() not in (data_dir / "node.log").read_bytes()
    assert seed not in (data_dir / "node.log").read_bytes()
    if os.name != "nt":
        mode = S.posix_mode(data_dir / "node.key")
        assert mode == 0o600, f"node.key left behind by a refused start is {mode:o}, not 0600"


# ------------------------------------- 3. the passphrase is the only thing that opens the wallet


def test_the_default_passphrase_is_what_opens_the_keystore_and_a_wrong_one_is_refused(
    tmp_path, monkeypatch
):
    """Positive control for the leak scan: the passphrase is real, used, and required."""
    data_dir = pathlib.Path(tmp_path) / "data"
    node = S.first_run(monkeypatch, data_dir)
    expected = M.format_wallet_file(node.faucet.phrase, node.faucet.version)

    assert read_wallet_keystore(data_dir, S.PASSPHRASE) == expected
    with pytest.raises(KeystoreError):
        read_wallet_keystore(data_dir, b"not-the-passphrase-and-not-in-any-file")
    # A restart with the same prompt passphrase derives the same wallet: the passphrase is the
    # only copy of the unlock material, so the operator must be told to keep it.
    restarted = S.reopen(monkeypatch, data_dir)
    assert restarted.faucet.fingerprint == node.faucet.fingerprint


def test_the_default_status_routes_publish_no_secret_value(tmp_path, monkeypatch):
    """The HTTP surface a default install exposes must not carry the secrets it holds."""
    data_dir = pathlib.Path(tmp_path) / "data"
    node = S.first_run(monkeypatch, data_dir)
    server, node = N.make_server("127.0.0.1", 0, node=node)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        port = server.server_address[1]
        bodies = {}
        for route in ("/api/status", "/api/accounts"):
            with urllib.request.urlopen(f"http://127.0.0.1:{port}{route}", timeout=10) as reply:
                bodies[route] = reply.read()
    finally:
        server.shutdown()
        server.server_close()

    needles = S.secret_values(node, S.PASSPHRASE)
    for route, body in bodies.items():
        for label, needle in needles.items():
            assert needle not in body, f"{route} published the {label}"
    # Positive controls: the routes answered, and the answers are the expected documents.
    assert json.loads(bodies["/api/status"])["wallet"]["fingerprint"] == node.faucet.fingerprint
    assert "accounts" in json.loads(bodies["/api/accounts"])


# ----------------------------------------------------- the trap: scanning bytes, not field names


def test_the_byte_scanner_finds_a_secret_in_a_differently_named_file(tmp_path):
    """The scanner must catch a value that is published under an innocent name.

    This is the exact failure this project has already paid for: a test that checked no field
    was NAMED ``secret`` while the secret sat in a field called something else. Here the value
    is written to a file called ``innocent-config.json`` under a key called ``note``; a
    name-based test would pass, and this scanner must fail.
    """
    root = pathlib.Path(tmp_path) / "install"
    root.mkdir()
    (root / "innocent-config.json").write_text(
        # CodeQL: Scanner self-test: the fixture passphrase goes under an innocently-named key ON PURPOSE, to prove the
        # CodeQL: byte scanner finds a secret that is not called one. That is the anti-regression for this whole audit.
        # codeql[py/clear-text-storage-sensitive-data]
        json.dumps({"note": S.PASSPHRASE.decode(), "kind": "not-a-secret-honest"}),
        encoding="utf-8",
    )
    hits = S.byte_scan(root, {"passphrase": S.PASSPHRASE})
    assert hits["passphrase"] == ["innocent-config.json"], (
        "the scanner missed a secret written under a name that does not mention a secret"
    )


def test_the_wallet_phrase_is_not_written_in_the_keystore_or_the_nonces_database(
    tmp_path, monkeypatch
):
    """Two specific files the naive audit skipped: the keystore and the AEAD nonce registry."""
    data_dir = pathlib.Path(tmp_path) / "data"
    node = S.first_run(monkeypatch, data_dir)
    phrase = node.faucet.phrase.encode()
    seed = bytes(node.faucet.seed)

    for name in (KEYSTORE_FILE, "wallet-nonces.sqlite3"):
        blob = (data_dir / name).read_bytes()
        assert phrase not in blob, f"the recovery phrase appears in plaintext in {name}"
        assert seed not in blob, f"the wallet seed appears in plaintext in {name}"
        assert S.PASSPHRASE not in blob, f"the passphrase appears in plaintext in {name}"
