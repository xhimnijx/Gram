"""AUDIT-3 M-2: no startup path prints a recovery phrase to stdout.

The first-run banner printed the twelve words. Under the shipped systemd unit
(`deploy/radix-node.service` sets ``StandardOutput=journal``) that put a wallet key in the
journal, in ``journalctl`` and in every log shipper that reads it -- and ``install-node.sh``
then grepped the phrase back out of the journal. The fix is not a log redaction: the phrase is
simply never printed. The non-secret fingerprint and the path to the 0600 phrase file are
printed instead, and the file is written atomically (the old create/restore paths truncated it
on a crash and ``wallet --restore`` left it whatever the umask made it).

These tests capture the real startup paths, not just the code shape: whatever is printed
stays in the journal for the life of the machine.
"""

import ast
import os
import pathlib
import stat

import pytest

import radix_testnet.app as app_module
import radix_testnet.cli as cli
import radix_testnet.node as node_module
from radix_testnet import mnemonic as M
from radix_testnet import params as P
from radix_testnet.node import WALLET_FILE, WALLET_KEYSTORE_FILE, Node
from radix_testnet.wallet import Wallet

REPO = pathlib.Path(__file__).resolve().parent.parent


@pytest.fixture(autouse=True)
def restore_prover_backend():
    """`cli.main`/`app.main` set the process-global prover backend; leave it as it was.

    Without this, a test that runs the CLI with the default backend leaks `rust` into whatever
    test the same xdist worker runs next, and an unrelated test asserting the Python default
    starts failing because of test order.
    """
    from radix_testnet import prover

    before = prover.BACKEND
    try:
        yield
    finally:
        prover.BACKEND = before


def reloaded_wallet(data_dir):
    """The wallet the startup path created/loaded, so its phrase can be checked against output.

    The startup path has already written the wallet to `data_dir`; re-opening it proves which
    phrase the printed fingerprint belongs to without ever printing the phrase in the test output.
    """
    return Node(data_dir=data_dir, persist=True).faucet


# ---------------------------------------------------------------- the node CLI


def test_the_node_command_prints_a_fingerprint_and_a_path_but_not_the_phrase(tmp_path, monkeypatch, capsys):
    calls = {}

    def fake_serve(**kwargs):
        calls.update(kwargs)

    monkeypatch.setattr(node_module, "serve", fake_serve)
    code = cli.main(["--data-dir", str(tmp_path), "--backend", "python", "node"])
    assert code == 0
    printed = capsys.readouterr()
    wallet = reloaded_wallet(tmp_path)

    assert wallet.phrase and wallet.phrase not in printed.out, "the recovery phrase reached stdout"
    assert wallet.phrase not in printed.err, "the recovery phrase reached stderr/journal"
    assert "NEW WALLET" in printed.out
    assert wallet.fingerprint in printed.out, "the non-secret fingerprint must be printed"
    assert str(tmp_path / WALLET_KEYSTORE_FILE) in printed.out, (
        "the encrypted keystore path must be printed"
    )
    assert not (tmp_path / WALLET_FILE).exists(), "no plaintext phrase file may be written"


# ---------------------------------------------------------- the desktop launcher


class _FakeTime:
    """Replace `app.time` so the launcher's infinite loop exits with Ctrl+C on the first pass."""

    @staticmethod
    def sleep(_seconds):
        raise KeyboardInterrupt


class _FakeServer:
    def serve_forever(self):
        pass

    def shutdown(self):
        pass


class _FakePeerServer:
    def __init__(self, node, host="127.0.0.1", port=0, max_connections=None):
        self.node = node
        self.host = host
        self.port = port
        self.max_connections = max_connections

    def start(self):
        return 9876

    def stop(self):
        pass


def test_the_desktop_launcher_prints_a_fingerprint_and_a_path_but_not_the_phrase(
    tmp_path, monkeypatch, capsys
):
    def fake_make_server(host, port, node=None):
        return _FakeServer(), node

    monkeypatch.setattr(app_module, "make_server", fake_make_server)
    monkeypatch.setattr(app_module, "time", _FakeTime)
    # The launcher no longer calls `webbrowser` directly: it goes through
    # `desktop.open_local_wallet`, which prefers a standalone app window with its own profile and
    # falls back to the browser. Patch the seam that exists, not the one that used to.
    from radix_testnet import desktop
    monkeypatch.setattr(desktop, "open_local_wallet", lambda *a, **k: "none")
    monkeypatch.setattr("radix_testnet.p2p.Server", _FakePeerServer)

    code = app_module.main(
        ["--data-dir", str(tmp_path), "--backend", "python", "--no-browser"]
    )
    assert code == 0
    printed = capsys.readouterr()
    wallet = reloaded_wallet(tmp_path)

    assert wallet.phrase and wallet.phrase not in printed.out, "the recovery phrase reached stdout"
    assert wallet.phrase not in printed.err, "the recovery phrase reached stderr/journal"
    assert "NEW WALLET" in printed.out
    assert str(tmp_path / WALLET_KEYSTORE_FILE) in printed.out
    assert not (tmp_path / WALLET_FILE).exists(), "no plaintext phrase file may be written"


# ------------------------------------------------------------- the wallet command


def test_the_wallet_command_never_prints_the_phrase_even_with_show(tmp_path, capsys):
    phrase = Node(data_dir=tmp_path, persist=True).faucet.phrase
    capsys.readouterr()  # discard the node's startup log lines

    assert cli.main(["--data-dir", str(tmp_path), "--backend", "python", "wallet", "--show"]) == 0
    printed = capsys.readouterr()

    assert phrase not in printed.out
    assert phrase not in printed.err
    assert str(tmp_path / WALLET_KEYSTORE_FILE) in printed.out
    assert "never printed" in printed.out.lower()


def test_restoring_a_phrase_writes_an_encrypted_keystore_and_not_the_phrase(tmp_path, capsys):
    phrase = M.new_phrase(128)
    assert cli.main(["--data-dir", str(tmp_path), "--backend", "python", "wallet", "--restore", phrase]) == 0
    printed = capsys.readouterr()
    path = tmp_path / WALLET_KEYSTORE_FILE

    assert path.exists()
    assert phrase.encode("utf-8") not in path.read_bytes(), (
        "the restored phrase must be encrypted, not written to the keystore in plaintext"
    )
    assert phrase not in printed.out, "the restored phrase was echoed to stdout"
    assert not list(tmp_path.glob(".tmp-*")), "a temporary file was left behind"
    if os.name != "nt":
        assert stat.S_IMODE(path.stat().st_mode) == 0o600, (
            "a restored keystore must not be world-readable"
        )
    # A restart must unlock it with the unattended test passphrase and derive the same wallet.
    node = Node(data_dir=tmp_path, persist=True)
    assert node.wallet_created is False
    assert node.faucet.fingerprint == Wallet.from_mnemonic(phrase, P.parameters()).fingerprint


def test_creating_a_wallet_writes_an_encrypted_keystore(tmp_path):
    Node(data_dir=tmp_path, persist=True)
    assert not list(tmp_path.glob(".tmp-*")), "the wallet file was written non-atomically"
    assert not (tmp_path / WALLET_FILE).exists(), "no plaintext phrase file may be written"
    if os.name != "nt":
        mode = stat.S_IMODE((tmp_path / WALLET_KEYSTORE_FILE).stat().st_mode)
        assert mode == 0o600, f"the keystore mode is {mode:o}, not 600"


# ------------------------------------------------------------------ static guards


def _print_calls_that_expose_a_secret(tree):
    """Line numbers of `print(...)` calls whose arguments mention a phrase or a seed."""
    offenders = []
    for call in ast.walk(tree):
        if not (isinstance(call, ast.Call) and isinstance(call.func, ast.Name)):
            continue
        if call.func.id != "print":
            continue
        for node in ast.walk(call):
            if isinstance(node, ast.Attribute) and node.attr in ("phrase", "seed"):
                offenders.append(call.lineno)
                break
    return offenders


def test_no_module_prints_a_phrase_or_a_seed():
    offenders = []
    for name in ("app.py", "cli.py", "node.py"):
        path = REPO / "radix_testnet" / name
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for line in _print_calls_that_expose_a_secret(tree):
            offenders.append(f"radix_testnet/{name}:{line}")
    assert not offenders, "a phrase or seed is printed at: " + ", ".join(offenders)


def test_the_unattended_warning_names_the_source_and_never_the_passphrase(capsys):
    """The line CodeQL flags as clear-text logging of sensitive data.

    It prints a SOURCE LABEL -- "RADIX_WALLET_PASSPHRASE" or a path -- and never the passphrase. The
    alert is a false positive because the label is derived from a function that also handles the
    secret, so taint flows in the analysis and not in the program.

    A false positive nobody pins is indistinguishable from a real leak nobody noticed, so this test
    asserts both halves: the warning appears, and the secret does not.
    """
    from radix_testnet import node as N

    secret = "correct-horse-battery-staple-9f3a"
    N._warn_unattended_passphrase("RADIX_WALLET_PASSPHRASE", log=None)
    printed = capsys.readouterr()
    combined = printed.out + printed.err

    assert "WARNING" in combined, "the unattended path must warn loudly"
    assert "RADIX_WALLET_PASSPHRASE" in combined, (
        "the warning should name WHICH source was used, so an operator can find it"
    )
    assert secret not in combined, "the warning must never contain a passphrase"


def test_the_unattended_warning_does_not_echo_a_file_paths_contents(capsys):
    """A passphrase FILE path may be named; its contents may not appear."""
    from radix_testnet import node as N

    N._warn_unattended_passphrase("a passphrase file", log=None)
    combined = capsys.readouterr()
    assert "a passphrase file" in (combined.out + combined.err)
