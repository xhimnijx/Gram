"""Regression pins for two C-10 findings: the restore phrase on argv (H1) and passphrase retention (M5).

Both are about a secret living somewhere it does not need to: on the command line, and in the node's heap
for the process lifetime. Neither changes any cryptographic output, which is exactly why they need pins
rather than review attention every time.
"""

from __future__ import annotations

import io
import pathlib
import sys

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

from radix_testnet import cli  # noqa: E402

PHRASE = "abandon ability able about above absent absorb abstract absurd abuse access accident"


# --------------------------------------------------------------------------- H1: restore phrase
def test_restore_file_reads_the_phrase_from_a_file(tmp_path):
    path = tmp_path / "phrase.txt"
    path.write_text(PHRASE, encoding="utf-8")
    args = cli.build_parser().parse_args(["wallet", "--restore-file", str(path)])
    assert cli._restore_phrase(args) == PHRASE


def test_restore_file_dash_reads_stdin(monkeypatch):
    args = cli.build_parser().parse_args(["wallet", "--restore-file", "-"])
    monkeypatch.setattr(sys, "stdin", io.StringIO(PHRASE + "\n"))
    assert cli._restore_phrase(args) == PHRASE


def test_the_argv_form_warns_that_it_is_less_safe(capsys):
    args = cli.build_parser().parse_args(["wallet", "--restore", PHRASE])
    assert cli._restore_phrase(args) == PHRASE
    captured = capsys.readouterr()
    assert "command line" in captured.err
    assert "--restore-file" in captured.err


def test_the_two_forms_cannot_be_combined():
    args = cli.build_parser().parse_args(
        ["wallet", "--restore", PHRASE, "--restore-file", "x"]
    )
    with pytest.raises(SystemExit):
        cli._restore_phrase(args)


def test_the_help_text_prefers_the_file_form():
    """A user reads the help before the runbook; the warning has to be where they are looking."""
    parser = cli.build_parser()
    for action in parser._subparsers._group_actions:  # noqa: SLF001 - argparse internals, pinned deliberately
        for choice in action.choices.values():
            if choice.prog.endswith("wallet"):
                restore = next(a for a in choice._actions if a.dest == "restore")
                assert "LESS SAFE" in (restore.help or "")
                assert "--restore-file" in (restore.help or "")


# --------------------------------------------------------------------------- M5: passphrase retention
def test_the_node_consumes_the_constructor_passphrase(monkeypatch):
    """After an unlock, the node must not still hold the passphrase from its constructor."""
    from radix_testnet import node as N

    instance = N.Node.__new__(N.Node)  # no chain, no wallet: this pins the helper, not the node
    instance._wallet_passphrase = b"correct horse battery staple"
    instance._wallet_passphrase_file = None
    instance.wallet_passphrase_source = "provided"
    instance.log = lambda *a, **k: None

    monkeypatch.setattr(
        N, "resolve_wallet_passphrase", lambda **kwargs: (b"correct horse battery staple", "provided")
    )
    passphrase = instance._wallet_password(confirm=False, action="unlock")
    assert passphrase == b"correct horse battery staple"
    assert instance._wallet_passphrase is None, (
        "the node kept the constructor passphrase after unlocking; C-10 M5 is why it must not -- "
        "it then lives in every crash dump and debugger attach for the process lifetime"
    )
    # The file path is not secret and is kept, so a later operation can still read it.
    assert instance._wallet_passphrase_file is None

# --------------------------------------------------------------------------- M8: the binary path
def test_the_environment_cannot_choose_the_prover_binary(monkeypatch):
    """`RADIX_PROVE_BIN` names the executable that receives the proving request, so it needs an opt-in.

    The child gets the spend secret in its request. The four O-3 fixes removed the child's inherited
    environment; this pins that the parent's environment cannot silently redirect the executable either.
    """
    from radix_testnet import rust_backend as R

    monkeypatch.delenv(R._UNATTENDED_ENV, raising=False)
    monkeypatch.setenv("RADIX_PROVE_BIN", "/tmp/attacker-controlled")

    with pytest.raises(R.RustProverError, match="RADIX_TESTNET_UNATTENDED=1"):
        R.binary_path()

    # With the explicit opt-in the override works: CI and developer debug builds need it.
    monkeypatch.setenv(R._UNATTENDED_ENV, "1")
    assert R.binary_path() == pathlib.Path("/tmp/attacker-controlled")

    # And without the variable at all, the installed binary is used.
    monkeypatch.delenv("RADIX_PROVE_BIN", raising=False)
    assert R.binary_path() == R.DEFAULT_BINARY


def test_the_verify_binary_override_uses_the_same_gate(monkeypatch):
    from radix_testnet import rust_backend as R

    monkeypatch.delenv(R._UNATTENDED_ENV, raising=False)
    monkeypatch.setenv("RADIX_VERIFY_BIN", "/tmp/other-verifier")
    with pytest.raises(R.RustProverError, match="RADIX_TESTNET_UNATTENDED=1"):
        R.verify_binary_path()
    monkeypatch.setenv(R._UNATTENDED_ENV, "1")
    assert R.verify_binary_path() == pathlib.Path("/tmp/other-verifier")
