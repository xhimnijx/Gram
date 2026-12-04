"""The product entry point: every command's help, diagnostics and honest errors.

These tests are fast: they call ``radix_testnet.entry.main`` in-process, no node is
started and nothing touches the network (the one client-command test points at a
port that was bound and immediately closed, so the refusal is immediate).

What is pinned here is the *product* contract, not the chain:

* every shipped subcommand answers ``--help`` with exit code 0;
* ``version`` and ``doctor`` are machine-readable under ``--json`` and their JSON
  is not polluted by a human banner;
* ``doctor`` says PASS on a fresh data directory and FAIL (non-zero, clean
  message) when a required check cannot pass;
* ``config`` shows the effective settings, writes the template once, and refuses
  to overwrite it without ``--force``;
* wrong invocations are exit code 2 with a sentence, and failures to reach a node
  are exit code 1 with a sentence -- never a traceback;
* the packaging contract the wheel depends on: the ``gram`` console script is
  declared, the runtime packages are included, and the wallet's static pages are
  package data (``radix_testnet/node.py`` serves them from ``__file__``).
"""

from __future__ import annotations

import json
import os
import pathlib
import shutil
import socket
import subprocess
import sys
import tomllib

import pytest

from radix_testnet import entry

REPO = pathlib.Path(__file__).resolve().parent.parent
PYPROJECT = REPO / "pyproject.toml"

SUBCOMMANDS = ("node", "miner", "wallet", "gui", "status", "version", "doctor", "config")


def _closed_port_url() -> str:
    """A loopback URL nothing is listening on, so the refusal does not wait on a firewall."""
    probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    finally:
        probe.close()
    return f"http://127.0.0.1:{port}"


def _run(capsys, *argv: str) -> tuple[int, str, str]:
    code = entry.main(list(argv))
    captured = capsys.readouterr()
    return code, captured.out, captured.err


# --------------------------------------------------------------------------- help


def test_root_help_lists_every_command_and_the_safety_line(capsys):
    code, out, _err = _run(capsys, "--help")
    assert code == 0
    assert "usage: gram" in out
    for command in SUBCOMMANDS:
        assert command in out, f"--help no longer lists {command!r}"
    assert entry.SAFETY in out
    assert "mainnet" in out.lower(), "help must not imply mainnet is usable"


@pytest.mark.parametrize("command", SUBCOMMANDS)
def test_every_subcommand_answers_help_with_exit_zero(command, capsys):
    code, out, err = _run(capsys, command, "--help")
    combined = (out + err).lower()
    assert code == 0, f"`gram {command} --help` exited {code}"
    assert "usage:" in combined
    assert command in combined


def test_no_arguments_prints_help_instead_of_an_error(capsys):
    code, out, err = _run(capsys)
    assert code == 0
    assert "usage: gram" in out
    assert err == ""


# --------------------------------------------------------------------------- version


def test_version_reports_the_runtime_and_protocol_versions(capsys):
    code, out, err = _run(capsys, "version")
    assert code == 0, err
    assert f"gram {entry.__version__}" in out
    assert "protocol" in out
    assert "tagged proof" in out
    assert entry.SAFETY in out


def test_version_json_is_machine_readable(capsys):
    code, out, err = _run(capsys, "--json", "version")
    assert code == 0, err
    payload = json.loads(out)  # the whole stdout must be the JSON document
    assert payload["gram"] == entry.__version__
    assert payload["protocol_version"] >= 1
    assert payload["ring_size"] == 1024
    assert payload["tagged_proof_bytes"] > 0
    assert payload["safety"] == entry.SAFETY


# --------------------------------------------------------------------------- doctor


def test_doctor_passes_in_a_fresh_data_directory(tmp_path, capsys):
    data_dir = tmp_path / "first-run"
    code, out, err = _run(capsys, "--data-dir", str(data_dir), "doctor")
    assert code == 0, out + err
    assert "result: PASS" in out
    for check in ("python", "runtime", "data-dir", "ports", "backend"):
        assert check in out
    assert data_dir.is_dir(), "doctor must create the data directory it reports on"
    assert "first coins" in out.lower()
    assert entry.SAFETY in out


def test_doctor_json_reports_every_check_and_the_first_coin_path(tmp_path, capsys):
    code, out, err = _run(capsys, "--json", "--data-dir", str(tmp_path / "d"), "doctor")
    assert code == 0, err
    payload = json.loads(out)
    assert payload["ok"] is True
    names = {check["name"] for check in payload["checks"]}
    assert {"python", "runtime", "data-dir", "ports", "backend"} <= names
    assert payload["network"] in entry.KNOWN_NETWORKS
    assert payload["first_coins"]["commands"] == ["gram node", "gram miner"]
    assert payload["first_coins"]["maturity_blocks"] > 0
    assert payload["safety"] == entry.SAFETY


def test_doctor_reports_a_port_in_use_without_failing_the_run(tmp_path, capsys):
    """A node may already be running: that is a warning, not a failed first-run check."""
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        port = listener.getsockname()[1]
        code, out, err = _run(
            capsys,
            "--data-dir",
            str(tmp_path / "d"),
            "doctor",
            "--port",
            str(port),
        )
    finally:
        listener.close()
    assert code == 0, out + err
    assert "in use" in out
    assert "[warn]" in out


def test_doctor_fails_cleanly_when_the_data_directory_cannot_be_used(tmp_path, capsys):
    blocked = tmp_path / "not-a-directory"
    blocked.write_text("a file, not a data directory", encoding="utf-8")
    code, out, err = _run(capsys, "--json", "--data-dir", str(blocked), "doctor")
    assert code == 1
    payload = json.loads(out)
    assert payload["ok"] is False
    data_check = next(check for check in payload["checks"] if check["name"] == "data-dir")
    assert data_check["ok"] is False
    assert "not writable" in data_check["detail"]


# --------------------------------------------------------------------------- config


def test_config_shows_the_effective_defaults(tmp_path, capsys):
    data_dir = tmp_path / "cfg"
    code, out, err = _run(capsys, "--data-dir", str(data_dir), "config")
    assert code == 0, err
    assert str(data_dir) in out
    assert "network      testnet" in out
    assert "backend" in out
    assert "127.0.0.1:8642" in out
    assert entry.SAFETY in out


def test_config_init_writes_the_template_once_and_then_needs_force(tmp_path, capsys):
    data_dir = tmp_path / "cfg"

    code, out, _err = _run(capsys, "--json", "--data-dir", str(data_dir), "config", "--init")
    assert code == 0
    written = json.loads(out)
    assert written["written"] == str(data_dir / "config.json")
    assert (data_dir / "config.json").is_file()

    # The template is the runtime's own schema, not a second copy of it.
    from radix_testnet import store

    assert store.load_config(data_dir) == store.DEFAULT_CONFIG

    code, _out, err = _run(capsys, "--data-dir", str(data_dir), "config", "--init")
    assert code == 2, "overwriting a config without --force must be refused"
    assert "--force" in err

    code, _out, _err = _run(capsys, "--data-dir", str(data_dir), "config", "--init", "--force")
    assert code == 0


def test_config_force_without_init_is_a_usage_error(tmp_path, capsys):
    code, _out, err = _run(capsys, "--data-dir", str(tmp_path), "config", "--force")
    assert code == 2
    assert "--init" in err


# --------------------------------------------------------------------------- errors


def test_unknown_command_is_a_usage_error(capsys):
    code, _out, err = _run(capsys, "frobnicate")
    assert code == 2
    assert "invalid choice" in err


def test_unknown_network_is_a_usage_error_before_anything_runs(capsys):
    code, _out, err = _run(capsys, "--network", "bogus", "config")
    assert code == 2
    assert "unknown network" in err


def test_unknown_network_from_the_environment_is_also_validated(monkeypatch, capsys):
    monkeypatch.setenv(entry.NETWORK_ENV, "not-a-network")
    code, _out, err = _run(capsys, "config")
    assert code == 2
    assert "unknown network" in err


def test_network_flag_is_reported_and_does_not_leak_into_the_environment():
    previous = os.environ.get(entry.NETWORK_ENV)
    try:
        assert entry.main(["--json", "--network", "devnet", "config"]) == entry.EXIT_OK
        assert os.environ.get(entry.NETWORK_ENV) == previous
    finally:
        if previous is None:
            os.environ.pop(entry.NETWORK_ENV, None)
        else:
            os.environ[entry.NETWORK_ENV] = previous


def test_status_without_a_node_fails_cleanly(capsys):
    code, out, err = _run(capsys, "status", "--url", _closed_port_url())
    assert code == 1
    assert out == ""
    assert "no node is answering" in err
    assert "gram node" in err
    assert "Traceback" not in err


def test_miner_without_a_node_fails_cleanly(capsys):
    code, _out, err = _run(capsys, "miner", "--once", "--url", _closed_port_url())
    assert code == 1
    assert "no node is answering" in err


def test_node_refuses_json_instead_of_silently_ignoring_it(tmp_path, capsys):
    """A long-running server has no single JSON document; saying so beats ignoring the flag."""
    code, _out, err = _run(capsys, "--json", "node", "--data-dir", str(tmp_path / "d"))
    assert code == 2
    assert "JSON" in err


def test_gui_refuses_json_instead_of_silently_ignoring_it(tmp_path, capsys):
    code, _out, err = _run(capsys, "--json", "gui", "--data-dir", str(tmp_path / "d"))
    assert code == 2
    assert "JSON" in err


def test_an_explicit_unavailable_backend_is_refused_with_the_build_instructions(capsys):
    """A command that would prove refuses up front instead of failing after a slow fallback."""
    from radix_testnet import rust_backend

    if rust_backend.available():
        pytest.skip("the Rust prover is built here, so the refusal path does not apply")
    code, out, err = _run(
        capsys, "--backend", "rust", "status", "--url", _closed_port_url()
    )
    assert code == 2
    assert "cargo build" in (out + err), "the refusal must carry the runtime's build instructions"


def test_wallet_command_without_a_wallet_fails_cleanly(tmp_path, capsys):
    code, out, err = _run(capsys, "--data-dir", str(tmp_path / "empty"), "wallet")
    assert code == 1
    combined = out + err
    assert "no wallet" in combined
    assert "Traceback" not in combined


def test_wallet_passthrough_keeps_the_legacy_option_surface(capsys):
    """`gram wallet` must not re-implement the wallet command: its options are the CLI's."""
    code, out, _err = _run(capsys, "wallet", "--help")
    assert code == 0
    assert "usage: gram wallet" in out
    for option in ("--restore", "--encrypt", "--plan", "--rescan", "--keychain-store", "--new"):
        assert option in out, f"the delegated wallet help lost {option}"


def test_node_help_lists_the_product_flags(capsys):
    code, out, _err = _run(capsys, "node", "--help")
    assert code == 0
    for flag in (
        "--p2p-port",
        "--peer",
        "--print-phrase",
        "--allow-genesis-wallet",
        "--stop-after",
    ):
        assert flag in out, f"`gram node --help` lost {flag}"


def test_miner_help_explains_the_first_coin_path(capsys):
    from radix_testnet import chain as C

    code, out, _err = _run(capsys, "miner", "--help")
    assert code == 0
    assert "--allow-empty" in out and "--no-empty" in out
    assert "coinbase-only" in out
    assert "first coins" in out
    assert str(C.COINBASE_MATURITY) in out


def test_root_help_names_the_first_coin_path(capsys):
    code, out, _err = _run(capsys, "--help")
    assert code == 0
    assert "first coins" in out.lower()
    assert "gram miner" in out


# --------------------------------------------------------------------------- wallet --new


def _phrase_from_keystore(tmp_path) -> str:
    import os as _os

    from radix_testnet import mnemonic as M
    from radix_testnet.node import WALLET_KEYSTORE_FILE
    from radix_testnet.wallet import read_wallet_keystore

    text = read_wallet_keystore(tmp_path, _os.environ["RADIX_WALLET_PASSPHRASE"].encode())
    phrase, _version = M.split_wallet_file(text)
    assert (tmp_path / WALLET_KEYSTORE_FILE).is_file()
    return phrase


def test_wallet_new_creates_a_random_wallet_and_refuses_to_overwrite(tmp_path, capsys):
    code, out, err = _run(capsys, "wallet", "--new", "--data-dir", str(tmp_path))
    assert code == 0, out + err
    assert "created a new random wallet" in out
    phrase = _phrase_from_keystore(tmp_path)

    from radix_testnet import mnemonic as M
    from radix_testnet import params as P

    assert M.normalise(phrase) != M.normalise(P.genesis_phrase())

    # The phrase is not printed unless explicitly requested.
    assert phrase not in out

    code, _out, err = _run(capsys, "wallet", "--new", "--data-dir", str(tmp_path))
    assert code == 2
    assert "--force" in err

    old = phrase
    code, out, err = _run(
        capsys, "wallet", "--new", "--force", "--print-phrase", "--data-dir", str(tmp_path)
    )
    assert code == 0, out + err
    assert "RECOVERY PHRASE" in out
    new_phrase = _phrase_from_keystore(tmp_path)
    assert new_phrase != old, "--force did not replace the wallet"
    assert new_phrase in out, "--print-phrase did not print the new phrase"


def test_wallet_new_json_is_machine_readable(tmp_path, capsys):
    code, out, err = _run(
        capsys, "--json", "wallet", "--new", "--print-phrase", "--data-dir", str(tmp_path)
    )
    assert code == 0, err
    payload = json.loads(out)
    assert payload["phrase_printed"] is True
    assert payload["wallet"]["fingerprint"]
    assert payload["phrase"] == _phrase_from_keystore(tmp_path)
    assert payload["safety"] == entry.SAFETY


def test_print_phrase_without_new_is_a_usage_error(tmp_path, capsys):
    code, _out, err = _run(capsys, "wallet", "--print-phrase", "--data-dir", str(tmp_path))
    assert code == 2
    assert "--new" in err


# --------------------------------------------------------------------------- module entry


def _subprocess_env() -> dict:
    env = dict(os.environ)
    env["PYTHONPATH"] = str(REPO) + os.pathsep + env.get("PYTHONPATH", "")
    return env


def test_the_module_entry_point_works_from_a_shell():
    result = subprocess.run(
        [sys.executable, "-m", "radix_testnet.entry", "--help"],
        cwd=REPO,
        env=_subprocess_env(),
        capture_output=True,
        text=True,
        timeout=180,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "usage: gram" in result.stdout
    assert "TESTNET" in result.stdout


def test_python_m_radix_testnet_still_works():
    """The legacy module entry point is the documented pre-product command; keep it working."""
    result = subprocess.run(
        [sys.executable, "-m", "radix_testnet", "--help"],
        cwd=REPO,
        env=_subprocess_env(),
        capture_output=True,
        text=True,
        timeout=180,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "usage: gram-testnet" in result.stdout


@pytest.mark.skipif(shutil.which("gram") is None, reason="the console script is not installed here")
def test_the_installed_console_script_runs():
    result = subprocess.run(
        ["gram", "--version"], capture_output=True, text=True, timeout=180
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert entry.__version__ in result.stdout


# --------------------------------------------------------------------------- packaging


def _pyproject() -> dict:
    with PYPROJECT.open("rb") as handle:
        return tomllib.load(handle)


def test_the_console_script_is_declared():
    scripts = _pyproject()["project"]["scripts"]
    assert scripts["gram"] == "radix_testnet.entry:main"


def test_the_wheel_ships_the_runtime_and_the_wallet_pages():
    """The runtime must be in the wheel, or `gram` works only from a checkout."""
    find = _pyproject()["tool"]["setuptools"]["packages"]["find"]
    for package in ("radix_core*", "radix_testnet*", "radix_desktop*"):
        assert package in find["include"], f"{package} is missing from the wheel"
    assert "archive*" in find["exclude"]
    package_data = _pyproject()["tool"]["setuptools"]["package-data"]
    assert package_data["radix_testnet"] == ["static/*.html"]


def test_the_known_network_set_is_the_node_s_own():
    """A product CLI that offers a network the node refuses is a bad first run."""
    from radix_testnet import node

    assert entry.KNOWN_NETWORKS == node._KNOWN_NETWORKS
    assert entry.NETWORK_ENV == node.NETWORK_ENV
