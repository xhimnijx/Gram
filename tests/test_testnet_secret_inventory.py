"""PLAN O-3: the secret inventory, the environment, and the keystore's refusal-not-fallback rule.

`docs/O-3-SECRETS-AND-LEAST-PRIVILEGE.md` is the prose inventory. This module makes the
inventory **executable**, so it cannot drift from the code:

1. Every module-level ``*_FILE`` string constant in ``radix_testnet`` must appear in
   :data:`FILE_INVENTORY` with a secret classification and the protection it relies on. A new
   file -- especially a new secret file -- fails this test until the audit classifies it.
2. The inventory's two "created by default" sets must equal the sets the default-install tests
   observed, so "a default install creates only these" is one fact, not two.
3. Every ``RADIX_*`` environment variable the code reads must be classified, and each one that
   carries a secret must name a non-environment alternative (or say explicitly that this build
   has none). Secrets in the environment are exposed to process listings, crash dumps and every
   child process; the recommendation is to use the file/OS-keystore source.
4. The OS-keystore path is a **refusal, not a fallback**: asking for the keystore when it holds
   nothing must not fall back to the environment, a file, or the interactive prompt. The test
   runs on every platform and booby-traps every would-be fallback.
"""

from __future__ import annotations

import ast
import os
import pathlib

import pytest
import o3_support as S

import radix_testnet.cli as cli
import radix_testnet.node as N
from radix_testnet import mnemonic as M
from radix_testnet.wallet import read_wallet_keystore

REPO = pathlib.Path(__file__).resolve().parent.parent


# ------------------------------------------------------------------------------ the file inventory
#
# Keys are file names as they appear in a data directory (or an operator-named file the node
# reads). `secret` is True, False, or "conditional" when the file carries a secret only if the
# operator puts one in it. `created_by_default` is about a *default* install. `protection` is how
# the file's contents are protected; it must say what is true on BOTH platforms it runs on.
FILE_INVENTORY = {
    "wallet.keystore": {
        "secret": True,
        "created_by_default": True,
        "writer": "node (first run, restore, encrypt)",
        "protection": (
            "W-3 envelope: scrypt N=2^15 -> AES-256-GCM, canonical frame; 0600 where POSIX modes "
            "apply; on Windows it inherits the data directory's ACL (no mode is enforced)"
        ),
    },
    "node.key": {
        "secret": True,
        "created_by_default": True,
        "writer": "node (first start)",
        "protection": (
            "Ed25519 private seed as hex; written through a 0600-created temporary file; POSIX "
            "0600; on Windows the data directory's inherited ACL is the protection"
        ),
    },
    "wallet-passphrase.dpapi": {
        "secret": True,
        "created_by_default": False,
        "writer": "operator (`wallet --keychain-store`)",
        "protection": (
            "Windows DPAPI, current-user scope + domain entropy, inside a strict frame; 0600 "
            "where POSIX modes apply; not created unless the operator asks"
        ),
    },
    "signer.json": {
        "secret": True,
        "created_by_default": False,
        "writer": "`signer` process",
        "protection": (
            "32-byte per-run signing token, loopback endpoint; atomic 0600 write; a loader "
            "refuses a group/other-readable descriptor on POSIX; removed on clean stop"
        ),
    },
    "wallet.mnemonic": {
        "secret": True,
        "created_by_default": False,
        "writer": "nothing in this build (legacy migration source only)",
        "protection": (
            "LEGACY plaintext phrase file: no encryption at all. Old builds wrote it 0600 "
            "where POSIX modes apply; this build only reads it to migrate into wallet.keystore "
            "and then removes it. A plaintext copy left after a migration is a failure, not a "
            "fallback"
        ),
    },
    "rpc.json": {
        "secret": False,
        "created_by_default": False,
        "writer": "operator",
        "protection": (
            "configuration only: names `token_file` (and TLS PEMs). It holds no token itself"
        ),
    },
    "rpc-token (any `token_file` name)": {
        "secret": True,
        "created_by_default": False,
        "writer": "operator",
        "protection": (
            "bearer token, one per line; read bounded; startup REFUSES a group/other-readable "
            "file on POSIX; on Windows the file's inherited ACL is the protection; the "
            "RADIX_RPC_TOKEN environment alternative is documented as less safe"
        ),
    },
    "faucet.json": {
        "secret": False,
        "created_by_default": False,
        "writer": "operator",
        "protection": (
            "configuration only: `source_phrase_file` names a phrase file; there is no inline "
            "phrase field"
        ),
    },
    "faucet source phrase file (operator-named)": {
        "secret": True,
        "created_by_default": False,
        "writer": "operator",
        "protection": (
            "a plaintext mnemonic that funds payouts; read bounded; startup REFUSES a "
            "group/other-readable file on POSIX; Windows ACL is the protection. docs/FAUCET.md "
            "says to keep it 0600 and to prefer a dedicated wallet"
        ),
    },
    "webhooks.json": {
        "secret": "conditional",
        "created_by_default": False,
        "writer": "operator",
        "protection": (
            "configuration. The inline `secret` field IS the HMAC key in plaintext and the "
            "node does not permission-check this file; `secret_file` (recommended by "
            "docs/WEBHOOKS.md) is checked and refused on POSIX when group/other-readable"
        ),
    },
    "webhook secret file (operator-named)": {
        "secret": True,
        "created_by_default": False,
        "writer": "operator",
        "protection": (
            "HMAC signing key; read bounded; startup REFUSES a group/other-readable file on "
            "POSIX; minimum 32 bytes; Windows ACL is the protection"
        ),
    },
    "wallet-nonces.sqlite3": {
        "secret": False,
        "created_by_default": True,
        "writer": "node (keystore writes)",
        "protection": (
            "not key material: domain-separated SHA-256 fingerprints of (key, nonce) pairs, "
            "used to refuse an AES-GCM nonce reuse. It cannot yield the key"
        ),
    },
    "node.log": {
        "secret": False,
        "created_by_default": True,
        "writer": "node",
        "protection": (
            "structured events only; the default-install scan proves no passphrase, phrase, "
            "seed or spend secret appears. Contains the wallet fingerprint and peer identities, "
            "which are public by design; mode 0644 on POSIX, inherited ACL on Windows"
        ),
    },
    "chain.json": {
        "secret": False,
        "created_by_default": True,
        "writer": "node",
        "protection": "the public ledger (SQLite database file); contains no key material",
    },
    "chain.json.database": {
        "secret": False,
        "created_by_default": True,
        "writer": "node",
        "protection": "format marker for the state database; no key material",
    },
    "config.json": {
        "secret": False,
        "created_by_default": True,
        "writer": "node",
        "protection": "whitelisted node settings (host, port, log level, ...); no key material",
    },
    "peers.json": {
        "secret": False,
        "created_by_default": True,
        "writer": "node",
        "protection": "bounded address cache with liveness; addresses are public",
    },
    "bans.json": {
        "secret": False,
        "created_by_default": False,
        "writer": "node (when a peer is banned)",
        "protection": "bounded ban list keyed by public node identities; addresses are public",
    },
    "seeds.json": {
        "secret": False,
        "created_by_default": False,
        "writer": "operator",
        "protection": "peer discovery seed list; public addresses",
    },
    "checkpoint.json": {
        "secret": False,
        "created_by_default": False,
        "writer": "node (when checkpoint signing is configured)",
        "protection": "signed snapshot of public chain state; the signature is public",
    },
    "addressbook.json": {
        "secret": False,
        "created_by_default": False,
        "writer": "node (GUI/API)",
        "protection": (
            "saved contact addresses. Not a secret, but it is operator data: a backup of the "
            "data directory contains it"
        ),
    },
    "settings.json": {
        "secret": False,
        "created_by_default": False,
        "writer": "node (GUI/API)",
        "protection": "saved GUI settings; no key material",
    },
    "faucet-state.json": {
        "secret": False,
        "created_by_default": False,
        "writer": "node (when the faucet is enabled)",
        "protection": "payout budget/counters; no key material",
    },
    "webhooks-state.json": {
        "secret": False,
        "created_by_default": False,
        "writer": "node (when webhooks are enabled)",
        "protection": "delivery bookkeeping; no key material",
    },
    "chain.json.v8.bak": {
        "secret": False,
        "created_by_default": False,
        "writer": "node (one-way state migration backup)",
        "protection": "backup of the public ledger; no key material",
    },
}


def _file_name_constants() -> dict[str, str]:
    """Every module-level ``*_FILE = "<string>"`` constant in radix_testnet, name -> value."""
    constants: dict[str, str] = {}
    for path in sorted((REPO / "radix_testnet").rglob("*.py")):
        if "__pycache__" in path.parts:
            continue
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in tree.body:
            if not isinstance(node, (ast.Assign, ast.AnnAssign)):
                continue
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            value = node.value
            if not isinstance(value, ast.Constant) or not isinstance(value.value, str):
                continue
            for target in targets:
                if isinstance(target, ast.Name) and target.id.endswith("_FILE"):
                    constants[target.id] = value.value
    return constants


def test_every_file_name_constant_the_node_writes_or_reads_is_classified():
    """The inventory is an allowlist: an unclassified file name is a failed audit."""
    constants = _file_name_constants()
    assert constants, "the source scan found no *_FILE constants; the test is broken"
    unclassified = sorted(
        f"{name} = {value!r}" for name, value in constants.items()
        if value not in FILE_INVENTORY
    )
    assert not unclassified, (
        "these file names are not classified in FILE_INVENTORY (a new secret file must not "
        "arrive un-audited): " + ", ".join(unclassified)
    )


def test_the_inventory_states_a_protection_and_a_writer_for_every_entry():
    for name, entry in FILE_INVENTORY.items():
        assert set(entry) == {"secret", "created_by_default", "writer", "protection"}, name
        assert entry["secret"] in (True, False, "conditional"), name
        assert entry["writer"], name
        protection = entry["protection"]
        assert protection and len(protection) > 20, name
        if entry["secret"] is True:
            lowered = protection.lower()
            assert any(
                token in lowered
                for token in ("0600", "encrypted", "dpapi", "acl", "keystore envelope")
            ), f"{name} claims to hold a secret but names no protection: {protection}"
    assert FILE_INVENTORY, "the inventory is empty"


def test_the_inventory_matches_what_a_default_install_was_observed_to_create():
    """The prose and the probe must be the same fact: one audit, one answer."""
    default_files = {
        name for name, entry in FILE_INVENTORY.items() if entry["created_by_default"]
    }
    default_secret_files = {
        name for name, entry in FILE_INVENTORY.items()
        if entry["created_by_default"] and entry["secret"] is True
    }
    assert default_files == set(S.DEFAULT_INSTALL_FILES)
    assert default_secret_files == set(S.DEFAULT_INSTALL_SECRET_FILES)


# ------------------------------------------------------------------ the environment inventory
#
# `secret` is True for a value that is itself a credential, "by-reference" for a path that
# points at one, and False for policy/public data. `alternative` is the non-environment source
# an operator should use instead; None means this build has none (a recommendation, not a bug).
ENV_INVENTORY = {
    "RADIX_WALLET_PASSPHRASE": {
        "secret": True,
        "alternative": "--wallet-passphrase-file (0600) or the OS keystore "
        "(`wallet --keychain-store` + --wallet-passphrase-keychain)",
        "exposure": "shell history, process listings (/proc/<pid>/environ), crash dumps, every "
        "child process; requires RADIX_TESTNET_UNATTENDED=1 to be read at all",
    },
    "RADIX_WALLET_PASSPHRASE_FILE": {
        "secret": "by-reference",
        "alternative": "the flag --wallet-passphrase-file (same file, not named in the "
        "environment); prefer the OS keystore",
        "exposure": "the PATH leaks, not the passphrase; the file itself is a plaintext secret",
    },
    "RADIX_RPC_TOKEN": {
        "secret": True,
        "alternative": "rpc.json `token_file` (a 0600 file); the documented recommendation in "
        "docs/RPC.md",
        "exposure": "process listings, crash dumps, every child process, `systemctl show`",
    },
    "RADIX_GENESIS_SEED": {
        "secret": True,
        "alternative": None,
        "exposure": (
            "a launch must set it (docs/GENESIS.md), and this build can only read it from the "
            "environment: process listings, crash dumps and every child process. Recommended: "
            "a 0600 file source, not built"
        ),
    },
    "RADIX_TESTNET_UNATTENDED": {
        "secret": False,
        "alternative": None,
        "exposure": "policy flag; it only gates the two unattended passphrase sources",
    },
    "RADIX_P2P_SECRET": {
        "secret": False,
        "alternative": None,
        "exposure": "retired shared secret; read only to log that it no longer does anything",
    },
    "RADIX_P2P_ALLOWED_KEYS": {
        "secret": False,
        "alternative": "the allowed_node_keys= argument / TrustPolicy",
        "exposure": "public node keys; authorisation policy, not a credential",
    },
    "RADIX_P2P_SEEDS": {"secret": False, "alternative": "seeds.json", "exposure": "public peers"},
    "RADIX_P2P_DNS_SEEDS": {
        "secret": False,
        "alternative": "seeds.json",
        "exposure": "public DNS names",
    },
    "RADIX_CHECKPOINT_SIGNERS": {
        "secret": False,
        "alternative": "the checkpoint_signers= argument",
        "exposure": "public keys that sign checkpoints",
    },
    "RADIX_CHECKPOINT_THRESHOLD": {
        "secret": False,
        "alternative": "the checkpoint_threshold= argument",
        "exposure": "a number",
    },
    "RADIX_EXPECTED_GENESIS_HASH": {
        "secret": False,
        "alternative": "the published genesis record (docs/GENESIS-HASH.md)",
        "exposure": "a public block hash",
    },
    "RADIX_NETWORK": {"secret": False, "alternative": "--network is not a flag; config", "exposure": "a name"},
    "RADIX_NODE_MODE": {"secret": False, "alternative": "config.json `node_mode`", "exposure": "a policy word"},
    "RADIX_PRUNE_DEPTH": {"secret": False, "alternative": "config.json `prune_depth`", "exposure": "a number"},
    "RADIX_PROVE_BIN": {
        "secret": False,
        "alternative": "the packed binary path",
        "exposure": "an executable path; not a secret. It selects the code that runs, but since "
        "PLAN O-3 F2 the prover child receives an explicit minimal environment (nothing is "
        "inherited), so an executable selected from the environment cannot also read the node's "
        "credentials",
    },
    "RADIX_VERIFY_BIN": {
        "secret": False,
        "alternative": "the packed binary path",
        "exposure": "an executable path",
    },
    "RADIX_VERIFY_BATCH_BIN": {
        "secret": False,
        "alternative": "the packed binary path",
        "exposure": "an executable path",
    },
}


def _environment_names_read_by_the_node() -> set[str]:
    """Every RADIX_* name that appears in the shipped packages' source."""
    names: set[str] = set()
    import re

    pattern = re.compile(r"RADIX_[A-Z0-9_]+")
    for package in ("radix_testnet", "radix_core"):
        for path in (REPO / package).rglob("*.py"):
            if "__pycache__" in path.parts:
                continue
            names.update(pattern.findall(path.read_text(encoding="utf-8")))
    return names


def test_every_radix_environment_variable_is_classified():
    names = _environment_names_read_by_the_node()
    assert names, "the source scan found no RADIX_* names; the test is broken"
    unclassified = sorted(names - set(ENV_INVENTORY))
    assert not unclassified, (
        "these environment variables are read by the node but not classified in ENV_INVENTORY "
        "(a new secret environment variable must not arrive un-audited): "
        + ", ".join(unclassified)
    )


def test_every_secret_environment_variable_names_a_non_environment_alternative_or_says_it_has_none():
    secret_names = {name for name, entry in ENV_INVENTORY.items() if entry["secret"] is True}
    assert secret_names == {
        "RADIX_WALLET_PASSPHRASE",
        "RADIX_RPC_TOKEN",
        "RADIX_GENESIS_SEED",
    }, "the set of secret-carrying environment variables changed; re-read the audit"
    for name in secret_names:
        entry = ENV_INVENTORY[name]
        assert entry["exposure"], name
        if name == "RADIX_GENESIS_SEED":
            # The honest inventory: no file/OS-keystore source exists in this build.
            assert entry["alternative"] is None, name
        else:
            assert entry["alternative"], (
                f"{name} carries a secret with no documented non-environment alternative"
            )
    # The two with an alternative really are supported by the code, and the third really is not:
    # the alternatives are asserted by behaviour in the tests below and in the W-3/W-4 suites.


# ------------------------------------------------------- the OS keystore: refusal, not fallback


def _bomb(*_args, **_kwargs):
    raise AssertionError(
        "the code fell back to the interactive/environment/file passphrase path after the OS "
        "keystore was asked for and did not provide a passphrase"
    )


def test_asking_for_the_os_keystore_with_nothing_stored_does_not_fall_back(tmp_path, monkeypatch):
    """The trap in PLAN O-3: a refusal that can fall back is not a refusal.

    The wallet exists and the data directory has NO OS-keystore copy. Both fallback sources a
    careless implementation would use are present and booby-trapped: the unattended passphrase
    environment variable is set (with its opt-in), and `resolve_wallet_passphrase` -- the
    env/file/prompt chain -- is replaced with an assertion. Asking for the keystore must exit
    with a refusal that names the keystore, before either could run.
    """
    data_dir = pathlib.Path(tmp_path) / "data"
    node = S.first_run(monkeypatch, data_dir)
    fingerprint = node.faucet.fingerprint
    monkeypatch.setenv(N.WALLET_PASSPHRASE_ENV, S.PASSPHRASE.decode())
    monkeypatch.setenv(N.UNATTENDED_WALLET_ENV, "1")
    monkeypatch.setattr(N, "resolve_wallet_passphrase", _bomb)

    with pytest.raises(SystemExit) as error:
        cli.main(
            [
                "--data-dir",
                str(data_dir),
                "--backend",
                "python",
                "--wallet-passphrase-keychain",
                "node",
            ]
        )
    message = str(error.value)
    assert "OS" in message and "keystore" in message.lower(), message
    assert "OS-keystore" in message or "OS keystore" in message, message

    # Nothing was unlocked, created or modified: the wallet still opens with the real passphrase.
    assert not (data_dir / "wallet-passphrase.dpapi").exists()
    assert read_wallet_keystore(data_dir, S.PASSPHRASE) == M.format_wallet_file(
        node.faucet.phrase, node.faucet.version
    )
    assert fingerprint == node.faucet.fingerprint


def test_the_signing_service_command_also_refuses_a_missing_os_keystore(tmp_path, monkeypatch):
    """The `signer` command holds the spend key for its lifetime; it must refuse the same way."""
    data_dir = pathlib.Path(tmp_path) / "data"
    S.first_run(monkeypatch, data_dir)
    monkeypatch.setenv(N.WALLET_PASSPHRASE_ENV, S.PASSPHRASE.decode())
    monkeypatch.setenv(N.UNATTENDED_WALLET_ENV, "1")
    monkeypatch.setattr(N, "resolve_wallet_passphrase", _bomb)

    with pytest.raises(SystemExit) as error:
        cli.main(
            [
                "--data-dir",
                str(data_dir),
                "--backend",
                "python",
                "--wallet-passphrase-keychain",
                "signer",
            ]
        )
    assert "OS-keystore" in str(error.value) or "OS keystore" in str(error.value)


def test_asking_for_two_passphrase_sources_is_refused_on_every_platform(tmp_path, monkeypatch):
    """`--wallet-passphrase-keychain` + `--wallet-passphrase-file`: one source, not a winner."""
    data_dir = pathlib.Path(tmp_path) / "data"
    S.first_run(monkeypatch, data_dir)
    passphrase_file = pathlib.Path(tmp_path) / "passphrase.txt"
    # CodeQL: Secret-inventory probe: writes a fixture passphrase to test the broad-mode refusal.
    # codeql[py/clear-text-storage-sensitive-data]
    passphrase_file.write_text(S.PASSPHRASE.decode(), encoding="utf-8")

    with pytest.raises(SystemExit) as error:
        cli.main(
            [
                "--data-dir",
                str(data_dir),
                "--backend",
                "python",
                "--wallet-passphrase-keychain",
                "--wallet-passphrase-file",
                str(passphrase_file),
                "wallet",
                "--show",
            ]
        )
    assert "exactly one" in str(error.value)


def test_a_stray_passphrase_environment_variable_is_refused_without_the_unattended_opt_in(
    tmp_path, monkeypatch
):
    """The two-key rule: one inherited variable must not silently downgrade the wallet."""
    data_dir = pathlib.Path(tmp_path) / "data"
    S.first_run(monkeypatch, data_dir)
    monkeypatch.setenv(N.WALLET_PASSPHRASE_ENV, S.PASSPHRASE.decode())
    monkeypatch.delenv(N.UNATTENDED_WALLET_ENV, raising=False)
    monkeypatch.setattr(N, "_interactive_terminal_available", lambda: True)

    with pytest.raises(N.StateError) as error:
        N.Node(data_dir=data_dir, persist=True)
    assert N.UNATTENDED_WALLET_ENV in str(error.value)
    assert S.PASSPHRASE.decode() not in str(error.value), "the refusal echoed the passphrase"


# ------------------------------------------------------- the sources the secrets come from, listed
#
# The audit's "secrets in the environment" section also has to say where each secret comes from.
# These are the only ways a value can enter the process; each is asserted to exist so the prose
# cannot claim a source the build does not have.
def test_every_secret_source_the_document_lists_is_actually_reachable(tmp_path, monkeypatch):
    import radix_core.wallet_keystore as K

    # 1. the interactive prompt (default install)
    data_dir = pathlib.Path(tmp_path) / "data"
    node = S.first_run(monkeypatch, data_dir)
    assert node.wallet_passphrase_source == "prompt"

    # CodeQL: Secret-inventory probe: writes a fixture passphrase to a 0600 file to test the accepted path.
    # codeql[py/clear-text-storage-sensitive-data]
    # 2. a 0600 file (the unattended path), which the CLI and the systemd unit use
    passphrase_file = pathlib.Path(tmp_path) / "pass.txt"
    passphrase_file.write_text(S.PASSPHRASE.decode(), encoding="utf-8")
    if os.name != "nt":
        passphrase_file.chmod(0o600)
    reopened = N.Node(data_dir=data_dir, persist=True, wallet_passphrase_file=passphrase_file)
    assert reopened.faucet.fingerprint == node.faucet.fingerprint

    # 3. the OS keystore, where this platform has one (Windows DPAPI in this build)
    if os.name == "nt":
        assert K.os_keystore_available() is True
    else:
        # No backend on this platform: a named refusal, covered by tests/test_wallet_os_keystore.py
        assert K.os_keystore_available() is False

    # 4. the environment variable: the least safe source, refused without the second key
    assert N.WALLET_PASSPHRASE_ENV == "RADIX_WALLET_PASSPHRASE"
    assert N.UNATTENDED_WALLET_ENV == "RADIX_TESTNET_UNATTENDED"
