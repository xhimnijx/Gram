"""PLAN O-3: defects found by the audit, pinned as tests.

**History:** these tests were written expected-to-FAIL, as the evidence for four defects found by
the O-3 audit (a test that is red on purpose is evidence; a skipped one is not). The named fixes
have since landed -- the 0700 data-directory helper, the prover child's explicit minimal
environment, the 0600 proving-request file, and the refusal of a group/world-readable passphrase
file -- so the four pins are green on both platforms and remain here as regressions against the
defects returning. ``tests/test_testnet_o3_fixes.py`` adds the unit-level guards for the fixes
themselves; the platform matrix is in ``docs/O-3-SECRETS-AND-LEAST-PRIVILEGE.md``.

Each test names its finding (``O3-F<n>``), the property required, why the old code did not have
it, and the smallest fix. Report them; do not weaken them.
"""

from __future__ import annotations

import os
import pathlib
import stat
import types

import pytest
import o3_support as S

import radix_testnet.node as N
import radix_testnet.rust_backend as R
from radix_core.candidate_b.lattice.params import SMILE


# ============================================================== O3-F1: data directory mode
# `radix_testnet/store.py:748` (`atomic_write`), `radix_testnet/wallet.py:2523`
# (`write_wallet_keystore`), `radix_testnet/log.py:26` (`Log.__init__`), `radix_testnet/p2p.py:877`
# (`NodeKey.save`) and the other `mkdir(parents=True, exist_ok=True)` sites call `mkdir()` with
# no mode, so the data directory itself is created 0o777 & ~umask -- 0o755 on a normal Linux
# install. The secret FILES are 0600, so this does not publish a secret's contents; but any local
# user can enumerate the directory, and a permissive umask (000, common in containers) makes the
# directory writable by other users, who can then replace wallet.keystore or delete node.key.
# Fix: one helper, e.g. in store.py --
#     def ensure_private_directory(path):
#         created = not path.exists()
#         path.mkdir(parents=True, exist_ok=True)
#         if os.name != "nt" and created:
#             os.chmod(path, 0o700)
# and call it everywhere a data directory is created; warn when an EXISTING directory already
# has group/other bits. The shipped systemd unit sets StateDirectoryMode=0700, so the packaged
# install is fine -- the unconfigured CLI/PyInstaller install is not.

@pytest.mark.skipif(
    os.name == "nt",
    reason="POSIX mode bits; this test runs on the ubuntu-latest CI job",
)
def test_o3_f1_the_default_data_directory_is_not_owner_only(tmp_path, monkeypatch):
    data_dir = pathlib.Path(tmp_path) / "data"
    S.first_run(monkeypatch, data_dir)

    mode = S.posix_mode(data_dir / ".")
    assert mode is not None
    assert S.is_owner_only(mode), (
        f"O3-F1: a default install created the data directory with mode {mode:o}. So, on Linux, "
        "the mode is not 0700, so other local users can list this install and -- under a "
        "permissive umask -- write in it. Required: the directory the node creates is 0700 "
        "(store.py/wallet.py/log.py/p2p.py mkdir sites)."
    )


# ============================================================ O3-F2: prover child environment
# `radix_testnet/rust_backend.py:199` and `:244` run the prover/verifier with
# `subprocess.run([...], capture_output=True, timeout=600, check=False)` and therefore with
# `env=None`, i.e. the child INHERITS the node's entire environment. When the unattended W-3
# path is used, that includes RADIX_WALLET_PASSPHRASE; when the RPC token is set from the
# environment it includes RADIX_RPC_TOKEN; a launch that sets RADIX_GENESIS_SEED leaks that too.
# The Rust binary needs none of them. This is least privilege: the one child process the node
# starts is handed every credential the node holds.
# Fix: pass a minimal explicit environment, e.g.
#     env={"SYSTEMROOT": os.environ["SYSTEMROOT"]} if os.name == "nt" else {}
# (test that the prover still starts on Windows; SYSTEMROOT is needed by the loader, PATH is
# not needed for an absolute binary path).

def _fake_prover_shapes():
    poly = tuple(1 for _ in range(SMILE.ring_degree))
    public = tuple(0 for _ in range(SMILE.ring_degree))
    depth, rows, row_count = 2, 1, 1
    keys = types.SimpleNamespace(
        depth=depth,
        row_count=row_count,
        rows0=tuple((public,) for _ in range(SMILE.challenge_dim)),
        rows=tuple((public,) for _ in range(rows + 2 * depth + 1)),
        range_rows=(),
        carry_rows=(),
    )
    statement = types.SimpleNamespace(
        matrix=tuple((public,) for _ in range(rows)),
        keys=((public,),),
        depth=depth,
    )
    return keys, statement, (poly,)


def test_o3_f2_the_rust_prover_child_inherits_the_wallet_environment(tmp_path, monkeypatch):
    keys, statement, secret = _fake_prover_shapes()
    binary = pathlib.Path(tmp_path) / "prove_request"
    binary.write_bytes(b"")
    captured: dict = {}

    def fake_run(argv, **kwargs):
        captured["kwargs"] = dict(kwargs)
        captured["argv"] = list(argv)
        # C-10 M2/M3: the request is a pipe, so argv is [binary, proof] -- the proof path is argv[1].
        pathlib.Path(argv[1]).write_bytes(b"")
        return types.SimpleNamespace(returncode=1, stdout=b"", stderr=b"fake prover")

    monkeypatch.setenv(N.WALLET_PASSPHRASE_ENV, "a-wallet-passphrase-the-child-does-not-need")
    monkeypatch.setattr(R, "binary_path", lambda: binary)
    monkeypatch.setattr(R.subprocess, "run", fake_run)
    with pytest.raises(R.RustProverError):
        R.prove(keys, statement, secret, 0, b"o3-f2")

    child_environment = captured["kwargs"].get("env")
    assert child_environment is not None, (
        "O3-F2: the Rust prover was started with `env=None`, so it inherited the node's entire "
        "environment -- including RADIX_WALLET_PASSPHRASE. The prover needs no credentials. "
        "Pass a minimal explicit env (rust_backend.py:199 and :244)."
    )
    assert N.WALLET_PASSPHRASE_ENV not in child_environment, (
        "O3-F2: the Rust prover received the wallet passphrase in its environment"
    )


# ======================================================== O3-F3: prover request file mode
# `radix_testnet/rust_backend.py:196` writes the proving request -- which contains the spend
# secret in the clear (`build_request` appends `_encode_polys(secret)`) -- with
# `request_path.write_bytes(request)`. That creates the file with mode 0o666 & ~umask (0o644 on
# a normal Linux install) instead of 0o600. On POSIX the enclosing `TemporaryDirectory` is 0700,
# so other users cannot traverse to it today; the file mode is still wrong defence in depth for a
# secret-bearing file, and it is the kind of thing a later "move the temp dir somewhere shared"
# change turns into a real disclosure. On Windows no mode is enforced either way (ACL inherited).
# Fix: create both files under `os.open(..., 0o600)` (as the wallet keystore writer already
# does; `radix_core/wallet_keystore.py:_write_envelope_file` is the pattern). A larger fix is to
# pass the request over a pipe instead of a file, which also removes the hard-kill leftover
# (a killed prover leaves request.bin behind -- `TemporaryDirectory` only cleans up on a normal
# or exception exit, not on SIGKILL/power loss).

@pytest.mark.skipif(
    os.name == "nt",
    reason="POSIX mode bits; this test runs on the ubuntu-latest CI job",
)
def test_o3_f3_the_prover_request_never_becomes_a_file(tmp_path, monkeypatch):
    """O3-F3, stronger than the finding asked: the request is not a file at all.

    The original defect was that `request.bin`, which carries the spend secret in the clear, was created
    `0666 & ~umask` and relied on its 0700 parent for protection. The first fix made it 0600; C-10 M2/M3 removed
    the file (it travels on the child's stdin), which retires the mode question in the best way available.

    The 0600 requirement is kept where a file still exists: the *verification* request. It carries no secret, but
    a file written by this module is written owner-only, so the next secret-bearing writer inherits the habit.
    """
    keys, statement, secret = _fake_prover_shapes()
    binary = pathlib.Path(tmp_path) / "prove_request"
    binary.write_bytes(b"")
    captured: dict = {}

    def fake_run(argv, **kwargs):
        captured["argv"] = list(argv)
        captured["input"] = kwargs.get("input")
        captured["files"] = sorted(item.name for item in pathlib.Path(argv[1]).parent.iterdir())
        pathlib.Path(argv[1]).write_bytes(b"")
        return types.SimpleNamespace(returncode=1, stdout=b"", stderr=b"fake prover")

    monkeypatch.setattr(R, "binary_path", lambda: binary)
    monkeypatch.setattr(R.subprocess, "run", fake_run)
    with pytest.raises(R.RustProverError):
        R.prove(keys, statement, secret, 0, b"o3-f3")

    # The request really does carry the secret -- that is why it must not be a file ...
    from radix_core.candidate_b.lattice import ring

    encoded_secret = b"".join(ring.encode(poly, SMILE) for poly in secret)
    assert encoded_secret in captured["input"], (
        "the request should travel to the child on stdin and contain the encoded spend secret"
    )
    # ... it does not exist on disk while the child runs ...
    assert captured["files"] == [], f"a file existed while proving: {captured['files']}"
    # ... and no argument is a path to it.
    assert len(captured["argv"]) == 2, captured["argv"]


# =========================================== O3-F4: passphrase file is warned about, not refused
# `radix_testnet/node.py:994-1004` (`_read_wallet_passphrase_file`) prints a warning when the
# passphrase FILE is group/other-readable on POSIX, then returns the value and the node starts.
# Every other secret-file input in this tree REFUSES the same situation: the RPC token file
# (`node.py:6577`), the faucet source phrase file (`faucet.py:350`), the webhook secret file
# (`webhooks.py:385`), the signer descriptor (`wallet.py:3003`). A wallet passphrase readable by
# another local user is the wallet; a warning in a log is not a control.
# Fix: raise StateError instead of printing, with the same wording the other checks use
# ("run `chmod 600 <path>` and start again"). Keep the unattended-source warning as it is.

@pytest.mark.skipif(
    os.name == "nt",
    reason="POSIX mode bits; this test runs on the ubuntu-latest CI job",
)
def test_o3_f4_a_group_readable_wallet_passphrase_file_only_draws_a_warning(tmp_path, monkeypatch):
    data_dir = pathlib.Path(tmp_path) / "data"
    node = S.first_run(monkeypatch, data_dir)
    passphrase_file = pathlib.Path(tmp_path) / "passphrase.txt"
    # CodeQL: F4's regression test: the passphrase MUST be written to a file so the refusal can be exercised.
    # CodeQL: The value is a test fixture in tmp_path, not a real credential.
    # codeql[py/clear-text-storage-sensitive-data]
    passphrase_file.write_text(S.PASSPHRASE.decode("utf-8"), encoding="utf-8")
    passphrase_file.chmod(0o644)
    monkeypatch.delenv(N.WALLET_PASSPHRASE_ENV, raising=False)
    monkeypatch.delenv(N.WALLET_PASSPHRASE_FILE_ENV, raising=False)
    monkeypatch.setattr(N, "_interactive_terminal_available", lambda: False)

    with pytest.raises(N.StateError) as error:
        N.Node(data_dir=data_dir, persist=True, wallet_passphrase_file=passphrase_file)
    assert "chmod 600" in str(error.value)
    # The wallet must not have been unlocked from a world-readable file at all.
    assert node.faucet.fingerprint  # (the original node is untouched either way)


# ==================================== O3-F5: Windows has no permission control at all (reported)
# On Windows `os.open(..., 0o600)` and `os.chmod(..., 0o600)` set no ACL; the secret files
# inherit whatever DACL the data directory has. This build applies NO explicit DACL, so the
# protection of wallet.keystore, node.key, wallet-passphrase.dpapi and signer.json on Windows is
# entirely the inherited ACL of the parent directory. Under the default `%LOCALAPPDATA%` that is
# the user profile (SYSTEM / Administrators / the user -- acceptable), but `--data-dir` may point
# anywhere (`C:\\radix`, a shared drive, ProgramData) and the node neither refuses nor warns.
# This cannot be fixed portably from Python without a DACL write; the honest options are an
# explicit icacls step in the installer, or a startup check that warns when the data directory's
# ACL grants a principal other than SYSTEM/Administrators/the current user.
# The test below is a CHARACTERISATION that passes on Windows: it records that the POSIX mode a
# Windows install reports for a secret file is 0o666, i.e. a "0600 verified" claim would be a
# fiction. It is skipped elsewhere because there is no such fiction on POSIX.

@pytest.mark.skipif(os.name != "nt", reason="a Windows-only characterisation of mode bits")
def test_o3_f5_on_windows_the_reported_posix_mode_is_not_a_permission_control(tmp_path, monkeypatch):
    data_dir = pathlib.Path(tmp_path) / "data"
    S.first_run(monkeypatch, data_dir)
    for name in sorted(S.DEFAULT_INSTALL_SECRET_FILES):
        mode = stat.S_IMODE((data_dir / name).stat().st_mode)
        assert mode & 0o077, (
            f"O3-F5: {name} reports mode {mode:o} on Windows; if that ever looks restrictive it "
            "is a coincidence of the stat shim, not an enforced ACL"
        )
    # The real protection measured on this machine is the inherited %TEMP%/profile ACL; see the
    # findings document for the icacls output. Nothing in the node applies a DACL of its own.
