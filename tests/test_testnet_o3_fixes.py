"""PLAN O-3: regression tests for the F1-F4 fixes themselves.

``tests/test_testnet_o3_findings.py`` is the *evidence* file: each defect is pinned there as a
byte/value claim about the shipped code, and it was expected-red until the fix landed. This
module adds the narrower unit-level guards for the mechanics that file does not reach on every
platform:

* the directory helper creates exactly 0700, creates missing parents, and WARNS about (does not
  silently chmod) an existing broad directory (F1);
* the prover child's environment is minimal on both platforms -- on Windows it still carries
  ``SYSTEMROOT``, without which the loader will not start a process (F2);
* the stale-work-directory sweep removes only this module's own old prefixes and leaves live
  work alone (F3's hard-kill leftover);
* a broad-mode passphrase file is refused *before any byte of it is read* (F4).

The POSIX-only parts skip on Windows: POSIX mode bits are not enforced there (PLAN O-3 F5).
"""

from __future__ import annotations

import os
import pathlib
import stat
import time

import pytest

import radix_testnet.node as N
import radix_testnet.permissions as PERM
import radix_testnet.rust_backend as R


# ------------------------------------------------------------------------------- O3-F1 helper

@pytest.mark.skipif(os.name == "nt", reason="POSIX mode bits; the Windows path only creates")
def test_o3_f1_the_directory_helper_creates_0700_and_leaves_existing_directories_alone(
    tmp_path, capsys
):
    """The one helper: 0700 when it creates, a loud warning (never a silent chmod) when not.

    `parents=True` must still create missing ancestors -- and only the leaf is required to be
    owner-only; a parent such as the pytest temp root legitimately has its own mode.
    """
    nested = tmp_path / "created-parent" / "created-leaf"
    returned = PERM.ensure_private_directory(nested)
    assert returned == nested
    assert stat.S_IMODE(nested.stat().st_mode) == 0o700, "a created data directory must be 0700"

    existing = tmp_path / "existing-broad"
    existing.mkdir()
    existing.chmod(0o755)
    PERM.ensure_private_directory(existing)
    assert stat.S_IMODE(existing.stat().st_mode) == 0o755, (
        "an existing directory must not be chmod'ed silently; the operator is warned instead"
    )
    warning = capsys.readouterr().err
    assert "chmod 700" in warning and "existing-broad" in warning, (
        f"no actionable warning for an existing group/other-readable directory: {warning!r}"
    )
    # Once per directory per process: the writers call this on every file write.
    PERM.ensure_private_directory(existing)
    assert capsys.readouterr().err == "", "the existing-directory warning was repeated"


# ------------------------------------------------------------------- O3-F2 child environment

def test_o3_f2_the_prover_child_environment_is_minimal_on_every_platform():
    """The child gets no RADIX_* variable, whatever the node's own environment contains.

    On POSIX the answer is the empty mapping. On Windows it is the loader's install-path
    variables only -- a child started without `SYSTEMROOT` cannot start at all, and that is
    verified here rather than assumed. Secrets are never in it on either platform.
    """
    environment = R._child_environment()
    assert isinstance(environment, dict)
    assert not [name for name in environment if name.startswith("RADIX_")], (
        "the prover child environment carries a RADIX_* variable"
    )
    if os.name == "nt":
        assert "SYSTEMROOT" in environment, (
            "the Windows loader needs SYSTEMROOT; without it the prover child cannot start"
        )
        assert set(environment) <= {"SYSTEMROOT", "WINDIR"}, (
            f"the child environment is not minimal: {sorted(environment)}"
        )
    else:
        assert environment == {}, "POSIX needs no environment at all for an absolute binary"


# ------------------------------------------------- O3-F3 the bounded stale-work-directory sweep

def test_o3_f3_stale_prover_work_directories_are_swept_and_live_ones_are_kept(tmp_path, monkeypatch):
    """A hard-killed prover leaves `request.bin` behind; only old, own-prefix dirs are removed."""
    monkeypatch.setattr(R, "_STALE_WORKDIRS_SWEPT", False)  # so the helper's own flag is restored
    old = tmp_path / "radix-prove-old"
    old.mkdir()
    (old / "request.bin").write_bytes(b"a secret left behind by a SIGKILL")
    fresh = tmp_path / "radix-prove-fresh"
    fresh.mkdir()
    unrelated = tmp_path / "not-a-prover-directory"
    unrelated.mkdir()
    aged = time.time() - (R.STALE_WORKDIR_SECONDS * 2)
    os.utime(old, (aged, aged))

    removed = R.sweep_stale_workdirs(tmp_path)

    assert old in removed and not old.exists(), "the stale prover directory was left behind"
    assert fresh.exists(), "a live (recent) prover directory must not be swept"
    assert unrelated.exists(), "a directory without this module's prefix must not be swept"


# ------------------------------------------------------------- O3-F4 refusal before a read

@pytest.mark.skipif(os.name == "nt", reason="POSIX mode bits; Windows has no such mode check")
def test_o3_f4_a_broad_passphrase_file_is_refused_before_it_is_read(tmp_path, monkeypatch):
    """A world-readable passphrase file is not pulled into memory to then be rejected.

    The mode is filesystem metadata; the contents are the secret. The refusal names the path and
    the mode (so the operator can fix it) and contains nothing derived from the file itself.
    """
    passphrase = b"o3-audit-passphrase-that-must-not-be-read-8f2d"
    broad = tmp_path / "passphrase.txt"
    broad.write_bytes(passphrase)
    broad.chmod(0o644)

    original = pathlib.Path.read_bytes

    def guarded(self):  # noqa: ANN001, ANN202 - a monkeypatched method
        if pathlib.Path(self) == broad:
            raise AssertionError("the broad-mode passphrase file was read before being refused")
        return original(self)

    monkeypatch.setattr(pathlib.Path, "read_bytes", guarded)
    with pytest.raises(N.StateError) as error:
        N._read_wallet_passphrase_file(broad)

    message = str(error.value)
    assert "chmod 600" in message
    assert "644" in message, "the refusal must state the mode so the operator can see the problem"
    assert passphrase.decode() not in message, "the refusal echoed the passphrase"
