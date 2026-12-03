"""Filesystem permissions for the node's private state (PLAN O-3 F1).

The data directory holds ``node.key`` (the p2p identity's private seed) and
``wallet.keystore`` (the encrypted wallet). The files themselves are written 0600 where the
platform enforces POSIX modes, but a directory created with a bare ``mkdir()`` inherits
``0o777 & ~umask`` -- 0755 on a normal Linux install, and 0777 under the permissive umask
(000) common in containers. A broad directory lets another local user enumerate the install
and, when it is writable, replace ``wallet.keystore`` or delete ``node.key``. The shipped
systemd unit sets ``StateDirectoryMode=0700``; this helper gives the unconfigured
CLI/PyInstaller install the same property.

One helper is used by every writer in :mod:`store`, :mod:`wallet`, :mod:`log`, :mod:`p2p`
and by ``Node.__init__`` before the first write:

* a directory the node **creates** is chmod'ed to exactly 0700. The ``mkdir`` mode argument
  is masked by the umask, so the chmod is what makes the result deterministic;
* an **existing** directory with group/other bits draws a loud warning on stderr and is
  left alone. It may be an upgrade of a pre-fix install, and silently changing the mode of a
  directory an operator pointed us at is the operator's decision, not the node's. The
  warning is printed once per directory per process;
* **intermediate parents** may be created by ``parents=True`` with their normal mode: the
  caller asked for the leaf, and a parent such as ``~/.local/share`` legitimately has its
  own permissions.

On Windows POSIX modes are not enforced and ``mkdir``/``chmod`` set no ACL (PLAN O-3 F5), so
the helper only creates the directory there and says nothing; the inherited DACL is the
protection. See ``docs/O-3-SECRETS-AND-LEAST-PRIVILEGE.md``.
"""

from __future__ import annotations

import os
import stat
import sys
import threading
from pathlib import Path

#: Directories already warned about, so a writer called once per file does not print the same
#: warning on every write. Keyed by absolute path; guarded because the node writes from
#: several threads.
_WARNED: set[str] = set()
_WARNED_LOCK = threading.Lock()


def _warn_broad_mode(path: Path, mode: int) -> None:
    """Say, once per process, that a directory the node writes into is group/other-accessible.

    The message names the path and the mode and never reads any file, so it cannot echo a
    secret value. It deliberately does NOT change the mode: see the module docstring.
    """
    key = os.path.abspath(os.fspath(path))
    with _WARNED_LOCK:
        if key in _WARNED:
            return
        _WARNED.add(key)
    print(
        f"WARNING: the directory {path} is readable by group/other (mode {mode:o}); the node "
        "keeps `node.key` and `wallet.keystore` in its data directory, so another local user "
        "can list this install and, where the directory is writable, replace its secrets. "
        f"Run `chmod 700 {path}` and restart the node. The node continues with the mode it "
        "was given: changing a directory the operator supplied is not something it does "
        "silently.",
        file=sys.stderr,
    )


def ensure_private_directory(path: str | os.PathLike[str]) -> Path:
    """Create ``path`` as a directory and make sure the node's own copy is owner-only (0700).

    Returns the path so call sites can read as ``directory = ensure_private_directory(...)``.
    Existing broad-mode directories are warned about, not refused: refusing would make every
    pre-fix install unable to start, and the audit's requirement is "refuse or warn loudly".
    """
    path = Path(path)
    created = False
    if not path.is_dir():
        # `parents=True` creates missing ancestors with their normal (umask-derived) mode, and
        # `exist_ok=True` never fails because a parent already exists. Only the leaf is ours.
        path.mkdir(parents=True, exist_ok=True)
        created = True
    if os.name == "nt":  # POSIX modes are a fiction on Windows; the inherited ACL applies.
        return path
    try:
        mode = stat.S_IMODE(path.stat().st_mode)
    except OSError:  # pragma: no cover - raced deletion
        return path
    if created:
        try:
            os.chmod(path, 0o700)
        except OSError as error:  # pragma: no cover - exotic filesystem
            print(
                f"WARNING: the newly created directory {path} could not be made owner-only "
                f"({error}); it holds `node.key` and `wallet.keystore`. Run `chmod 700 {path}`.",
                file=sys.stderr,
            )
            return path
        mode = 0o700
    if mode & 0o077:
        _warn_broad_mode(path, mode)
    return path


__all__ = ["ensure_private_directory"]
