"""Process hardening for the programs that hold a wallet secret (C-10 finding M7).

The finding: outside the packaged systemd unit (`LimitCORE=0`) nothing stopped a crash from writing the wallet
passphrase and the spend secret into a core dump in whatever directory the process happened to be in -- and one of
those directories is the repository. A core dump is a file: it survives the crash, it is often world-readable, and it
is exactly as sensitive as the wallet.

This module applies the two things a process can do about that on its own, before it touches a secret:

* **drop the core-size limit to zero** (POSIX `RLIMIT_CORE`), so a crash produces no dump;
* **clear the dumpable flag** on Linux (`prctl(PR_SET_DUMPABLE, 0)`), so even a dump produced by another mechanism
  (a debugger attaching, a kernel dump) is refused where the kernel honours the flag.

It is **best effort by construction** and says so: Python cannot portably disable Windows Error Reporting dumps, it
cannot `mlock` its own heap (a locked Python `bytes` object still has copies in the allocator and the interpreter
state), and a swap file is the operating system's business. What it can do, it does, and it reports what it did so a
runbook can be honest about the rest.
"""

from __future__ import annotations

import sys
import threading

#: The report from the first successful call; later calls return it instead of re-applying.
_REPORT: dict | None = None
_LOCK = threading.Lock()

#: `PR_SET_DUMPABLE`, from Linux's `prctl(2)`.
_PR_SET_DUMPABLE = 4


def harden_process(*, reapply: bool = False) -> dict:
    """Disable core dumps for this process, as far as the platform allows.

    Idempotent and never raises: a process that cannot harden itself must still be able to start (a missing `resource`
    module is not a reason to refuse to run a node), but the report says what was left undone.
    """
    global _REPORT
    with _LOCK:
        if _REPORT is not None and not reapply:
            return dict(_REPORT)

        report: dict = {
            "platform": sys.platform,
            "core_limit": None,
            "dumpable": None,
            "limitations": [],
        }

        if sys.platform.startswith("win"):
            report["limitations"].append(
                "Windows: Python cannot disable Windows Error Reporting dumps portably. Run the node as a "
                "service under an account whose dump directory is controlled, or set the WER "
                "DumpType registry value to 0 for this executable."
            )
        else:
            try:
                import resource

                resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
                report["core_limit"] = resource.getrlimit(resource.RLIMIT_CORE)[0]
            except (ImportError, ValueError, OSError) as error:
                report["limitations"].append(f"RLIMIT_CORE could not be set: {error}")

            if sys.platform.startswith("linux"):
                try:
                    import ctypes

                    libc = ctypes.CDLL(None, use_errno=True)
                    result = libc.prctl(_PR_SET_DUMPABLE, 0, 0, 0, 0)
                    if result == 0:
                        report["dumpable"] = False
                    else:
                        errno = ctypes.get_errno()
                        report["limitations"].append(
                            f"prctl(PR_SET_DUMPABLE, 0) failed with errno {errno}"
                        )
                except (OSError, AttributeError, TypeError) as error:
                    report["limitations"].append(f"prctl could not be called: {error}")

        report["limitations"].append(
            "Python cannot lock its own heap. The wallet secret also exists, transiently, in this process's "
            "memory while a proof is being prepared; the Rust child wipes its copy (C-10 M7) and this process "
            "holds no copy once the request is written, but 'no copy ever' is not a claim this module can make."
        )
        report["applied"] = _REPORT is None or reapply
        _REPORT = dict(report)
        return dict(report)


def hardening_state() -> dict | None:
    """The report from the last call, or None if the process was never hardened."""
    return None if _REPORT is None else dict(_REPORT)


def reset_for_tests() -> None:
    """Forget the cached report so a test can observe a fresh application."""
    global _REPORT
    with _LOCK:
        _REPORT = None
