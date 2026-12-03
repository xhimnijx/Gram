"""C-10 M7: the process hardening, pinned.

The finding was that outside the packaged systemd unit nothing stopped a crash from writing the wallet passphrase and
spend secret into a core dump. The fix has three parts -- wipe the Rust child's copies, drop the core limit, clear the
Linux dumpable flag -- and the tests here cover the Python half. The Rust half is covered by `cargo test` in
`proof_rust/src/zero.rs` and by the child wiping in `prove_request.rs`.
"""

from __future__ import annotations

import sys

import pytest

from radix_testnet import hardening


@pytest.fixture(autouse=True)
def _fresh_state():
    hardening.reset_for_tests()
    yield
    hardening.reset_for_tests()


def test_it_reports_what_it_did_and_never_raises():
    report = hardening.harden_process()
    assert report["platform"] == sys.platform
    assert isinstance(report["limitations"], list)
    # On every platform there is at least one thing Python cannot do, and the report says so rather than
    # pretending the process is fully protected.
    assert report["limitations"], "a hardening report with no stated limitation is not honest"


@pytest.mark.skipif(sys.platform.startswith("win"), reason="RLIMIT_CORE is POSIX-only")
def test_the_core_limit_is_zero_after_hardening():
    import resource

    report = hardening.harden_process()
    assert report["core_limit"] == 0
    assert resource.getrlimit(resource.RLIMIT_CORE)[0] == 0


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="PR_SET_DUMPABLE is Linux-specific")
def test_the_process_is_not_dumpable_on_linux():
    report = hardening.harden_process()
    assert report["dumpable"] is False


def test_it_is_idempotent():
    first = hardening.harden_process()
    second = hardening.harden_process()
    assert first["platform"] == second["platform"]
    assert first["limitations"] == second["limitations"]
    assert hardening.hardening_state() is not None


def test_reapply_does_not_change_the_answer():
    hardening.harden_process()
    again = hardening.harden_process(reapply=True)
    assert again["platform"] == sys.platform


def test_reset_for_tests_clears_the_cached_state():
    hardening.harden_process()
    assert hardening.hardening_state() is not None
    hardening.reset_for_tests()
    assert hardening.hardening_state() is None


def test_the_node_entry_point_calls_the_hardening():
    """A hardening step nobody runs is a comment: `serve()` must call it.

    This checks the entry point's own source rather than starting a server -- a full node server in a unit test
    starts threads whose shutdown can hang the suite, and the property under test is "the call is there".
    """
    import inspect

    from radix_testnet import node as N

    source = inspect.getsource(N.serve)
    assert "harden_process" in source, "serve() no longer hardens the process (C-10 M7)"
    assert "hardening" in source


def test_the_signer_entry_point_calls_the_hardening():
    import inspect

    from radix_testnet import cli

    source = inspect.getsource(cli.command_signer)
    assert "harden_process" in source, "the signer no longer hardens the process (C-10 M7)"
