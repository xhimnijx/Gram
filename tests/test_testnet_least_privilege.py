"""PLAN O-3: least privilege -- what the default node is allowed to do, measured.

The node is a local testnet process. Its least-privilege contract is:

* it binds **two loopback ports above 1024** (8642 HTTP, 8643 p2p) and nothing else;
* it **dials nothing** on a default start (no peers, no seeds, no DNS);
* it **spawns no process** on a default start; the one child it can start (the Rust prover) is
  started only to prove/verify, gets no secret on its command line, and its request material
  lives in a temporary directory that is removed afterwards;
* it **writes only inside its data directory** -- all writes are recorded with `sys.addaudithook`,
  not inferred from reading the code.

Two facts about the prover child were deliberately *not* asserted as good here while they were
defects; both were pinned in ``tests/test_testnet_o3_findings.py`` and are now fixed: the child
receives an explicit minimal environment instead of inheriting the node's (so no
`RADIX_WALLET_PASSPHRASE`/`RADIX_RPC_TOKEN`/`RADIX_GENESIS_SEED`), and the request file that
carries the spend secret is created 0600. This module keeps the parts that already held so a
regression in them is caught too.

Everything runs against temporary directories and ephemeral ports, except the one test that
must bind the real default ports: a claim about the default ports that never binds them is a
claim about a constant.
"""

from __future__ import annotations

import inspect
import os
import pathlib
import socket
import subprocess
import types

import pytest
import o3_support as S

import radix_testnet.app as app_module
import radix_testnet.cli as cli
import radix_testnet.node as N
import radix_testnet.store as store
from radix_core.candidate_b.lattice.params import SMILE
from radix_testnet import p2p as P
from radix_testnet import prover
from radix_testnet import wallet as W
from radix_testnet import rust_backend as R


# --------------------------------------------------------------- the ports a default install binds


def test_the_default_install_binds_only_loopback_ports_above_1024(tmp_path):
    """`node --data-dir X` with no other configuration, bound for real and inspected.

    The measurement runs in a **child process** (`tests/o3_serve_probe.py`): it builds a real
    persisted node, calls `serve()` with no host/port arguments (so the function defaults are
    what run) and records every `socket.bind`/`connect`. A separate process is deliberate --
    on Linux a real `serve()` leaves a p2p `accept()` thread blocked, and the child's exit frees
    the default ports instead of leaking them into the pytest worker. The child also proves it
    was a real node: its data directory contains the node's startup log and encrypted keystore.
    """
    for port in (8642, 8643):
        if not S.port_is_free("127.0.0.1", port):
            pytest.fail(
                f"127.0.0.1:{port} is already in use, so the default-port claim cannot be "
                "measured. Stop the process listening there (another node?) and re-run."
            )

    data_dir = pathlib.Path(tmp_path) / "data"
    record = S.run_default_port_probe(data_dir)

    # 1. The real sockets, as bound by a real node process.
    assert record["http"] == ["127.0.0.1", 8642], record["http"]
    assert record["p2p"] == ["127.0.0.1", 8643], record["p2p"]
    assert record["binds"] == [["127.0.0.1", 8642], ["127.0.0.1", 8643]], (
        "the default install opened a socket other than the two known listeners: "
        f"{record['binds']}"
    )
    assert record["connects"] == [], f"the default install dialled out: {record['connects']}"

    # 2. Neither is privileged, neither is a wildcard bind.
    for host, port in record["binds"]:
        assert N.is_loopback_bind(host), f"the default install bound the non-loopback host {host!r}"
        assert host not in ("", "0.0.0.0", "::", "::0"), f"wildcard bind: {host!r}"
        assert 1024 < port <= 65535, f"the default install bound a privileged port: {port}"
        assert not 0 <= port <= 1023
    assert record["node_address"] == "127.0.0.1:8643", (
        "the node advertises its peer address from the bind, so it must be loopback"
    )
    # The child exited, so the kernel released both ports: they are the sockets it held.
    assert S.port_is_free("127.0.0.1", 8642)
    assert S.port_is_free("127.0.0.1", 8643)

    # 3. Positive control: the probe really ran a node (not a stub that answered JSON).
    assert (data_dir / "wallet.keystore").is_file()
    assert b"node.start" in (data_dir / "node.log").read_bytes()

    # 4. The defaults that produced those sockets are the CLI defaults: this is what
    #    `node --data-dir X` runs, so the measurement is about the shipped default and not a
    #    test-only argument.
    args = cli.build_parser().parse_args(["node"])
    assert (args.host, args.port, args.p2p_port) == ("127.0.0.1", 8642, 8643)
    serve = inspect.signature(N.serve).parameters
    assert serve["host"].default == "127.0.0.1"
    assert serve["port"].default == 8642
    assert serve["p2p_port"].default == 8643
    make_server = inspect.signature(N.make_server).parameters
    assert make_server["host"].default == "127.0.0.1"
    assert make_server["port"].default == 8642


def test_every_shipped_default_port_is_unprivileged_and_every_default_host_is_loopback():
    """A second, cheap guard: the constants, including ones the socket test cannot reach."""
    defaults = [
        ("node --port", cli.build_parser().parse_args(["node"]).port),
        ("node --p2p-port", cli.build_parser().parse_args(["node"]).p2p_port),
        ("make_server(port=)", inspect.signature(N.make_server).parameters["port"].default),
        ("serve(port=)", inspect.signature(N.serve).parameters["port"].default),
        ("serve(p2p_port=)", inspect.signature(N.serve).parameters["p2p_port"].default),
        ("store.DEFAULT_CONFIG['port']", store.DEFAULT_CONFIG["port"]),
        ("p2p.DISCOVERY_DEFAULT_PORT", P.DISCOVERY_DEFAULT_PORT),
        ("signer --port", 0),  # 0 = ephemeral, never a fixed privileged port
    ]
    for label, port in defaults:
        assert isinstance(port, int) and not isinstance(port, bool)
        assert port == 0 or 1024 < port <= 65535, f"{label} defaults to {port}"

    hosts = [
        ("cli --host", cli.build_parser().parse_args(["node"]).host),
        ("make_server(host=)", inspect.signature(N.make_server).parameters["host"].default),
        ("serve(host=)", inspect.signature(N.serve).parameters["host"].default),
        ("p2p.Server(host=)", inspect.signature(P.Server.__init__).parameters["host"].default),
        ("store.DEFAULT_CONFIG['host']", store.DEFAULT_CONFIG["host"]),
        ("wallet.SIGNER_HOST", W.SIGNER_HOST),
    ]
    for label, host in hosts:
        assert N.is_loopback_bind(host), f"{label} defaults to {host!r}, which is not loopback"


def test_the_desktop_launcher_never_falls_back_to_a_privileged_port():
    """The packaged launcher walks to an ephemeral port if 8642 is taken; it must stay > 1024."""
    holder = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        holder.bind(("127.0.0.1", 0))
        holder.listen()
        busy = holder.getsockname()[1]
        chosen = app_module._free_port("127.0.0.1", busy)
    finally:
        holder.close()
    assert chosen != busy
    assert 1024 < chosen <= 65535
    # With the normal preferred port (8642) the launcher either uses it or an ephemeral one:
    # both unprivileged. It never invents a low port.
    assert app_module._free_port("127.0.0.1", store.DEFAULT_CONFIG["port"]) > 1024


# ------------------------------------------------------------- what a default start does NOT do


def test_the_default_start_spawns_no_process(tmp_path, monkeypatch):
    """A fresh node start must not fork/exec anything: no miner, no shell, no prover."""
    def bomb(*_args, **_kwargs):
        raise AssertionError("the default node start spawned a child process")

    monkeypatch.setattr(subprocess, "run", bomb)
    monkeypatch.setattr(subprocess, "Popen", bomb)
    node = S.first_run(monkeypatch, pathlib.Path(tmp_path) / "data")
    S.record_serve(node, monkeypatch)


def test_the_default_start_writes_only_inside_its_data_directory(tmp_path, monkeypatch):
    """Every write the process makes is recorded with an audit hook and checked for location."""
    data_dir = pathlib.Path(tmp_path) / "data"
    audit = S.begin_write_audit()
    try:
        node = S.first_run(monkeypatch, data_dir)
        S.record_serve(node, monkeypatch)
    finally:
        writes = S.end_write_audit()

    outside = [
        path for path in writes
        if not S.is_under(path, data_dir) and not S.is_python_runtime_write(path)
    ]
    assert outside == [], (
        "the default start wrote outside its data directory: " + ", ".join(sorted(set(outside)))
    )
    inside = [path for path in writes if S.is_under(path, data_dir)]
    assert inside, "the audit hook recorded no writes at all; the measurement is not working"
    # Crash-atomic writes must not leave their temporary names behind.
    assert not [path.name for path in data_dir.iterdir() if path.name.startswith(".tmp-")]
    assert not [
        path.name for path in data_dir.iterdir() if path.name.startswith(".") and "-tmp-" in path.name
    ]


def test_the_write_audit_instrument_records_a_write_outside_the_sandbox(tmp_path):
    """An instrument that cannot catch the failure it looks for is not a test.

    Demonstrates the audit hook sees a write that is deliberately outside the sandbox, so the
    empty "outside" list in the previous test is a measured negative, not a dead sensor.
    """
    outside = pathlib.Path(tmp_path) / "outside-the-data-directory.txt"
    S.begin_write_audit()
    try:
        outside.write_text("a write that must be caught", encoding="utf-8")
    finally:
        writes = S.end_write_audit()
    assert any(pathlib.Path(path) == outside for path in writes), (
        f"the audit hook did not record the write to {outside}; recorded: {writes}"
    )


# ----------------------------------------------------------------- Windows ACL reality check
#
# On Windows the node applies no DACL of its own (finding O3-F5); a default install's secret
# files are protected only by the ACL they inherit from the data directory. Under the default
# `%LOCALAPPDATA%` parent that inheritance is the per-user profile ACL, which is the right
# thing -- but it is a property of WHERE the directory is, not something the node enforces.
# This test measures the inherited ACL from its SDDL (language-independent SIDs) so the audit
# states what is actually verified on Windows instead of claiming a POSIX mode.

@pytest.mark.skipif(os.name != "nt", reason="Windows ACL, measured from the SDDL with PowerShell")
def test_windows_secret_files_inherit_a_per_user_acl_not_a_broad_one(tmp_path, monkeypatch):
    data_dir = pathlib.Path(tmp_path) / "data"
    S.first_run(monkeypatch, data_dir)
    sddl = _acl_sddl(data_dir / "wallet.keystore")

    # Inherited ACEs only (SDDL marks an inherited ACE with the "ID" flag): the node did not
    # apply an explicit DACL of its own.
    assert ";ID;" in sddl, f"no inherited ACEs in {sddl}"
    # Well-known SIDs that would make a secret file broadly readable must not be present:
    #   S-1-1-0        Everyone
    #   S-1-5-32-545   BUILTIN\Users
    #   S-1-5-11       Authenticated Users
    for name, sid in (
        ("Everyone", "S-1-1-0"),
        ("BUILTIN\\Users", "S-1-5-32-545"),
        ("Authenticated Users", "S-1-5-11"),
    ):
        assert sid not in sddl, f"{name} ({sid}) can reach the wallet keystore: {sddl}"


def _acl_sddl(path: pathlib.Path) -> str:
    """The SDDL of `path` via PowerShell (SIDs, so it does not depend on OS language)."""
    import subprocess

    environment = dict(os.environ)
    environment["O3_ACL_PATH"] = str(path)
    result = subprocess.run(
        [
            "powershell",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "(Get-Acl -LiteralPath $env:O3_ACL_PATH).Sddl",
        ],
        capture_output=True,
        text=True,
        timeout=120,
        env=environment,
        check=False,
    )
    assert result.returncode == 0, f"Get-Acl failed: {result.stderr}"
    return result.stdout.strip()


# --------------------------------------------------------------- the one child: the Rust prover


def _fake_prover_shapes():
    """Attribute shapes `rust_backend.build_request` reads; no real key or proof involved."""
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
    secret = (poly,)
    return keys, statement, secret


def test_the_rust_prover_child_gets_no_secret_on_its_command_line(tmp_path, monkeypatch):
    """The prover is executed as `[binary, proof]` with the request on stdin: nothing secret in argv.

    Arguments are the part of a child invocation that any local process can read from a process
    list, so this is the boundary that matters most. It used to carry a fourth argument -- the mask
    seed -- and the C-10 review showed a captured seed recovers the spend secret, because the seed is
    as sensitive as the secret. The child now derives its stream from the request, so argv is
    [binary, proof] and `tests/test_c10_prover_seed_argv.py` pins the same boundary from the other side. Since
    C-10 M2/M3 the request -- which holds the spend secret -- is not a path at all: it is piped on stdin.
    """
    keys, statement, secret = _fake_prover_shapes()
    binary_dir = tmp_path / "bin"
    binary_dir.mkdir()
    binary = binary_dir / "prove_request"
    binary.write_bytes(b"")
    captured: dict = {}

    def fake_run(argv, **kwargs):
        captured["argv"] = list(argv)
        captured["kwargs"] = dict(kwargs)
        proof_path = pathlib.Path(argv[1])
        captured["proof_dir"] = proof_path.parent
        captured["files_while_running"] = sorted(item.name for item in proof_path.parent.iterdir())
        proof_path.write_bytes(b"")
        return types.SimpleNamespace(returncode=1, stdout=b"", stderr=b"fake prover")

    monkeypatch.setattr(R, "binary_path", lambda: binary)
    monkeypatch.setattr(R.subprocess, "run", fake_run)
    with pytest.raises(R.RustProverError):
        R.prove(keys, statement, secret, 0, b"o3-message")

    argv = captured["argv"]
    assert isinstance(argv, list) and argv and all(isinstance(part, str) for part in argv)
    assert argv[0] == str(binary)
    # C-10 M2/M3: binary and proof path only. The request -- which holds the spend secret in the clear -- is
    # the child's stdin, so there is no request path to hand over and no request file to protect.
    assert len(argv) == 2, (
        f"the prover child must receive exactly [binary, proof]; got {argv!r}. A second path was the request "
        "file, and a third argument was where the mask seed used to travel."
    )
    # The secret is a polynomial vector; none of its coefficient values are passed as arguments, and neither is
    # any prefix of the encoded secret.
    from radix_core.candidate_b.lattice import ring

    encoded_secret = b"".join(ring.encode(poly, SMILE) for poly in secret)
    for part in argv:
        assert str(encoded_secret) not in part
        assert encoded_secret.hex() not in part.lower()
        assert encoded_secret.hex()[:64] not in part.lower()
    assert captured["kwargs"].get("shell", False) is not True
    assert captured["kwargs"]["capture_output"] is True
    assert captured["kwargs"]["check"] is False
    assert captured["kwargs"]["timeout"] <= 600
    # The request went to the child as bytes, and the only thing in the work directory while it runs is the
    # proof it will write -- no file holds the secret at any moment.
    request_bytes = captured["kwargs"].get("input")
    assert request_bytes, "the request must be piped to the child on stdin"
    assert encoded_secret in request_bytes, (
        "the request carried to the child should be the encoded proving request (it contains the secret)"
    )
    assert captured["files_while_running"] == [], (
        "nothing may be on disk while the child runs -- the proof is written afterwards, and the request"
        f" never is a file. Found: {captured['files_while_running']}"
    )
    assert not S.is_under(str(captured["proof_dir"]), tmp_path / "data")
    assert not captured["proof_dir"].exists(), "the prover temporary directory was left behind"


# ------------------------------------------------------------------------ the prover entry point


def test_proving_is_never_silently_local_when_the_rust_backend_is_selected(monkeypatch):
    """`--backend rust` must not fall back to the Python prover: a fallback would hide the
    child-process boundary the audit is describing."""
    monkeypatch.setattr(R, "available", lambda: False)
    with pytest.raises(prover.ProverUnavailable):
        prover.set_backend("rust")
    # And the checked-in default is the Rust backend, stated here so the choice is visible.
    assert cli.build_parser().parse_args(["node"]).backend == "rust"
