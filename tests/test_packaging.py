"""O-2: packaging and upgrade gates.

PLAN O-2 asks for a hardened systemd unit, a Docker image, a Linux install/upgrade path and a
Docker image, with the done-when "each platform installs, starts and upgrades". The rehearsal
for the platforms themselves is in docs/PACKAGING.md (and measured timings in
experiments/). What can be checked in the test suite is the drift that made the old deployment
bad: a unit that claims hardening it does not have, a directive with no stated reason, a
Dockerfile that runs as root or whose healthcheck only proves the port is open, a command in
the documentation that the CLI does not accept, and an upgrade backup/restore path that does
not actually preserve the chain.

The tests fall into four groups:

1. **The systemd unit** parses, contains every required hardening directive with a value, puts
   ``StartLimit*`` in the right section, and its ``ExecStart`` is a *real* CLI invocation --
   parsed with ``radix_testnet.cli.build_parser()``, not string-matched. On a Linux host with
   ``systemd-analyze`` available it is also verified by systemd itself (against a temporary copy
   with ``ExecStart`` replaced by ``/bin/true`` and the service user replaced by ``nobody``, so a
   checkout without ``/opt/radix`` does not produce a false failure).
2. **Every hardening directive has a reason** in docs/PACKAGING.md's table. A directive that is
   copy-pasted into the unit without an argument fails this test.
3. **The Dockerfile** is multi-stage, digest-pinned, non-root, has a volume and a healthcheck
   that inspects node state (``deploy/docker-healthcheck.py``; its ``evaluate()`` is tested
   against healthy and unhealthy status documents).
4. **The docs and the data path:** the documented CLI commands parse against the real parser;
   the upgrade script contains the ``systemctl reset-failed`` that the rehearsal found necessary;
   and, against a real temporary SQLite data directory, ``scripts/chain_tool.py check -> backup
   -> (simulated failed upgrade) -> restore`` reproduces the same height and tip, while
   ``scripts/upgrade_checks.py`` accepts a correct before/after status pair and rejects a changed
   wallet, a lost node key, a height regression, a different tip at the same height and a
   rollback that did not return the old version.
"""

from __future__ import annotations

import configparser
import copy
import importlib.util
import pathlib
import re
import shlex
import shutil
import sqlite3
import subprocess
import sys

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
DEPLOY = REPO / "deploy"
UNIT_PATH = DEPLOY / "radix-node.service"
DOC = REPO / "docs" / "PACKAGING.md"
DOCKERFILE = REPO / "Dockerfile"
DOCKERIGNORE = REPO / ".dockerignore"

#: Directives that must be present because PLAN O-2 names them, plus the ones that make them
#: enforceable (empty capability set, no core dumps). Every one of these is argued in
#: docs/PACKAGING.md; the "reason" test below is driven by the unit's actual directive set, so
#: adding one to the unit without a doc row fails too.
REQUIRED_HARDENING = {
    "NoNewPrivileges": "true",
    "ProtectSystem": "strict",
    "ProtectHome": "true",
    "PrivateTmp": "true",
    "PrivateDevices": "true",
    "RestrictAddressFamilies": "AF_INET AF_INET6 AF_UNIX",
    "SystemCallFilter": "@system-service clone3",
    "MemoryDenyWriteExecute": "true",
    "LockPersonality": "true",
    "CapabilityBoundingSet": "",
    "StateDirectory": "radix",
    "StateDirectoryMode": "0700",
    "LimitNOFILE": "65536",
    "LimitCORE": "0",
}

#: [Service] keys that are not hardening directives. Everything else in that section must have
#: a row in the hardening table of docs/PACKAGING.md.
NON_HARDENING_SERVICE_KEYS = {
    "Type",
    "User",
    "Group",
    "WorkingDirectory",
    "EnvironmentFile",
    "ExecStart",
    "Restart",
    "RestartSec",
    "TimeoutStopSec",
    "StandardOutput",
    "StandardError",
    "SyslogIdentifier",
}


def _load_module(name: str, path: pathlib.Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def parse_unit(text: str | None = None) -> configparser.ConfigParser:
    parser = configparser.ConfigParser(interpolation=None, strict=False)
    parser.optionxform = str  # systemd directive names are case-sensitive
    parser.read_string(UNIT_PATH.read_text(encoding="utf-8") if text is None else text)
    return parser


def doc_table_rows() -> list[list[str]]:
    """Rows of every markdown table in docs/PACKAGING.md, as stripped cells."""
    rows: list[list[str]] = []
    for line in DOC.read_text(encoding="utf-8").splitlines():
        if not line.startswith("|"):
            continue
        cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
        rows.append(cells)
    return rows


def run_chain_tool(*args) -> tuple[int, str]:
    result = subprocess.run(
        [sys.executable, str(REPO / "scripts" / "chain_tool.py"), *[str(a) for a in args]],
        capture_output=True,
        text=True,
        timeout=180,
    )
    return result.returncode, result.stdout + result.stderr


# ------------------------------------------------------------------------------------- unit


def test_unit_parses_and_sets_a_dedicated_non_root_user():
    unit = parse_unit()
    assert {"Unit", "Service", "Install"} <= set(unit.sections())
    assert unit.get("Service", "User") == "radix"
    assert unit.get("Service", "Group") == "radix"
    assert unit.get("Service", "User") != "root"
    assert unit.get("Install", "WantedBy") == "multi-user.target"


def test_unit_binds_loopback_and_takes_its_creds_from_files_not_environment():
    unit = parse_unit()
    service = {key: unit.get("Service", key) for key in unit.options("Service")}
    exec_start = service["ExecStart"]
    assert "--data-dir /var/lib/radix" in exec_start
    assert "--host 127.0.0.1" in exec_start
    assert "--wallet-passphrase-file /etc/radix/radix-wallet.passphrase" in exec_start
    # The environment file is optional and must not be the passphrase source.
    assert service["EnvironmentFile"].lstrip("-") == "/etc/radix/radix-node.env"
    env_example = (DEPLOY / "radix-node.env.example").read_text(encoding="utf-8")
    for line in env_example.splitlines():
        stripped = line.strip()
        if stripped and not stripped.startswith("#"):
            assert "RADIX_WALLET_PASSPHRASE" not in stripped, (
                "the optional environment file must never carry the wallet passphrase"
            )
    standard_out = service["StandardOutput"]
    assert standard_out == "journal" and service["StandardError"] == "journal"


def test_unit_execstart_is_a_real_cli_invocation():
    """The unit's ExecStart must parse with the real argument parser, or install starts nothing."""
    from radix_testnet.cli import build_parser

    unit = parse_unit()
    raw = unit.get("Service", "ExecStart")
    tokens = shlex.split(raw.replace("\\\n", " "))
    assert tokens, "ExecStart is empty"
    if tokens[0].endswith("python"):
        assert tokens[1:3] == ["-m", "radix_testnet.cli"], tokens[:4]
        cli_tokens = tokens[3:]
    else:
        # The product entry point: the venv's `gram` console script. Its global
        # flags (--data-dir/--backend) and node flags are the same shape the CLI
        # parser accepts, so the parse below still proves the unit starts a real
        # node and not a typo.
        assert tokens[0].endswith("gram"), f"expected the gram console script, got {tokens[0]!r}"
        cli_tokens = tokens[1:]

    # The global --data-dir is top-level: it must come before the subcommand, which is exactly
    # the bug the old unit's comment warned about.
    assert "--data-dir" in cli_tokens
    assert cli_tokens.index("--data-dir") < cli_tokens.index("node")

    parsed = build_parser().parse_args(cli_tokens)
    assert parsed.command == "node"
    assert parsed.backend == "python"
    assert pathlib.Path(parsed.data_dir).as_posix().endswith("/var/lib/radix")
    assert parsed.host == "127.0.0.1"
    assert parsed.port == 8642
    assert parsed.p2p_port == 8643
    assert pathlib.Path(parsed.wallet_passphrase_file).as_posix().endswith(
        "/etc/radix/radix-wallet.passphrase"
    )


def test_required_hardening_directives_are_present_with_values():
    unit = parse_unit()
    services = set(unit.options("Service"))
    for directive, expected in REQUIRED_HARDENING.items():
        assert directive in services, f"required hardening directive missing: {directive}"
        actual = unit.get("Service", directive).strip()
        if expected == "":
            assert actual == "", f"{directive} must be empty, got {actual!r}"
        else:
            assert actual == expected, f"{directive}={actual!r}, expected {expected!r}"
    # A hardening block that disables the sandbox is worse than none: catch the "set it to
    # false so it starts" regression explicitly.
    for directive in ("NoNewPrivileges", "PrivateTmp", "PrivateDevices", "ProtectHome",
                      "LockPersonality", "MemoryDenyWriteExecute", "RestrictNamespaces",
                      "RestrictSUIDSGID", "RestrictRealtime"):
        if directive in services:
            assert unit.get("Service", directive).strip().lower() not in {"false", "no", "0"}


def test_start_limit_lives_in_unit_section_where_systemd_reads_it():
    unit = parse_unit()
    assert unit.get("Unit", "StartLimitBurst") == "5"
    assert unit.get("Unit", "StartLimitIntervalSec") == "120"
    assert not unit.has_option("Service", "StartLimitBurst"), (
        "systemd ignores StartLimit* in [Service]; the old unit had this bug"
    )


def test_every_hardening_directive_has_a_reason_in_the_documentation():
    """PLAN O-2: every directive needs a reason, and the reasons belong in the doc."""
    unit = parse_unit()
    service_keys = set(unit.options("Service"))
    hardening_keys = service_keys - NON_HARDENING_SERVICE_KEYS
    assert len(hardening_keys) >= 20, f"the hardening block looks too small: {sorted(hardening_keys)}"

    rows = doc_table_rows()
    missing: list[str] = []
    for key in sorted(hardening_keys):
        matched = []
        for cells in rows:
            if not cells:
                continue
            first = cells[0]
            if f"`{key}" in first:
                reason = cells[-1] if cells[-1] else (cells[-2] if len(cells) > 1 else "")
                matched.append(reason)
        if not matched or max(len(reason) for reason in matched) < 20:
            missing.append(key)
    assert not missing, (
        "hardening directives with no reasoned row in docs/PACKAGING.md: " + ", ".join(missing)
    )


def test_unit_file_is_lf_and_has_no_bom():
    for path in (UNIT_PATH, DEPLOY / "radix-node.sysusers", DEPLOY / "install-node.sh",
                 DEPLOY / "upgrade-node.sh", DEPLOY / "docker-entrypoint.sh", DOCKERFILE):
        payload = path.read_bytes()
        assert not payload.startswith(b"\xef\xbb\xbf"), f"{path} starts with a UTF-8 BOM"
        assert b"\r\n" not in payload, f"{path} contains CRLF line endings"


def test_systemd_itself_verifies_the_unit_when_available(tmp_path):
    analyze = shutil.which("systemd-analyze")
    if analyze is None:
        pytest.skip("systemd-analyze is not available on this host (Windows/CI image)")

    lines = UNIT_PATH.read_text(encoding="utf-8").splitlines()
    substituted: list[str] = []
    skipping = False
    for line in lines:
        if line.startswith("ExecStart="):
            substituted.append("ExecStart=/bin/true")
            skipping = True
            continue
        if skipping and line[:1].isspace():
            continue
        skipping = False
        substituted.append(line)
    text = "\n".join(substituted) + "\n"
    text = text.replace("\nUser=radix\n", "\nUser=nobody\n", 1)
    text = text.replace("\nGroup=radix\n", "\nGroup=nogroup\n", 1)
    unit_copy = tmp_path / "radix-node.service"
    unit_copy.write_text(text, encoding="utf-8")
    result = subprocess.run(
        [analyze, "verify", str(unit_copy)], capture_output=True, text=True, timeout=120
    )
    combined = result.stdout + result.stderr
    assert result.returncode == 0, f"systemd-analyze verify failed:\n{combined}"
    for marker in ("Unknown key name", "Unknown lvalue", "Failed to parse", "Missing '='"):
        assert marker not in combined, f"systemd-analyze reported {marker!r}:\n{combined}"


# --------------------------------------------------------------------------------- docker


def dockerfile_text() -> str:
    return DOCKERFILE.read_text(encoding="utf-8")


def test_dockerfile_is_multistage_with_a_digest_pinned_base():
    text = dockerfile_text()
    arg = re.search(r"(?m)^ARG PYTHON_IMAGE=(\S+)$", text)
    assert arg is not None, "the base image must be a pinned ARG so both stages share it"
    image = arg.group(1)
    assert "@sha256:" in image, "the base image must be pinned by tag AND digest"
    digest = image.split("@sha256:", 1)[1]
    assert re.fullmatch(r"[0-9a-f]{64}", digest), f"bad digest: {digest!r}"
    assert "python:3.12" in image

    stages = re.findall(r"(?m)^FROM\s+(\S+)(?:\s+AS\s+(\S+))?$", text)
    assert len(stages) >= 2, "the image must be multi-stage (build stage + runtime stage)"
    assert re.search(r"(?im)^FROM \$\{PYTHON_IMAGE\} AS builder$", text)
    assert re.search(r"(?im)^FROM \$\{PYTHON_IMAGE\} AS runtime$", text), (
        f"stages found: {stages}"
    )
    # The build toolchain must not leak: the final stage may not install packages.
    final = text[text.rfind("\nFROM "):]
    assert "pip install" not in final, "the runtime stage installs packages; keep it in the builder"
    assert not re.search(r"(?m)^RUN .*apt-get", final), "the runtime stage must not apt-install"


def test_dockerfile_runs_non_root_has_a_volume_and_an_entrypoint():
    final = dockerfile_text()[dockerfile_text().rfind("\nFROM "):]
    assert re.search(r"(?m)^USER (?!root\b)\S+$", final), "final stage must switch to a non-root user"
    assert re.search(r"(?m)^USER radix$", final)
    assert "USER root" not in final
    assert re.search(r'(?m)^VOLUME \["/var/lib/radix"\]$', final.replace("'", '"')), (
        "the data directory must be a declared volume"
    )
    assert re.search(
        r'(?m)^ENTRYPOINT \["/app/deploy/docker-entrypoint\.sh"\]$', final.replace("'", '"')
    )
    assert re.search(r"(?m)^EXPOSE 8642 8643$", final)


def test_dockerfile_has_a_state_level_healthcheck():
    final = dockerfile_text()[dockerfile_text().rfind("\nFROM "):]
    match = re.search(r"(?m)^HEALTHCHECK\b.*$", final)
    assert match is not None, "the image must define a HEALTHCHECK"
    assert "deploy/docker-healthcheck.py" in final, "HEALTHCHECK must call the healthcheck script"
    assert "--start-period" in final and "--retries" in final


def test_dockerhealthcheck_judges_node_state_not_just_the_socket():
    module = _load_module("o2_docker_healthcheck", DEPLOY / "docker-healthcheck.py")
    healthy = {
        "height": 0,
        "tip": "f48109e4" + "0" * 56,
        "wallet": {"fingerprint": "4c55eb13", "encrypted": True, "fresh": True},
        "p2p": {"identity": "01deb0a6" + "0" * 56},
        "backend": "python",
    }
    assert module.evaluate(healthy) == []

    broken = [
        {},
        {**healthy, "height": "0"},
        {**healthy, "tip": "not-a-hash"},
        {**healthy, "wallet": {"fingerprint": "", "encrypted": True}},
        {**healthy, "wallet": {"fingerprint": "x", "encrypted": False}},
        {**healthy, "p2p": {"identity": ""}},
        {**healthy, "backend": "rust-not-built"},
    ]
    for document in broken:
        assert module.evaluate(document), f"healthcheck accepted an unhealthy status: {document!r}"


def test_dockerignore_keeps_the_1_6gb_checkout_out_of_the_build_context():
    assert DOCKERIGNORE.exists()
    text = DOCKERIGNORE.read_text(encoding="utf-8")
    for heavy in (".git", "proof_rust", "sdk", "build", "dist", "archive", "tests"):
        assert re.search(rf"(?m)^{re.escape(heavy)}$", text), f".dockerignore does not exclude {heavy}"


# ----------------------------------------------------------------------------- docs + CLI


def documented_cli_lines() -> list[str]:
    in_block = False
    marked = False
    lines: list[str] = []
    for line in DOC.read_text(encoding="utf-8").splitlines():
        if line.strip().startswith("<!-- cli-commands-checked"):
            marked = True
            continue
        if not marked:
            continue
        if line.strip().startswith("```"):
            if in_block:
                break
            in_block = True
            continue
        if in_block:
            lines.append(line.strip())
    return lines


def test_documented_cli_commands_parse_against_the_real_parser():
    """A doc command that the CLI does not accept is drift; this parses, it does not grep."""
    from radix_testnet.cli import build_parser

    lines = [line for line in documented_cli_lines() if line.startswith("python -m radix_testnet.cli ")]
    assert len(lines) >= 5, f"expected the marked doc block to contain CLI commands, got {lines}"
    parser = build_parser()
    seen: set[str] = set()
    for line in lines:
        tokens = shlex.split(line)
        assert tokens[:3] == ["python", "-m", "radix_testnet.cli"], line
        try:
            parsed = parser.parse_args(tokens[3:])
        except SystemExit as error:  # argparse exits for --help/--version and for bad input
            assert "--version" in line and error.code == 0, f"documented command does not parse: {line}"
            continue
        command = getattr(parsed, "command", None)
        if command:
            seen.add(command)
    assert {"node", "status", "wallet", "settings"} <= seen, f"doc lost commands: {sorted(seen)}"


def test_doc_states_the_rehearsed_and_unrehearsed_platforms_precisely():
    text = DOC.read_text(encoding="utf-8")
    assert "REHEARSED" in text and "UNREHEARSED" in text
    assert "WSL2" in text, "the Linux rehearsal environment must be stated"
    for platform in ("Windows", "macOS"):
        # The platform's row must carry an UNREHEARSED label; absence of a claim is the point.
        rows = [row for row in doc_table_rows() if platform in row[0]]
        assert rows, f"no platform row for {platform}"
        assert any("UNREHEARSED" in " ".join(row) for row in rows), (
            f"{platform} row does not say UNREHEARSED"
        )


def test_docker_entrypoint_generates_a_first_run_passphrase_but_never_prints_it():
    script = (DEPLOY / "docker-entrypoint.sh").read_text(encoding="utf-8")
    assert "wallet.keystore" in script and "wallet.passphrase" in script
    assert "head -c 32 /dev/urandom" in script
    assert "BACK" in script.upper() or "back" in script, "the generated passphrase warning is missing"
    assert "RADIX_WALLET_PASSPHRASE_FILE" in script


# ------------------------------------------------------------------------ install/upgrade


def test_installer_refuses_to_run_over_an_install_and_points_at_the_upgrade_script():
    script = (DEPLOY / "install-node.sh").read_text(encoding="utf-8")
    assert "upgrade-node.sh" in script, "the installer must point at the upgrade path"
    assert "existing installation" in script.lower() or "already" in script.lower()
    # The passphrase must live outside the data directory so a tar of the data is not the key.
    assert "/etc/radix/radix-wallet.passphrase" in script
    assert 'DATA_DIR/wallet.passphrase' not in script, (
        "the passphrase must not be stored inside the data directory"
    )


def test_upgrade_script_has_the_rehearsal_findings_baked_in():
    script = (DEPLOY / "upgrade-node.sh").read_text(encoding="utf-8")
    # Found by the rehearsal: after a broken release trips StartLimitBurst, a plain
    # `systemctl start` of the restored code is refused with "Start request repeated too
    # quickly". The rollback must clear the failure state first.
    assert "systemctl reset-failed" in script
    assert "chain_tool.py" in script and "backup" in script and "restore" in script
    assert "upgrade_checks.py" in script and "--mode rollback" in script
    assert "data.tgz" in script, "the full data directory (wallet/node.key) must be backed up"


def test_shell_scripts_are_syntactically_valid_bash():
    bash = shutil.which("bash")
    if bash is not None:
        # On Windows `bash` can be the WSL relay, which fails when no distribution has
        # /bin/bash; probe it before treating it as a shell.
        probe = subprocess.run([bash, "-c", "exit 0"], capture_output=True, text=True, timeout=60)
        if probe.returncode != 0:
            bash = None
    if bash is None:
        pytest.skip("no working bash on this host (Linux CI runs this test)")
    for path in sorted(DEPLOY.glob("*.sh")):
        result = subprocess.run([bash, "-n", str(path)], capture_output=True, text=True, timeout=60)
        assert result.returncode == 0, f"{path} is not valid bash: {result.stderr}"


def test_sysusers_file_defines_the_dedicated_user():
    text = (DEPLOY / "radix-node.sysusers").read_text(encoding="utf-8")
    lines = [
        line.split()
        for line in text.splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]
    assert any(len(fields) >= 2 and fields[0] == "u" and fields[1] == "radix" for fields in lines), lines
    assert "nologin" in text


def test_docker_healthcheck_script_is_valid_python():
    compile((DEPLOY / "docker-healthcheck.py").read_text(encoding="utf-8"), "docker-healthcheck.py", "exec")
    compile((REPO / "scripts" / "upgrade_checks.py").read_text(encoding="utf-8"), "upgrade_checks.py", "exec")


# ----------------------------------------------------------------------- upgrade data path


def _real_data_directory(base: pathlib.Path):
    """A data directory with a real genesis and one mined block, written as SQLite.

    Same shape as tests/test_chain_tool.py's fixture, minus its subprocess helper: this test
    also needs the tip/height to compare after a backup/restore cycle.
    """
    from radix_testnet import params as P
    from radix_testnet import store
    from radix_testnet.chain import Chain

    data_dir = base / "node"
    data_dir.mkdir(parents=True, exist_ok=True)
    parameters = P.parameters()
    chain = Chain(parameters=parameters, depth=2, verify=lambda *a, **k: True)
    chain.genesis(P.genesis_allocations(parameters))
    chain.miner_key = tuple(tuple([5] * 128) for _ in range(4))
    chain.mine(timestamp=chain.tip.timestamp + 120, allow_empty=True)
    store.save_chain(chain, data_dir)
    return data_dir, chain


def test_upgrade_backup_and_restore_preserve_a_real_chain(tmp_path):
    """The data half of an upgrade: check -> verified snapshot -> failed upgrade -> restore."""
    data_dir, chain = _real_data_directory(tmp_path)
    snapshot = tmp_path / "pre-upgrade.snapshot"

    code, out = run_chain_tool("check", data_dir)
    assert code == 0 and "PASS" in out, out

    code, out = run_chain_tool("backup", data_dir, snapshot)
    assert code == 0, out
    assert snapshot.exists() and snapshot.stat().st_size > 0
    assert "state-database" in out or "state-database-wal" in out

    # A failed upgrade must not be able to hide: make the live state unreadable-as-this-build
    # (a future schema version, the D13 shape the old code refuses by name), which is exactly
    # the failure the upgrade script's pre-flight `chain_tool.py check` catches.
    state = data_dir / "chain.json"
    # sqlite3's context manager commits but does NOT close; on Windows an open handle makes
    # the later restore unable to remove the -wal/-shm sidecars. Close explicitly.
    connection = sqlite3.connect(state)
    try:
        connection.execute(
            "UPDATE meta SET value = ? WHERE key = 'schema_version'",
            ("999",),
        )
        connection.commit()
    finally:
        connection.close()
    code, out = run_chain_tool("check", data_dir)
    assert code == 1, out
    assert "999" in out and "newer" in out.lower(), out

    # Rollback step: the verified snapshot has to bring back the SAME height and tip.
    code, out = run_chain_tool("restore", data_dir, snapshot, "--force")
    assert code == 0, out
    code, out = run_chain_tool("check", data_dir)
    assert code == 0, out
    expected_tip = chain.tip.block_hash().hex()
    assert f"height    {chain.height}" in out, out
    assert expected_tip in out, out


def _status_like(height: int, tip: str, *, version="0.1.0", fingerprint="4c55eb13",
                 identity="a" * 64, encrypted=True, fresh=False, balance=0) -> dict:
    return {
        "height": height,
        "tip": tip,
        "version": version,
        "wallet": {"fingerprint": fingerprint, "fresh": fresh, "encrypted": encrypted},
        "node_identity": identity,
        "faucet_balance": balance,
    }


def test_upgrade_checks_accept_a_correct_upgrade_and_reject_the_dangerous_cases():
    module = _load_module("o2_upgrade_checks", REPO / "scripts" / "upgrade_checks.py")
    tip_before = "a" * 64
    before = _status_like(2, tip_before)
    after = _status_like(3, "b" * 64, version="0.2.0")
    assert module.compare(before, after) == []

    danger = {
        "new wallet": _status_like(3, "b" * 64, fingerprint="deadbeef"),
        "wallet recreated": _status_like(3, "b" * 64, fresh=True),
        "node key lost": _status_like(3, "b" * 64, identity="c" * 64),
        "height regression": _status_like(1, tip_before),
        "different chain at same height": _status_like(2, "b" * 64),
        "unencrypted wallet": _status_like(3, "b" * 64, encrypted=False),
        "balance vanished": _status_like(3, "b" * 64, balance=-1),
    }
    for label, document in danger.items():
        assert module.compare(before, document), f"the verifier accepted a {label}"

    # Rollback is stricter: the version must have returned and the height/tip must be exact.
    rolled_back = copy.deepcopy(before)
    assert module.compare(before, rolled_back, mode="rollback") == []
    assert module.compare(before, _status_like(2, "b" * 64), mode="rollback")
    assert module.compare(before, _status_like(1, tip_before), mode="rollback")
    assert module.compare(before, _status_like(2, tip_before, version="0.2.0"), mode="rollback")
