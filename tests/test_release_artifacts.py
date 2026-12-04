"""Slow release-artefact gate: the wheel and sdist must build and ship the product.

This module is the pytest form of the first half of `scripts/verify_release.py`.
It invokes the verifier's own functions (not a reimplementation) so the check
cannot drift from the evidence record in `docs/experiment/RELEASE-CANDIDATE.md`:

* the wheel and the sdist build from a clean copy of the tree with the backend
  pinned by `pyproject.toml` (no `python -m build`, no network, no repo writes);
* the wheel carries the `gram` console entry point and the `radix_core` /
  `radix_testnet` packages (including the wallet static assets);
* a wheel rebuilt from the sdist is byte-identical to the one built from the
  tree, so the sdist is a complete source input.

What it deliberately does **not** do is the full acceptance run: creating a fresh
venv, installing from PyPI and starting a node lives in `scripts/verify_release.py`
(run it after integration; it needs network and ~3-6 minutes). The split keeps CI
cost bounded while still failing when the artefacts stop being releasable.

Marked ``slow`` because it builds twice (wheel + sdist + a wheel-from-sdist
rebuild, ~20-60 s depending on the disk). It skips cleanly when the pinned build
toolchain is not installed, so an ordinary developer interpreter does not fail
the suite for an environment reason.
"""

from __future__ import annotations

import importlib.util
import re
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
VERIFIER_PATH = REPO / "scripts" / "verify_release.py"

pytestmark = pytest.mark.slow


def _load_verifier():
    """Import `scripts/verify_release.py` by path; it is a script, not a package."""
    assert VERIFIER_PATH.is_file(), f"missing {VERIFIER_PATH}"
    spec = importlib.util.spec_from_file_location("verify_release", VERIFIER_PATH)
    module = importlib.util.module_from_spec(spec)
    # Register before executing: dataclasses with postponed annotations resolve
    # their module through sys.modules while the class body is being created.
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def verifier():
    module = _load_verifier()
    pyproject = module.load_pyproject(REPO)
    ready, detail = module.build_toolchain_status(pyproject)
    if not ready:
        pytest.skip(f"pinned build toolchain unavailable: {detail}")
    return module


@pytest.fixture(scope="module")
def artifacts(verifier, tmp_path_factory):
    workspace = tmp_path_factory.mktemp("release-artifacts")
    try:
        return verifier.build_artifacts(REPO, workspace)
    except verifier.VerifyError as error:  # a real packaging failure, not an env skip
        pytest.fail(f"release artefact build failed: {error}")


def _declared(verifier) -> tuple[str, dict]:
    pyproject = verifier.load_pyproject(REPO)
    name, version = verifier.declared_name_version(pyproject)
    return version, pyproject


def test_wheel_and_sdist_build_with_hashes(verifier, artifacts):
    version, _ = _declared(verifier)
    wheel = artifacts["wheel"]
    sdist = artifacts["sdist"]

    assert Path(wheel["path"]).is_file(), "the wheel was not produced"
    assert Path(sdist["path"]).is_file(), "the sdist was not produced"
    assert wheel["filename"] == f"radix_core-{version}-py3-none-any.whl", wheel["filename"]
    assert sdist["filename"] == f"radix_core-{version}.tar.gz", sdist["filename"]
    for artefact in (wheel, sdist):
        assert re.fullmatch(r"[0-9a-f]{64}", artefact["sha256"]), artefact["sha256"]
        assert artefact["size"] > 0
        assert artefact["size"] == Path(artefact["path"]).stat().st_size
    assert wheel["size"] > 100_000, "a wheel that small cannot contain the runtime"
    assert artifacts["source"]["files"] > 0
    assert re.fullmatch(r"[0-9a-f]{64}", artifacts["source"]["sha256"])


def test_wheel_ships_the_product_surface(verifier, artifacts):
    version, pyproject = _declared(verifier)
    wheel = verifier.inspect_wheel(artifacts["wheel"]["path"])

    declared = (pyproject.get("project", {}).get("scripts") or {}).get("gram")
    assert declared == "radix_testnet.entry:main", f"pyproject declares gram = {declared!r}"
    assert wheel["version"] == version
    entry = wheel["entry_points"].get("console_scripts:gram")
    assert entry == "radix_testnet.entry:main", f"wheel entry point is {entry!r}"

    # The end-user install must contain the runtime, not only the proof reference.
    for package in ("radix_core", "radix_testnet"):
        assert package in wheel["packages"], f"{wheel['filename']} does not ship {package}"
    # The wallet and explorer pages are served from radix_testnet/static; a wheel
    # without them installs a node whose UI 404s.
    assert wheel["package_data"].get("radix_testnet", 0) >= 2, (
        "radix_testnet ships no non-.py files, so the wallet static assets are missing from the wheel"
    )
    assert wheel["wheel_tag"] == "py3-none-any"


def test_sdist_rebuild_matches_tree_wheel(verifier, artifacts, tmp_path):
    """Wheel-from-sdist == wheel-from-tree: the sdist is a complete source input."""
    rebuilt = verifier.build_wheel_from_sdist(artifacts["sdist"]["path"], tmp_path / "from-sdist")
    assert rebuilt["sha256"] == artifacts["wheel"]["sha256"], (
        f"wheel rebuilt from the sdist ({rebuilt['sha256']}) differs from the tree wheel "
        f"({artifacts['wheel']['sha256']}); the sdist is not a complete source input"
    )


def test_allow_missing_cli_records_gap_without_failing_artifacts(verifier):
    """`--allow-missing-cli` gates on artefacts, records the CLI gap, and exits 0."""
    result = verifier.Result(allow_missing_cli=True)
    result.pass_("build.wheel", "artefact ok")
    result.fail_cli_missing("smoke.gram", "console script absent")
    assert result.exit_code == 0
    assert len(result.allowed_failures) == 1
    assert result.failures == []

    strict = verifier.Result(allow_missing_cli=False)
    strict.fail_cli_missing("smoke.gram", "console script absent")
    assert strict.exit_code == 1


def test_verifier_command_line_is_invocable():
    """Catch a syntax/argparse regression in the verifier without running it."""
    completed = subprocess.run(
        [sys.executable, str(VERIFIER_PATH), "--help"],
        cwd=str(REPO),
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert completed.returncode == 0, completed.stdout + completed.stderr
    for flag in ("--allow-missing-cli", "--json-out", "--keep", "--node-timeout"):
        assert flag in completed.stdout, f"--help does not document {flag}"
