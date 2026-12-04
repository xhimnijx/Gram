"""Z-7: `pruned_storage_model.py` is archived, unreachable, and its evidence runs.

`radix_core/pruned_storage_model.py` was a conditional arithmetic model of a
**Candidate-A** pruned node. Candidate A is archived (PLAN.md Z-1), nothing in the
shipped tree imported the model, and PLAN.md Z-7 found it was "not wired to
anything". Leaving an uncalled module inside `radix_core/` makes a planning model
look like a live storage bound, so it was moved to `archive/pruned-storage-model/`
with its tests.

These tests are the proof of the move, mirroring `tests/test_tag_is_withdrawn.py`:

1. the module is gone from the installed package and cannot be imported;
2. a fresh interpreter that imports the shipped package never loads it;
3. no module in `radix_core/` or `radix_testnet/` imports it, and the import scan
   self-tests against synthetic violations so a green result means something;
4. packaging and the release entry graph cannot reach the archive;
5. the archive exists, is marked planning-only, and keeps its tests and README;
6. the archived tests still run, in a subprocess, so the record cannot rot;
7. the main test run does not collect the archive.
"""

import ast
import importlib.util
import pathlib
import re
import subprocess
import sys
import tomllib

REPO = pathlib.Path(__file__).resolve().parent.parent
ARCHIVE = REPO / "archive" / "pruned-storage-model"
BANNED = "radix_core.pruned_storage_model"


def _pyproject() -> dict:
    return tomllib.loads((REPO / "pyproject.toml").read_text(encoding="utf-8"))


def test_the_module_is_out_of_the_launch_tree():
    assert not (REPO / "radix_core" / "pruned_storage_model.py").is_file()
    assert importlib.util.find_spec(BANNED) is None, f"{BANNED} is importable"


_FRESH_INTERPRETER_PROBE = """
import importlib.util
import sys

import radix_core
import radix_testnet.app

banned = "radix_core.pruned_storage_model"
assert banned not in sys.modules, "loaded by importing the shipped package"
assert importlib.util.find_spec(banned) is None, banned + " is importable"
try:
    __import__(banned)
except ModuleNotFoundError:
    pass
else:  # pragma: no cover - only reached if the module returns to the package
    raise AssertionError(banned + " imported from the shipped package")
print("pruned storage model not importable")
"""


def test_a_fresh_interpreter_cannot_import_the_archived_module():
    """A fresh interpreter is what a shipped node has, so probe a fresh one."""
    result = subprocess.run(
        [sys.executable, "-c", _FRESH_INTERPRETER_PROBE],
        cwd=REPO,
        capture_output=True,
        text=True,
        timeout=600,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "pruned storage model not importable" in result.stdout


def _archived_import_lines(tree: ast.AST):
    """Line numbers of imports that target the archived module.

    Parsed rather than grepped so a multi-line or relative import cannot slip past,
    e.g. a parenthesised ``from radix_core import (pruned_storage_model,)``.
    """
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if any(part == "pruned_storage_model" for part in alias.name.split(".")):
                    yield node.lineno
        elif isinstance(node, ast.ImportFrom):
            module = node.module or ""
            parts = module.split(".") if module else []
            if parts and parts[-1] == "pruned_storage_model":
                yield node.lineno
            elif any(alias.name == "pruned_storage_model" for alias in node.names):
                yield node.lineno


def test_no_shipped_module_imports_the_archived_model():
    offenders = []
    for top in ("radix_core", "radix_testnet"):
        for path in sorted((REPO / top).rglob("*.py")):
            if "__pycache__" in path.parts:
                continue
            tree = ast.parse(path.read_text(encoding="utf-8"))
            for line in _archived_import_lines(tree):
                offenders.append(f"{path.relative_to(REPO)}:{line}")
    assert not offenders, "shipped modules import the archived model: " + ", ".join(offenders)


def test_the_import_scan_catches_what_it_claims_to():
    """A green scan above must mean something, so check it against violations."""
    synthetic_violations = (
        "from radix_core import (\n    pruned_storage_model,\n)\n"  # multiline
        "from radix_core.pruned_storage_model import estimate_storage\n"  # submodule
        "import radix_core.pruned_storage_model as P\n"  # plain import
        "import pruned_storage_model\n"  # top-level spelling
    )
    assert sorted(_archived_import_lines(ast.parse(synthetic_violations))) == [1, 4, 5, 6]

    legitimate = (
        "from radix_core.candidate_b.lattice import ring\n"
        "from radix_core import candidate_b\n"
        "from radix_core.candidate_b.lattice import spend\n"
    )
    assert list(_archived_import_lines(ast.parse(legitimate))) == []


def test_package_discovery_and_release_build_cannot_reach_the_archive():
    find = _pyproject()["tool"]["setuptools"]["packages"]["find"]
    assert find["include"] == ["radix_core*", "radix_testnet*", "radix_desktop*"]
    assert "archive*" in find["exclude"]
    assert not ARCHIVE.resolve().is_relative_to((REPO / "radix_core").resolve())

    spec = (REPO / "packaging" / "radix-testnet.spec").read_text(encoding="utf-8")
    launcher = (REPO / "packaging" / "launcher.py").read_text(encoding="utf-8")
    entry_graph = spec + "\n" + launcher
    for marker in ("pruned_storage_model", "pruned-storage-model"):
        assert marker not in entry_graph, f"the release build references {marker!r}"


def test_the_archive_exists_is_marked_planning_only_and_keeps_its_tests():
    readme = (ARCHIVE / "README.md").read_text(encoding="utf-8")
    for marker in (
        "ARCHIVED",
        "planning-only",
        "not a protocol guarantee",
        "Candidate A",
        "docs/S-5-PRUNING.md",
        "pruned_storage_model.py",
        "test_pruned_storage_model.py",
        "archive/pruned-storage-model/tests",
    ):
        assert marker in readme, f"the archive README does not mention {marker!r}"
    assert (ARCHIVE / "pruned_storage_model.py").is_file()
    assert (ARCHIVE / "conftest.py").is_file()
    assert (ARCHIVE / "tests" / "test_pruned_storage_model.py").is_file()


def test_the_archived_tests_still_run():
    """Run the archived evidence, so a stale record cannot sit in the archive."""
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "pytest",
            "-q",
            "-o",
            "addopts=",
            "-p",
            "no:cacheprovider",
            "archive/pruned-storage-model/tests",
        ],
        cwd=REPO,
        capture_output=True,
        text=True,
        timeout=600,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert re.search(r"\b\d+ passed\b", result.stdout), result.stdout + result.stderr


def test_the_main_test_run_does_not_collect_the_archive():
    settings = _pyproject()["tool"]["pytest"]["ini_options"]
    assert settings["testpaths"] == ["tests"]
    assert not (REPO / "tests" / "test_pruned_storage_model.py").exists()
    assert not ARCHIVE.resolve().is_relative_to((REPO / "tests").resolve())
