"""C-16: the classical LSAG track is archived, not in the launch tree or release.

There are two ring-signature tracks in this repository. The post-quantum lattice
one (`radix_core/candidate_b/lattice/`) is the product. The classical LSAG one
(discrete-log over a 256-bit Schnorr group) is **not post-quantum**, so leaving it
importable as `radix_core.candidate_b.lsag` was a footgun: someone imports the
wrong module and believes they hold quantum resistance, and it dilutes the audit
surface.

The classical track now lives in `archive/classical-lsag/` as reference material.
These tests are the C-16 proof:

1. the modules are gone from the installed package and cannot be imported;
2. importing the shipped package in a fresh interpreter never loads them;
3. the public API does not expose them;
4. no module in the shipped tree imports them, and the release build's entry
   graph (PyInstaller spec + launcher) cannot reach the archive;
5. the wheel/sdist package discovery is scoped to `radix_core*` and excludes
   `archive*`;
6. the archive is present, clearly marked NOT post-quantum, and its tests are not
   part of the main test run.
"""

import ast
import importlib.util
import pathlib
import subprocess
import sys
import tomllib

REPO = pathlib.Path(__file__).resolve().parent.parent
ARCHIVE = REPO / "archive" / "classical-lsag"
CLASSICAL_MODULES = ("group", "lsag", "protocol")


def _pyproject() -> dict:
    return tomllib.loads((REPO / "pyproject.toml").read_text(encoding="utf-8"))


def test_the_classical_modules_are_out_of_the_launch_tree():
    for name in CLASSICAL_MODULES:
        source = REPO / "radix_core" / "candidate_b" / f"{name}.py"
        assert not source.is_file(), f"{source} is back in the launch tree"
        assert importlib.util.find_spec(f"radix_core.candidate_b.{name}") is None


def test_the_public_api_does_not_expose_the_classical_track():
    import radix_core
    import radix_core.candidate_b

    for name in CLASSICAL_MODULES:
        assert name not in radix_core.__all__
        assert not hasattr(radix_core, name)
        assert not hasattr(radix_core.candidate_b, name)


_FRESH_INTERPRETER_PROBE = """
import importlib.util
import sys

import radix_core
import radix_core.candidate_b
import radix_testnet.app

banned = (
    "radix_core.candidate_b.group",
    "radix_core.candidate_b.lsag",
    "radix_core.candidate_b.protocol",
)
loaded = [name for name in sys.modules if name in banned]
assert not loaded, "loaded by importing the shipped package: " + repr(loaded)

for name in banned:
    assert importlib.util.find_spec(name) is None, name + " is importable"
    try:
        __import__(name)
    except ModuleNotFoundError:
        pass
    else:  # pragma: no cover - only reached if the track returns to the package
        raise AssertionError(name + " imported from the shipped package")

# The archive is not on any import path either: reference material, not a module.
assert importlib.util.find_spec("classical_lsag") is None
print("classical track not importable")
"""


def test_importing_the_shipped_package_does_not_load_the_classical_track():
    """A fresh interpreter is what a shipped node has, so probe a fresh one."""
    result = subprocess.run(
        [sys.executable, "-c", _FRESH_INTERPRETER_PROBE],
        cwd=REPO,
        capture_output=True,
        text=True,
        timeout=600,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "classical track not importable" in result.stdout


def _classical_import_lines(tree: ast.AST):
    """Line numbers of imports that target the archived classical modules.

    Parsed rather than grepped so a multi-line or relative import cannot slip
    past, e.g. a parenthesised ``from radix_core.candidate_b import (lsag,)``.
    """
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                parts = alias.name.split(".")
                if "candidate_b" in parts:
                    after = parts.index("candidate_b") + 1
                    if after < len(parts) and parts[after] in CLASSICAL_MODULES:
                        yield node.lineno
        elif isinstance(node, ast.ImportFrom):
            module = node.module or ""
            parts = module.split(".") if module else []
            if node.level:
                # Relative import: `from . import lsag`, `from .lsag import ...`,
                # `from .candidate_b import lsag`.
                if parts and parts[-1] in CLASSICAL_MODULES:
                    yield node.lineno
                elif parts and parts[-1] == "candidate_b":
                    if any(alias.name in CLASSICAL_MODULES for alias in node.names):
                        yield node.lineno
                elif not parts and any(
                    alias.name in CLASSICAL_MODULES for alias in node.names
                ):
                    yield node.lineno
            else:
                # Absolute: `from radix_core.candidate_b import lsag` or
                # `from radix_core.candidate_b.lsag import sign`.
                if parts and parts[-1] == "candidate_b":
                    if any(alias.name in CLASSICAL_MODULES for alias in node.names):
                        yield node.lineno
                elif (
                    len(parts) >= 2
                    and parts[-2] == "candidate_b"
                    and parts[-1] in CLASSICAL_MODULES
                ):
                    yield node.lineno


# PyInstaller's Analysis starts at packaging/launcher.py and bundles the import
# graph. These strings are the entry point and the only non-import hook the spec
# declares; if none of them names this track, no release binary can contain it.
_RELEASE_BUILD_MARKERS = (
    "classical_lsag",
    "classical-lsag",
    "candidate_b.lsag",
    "candidate_b.group",
    "candidate_b.protocol",
)


def test_no_shipped_module_imports_the_classical_track():
    offenders = []
    for top in ("radix_core", "radix_testnet"):
        for path in sorted((REPO / top).rglob("*.py")):
            if "__pycache__" in path.parts:
                continue
            tree = ast.parse(path.read_text(encoding="utf-8"))
            for line in _classical_import_lines(tree):
                offenders.append(f"{path.relative_to(REPO)}:{line}")
    assert not offenders, "shipped modules import the archived track: " + ", ".join(offenders)


def test_the_import_scan_catches_what_it_claims_to():
    """A green scan above must mean something, so check it against violations."""
    synthetic_violations = (
        "from radix_core.candidate_b import (\n    lsag,\n)\n"  # multiline
        "from . import group\n"  # relative
        "from radix_core.candidate_b.lsag import sign\n"  # submodule
        "import radix_core.candidate_b.protocol as p\n"  # plain import
    )
    assert sorted(_classical_import_lines(ast.parse(synthetic_violations))) == [1, 4, 5, 6]

    legitimate = (
        "from radix_core.candidate_b.lattice import ring\n"
        "from radix_core.candidate_b import lattice\n"
        "from .lattice import spend\n"
    )
    assert list(_classical_import_lines(ast.parse(legitimate))) == []


def test_the_release_build_cannot_reach_the_archive():
    spec = (REPO / "packaging" / "radix-testnet.spec").read_text(encoding="utf-8")
    launcher = (REPO / "packaging" / "launcher.py").read_text(encoding="utf-8")
    entry_graph = spec + "\n" + launcher
    for marker in _RELEASE_BUILD_MARKERS:
        assert marker not in entry_graph, f"the release build references {marker!r}"


def test_package_discovery_is_scoped_to_radix_core_and_excludes_the_archive():
    find = _pyproject()["tool"]["setuptools"]["packages"]["find"]
    assert find["include"] == ["radix_core*", "radix_testnet*", "radix_desktop*"]
    assert "archive*" in find["exclude"]
    # Belt and braces: the archive is outside the only included package tree, so
    # packaging cannot pick it up even without the exclude list.
    assert not ARCHIVE.resolve().is_relative_to((REPO / "radix_core").resolve())


def test_the_archive_is_marked_not_post_quantum_and_keeps_its_tests():
    readme = (ARCHIVE / "README.md").read_text(encoding="utf-8")
    assert "NOT post-quantum" in readme
    assert "reference-only" in readme
    for name in CLASSICAL_MODULES:
        assert (ARCHIVE / "classical_lsag" / f"{name}.py").is_file()
    assert (ARCHIVE / "tests" / "test_lsag.py").is_file()
    assert (ARCHIVE / "tests" / "test_protocol.py").is_file()


def test_the_main_test_run_does_not_collect_the_archive():
    testpaths = _pyproject()["tool"]["pytest"]["ini_options"]["testpaths"]
    assert testpaths == ["tests"]
