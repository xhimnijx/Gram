"""C-12: the withdrawn tag construction is archived, unreachable, and demonstrated.

There were two tag constructions in this repository. The sound one is
``ring_signature.sign_tagged``/``verify_tagged``, where ``T = A' s`` is proved
inside the same set-membership relation as the ring signature; it is what
``radix_testnet.tagged.TaggedSpend`` uses. The withdrawn one lived in
``radix_core/candidate_b/lattice/tag.py``: a separate tag proof that binds only
the derived row ``u_der`` and not the individual ``u_j``, so a forger can make the
verifier accept an arbitrary tag with no secret.

C-12 removed it from the launch tree and archived it to
``archive/tag-withdrawn/``, with a real forgery reproduction. These tests are the
proof of the removal, mirroring ``tests/test_classical_track_is_archived.py``:

1. the module is gone from the installed package and cannot be imported, including
   in a fresh interpreter that imports the shipped package and the testnet;
2. no module in ``radix_core/`` or ``radix_testnet/`` imports it (the import scan
   self-tests against synthetic violations);
3. packaging is still scoped to ``radix_core*`` and excludes ``archive*``, so the
   archived construction cannot enter a wheel, sdist or release binary;
4. the archive exists, explains the unsoundness, and contains the historical
   xfail's successor: a test that asserts the forgery *succeeds*;
5. that evidence still runs -- it is executed here, not merely checked for
   existence, because the record it replaces was a strict xfail that had been
   failing for the wrong reason (a stale ``ntt.forward`` call) and so asserted
   nothing for as long as it was green.

Point 5 is deliberate. A label plus a test that never runs the attack is how the
project came to believe it had a demonstrated forgery; this guard refuses to let
the archive rot the same way.
"""

import ast
import importlib
import importlib.util
import pathlib
import subprocess
import sys
import tomllib

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
ARCHIVE = REPO / "archive" / "tag-withdrawn"
SOURCE = REPO / "radix_core" / "candidate_b" / "lattice" / "tag.py"
BANNED = "radix_core.candidate_b.lattice.tag"


def _pyproject() -> dict:
    return tomllib.loads((REPO / "pyproject.toml").read_text(encoding="utf-8"))


def test_the_withdrawn_module_is_out_of_the_launch_tree():
    assert not SOURCE.is_file(), f"{SOURCE} is back in the launch tree"
    assert importlib.util.find_spec(BANNED) is None, f"{BANNED} is importable"
    with pytest.raises(ModuleNotFoundError):
        importlib.import_module(BANNED)


def test_setmembership_no_longer_imports_it():
    from radix_core.candidate_b.lattice import setmembership as S

    assert not hasattr(S, "tagmod")
    source = (REPO / "radix_core" / "candidate_b" / "lattice" / "setmembership.py").read_text(
        encoding="utf-8"
    )
    # The runtime import and the dead call are what made the module reachable. The
    # file keeps quoted `"tagmod...."` annotation strings that are never evaluated
    # (see the C-12 note in the archive README); those are not a code path.
    assert "tag as tagmod" not in source, "setmembership.py imports the withdrawn module"
    assert "tagmod.prove_tag" not in source, "setmembership.py still calls the withdrawn proof"


_FRESH_INTERPRETER_PROBE = """
import importlib.util
import sys

import radix_core.candidate_b.lattice
import radix_core.candidate_b.lattice.setmembership
import radix_testnet.app

banned = "radix_core.candidate_b.lattice.tag"
assert banned not in sys.modules, "loaded by importing the shipped package"
assert importlib.util.find_spec(banned) is None, banned + " is importable"
try:
    __import__(banned)
except ModuleNotFoundError:
    pass
else:  # pragma: no cover - only reached if the module returns to the package
    raise AssertionError(banned + " imported from the shipped package")
print("withdrawn tag not importable")
"""


def test_a_fresh_interpreter_cannot_import_the_withdrawn_module():
    """A fresh interpreter is what a shipped node has, so probe a fresh one."""
    result = subprocess.run(
        [sys.executable, "-c", _FRESH_INTERPRETER_PROBE],
        cwd=REPO,
        capture_output=True,
        text=True,
        timeout=600,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "withdrawn tag not importable" in result.stdout


def _tag_import_lines(tree: ast.AST):
    """Line numbers of imports that target the withdrawn ``lattice.tag`` module.

    Parsed rather than grepped so a multi-line or relative import cannot slip past,
    e.g. a parenthesised ``from radix_core.candidate_b.lattice import (tag,)``.
    """
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                parts = alias.name.split(".")
                if "lattice" in parts and parts[-1] == "tag":
                    yield node.lineno
        elif isinstance(node, ast.ImportFrom):
            module = node.module or ""
            parts = module.split(".") if module else []
            if parts and parts[-1] == "tag":
                # from radix_core.candidate_b.lattice.tag import ... / from .tag import ...
                yield node.lineno
            elif node.level:
                # Relative: `from . import tag`, `from .lattice import tag`.
                if parts and parts[-1] == "lattice":
                    if any(alias.name == "tag" for alias in node.names):
                        yield node.lineno
                elif not parts and any(alias.name == "tag" for alias in node.names):
                    yield node.lineno
            else:
                # Absolute: `from radix_core.candidate_b.lattice import tag`.
                if parts and parts[-1] == "lattice":
                    if any(alias.name == "tag" for alias in node.names):
                        yield node.lineno


def test_no_shipped_module_imports_the_withdrawn_tag():
    offenders = []
    for top in ("radix_core", "radix_testnet"):
        for path in sorted((REPO / top).rglob("*.py")):
            if "__pycache__" in path.parts:
                continue
            tree = ast.parse(path.read_text(encoding="utf-8"))
            for line in _tag_import_lines(tree):
                offenders.append(f"{path.relative_to(REPO)}:{line}")
    assert not offenders, "shipped modules import the archived tag: " + ", ".join(offenders)


def test_the_import_scan_catches_what_it_claims_to():
    """A green scan above must mean something, so check it against violations."""
    synthetic_violations = (
        "from radix_core.candidate_b.lattice import (\n    tag,\n)\n"  # multiline
        "from . import tag\n"  # relative
        "from radix_core.candidate_b.lattice.tag import prove_tag\n"  # submodule
        "import radix_core.candidate_b.lattice.tag as T\n"  # plain import
    )
    assert sorted(_tag_import_lines(ast.parse(synthetic_violations))) == [1, 4, 5, 6]

    legitimate = (
        "from radix_core.candidate_b.lattice import ring\n"
        "from radix_core.candidate_b.lattice import params, ring, setmembership\n"
        "from .lattice import spend\n"
    )
    assert list(_tag_import_lines(ast.parse(legitimate))) == []


def test_package_discovery_is_scoped_to_radix_core_and_excludes_the_archive():
    find = _pyproject()["tool"]["setuptools"]["packages"]["find"]
    assert find["include"] == ["radix_core*", "radix_testnet*", "radix_desktop*"]
    assert "archive*" in find["exclude"]
    # Belt and braces: the archive is outside the only included package tree, so
    # packaging cannot pick it up even without the exclude list.
    assert not ARCHIVE.resolve().is_relative_to((REPO / "radix_core").resolve())


def test_the_release_build_cannot_reach_the_archive():
    spec = (REPO / "packaging" / "radix-testnet.spec").read_text(encoding="utf-8")
    launcher = (REPO / "packaging" / "launcher.py").read_text(encoding="utf-8")
    entry_graph = spec + "\n" + launcher
    for marker in ("lattice.tag", "lattice/tag.py", "tag_withdrawn", "tag-withdrawn"):
        assert marker not in entry_graph, f"the release build references {marker!r}"


def test_the_archive_exists_is_marked_unsound_and_keeps_the_evidence():
    readme = (ARCHIVE / "README.md").read_text(encoding="utf-8")
    assert "KNOWN UNSOUND" in readme
    assert "binds only the derived row" in readme
    assert "ring_signature.py" in readme
    assert "sign_tagged" in readme
    assert "test_the_withdrawn_tag_is_forgeable" in readme
    # The lesson is part of the record, not just the conclusion.
    assert "failing for the wrong reason" in readme
    assert "worse than no test" in readme
    assert (ARCHIVE / "tag_withdrawn.py").is_file()
    evidence = (ARCHIVE / "tests" / "test_tag_withdrawn.py").read_text(encoding="utf-8")
    assert "test_the_withdrawn_tag_is_forgeable" in evidence
    # The demonstration must assert the defect, not xfail around it. The docstring
    # legitimately discusses the old xfail, so inspect the decorators, not the text.
    for node in ast.walk(ast.parse(evidence)):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for decorator in node.decorator_list:
                assert "xfail" not in ast.unparse(decorator), (
                    f"{node.name} is still marked xfail"
                )


def test_the_main_test_run_does_not_collect_the_archive():
    testpaths = _pyproject()["tool"]["pytest"]["ini_options"]["testpaths"]
    assert testpaths == ["tests"]
    assert not (REPO / "tests" / "test_candidate_b_tag.py").exists()


def test_the_archived_forgery_still_demonstrates_the_defect():
    """Run the archived evidence, so a stale proof cannot sit in the archive again.

    This is the point of the lesson recorded in the archive: the previous strict
    xfail was green because it failed for the wrong reason. A reproduction that is
    only *present* is not evidence; it has to be executed.
    """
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
            "archive/tag-withdrawn/tests",
            "-k",
            "the_withdrawn_tag_is_forgeable",
        ],
        cwd=REPO,
        capture_output=True,
        text=True,
        timeout=600,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "1 passed" in result.stdout, result.stdout + result.stderr
