"""The leaking stealth meta-address is withdrawn, archived, and demonstrated.

`radix_core/candidate_b/lattice/stealth.py` used to define
``meta_address(spend_key)`` returning ``{"spend": tuple(spend_key), "tag": tag_of(k)}``
-- the **secret spend key `k`** under a public-looking name -- and ``sender_derive``,
which consumed that published value as if it were public data. A payer holding the
"meta-address" and the KEM shared secret `S` could therefore form
``p = k + XOF(S)`` and spend the note.

The defect is not reachable today. `radix_testnet/stealth.py` is the sound replacement:
``MetaAddress`` publishes only ``K = A·k``, ``T_K = A'·k`` and an ML-KEM viewing key,
``make_payment`` derives the shift's *public image* from a real KEM shared secret, and no
sender-facing function accepts a spend secret. The replacement's proof is
``tests/test_testnet_stealth.py::test_the_meta_address_round_trips_and_is_public_data_only``
(it decodes the published bytes and asserts the encoded secret is not in them).

The withdrawn interface and its tests are archived to
``archive/stealth-leaking-meta-address/`` with a runnable demonstration that a payer
recovers the spend key and the stealth secret.

**The whole file could not be deleted.** `radix_testnet/stealth.py` -- the sound
replacement itself -- genuinely imports this module for the ring algebra
(``short_shift``, ``public_of``, ``tag_of``, ``recipient_derive``, ``StealthError``).
Breaking that import would take the shipped package down, so the leak was removed from
the shipped module and the algebra kept, with the dependency recorded in the archive
README. These tests prove the *interface* is gone and the evidence is live, not that the
file is gone.

Two guard rules are inherited from ``tests/test_tag_is_withdrawn.py``: the import scan
self-tests against synthetic violations, and the archived demonstration is executed here
rather than merely checked for existence. A record that is only present is not evidence.
"""

import ast
import importlib
import pathlib
import re
import subprocess
import sys
import tomllib

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
ARCHIVE = REPO / "archive" / "stealth-leaking-meta-address"
SOURCE = REPO / "radix_core" / "candidate_b" / "lattice" / "stealth.py"
MODULE = "radix_core.candidate_b.lattice.stealth"
WITHDRAWN_NAMES = ("meta_address", "sender_derive")
ARCHIVED_MODULE = "stealth_leaking"
KEPT_ALGEBRA = ("short_shift", "public_of", "tag_of", "recipient_derive", "StealthError")


def _pyproject() -> dict:
    return tomllib.loads((REPO / "pyproject.toml").read_text(encoding="utf-8"))


def _function_names(path: pathlib.Path) -> set:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    return {
        node.name
        for node in tree.body
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
    }


def _withdrawn_import_lines(tree: ast.AST):
    """Line numbers of imports that reach the archived leak module or its names.

    Parsed rather than grepped so a multi-line or relative import cannot slip past,
    e.g. ``from radix_core.candidate_b.lattice.stealth import (meta_address,)``.
    """
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name.split(".")[-1] == ARCHIVED_MODULE:
                    yield node.lineno
        elif isinstance(node, ast.ImportFrom):
            module = node.module or ""
            parts = module.split(".") if module else []
            if parts and parts[-1] == ARCHIVED_MODULE:
                yield node.lineno
            elif not parts and node.level:
                if any(alias.name == ARCHIVED_MODULE for alias in node.names):
                    yield node.lineno
            if module == MODULE and any(
                alias.name in WITHDRAWN_NAMES for alias in node.names
            ):
                yield node.lineno


# ---------------------------------------------------------------------------
# 1. The leaking interface is out of the shipped module.
# ---------------------------------------------------------------------------
def test_the_withdrawn_interface_is_out_of_the_shipped_module():
    source = SOURCE.read_text(encoding="utf-8")
    defined = _function_names(SOURCE)
    for name in WITHDRAWN_NAMES:
        assert name not in defined, f"{name} is defined again in {SOURCE}"

    module = importlib.import_module(MODULE)
    for name in WITHDRAWN_NAMES:
        assert not hasattr(module, name), f"{MODULE}.{name} is back"
        namespace: dict = {}
        with pytest.raises(ImportError):
            exec(f"from {MODULE} import {name}", namespace)

    # The surviving file must say why it survives, so a future reader does not
    # mistake it for an address module.
    assert "archive/stealth-leaking-meta-address" in source


def test_the_shipped_module_keeps_the_algebra_the_replacement_imports():
    """The dependency that blocks deleting the file is real and is exactly this."""
    replacement = (REPO / "radix_testnet" / "stealth.py").read_text(encoding="utf-8")
    assert "from radix_core.candidate_b.lattice import stealth as LATTICE" in replacement
    used = set(re.findall(r"LATTICE\.([A-Za-z_][A-Za-z0-9_]*)", replacement))
    assert used == set(KEPT_ALGEBRA), (
        "the replacement's use of the retained algebra changed: " + repr(sorted(used))
    )

    module = importlib.import_module(MODULE)
    missing = set(KEPT_ALGEBRA) - set(dir(module))
    assert not missing, f"{MODULE} no longer provides the algebra the replacement needs"


# ---------------------------------------------------------------------------
# 2. No shipped module reaches the archived leak, and the scan can prove it.
# ---------------------------------------------------------------------------
def test_no_shipped_module_imports_the_archived_leak():
    offenders = []
    for top in ("radix_core", "radix_testnet"):
        for path in sorted((REPO / top).rglob("*.py")):
            if "__pycache__" in path.parts:
                continue
            tree = ast.parse(path.read_text(encoding="utf-8"))
            for line in _withdrawn_import_lines(tree):
                offenders.append(f"{path.relative_to(REPO)}:{line}")
    assert not offenders, "shipped modules import the archived leak: " + ", ".join(offenders)


def test_the_import_scan_catches_what_it_claims_to():
    """A green scan above must mean something, so check it against violations."""
    synthetic_violations = (
        "import stealth_leaking\n"  # 1: plain import of the archive
        "from stealth_leaking import meta_address\n"  # 2: from the archive
        "from radix_core.candidate_b.lattice.stealth import (\n"  # 3: multi-line
        "    sender_derive,\n"
        ")\n"
    )
    assert sorted(_withdrawn_import_lines(ast.parse(synthetic_violations))) == [1, 2, 3]

    legitimate = (
        "from radix_core.candidate_b.lattice import ring\n"
        "from radix_core.candidate_b.lattice import stealth as LATTICE\n"
        f"from {MODULE} import short_shift, public_of, tag_of, recipient_derive\n"
        "import radix_core.candidate_b.lattice.stealth as LATTICE\n"
        "from . import stealth\n"
    )
    assert list(_withdrawn_import_lines(ast.parse(legitimate))) == []


# ---------------------------------------------------------------------------
# 3. A fresh interpreter -- what a shipped node is -- cannot reach the leak.
# ---------------------------------------------------------------------------
_FRESH_INTERPRETER_PROBE = """
import importlib.util
import sys

import radix_core.candidate_b.lattice.stealth
import radix_testnet.app

module = sys.modules["radix_core.candidate_b.lattice.stealth"]
for name in ("meta_address", "sender_derive"):
    assert not hasattr(module, name), name + " is back in the shipped module"
    try:
        exec("from " + module.__name__ + " import " + name, {})
    except ImportError:
        pass
    else:  # pragma: no cover - only reached if the leaking interface returns
        raise AssertionError(name + " is importable from the shipped package")
assert importlib.util.find_spec("stealth_leaking") is None, (
    "the archived leak module is importable"
)
print("leaking meta-address withdrawn")
"""


def test_a_fresh_interpreter_cannot_reach_the_leaking_interface():
    """A fresh interpreter is what a shipped node has, so probe a fresh one."""
    result = subprocess.run(
        [sys.executable, "-c", _FRESH_INTERPRETER_PROBE],
        cwd=REPO,
        capture_output=True,
        text=True,
        timeout=600,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "leaking meta-address withdrawn" in result.stdout


# ---------------------------------------------------------------------------
# 4. The archive exists, explains the defect, and keeps the evidence runnable.
# ---------------------------------------------------------------------------
def test_the_archive_exists_is_marked_leaking_and_keeps_the_evidence():
    readme = (ARCHIVE / "README.md").read_text(encoding="utf-8")
    # What it is, why it must not be used, exactly what it leaks, what replaced it.
    for marker in (
        "KNOWN LEAKING",
        "must not be used",
        "secret spend key",
        "p = k + XOF(S)",
        "radix_testnet/stealth.py",
        "test_the_meta_address_round_trips_and_is_public_data_only",
        "dependency",
        "stealth_leaking.py",
        "test_stealth_leaking.py",
    ):
        assert marker in readme, f"the archive README does not mention {marker!r}"
    # The lesson is part of the record, in the required plain words.
    assert "test_the_sender_never_holds_the_stealth_secret" in readme
    assert 'assert "secret" not in sender' in readme
    assert "proved nothing" in readme
    assert "key NAME rather than a capability" in readme

    assert (ARCHIVE / "stealth_leaking.py").is_file()
    assert (ARCHIVE / "tests" / "test_stealth_leaking.py").is_file()
    # The archived module must still be the leaking code: if it is neutered, the
    # demonstration below would be honest but would no longer be evidence of THIS leak.
    archived = _function_names(ARCHIVE / "stealth_leaking.py")
    assert set(WITHDRAWN_NAMES) <= archived
    evidence = (ARCHIVE / "tests" / "test_stealth_leaking.py").read_text(encoding="utf-8")
    assert "test_the_meta_address_contains_the_secret_spend_keys_coefficients" in evidence
    assert "test_the_sender_recovers_the_spend_key_and_the_stealth_secret" in evidence
    # The demonstration must assert the defect, not xfail around it.
    for node in ast.walk(ast.parse(evidence)):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for decorator in node.decorator_list:
                assert "xfail" not in ast.unparse(decorator), f"{node.name} is still marked xfail"


def test_the_archived_leak_demonstration_still_runs():
    """Run the archived evidence, so a stale record cannot sit in the archive again."""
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
            "archive/stealth-leaking-meta-address/tests",
        ],
        cwd=REPO,
        capture_output=True,
        text=True,
        timeout=600,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "8 passed" in result.stdout, result.stdout + result.stderr


# ---------------------------------------------------------------------------
# 5. The archive is not collected by the main run and cannot ship.
# ---------------------------------------------------------------------------
def test_the_main_test_run_does_not_collect_the_archive():
    settings = _pyproject()["tool"]["pytest"]["ini_options"]
    assert settings["testpaths"] == ["tests"]
    assert not (REPO / "tests" / "test_candidate_b_stealth.py").exists()
    assert not ARCHIVE.resolve().is_relative_to((REPO / "tests").resolve())


def test_the_misleading_test_is_not_left_in_the_main_suite():
    """The vacuous key-NAME check must not survive as a green certificate anywhere."""
    offenders = []
    for path in sorted((REPO / "tests").rglob("*.py")):
        if "__pycache__" in path.parts:
            continue
        if "test_the_sender_never_holds_the_stealth_secret" in _function_names(path):
            offenders.append(str(path.relative_to(REPO)))
    assert not offenders, (
        "the misleading test is back as a passing test: " + ", ".join(offenders)
    )


def test_package_discovery_and_release_build_cannot_reach_the_archive():
    find = _pyproject()["tool"]["setuptools"]["packages"]["find"]
    assert find["include"] == ["radix_core*", "radix_testnet*", "radix_desktop*"]
    assert "archive*" in find["exclude"]
    assert not ARCHIVE.resolve().is_relative_to((REPO / "radix_core").resolve())

    spec = (REPO / "packaging" / "radix-testnet.spec").read_text(encoding="utf-8")
    launcher = (REPO / "packaging" / "launcher.py").read_text(encoding="utf-8")
    entry_graph = spec + "\n" + launcher
    for marker in ("stealth-leaking", "stealth_leaking", "stealth-leaking-meta-address"):
        assert marker not in entry_graph, f"the release build references {marker!r}"


# ---------------------------------------------------------------------------
# 6. The replacement's public-data-only proof is named, present and unrotten.
# ---------------------------------------------------------------------------
def test_the_replacement_proof_is_covered_by_the_named_test():
    replacement = (REPO / "radix_testnet" / "stealth.py").read_text(encoding="utf-8")
    assert "class MetaAddress" in replacement
    assert "spend_public" in replacement and "tag_image" in replacement
    proof_source = (REPO / "tests" / "test_testnet_stealth.py").read_text(encoding="utf-8")
    assert "test_the_meta_address_round_trips_and_is_public_data_only" in _function_names(
        REPO / "tests" / "test_testnet_stealth.py"
    )
    assert "secret_bytes not in blob" in proof_source
