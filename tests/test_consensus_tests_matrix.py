"""T-1: the stubbed-verifier classification is enforced, not remembered. Fast; no proofs.

`docs/CONSENSUS-TESTS.md` is the explicit matrix PLAN.md T-1 asks for: every node/chain test module
that substitutes the verifier and/or the signature codec, and whether that substitution could hide a
consensus defect. This module makes the document load-bearing:

* a test module that stubs the verifier but is not classified fails here, naming the missing row;
* a row that names a module which no longer stubs (or no longer exists) fails as stale;
* each row must state a verdict from the fixed vocabulary;
* the real-proof adversarial module must exist, must be marked `slow`, must NOT stub the verifier,
  and every test in it must be described in the document's scenario table;
* every negative test in that module must carry a positive control (the `refuse_then_accept` helper,
  or an explicit adoption assertion for the sync test) -- a negative without one cannot tell
  "correctly refused" from "nothing works", which is the whole point of T-1.

The scanner is deliberately a little blunt: it flags any `verify=` argument that is not a named
attribute (so `verify=prover.verify_tagged` and `verify=chain.verify` are fine, while
`verify=lambda True`, `verify=VERIFY` and `verify=verifier` are stubs), any assignment to an object
attribute named `verify`, and any reference to `SIGNATURE_ENCODER`/`SIGNATURE_DECODER`. A false
positive costs one matrix row; a false negative would defeat the document, so the trade is deliberate.
"""

from __future__ import annotations

import ast
import functools
import pathlib
import re

REPO = pathlib.Path(__file__).resolve().parent.parent
TESTS = REPO / "tests"
DOC = REPO / "docs" / "CONSENSUS-TESTS.md"
REAL_PROOF_MODULE = TESTS / "test_testnet_consensus_real_proofs.py"

#: The only verdicts the matrix may state. See the document's "How to read the matrix".
VERDICTS = ("No", "Narrow", "Yes")

#: One matrix row: `| \`tests/module.py\` | stub kinds | verdict | why |`.
_MATRIX_ROW = re.compile(
    r"^\|\s*`(tests/test_[A-Za-z0-9_]+\.py)`\s*\|\s*([^|]+?)\s*\|\s*([^|]+?)\s*\|",
    re.MULTILINE,
)
#: A T-1 scenario link: `tests/test_testnet_consensus_real_proofs.py::test_name`.
_SCENARIO_LINK = re.compile(
    r"`tests/test_testnet_consensus_real_proofs\.py::([A-Za-z0-9_]+)`"
)

#: The attacks T-1 requires, as substrings of the test function names. Losing one of these is a
#: coverage regression even if its document row is deleted along with it.
REQUIRED_ATTACKS = {
    "honest control": "test_the_honest_real_spend_is_accepted",
    "bad proof": "test_a_block_with_a_bad_proof_is_refused",
    "forged input value": "test_a_block_that_forges_its_input_value_is_refused",
    "substituted decoy": "test_a_block_that_substitutes_a_decoy_is_refused",
    "duplicate tag": "test_a_block_spending_one_tag_twice_is_refused",
    "wrong anchor": "test_a_block_anchored_to_a_different_block_is_refused",
    "relayed forged transaction": "test_a_relayed_forged_transaction_is_refused",
    "sync adoption": "test_a_peer_chain_carrying_a_forged_spend_is_not_adopted",
}


#: This module defines the scanner, so it necessarily contains the stub markers as string literals.
#: It is not a stubbed test module and must not classify itself.
SELF = "tests/test_consensus_tests_matrix.py"


def _is_real_verify_argument(value: ast.expr) -> bool:
    """A `verify=` value that names something already real, rather than a fresh stub.

    `prover.verify_tagged` and `chain.verify` are attributes; a lambda, a local name such as
    `VERIFY`/`verifier`/`spy`, or a conditional expression are all substitutes.
    """
    return isinstance(value, ast.Attribute)


@functools.lru_cache(maxsize=None)
def stub_kinds(path: pathlib.Path) -> dict[str, bool]:
    """Whether one test module stubs the verifier and/or the signature codec."""
    tree = ast.parse(path.read_text(encoding="utf-8"))
    verifier = False
    codec = False
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            for keyword in node.keywords:
                if keyword.arg == "verify" and not _is_real_verify_argument(keyword.value):
                    verifier = True
        if isinstance(node, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            for target in targets:
                if isinstance(target, ast.Attribute) and target.attr == "verify":
                    verifier = True
        if isinstance(node, ast.Constant) and node.value in {
            "SIGNATURE_ENCODER",
            "SIGNATURE_DECODER",
        }:
            codec = True
    return {"verifier": verifier, "codec": codec}


@functools.lru_cache(maxsize=None)
def stubbed_modules() -> dict[str, dict[str, bool]]:
    """Every test module that substitutes the verifier or the codec."""
    found = {}
    for path in sorted(TESTS.glob("test_*.py")):
        if f"tests/{path.name}" == SELF:
            continue
        kinds = stub_kinds(path)
        if kinds["verifier"] or kinds["codec"]:
            found[f"tests/{path.name}"] = kinds
    return found


@functools.lru_cache(maxsize=None)
def documented_matrix() -> dict[str, tuple[str, str]]:
    """The module -> (stub-kinds cell, verdict cell) map parsed from the document."""
    text = DOC.read_text(encoding="utf-8")
    rows = {}
    for module, stubbed, verdict in _MATRIX_ROW.findall(text):
        rows[module] = (stubbed.strip(), verdict.strip())
    return rows


def test_the_classification_document_exists():
    assert DOC.exists(), f"T-1 requires {DOC.relative_to(REPO)} to classify the stubbed tests"
    text = DOC.read_text(encoding="utf-8")
    assert "The matrix" in text and "T-1: the real-proof adversarial suite" in text


def test_every_stubbed_test_module_is_classified():
    """A new module that stubs the verifier must get a row; this is what makes the stub explicit."""
    missing = sorted(set(stubbed_modules()) - set(documented_matrix()))
    assert not missing, (
        "these test modules stub the verifier or the signature codec but are not classified in "
        f"docs/CONSENSUS-TESTS.md: {', '.join(missing)}. Add a row from the document's matrix and "
        "say whether the stub could mask a consensus defect (No / Narrow / Yes), or make the test "
        "use the real verifier."
    )


def test_every_classified_module_is_still_stubbed():
    """A row that no longer describes the tree is a document bug, not harmless history."""
    detected = stubbed_modules()
    stale = sorted(set(documented_matrix()) - set(detected))
    assert not stale, (
        "docs/CONSENSUS-TESTS.md classifies modules that no longer stub the verifier or codec (or "
        f"no longer exist): {', '.join(stale)}. Remove or correct those rows."
    )


def test_every_matrix_row_states_a_verdict():
    """The classification must be one of the three named verdicts, not prose."""
    offenders = []
    for module, (_stubbed, verdict) in documented_matrix().items():
        plain = verdict.replace("*", "").strip()
        if not any(plain.startswith(f"{word} ") or plain == word for word in VERDICTS):
            offenders.append(f"{module}: {verdict!r}")
    assert not offenders, (
        "every matrix row's 'could it mask a consensus defect?' cell must start with No, Narrow or "
        f"Yes: {offenders}"
    )


def test_the_matrix_records_the_stub_kind_it_detects():
    """A row saying 'verifier' for a codec-only module (or vice versa) is a classification error."""
    offenders = []
    for module, kinds in stubbed_modules().items():
        stubbed_cell = documented_matrix()[module][0].lower()
        says_verifier = "verifier" in stubbed_cell
        says_codec = "codec" in stubbed_cell
        if says_verifier != kinds["verifier"]:
            offenders.append(
                f"{module}: row says {stubbed_cell!r}, verifier stub is {kinds['verifier']}"
            )
        if says_codec != kinds["codec"]:
            offenders.append(
                f"{module}: row says {stubbed_cell!r}, codec stub is {kinds['codec']}"
            )
    assert not offenders, offenders


# ----------------------------------------------------- the real-proof module itself


def _real_proof_module_source() -> str:
    assert REAL_PROOF_MODULE.exists(), (
        "T-1's real-proof adversarial suite is missing: "
        f"{REAL_PROOF_MODULE.relative_to(REPO)}"
    )
    return REAL_PROOF_MODULE.read_text(encoding="utf-8")


def test_the_real_proof_module_does_not_stub_the_verifier():
    """The one module whose purpose IS the verdict must not have a verifier seam."""
    kinds = stub_kinds(REAL_PROOF_MODULE)
    assert not kinds["verifier"], (
        "tests/test_testnet_consensus_real_proofs.py stubs the verifier; T-1 exists because that "
        "is exactly the trade a consensus test must not make"
    )
    assert not kinds["codec"], (
        "tests/test_testnet_consensus_real_proofs.py stubs the signature codec, so its proofs are "
        "not real"
    )


def test_the_real_proof_module_is_marked_slow():
    """It costs real proofs; it belongs in the scheduled slow job, not the push gate."""
    tree = ast.parse(_real_proof_module_source())
    slow = False
    for node in tree.body:
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name) and target.id == "pytestmark":
                    source = ast.get_source_segment(_real_proof_module_source(), node.value) or ""
                    slow = "pytest.mark.slow" in source
    assert slow, "the real-proof module must carry pytestmark = pytest.mark.slow"


def _test_functions(tree: ast.Module) -> dict[str, ast.FunctionDef]:
    return {
        node.name: node
        for node in tree.body
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        and node.name.startswith("test_")
    }


def test_the_documented_scenarios_are_the_tests_that_exist():
    """The scenario table must describe every real-proof test, and only tests that exist."""
    tree = ast.parse(_real_proof_module_source())
    existing = set(_test_functions(tree))
    documented = set(_SCENARIO_LINK.findall(DOC.read_text(encoding="utf-8")))
    assert documented, "docs/CONSENSUS-TESTS.md has no T-1 scenario links"
    assert not (documented - existing), (
        f"the document describes tests that do not exist: {sorted(documented - existing)}"
    )
    assert not (existing - documented), (
        "these real-proof tests are not described in the T-1 scenario table: "
        f"{sorted(existing - documented)}"
    )


def test_the_required_attacks_are_all_present():
    """Losing an attack must break the gate, not just shrink the table."""
    names = [_SCENARIO_LINK.findall(DOC.read_text(encoding="utf-8"))]
    documented = " ".join(names[0])
    missing = [
        f"{label} ({fragment})" for label, fragment in REQUIRED_ATTACKS.items()
        if fragment not in documented
    ]
    assert not missing, f"T-1's required adversarial coverage is missing: {missing}"


def test_every_negative_test_has_a_positive_control():
    """The T-1 contract: a refusal is only evidence next to an acceptance through the same path.

    The block negatives must go through `refuse_then_accept`, which pushes the honest block to the
    same node after the refusal. The relay negative asserts the honest transaction is admitted; the
    sync negative asserts the honest chain is adopted. Any new negative that does neither fails.
    """
    source = _real_proof_module_source()
    tree = ast.parse(source)
    offenders = []
    for name, node in _test_functions(tree).items():
        if "refused" not in name and "not_adopted" not in name:
            continue
        body = ast.get_source_segment(source, node) or ""
        if "refuse_then_accept(" in body:
            continue
        # The relay control: the honest transaction is admitted through the same connection path.
        if 'admitted.get("type") == "ok"' in body:
            continue
        # The sync control: the honest chain is adopted through the same sync path.
        if 'result["adopted"] is True' in body:
            continue
        offenders.append(name)
    assert not offenders, (
        "these negative tests carry no positive control (an honest acceptance through the same "
        f"path): {offenders}"
    )
