"""Tests for the experimental V2 statement layout (`radix_core/.../v2_statement.py`).

Layout arithmetic only. No proof is exercised, and the module is not imported by any product path.
"""

from __future__ import annotations

import ast
import dataclasses
import pathlib

import pytest

from radix_core.candidate_b.lattice import v2_statement as V2
from radix_core.candidate_b.lattice.params import SMILE

REPO = pathlib.Path(__file__).resolve().parent.parent


def _importers_of(module_name: str) -> list[str]:
    """Product-path files that actually import `module_name` (AST, not a substring)."""
    importers = []
    for path in REPO.rglob("*.py"):
        relative = path.relative_to(REPO).as_posix()
        if relative.startswith(("tests/", "experiments/")):
            continue
        if path.name == f"{module_name}.py":
            continue
        try:
            tree = ast.parse(path.read_text(encoding="utf-8", errors="replace"))
        except SyntaxError:
            continue
        found = False
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                found = found or any(alias.name.split(".")[-1] == module_name for alias in node.names)
            elif isinstance(node, ast.ImportFrom):
                if node.module and node.module.split(".")[-1] == module_name:
                    found = True
                if any(alias.name == module_name for alias in node.names):
                    found = True
        if found:
            importers.append(relative)
    return importers


def test_one_relation_is_24_by_34():
    relation = V2.relation_layout()
    assert [block.name for block in relation.blocks] == ["A", "A'", "B_c", "b_c"]
    assert [block.rows for block in relation.blocks] == [4, 1, 18, 1]
    assert relation.rows == 24
    assert relation.columns == 34
    assert relation.witness == 34
    assert relation.z_width_base == 49


def test_default_transaction_matches_coin_binding_3_7():
    transaction = V2.transaction_layout()
    assert transaction.rows == 48
    assert transaction.columns == 68
    assert transaction.witness == 68
    assert transaction.pads == 84
    assert transaction.z_width == 157
    assert transaction.z_prime_width == 68
    assert transaction.amount_slots == 4
    assert transaction.range_rows == 60
    assert transaction.range_relations == 2
    assert transaction.components == 204
    assert transaction.carries == 0
    assert transaction.proof_bytes == 163_328
    carried = V2.transaction_layout(with_carries=True)
    assert carried.components == 208
    assert carried.carries == 4
    assert carried.proof_bytes == 165_376
    assert carried.wire_bytes == 413_440
    assert transaction.wire_bytes == 408_320


def test_1_in_1_out_widths_from_the_same_formulas():
    transaction = V2.transaction_layout(inputs=1, outputs=1)
    assert transaction.rows == 24
    assert transaction.witness == 34
    assert transaction.z_width == 91
    assert transaction.z_prime_width == 34
    assert transaction.range_rows == 30
    # G3: anchor components scale with inputs (38 per input), so 1-in/1-out is 112, not 150.
    assert transaction.components == 10 + 24 + 5 + 4 + 38 * 1 + 30 + 1 == 112
    assert transaction.proof_bytes == 90_624


def test_size_estimate_matches_the_documented_figures():
    estimate = V2.size_estimate()
    assert estimate["proof_bytes"] == 163_328
    assert estimate["documented_2in2out_proof_bytes"] == 163_328
    assert estimate["wire_bytes_2_5x"] == 408_320
    assert abs(estimate["wire_bytes_2_5x"] - estimate["documented_2in2out_wire_bytes_approx"]) < 500
    assert estimate["ring_statement_bytes_per_input"] == 12_582_912
    assert estimate["proof_bytes_with_carries"] == 165_376
    assert estimate["components_with_carries"] == 208
    assert estimate["matches_coin_binding_3_7"] is True


def test_check_layout_catches_tampering_even_when_rows_still_sum():
    relation = V2.relation_layout()
    # [5, 1, 18, 0] still sums to 24, but it is not the adopted block list.
    moved = list(relation.blocks)
    moved[0] = dataclasses.replace(moved[0], rows=5)
    moved[3] = dataclasses.replace(moved[3], rows=0)
    tampered = dataclasses.replace(relation, blocks=tuple(moved))
    with pytest.raises(V2.LayoutError):
        V2.check_relation_layout(tampered)

    transaction = V2.transaction_layout()
    with pytest.raises(V2.LayoutError):
        V2.check_transaction_layout(dataclasses.replace(transaction, z_width=999))
    with pytest.raises(V2.LayoutError):
        V2.check_transaction_layout(dataclasses.replace(transaction, components=203))
    with pytest.raises(V2.LayoutError):
        V2.check_transaction_layout(dataclasses.replace(transaction, range_rows=59))


def test_the_adopted_relation_requires_exactly_one_tag_row():
    with pytest.raises(V2.LayoutError):
        V2.relation_layout(tag_rows=0)
    with pytest.raises(V2.LayoutError):
        V2.relation_layout(tag_rows=2)


def test_layout_rejects_wrong_parameter_geometry():
    with pytest.raises(V2.LayoutError):
        V2.relation_layout(dataclasses.replace(SMILE, matrix_rows=5))


def test_transaction_rejects_bad_inputs_and_outputs():
    with pytest.raises(V2.LayoutError):
        V2.transaction_layout(inputs=0)
    with pytest.raises(V2.LayoutError):
        V2.transaction_layout(outputs=0)


def test_amount_layout_reports_the_open_carry_discrepancy():
    layout = V2.amount_layout()
    assert layout["amount_slots"] == 4
    assert layout["range_rows"] == 60
    assert "open" in layout["carries"].lower()


def test_describe_is_json_shaped_and_stable():
    description = V2.transaction_layout().describe()
    assert description["rows"] == 48
    assert description["z_width"] == 157
    assert description["relation"]["rows"] == 24
    assert description["notes"]


def test_the_module_is_not_imported_by_any_product_path():
    importers = _importers_of("v2_statement")
    assert importers == [], f"experimental module imported by product paths: {importers}"
