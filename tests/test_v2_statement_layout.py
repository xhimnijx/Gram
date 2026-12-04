"""Tests for the experimental V2 statement layout (`radix_core/.../v2_statement.py`).

Layout arithmetic only. No proof is exercised, and the module is not imported by any product path.
"""

from __future__ import annotations

import dataclasses
import pathlib

import pytest

from radix_core.candidate_b.lattice import setmembership as S
from radix_core.candidate_b.lattice import v2_statement as V2
from radix_core.candidate_b.lattice.params import SMILE

REPO = pathlib.Path(__file__).resolve().parent.parent


def test_the_adopted_relation_has_four_blocks_and_24_rows():
    layout = V2.statement_layout()
    assert [block.name for block in layout.blocks] == ["A", "A'", "B_c", "b_c"]
    assert [block.rows for block in layout.blocks] == [4, 1, 18, 1]
    assert layout.relation_rows == 24
    assert layout.matrix_height == 24


def test_witness_layout_is_13_plus_21():
    layout = V2.statement_layout()
    assert layout.witness_per_input == SMILE.matrix_cols + 21 == 34
    assert layout.describe()["witness_total"] == 34 * 2


def test_amount_layout_is_one_slot0_amount_with_30_planes_each():
    layout = V2.statement_layout()
    assert layout.amount_slots == 4
    assert layout.range_planes == 30
    assert V2.amount_layout()["planes_per_amount"] == 30
    assert V2.amount_layout()["slot"] == 0


def test_response_widths_come_from_the_real_helper():
    layout = V2.statement_layout()
    assert layout.z_width == S.masking_width(2, SMILE, 24)
    assert layout.z_width == 49
    # The inherited commitment-response width, not the coin-opening width; the coin-binding
    # draft's W'=157 is a witness/opening width and is an open reconciliation item.
    assert layout.z_prime_width_inherited == SMILE.matrix_cols == 13


def test_layout_scales_with_the_input_output_counts():
    big = V2.statement_layout(inputs=3, outputs=2)
    assert big.amount_slots == 5
    assert big.witness_total == 34 * 3


def test_check_layout_catches_tampered_numbers():
    layout = V2.statement_layout()
    tampered = dataclasses.replace(layout, relation_rows=25)
    with pytest.raises(V2.LayoutError):
        V2.check_layout(tampered)
    tampered = dataclasses.replace(layout, amount_slots=5)
    with pytest.raises(V2.LayoutError):
        V2.check_layout(tampered)
    tampered = dataclasses.replace(layout, range_planes=29)
    with pytest.raises(V2.LayoutError):
        V2.check_layout(tampered)


def test_statement_layout_rejects_bad_counts():
    with pytest.raises(V2.LayoutError):
        V2.statement_layout(tag_rows=-1)
    with pytest.raises(V2.LayoutError):
        V2.statement_layout(inputs=0)
    with pytest.raises(V2.LayoutError):
        V2.statement_layout(outputs=0)


def _importers_of(module_name: str) -> list[str]:
    """Product-path files that actually import `module_name` (AST, not a substring)."""
    import ast

    importers = []
    for path in pathlib.Path(__file__).resolve().parent.parent.rglob("*.py"):
        relative = path.relative_to(pathlib.Path(__file__).resolve().parent.parent).as_posix()
        if relative.startswith(("tests/", "experiments/")):
            continue
        if path.name in {"v2_conservation.py", "v2_statement.py"} and relative.startswith("radix_"):
            # The experimental modules themselves are not "product paths".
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

def test_the_module_is_not_imported_by_any_product_path():
    importers = _importers_of("v2_statement")
    assert importers == [], f"experimental module imported by product paths: {importers}"
