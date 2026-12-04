"""Tests for the experimental V2 statement layout (`radix_core/.../v2_statement.py`).

Pins the **adopted C-1 statement** (round-2 review S1/S3/A9-1): one SMILE instance, two descents, one `c'`,
one shared `c*` — per-input relation 24×34, transaction 48×68 with `W_0 = 78`, `z = 162`, `z' = 68`,
204 components, 165,632 B proof / 414,080 B wire. Layout arithmetic only. No proof is exercised, and the
module is not imported by any product path.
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
    # C-1 per-descent messages k + 2m + 1 = 24 + 5 = 29; kappa + lambda + 29 = 49 for one relation.
    assert V2.MESSAGES_PER_DESCENT == 29
    assert relation.z_width_base == V2.KAPPA + V2.LAMBDA + V2.MESSAGES_PER_DESCENT == 49


def test_default_transaction_is_the_c1_statement():
    """The single current statement: C-1, 2-in/2-out (round-2 review S1/S3/A9-1)."""
    transaction = V2.transaction_layout()
    assert transaction.inputs == 2 and transaction.outputs == 2
    assert transaction.rows == 48
    assert transaction.columns == 68
    assert transaction.witness == 68
    # Two descents: messages = 2 * 29 = 58, so W_0 = kappa + lambda + messages = 78.
    assert transaction.messages == 2 * V2.MESSAGES_PER_DESCENT == 58
    assert transaction.z_width_base == 78
    # Pads are (n_in + n_out) * lambda_c = 4 * 21 = 84, so z = 78 + 84 = 162.
    assert transaction.pads == 84
    assert transaction.z_width == 162
    assert transaction.z_prime_width == 68
    assert transaction.amount_slots == 4
    assert transaction.range_rows == 60
    assert transaction.range_relations == 2
    # 204 = 10 head + 2 * 29 descent messages + 76 anchor (4 coins x 19) + 60 range.
    assert transaction.components == 10 + 58 + 76 + 60 == 204
    assert transaction.carries == 0
    # h + omega: one full R_q element each per descent -> 4 * 512 = 2,048 B.
    assert transaction.h_omega_bytes == 2_048
    assert transaction.challenge_bytes == 256
    assert transaction.proof_bytes == 165_632
    assert transaction.wire_bytes == 414_080
    assert V2.PROOF_BYTES_2IN2OUT == transaction.proof_bytes
    assert V2.WIRE_BYTES_2IN2OUT == transaction.wire_bytes


def test_proof_byte_formula_terms_are_pinned():
    """165,632 = 204*512 + (68+162)*256 + 4*512 + 2*128; wire = 2.5x proof exactly."""
    transaction = V2.transaction_layout()
    expected = 204 * 512 + (68 + 162) * 256 + 4 * 512 + 2 * 128
    assert expected == 165_632
    assert transaction.proof_bytes == expected
    assert transaction.wire_bytes * 2 == transaction.proof_bytes * 5


def test_h_omega_is_one_element_each_per_descent():
    """A9's printed `h/omega = 4*n_in*512` is an overcount; its tables use 2*n_in*512.

    At 2-in/2-out the printed line gives 4*2*512 = 4,096 B -> 167,680 B proof, which collides with the
    with-carries figure. One `h` and one `omega` per descent (4 elements = 2,048 B) gives the pinned
    165,632 B, so that is what is implemented (round-2 review S3; A9 §3).
    """
    transaction = V2.transaction_layout()
    assert transaction.h_omega_bytes == 2 * transaction.inputs * SMILE.full_element_bytes == 2_048
    overcount = 4 * transaction.inputs * SMILE.full_element_bytes
    assert overcount == 4_096
    assert transaction.proof_bytes + overcount - transaction.h_omega_bytes == 167_680
    one_in = V2.transaction_layout(inputs=1, outputs=1)
    assert one_in.h_omega_bytes == 2 * 512 == 1_024


def test_the_carries_variant_adds_exactly_four_components():
    carried = V2.transaction_layout(with_carries=True)
    assert carried.carries == V2.CARRIES_2IN2OUT == 4
    assert carried.components == 208
    assert carried.proof_bytes == 167_680
    assert carried.wire_bytes == 419_200
    assert V2.PROOF_BYTES_2IN2OUT_WITH_CARRIES == carried.proof_bytes
    assert V2.WIRE_BYTES_2IN2OUT_WITH_CARRIES == carried.wire_bytes
    assert carried.proof_bytes - V2.transaction_layout().proof_bytes == 4 * 512
    with pytest.raises(V2.LayoutError):
        V2.transaction_layout(inputs=1, outputs=1, with_carries=True)


def test_1_in_1_out_is_derived_from_the_same_c1_formulas():
    """C-1 formula inputs: n_in = 1, n_out = 1, lambda_c = 21, 30 range planes.

    messages 29, W_0 = 10+10+29 = 49, pads (1+1)*21 = 42, z 91, z' 34,
    components 10+29+2*19+30 = 107,
    proof 107*512 + (34+91)*256 + 2*512 + 2*128 = 88,064 B, wire 220,160 B.
    The retired D0 formula charged a fixed two-descent auxiliary count and said 112/90,624
    (round-2 review S3); the per-descent C-1 formula is authoritative.
    """
    transaction = V2.transaction_layout(inputs=1, outputs=1)
    assert transaction.rows == 24
    assert transaction.columns == 34
    assert transaction.witness == 34
    assert transaction.messages == 29
    assert transaction.z_width_base == 49
    assert transaction.pads == 42
    assert transaction.z_width == 91
    assert transaction.z_prime_width == 34
    assert transaction.components == 10 + 29 + 2 * 19 + 30 == 107
    assert transaction.h_omega_bytes == 1_024
    assert transaction.proof_bytes == 107 * 512 + (34 + 91) * 256 + 1_024 + 256 == 88_064
    assert transaction.wire_bytes == 220_160


def test_3_in_2_out_is_derived_from_the_same_c1_formulas():
    """C-1 formula inputs: n_in = 3, n_out = 2 (the arithmetic maximum).

    messages 3*29 = 87, W_0 = 10+10+87 = 107, pads 5*21 = 105, z 212, z' 102,
    components 10+87+5*19+60 = 252, h/omega 6*512 = 3,072 B,
    proof 252*512 + (102+212)*256 + 3,072 + 256 = 212,736 B, wire 531,840 B.
    The retired D0 formula said 266/220,672 — fixed two-descent auxiliaries and 38 anchor
    components per input instead of 19 per coin (round-2 review S3).
    """
    transaction = V2.transaction_layout(inputs=3, outputs=2)
    assert transaction.rows == 72
    assert transaction.columns == 102
    assert transaction.witness == 102
    assert transaction.messages == 87
    assert transaction.z_width_base == 107
    assert transaction.pads == 105
    assert transaction.z_width == 212
    assert transaction.z_prime_width == 102
    assert transaction.components == 10 + 87 + 5 * 19 + 60 == 252
    assert transaction.h_omega_bytes == 3_072
    assert transaction.proof_bytes == 252 * 512 + (102 + 212) * 256 + 3_072 + 256 == 212_736
    assert transaction.wire_bytes == 531_840


def test_size_estimate_matches_the_c1_statement():
    estimate = V2.size_estimate()
    assert estimate["proof_bytes"] == 165_632
    assert estimate["components"] == 204
    assert estimate["w_0"] == 78
    assert estimate["pads"] == 84
    assert estimate["z"] == 162
    assert estimate["z_prime"] == 68
    assert estimate["h_omega_bytes"] == 2_048
    assert estimate["wire_bytes_2_5x"] == 414_080
    assert estimate["ring_statement_bytes_per_input"] == 12_582_912
    assert estimate["proof_bytes_with_carries"] == 167_680
    assert estimate["components_with_carries"] == 208
    assert estimate["wire_bytes_with_carries_2_5x"] == 419_200
    assert "2.5x" in estimate["wire_convention"]


def test_b0_instance_is_priced_at_the_c1_response_width():
    """Round-2 S1: B0 = 10 x 162 = 1280x20736, target 8*d*beta'(162) = 2^30.20.

    beta'(W) = 464*W*16, d = 128: 8*128*464*162*16 = 1,231,552,512 = 2^30.1977.
    """
    instance = V2.b0_layout()
    assert instance.rows == V2.KAPPA * SMILE.ring_degree == 1_280
    assert instance.columns == 162 * 128 == 20_736
    assert instance.response_width == 162
    assert instance.length_bound == 8 * 128 * 464 * 162 * 16 == 1_231_552_512
    assert round(instance.log2_length_bound, 2) == 30.20
    one_in = V2.b0_layout(inputs=1, outputs=1)
    assert (one_in.rows, one_in.columns) == (1_280, 11_648)
    assert round(one_in.log2_length_bound, 2) == 29.37


def test_check_layout_catches_tampering_even_when_rows_still_sum():
    relation = V2.relation_layout()
    # [5, 1, 18, 0] still sums to 24, but it is not the adopted block list.
    moved = list(relation.blocks)
    moved[0] = dataclasses.replace(moved[0], rows=5)
    moved[3] = dataclasses.replace(moved[3], rows=0)
    tampered = dataclasses.replace(relation, blocks=tuple(moved))
    with pytest.raises(V2.LayoutError):
        V2.check_relation_layout(tampered)
    with pytest.raises(V2.LayoutError):
        V2.check_relation_layout(dataclasses.replace(relation, z_width_base=78))

    transaction = V2.transaction_layout()
    for field in ("messages", "z_width_base", "pads", "z_width", "z_prime_width",
                  "range_rows", "components", "h_omega_bytes", "challenge_bytes",
                  "proof_bytes", "wire_bytes"):
        value = getattr(transaction, field)
        with pytest.raises(V2.LayoutError):
            V2.check_transaction_layout(dataclasses.replace(transaction, **{field: value + 1}))
    # D0's pads rule (2 * inputs * lambda_c) is the retired one; at 2-in/2-out it is only accepted
    # because 2*n_in == n_in+n_out there. The formula check must reject a z that assumes it at 3-in.
    three = V2.transaction_layout(inputs=3, outputs=2)
    with pytest.raises(V2.LayoutError):
        V2.check_transaction_layout(
            dataclasses.replace(three, pads=2 * three.inputs * V2.COIN_WIDTH)
        )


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


def test_amount_layout_reports_the_carry_treatment():
    layout = V2.amount_layout()
    assert layout["amount_slots"] == 4
    assert layout["range_rows"] == 60
    assert "208" in layout["carries"] and "167,680" in layout["carries"]


def test_describe_is_json_shaped_and_stable():
    description = V2.transaction_layout().describe()
    assert description["rows"] == 48
    assert description["z_width"] == 162
    assert description["messages"] == 58
    assert description["relation"]["rows"] == 24
    assert description["relation"]["z_width_base"] == 49
    assert description["bounded_component_bytes"] == 256
    assert description["notes"]
    # The note must say which statement this is.
    assert any("C-1" in note for note in description["notes"])


def test_the_retired_d0_statement_is_only_a_deprecated_note():
    """No D0 path may remain current: one deprecated note in the module docstring is enough."""
    transaction = V2.transaction_layout()
    assert transaction.proof_bytes not in (163_328, 165_760)
    assert transaction.z_width != 157
    source = pathlib.Path(V2.__file__).read_text(encoding="utf-8")
    assert "163_328" not in source  # no D0 constant/path
    assert "165_760" not in source  # no D2 fallback constant
    assert source.count("163,328") == 1  # the single deprecated note
    assert "D0" in source and "retired" in source


def test_the_module_is_not_imported_by_any_product_path():
    importers = _importers_of("v2_statement")
    assert importers == [], f"experimental module imported by product paths: {importers}"
