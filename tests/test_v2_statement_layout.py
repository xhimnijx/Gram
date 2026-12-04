"""Tests for the experimental V2 statement layout (`radix_core/.../v2_statement.py`).

Pins the **adopted C-1 statement** (round-2 review S1/S3/A9-1): one SMILE instance, two descents, one `c'`,
one shared `c*` — per-input relation 24×34, transaction 48×68 with `W_0 = 78`, `z = 162`, `z' = 68`.

Two range shapes are pinned (DECISIONS D18): the **mandated, consensus-required range-all-four** shape (120
range rows in 4 relations, 264 components, **196,352 B** proof / **490,880 B** wire; 268 / 198,400 B /
496,000 B with carries) and the **output-only comparison shape** (60 range rows in 2 relations, 204
components, **165,632 B** / **414,080 B**; 208 / 167,680 B / 419,200 B with carries; **not permitted in
consensus**). Layout arithmetic only. No proof is exercised, and the module is not imported by any product
path.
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


def test_default_transaction_is_the_output_only_comparison_shape():
    """`transaction_layout()` defaults to output-only: comparison-only, NOT permitted in consensus (D18)."""
    transaction = V2.transaction_layout()
    assert transaction.inputs == 2 and transaction.outputs == 2
    assert transaction.range_all_four is False
    assert transaction.range_amounts == 2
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
    # The default must say it is not a consensus shape (D18).
    assert any("NOT permitted in consensus" in note for note in transaction.notes)


def test_the_consensus_required_range_all_four_shape_is_pinned():
    """DECISIONS D18: all four amounts are range-proven -> 120 range rows, 264 components, 196,352 B."""
    mandated = V2.with_range_all_four()
    assert mandated.range_all_four is True
    assert mandated.range_amounts == 4
    assert mandated.range_rows == 120
    assert mandated.range_relations == 4
    # Range rows are commitment components: witness and response widths are unchanged.
    output_only = V2.transaction_layout()
    for field in ("inputs", "outputs", "rows", "columns", "witness", "messages", "z_width_base",
                  "pads", "z_width", "z_prime_width", "amount_slots", "h_omega_bytes",
                  "challenge_bytes"):
        assert getattr(mandated, field) == getattr(output_only, field), field
    # 264 = 10 head + 58 descent messages + 76 anchor + 120 range.
    assert mandated.components == 10 + 58 + 76 + 120 == 264
    # 264*512 + 230*256 + 4*512 + 2*128 = 196,352 B; wire = 2.5x.
    assert mandated.proof_bytes == 264 * 512 + (68 + 162) * 256 + 4 * 512 + 2 * 128 == 196_352
    assert mandated.wire_bytes == mandated.proof_bytes * 5 // 2 == 490_880
    # 60 extra rows x 512 B = +30,720 B over the output-only shape.
    assert mandated.proof_bytes - output_only.proof_bytes == 60 * 512 == 30_720
    assert V2.PROOF_BYTES_2IN2OUT_RANGE_ALL_FOUR == mandated.proof_bytes
    assert V2.WIRE_BYTES_2IN2OUT_RANGE_ALL_FOUR == mandated.wire_bytes
    assert V2.RANGE_ALL_FOUR_EXTRA_PROOF_BYTES_2IN2OUT == 30_720
    assert V2.RANGE_ALL_FOUR_IS_MANDATED is True
    assert any("D18-mandated" in note for note in mandated.notes)
    assert any("consensus-required" in note for note in mandated.notes)


def test_with_range_all_four_is_the_consensus_entry_point():
    """"with_range_all_four" must be exactly `transaction_layout(range_all_four=True)`."""
    assert V2.with_range_all_four() == V2.transaction_layout(range_all_four=True)
    assert V2.with_range_all_four(with_carries=True) == V2.transaction_layout(
        range_all_four=True, with_carries=True
    )
    # Explicit is the same object value for non-square shapes too.
    assert V2.with_range_all_four(inputs=1, outputs=1) == V2.transaction_layout(
        inputs=1, outputs=1, range_all_four=True
    )


def test_range_all_four_formula_is_generic_across_shapes():
    """The mandate adds 30 * inputs range rows (one 30-plane relation per extra input amount)."""
    for inputs, outputs in ((1, 1), (3, 2)):
        output_only = V2.transaction_layout(inputs=inputs, outputs=outputs)
        mandated = V2.transaction_layout(inputs=inputs, outputs=outputs, range_all_four=True)
        extra_rows = V2.RANGE_PLANES * inputs
        assert mandated.range_amounts == inputs + outputs
        assert mandated.range_relations == inputs + outputs
        assert mandated.range_rows == output_only.range_rows + extra_rows
        assert mandated.components == output_only.components + extra_rows
        assert mandated.proof_bytes == output_only.proof_bytes + extra_rows * 512
        assert mandated.wire_bytes == mandated.proof_bytes * 5 // 2
        assert mandated.z_width == output_only.z_width
        assert mandated.z_prime_width == output_only.z_prime_width
    one_in_mandated = V2.transaction_layout(inputs=1, outputs=1, range_all_four=True)
    # 1-in/1-out: components 137, proof 137*512 + 125*256 + 1,024 + 256 = 103,424 B; wire 258,560 B.
    assert one_in_mandated.components == 137
    assert one_in_mandated.proof_bytes == 103_424
    assert one_in_mandated.wire_bytes == 258_560
    three_by_two_mandated = V2.transaction_layout(inputs=3, outputs=2, range_all_four=True)
    # 3-in/2-out: components 342, proof 342*512 + 314*256 + 3,072 + 256 = 258,816 B; wire 647,040 B.
    assert three_by_two_mandated.components == 342
    assert three_by_two_mandated.proof_bytes == 258_816
    assert three_by_two_mandated.wire_bytes == 647_040


def test_proof_byte_formula_terms_are_pinned():
    """Both shapes: proof = components*512 + (z'+z)*256 + h/omega + challenges; wire = 2.5x proof."""
    output_only = V2.transaction_layout()
    expected_output_only = 204 * 512 + (68 + 162) * 256 + 4 * 512 + 2 * 128
    assert expected_output_only == 165_632
    assert output_only.proof_bytes == expected_output_only
    assert output_only.wire_bytes * 2 == output_only.proof_bytes * 5
    mandated = V2.with_range_all_four()
    expected_mandated = 264 * 512 + (68 + 162) * 256 + 4 * 512 + 2 * 128
    assert expected_mandated == 196_352
    assert mandated.proof_bytes == expected_mandated
    assert mandated.wire_bytes * 2 == mandated.proof_bytes * 5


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


def test_range_all_four_composes_with_the_carries():
    """D18 shape + review G4 carries: 268 components / 198,400 B proof / 496,000 B wire at 2-in/2-out."""
    carried = V2.with_range_all_four(with_carries=True)
    assert carried.range_all_four is True
    assert carried.carries == 4
    assert carried.components == 268
    assert carried.proof_bytes == 198_400
    assert carried.wire_bytes == 496_000
    assert carried.proof_bytes - V2.with_range_all_four().proof_bytes == 4 * 512
    assert carried.wire_bytes - V2.with_range_all_four().wire_bytes == 4 * 512 * 5 // 2
    assert V2.PROOF_BYTES_2IN2OUT_RANGE_ALL_FOUR_WITH_CARRIES == carried.proof_bytes
    assert V2.WIRE_BYTES_2IN2OUT_RANGE_ALL_FOUR_WITH_CARRIES == carried.wire_bytes
    with pytest.raises(V2.LayoutError):
        V2.transaction_layout(inputs=1, outputs=1, range_all_four=True, with_carries=True)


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


def test_size_estimate_exposes_both_shapes_with_carries():
    estimate = V2.size_estimate()
    assert estimate["range_all_four_is_mandated"] is True
    assert estimate["consensus_shape"] == "range_all_four"
    assert estimate["w_0"] == 78
    assert estimate["pads"] == 84
    assert estimate["z"] == 162
    assert estimate["z_prime"] == 68
    assert estimate["h_omega_bytes"] == 2_048
    assert estimate["ring_statement_bytes_per_input"] == 12_582_912
    assert "2.5x" in estimate["wire_convention"]
    output_only = estimate["shapes"]["output_only"]
    mandated = estimate["shapes"]["range_all_four"]
    assert output_only["range_amounts"] == 2
    assert output_only["range_rows"] == 60
    assert output_only["range_relations"] == 2
    assert output_only["components"] == 204
    assert output_only["proof_bytes"] == 165_632
    assert output_only["wire_bytes"] == 414_080
    assert output_only["consensus_required"] is False
    assert "NOT permitted in consensus" in output_only["label"]
    assert mandated["range_amounts"] == 4
    assert mandated["range_rows"] == 120
    assert mandated["range_relations"] == 4
    assert mandated["components"] == 264
    assert mandated["proof_bytes"] == 196_352
    assert mandated["wire_bytes"] == 490_880
    assert mandated["consensus_required"] is True
    assert "consensus-required" in mandated["label"]
    assert mandated["proof_bytes"] - output_only["proof_bytes"] == 30_720
    assert output_only["with_carries"] == {
        "carries": 4,
        "components": 208,
        "proof_bytes": 167_680,
        "wire_bytes": 419_200,
    }
    assert mandated["with_carries"] == {
        "carries": 4,
        "components": 268,
        "proof_bytes": 198_400,
        "wire_bytes": 496_000,
    }


def test_b0_instance_is_priced_at_the_c1_response_width():
    """Round-2 S1: B0 = 10 x 162 = 1280x20736, target 8*d*beta'(162) = 2^30.20.

    beta'(W) = 464*W*16, d = 128: 8*128*464*162*16 = 1,231,552,512 = 2^30.1977. The range shape does not
    enter B0: range rows are commitment components, not witness width.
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
    # Mandating range-all-four does not move B0 (z is unchanged).
    mandated = V2.with_range_all_four()
    assert mandated.z_width == 162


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
                  "range_amounts", "range_rows", "range_relations", "components",
                  "h_omega_bytes", "challenge_bytes", "proof_bytes", "wire_bytes"):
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
    # The range shape flag and its bookkeeping are cross-checked both ways.
    mandated = V2.with_range_all_four()
    for field in ("range_amounts", "range_rows", "range_relations", "components",
                  "proof_bytes", "wire_bytes"):
        value = getattr(mandated, field)
        with pytest.raises(V2.LayoutError):
            V2.check_transaction_layout(dataclasses.replace(mandated, **{field: value + 1}))
    with pytest.raises(V2.LayoutError):
        V2.check_transaction_layout(dataclasses.replace(transaction, range_all_four=True))
    with pytest.raises(V2.LayoutError):
        V2.check_transaction_layout(dataclasses.replace(mandated, range_all_four=False))
    with pytest.raises(V2.LayoutError):
        V2.check_transaction_layout(dataclasses.replace(transaction, range_all_four=1))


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
    with pytest.raises(V2.LayoutError):
        V2.transaction_layout(range_all_four="yes")  # type: ignore[arg-type]


def test_amount_layout_reports_the_mandated_shape_and_the_carries():
    layout = V2.amount_layout()
    assert layout["amount_slots"] == 4
    assert layout["range_all_four"] is True
    assert layout["range_rows"] == 120
    assert layout["range_relations"] == 4
    assert layout["output_only_range_rows"] == 60
    assert "not permitted in consensus" in layout["consensus_note"]
    assert "208" in layout["carries"] and "167,680" in layout["carries"]
    assert "268" in layout["carries"] and "198,400" in layout["carries"]


def test_describe_is_json_shaped_and_stable():
    description = V2.transaction_layout().describe()
    assert description["rows"] == 48
    assert description["z_width"] == 162
    assert description["messages"] == 58
    assert description["relation"]["rows"] == 24
    assert description["relation"]["z_width_base"] == 49
    assert description["bounded_component_bytes"] == 256
    assert description["range_all_four"] is False
    assert description["range_amounts"] == 2
    assert description["consensus_shape"] == "range_all_four"
    # Both shapes are exposed on every layout, not just the one this object describes.
    assert description["shapes"]["output_only"]["proof_bytes"] == 165_632
    assert description["shapes"]["range_all_four"]["proof_bytes"] == 196_352
    assert description["shapes"]["range_all_four"]["wire_bytes"] == 490_880
    assert description["shapes"]["range_all_four"]["consensus_required"] is True
    assert description["shapes"]["output_only"]["consensus_required"] is False
    assert description["notes"]
    # The note must say which statement this is.
    assert any("C-1" in note for note in description["notes"])
    mandated_description = V2.with_range_all_four().describe()
    assert mandated_description["range_all_four"] is True
    assert mandated_description["proof_bytes"] == 196_352
    assert mandated_description["range_rows"] == 120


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
