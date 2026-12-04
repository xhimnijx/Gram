"""Experimental real-parameter statement layout for Confidential V2 (owner decision D15).

**Not activated. No prover, verifier, wire or consensus path imports this module.** It is the layout half of
`docs/CONFIDENTIAL-V2-DESIGN.md` §3 and `docs/CONFIDENTIAL-V2-COIN-BINDING.md` §3.7, expressed against the real
`SMILE` parameters so the next implementation step has one place to read.

Two levels are modelled, because the first version of this module conflated them:

* **one relation**: matrix **24 rows × 34 columns** — `A` (4) + `A'` (1) + `B_c` (18) + `b_c` (1); witness 34
  (13 key + 21 coin opening); base masking width `W_0 = kappa + lambda + rows + 2m + 1 = 49`;
* **2-in/2-out transaction** (A9's composition, assumed): matrix **48 rows × 68 columns**, witness 68,
  `W_0 = 73`, four pad blocks add 84, so the response width is **157**; the commitment response (`z'`) width is
  **68**; 60 range rows for two outputs; the documented size estimate is 163,328 B proof / ~408 KB wire.

The width corrections come from the coin-binding document's §3.7 and were caught by an adversarial review of this
module's first version (`docs/CONFIDENTIAL-V2-LAYOUT-REVIEW.md`). Numbers are formula arithmetic, not measurements;
the carry placement is an open discrepancy and is marked as such rather than guessed.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .params import SMILE, SmileParameters

#: Rows of the base key matrix `A` (shipped `matrix_rows`).
KEY_ROWS = SMILE.matrix_rows
#: Tag rows of `A'`; the shipped tag is `k' = 1`.
TAG_ROWS = 1
#: Zero-message head rows of the note-coin commitment `B_c` (`kappa_c` in the design).
COIN_HEAD_ROWS = 18
#: The one amount-message row of the note coin (`b_c`).
AMOUNT_ROWS = 1
#: Rows of one V2 relation.
RELATION_ROWS = KEY_ROWS + TAG_ROWS + COIN_HEAD_ROWS + AMOUNT_ROWS

#: Key-secret width contribution (the shipped `ell = 13`).
KEY_WIDTH = SMILE.matrix_cols
#: Coin-opening width (`lambda_c`).
COIN_WIDTH = 21
#: Columns and witness components of one relation (`ell` changes from 13 to 34 under V2).
RELATION_COLUMNS = KEY_WIDTH + COIN_WIDTH
RELATION_WITNESS = RELATION_COLUMNS

#: Shipped `kappa` and `lambda` from the manifest (BDLOP commitment dimensions).
KAPPA = SMILE.challenge_dim
LAMBDA = SMILE.masking_dim
DEPTH = 2
#: Binary planes per slot-0 amount (`K = 30`).
RANGE_PLANES = 30
#: Anchor components per input (two coins x 19 components). The earlier hard-coded 76 assumed 2
#: inputs, which made 1-in/1-out return 150 components instead of 112 (review finding G3).
ANCHOR_PER_INPUT = 38
#: Carry components when the design's carry rows are adopted (review G4: the 163,328 B estimate
#: omits the four carries that the design's own component count includes).
CARRIES_2IN2OUT = 4

#: Documented 2-in/2-out size arithmetic (coin-binding §3.7; formula arithmetic, not measured).
PROOF_BYTES_2IN2OUT = 163_328
WIRE_BYTES_2IN2OUT_APPROX = 408_000  # the coin-binding document's rounded ~408 KB
WIRE_BYTES_2IN2OUT = 408_320  # 163,328 * 2.5, the exact formula arithmetic
RING_STATEMENT_BYTES_PER_INPUT = 12_582_912  # 1024 * 24 * 512


class LayoutError(ValueError):
    """The layout is internally inconsistent."""


@dataclass(frozen=True)
class Block:
    """One matrix block at the relation level."""

    name: str
    rows: int
    role: str


@dataclass(frozen=True)
class RelationLayout:
    """One 24×34 relation."""

    blocks: tuple[Block, ...]
    rows: int
    columns: int
    witness: int
    z_width_base: int

    def describe(self) -> dict:
        return {
            "blocks": [(block.name, block.rows, block.role) for block in self.blocks],
            "rows": self.rows,
            "columns": self.columns,
            "witness": self.witness,
            "z_width_base": self.z_width_base,
        }


@dataclass(frozen=True)
class TransactionLayout:
    """The assumed 2-in/2-out composition (A9) built from `inputs` relations."""

    inputs: int
    outputs: int
    relation: RelationLayout
    rows: int
    columns: int
    witness: int
    pads: int
    z_width: int
    z_prime_width: int
    amount_slots: int
    range_rows: int
    range_relations: int
    components: int
    carries: int
    proof_bytes: int
    wire_bytes: int
    notes: tuple[str, ...] = field(default_factory=tuple)

    def describe(self) -> dict:
        return {
            "inputs": self.inputs,
            "outputs": self.outputs,
            "relation": self.relation.describe(),
            "rows": self.rows,
            "columns": self.columns,
            "witness": self.witness,
            "pads": self.pads,
            "z_width": self.z_width,
            "z_prime_width": self.z_prime_width,
            "amount_slots": self.amount_slots,
            "range_rows": self.range_rows,
            "range_relations": self.range_relations,
            "components": self.components,
            "carries": self.carries,
            "proof_bytes": self.proof_bytes,
            "wire_bytes": self.wire_bytes,
            "notes": list(self.notes),
        }


def _blocks(tag_rows: int) -> tuple[Block, ...]:
    return (
        Block("A", KEY_ROWS, "ring-key rows: A·s = P_iota"),
        Block("A'", tag_rows, "tag rows: A'·s = T (same witness)"),
        Block("B_c", COIN_HEAD_ROWS, "coin-head rows: B_c·rho_w = t_{0,iota} - T_0"),
        Block("b_c", AMOUNT_ROWS, "amount row: <b_c,rho_w> = u_iota - t'"),
    )


def relation_layout(parameters: SmileParameters = SMILE, *, tag_rows: int = TAG_ROWS) -> RelationLayout:
    """The 24-row, 34-column one-relation layout."""
    if type(tag_rows) is not int or tag_rows != TAG_ROWS:
        raise LayoutError("the adopted relation uses exactly one tag row (k' = 1)")
    if parameters.matrix_rows != KEY_ROWS:
        raise LayoutError("the V2 layout is defined for the shipped key-row count")
    blocks = _blocks(tag_rows)
    rows = sum(block.rows for block in blocks)
    if rows != RELATION_ROWS:
        raise LayoutError("block rows do not sum to the adopted relation height")
    columns = parameters.matrix_cols + COIN_WIDTH
    if columns != RELATION_COLUMNS:
        raise LayoutError("relation columns must be the new ell = 34")
    z_base = KAPPA + LAMBDA + rows + 2 * DEPTH + 1
    layout = RelationLayout(blocks=blocks, rows=rows, columns=columns,
                            witness=columns, z_width_base=z_base)
    check_relation_layout(layout)
    return layout


def check_relation_layout(layout: RelationLayout) -> None:
    """Raise when a relation layout is internally inconsistent (including tampered blocks)."""
    if [block.rows for block in layout.blocks] != [KEY_ROWS, TAG_ROWS, COIN_HEAD_ROWS, AMOUNT_ROWS]:
        raise LayoutError("block list must be A 4, A' 1, B_c 18, b_c 1")
    if sum(block.rows for block in layout.blocks) != layout.rows:
        raise LayoutError("block rows do not sum to rows")
    if layout.rows != RELATION_ROWS:
        raise LayoutError("one relation must be 24 rows")
    if layout.columns != RELATION_COLUMNS or layout.witness != RELATION_COLUMNS:
        raise LayoutError("one relation must be 34 columns / witness components")
    if layout.z_width_base != KAPPA + LAMBDA + layout.rows + 2 * DEPTH + 1:
        raise LayoutError("z base width formula does not hold")


def transaction_layout(
    parameters: SmileParameters = SMILE,
    *,
    inputs: int = 2,
    outputs: int = 2,
    tag_rows: int = TAG_ROWS,
    with_carries: bool = False,
) -> TransactionLayout:
    """The 2-in/2-out (or 1-in/1-out) composition layout, from the coin-binding §3.7 formulas.

    `with_carries=True` adds the four carry components the design's own count includes; the
    163,328 B figure omits them (review G4)."""
    if type(inputs) is not int or inputs < 1:
        raise LayoutError("inputs must be a positive integer")
    if type(outputs) is not int or outputs < 1:
        raise LayoutError("outputs must be a positive integer")
    relation = relation_layout(parameters, tag_rows=tag_rows)
    rows = relation.rows * inputs
    columns = relation.columns * inputs
    witness = relation.witness * inputs
    z_base = KAPPA + LAMBDA + rows + 2 * DEPTH + 1
    pads = 2 * inputs * COIN_WIDTH
    z_width = z_base + pads
    z_prime_width = relation.witness * inputs
    amount_slots = inputs + outputs
    range_rows = RANGE_PLANES * outputs
    range_relations = outputs
    components = 10 + rows + 5 + 4 + ANCHOR_PER_INPUT * inputs + range_rows + 1
    if with_carries:
        components += CARRIES_2IN2OUT
    proof_bytes = (
        components * 512
        + (witness + z_width) * 256
        + 2 * 512
        + 2 * 128
    )
    wire_bytes = int(round(proof_bytes * 2.5))
    layout = TransactionLayout(
        inputs=inputs,
        outputs=outputs,
        relation=relation,
        rows=rows,
        columns=columns,
        witness=witness,
        pads=pads,
        z_width=z_width,
        z_prime_width=z_prime_width,
        amount_slots=amount_slots,
        range_rows=range_rows,
        range_relations=range_relations,
        components=components,
        carries=CARRIES_2IN2OUT if with_carries else 0,
        proof_bytes=proof_bytes,
        wire_bytes=wire_bytes,
        notes=(
            "A9 two-relation composition is assumed, not specified",
            "carry rows are omitted from the 204-component estimate unless with_carries=True (+4 components, 208 / 165,376 B for 2-in/2-out; review G4)",
            "sizes are formula arithmetic from coin-binding §3.7, not measurements",
            "z width = W_0 + 2*inputs*lambda_c pads; z' width = 34 per relation",
        ),
    )
    check_transaction_layout(layout)
    return layout


def check_transaction_layout(layout: TransactionLayout) -> None:
    """Raise when a transaction layout is internally inconsistent."""
    check_relation_layout(layout.relation)
    if layout.rows != RELATION_ROWS * layout.inputs:
        raise LayoutError("transaction rows must be 24 * inputs")
    if layout.columns != RELATION_COLUMNS * layout.inputs:
        raise LayoutError("transaction columns must be 34 * inputs")
    if layout.witness != RELATION_WITNESS * layout.inputs:
        raise LayoutError("transaction witness must be 34 * inputs")
    expected_z = KAPPA + LAMBDA + layout.rows + 2 * DEPTH + 1 + 2 * layout.inputs * COIN_WIDTH
    if layout.z_width != expected_z:
        raise LayoutError("z width formula does not hold")
    if layout.z_prime_width != RELATION_WITNESS * layout.inputs:
        raise LayoutError("z' width must be 34 * inputs")
    if layout.amount_slots != layout.inputs + layout.outputs:
        raise LayoutError("amount slots must be inputs + outputs")
    if layout.range_rows != RANGE_PLANES * layout.outputs:
        raise LayoutError("range rows must be 30 * outputs")
    expected_components = (
        10 + layout.rows + 5 + 4 + ANCHOR_PER_INPUT * layout.inputs + layout.range_rows + 1
    )
    if layout.components != expected_components + layout.carries:
        raise LayoutError("component count formula does not hold")
    if layout.carries not in (0, CARRIES_2IN2OUT):
        raise LayoutError("carries must be 0 or 4")
    expected_bytes = (
        layout.components * 512 + (layout.witness + layout.z_width) * 256 + 2 * 512 + 2 * 128
    )
    if layout.proof_bytes != expected_bytes:
        raise LayoutError("proof-byte formula does not hold")


def amount_layout(inputs: int = 2, outputs: int = 2) -> dict:
    """The amount-message layout: one slot-0 amount per input/output, 30 planes per amount."""
    if type(inputs) is not int or type(outputs) is not int or inputs < 1 or outputs < 1:
        raise LayoutError("inputs and outputs must be positive integers")
    return {
        "amount_slots": inputs + outputs,
        "slot": 0,
        "range_planes": RANGE_PLANES,
        "range_rows": RANGE_PLANES * outputs,
        "range_relations": outputs,
        "carries": "not placed in the coin-binding estimate; open (layout review F5)",
        "note": "amounts are committed messages; range = b^2=b per plane and e-weighted sums",
    }


def size_estimate(inputs: int = 2, outputs: int = 2) -> dict:
    """The documented size arithmetic for the transaction layout, with provenance."""
    layout = transaction_layout(inputs=inputs, outputs=outputs)
    carried = transaction_layout(inputs=inputs, outputs=outputs, with_carries=True)
    carried = transaction_layout(inputs=inputs, outputs=outputs, with_carries=True)
    return {
        "proof_bytes": layout.proof_bytes,
        "wire_bytes_2_5x": layout.wire_bytes,
        "documented_2in2out_proof_bytes": PROOF_BYTES_2IN2OUT,
        "documented_2in2out_wire_bytes_approx": WIRE_BYTES_2IN2OUT_APPROX,
        "ring_statement_bytes_per_input": RING_STATEMENT_BYTES_PER_INPUT,
        "matches_coin_binding_3_7": layout.proof_bytes == PROOF_BYTES_2IN2OUT and inputs == 2,
        "proof_bytes_with_carries": carried.proof_bytes,
        "components_with_carries": carried.components,
        "proof_bytes_with_carries": carried.proof_bytes,
        "components_with_carries": carried.components,
        "note": "formula arithmetic; no measurement",
    }
