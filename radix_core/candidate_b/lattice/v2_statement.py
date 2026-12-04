"""Experimental real-parameter statement layout for Confidential V2 (owner decision D15).

**Not activated. No prover, verifier, wire or consensus path imports this module.** It is the layout half of
`docs/CONFIDENTIAL-V2-DESIGN.md` §3 and `docs/CONFIDENTIAL-V2-COIN-BINDING.md`, expressed against the real
`SMILE` parameters so that the next implementation step (the Python prover/verifier) has one place to read:

per input: `A` (4 rows) + `A'` (1 tag row) + `B_c` (18 zero-message coin-head rows) + `b_c` (1 amount row)
= **24 rows**; witness `s` (13 wide) + coin opening `rho_w` (21 wide) = **34 components**.

The toy reference implementing those equations is `experiments/confidential_v2/statement.py`. This module does
not prove anything and deliberately does not touch `setmembership.py`; it can only be wrong about counts, which
its tests catch. The ambiguities it marks (the derived response widths, and the "W' = 157" figure in the
coin-binding draft) are open reconciliation items, not facts.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .params import SMILE, SmileParameters
from .setmembership import masking_width

#: Rows of the base key matrix `A` in the shipped configuration.
KEY_ROWS = SMILE.matrix_rows
#: Tag rows of `A'`. The shipped tag is `k' = 1`; the parameter manifest carries no constant for it.
TAG_ROWS = 1
#: Zero-message head rows of the note-coin commitment `B_c` (`kappa_c` in the design).
COIN_HEAD_ROWS = 18
#: The one amount-message row of the note coin (`b_c`).
AMOUNT_ROWS = 1
#: Rows of the per-input V2 relation.
RELATION_ROWS = KEY_ROWS + TAG_ROWS + COIN_HEAD_ROWS + AMOUNT_ROWS

#: Key-secret width (`ell`, the number of ring-key polynomials).
KEY_WIDTH = SMILE.matrix_cols
#: Coin-opening width (`lambda_c`).
COIN_WIDTH = 21
#: Witness components per input (`s` + coin opening).
WITNESS_PER_INPUT = KEY_WIDTH + COIN_WIDTH

#: Amounts in a 2-in/2-out spend; the V2 caps are in `radix_testnet.v2_conservation`.
AMOUNT_SLOTS = 4
#: Binary planes per slot-0 amount (`K = 30` in `slot_amounts.py`/the design).
RANGE_PLANES = 30


class LayoutError(ValueError):
    """The layout is internally inconsistent."""


@dataclass(frozen=True)
class Block:
    """One matrix block of the V2 relation."""

    name: str
    rows: int
    role: str


@dataclass(frozen=True)
class V2Layout:
    """The frozen layout numbers for the adopted 24-row relation."""

    blocks: tuple[Block, ...]
    relation_rows: int
    matrix_height: int
    witness_per_input: int
    inputs: int
    outputs: int
    amount_slots: int
    range_planes: int
    z_width: int
    z_prime_width_inherited: int
    notes: tuple[str, ...] = field(default_factory=tuple)

    @property
    def witness_total(self) -> int:
        """Witness components across the spend's inputs."""
        return self.witness_per_input * self.inputs

    def describe(self) -> dict:
        """A JSON-serialisable summary for docs/tests."""
        return {
            "blocks": [(block.name, block.rows, block.role) for block in self.blocks],
            "relation_rows": self.relation_rows,
            "matrix_height": self.matrix_height,
            "witness_per_input": self.witness_per_input,
            "witness_total": self.witness_total,
            "inputs": self.inputs,
            "outputs": self.outputs,
            "amount_slots": self.amount_slots,
            "range_planes": self.range_planes,
            "z_width": self.z_width,
            "z_prime_width_inherited": self.z_prime_width_inherited,
            "notes": list(self.notes),
        }


def _blocks(tag_rows: int) -> tuple[Block, ...]:
    return (
        Block("A", KEY_ROWS, "ring-key rows: A·s = P_iota"),
        Block("A'", tag_rows, "tag rows: A'·s = T (same witness)"),
        Block("B_c", COIN_HEAD_ROWS, "coin-head rows: B_c·rho_w = t_{0,iota} - T_0"),
        Block("b_c", AMOUNT_ROWS, "amount row: <b_c,rho_w> = u_iota - t'"),
    )


def statement_layout(
    parameters: SmileParameters = SMILE,
    *,
    tag_rows: int = TAG_ROWS,
    inputs: int = 2,
    outputs: int = 2,
) -> V2Layout:
    """Build and validate the adopted V2 layout.

    `z_width` is derived from the real masking-width helper, not guessed: the response `z` grows
    with the matrix height, and `masking_width(2, parameters, row_count=relation_rows)` is the
    shipped rule. `z_prime_width_inherited` is the *inherited* commitment-response width
    (`parameters.matrix_cols`); the coin-binding draft's "W' = 157" is the coin-opening/witness
    width, not this response width -- flagging that reconciliation is deliberate.
    """
    if type(tag_rows) is not int or tag_rows < 0:
        raise LayoutError("tag_rows must be a non-negative integer")
    if type(inputs) is not int or inputs < 1:
        raise LayoutError("inputs must be a positive integer")
    if type(outputs) is not int or outputs < 1:
        raise LayoutError("outputs must be a positive integer")
    blocks = _blocks(tag_rows)
    relation_rows = sum(block.rows for block in blocks)
    layout = V2Layout(
        blocks=blocks,
        relation_rows=relation_rows,
        matrix_height=relation_rows,
        witness_per_input=parameters.matrix_cols + COIN_WIDTH,
        inputs=inputs,
        outputs=outputs,
        amount_slots=inputs + outputs,
        range_planes=RANGE_PLANES,
        z_width=masking_width(2, parameters, relation_rows),
        z_prime_width_inherited=parameters.matrix_cols,
        notes=(
            "z_width derived by masking_width(2, parameters, relation_rows)",
            "z_prime width inherited; reconciliation with the coin-binding draft's W' is open",
            "24-row layout adopted 2026-12-04 (supersedes the design's 27-row sketch)",
        ),
    )
    check_layout(layout)
    return layout


def check_layout(layout: V2Layout) -> None:
    """Raise `LayoutError` when the layout's internal arithmetic does not hold."""
    if sum(block.rows for block in layout.blocks) != layout.relation_rows:
        raise LayoutError("block rows do not sum to relation_rows")
    if layout.matrix_height != layout.relation_rows:
        raise LayoutError("matrix_height must equal relation_rows")
    if len(layout.blocks) != 4:
        raise LayoutError("the adopted layout has four blocks")
    if layout.witness_per_input != KEY_WIDTH + COIN_WIDTH:
        raise LayoutError("witness_per_input does not match key+coin widths")
    if layout.amount_slots != layout.inputs + layout.outputs:
        raise LayoutError("amount_slots must be inputs + outputs")
    if layout.range_planes != RANGE_PLANES:
        raise LayoutError("range_planes must be the slot-0 plane count")
    for block in layout.blocks:
        if block.rows < 0:
            raise LayoutError(f"block {block.name} has negative rows")


def amount_layout() -> dict:
    """The amount-message layout: one slot-0 amount per input/output, 30 binary planes each."""
    return {
        "amount_slots": AMOUNT_SLOTS,
        "range_planes": RANGE_PLANES,
        "planes_per_amount": RANGE_PLANES,
        "slot": 0,
        "note": "amounts are committed messages; range is proved by b^2=b per plane and e-weighted sums",
    }
