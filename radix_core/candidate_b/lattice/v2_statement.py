"""Experimental real-parameter statement layout for Confidential V2 (owner decision D15).

**Not activated. No prover, verifier, wire or consensus path imports this module.** It is the layout half of
`docs/CONFIDENTIAL-V2-DESIGN.md` §3 and `docs/CONFIDENTIAL-V2-COIN-BINDING.md` §3.7, expressed against the real
`SMILE` parameters so the next implementation step has one place to read.

**One statement: C-1** (round-2 review S1/S3/A9-1, 2026-12-04). The adopted composition is "one SMILE
instance, two descents, one `c'`, one shared `c*`" (`docs/CONFIDENTIAL-V2-A9-COMPOSITION.md` §2): each input is
a 24-row relation and the transaction stacks the relations and runs one descent per relation.

* **one relation**: matrix **24 rows × 34 columns** — `A` (4) + `A'` (1) + `B_c` (18) + `b_c` (1); witness 34
  (13 key + 21 coin opening); per-descent message count `k + 2m + 1 = 29`; one-descent base masking width
  `W_0 = kappa + lambda + k + 2m + 1 = 49`;
* **2-in/2-out transaction** (C-1): matrix **48 rows × 68 columns**, witness 68; two descents give
  `messages = 2 * 29 = 58` and `W_0 = 78`; pads `(n_in + n_out) * lambda_c = 84`, so `z = 162` and
  `z' = 68`; **204** commitment components; **165,632 B** proof; **414,080 B** wire at the 2.5x whole-envelope
  convention.

The superseded D0 arithmetic (`W_0 = 73`, `z = 157`, 163,328 B / 408,320 B) mixed a two-descent component
count with a one-descent `W_0` (A9 §1); it is retired, is not a path in this module, and must not be quoted as
current. The only carry handling kept is the `with_carries` variant (the design's four carry components,
review G4). Numbers are formula arithmetic, not measurements.
"""

from __future__ import annotations

import math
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
#: Descent messages per relation: `k` masked member images + `2m + 1` auxiliary terms (two `v` digits,
#: `x_2`, `g`, `psi`) = 24 + 5 = 29. C-1 budgets these per descent; the retired D0 formula charged a
#: fixed two-descent auxiliary count (`5 + 4 + 1`) whatever the input count (round-2 review S3).
MESSAGES_PER_DESCENT = RELATION_ROWS + 2 * DEPTH + 1
#: Binary planes per slot-0 amount (`K = 30`).
RANGE_PLANES = 30
#: Commitment components per anchor coin: 18 `B_c` rows + 1 `b_c` amount row (`kappa_c + 1`).
ANCHOR_ROWS_PER_COIN = COIN_HEAD_ROWS + AMOUNT_ROWS
#: Carry components when the design's carry rows are adopted (review G4: the 204-component estimate
#: omits the four carries that the design's own component count includes). Defined for 2-in/2-out only.
CARRIES_2IN2OUT = 4
#: Bytes of one packed ternary challenge field in the shipped proof (`c`, `c'`; PROOF-BUDGET §2.2).
CHALLENGE_BYTES = 128

#: The 2.5x lower end of the measured whole-envelope/proof ratio (PROOF-BUDGET.md §2.3: "the transaction
#: is 2.7-2.5x its proof"). The factor covers the proof encoding *and* the ring references and
#: keys/tags/hints, so those are inside the product and must not be added again (round-2 review S4).
WIRE_ENVELOPE_NUMERATOR = 5
WIRE_ENVELOPE_DENOMINATOR = 2

#: C-1 pins for 2-in/2-out (formula arithmetic, not measurements); pinned by
#: `tests/test_v2_statement_layout.py` and quoted in `docs/CONFIDENTIAL-V2-FIGURE-LEDGER.md`.
PROOF_BYTES_2IN2OUT = 165_632
WIRE_BYTES_2IN2OUT = 414_080
PROOF_BYTES_2IN2OUT_WITH_CARRIES = 167_680
WIRE_BYTES_2IN2OUT_WITH_CARRIES = 419_200
#: Ring statement bytes per input: 1,024 members x 24 components x 512 B.
RING_STATEMENT_BYTES_PER_INPUT = 1_024 * RELATION_ROWS * SMILE.full_element_bytes
#: The shipped response-bound convention `beta'(W) = 464 * W * 16` (PRICING plan §2).
RESPONSE_BOUND_COEFFICIENT = 464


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
    """The C-1 2-in/2-out (or general shape) composition built from `inputs` relations."""

    inputs: int
    outputs: int
    relation: RelationLayout
    rows: int
    columns: int
    witness: int
    messages: int
    z_width_base: int
    pads: int
    z_width: int
    z_prime_width: int
    amount_slots: int
    range_rows: int
    range_relations: int
    components: int
    carries: int
    full_element_bytes: int
    bounded_component_bytes: int
    h_omega_bytes: int
    challenge_bytes: int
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
            "messages": self.messages,
            "z_width_base": self.z_width_base,
            "pads": self.pads,
            "z_width": self.z_width,
            "z_prime_width": self.z_prime_width,
            "amount_slots": self.amount_slots,
            "range_rows": self.range_rows,
            "range_relations": self.range_relations,
            "components": self.components,
            "carries": self.carries,
            "full_element_bytes": self.full_element_bytes,
            "bounded_component_bytes": self.bounded_component_bytes,
            "h_omega_bytes": self.h_omega_bytes,
            "challenge_bytes": self.challenge_bytes,
            "proof_bytes": self.proof_bytes,
            "wire_bytes": self.wire_bytes,
            "notes": list(self.notes),
        }


@dataclass(frozen=True)
class B0Instance:
    """The BDLOP mask instance `B_0 = kappa x z` at an adopted response width."""

    rows: int
    columns: int
    response_width: int
    length_bound: int

    @property
    def log2_length_bound(self) -> float:
        return math.log2(self.length_bound)

    def describe(self) -> dict:
        return {
            "rows": self.rows,
            "columns": self.columns,
            "response_width": self.response_width,
            "length_bound": self.length_bound,
            "log2_length_bound": round(self.log2_length_bound, 2),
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
    z_base = KAPPA + LAMBDA + MESSAGES_PER_DESCENT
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
    if layout.z_width_base != KAPPA + LAMBDA + MESSAGES_PER_DESCENT:
        raise LayoutError("z base width formula does not hold")


def transaction_layout(
    parameters: SmileParameters = SMILE,
    *,
    inputs: int = 2,
    outputs: int = 2,
    tag_rows: int = TAG_ROWS,
    with_carries: bool = False,
) -> TransactionLayout:
    """The C-1 transaction layout for `inputs` descents, from the A9 composition's own formulas.

    C-1 (`docs/CONFIDENTIAL-V2-A9-COMPOSITION.md` §2-§3, adopted on round-2 review S1/S3/A9-1):

    ```
    messages    = inputs * (k + 2m + 1)                    (29 per descent)
    W_0         = kappa + lambda + messages                (78 for 2-in/2-out)
    pads        = (inputs + outputs) * lambda_c            (84; n_coins, not 2*inputs)
    z           = W_0 + pads                               (162)
    z'          = 34 * inputs                              (68)
    components  = kappa + messages + (inputs+outputs)*19 + 30*outputs   (204)
    h/omega     = 2 * inputs full R_q elements (one each per descent)   (2,048 B)
    proof       = components*512 + (z' + z)*256 + h/omega + 2*128       (165,632 B)
    wire        = proof * 2.5 at the measured whole-envelope convention (414,080 B)
    ```

    These formulas are per descent on purpose. The retired D0 formula charged a fixed
    `5 + 4 + 1 = 10` auxiliary components — two descents' `2m + 1` — whatever the input count, and
    38 anchor components per input whatever the output count, so it disagreed with C-1 at every
    non-square shape: 1-in/1-out 112 components / 90,624 B (C-1: **107 / 88,064 B**) and 3-in/2-out
    266 / 220,672 B (C-1: **252 / 212,736 B**) — round-2 review S3. `with_carries=True` adds the
    design's four carry components (2-in/2-out only; review G4).
    """
    if type(inputs) is not int or inputs < 1:
        raise LayoutError("inputs must be a positive integer")
    if type(outputs) is not int or outputs < 1:
        raise LayoutError("outputs must be a positive integer")
    relation = relation_layout(parameters, tag_rows=tag_rows)
    full_element = parameters.full_element_bytes
    bounded_component = full_element // 2

    messages = MESSAGES_PER_DESCENT * inputs
    rows = relation.rows * inputs
    columns = relation.columns * inputs
    witness = relation.witness * inputs
    # W_0 counts one message family per descent: this is the only difference from the retired D0
    # arithmetic, whose W_0 = kappa + lambda + rows + 2m + 1 counted the descents only once.
    z_base = KAPPA + LAMBDA + messages
    # Pads are one lambda_c block per coin (n_in + n_out), not 2*n_in: the two forms coincide only for
    # square shapes (A9 §3 note; round-2 review S3).
    pads = (inputs + outputs) * COIN_WIDTH
    z_width = z_base + pads
    z_prime_width = RELATION_WITNESS * inputs
    amount_slots = inputs + outputs
    range_rows = RANGE_PLANES * outputs
    range_relations = outputs
    anchor_components = (inputs + outputs) * ANCHOR_ROWS_PER_COIN
    components_base = KAPPA + messages + anchor_components + range_rows
    # One full R_q element for h and one for omega per descent (2-in/2-out: 4 elements = 2,048 B). A9
    # section 3's printed line "h/omega bytes = 4*n_in*512" is an overcount that contradicts its own
    # 165,632 B row: 4*n_in*512 gives 167,680 B at 2-in/2-out and collides with the with-carries figure
    # (round-2 review S3). The tables' arithmetic is 2*n_in*512, which is what is implemented here.
    h_omega_bytes = 2 * inputs * full_element
    challenge_bytes = 2 * CHALLENGE_BYTES
    if with_carries:
        if (inputs, outputs) != (2, 2):
            raise LayoutError("the four carry components are specified for the 2-in/2-out shape only")
        carries = CARRIES_2IN2OUT
    else:
        carries = 0
    components = components_base + carries
    proof_bytes = (
        components * full_element
        + (z_prime_width + z_width) * bounded_component
        + h_omega_bytes
        + challenge_bytes
    )
    wire_bytes = proof_bytes * WIRE_ENVELOPE_NUMERATOR // WIRE_ENVELOPE_DENOMINATOR
    layout = TransactionLayout(
        inputs=inputs,
        outputs=outputs,
        relation=relation,
        rows=rows,
        columns=columns,
        witness=witness,
        messages=messages,
        z_width_base=z_base,
        pads=pads,
        z_width=z_width,
        z_prime_width=z_prime_width,
        amount_slots=amount_slots,
        range_rows=range_rows,
        range_relations=range_relations,
        components=components,
        carries=carries,
        full_element_bytes=full_element,
        bounded_component_bytes=bounded_component,
        h_omega_bytes=h_omega_bytes,
        challenge_bytes=challenge_bytes,
        proof_bytes=proof_bytes,
        wire_bytes=wire_bytes,
        notes=(
            "C-1 adopted: one SMILE instance, two descents, one c', one shared c* (A9 composition; "
            "round-2 review S1/S3/A9-1)",
            "carry rows are omitted from the 204-component estimate unless with_carries=True "
            "(+4 components, 208 / 167,680 B for 2-in/2-out; review G4)",
            "pads = (inputs + outputs) * lambda_c; z width = W_0 + pads; z' width = 34 per relation",
            "h and omega: one full R_q element each per descent, so 2*inputs*512 B total",
            "wire = proof * 2.5 whole-envelope (refs/keys inside the measured ratio; review S4)",
            "sizes are formula arithmetic from the A9 composition, not measurements",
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
    if layout.messages != MESSAGES_PER_DESCENT * layout.inputs:
        raise LayoutError("messages must be (k + 2m + 1) * inputs")
    expected_z_base = KAPPA + LAMBDA + layout.messages
    if layout.z_width_base != expected_z_base:
        raise LayoutError("z base width formula does not hold")
    if layout.pads != (layout.inputs + layout.outputs) * COIN_WIDTH:
        raise LayoutError("pads must be (inputs + outputs) * lambda_c, not 2 * inputs * lambda_c")
    if layout.z_width != layout.z_width_base + layout.pads:
        raise LayoutError("z width must be W_0 + pads")
    if layout.z_prime_width != RELATION_WITNESS * layout.inputs:
        raise LayoutError("z' width must be 34 * inputs")
    if layout.amount_slots != layout.inputs + layout.outputs:
        raise LayoutError("amount slots must be inputs + outputs")
    if layout.range_rows != RANGE_PLANES * layout.outputs:
        raise LayoutError("range rows must be 30 * outputs")
    expected_components = (
        KAPPA
        + layout.messages
        + (layout.inputs + layout.outputs) * ANCHOR_ROWS_PER_COIN
        + layout.range_rows
        + layout.carries
    )
    if layout.components != expected_components:
        raise LayoutError("component count formula does not hold")
    if layout.carries not in (0, CARRIES_2IN2OUT):
        raise LayoutError("carries must be 0 or 4")
    if layout.carries and (layout.inputs, layout.outputs) != (2, 2):
        raise LayoutError("the four carry components are specified for the 2-in/2-out shape only")
    if layout.bounded_component_bytes != layout.full_element_bytes // 2:
        raise LayoutError("bounded response components are half a full element")
    if layout.h_omega_bytes != 2 * layout.inputs * layout.full_element_bytes:
        raise LayoutError("h/omega bytes must be 2 * inputs * 512 (one h and one omega per descent)")
    if layout.challenge_bytes != 2 * CHALLENGE_BYTES:
        raise LayoutError("challenge bytes must be 2 * 128")
    expected_proof = (
        layout.components * layout.full_element_bytes
        + (layout.z_prime_width + layout.z_width) * layout.bounded_component_bytes
        + layout.h_omega_bytes
        + layout.challenge_bytes
    )
    if layout.proof_bytes != expected_proof:
        raise LayoutError("proof-byte formula does not hold")
    expected_wire = layout.proof_bytes * WIRE_ENVELOPE_NUMERATOR // WIRE_ENVELOPE_DENOMINATOR
    if layout.wire_bytes != expected_wire:
        raise LayoutError("wire bytes must be proof * 2.5 (whole-envelope convention)")


def response_bound(width: int) -> int:
    """The shipped response bound `beta'(W) = 464 * W * 16` (PRICING plan §2)."""
    if type(width) is not int or width < 1:
        raise LayoutError("response width must be a positive integer")
    return RESPONSE_BOUND_COEFFICIENT * width * 16


def b0_layout(
    parameters: SmileParameters = SMILE, *, inputs: int = 2, outputs: int = 2
) -> B0Instance:
    """The BDLOP mask instance `B_0 = kappa x z` at the adopted C-1 response width.

    `rows = kappa * d = 1280`, `columns = z * d` (20,736 at 2-in/2-out with `z = 162`; 11,648 at
    1-in/1-out with `z = 91`), and the shipped full-mask length-bound convention
    `8 * d * beta'(z)` (PRICING plan §2). Not an estimator run and not a price.
    """
    transaction = transaction_layout(parameters, inputs=inputs, outputs=outputs)
    rows = KAPPA * parameters.ring_degree
    columns = transaction.z_width * parameters.ring_degree
    length_bound = 8 * parameters.ring_degree * response_bound(transaction.z_width)
    return B0Instance(
        rows=rows,
        columns=columns,
        response_width=transaction.z_width,
        length_bound=length_bound,
    )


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
        "carries": (
            "the four carry components are omitted from the 204-component C-1 estimate; "
            "with_carries=True adds them (208 / 167,680 B; review G4)"
        ),
        "note": "amounts are committed messages; range = b^2=b per plane and e-weighted sums",
    }


def size_estimate(inputs: int = 2, outputs: int = 2) -> dict:
    """The C-1 size arithmetic for one shape, term by term, with the 2-in/2-out carry variant."""
    layout = transaction_layout(inputs=inputs, outputs=outputs)
    estimate = {
        "inputs": inputs,
        "outputs": outputs,
        "descents": layout.inputs,
        "rows": layout.rows,
        "columns": layout.columns,
        "witness": layout.witness,
        "messages": layout.messages,
        "w_0": layout.z_width_base,
        "pads": layout.pads,
        "z": layout.z_width,
        "z_prime": layout.z_prime_width,
        "components": layout.components,
        "h_omega_bytes": layout.h_omega_bytes,
        "challenge_bytes": layout.challenge_bytes,
        "proof_bytes": layout.proof_bytes,
        "wire_bytes_2_5x": layout.wire_bytes,
        "ring_statement_bytes_per_input": RING_STATEMENT_BYTES_PER_INPUT,
        "wire_convention": "2.5x whole-envelope/proof ratio (refs/keys inside)",
        "note": "C-1 formula arithmetic; no measurement",
    }
    if (inputs, outputs) == (2, 2):
        carried = transaction_layout(inputs=inputs, outputs=outputs, with_carries=True)
        estimate["proof_bytes_with_carries"] = carried.proof_bytes
        estimate["components_with_carries"] = carried.components
        estimate["wire_bytes_with_carries_2_5x"] = carried.wire_bytes
    return estimate
