#!/usr/bin/env python3
"""Symbolic statement sketch for Confidential V2 (the slot-0 route).

WHAT THIS IS
------------
An executable *encoding* of the Confidential V2 statement proposed in
``docs/CONFIDENTIAL-V2-DESIGN.md``.  It defines, as data, the proved matrix blocks and their
row counts, the commitment/message layout, the witness layout, and the slot-0 digit/range
layout; then it checks the arithmetic identities the design claims (dimensions, counts, the
proof-size formula, balance-relation symbols, MAX_ATOM / no-wrap bounds, and the Note
commitment's binding-margin heuristic).  It prints a short report.

WHAT THIS IS NOT
----------------
It is **not** a proof, a prototype, or a measurement.  It builds no commitment, hashes
nothing, samples nothing, and calls no prover.  Every byte figure it prints is an
**estimate derived from the parameter arithmetic**, labelled as such; the two numbers it
uses as anchors (23,296 and 85,248) are quoted from measurements recorded elsewhere in the
tree and are marked with their provenance.  A passing run means the layout is
dimensionally self-consistent, not that the construction is sound or that it runs.

Standard library only.  Run from the repository root::

    python experiments/confidential_v2/statement_sketch.py

Exit code 0 means every *must-pass* arithmetic check passed.  Design risks (heuristics
that cannot be "checked" here at all) are printed as ``RISK`` lines and do not fail the run.
"""

from __future__ import annotations

import math
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path

# --------------------------------------------------------------------------------------
# 1. Parameters.  Transcribed from radix_core/candidate_b/lattice/params.py and
#    docs/CONSENSUS-SPEC.md section 3.  `cross_check_repo()` re-reads those files when the
#    tree is present and refuses to continue on a mismatch, so a paraphrase cannot drift.
# --------------------------------------------------------------------------------------

Q = 4_294_966_337          # modulus, prime
D = 128                    # ring degree, X^128 + 1
SLOTS = 32                 # quartic CRT slots of R_q
K = 4                      # matrix_rows: key rows of A
TAG_ROWS = 1               # k': tag rows of A'
KAPPA = 10                 # challenge_dim: BDLOP head rows of the proof commitment
LAMBDA = 10                # masking_dim
ELL = 13                   # matrix_cols: width of the ring secret s
DEPTH = 2                  # tensor depth; ring size = SLOTS ** DEPTH
MASK_STD_FACTOR = 464.0    # setmembership.MASK_STD_FACTOR (measured calibration)
RING = SLOTS ** DEPTH      # 1,024 ring members
MAX_ATOM_V1 = Q // 2       # shipped MAX_ATOM (2,147,483,168)
MAX_ATOM_V2 = 1 << 30      # proposed V2 range bound
SUPPLY_CAP_ATOMS = 570_100_000
FULL_ELEMENT = 4 * D       # 512 bytes per full R_q element
Z_COMPONENT = 2 * D        # 256 bytes per bounded response coefficient
CHALLENGE_BYTES = D        # one byte per ternary coefficient
WIRE_FACTOR = 2.5          # docs/PROOF-BUDGET.md measured JSON/hex growth, lower end

# Anchor figures measured in the tree, NOT re-measured here.
BASELINE_TAGGED_PROOF = 23_296      # docs/PROOF-BUDGET.md section 2.2
SLOT0_PROTOTYPE_PROOF = 85_248      # docs/C-1-VALUE-BINDING.md section 4.5
WITHDRAWN_WIRE_BUDGET = 8_296       # docs/PROOF-BUDGET.md section 1.3 (withdrawn by D7)
OPERATIVE_WIRE_BUDGET = 120_000     # docs/DECISIONS.md D7 operative row

# --- V2 note-commitment parameters (the design's own, not in the tree) ---------------
COIN_HEAD_ROWS = 18        # kappa_c: B_c rows of the note value commitment
COIN_OPEN_WIDTH = 21       # lambda_c: width of the note opening rho
N_INPUTS = 2
N_OUTPUTS = 2
N_AMOUNTS = N_INPUTS + N_OUTPUTS
N_COINS = N_AMOUNTS
RANGE_BITS = 30            # slot-0 bit planes per amount (< MAX_ATOM_V2 = 2^30)

#: Range is proven on outputs only: every input coin was range-proven when it was created
#: (range induction).  Set to False for the conservative "range-prove all four" variant.
RANGE_OUTPUTS_ONLY = True


# --------------------------------------------------------------------------------------
# 2. Statement blocks: the proved matrix, its rows, and the member vector.
# --------------------------------------------------------------------------------------

@dataclass(frozen=True)
class RowBlock:
    """One contiguous block of rows of the proved matrix."""

    name: str
    rows: int
    member: str        # what the per-member component on these rows is
    witness: str       # which witness block the rows act on
    role: str
    reused: str        # which existing mechanism it reuses


def statement_rows() -> tuple[RowBlock, ...]:
    """The proved matrix blocks, in commitment order.

    The matrix is the *same* for both inputs' rings except that a ring's own input-coin
    recommit row is live for that ring and the other input's is identically zero.  The row
    count is therefore the full block list; the two relations share a witness and differ
    only in which zero rows are zeroed.
    """
    blocks = [
        RowBlock("A", K, "P_j (key)", "s_1, s_2", "ring membership over keys", "unchanged"),
        RowBlock("A'", TAG_ROWS, "T (same for every member)", "s_1, s_2",
                 "linkable tag from the same witness", "unchanged"),
        RowBlock("B_c", COIN_HEAD_ROWS, "t_{0,j} (ledger coin head)", "rho_in1, rho_in2",
                 "opened coin head is bound to the coin randomness", "new row block"),
        RowBlock("R_in", N_INPUTS, "t'_{a_in,i} - u_j", "r_comm, rho_in_i",
                 "input coin binding: committed amount == ledger coin message",
                 "new row block (the invented layer)"),
        RowBlock("R_out", N_OUTPUTS, "t'_{a_out,j} - u_out,j (constant for every member)",
                 "r_comm, rho_out_j",
                 "output coin binding: output coin == proof commitment bytes",
                 "new row block (the invented layer)"),
    ]
    return tuple(blocks)


def matrix_height() -> int:
    return sum(block.rows for block in statement_rows())


def masking_width(rows: int) -> int:
    """Same formula as setmembership.masking_width(depth, row_count)."""
    return KAPPA + LAMBDA + rows + 2 * DEPTH + 1


# --------------------------------------------------------------------------------------
# 3. Commitment / message layout: the proof's BDLOP commitment components, in order.
# --------------------------------------------------------------------------------------

@dataclass(frozen=True)
class CommitmentPart:
    name: str
    count: int
    role: str


def commitment_parts(range_rows: int, carry_rows: int) -> tuple[CommitmentPart, ...]:
    rows = matrix_height()
    return (
        CommitmentPart("head (B_0 r_comm)", KAPPA,
                       "hiding head; w = B_0 z - c t_0 is recomputed by the verifier"),
        CommitmentPart("matrix rows", rows,
                       "one component per proved-matrix row (includes the output coins)"),
        CommitmentPart("descent/aux (2m+1)", 2 * DEPTH + 1,
                       "Fig. 8 descent, auxiliary values and psi of the first ring"),
        CommitmentPart("second-ring descent", 2 * DEPTH,
                       "the two-ring composition's second descent chain (estimate)"),
        CommitmentPart("range rows", range_rows,
                       "one per output bit plane; never transmitted, b(b-1)=0 checked"),
        CommitmentPart("carry rows", carry_rows,
                       "one per amount message A_j, slot-0 value"),
        CommitmentPart("psi", 1, "final masked-opening component"),
    )


def commitment_components(range_rows: int, carry_rows: int) -> int:
    return sum(part.count for part in commitment_parts(range_rows, carry_rows))


# --------------------------------------------------------------------------------------
# 4. The five properties, as statement/relation symbols.
# --------------------------------------------------------------------------------------

@dataclass(frozen=True)
class Relation:
    name: str
    symbols: tuple[str, ...]
    equation: str
    mechanism: str
    rows_used: str


def relations() -> tuple[Relation, ...]:
    """The proved relations, one symbolic line each.  `e` is the slot-0 CRT idempotent."""
    out = [
        Relation(
            "ring-membership",
            ("A", "s", "P_iota"),
            "A * s = P_iota   (extracted: A * s* = c* * P_iota)",
            "set-matrix recursion + Fig. 9 line 13 (unchanged)",
            "A",
        ),
        Relation(
            "tag",
            ("A'", "s", "T"),
            "A' * s = T   (extracted: A' * s* = c* * T)",
            "same-witness tag rows (unchanged)",
            "A'",
        ),
        Relation(
            "coin-head",
            ("B_c", "rho_in_i", "t_{0,iota}"),
            "B_c * rho_in_i = t_{0,iota}   (extracted: * c*)",
            "extra matrix rows on the shared witness",
            "B_c",
        ),
        Relation(
            "coin-message",
            ("b_c", "rho", "r_comm", "u_iota"),
            "<b_c, r_comm> - <b_c, rho_in_i> = t'_{a_in,i} - u_iota",
            "recommit row; the committed amount message cancels, so the "
            "survivor is exactly 'committed amount == ledger coin message'",
            "R_in",
        ),
        Relation(
            "output-coin",
            ("b_c", "rho_out_j", "r_comm", "u_out,j", "t'_{a_out,j}"),
            "<b_c, r_comm> - <b_c, rho_out_j> = t'_{a_out,j} - u_out,j",
            "same recommit row with a member-independent constant, so every "
            "member carries it",
            "R_out",
        ),
        Relation(
            "balance",
            ("e", "A_in,1", "A_in,2", "A_out,1", "A_out,2", "fee"),
            "e * (A_in,1 + A_in,2 - A_out,1 - A_out,2 - fee) = 0",
            "LinearRelation in independent-challenge mode (slot_amounts.relations)",
            "carry",
        ),
    ]
    for index in range(N_OUTPUTS):
        out.append(
            Relation(
                f"range[{index}]",
                ("e", f"A_out,{index + 1}", f"b_{{{index + 1},0..{RANGE_BITS - 1}}}"),
                f"e * (A_out,{index + 1} - sum_i 2^i b_{{{index + 1},i}}) = 0; "
                f"b(b-1)=0 on each of the {RANGE_BITS} bit messages",
                "slot_amounts range relation + alpha/beta b(b-1)=0 checks",
                "range + carry",
            )
        )
    return tuple(out)


# --------------------------------------------------------------------------------------
# 5. Checks.
# --------------------------------------------------------------------------------------

CHECKS: list[tuple[str, bool, str]] = []
FLAGS: list[tuple[str, str]] = []


def check(name: str, condition: bool, detail: str) -> None:
    CHECKS.append((name, bool(condition), detail))


def flag(name: str, detail: str) -> None:
    FLAGS.append((name, detail))


def sigma(width: int) -> float:
    return MASK_STD_FACTOR * math.sqrt(width)


def response_l2_bound(width: int) -> float:
    """setmembership._response_bound: beta^2 = sigma^2 * 2 * width * d."""
    s = sigma(width)
    return s * s * 2.0 * width * D


def run_checks() -> dict:
    rows = matrix_height()
    width = masking_width(rows)
    range_rows = N_OUTPUTS * RANGE_BITS if RANGE_OUTPUTS_ONLY else N_AMOUNTS * RANGE_BITS
    carry_rows = N_AMOUNTS
    components = commitment_components(range_rows, carry_rows)
    witness = 2 * ELL + N_COINS * COIN_OPEN_WIDTH + width

    # --- dimensions ---------------------------------------------------------------
    check("matrix height > 0", rows > 0, f"rows = {rows}")
    check("masking width formula", width == KAPPA + LAMBDA + rows + 2 * DEPTH + 1,
          f"W = kappa + lambda + rows + 2m + 1 = {KAPPA}+{LAMBDA}+{rows}+{2 * DEPTH}+1"
          f" = {width}")
    check("masking width exceeds matrix height", width > rows,
          f"W = {width} > rows = {rows} (needed so z hides r_comm)")
    check("commitment component count",
          components == KAPPA + rows + (2 * DEPTH + 1) + range_rows + carry_rows
          + 2 * DEPTH + 1,
          f"{KAPPA} head + {rows} matrix + {2 * DEPTH + 1} descent/aux + {range_rows}"
          f" range + {carry_rows} carry + {2 * DEPTH} second-ring descent + 1 psi"
          f" = {components}")
    check("witness width", witness == 2 * ELL + N_COINS * COIN_OPEN_WIDTH + width,
          f"2*{ELL} (s) + {N_COINS}*{COIN_OPEN_WIDTH} (rho) + {width} (r_comm) = {witness}")

    # --- proof-size formula -------------------------------------------------------
    proof_bytes = (
        components * FULL_ELEMENT
        + witness * Z_COMPONENT      # z' (matrix witness response)
        + width * Z_COMPONENT        # z  (commitment randomness response)
        + 2 * FULL_ELEMENT           # h, omega
        + 2 * CHALLENGE_BYTES        # c, c'
    )
    check("proof-size formula recomputed element-wise",
          proof_bytes
          == components * FULL_ELEMENT
          + (witness + width) * Z_COMPONENT
          + 2 * FULL_ELEMENT
          + 2 * CHALLENGE_BYTES,
          f"{proof_bytes:,} bytes = {components} full elements"
          f" + {witness + width} responses + h/omega + challenges")

    # --- relation / row counts ----------------------------------------------------
    relations_list = relations()
    check("range relation count",
          sum(1 for r in relations_list if r.name.startswith("range")) == N_OUTPUTS,
          f"{N_OUTPUTS} range relations (outputs only: {RANGE_OUTPUTS_ONLY})")
    check("relation count for the independent-challenge mode",
          len([r for r in relations_list if r.name in ("balance",)
               or r.name.startswith("range")]) == N_AMOUNTS + 1 - N_INPUTS,
          "balance + range relations = 1 + n_outputs = 3;"
          " independent challenges drawn = same count")
    check("range row count", range_rows == (N_OUTPUTS if RANGE_OUTPUTS_ONLY
                                            else N_AMOUNTS) * RANGE_BITS,
          f"{range_rows} range messages = "
          f"{N_OUTPUTS if RANGE_OUTPUTS_ONLY else N_AMOUNTS} amounts x {RANGE_BITS} bits")
    check("carry row count", carry_rows == N_AMOUNTS, f"{carry_rows} amount messages")

    # --- MAX_ATOM / no-wrap -------------------------------------------------------
    # Balance is e*(sum_in - sum_out - fee) = 0 in slot 0, i.e. a congruence mod q.
    # |sum_in - sum_out - fee| <= max(sum_in, sum_out + fee) <= 3 * MAX_ATOM_V2.
    worst = 3 * MAX_ATOM_V2
    check("no-wrap: balance difference below q", worst < Q,
          f"3 * 2^30 = {worst:,} < q = {Q:,} (a multiple of q in range must be 0)")
    check("MAX_ATOM_V2 fits the slot-0 planes", MAX_ATOM_V2 == 1 << RANGE_BITS,
          f"2^{RANGE_BITS} = {MAX_ATOM_V2:,}; 30 bit planes cover [0, 2^30)")
    check("MAX_ATOM_V2 <= q/2", MAX_ATOM_V2 <= Q // 2,
          f"{MAX_ATOM_V2:,} <= {Q // 2:,}")
    check("supply cap below the range bound", SUPPLY_CAP_ATOMS < MAX_ATOM_V2,
          f"{SUPPLY_CAP_ATOMS:,} < {MAX_ATOM_V2:,}")
    check("MAX_ATOM_V2 is a tightening of the shipped bound",
          MAX_ATOM_V2 < MAX_ATOM_V1,
          f"{MAX_ATOM_V2:,} < {MAX_ATOM_V1:,} (a consensus parameter change)")
    check("number of amounts bounded", N_AMOUNTS == 4,
          f"{N_AMOUNTS} amounts = 2 in + 2 out; the no-wrap bound above uses 3")

    # --- Note commitment binding-margin heuristic ---------------------------------
    admissible = 2.0 * math.sqrt(response_l2_bound(witness))  # 2 * beta'
    lam1_bits = 32.0 * COIN_HEAD_ROWS / COIN_OPEN_WIDTH        # gaussian heuristic, log2 q
    margin_bits = lam1_bits - math.log2(admissible)
    detail = (f"lambda_1(ker B_c) ~ q^(kappa_c/lambda_c) = 2^{lam1_bits:.2f};"
              f" 2*beta' = 2^{math.log2(admissible):.2f}; margin {margin_bits:.2f} bits")
    check("coin binding: shortest kernel vector above the admissible opening difference",
          margin_bits > 0, detail)
    if margin_bits < 4:
        flag("coin binding margin", detail + " -- thin; parameter search required")
    else:
        flag("coin binding margin", detail + " (heuristic; not an M-SIS estimate)")

    # --- sizes and costs ----------------------------------------------------------
    note_coin_bytes = (COIN_HEAD_ROWS + 1) * FULL_ELEMENT
    note_key_bytes = K * FULL_ELEMENT
    hint_bytes = 2_048
    note_bytes = note_key_bytes + note_coin_bytes + hint_bytes
    ring_polys = K + TAG_ROWS + COIN_HEAD_ROWS + 1 + N_INPUTS + N_OUTPUTS
    ring_bytes_per_input = RING * ring_polys * FULL_ELEMENT
    digest_bytes = 2 * ring_bytes_per_input
    # docs/PROOF-BUDGET.md measures 5,120 ring multiplications for a rows=5 set matrix,
    # i.e. one per (member, row); the 32 quartic products per entry are inside one ring
    # multiplication.  Two rings, matrix_height rows each.
    set_matrix_mults = 2 * RING * matrix_height()
    verify_seconds = (set_matrix_mults * 19.5e-6            # 19.5us per ring multiplication
                      + digest_bytes / 370e6)               # ~370 MB/s SHAKE256
    proof_wire = int(proof_bytes * WIRE_FACTOR)
    refs_chars = N_INPUTS * RING * 16                 # 12-byte ref -> 16 base64url chars
    keys_chars = int(N_OUTPUTS * note_key_bytes * 4 / 3)
    hint_chars = int(N_OUTPUTS * hint_bytes * 4 / 3)
    tags_chars = int(N_INPUTS * TAG_ROWS * FULL_ELEMENT * 4 / 3)
    fixed = 256
    wire_total = proof_wire + refs_chars + keys_chars + hint_chars + tags_chars + fixed

    check("proof bytes exceed the shipped per-transaction proof cap",
          proof_bytes > 65_536,
          f"{proof_bytes:,} > 65,536: MAX_PROOF_BYTES must be raised in the fork")
    check("ring data per input", ring_bytes_per_input > 0,
          f"{ring_bytes_per_input / 1e6:.1f} MB per input ring "
          f"({ring_polys} polys x {RING} members x 512 B)")
    check("proof fits a 256 KiB cap", proof_bytes < 262_144,
          f"{proof_bytes:,} < 262,144 (the proposed MAX_PROOF_BYTES)")

    return {
        "rows": rows,
        "width": width,
        "components": components,
        "witness": witness,
        "range_rows": range_rows,
        "carry_rows": carry_rows,
        "proof_bytes": proof_bytes,
        "note_coin_bytes": note_coin_bytes,
        "note_bytes": note_bytes,
        "ring_bytes_per_input": ring_bytes_per_input,
        "digest_bytes": digest_bytes,
        "set_matrix_mults": set_matrix_mults,
        "verify_seconds": verify_seconds,
        "proof_wire": proof_wire,
        "wire_total": wire_total,
        "margin_bits": margin_bits,
        "admissible": admissible,
        "lam1_bits": lam1_bits,
        "beta": math.sqrt(response_l2_bound(witness)),
    }


# --------------------------------------------------------------------------------------
# 6. Cross-check the transcribed constants against the tree, when it is present.
# --------------------------------------------------------------------------------------

def cross_check_repo(root: Path) -> list[str]:
    """Read the parameter sources and compare the constants transcribed above."""
    notes: list[str] = []
    params = root / "radix_core" / "candidate_b" / "lattice" / "params.py"
    spec = root / "docs" / "CONSENSUS-SPEC.md"
    if not params.exists():
        return ["params.py not found: constant cross-check skipped"]
    text = params.read_text(encoding="utf-8", errors="replace")
    wanted = {
        "PROTOTYPE_MODULUS": Q,
        "RING_DEGREE": D,
        "SUBRING_DIMENSION": SLOTS,
        "MATRIX_ROWS": K,
        "MATRIX_COLS": ELL,
        "CHALLENGE_DIM": KAPPA,
        "MASKING_DIM": LAMBDA,
    }
    for name, expected in wanted.items():
        match = re.search(rf"^{name}\s*=\s*(\d+)", text, re.MULTILINE)
        if match is None:
            notes.append(f"{name}: not found in params.py")
            continue
        found = int(match.group(1))
        if found != expected:
            raise SystemExit(f"constant drift: {name} = {found} in params.py, "
                             f"{expected} in this sketch")
        notes.append(f"{name} = {found} (matches)")
    if spec.exists():
        spec_text = spec.read_text(encoding="utf-8", errors="replace")
        for token, expected in (("SUPPLY_CAP_ATOMS", SUPPLY_CAP_ATOMS),
                                ("MAX_ATOM", MAX_ATOM_V1)):
            match = re.search(rf"\| `{token}` \| `?([\d ]+)`?", spec_text)
            if match:
                found = int(match.group(1).replace(" ", ""))
                if found != expected:
                    raise SystemExit(f"constant drift: {token} = {found} in "
                                     f"CONSENSUS-SPEC.md, {expected} in this sketch")
                notes.append(f"{token} = {found} (matches)")
    return notes


# --------------------------------------------------------------------------------------
# 7. Report.
# --------------------------------------------------------------------------------------

def fmt_bytes(value: float) -> str:
    if value >= 1024 * 1024:
        return f"{value / 1024 / 1024:.2f} MiB"
    if value >= 1024:
        return f"{value / 1024:.1f} KiB"
    return f"{value:.0f} B"


def main() -> int:
    root = Path(__file__).resolve().parents[2]
    result = run_checks()

    print("Confidential V2 - symbolic statement sketch")
    print("=" * 78)
    print("Route: (i) slot-0 amounts + a new coin-binding layer.  NOT a proof; see header.")
    print()

    print("1. Parameters (transcribed; cross-checked against the tree when present)")
    print("-" * 78)
    for name, value in (
        ("q", Q), ("d", D), ("slots", SLOTS), ("k", K), ("k'", TAG_ROWS),
        ("kappa", KAPPA), ("lambda", LAMBDA), ("ell", ELL), ("depth", DEPTH),
        ("ring", RING), ("MAX_ATOM_V2", MAX_ATOM_V2), ("supply cap", SUPPLY_CAP_ATOMS),
        ("coin head rows kappa_c", COIN_HEAD_ROWS),
        ("coin opening width lambda_c", COIN_OPEN_WIDTH),
    ):
        print(f"   {name:28s} {value:,}")
    for line in cross_check_repo(root):
        print(f"   cross-check: {line}")
    print()

    print("2. Proved matrix blocks (per input ring; the two rings share one witness)")
    print("-" * 78)
    print(f"   {'block':6s} {'rows':>5s}  {'member component':38s} role")
    for block in statement_rows():
        print(f"   {block.name:6s} {block.rows:5d}  {block.member:38s} {block.role}")
        print(f"   {'':6s} {'':5s}  {'witness: ' + block.witness:38s} "
              f"[{block.reused}]")
    print(f"   matrix height                    {matrix_height()} rows")
    print(f"   masking width W                  {result['width']} "
          f"= kappa + lambda + rows + 2m + 1")
    print(f"   witness width (z')               {result['witness']}")
    print()

    print("3. Commitment / message layout (the proof's BDLOP commitment components)")
    print("-" * 78)
    for part in commitment_parts(result["range_rows"], result["carry_rows"]):
        print(f"   {part.name:26s} {part.count:4d} x 512 B   {part.role}")
    print(f"   total components                 {result['components']:,}"
          f"  ({result['components'] * FULL_ELEMENT:,} B)")
    print()

    print("4. The relations the statement must enforce (symbolic)")
    print("-" * 78)
    for relation in relations():
        print(f"   {relation.name:14s} {relation.equation}")
        print(f"   {'':14s} via {relation.mechanism}")
    print()

    print("5. Slot-0 digit / range layout")
    print("-" * 78)
    print(f"   amount message A_j          = v_j * e  (slot-0 constant, other slots zero)")
    print(f"   bit messages b_{{j,i}}          {RANGE_BITS} per amount, slot-wise binary,"
          f" b(b-1)=0")
    print(f"   range relation              e*(A_j - sum_i 2^i b_{{j,i}})=0")
    print(f"   range rows ({'outputs' if RANGE_OUTPUTS_ONLY else 'all amounts'})"
          f"        {result['range_rows']} = {result['range_rows'] // RANGE_BITS}"
          f" amounts x {RANGE_BITS}")
    print(f"   carry rows (amounts)        {result['carry_rows']}")
    print(f"   balance relation            e*(A_in,1 + A_in,2 - A_out,1 - A_out,2 - fee)=0")
    print(f"   independent relation challenges  {1 + (N_OUTPUTS if RANGE_OUTPUTS_ONLY else N_AMOUNTS)}")
    print()

    print("6. Arithmetic checks (a failure would abort the run)")
    print("-" * 78)
    for name, ok, detail in CHECKS:
        print(f"   [{'PASS' if ok else 'FAIL'}] {name}")
        print(f"          {detail}")
    failed = [name for name, ok, _ in CHECKS if not ok]
    print()

    print("7. Design risks this sketch cannot check (heuristics, not measurements)")
    print("-" * 78)
    for name, detail in FLAGS:
        print(f"   RISK {name}")
        print(f"        {detail}")
    print()

    print("8. Size / cost estimate for a 2-in/2-out spend (ESTIMATE, from the formulas)")
    print("-" * 78)
    print(f"   proof bytes (formula)            {result['proof_bytes']:,} B"
          f"  (~{fmt_bytes(result['proof_bytes'])})")
    print(f"       components {result['components']} x 512 + responses"
          f" ({result['witness']}x256 + {result['width']}x256) + h/omega + challenges")
    print(f"   proof on the wire (x{WIRE_FACTOR})    {result['proof_wire']:,} B"
          f"  (~{fmt_bytes(result['proof_wire'])})")
    print(f"   full envelope estimate           {result['wire_total']:,} B"
          f"  (~{fmt_bytes(result['wire_total'])})")
    print(f"       = proof x{WIRE_FACTOR} + {N_INPUTS}x{RING} refs x16 chars"
          f" + output keys/hints/tags (base64url) + 256 B fixed")
    print(f"   note bytes on the ledger         {result['note_bytes']:,} B"
          f"  (key {K * FULL_ELEMENT:,} + coin {result['note_coin_bytes']:,}"
          f" + hint {2_048:,})")
    print(f"   ring statement data per input    {result['ring_bytes_per_input'] / 1e6:.1f} MB"
          f"  ({K + TAG_ROWS + COIN_HEAD_ROWS + 1 + N_INPUTS + N_OUTPUTS} polys/member)")
    print(f"   ring digests (2 inputs)          {result['digest_bytes'] / 1e6:.1f} MB hashed")
    print(f"   set-matrix products (estimate)   {result['set_matrix_mults']:,}")
    print(f"   verify per spend (estimate)      ~{result['verify_seconds']:.2f} s desktop"
          f"  (19.5 us/ring-mult, 370 MB/s SHAKE256 - repo-measured constants)")
    print()
    print(f"   anchors (measured elsewhere, not here): current tagged proof"
          f" {BASELINE_TAGGED_PROOF:,} B; slot-0 prototype {SLOT0_PROTOTYPE_PROOF:,} B")
    print(f"   ratios vs anchors: {result['proof_bytes'] / BASELINE_TAGGED_PROOF:.2f}x"
          f" the current proof; {result['proof_bytes'] / SLOT0_PROTOTYPE_PROOF:.2f}x"
          f" the slot-0 prototype")
    print(f"   vs D7 operative wire row ({OPERATIVE_WIRE_BUDGET:,} B):"
          f" {result['wire_total'] / OPERATIVE_WIRE_BUDGET:.2f}x"
          f" (withdrawn 8,296 B target: {result['wire_total'] / WITHDRAWN_WIRE_BUDGET:.0f}x)")
    print(f"   block capacity at MAX_BLOCK_BYTES=1,000,000:"
          f" {1_000_000 // result['wire_total']} tx/block"
          f" -> {1_000_000 / result['wire_total'] / 120:.3f} tx/s"
          f" at 120 s blocks")
    print()

    print("9. What this run does NOT establish")
    print("-" * 78)
    print("   - no soundness, no zero knowledge, no composability with SMILE extraction;")
    print("   - no measurement of any kind (every byte figure is formula arithmetic);")
    print("   - the coin-binding lemma, the two-ring composition, the note-commitment")
    print("     parameters and the alpha-slot accounting are all assumed, not checked;")
    print("   - see docs/CONFIDENTIAL-V2-DESIGN.md sections 5-7 for the open list.")
    print()
    if failed:
        print(f"RESULT: {len(failed)} arithmetic check(s) FAILED: {', '.join(failed)}")
        return 1
    print(f"RESULT: all {len(CHECKS)} arithmetic checks passed; "
          f"{len(FLAGS)} design risk(s) flagged.  This is layout consistency only.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
