#!/usr/bin/env python3
"""Toy arithmetic model of the Confidential V2 coin-binding layer.

Companion to ``docs/CONFIDENTIAL-V2-COIN-BINDING.md`` (workstream B).  It makes the construction's
algebra concrete at toy scale and checks four things:

  (i)   an honest opening passes the per-member matrix equations AND the relaxed-extraction chain;
  (ii)  a substituted member / substituted value / tampered anchor / transplanted coin witness is refused;
  (iii) naming the input coin is detectable as an anonymity leak in the model (the rejected alternative),
        while the fresh-pad construction singles out no member and is permutation-equivariant;
  (iv)  the dimensions and counts the document states are the ones computed here, and the real
        parameters transcribed from the tree have not drifted.

WHAT THIS IS NOT
----------------
It is **not** a proof, a lattice computation, an implementation, a parameter estimate or a security
test.  The toy uses scalars over a small prime field, an 8-member ring and a 3x4 toy coin key; there
are no polynomials, no norms, no Gaussian masks, no commitments, no hashes and no Fiat-Shamir.  The
toy field has no zero divisors, so the ``c*``-unit demonstration uses a separate tiny composite
modulus only to show the arithmetic of that event.  The toy kernel is trivially searchable; that is a
feature of the model (it shows why the binding is an assumption, not the algebra) and not a break of
the real construction.  Nothing printed here may be quoted as a measurement or a soundness result.

Standard library only.  Run from the repository root:

    python experiments/confidential_v2/coin_binding.py

Exit code 0 means every *expected* check behaved as the document says it should.
"""

from __future__ import annotations

import math
import random
import re
import sys
from pathlib import Path

# --------------------------------------------------------------------------------------
# 1. Real parameters, transcribed from radix_core/candidate_b/lattice/params.py and the V2
#    design.  ``cross_check_repo`` re-reads params.py when the tree is present and exits on drift.
# --------------------------------------------------------------------------------------

Q = 4_294_966_337          # modulus (params.py PROTOTYPE_MODULUS)
D = 128                    # ring degree (RING_DEGREE)
SLOTS = 32                 # quartic CRT slots (SUBRING_DIMENSION)
K = 4                      # key rows of A (MATRIX_ROWS)
TAG_ROWS = 1               # tag rows of A'
KAPPA = 10                 # BDLOP head rows (CHALLENGE_DIM)
LAMBDA = 10                # masking dimension (MASKING_DIM)
ELL = 13                   # ring secret width (MATRIX_COLS)
DEPTH = 2                  # tensor depth, ring = SLOTS**DEPTH
RING_SIZE = SLOTS ** DEPTH  # 1,024

KAPPA_C = 18               # note coin head rows (design)
LAMBDA_C = 21              # note coin opening width (design)
RANGE_BITS = 30            # slot-0 bit planes per amount
MAX_ATOM_V2 = 1 << 30      # proposed V2 range bound
FULL_ELEMENT = 4 * D       # bytes per full R_q element
BOUNDED_COMPONENT = 2 * D  # bytes per bounded response component

# Counts of the construction, docs/CONFIDENTIAL-V2-COIN-BINDING.md section 3.7.
N_IN = N_OUT = 2
N_COINS = N_IN + N_OUT
PER_RELATION_ROWS = K + TAG_ROWS + KAPPA_C + 1                  # 24
WITNESS_ONE = ELL + LAMBDA_C                                    # 34
W0_ONE = KAPPA + LAMBDA + PER_RELATION_ROWS + 2 * DEPTH + 1     # 49
ANCHOR_ROWS_PER_COIN = KAPPA_C + 1                              # 19
TX_MATRIX_ROWS = 2 * PER_RELATION_ROWS                          # 48 (A9 assumption)
TX_WITNESS = 2 * ELL + N_IN * LAMBDA_C                          # 68
PAD_BLOCKS = N_COINS * LAMBDA_C                                 # 84
TX_W0 = KAPPA + LAMBDA + TX_MATRIX_ROWS + 2 * DEPTH + 1         # 73
TX_OPEN = TX_W0 + PAD_BLOCKS                                    # 157
DESCENT_AUX = 2 * DEPTH + 1                                     # 5
SECOND_RING_DESCENT = 2 * DEPTH                                 # 4
RANGE_ROWS = N_OUT * RANGE_BITS                                 # 60
COMPONENTS = (KAPPA + TX_MATRIX_ROWS + DESCENT_AUX + SECOND_RING_DESCENT
              + N_COINS * ANCHOR_ROWS_PER_COIN + RANGE_ROWS + 1)  # 204
RELATION_COUNT = N_OUT + 1 + N_COINS                            # 7
BETA_CHECKS = RANGE_ROWS                                        # 60
PROOF_BYTES = (COMPONENTS * FULL_ELEMENT
               + (TX_WITNESS + TX_OPEN) * BOUNDED_COMPONENT
               + 2 * FULL_ELEMENT + 2 * D)                      # 163,328
RING_STATEMENT_BYTES = RING_SIZE * PER_RELATION_ROWS * FULL_ELEMENT  # 12,582,912

CHECKS: list[tuple[str, bool, str]] = []


def check(name: str, condition: bool, detail: str) -> None:
    CHECKS.append((name, bool(condition), detail))


def cross_check_repo(root: Path) -> list[str]:
    """Read params.py and refuse to continue if the transcribed constants drifted."""
    params = root / "radix_core" / "candidate_b" / "lattice" / "params.py"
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
    notes: list[str] = []
    for name, expected in wanted.items():
        match = re.search(rf"^{name}\s*=\s*(\d+)", text, re.MULTILINE)
        if match is None:
            notes.append(f"{name}: not found in params.py")
            continue
        found = int(match.group(1))
        if found != expected:
            raise SystemExit(f"constant drift: {name} = {found} in params.py, {expected} here")
        notes.append(f"{name} = {found}")
    return notes


# --------------------------------------------------------------------------------------
# 2. Toy arithmetic helpers (scalars; the one-slot instance of the R_q equations).
# --------------------------------------------------------------------------------------

def mat_vec(matrix: list[list[int]], vector: list[int], q: int) -> list[int]:
    return [sum(row[j] * vector[j] for j in range(len(vector))) % q
            for row in matrix]


def dot(left: list[int], right: list[int], q: int) -> int:
    return sum(a * b for a, b in zip(left, right)) % q


def sub(left: list[int], right: list[int], q: int) -> list[int]:
    return [(a - b) % q for a, b in zip(left, right)]


def scale(value: int, vector: list[int], q: int) -> list[int]:
    return [(value * x) % q for x in vector]


def gauss_solve(matrix: list[list[int]], rhs: list[int], q: int) -> list[int] | None:
    """Solve a square linear system over Z_q (q prime); None if singular."""
    n = len(matrix)
    work = [row[:] + [rhs[i]] for i, row in enumerate(matrix)]
    for column in range(n):
        pivot = next((r for r in range(column, n) if work[r][column] % q), None)
        if pivot is None:
            return None
        work[column], work[pivot] = work[pivot], work[column]
        inverse = pow(work[column][column], -1, q)
        work[column] = [(x * inverse) % q for x in work[column]]
        for r in range(n):
            if r != column and work[r][column]:
                factor = work[r][column]
                work[r] = [(a - factor * b) % q for a, b in zip(work[r], work[column])]
    return [work[i][n] for i in range(n)]


# --------------------------------------------------------------------------------------
# 3. The toy ring: members are (key, coin C=(t_0,u)); 8 members, 3x4 coin key.
# --------------------------------------------------------------------------------------

TOY_Q = 65_537     # prime, so every non-zero c* is a unit (the field case)
TOY_KAPPA_C = 3
TOY_LAMBDA_C = 4
TOY_MEMBERS = 8


def build_toy_ring(rng: random.Random, q: int, kappa_c: int, lambda_c: int,
                   count: int) -> tuple[list[list[int]], list[int], list[dict]]:
    matrix = [[rng.randrange(1, q) for _ in range(lambda_c)] for _ in range(kappa_c)]
    vector = [rng.randrange(1, q) for _ in range(lambda_c)]
    members = []
    for _ in range(count):
        rho = [rng.choice([-2, -1, 0, 1, 2]) % q for _ in range(lambda_c)]  # toy "short" opening
        value = rng.randrange(1, 1_000)
        members.append({
            "key": rng.randrange(1, q),
            "rho": rho,
            "v": value,
            "t0": mat_vec(matrix, rho, q),
            "u": (dot(vector, rho, q) + value) % q,
        })
    return matrix, vector, members


def member_statement(members: list[dict], pad_head: list[int], pad_message: int,
                     tag: int, q: int) -> list[dict]:
    """The verifier-derived member rows of equations (7)-(8); T_0 and t' are proof values."""
    return [{
        "key": member["key"],
        "tag": tag,
        "head": sub(member["t0"], pad_head, q),
        "msg": (member["u"] - pad_message) % q,
    } for member in members]


def honest_spend(members: list[dict], index: int, rng: random.Random,
                 matrix: list[list[int]], vector: list[int], q: int,
                 pad: list[int] | None = None) -> dict:
    """The prover side of equations (3)-(8) for one input."""
    pad = pad if pad is not None else [rng.choice([-2, -1, 0, 1, 2]) % q
                                       for _ in range(len(vector))]
    amount = members[index]["v"]
    return {
        "pad": pad,
        "T0": mat_vec(matrix, pad, q),
        "amount": amount,
        "t_prime": (dot(vector, pad, q) + amount) % q,
        "rho_w": sub(members[index]["rho"], pad, q),
    }


def relation_holds(member_row: dict, rho_w: list[int], matrix: list[list[int]],
                   vector: list[int], c_star: int, q: int) -> tuple[bool, bool]:
    """Equations (7)-(8) at relaxation c*: B_c rho = c* head, <b_c,rho> = c* msg."""
    head_ok = mat_vec(matrix, rho_w, q) == scale(c_star, member_row["head"], q)
    message_ok = (dot(vector, rho_w, q) - c_star * member_row["msg"]) % q == 0
    return head_ok, message_ok


def extraction_chain(members: list[dict], index: int, spend: dict, c_star: int,
                     matrix: list[list[int]], vector: list[int], q: int) -> dict:
    """Simulate the relaxed extraction of section 3.6 and recover the ledger coin's opening."""
    rho_w_star = scale(c_star, spend["rho_w"], q)
    H = [(a + c_star * b) % q for a, b in zip(rho_w_star, spend["pad"])]
    inverse = pow(c_star, -1, q)
    rho_coin = [(x * inverse) % q for x in H]
    member = members[index]
    return {
        "rho_coin": rho_coin,
        "head_ok": mat_vec(matrix, rho_coin, q) == member["t0"],
        "message_ok": (dot(vector, rho_coin, q) + spend["amount"]) % q == member["u"],
    }


def named_member_indices(statement: list[dict]) -> list[int]:
    """Members singled out because their per-member component is identically zero.

    This is the model's index filter: an anchor equal to a member's ledger coin makes that
    member's component zero, and a public observer can find it.  For fresh pads it is empty.
    """
    return [j for j, row in enumerate(statement)
            if all(value == 0 for value in row["head"]) and row["msg"] == 0]


# --------------------------------------------------------------------------------------
# 4. Checks.
# --------------------------------------------------------------------------------------

def run_dimension_checks() -> None:
    check("per-relation matrix height", PER_RELATION_ROWS == K + TAG_ROWS + KAPPA_C + 1,
          f"{K} key + {TAG_ROWS} tag + {KAPPA_C} coin-head + 1 message = {PER_RELATION_ROWS}")
    check("per-relation witness width", WITNESS_ONE == ELL + LAMBDA_C,
          f"{ELL} key + {LAMBDA_C} shifted opening = {WITNESS_ONE}")
    check("base masking width W_0", W0_ONE == KAPPA + LAMBDA + PER_RELATION_ROWS + 2 * DEPTH + 1,
          f"kappa+lambda+rows+2m+1 = {KAPPA} + {LAMBDA} + {PER_RELATION_ROWS} + "
          f"{2 * DEPTH} + 1 = {W0_ONE}")
    check("transaction matrix components", TX_MATRIX_ROWS == 2 * PER_RELATION_ROWS,
          f"{TX_MATRIX_ROWS} = 2 relations x {PER_RELATION_ROWS} rows (A9 assumption)")
    check("transaction witness width", TX_WITNESS == 2 * ELL + N_IN * LAMBDA_C,
          f"2 x {ELL} keys + {N_IN} x {LAMBDA_C} shifted openings = {TX_WITNESS}")
    check("transaction base masking width W_0", TX_W0 == KAPPA + LAMBDA + TX_MATRIX_ROWS + 2 * DEPTH + 1,
          f"{KAPPA} + {LAMBDA} + {TX_MATRIX_ROWS} + {2 * DEPTH} + 1 = {TX_W0}")
    check("pad opening blocks", PAD_BLOCKS == N_COINS * LAMBDA_C,
          f"{N_COINS} coins x {LAMBDA_C} = {PAD_BLOCKS}")
    check("transaction opening width", TX_OPEN == TX_W0 + PAD_BLOCKS,
          f"{TX_W0} + {PAD_BLOCKS} = {TX_OPEN}")
    check("commitment components", COMPONENTS == 204,
          f"10 head + {TX_MATRIX_ROWS} matrix + {DESCENT_AUX} descent/aux + "
          f"{SECOND_RING_DESCENT} second-ring + {N_COINS * ANCHOR_ROWS_PER_COIN} anchor + "
          f"{RANGE_ROWS} range + 1 psi = {COMPONENTS}")
    check("relation count", RELATION_COUNT == 7,
          f"{N_OUT} range + 1 balance + {N_COINS} anchor zero-sum = {RELATION_COUNT}")
    check("beta check count", BETA_CHECKS == 60,
          f"{RANGE_BITS} planes x {N_OUT} outputs = {BETA_CHECKS}")
    check("proof-byte estimate", PROOF_BYTES == 163_328,
          f"{COMPONENTS}*512 + ({TX_WITNESS}+{TX_OPEN})*256 + 2*512 + 2*128 = {PROOF_BYTES}")
    check("ring statement data per input", RING_STATEMENT_BYTES == 12_582_912,
          f"{RING_SIZE} members x {PER_RELATION_ROWS} polys x 512 B = {RING_STATEMENT_BYTES} B")
    check("MAX_ATOM_V2 no-wrap headroom", 3 * (MAX_ATOM_V2 - 1) < Q,
          f"3*(2^30-1) = {3 * (MAX_ATOM_V2 - 1):,} < q = {Q:,}")


def run_toy_checks() -> dict:
    rng = random.Random(20261204)
    q = TOY_Q
    matrix, vector, members = build_toy_ring(rng, q, TOY_KAPPA_C, TOY_LAMBDA_C, TOY_MEMBERS)
    index = rng.randrange(TOY_MEMBERS)
    tag = rng.randrange(1, q)

    # (i) honest opening under several pads, including the all-zero pad.
    pads = (("random pad", None), ("zero pad", [0] * TOY_LAMBDA_C), ("unit pad", [1] * TOY_LAMBDA_C))
    for label, pad in pads:
        spend = honest_spend(members, index, rng, matrix, vector, q, pad)
        statement = member_statement(members, spend["T0"], spend["t_prime"], tag, q)
        head_ok, message_ok = relation_holds(statement[index], spend["rho_w"], matrix, vector, 1, q)
        check(f"honest relation passes ({label})", head_ok and message_ok,
              f"member {index}: B_c rho_w == head and <b_c,rho_w> == msg")

        c_star = rng.randrange(1, q)  # any non-zero scalar is a unit in the toy field
        rho_w_star = scale(c_star, spend["rho_w"], q)
        relaxed_head, relaxed_message = relation_holds(statement[index], rho_w_star,
                                                       matrix, vector, c_star, q)
        recovered = extraction_chain(members, index, spend, c_star, matrix, vector, q)
        check(f"relaxed extraction recovers the ledger coin ({label})",
              relaxed_head and relaxed_message and recovered["head_ok"]
              and recovered["message_ok"],
              f"c* = {c_star}: B_c rho_coin == t_0 and <b_c,rho_coin> + A == u")

    # (ii) negatives: each substitution must be refused.
    spend = honest_spend(members, index, rng, matrix, vector, q)
    statement = member_statement(members, spend["T0"], spend["t_prime"], tag, q)

    other = (index + 1 + rng.randrange(TOY_MEMBERS - 1)) % TOY_MEMBERS
    wrong_member = relation_holds(statement[other], spend["rho_w"], matrix, vector, 1, q)
    check("substituted member is refused", not (wrong_member[0] and wrong_member[1]),
          f"witness for member {index} checked against member {other}")

    matching = [j for j in range(TOY_MEMBERS)
                if all(relation_holds(statement[j], spend["rho_w"], matrix, vector, 1, q))]
    check("exactly one member matches the honest witness", matching == [index],
          f"matching indices = {matching}")

    bad_amount = (spend["amount"] + 1) % q
    bad_t_prime = (dot(vector, spend["pad"], q) + bad_amount) % q
    bad_statement = member_statement(members, spend["T0"], bad_t_prime, tag, q)
    bad_value = relation_holds(bad_statement[index], spend["rho_w"], matrix, vector, 1, q)
    check("substituted value is refused (unit c*)", not (bad_value[0] and bad_value[1]),
          "claiming A+1 while the coin opens to A: message equation fails")

    tampered_head = spend["T0"][:]
    tampered_head[0] = (tampered_head[0] + 1) % q
    bad_anchor = member_statement(members, tampered_head, spend["t_prime"], tag, q)
    tampered = relation_holds(bad_anchor[index], spend["rho_w"], matrix, vector, 1, q)
    check("tampered anchor is refused", not (tampered[0] and tampered[1]),
          "T_0 + e_0 breaks the coin-head equation")

    transplant = sub(members[other]["rho"], spend["pad"], q)
    moved = relation_holds(statement[index], transplant, matrix, vector, 1, q)
    check("commitment transplant is refused", not (moved[0] and moved[1]),
          f"opening member {other}'s coin cannot satisfy member {index}'s rows")

    # (iii) anonymity model: fresh pad vs the named-input alternative.
    fresh_statement = member_statement(members, spend["T0"], spend["t_prime"], tag, q)
    singles = named_member_indices(fresh_statement)
    ring_set = set(range(TOY_MEMBERS))
    check("one-of-ring: no member is singled out", singles == [],
          f"no member component is identically zero; plausible set = {len(ring_set)}")
    check("one-of-ring: anchors do not equal any member coin",
          all(spend["T0"] != member["t0"] for member in members)
          and all(spend["t_prime"] != member["u"] for member in members),
          "T_0 and t' are fresh values, not ledger coins")

    named_statement = member_statement(members, members[index]["t0"][:], members[index]["u"], tag, q)
    named_singles = named_member_indices(named_statement)
    check("named-input alternative is detectable", named_singles == [index],
          f"member {index}'s component is identically zero: effective set = "
          f"{len(named_singles)}")
    check("named-input alternative collapses the effective set",
          len(named_singles) == 1 and len(ring_set) == TOY_MEMBERS,
          f"named: {len(named_singles)} vs one-of-ring: {len(ring_set)}; "
          f"entropy {math.log2(len(named_singles)):.1f} vs {math.log2(len(ring_set)):.1f} bits")

    order = list(range(TOY_MEMBERS))
    rng.shuffle(order)
    permuted = [members[order[i]] for i in range(TOY_MEMBERS)]
    permuted_index = order.index(index)
    permuted_statement = member_statement(permuted, spend["T0"], spend["t_prime"], tag, q)
    permuted_ok = relation_holds(permuted_statement[permuted_index], spend["rho_w"],
                                 matrix, vector, 1, q)
    rows_match = all(permuted_statement[i]["head"] == fresh_statement[order[i]]["head"]
                     and permuted_statement[i]["msg"] == fresh_statement[order[i]]["msg"]
                     for i in range(TOY_MEMBERS))
    check("permuting the ring permutes the statement and keeps acceptance",
          permuted_ok[0] and permuted_ok[1] and rows_match
          and named_member_indices(permuted_statement) == [],
          f"signer at permuted index {permuted_index}; no member singled out")
    return {"members": members, "matrix": matrix, "vector": vector, "index": index,
            "spend": spend}


def run_zero_divisor_demo() -> None:
    """The c*-unit event: in a field it cannot happen; in Z_91 it can, visibly."""
    value = 40
    claimed = value + 13
    field_ok = (7 * (value - claimed)) % TOY_Q == 0
    composite_ok = (7 * (value - claimed)) % 91 == 0
    unit_inverse_exists = True
    try:
        pow(7, -1, 91)
    except ValueError:
        unit_inverse_exists = False
    check("zero-divisor c* admits an amount difference (toy Z_91)", composite_ok,
          "7*(v - (v+13)) = -91 = 0 mod 91 while the amounts differ")
    check("unit c* refuses the same difference (toy field)", not field_ok,
          "7*(v - (v+13)) != 0 mod 65537")
    check("a zero divisor has no inverse", not unit_inverse_exists,
          "pow(7, -1, 91) raises: division by c* is undefined, so extraction fails")


def run_toy_reopening_demo(rng: random.Random) -> None:
    """TOY ONLY: show that without a norm bound the coin re-opens to a different value.

    At the real parameters this is the CB-1 / M-SIS-with-target search.  The demonstration
    succeeding here is expected and is why the design's security is an assumption.
    """
    q = TOY_Q
    matrix, vector, members = build_toy_ring(rng, q, TOY_KAPPA_C, TOY_LAMBDA_C, 1)
    member = members[0]
    found = None
    for _attempt in range(50):
        kappa_c = len(matrix)
        lambda_c = len(vector)
        for free in range(lambda_c):
            columns = [j for j in range(lambda_c) if j != free]
            square = [[matrix[i][j] for j in columns] for i in range(kappa_c)]
            solution = gauss_solve(square, [(-matrix[i][free]) % q for i in range(kappa_c)], q)
            if solution is None:
                continue
            h = [0] * lambda_c
            h[free] = 1
            for position, column in enumerate(columns):
                h[column] = solution[position]
            if dot(vector, h, q):
                found = h
                break
        if found:
            break
        matrix, vector, members = build_toy_ring(rng, q, TOY_KAPPA_C, TOY_LAMBDA_C, 1)
        member = members[0]
    if found is None:
        print("   [SKIP] no kernel vector with non-zero functional found (unexpected here)")
        return
    functional = dot(vector, found, q)
    new_rho = [(a + b) % q for a, b in zip(member["rho"], found)]
    new_value = (member["v"] - functional) % q
    same_head = mat_vec(matrix, new_rho, q) == member["t0"]
    same_coin = (dot(vector, new_rho, q) + new_value) % q == member["u"]
    print("   [TOY]  the coin re-opens under a different value in the toy model:")
    print(f"          h in ker B_c with <b_c,h> = {functional};")
    print(f"          rho' = rho + h gives B_c rho' == t_0: {same_head};")
    print(f"          (rho', v - <b_c,h>) opens the same coin with a different value: {same_coin}.")
    print("          At real parameters finding such a short h is CB-1; the toy has no norm")
    print("          bound and a 16-bit field, so linear algebra finds it.  Expected, not a break.")


def main() -> int:
    root = Path(__file__).resolve().parents[2]

    run_dimension_checks()
    toy = run_toy_checks()
    run_zero_divisor_demo()

    print("Confidential V2 - coin-binding toy model")
    print("=" * 78)
    print("Construction: docs/CONFIDENTIAL-V2-COIN-BINDING.md (slot-0 note coin + fresh pad).")
    print("TOY MODEL, NOT A PROOF: scalars, 8 members, no norms, no commitments, no hashing.")
    print()

    print("1. Transcribed parameters (cross-checked against the tree when present)")
    print("-" * 78)
    for name, value in (
        ("q", Q), ("d", D), ("slots", SLOTS), ("k", K), ("k'", TAG_ROWS),
        ("kappa", KAPPA), ("lambda", LAMBDA), ("ell", ELL), ("depth", DEPTH),
        ("ring size", RING_SIZE), ("coin head rows", KAPPA_C),
        ("coin opening width", LAMBDA_C), ("MAX_ATOM_V2", MAX_ATOM_V2),
    ):
        print(f"   {name:22s} {value:,}")
    for line in cross_check_repo(root):
        print(f"   cross-check: {line}")
    print()

    print("2. Dimensions and counts of the construction (doc section 3.7)")
    print("-" * 78)
    for name, value in (
        ("matrix rows / relation", PER_RELATION_ROWS),
        ("witness components / relation", WITNESS_ONE),
        ("base masking width W_0 (one relation)", W0_ONE),
        ("transaction masking width W_0", TX_W0),
        ("opening blocks (4 coins)", PAD_BLOCKS),
        ("opening width W'", TX_OPEN),
        ("commitment components (2-in/2-out)", COMPONENTS),
        ("relations", RELATION_COUNT),
        ("beta checks", BETA_CHECKS),
        ("proof bytes (estimate)", PROOF_BYTES),
        ("ring statement bytes / input", RING_STATEMENT_BYTES),
    ):
        print(f"   {name:38s} {value:,}")
    print()

    print("3. Toy ring")
    print("-" * 78)
    members = toy["members"]
    print(f"   members: {len(members)}; coin key: {TOY_KAPPA_C} x {TOY_LAMBDA_C}; "
          f"field: Z_{TOY_Q} (prime)")
    print(f"   signer index: {toy['index']}; the toy member values are visible because this")
    print("   is a model, not a ledger.")
    print()

    print("4. Anonymity model")
    print("-" * 78)
    print("   one-of-ring  : no member carries a zero component, so the model's index filter")
    print("                  finds no one; the plausible set is the whole ring.")
    print("   named-input  : the rejected alternative does single out one member (see checks).")
    print()

    print("5. Checks")
    print("-" * 78)
    for name, ok, detail in CHECKS:
        print(f"   [{'PASS' if ok else 'FAIL'}] {name}")
        print(f"          {detail}")
    print()

    print("6. Toy demonstration (TOY ONLY; expected to succeed; not a break of the design)")
    print("-" * 78)
    run_toy_reopening_demo(random.Random(7))
    print()

    print("7. What this run does NOT establish")
    print("-" * 78)
    print("   - no soundness: CB-1 and the extraction extension A11 are assumptions;")
    print("   - no hiding: no commitments, norms or distributions are modelled;")
    print("   - no measurement: every byte figure is formula arithmetic from transcribed")
    print("     constants; the toy kernel is trivially searchable, which is why the binding")
    print("     is an assumption and not a consequence of the algebra;")
    print("   - the real two-relation composition (A9) is assumed, not modelled.")
    print()
    failed = [name for name, ok, _ in CHECKS if not ok]
    if failed:
        print(f"RESULT: {len(failed)} check(s) FAILED: {', '.join(failed)}")
        return 1
    print(f"RESULT: all {len(CHECKS)} expected checks behaved as stated.  Toy arithmetic only;")
    print("        no security, no soundness claim, no measurement.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
