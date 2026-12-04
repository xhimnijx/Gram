"""C-17 closing action, scaled analogue: compute Aut(L-perp(A)) for small module lattices.

The reopened C-17 item asks for the full isometry group of L-perp(A), which is infeasible at the real 1664-dimensional
instance. This experiment computes it exactly for scaled analogues with the same structure -- R_q = Z_q[X]/(X^n+1)
splitting into quartic slots (ord_2n(q) = 4), an l-column module over it, and the same q-ary kernel lattice -- using
Sage's Plesken-Souvignier automorphism enumeration, and compares the group order with the order-2n rotation T that the
argument assumes is the whole automorphism group.

Run in the estimator environment (WSL):
    MAMBA_ROOT_PREFIX=/opt/mamba /opt/bin/micromamba run -n est python experiments/c17_isometry_analogue.py
"""

from __future__ import annotations

import json
import os
import random

try:
    from sage.all import GF, ZZ, matrix
    from sage.modules.free_quadratic_module_integer_symmetric import IntegralLattice
except ImportError as error:  # pragma: no cover - environment guard
    raise SystemExit(f"this experiment needs SageMath: {error}")


def is_prime(number: int) -> bool:
    if number < 2:
        return False
    divisor = 2
    while divisor * divisor <= number:
        if number % divisor == 0:
            return False
        divisor += 1
    return True


def order_mod(base: int, modulus: int) -> int:
    value = base % modulus
    order = 1
    while value != 1:
        value = value * base % modulus
        order += 1
        if order > 4096:
            return -1
    return order


def pick_q(n: int) -> int:
    """A prime q with ord_{2n}(q) = 4: X^n+1 factors into quartics, as in the real ring."""
    for q in range(5, 20000):
        if is_prime(q) and order_mod(q, 2 * n) == 4:
            return q
    raise SystemExit(f"no suitable q for n={n}")


def mul_x(n: int, q: int, coefficients: list[int]) -> list[int]:
    """Coefficients of X * element modulo X^n + 1, modulo q."""
    out = [0] * n
    for index, value in enumerate(coefficients):
        if index + 1 < n:
            out[index + 1] = (out[index + 1] + value) % q
        else:
            out[0] = (out[0] - value) % q
    return out


def multiplication_matrix(n: int, q: int, element: list[int]) -> list[list[int]]:
    """M with coeff(element * x) = M @ coeff(x) for every x in R_q."""
    columns = []
    current = list(element)
    for _ in range(n):
        columns.append(current)
        current = mul_x(n, q, current)
    return [[columns[column][row] for column in range(n)] for row in range(n)]


def build_instance(n: int, q: int, rows: int, cols: int, seed: int):
    gf = GF(q)
    rng = random.Random(seed)
    coefficient = matrix(gf, rows * n, cols * n, 0)
    for row in range(rows):
        for column in range(cols):
            element = [rng.randrange(q) for _ in range(n)]
            component = matrix(gf, multiplication_matrix(n, q, element))
            for i in range(n):
                for j in range(n):
                    coefficient[row * n + i, column * n + j] = component[i, j]
    return coefficient


def lattice_basis(coefficient, q: int, size: int):
    kernel = coefficient.right_kernel().basis()
    generators = [[int(entry) for entry in vector] for vector in kernel]
    for index in range(size):
        row = [0] * size
        row[index] = q
        generators.append(row)
    stacked = matrix(ZZ, generators)
    hnf = stacked.hermite_form()
    basis = [list(hnf.row(index)) for index in range(hnf.nrows()) if any(hnf.row(index))]
    return basis


def analyse(n: int, q: int, rows: int, cols: int, seed: int) -> dict:
    coefficient = build_instance(n, q, rows, cols, seed)
    size = cols * n
    basis = lattice_basis(coefficient, q, size)
    if len(basis) != size:
        return {"n": n, "rows": rows, "cols": cols, "q": q, "seed": seed, "error": f"basis rank {len(basis)} != {size}"}
    gram = matrix(ZZ, [[sum(left[k] * right[k] for k in range(size)) for right in basis] for left in basis])
    automorphisms = IntegralLattice(gram).automorphisms()
    order = int(automorphisms.order())
    return {
        "n": n,
        "rows": rows,
        "cols": cols,
        "q": q,
        "seed": seed,
        "lattice_dim": size,
        "aut_order": order,
        "rotation_order": 2 * n,
        "aut_is_exactly_rotation": order == 2 * n,
    }


def main() -> int:
    cases = [
        (8, 1, 2),
        (8, 2, 3),
    ]
    if os.environ.get("C17_LARGE") == "1":
        cases += [(16, 1, 2), (16, 2, 3)]
    results = []
    for n, rows, cols in cases:
        q = pick_q(n)
        for seed in (1, 2, 3):
            result = analyse(n, q, rows, cols, seed)
            results.append(result)
            print(json.dumps(result), flush=True)
    print("SUMMARY")
    print(json.dumps(results, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
