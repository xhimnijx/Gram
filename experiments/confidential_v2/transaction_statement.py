#!/usr/bin/env python3
"""Executable toy *transaction*-level statement for Confidential V2: two relations, one transaction.

Companion to ``docs/CONFIDENTIAL-V2-COIN-BINDING.md`` section 3.7, ``docs/CONFIDENTIAL-V2-DESIGN.md``
section 3 and ``docs/CONFIDENTIAL-V2-MINT.md`` section 4, and the transaction-level successor of
``experiments/confidential_v2/statement.py`` (which models one relation).  It turns the 2-in/2-out
transaction layout into a structured Python object with named acceptance predicates, an honest toy
constructor (``prove_toy``), a checker (``verify_toy``) and the relaxed-``c*`` rewrite
(``relax_toy_transaction``), on exact integer arithmetic over a toy ring.

WHAT THIS IS
------------
The transaction statement of a Confidential V2 spend composed from two 24-row / 34-witness input
relations:

* **one relation** (coin-binding section 3.3): 24 rows = ``A`` (4) + ``A'`` (1) + ``B_c`` (18) +
  ``b_c`` (1); witness 34 = key secret (13) + shifted coin opening (21)::

      A   * s_i        = c*_i * P_iota                        ring membership
      A'  * s_i        = c*_i * T_i                           linkable tag
      B_c * rho_w_i    = c*_i * (t_{0,iota} - T_0,i)          coin head (18 rows)
      <b_c, rho_w_i>   = c*_i * (u_iota - t'_i)               coin message

  with ``rho_w_i = rho_iota_i - rho_tilde_i`` honestly;

* **the transaction relation (A9 -- ASSUMED, NOT PROVEN)**: the two 24-row relations are
  concatenated / stacked into one **48-row x 68-column** matrix over one shared **68-component
  witness = 2 x 34**, and the two relations' masked images are assumed to be committed by one
  proof.  The toy builds the stacked block-diagonal matrix and checks the 48 stacked linear
  equations; it does *not* model, and makes no claim about, the single SMILE proof that would
  have to carry them.  The composition is an assumption of the real construction
  (``docs/CONFIDENTIAL-V2-COIN-BINDING.md`` section 7 item 6), not a consequence of the algebra
  checked here.  See ``A9_DISCLOSURE``;

* **the transaction pieces the one-relation toy lacks**: the two input notes (distinct keys and
  distinct ledger coins), the two output coins derived from the proof anchors (the
  "derive, never accept" byte rule), the public fee, the two tag rows and their distinctness, the
  input relation stacking and the four pad blocks (4 x 21 = 84 opening components) that produce
  the four coins' anchors ``T_0,c = B_c * rho_tilde_c`` and ``t'_c = <b_c, rho_tilde_c> + A_c``;

* **the amount layer**: four committed amount messages ``A_c = v_c * e`` (slot 0), with::

      balance:  e*(A_in,1 + A_in,2 - A_out,1 - A_out,2 - fee*e) = 0
                plus the EXACT signed integer residual (it must be 0 as an integer);
      range:    e*(A_out,j - sum_i 2^i b_{j,i}) = 0 ;  b_{j,i}(b_{j,i} - 1) = 0
                per output, 30 planes each = 60 range rows (inputs are range-bounded by the
                range induction A10, assumed and NOT modelled here);

* **the documented counts** of section 3.7, reproduced by formula over the documented constants:
  2-in/2-out transaction 48 x 68, witness 68, four pad blocks / 84 opening components, transaction
  opening width ``z = 157`` (``W_0 = 73`` + 84 pads), commitment response ``z' = 68``, 60 range
  rows for two outputs, 204 commitment components (10 head + 48 matrix + 5 descent/aux + 4
  second-ring descent + 76 anchor + 60 range + 1 psi), 163,328 B proof and 408,320 B wire at
  2.5x.  The 1-in/1-out shape gives 24 rows, ``z' = 34``, ``z = 91`` (``W_0 = 49`` + 42 pads),
  30 range rows and 112 components (90,624 B proof).  These are **formula arithmetic**, not
  measurements;

* **the no-wrap shape rule** of ``docs/CONFIDENTIAL-V2-MINT.md`` section 4.2 in its exact form::

      n_in  * (MAX_ATOM_V2 - 1) < q     AND     (n_out + 1) * (MAX_ATOM_V2 - 1) < q

  evaluated both for the toy constants and for the documented real constants
  (``q = 4,294,966,337``, ``MAX_ATOM_V2 = 2^30``).  The fee is the ``+1`` on the negative side.

The toy ring is the one-relation toy's ring (the same integer-arithmetic conventions, copied here
so this module stays standalone): ``R_toy = F_q[X] / (X^d + 1)`` with ``d_toy = 4`` and
``q_toy = 65,537``, chosen so that ``X^4 + 1`` splits into four LINEAR slots over the toy field.
The real ring ``R_q = Z_q[X]/(X^128 + 1)`` splits into 32 quartic slots; the toy keeps the
product-of-fields structure (so the slot-0 CRT idempotent ``e`` and "unit in every slot" make
sense) but replaces quartic slots by scalars.  All checks are exact integer arithmetic modulo
``q_toy``; no floating point enters any check.  The toy value bound is ``max_atom_v2 = 2^12``
(downsized so balances fit ``q_toy`` and the no-wrap rule holds at toy scale) while the range
plane count is the documented structural 30; honest toy values simply have zero planes 12-29.
Because ``q_toy = 65,537 < 2^30``, the 30-plane congruence alone would not be exact at toy scale,
so the toy range predicate *additionally* checks the exact integer decomposition and the exact
integer balance residual -- the two places where the real parameters (``2^30 - 1 < q`` and the
no-wrap rule) make the congruence exact for the real verifier.

WHAT THIS IS NOT -- no claim of any kind
---------------------------------------
This is **not** a proof, a prover, a verifier, a measurement, a parameter estimate or a security
test.  It builds no BDLOP commitment, hashes nothing, samples no Gaussian, models no norms, no
Fiat-Shamir transcript and no SMILE recursion.  There are no lattices and no dimensions beyond a
toy ring degree.  A green run means the *equations as written* are algebraically self-consistent
at toy scale and that the negative mutations named in ``test_transaction_statement.py`` are
refused -- nothing more.  Nothing printed or asserted here may be quoted as a soundness, privacy,
anonymity or security result.

LABELLED ASSUMPTIONS (none of these is checked here)
----------------------------------------------------
A9        The two-relation one-proof composition is **assumed, not modelled**.  The toy stacks the
          two 24-row relations into a 48-row matrix over a shared 68-component witness and checks
          that stack; it does not implement the single SMILE proof over the stacked rows, and the
          paper's Fig. 8 recursion covers one relation only.  ``A9_ASSUMED = True``,
          ``A9_COMPOSITION_PROVEN = False`` and ``A9_DISCLOSURE`` say so in the code, and the
          self-report prints it.
A3 / A11  SMILE knowledge soundness and its extension to the block/pad witness: the real verifier
          never sees ``s, rho_iota, rho_tilde, A``; an extractor is assumed to produce
          ``(s*, rho_w*)`` with ``M * w* = c* * E_iota`` (relaxed by a challenge difference
          ``c*``) and the exact commitment opening.  The toy verifier is handed the witness and
          checks the relation directly; ``prove_toy`` exposes the pad openings so the exact
          commitment equations can be checked in the open.
A8 / CB-1 The short-kernel-target binding assumption (coin-binding section 4.2) is NOT checked.
          The toy hash-free kernel is trivially searchable, which is why the binding is an
          assumption, not a consequence of the algebra.
c*-UNIT   The extracted relaxation ``c*`` must be a unit in every slot.  The toy checks the unit
          condition on the values it is given; it cannot model the challenge-space distribution.
A6 / A10  Alpha/beta slot accounting for the 60 range checks is assumed; the toy checks
          ``b^2 = b`` slot-wise directly.  Input range by induction is assumed and NOT modelled:
          the toy range-proves outputs only.
FS/NORMS  Fiat-Shamir, rejection sampling, commitment hiding/binding, Gaussian widths and
          response norms are not modelled at all.

Standard library only; no import from ``radix_core`` or from ``statement.py`` (the conventions are
reused, the module is standalone).  Run from the repository root::

    python experiments/confidential_v2/transaction_statement.py

The tests live in ``experiments/confidential_v2/test_transaction_statement.py``.
"""

from __future__ import annotations

import dataclasses
import enum
import functools
import random
import sys

RingElem = tuple[int, ...]          # one ring element: degree coefficients, mod q_toy
RingVec = tuple[RingElem, ...]      # a vector of ring elements
RingMatrix = tuple[RingVec, ...]    # rows of ring elements


# --------------------------------------------------------------------------------------
# 1. Documented reference constants (documentation only) and the labelled assumptions.
#    The layout widths are the documented STRUCTURAL values (not downsized); the arithmetic
#    constants q_toy / d_toy / max_atom_v2 are the toy downsizing.  ``test_...`` cross-checks
#    the documented size numbers against the formulas.
# --------------------------------------------------------------------------------------

REAL_Q = 4_294_966_337            # real modulus q = PROTOTYPE_MODULUS (prime)
REAL_D = 128                      # real ring degree, X^128 + 1
REAL_SLOTS = 32                   # real quartic CRT slots, R_q ~ prod F_{q^4}
REAL_RING_SIZE = 1_024            # real ring size SLOTS ** DEPTH
REAL_KAPPA = 10                   # challenge dim / BDLOP head rows
REAL_LAMBDA = 10                  # masking dim
REAL_DEPTH = 2                    # tensor depth
REAL_KEY_ROWS = 4                 # real key rows of A (MATRIX_ROWS)
REAL_KEY_WIDTH = 13               # real key-secret width (MATRIX_COLS = ELL)
REAL_TAG_ROWS = 1                 # real tag rows of A'
REAL_COIN_HEAD_ROWS = 18          # kappa_c: real B_c rows of the note coin
REAL_COIN_WIDTH = 21              # lambda_c: real note-coin opening width
REAL_MAX_ATOM_V2 = 1 << 30        # proposed V2 amount bound 2^30
REAL_RANGE_PLANES = 30            # real slot-0 bit planes per amount
REAL_MAX_INPUTS = 2               # recommended MAX_INPUTS_V2
REAL_MAX_OUTPUTS = 2              # recommended MAX_OUTPUTS_V2
REAL_WIRE_FACTOR = 2.5            # docs/PROOF-BUDGET.md measured JSON/hex growth, lower end
REAL_RELATION_ROWS = REAL_KEY_ROWS + REAL_TAG_ROWS + REAL_COIN_HEAD_ROWS + 1   # 24
REAL_RELATION_WITNESS = REAL_KEY_WIDTH + REAL_COIN_WIDTH                       # 34

#: Documented byte widths of the REAL layout (structural; the toy does not downsize them).
FULL_ELEMENT = 4 * REAL_D          # 512 B per full R_q element
BOUNDED_COMPONENT = 2 * REAL_D     # 256 B per bounded response component
CHALLENGE_BYTES = REAL_D           # 128 B per ternary challenge

#: The documented coin-binding section 3.7 numbers for the canonical 2-in/2-out shape.
#: The toy's ``transaction_layout`` must reproduce every one of them by formula.
DOCUMENTED_2IN2OUT: dict[str, int] = {
    "inputs": 2,
    "outputs": 2,
    "relation_rows": 24,
    "relation_witness": 34,
    "rows": 48,
    "columns": 68,
    "witness": 68,
    "pads": 84,
    "z_width": 157,
    "z_prime_width": 68,
    "amount_slots": 4,
    "range_rows": 60,
    "range_relations": 2,
    "components": 204,
    "proof_bytes": 163_328,
    "wire_bytes": 408_320,
}

#: A9 is ASSUMED, not modelled and not proven.  These three symbols are the machine-readable
#: marker; ``A9_DISCLOSURE`` is the human-readable statement of what the composition covers.
A9_ASSUMED = True
A9_COMPOSITION_PROVEN = False
A9_DISCLOSURE = (
    "A9 (assumed, not modelled, not proven): the two 24-row / 34-witness input relations are "
    "composed by concatenation/stacking into one 48-row / 68-column transaction relation over a "
    "single shared 68-component witness (= 2 x 34), and their masked images are assumed to be "
    "committed by one SMILE proof. The toy checks only the stacked linear equations: it builds "
    "the block-diagonal 48x68 matrix and verifies that both 24-row blocks accept. It does not "
    "implement the one-proof composition (the paper's Fig. 8 recursion covers a single relation), "
    "does not model the challenge/response coupling of such a proof, and therefore makes no claim "
    "that the real composition is sound. See docs/CONFIDENTIAL-V2-COIN-BINDING.md section 7 "
    "item 6 and docs/CONFIDENTIAL-V2-DESIGN.md section 3.3."
)

#: The labelled assumptions of the module.  A green toy run checks none of them.
ASSUMPTIONS: tuple[str, ...] = (
    "A9: the two-relation, one-witness composition is ASSUMED, not proven (see A9_DISCLOSURE).",
    "A3/A11: SMILE knowledge soundness and its extension to the block/pad witness are assumed; "
    "the toy verifier is handed the extracted witness and checks it directly.",
    "A8/CB-1: the short-kernel-target coin binding is assumed; the toy hash-free kernel is "
    "trivially searchable, which is exactly why this is an assumption.",
    "A6/A10: the alpha/beta accounting of the 60 range planes and the input range induction into "
    "the transaction are assumed; the toy range-proves outputs only.",
    "Parameters and sizes: every count and byte figure is formula arithmetic over documented "
    "constants -- not a measurement, not an estimate of runtime or security.",
    "No security claim of any kind: nothing here is a soundness, privacy, anonymity or "
    "parameter-security result.",
)


# --------------------------------------------------------------------------------------
# 2. Toy ring arithmetic.  R_toy = F_q[X]/(X^d + 1), d a power of two, chosen so that
#    X^d + 1 splits into d linear factors over F_q (the real ring splits into 32 QUARTIC
#    factors; the toy keeps the product-of-fields structure with scalar slots).
#
#    The code below is the same toy-ring construction as ``statement.py`` (reused convention,
#    copied rather than imported so this module is standalone).
# --------------------------------------------------------------------------------------

def _is_prime(n: int) -> bool:
    """Deterministic trial-division primality test (toy q is small)."""
    if n < 2:
        return False
    if n % 2 == 0:
        return n == 2
    divisor = 3
    while divisor * divisor <= n:
        if n % divisor == 0:
            return False
        divisor += 2
    return True


def _eval_poly(coefficients: tuple[int, ...], x: int, q: int) -> int:
    """Evaluate an ascending-coefficient polynomial at x in F_q (Horner)."""
    value = 0
    for coefficient in reversed(coefficients):
        value = (value * x + coefficient) % q
    return value


def _div_poly_by_linear(coefficients: tuple[int, ...], root: int, q: int) -> tuple[int, ...]:
    """Divide an ascending-coefficient polynomial by (X - root), returning the quotient."""
    degree = len(coefficients) - 1
    descending = list(reversed(coefficients))
    quotient_desc = [descending[0] % q]
    for index in range(1, degree):
        quotient_desc.append((descending[index] + quotient_desc[-1] * root) % q)
    return tuple(reversed(quotient_desc))


class ToyRing:
    """The toy ring F_q[X]/(X^d + 1) with an explicit linear-slot CRT.

    Toy only: ``q`` is a small prime and ``d`` a power of two such that ``X^d + 1`` splits
    into ``d`` linear factors over F_q.  Elements are ascending coefficient tuples; slot
    values are the evaluations at the d roots of ``X^d + 1``.  No norm, distribution or
    security property is modelled: "short" here only means small integer coefficients.
    """

    def __init__(self, q: int, degree: int) -> None:
        if not _is_prime(q):
            raise ValueError(f"toy ring modulus must be prime, got {q!r}")
        if degree < 2 or degree & (degree - 1):
            raise ValueError(f"toy ring degree must be a power of two >= 2, got {degree!r}")
        base = next((x for x in range(2, q) if pow(x, degree, q) == q - 1), None)
        if base is None:
            raise ValueError(
                f"X^{degree} + 1 does not split into linear factors over F_{q}; "
                "the toy ring requires a splitting modulus (the real R_q splits into "
                "32 QUARTIC factors, which this scalar-slot toy cannot represent)"
            )
        roots = tuple(pow(base, 2 * index + 1, q) for index in range(degree))
        if len(set(roots)) != degree:
            raise ValueError(f"failed to build {degree} distinct roots of X^{degree}+1")
        self.q = q
        self.degree = degree
        self.roots = roots
        self.zero: RingElem = (0,) * degree
        self.one: RingElem = (1,) + (0,) * (degree - 1)
        self._idempotents = tuple(self._idempotent_coefficients(root) for root in roots)
        for k, idempotent in enumerate(self._idempotents):
            expected = tuple(1 if j == k else 0 for j in range(degree))
            if self.slots(idempotent) != expected:
                raise AssertionError(f"toy CRT idempotent {k} is inconsistent")
        if any(sum(self._idempotents[j][i] for j in range(degree)) % q != self.one[i]
               for i in range(degree)):
            raise AssertionError("toy CRT idempotents do not sum to one")

    # -- construction ------------------------------------------------------------------
    def _idempotent_coefficients(self, root: int) -> RingElem:
        """Coefficients of the CRT idempotent for `root` (Lagrange basis polynomial)."""
        modulus_poly = (1,) + (0,) * (self.degree - 1) + (1,)  # X^d + 1, ascending
        quotient = _div_poly_by_linear(modulus_poly, root, self.q)
        denominator = _eval_poly(quotient, root, self.q)
        if denominator == 0:
            raise AssertionError("X^d + 1 has a repeated root in the toy ring")
        inverse = pow(denominator, -1, self.q)
        return tuple((coefficient * inverse) % self.q for coefficient in quotient)

    def element(self, coefficients) -> RingElem:
        if len(coefficients) != self.degree:
            raise ValueError(f"expected {self.degree} coefficients, got {len(coefficients)}")
        return tuple(int(coefficient) % self.q for coefficient in coefficients)

    def constant(self, value: int) -> RingElem:
        """The constant polynomial ``value`` (all slots equal value)."""
        return (int(value) % self.q,) + (0,) * (self.degree - 1)

    def amount_element(self, value: int) -> RingElem:
        """The slot-0 amount message ``value * e``: slot 0 = value, all other slots 0."""
        return self.from_slots((int(value) % self.q,) + (0,) * (self.degree - 1))

    def from_slots(self, values) -> RingElem:
        if len(values) != self.degree:
            raise ValueError(f"expected {self.degree} slot values, got {len(values)}")
        result = [0] * self.degree
        for slot, value in enumerate(values):
            coefficient = int(value) % self.q
            if coefficient == 0:
                continue
            idempotent = self._idempotents[slot]
            for index in range(self.degree):
                result[index] = (result[index] + coefficient * idempotent[index]) % self.q
        return tuple(result)

    def slots(self, element: RingElem) -> tuple[int, ...]:
        return tuple(_eval_poly(element, root, self.q) for root in self.roots)

    def idempotent(self, slot: int = 0) -> RingElem:
        return self._idempotents[slot]

    def random_element(self, rng: random.Random) -> RingElem:
        return tuple(rng.randrange(self.q) for _ in range(self.degree))

    def random_short(self, rng: random.Random, bound: int = 2) -> RingElem:
        """Toy 'short' element: small integer coefficients (NO norm bound is modelled)."""
        return tuple(rng.randint(-bound, bound) % self.q for _ in range(self.degree))

    # -- arithmetic --------------------------------------------------------------------
    def add(self, left: RingElem, right: RingElem) -> RingElem:
        return tuple((a + b) % self.q for a, b in zip(left, right))

    def sub(self, left: RingElem, right: RingElem) -> RingElem:
        return tuple((a - b) % self.q for a, b in zip(left, right))

    def scale_int(self, scalar: int, value: RingElem) -> RingElem:
        """Multiply by an integer scalar (a ring element and its integer multiple agree)."""
        return tuple((scalar * a) % self.q for a in value)

    def mul(self, left: RingElem, right: RingElem) -> RingElem:
        """Negacyclic multiplication modulo X^degree + 1 over F_q."""
        degree = self.degree
        result = [0] * degree
        for i, a in enumerate(left):
            if a == 0:
                continue
            for j, b in enumerate(right):
                if b == 0:
                    continue
                index = i + j
                if index < degree:
                    result[index] = (result[index] + a * b) % self.q
                else:
                    result[index - degree] = (result[index - degree] - a * b) % self.q
        return tuple(result)

    def is_zero(self, value: RingElem) -> bool:
        return all(coefficient == 0 for coefficient in value)

    def is_unit(self, value: RingElem) -> bool:
        """A toy ring element is a unit iff it is non-zero in every CRT slot."""
        return all(slot != 0 for slot in self.slots(value))

    def inv(self, value: RingElem) -> RingElem:
        slot_values = self.slots(value)
        if any(slot == 0 for slot in slot_values):
            raise ValueError("toy ring element is not a unit (zero slot): no inverse")
        return self.from_slots(tuple(pow(slot, -1, self.q) for slot in slot_values))

    # -- vectors and matrices ----------------------------------------------------------
    def vec_zero(self, count: int) -> RingVec:
        return tuple(self.zero for _ in range(count))

    def vec_add(self, left: RingVec, right: RingVec) -> RingVec:
        return tuple(self.add(a, b) for a, b in zip(left, right))

    def vec_sub(self, left: RingVec, right: RingVec) -> RingVec:
        return tuple(self.sub(a, b) for a, b in zip(left, right))

    def vec_scale(self, scalar: RingElem, vector: RingVec) -> RingVec:
        """Component-wise ring multiplication by a ring element (the c* relaxation)."""
        return tuple(self.mul(scalar, value) for value in vector)

    def vec_eq(self, left: RingVec, right: RingVec) -> bool:
        return len(left) == len(right) and all(a == b for a, b in zip(left, right))

    def dot(self, row: RingVec, vector: RingVec) -> RingElem:
        total = self.zero
        for left, right in zip(row, vector):
            total = self.add(total, self.mul(left, right))
        return total

    def mat_vec(self, matrix: RingMatrix, vector: RingVec) -> RingVec:
        return tuple(self.dot(row, vector) for row in matrix)

    # -- diagnostics -------------------------------------------------------------------
    def self_check(self) -> tuple[tuple[str, bool, str], ...]:
        """Cheap CRT/multiplication consistency checks; returns (name, ok, detail) rows."""
        q, degree = self.q, self.degree
        checks: list[tuple[str, bool, str]] = []
        checks.append(("toy roots distinct", len(set(self.roots)) == degree,
                       f"roots = {self.roots}"))
        checks.append(("toy roots satisfy X^d + 1 = 0",
                       all(pow(root, degree, q) == q - 1 for root in self.roots),
                       f"X^{degree} + 1 = 0 at every toy root"))
        sample = tuple((index + 3) % q for index in range(degree))
        checks.append(("CRT round-trip", self.from_slots(self.slots(sample)) == sample,
                       "from_slots(slots(x)) == x"))
        other = tuple((5 * index + 1) % q for index in range(degree))
        checks.append(("toy multiplication is commutative",
                       self.mul(sample, other) == self.mul(other, sample),
                       "a*b == b*a in the negacyclic toy ring"))
        checks.append(("toy multiplication is slot-wise",
                       self.slots(self.mul(sample, other)) == tuple(
                           (a * b) % q for a, b in zip(self.slots(sample),
                                                       self.slots(other))),
                       "slots(a*b) == slots(a)*slots(b) per slot"))
        unit = self.from_slots(tuple(index + 1 for index in range(degree)))
        checks.append(("toy inverse",
                       self.is_unit(unit) and self.mul(unit, self.inv(unit)) == self.one,
                       "a unit has an inverse in the toy ring"))
        return tuple(checks)


@functools.lru_cache(maxsize=None)
def toy_ring(q: int, degree: int) -> ToyRing:
    """Cached construction of the toy ring for (q, degree)."""
    return ToyRing(q, degree)


# --------------------------------------------------------------------------------------
# 3. Transaction parameters, the documented size arithmetic, and the no-wrap rule.
# --------------------------------------------------------------------------------------

def no_wrap_holds(q: int, max_atom_v2: int, n_in: int, n_out: int) -> bool:
    """The exact no-wrap inequality of docs/CONFIDENTIAL-V2-MINT.md section 4.2.

    With every amount and the fee in ``[0, MAX_ATOM_V2)`` the balance congruence forces the
    integer difference to be zero only if::

        n_in  * (MAX_ATOM_V2 - 1) < q           (largest positive residual)
        (n_out + 1) * (MAX_ATOM_V2 - 1) < q     (largest negative residual; the fee is +1)

    ``fee`` is not a separate argument because the design's inequality folds it into
    ``n_out + 1``.  This is a shape/parameter rule, not a proof: it assumes amounts are
    bounded, which is the output range proof (A6) plus the input range induction (A10, both
    assumed, not modelled).  Toy arithmetic only; no security property is claimed.
    """
    if min(n_in, n_out, q, max_atom_v2) < 0:
        raise ValueError("no-wrap inputs must be non-negative")
    return (n_in * (max_atom_v2 - 1) < q
            and (n_out + 1) * (max_atom_v2 - 1) < q)


def real_no_wrap_holds(n_in: int, n_out: int) -> bool:
    """The mint-doc rule at the documented real constants (q = 4,294,966,337, M = 2^30)."""
    return no_wrap_holds(REAL_Q, REAL_MAX_ATOM_V2, n_in, n_out)


@dataclasses.dataclass(frozen=True)
class TransactionParams:
    """Toy parameters for one transaction statement.  Every field is documented or toy.

    The STRUCTURAL fields (one relation's block sizes and width, the challenge/masking
    dimensions, tensor depth and the documented byte widths) are transcribed from the design
    and are NOT downsized, so the 24 x 34 / 48 x 68 / 204-component arithmetic is meaningful.
    The ARITHMETIC fields (``q_toy``, ``d_toy``, ``max_atom_v2``) are downsized for a fast
    standard-library toy.  ``n_inputs`` / ``n_outputs`` are the transaction shape and are
    bounded by ``max_inputs`` / ``max_outputs`` (the recommended 2-in/2-out caps).

    ``range_bits`` is the documented structural plane count (30 per output) while
    ``max_atom_v2`` is the toy value bound (2^12, so that balances fit ``q_toy`` and the
    no-wrap inequality holds at toy scale).  Honest toy values use only the low planes; the
    toy range predicate checks both the field congruence and the exact integer decomposition
    (the real verifier relies on ``2^30 - 1 < q`` for exactness, which the toy modulus cannot
    provide).  This decoupling is a toy modelling choice, labelled as such.
    """

    #: TOY prime modulus.  Real q = 4,294,966,337 (REAL_Q).  Chosen so X^4 + 1 splits.
    q_toy: int = 65_537
    #: TOY ring degree (X^4 + 1).  Real degree is 128 with 32 quartic slots (REAL_D).
    d_toy: int = 4
    #: Transaction shape (documented canonical shape is 2-in/2-out).
    n_inputs: int = 2
    n_outputs: int = 2
    #: Recommended real caps MAX_INPUTS_V2 / MAX_OUTPUTS_V2 (mint doc section 4.2).
    max_inputs: int = 2
    max_outputs: int = 2
    #: TOY amount bound 2^12.  Real MAX_ATOM_V2 = 2^30 (REAL_MAX_ATOM_V2).
    max_atom_v2: int = 1 << 12
    #: Structural bit planes per output amount (documented real count 30).
    range_bits: int = 30
    #: Structural widths transcribed from the design (not downsized).
    key_rows: int = 4                 # A rows
    key_width: int = 13               # s width (ELL)
    tag_rows: int = 1                 # A' rows
    coin_head_rows: int = 18          # B_c rows
    coin_width: int = 21              # rho width (lambda_c)
    challenge_dim: int = 10           # kappa
    masking_dim: int = 10             # lambda
    depth: int = 2                    # tensor depth m
    #: Wire envelope factor of docs/PROOF-BUDGET.md (2.5x); formula arithmetic only.
    wire_factor: float = REAL_WIRE_FACTOR

    def __post_init__(self) -> None:
        if not _is_prime(self.q_toy):
            raise ValueError(f"q_toy must be a prime (toy field), got {self.q_toy!r}")
        if self.d_toy < 2 or self.d_toy & (self.d_toy - 1):
            raise ValueError(f"d_toy must be a power of two >= 2, got {self.d_toy!r}")
        if not 1 <= self.n_inputs <= self.max_inputs:
            raise ValueError(f"n_inputs must be in [1, {self.max_inputs}], got {self.n_inputs!r}")
        if not 1 <= self.n_outputs <= self.max_outputs:
            raise ValueError(f"n_outputs must be in [1, {self.max_outputs}], "
                             f"got {self.n_outputs!r}")
        if self.max_inputs < 1 or self.max_outputs < 1:
            raise ValueError("count caps must be positive")
        if self.range_bits < 1 or self.max_atom_v2 < 2:
            raise ValueError("range_bits must be >= 1 and max_atom_v2 >= 2")
        if self.max_atom_v2 > (1 << self.range_bits):
            raise ValueError("max_atom_v2 must fit the documented range planes")
        if self.max_atom_v2 > self.q_toy:
            raise ValueError("max_atom_v2 must not exceed q_toy")
        if min(self.key_rows, self.key_width, self.tag_rows, self.coin_head_rows,
               self.coin_width, self.challenge_dim, self.masking_dim, self.depth) < 1:
            raise ValueError("structural widths must be positive")
        if not self.wire_factor > 0:
            raise ValueError("wire_factor must be positive")
        # Fail early if the toy ring cannot be built for these two constants.
        toy_ring(self.q_toy, self.d_toy)

    @classmethod
    def toy(cls, *, n_inputs: int = 2, n_outputs: int = 2) -> "TransactionParams":
        """The canonical toy parameter set (2-in/2-out by default; tests use 1-in/1-out too)."""
        return cls(n_inputs=n_inputs, n_outputs=n_outputs)

    def ring(self) -> ToyRing:
        return toy_ring(self.q_toy, self.d_toy)

    def layout(self) -> "TransactionSizes":
        return transaction_layout(self)

    # -- the documented counts, as properties of the parameter set ---------------------
    @property
    def relation_rows(self) -> int:
        return self.layout().relation_rows

    @property
    def relation_witness(self) -> int:
        return self.layout().relation_witness

    @property
    def tx_rows(self) -> int:
        return self.layout().rows

    @property
    def tx_columns(self) -> int:
        return self.layout().columns

    @property
    def tx_witness(self) -> int:
        return self.layout().witness

    @property
    def pad_blocks(self) -> int:
        return self.layout().pads

    @property
    def z_width(self) -> int:
        return self.layout().z_width

    @property
    def z_prime_width(self) -> int:
        return self.layout().z_prime_width

    @property
    def range_rows(self) -> int:
        return self.layout().range_rows

    @property
    def commitment_components(self) -> int:
        return self.layout().components

    @property
    def proof_bytes(self) -> int:
        return self.layout().proof_bytes

    @property
    def wire_bytes(self) -> int:
        return self.layout().wire_bytes

    def describe(self) -> dict:
        """The documented transaction counts, as reported by the self-test."""
        layout = self.layout()
        return {
            "inputs": self.n_inputs,
            "outputs": self.n_outputs,
            "relation_shape": (layout.relation_rows, layout.relation_witness),
            "transaction_shape": (layout.rows, layout.columns),
            "witness": layout.witness,
            "pad_blocks": layout.pads,
            "z_width": layout.z_width,
            "z_prime_width": layout.z_prime_width,
            "range_rows": layout.range_rows,
            "components": layout.components,
            "proof_bytes": layout.proof_bytes,
            "wire_bytes": layout.wire_bytes,
            "wire_factor": self.wire_factor,
        }


@dataclasses.dataclass(frozen=True)
class TransactionSizes:
    """The documented size/count layout of one transaction shape (formula arithmetic).

    Both the relation level (``24 x 34`` for the adopted shape) and the transaction level
    (``48 x 68``, witness 68, pads 84, ``z = 157``, ``z' = 68``, 60 range rows, 204
    components, 163,328 B proof, 408,320 B wire) are derived here from the parameter
    constants; the numbers are the coin-binding section 3.7 arithmetic, NOT measurements.
    """

    inputs: int
    outputs: int
    relation_rows: int
    relation_witness: int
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
    proof_bytes: int
    wire_bytes: int

    def describe(self) -> dict:
        return dataclasses.asdict(self)


@functools.lru_cache(maxsize=None)
def transaction_layout(params: TransactionParams) -> TransactionSizes:
    """The documented transaction arithmetic of coin-binding section 3.7, by formula.

    Formula arithmetic only: ``FULL_ELEMENT`` / ``BOUNDED_COMPONENT`` / ``CHALLENGE_BYTES``
    are the documented real byte widths (structural, not downsized), so the canonical shape
    reproduces 204 components, 163,328 B proof and 408,320 B wire exactly.  ``pads`` is one
    21-component pad block per coin (``n_coins * lambda_c``): 84 for 2-in/2-out and 42 for
    1-in/1-out, which matches the documented ``z`` = 157 / 91; for the documented square
    shapes this equals the ``2 * inputs * lambda_c`` form used by the real-layout module.
    """
    relation_rows = params.key_rows + params.tag_rows + params.coin_head_rows + 1
    relation_witness = params.key_width + params.coin_width
    n_coins = params.n_inputs + params.n_outputs
    rows = relation_rows * params.n_inputs
    columns = relation_witness * params.n_inputs
    witness = relation_witness * params.n_inputs
    z_base = (params.challenge_dim + params.masking_dim + rows
              + 2 * params.depth + 1)
    pads = n_coins * params.coin_width
    z_width = z_base + pads
    z_prime_width = witness
    amount_slots = n_coins
    range_rows = params.range_bits * params.n_outputs
    range_relations = params.n_outputs
    components = (params.challenge_dim + rows + (2 * params.depth + 1)
                  + 2 * params.depth + n_coins * (params.coin_head_rows + 1)
                  + range_rows + 1)
    proof_bytes = (components * FULL_ELEMENT
                   + (witness + z_width) * BOUNDED_COMPONENT
                   + 2 * FULL_ELEMENT
                   + 2 * CHALLENGE_BYTES)
    wire_bytes = int(round(proof_bytes * params.wire_factor))
    return TransactionSizes(
        inputs=params.n_inputs,
        outputs=params.n_outputs,
        relation_rows=relation_rows,
        relation_witness=relation_witness,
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
        proof_bytes=proof_bytes,
        wire_bytes=wire_bytes,
    )


# --------------------------------------------------------------------------------------
# 4. Toy matrices: one relation (24 x 34) and the stacked transaction matrix (48 x 68).
# --------------------------------------------------------------------------------------

@dataclasses.dataclass(frozen=True)
class ToyMatrices:
    """The toy public matrices (deterministic in the structural parameters; not real).

    ``A`` (key_rows x key_width), ``A_tag`` (tag_rows x key_width), ``B_c``
    (coin_head_rows x coin_width) and ``b_c`` (1 x coin_width).
    """

    A: RingMatrix
    A_tag: RingMatrix
    B_c: RingMatrix
    b_c: RingMatrix


def _random_matrix(rng: random.Random, ring: ToyRing, rows: int,
                   columns: int) -> RingMatrix:
    return tuple(tuple(ring.random_element(rng) for _ in range(columns))
                 for _ in range(rows))


@functools.lru_cache(maxsize=None)
def toy_matrices(params: TransactionParams) -> ToyMatrices:
    """Deterministic toy matrices for the structural parameters.  Not the real matrices.

    The seed deliberately excludes the transaction shape and arithmetic constants, so the
    1-in/1-out and 2-in/2-out toys share the same matrices (as the real design shares ``A``,
    ``A'`` and the coin key across shapes).
    """
    ring = params.ring()
    rng = random.Random(
        f"radix/confidential-v2/transaction-toy-matrices/{params.q_toy}/{params.d_toy}/"
        f"{params.key_rows}/{params.key_width}/{params.tag_rows}/"
        f"{params.coin_head_rows}/{params.coin_width}"
    )
    return ToyMatrices(
        A=_random_matrix(rng, ring, params.key_rows, params.key_width),
        A_tag=_random_matrix(rng, ring, params.tag_rows, params.key_width),
        B_c=_random_matrix(rng, ring, params.coin_head_rows, params.coin_width),
        b_c=_random_matrix(rng, ring, 1, params.coin_width),
    )


def relation_blocks(params: TransactionParams) -> tuple[tuple[str, int], ...]:
    """(name, row count) of the per-input relation, in matrix order; 24 rows in total."""
    return (
        ("A (ring membership)", params.key_rows),
        ("A' (linkable tag)", params.tag_rows),
        ("B_c (coin head)", params.coin_head_rows),
        ("b_c (coin message)", 1),
    )


def relation_row_count(params: TransactionParams) -> int:
    return sum(rows for _name, rows in relation_blocks(params))


def relation_witness_width(params: TransactionParams) -> int:
    return params.key_width + params.coin_width


@functools.lru_cache(maxsize=None)
def relation_matrix(params: TransactionParams) -> RingMatrix:
    """The 24-row x 34-column relation matrix ``M`` of coin-binding section 3.3::

        [ A   | 0    ]   4 rows
        [ A'  | 0    ]   1 row
        [ 0   | B_c  ]   18 rows
        [ 0   | b_c  ]   1 row
    """
    ring = params.ring()
    zero = ring.zero
    matrices = toy_matrices(params)
    rows: list[RingVec] = []
    for row in matrices.A:
        rows.append(tuple(row) + (zero,) * params.coin_width)
    for row in matrices.A_tag:
        rows.append(tuple(row) + (zero,) * params.coin_width)
    for row in matrices.B_c:
        rows.append((zero,) * params.key_width + tuple(row))
    rows.append((zero,) * params.key_width + tuple(matrices.b_c[0]))
    return tuple(rows)


@functools.lru_cache(maxsize=None)
def transaction_matrix(params: TransactionParams) -> RingMatrix:
    """The stacked transaction matrix: two 24-row relations over one shared 68-witness.

    This is the *composition as concatenation/stacking* the task is about (A9 is assumed):
    the matrix is block diagonal, ``diag(M, M)``, with ``M`` the 24 x 34 relation matrix, so
    each relation acts on its own 34-component witness block and leaves the other block zero.
    The toy then checks that the 48-row stacked system accepts.  This is a row-wise stacking
    of two linear systems, NOT a proof that one SMILE instance over the stack is sound.
    """
    relation = relation_matrix(params)
    relation_rows = len(relation)
    relation_columns = len(relation[0])
    columns = relation_columns * params.n_inputs
    zero = params.ring().zero
    rows: list[RingVec] = []
    for block_index in range(params.n_inputs):
        start = block_index * relation_columns
        stop = start + relation_columns
        for row in relation:
            full = [zero] * columns
            full[start:stop] = list(row)
            rows.append(tuple(full))
    return tuple(rows)


# --------------------------------------------------------------------------------------
# 5. Statement and proof-side data classes.
# --------------------------------------------------------------------------------------

@dataclasses.dataclass(frozen=True)
class NoteCoin:
    """The ledger note coin ``C = (t_0, u)`` (the coin-binding doc's ``(t_0, u)`` pair)."""

    t_0: RingVec
    u: RingElem


@dataclasses.dataclass(frozen=True)
class InputNote:
    """One input's ledger note: the ring key ``P_iota = A * s`` and the coin ``(t_0, u)``."""

    key: RingVec
    coin: NoteCoin


@dataclasses.dataclass(frozen=True)
class RelationWitness:
    """One input relation's 34-component witness ``(s, rho_w)``: 13 key + 21 coin opening.

    Honestly ``rho_w = rho_iota - rho_tilde``.  In the real system none of this is
    transmitted (A3/A11 extract it); the toy verifier is handed the witness.
    """

    secret: RingVec
    relation_opening: RingVec

    def flatten(self) -> tuple[RingElem, ...]:
        return tuple(self.secret) + tuple(self.relation_opening)


@dataclasses.dataclass(frozen=True)
class TransactionWitness:
    """The assembled transaction witness: ``68 = 2 x 34`` ring elements.

    The flat order is ``s_1 || rho_w_1 || s_2 || rho_w_2`` (input relation 1 then input
    relation 2).  Storing the flat vector (rather than two structured objects) is deliberate:
    it is the object whose width the size predicate must check (67 / 69 are the negative
    tests), and it is the single witness the A9-stacked transaction relation is over.
    """

    flat: tuple[RingElem, ...]

    @property
    def width(self) -> int:
        return len(self.flat)


def assemble_witness(params: TransactionParams,
                     relation_witnesses) -> TransactionWitness:
    """Concatenate the per-input relation witnesses into the 68-component transaction witness."""
    witnesses = tuple(relation_witnesses)
    if len(witnesses) != params.n_inputs:
        raise ValueError(f"expected {params.n_inputs} relation witnesses, "
                         f"got {len(witnesses)}")
    flat: list[RingElem] = []
    for input_index, witness in enumerate(witnesses):
        if len(witness.secret) != params.key_width:
            raise ValueError(f"input {input_index}: secret width is not {params.key_width}")
        if len(witness.relation_opening) != params.coin_width:
            raise ValueError(f"input {input_index}: relation opening width is not "
                             f"{params.coin_width}")
        flat.extend(witness.flatten())
    return TransactionWitness(tuple(flat))


def split_witness(params: TransactionParams,
                  witness: TransactionWitness) -> tuple[RelationWitness, ...]:
    """Slice the 68-component witness into the per-input 34-component relation witnesses."""
    expected = transaction_layout(params).witness
    if witness.width != expected:
        raise ValueError(f"witness assembly has {witness.width} components; the "
                         f"{params.n_inputs}-input transaction needs {expected}")
    per_input = relation_witness_width(params)
    blocks: list[RelationWitness] = []
    for input_index in range(params.n_inputs):
        start = input_index * per_input
        block = witness.flat[start:start + per_input]
        blocks.append(RelationWitness(secret=block[:params.key_width],
                                      relation_opening=block[params.key_width:]))
    return tuple(blocks)


@dataclasses.dataclass(frozen=True)
class TransactionProof:
    """The proof-side data a toy verifier needs (witness included; see the module header).

    Coin order is inputs first, then outputs.  ``head_anchors[c]`` is ``T_0 = B_c * rho_tilde``
    and ``amount_anchors[c]`` is ``t' = <b_c, rho_tilde> + A``.  For an output, the pair
    (``head_anchors[n_in + j]``, ``amount_anchors[n_in + j]``) IS the derived output coin (the
    "derive, never accept" byte rule).  ``pad_openings`` are the four 21-component pad blocks
    (4 x 21 = 84 components); ``relaxation`` is the extracted ``c*_i`` per input relation.
    ``range_digits`` holds 30 planes per output (60 rows for two outputs).
    """

    witness: TransactionWitness
    pad_openings: tuple[RingVec, ...]
    head_anchors: tuple[RingVec, ...]
    amount_anchors: tuple[RingElem, ...]
    amount_messages: tuple[RingElem, ...]
    range_digits: tuple[tuple[RingElem, ...], ...]
    relaxation: tuple[RingElem, ...]


# --------------------------------------------------------------------------------------
# 6. The transaction statement object with its acceptance predicates.
# --------------------------------------------------------------------------------------

@dataclasses.dataclass(frozen=True)
class TransactionStatement:
    """The public statement of one Confidential V2 transaction, at toy scale.

    The public members are the two input ledger notes (key + coin), the two output keys'
    coins (derived from the proof anchors; output keys themselves are public ledger data and
    carry no relation rows, so they are out of this toy's scope), the fee, the two tag rows and
    the declared size header ``sizes`` (what a wire decoder would read off the transaction and
    the verifier recomputes from the parameters).  The hidden witness, the committed amount/bit
    messages and the fresh anchors are proof-side (``TransactionProof``).  No input value and no
    witness is stored on the statement.  The two relations are stacked (A9 assumed, not proven);
    see ``a9_disclosure``.
    """

    params: TransactionParams
    inputs: tuple[InputNote, ...]
    output_coins: tuple[NoteCoin, ...]
    fee: int
    tags: tuple[RingVec, ...]
    sizes: TransactionSizes

    # -- convenience -------------------------------------------------------------------
    @property
    def n_inputs(self) -> int:
        return len(self.inputs)

    @property
    def n_outputs(self) -> int:
        return len(self.output_coins)

    @property
    def n_coins(self) -> int:
        return self.n_inputs + self.n_outputs

    def ring(self) -> ToyRing:
        return self.params.ring()

    def matrices(self) -> ToyMatrices:
        return toy_matrices(self.params)

    def input_label(self, index: int) -> str:
        if index < self.n_inputs:
            return f"input {index}"
        return f"output {index - self.n_inputs}"

    # -- the A9 disclosure -------------------------------------------------------------
    def a9_disclosure(self) -> dict:
        """Machine-readable statement of the assumed composition (A9) and its scope."""
        layout = transaction_layout(self.params)
        return {
            "a9_assumed": A9_ASSUMED,
            "a9_composition_proven": A9_COMPOSITION_PROVEN,
            "detail": A9_DISCLOSURE,
            "assumptions": ASSUMPTIONS,
            "relation_count": self.params.n_inputs,
            "relation_shape": (layout.relation_rows, layout.relation_witness),
            "transaction_shape": (layout.rows, layout.columns),
            "witness": layout.witness,
            "composition": (
                "two relations concatenated/stacked into one block-diagonal 48x68 matrix over "
                "one shared 68-component witness; the single-proof composition is not modelled"
            ),
        }

    # -- the composed (stacked) relations ----------------------------------------------
    def relation_components(self, proof: TransactionProof) -> tuple[tuple[RingElem, ...], ...]:
        """The public member components ``E_i`` of each input relation (24 each).

        ``E_i = (P_iota, T_i, t_{0,iota} - T_0,i, u_iota - t'_i)`` with the proof's fresh
        anchors shifted out, exactly as in the one-relation toy.
        """
        ring = self.ring()
        components: list[tuple[RingElem, ...]] = []
        for input_index, note in enumerate(self.inputs):
            head = ring.vec_sub(note.coin.t_0, proof.head_anchors[input_index])
            message = ring.sub(note.coin.u, proof.amount_anchors[input_index])
            components.append(tuple(note.key) + tuple(self.tags[input_index])
                              + tuple(head) + (message,))
        return tuple(components)

    def transaction_matrix(self) -> RingMatrix:
        """The 48 x 68 stacked relation matrix (A9: assumed composition)."""
        return transaction_matrix(self.params)

    def transaction_relation_vector(self, proof: TransactionProof) -> tuple[RingElem, ...]:
        """The left-hand side ``M_tx * w`` of the 48-row stacked relation."""
        return self.ring().mat_vec(self.transaction_matrix(), proof.witness.flat)

    def transaction_relation_target(self, proof: TransactionProof) -> tuple[RingElem, ...]:
        """The right-hand side ``(c*_1 E_1, c*_2 E_2)`` of the 48-row stacked relation."""
        ring = self.ring()
        targets: list[RingElem] = []
        for input_index, component in enumerate(self.relation_components(proof)):
            relaxation = proof.relaxation[input_index]
            targets.extend(ring.mul(relaxation, value) for value in component)
        return tuple(targets)

    def transaction_relation_residual(self, proof: TransactionProof) -> tuple[RingElem, ...]:
        """``M_tx * w - (c*_1 E_1, c*_2 E_2)``; all-zero iff both 24-row relations hold."""
        return self.ring().vec_sub(self.transaction_relation_vector(proof),
                                   self.transaction_relation_target(proof))

    def input_relation_vector(self, proof: TransactionProof,
                              input_index: int) -> tuple[RingElem, ...]:
        """The 24-row left-hand side ``M * w_i`` of one input relation."""
        ring = self.ring()
        witness = split_witness(self.params, proof.witness)[input_index]
        return ring.mat_vec(relation_matrix(self.params), witness.flatten())

    def input_relation_target(self, proof: TransactionProof,
                              input_index: int) -> tuple[RingElem, ...]:
        """The 24-row right-hand side ``c*_i * E_i`` of one input relation."""
        ring = self.ring()
        component = self.relation_components(proof)[input_index]
        relaxation = proof.relaxation[input_index]
        return tuple(ring.mul(relaxation, value) for value in component)

    def input_relation_residual(self, proof: TransactionProof,
                                input_index: int) -> tuple[RingElem, ...]:
        """``M * w_i - c*_i E_i`` for one input; all-zero iff that relation holds."""
        return self.ring().vec_sub(self.input_relation_vector(proof, input_index),
                                   self.input_relation_target(proof, input_index))

    # -- acceptance predicates ---------------------------------------------------------
    def check_shape(self, proof: TransactionProof) -> "TransactionRejection | None":
        """Counts, dimensions, layout order, canonical amount messages and the fee range.

        The witness width and pad-block count are deliberately NOT checked here: they have
        their own predicates (``check_sizes`` / ``check_pad_blocks``) so the negative tests get
        distinct codes.  Everything checked here must hold before later predicates index the
        proof's fields.
        """
        params = self.params
        ring = self.ring()
        degree = params.d_toy
        n_in, n_out = self.n_inputs, self.n_outputs

        def reject(detail: str) -> TransactionRejection:
            return TransactionRejection(TransactionError.SHAPE, detail)

        def ring_vec_ok(value, count: int) -> bool:
            return len(value) == count and all(len(element) == degree for element in value)

        def ring_elem_ok(value) -> bool:
            return len(value) == degree

        if n_in != params.n_inputs or n_out != params.n_outputs:
            return reject(f"statement shape is {n_in}-in/{n_out}-out but the parameters "
                          f"describe {params.n_inputs}-in/{params.n_outputs}-out")
        if not 1 <= n_in <= params.max_inputs:
            return reject(f"{n_in} inputs outside [1, {params.max_inputs}]")
        if not 1 <= n_out <= params.max_outputs:
            return reject(f"{n_out} outputs outside [1, {params.max_outputs}]")

        for input_index, note in enumerate(self.inputs):
            if not ring_vec_ok(note.key, params.key_rows):
                return reject(f"input {input_index}: key width")
            if not ring_vec_ok(note.coin.t_0, params.coin_head_rows):
                return reject(f"input {input_index}: coin head width")
            if not ring_elem_ok(note.coin.u):
                return reject(f"input {input_index}: coin message is not a ring element")
        if len(self.tags) != n_in:
            return reject(f"{len(self.tags)} tag rows for {n_in} input relations")
        for input_index, tag in enumerate(self.tags):
            if not ring_vec_ok(tag, params.tag_rows):
                return reject(f"tag row {input_index}: width")
        if len(self.output_coins) != n_out:
            return reject(f"{len(self.output_coins)} output coins for {n_out} outputs")
        for output_index, coin in enumerate(self.output_coins):
            if not ring_vec_ok(coin.t_0, params.coin_head_rows) or not ring_elem_ok(coin.u):
                return reject(f"output {output_index}: coin dimensions")

        if len(proof.head_anchors) != self.n_coins:
            return reject("head-anchor count does not match the coin count")
        if not all(ring_vec_ok(anchor, params.coin_head_rows)
                   for anchor in proof.head_anchors):
            return reject("head anchor: width")
        if len(proof.amount_anchors) != self.n_coins or not all(
                ring_elem_ok(anchor) for anchor in proof.amount_anchors):
            return reject("amount-anchor count/dimensions")
        if len(proof.amount_messages) != self.n_coins:
            return reject("amount-message count does not match the coin count")
        for position, message in enumerate(proof.amount_messages):
            if not ring_elem_ok(message):
                return reject(f"amount message {position} is not a ring element")
            if any(slot != 0 for slot in ring.slots(message)[1:]):
                return reject(
                    f"amount message {position} is not in canonical slot-0 form A = v*e "
                    "(toy encoding convention; the real wallet rule is non-semantic padding)"
                )
        if len(proof.range_digits) != n_out:
            return reject(f"{len(proof.range_digits)} range-plane groups for {n_out} outputs")
        for output_index, group in enumerate(proof.range_digits):
            if len(group) != params.range_bits:
                return reject(f"output {output_index}: {len(group)} range planes, expected "
                              f"{params.range_bits}")
            if not all(ring_elem_ok(digit) for digit in group):
                return reject(f"output {output_index}: range digit is not a ring element")
        if len(proof.relaxation) != n_in:
            return reject("relaxation count does not match the input count")
        if not all(ring_elem_ok(relaxation) for relaxation in proof.relaxation):
            return reject("relaxation c* is not a ring element")
        if not isinstance(self.fee, int) or isinstance(self.fee, bool) \
                or not 0 <= self.fee < params.max_atom_v2:
            return reject(f"fee {self.fee!r} outside [0, MAX_ATOM_V2 = "
                          f"{params.max_atom_v2})")
        return None

    def check_sizes(self, proof: TransactionProof) -> "TransactionRejection | None":
        """The declared size header, the documented numbers, and the witness assembly.

        The transaction carries a decoded size header (``sizes``); the verifier recomputes it
        from the parameters and refuses a mismatch.  It also requires the assembled witness to
        be exactly ``n_inputs * 34`` components (68 for 2-in/2-out): 67 and 69 are the
        named negative tests.  This is the component/proof-size arithmetic predicate.
        """
        expected = transaction_layout(self.params)
        if not isinstance(self.sizes, TransactionSizes):
            return TransactionRejection(
                TransactionError.SIZE_MISMATCH,
                "the size header is not a TransactionSizes record",
            )
        mismatched = [
            field.name for field in dataclasses.fields(TransactionSizes)
            if getattr(self.sizes, field.name) != getattr(expected, field.name)
        ]
        if mismatched:
            return TransactionRejection(
                TransactionError.SIZE_MISMATCH,
                f"declared size header mismatches the formula in {mismatched}: declared "
                f"{[getattr(self.sizes, name) for name in mismatched]}, formula "
                f"{[getattr(expected, name) for name in mismatched]}",
            )
        if (self.params.n_inputs, self.params.n_outputs) == (2, 2):
            drift = [name for name, value in DOCUMENTED_2IN2OUT.items()
                     if getattr(expected, name) != value]
            if drift:
                return TransactionRejection(
                    TransactionError.SIZE_MISMATCH,
                    "the formula arithmetic no longer reproduces the documented coin-binding "
                    f"section 3.7 numbers in {drift}",
                )
        if proof.witness.width != expected.witness:
            return TransactionRejection(
                TransactionError.SIZE_MISMATCH,
                f"witness assembly has {proof.witness.width} components; the transaction "
                f"needs {expected.witness} = {self.params.n_inputs} x "
                f"{expected.relation_witness}",
            )
        return None

    def check_pad_blocks(self, proof: TransactionProof) -> "TransactionRejection | None":
        """The four pad blocks: ``n_coins`` blocks of ``coin_width`` = 84 components (2/2).

        Missing pads (0 components) and extra/short blocks are refused here.  The pads are the
        fresh hiding anchors the coin-binding layer needs; the size header's ``pads`` field is
        checked separately by ``check_sizes``.
        """
        params = self.params
        degree = params.d_toy
        n_coins = self.n_coins
        expected_blocks = n_coins * params.coin_width
        pads = proof.pad_openings
        blocks = 0
        for coin_index, pad in enumerate(pads):
            if len(pad) != params.coin_width:
                return TransactionRejection(
                    TransactionError.PAD_COUNT,
                    f"{self.input_label(coin_index)}: pad block has {len(pad)} components, "
                    f"expected {params.coin_width}",
                )
            if not all(len(element) == degree for element in pad):
                return TransactionRejection(
                    TransactionError.PAD_COUNT,
                    f"{self.input_label(coin_index)}: pad block element is not a ring element",
                )
            blocks += len(pad)
        if len(pads) != n_coins or blocks != expected_blocks:
            return TransactionRejection(
                TransactionError.PAD_COUNT,
                f"{len(pads)} pad blocks / {blocks} components; expected {n_coins} blocks / "
                f"{expected_blocks} components (4 pad blocks x 21 = 84 for 2-in/2-out)",
            )
        return None

    def check_no_wrap(self, proof: TransactionProof | None = None) -> "TransactionRejection | None":
        """The mint doc's exact no-wrap inequality for this transaction's shape.

        The rule is count/parameter-only (the design cannot see hidden values), so this is the
        consensus shape predicate, not a check of any particular amount.  It is evaluated both
        for the toy constants and for the documented real constants::

            n_in * (M - 1) < q        and        (n_out + 1) * (M - 1) < q

        with the fee folded into the ``n_out + 1`` positive term.
        """
        del proof
        params = self.params
        n_in, n_out = self.n_inputs, self.n_outputs
        positive = n_in * (params.max_atom_v2 - 1)
        negative = (n_out + 1) * (params.max_atom_v2 - 1)
        toy_ok = no_wrap_holds(params.q_toy, params.max_atom_v2, n_in, n_out)
        real_ok = real_no_wrap_holds(n_in, n_out)
        if not toy_ok or not real_ok:
            return TransactionRejection(
                TransactionError.NO_WRAP,
                f"toy: n_in*(MAX_ATOM_V2-1) = {positive} and "
                f"(n_out+1)*(MAX_ATOM_V2-1) = {negative} vs q_toy = {params.q_toy} "
                f"(toy rule {toy_ok}); documented real rule at n_in={n_in}, n_out={n_out} "
                f"is {real_ok}: without the rule the balance congruence need not be an "
                "integer equality",
            )
        return None

    def check_relaxation_units(self, proof: TransactionProof) -> "TransactionRejection | None":
        """The extracted ``c*_i`` must be a unit in every slot (assumed event, checked here)."""
        ring = self.ring()
        for input_index, relaxation in enumerate(proof.relaxation):
            if not ring.is_unit(relaxation):
                return TransactionRejection(
                    TransactionError.RELAXATION_UNIT,
                    f"input relation {input_index + 1}: relaxation c* has a zero slot "
                    f"(slots = {ring.slots(relaxation)}); the relaxed relation is vacuous there",
                )
        return None

    def check_distinct_inputs(self, proof: TransactionProof | None = None) -> "TransactionRejection | None":
        """The two inputs must be distinct keys AND distinct ledger coins.

        Spending the same key or the same coin twice inside one transaction is the
        ``DUPLICATE_KEY`` refusal (the code covers both key reuse and coin reuse; the detail
        says which).  This is a statement-shape rule; it does not model the tag registry.
        """
        del proof
        for left in range(self.n_inputs):
            for right in range(left + 1, self.n_inputs):
                if self.inputs[left].key == self.inputs[right].key:
                    return TransactionRejection(
                        TransactionError.DUPLICATE_KEY,
                        f"inputs {left} and {right} share the ring key P = A*s "
                        "(the same key is being spent twice)",
                    )
                if self.inputs[left].coin == self.inputs[right].coin:
                    return TransactionRejection(
                        TransactionError.DUPLICATE_KEY,
                        f"inputs {left} and {right} share the ledger coin (t_0, u) "
                        "(the same input coin is being spent twice)",
                    )
        return None

    def check_distinct_tags(self, proof: TransactionProof | None = None) -> "TransactionRejection | None":
        """The transaction's tag rows must be pairwise distinct (spend-once linkability)."""
        del proof
        for left in range(self.n_inputs):
            for right in range(left + 1, self.n_inputs):
                if self.tags[left] == self.tags[right]:
                    return TransactionRejection(
                        TransactionError.DUPLICATE_TAG,
                        f"tag rows {left} and {right} are equal "
                        f"(T = {self.tags[left]!r}): a tag may spend at most one note",
                    )
        return None

    def check_output_derivation(self, proof: TransactionProof) -> "TransactionRejection | None":
        """An output coin must be the proof's own anchor bytes, never a wire value."""
        n_in = self.n_inputs
        for output_index, coin in enumerate(self.output_coins):
            derived = NoteCoin(
                t_0=proof.head_anchors[n_in + output_index],
                u=proof.amount_anchors[n_in + output_index],
            )
            if coin != derived:
                return TransactionRejection(
                    TransactionError.OUTPUT_COIN,
                    f"output {output_index}: statement coin != proof-derived anchor "
                    "(derive-never-accept byte rule of the design)",
                )
        return None

    def check_anchor_commitments(self, proof: TransactionProof) -> "TransactionRejection | None":
        """Exact (not c*-scaled) commitment equations for every coin's fresh anchors.

        Assumed A11: the real verifier never sees ``rho_tilde``; an extracted opening is
        assumed available and the BDLOP commitment equation is exact.  The toy exposes the pad
        openings and checks ``T_0 = B_c * rho_tilde`` and ``t' = <b_c, rho_tilde> + A`` in the
        open.  This is the four-coin, 76-anchor-component transaction form.
        """
        ring = self.ring()
        matrices = self.matrices()
        for coin_index in range(self.n_coins):
            pad = proof.pad_openings[coin_index]
            derived_head = ring.mat_vec(matrices.B_c, pad)
            if derived_head != proof.head_anchors[coin_index]:
                return TransactionRejection(
                    TransactionError.ANCHOR,
                    f"{self.input_label(coin_index)}: T_0 != B_c * rho_tilde",
                )
            derived_amount = ring.add(ring.dot(matrices.b_c[0], pad),
                                      proof.amount_messages[coin_index])
            if derived_amount != proof.amount_anchors[coin_index]:
                return TransactionRejection(
                    TransactionError.ANCHOR,
                    f"{self.input_label(coin_index)}: t' != <b_c, rho_tilde> + A",
                )
        return None

    def check_relations(self, proof: TransactionProof) -> "TransactionRejection | None":
        """The two stacked input relations: both 24-row blocks of the 48-row system accept.

        RELATION_1 / RELATION_2 identify which input block failed.  This is the toy's A9
        *composition* check: it checks the concatenated linear systems, not a proof over them.
        """
        residual = self.transaction_relation_residual(proof)
        per_relation = relation_row_count(self.params)
        ring = self.ring()
        for input_index in range(self.n_inputs):
            start = input_index * per_relation
            block = residual[start:start + per_relation]
            if not all(ring.is_zero(value) for value in block):
                nonzero = next(row for row, value in enumerate(block)
                               if not ring.is_zero(value))
                code = (TransactionError.RELATION_1 if input_index == 0
                        else TransactionError.RELATION_2)
                return TransactionRejection(
                    code,
                    f"input relation {input_index + 1}: stacked rows "
                    f"{start}-{start + per_relation - 1} fail at row {start + nonzero} "
                    "(24-row relation does not accept, relaxed form)",
                )
        return None

    # -- amount layer ------------------------------------------------------------------
    def check_balance_relation(self, proof: TransactionProof) -> "TransactionRejection | None":
        """``e*(sum_in A - sum_out A - fee*e) = 0`` plus the EXACT signed integer residual.

        The verifier-visible equation is the slot-0 congruence modulo ``q_toy``; the toy also
        checks the exact signed integer ``D = sum_in - sum_out - fee`` because the toy sees the
        amount messages (they are committed/hidden in the real system).  At the real parameters
        the no-wrap shape rule is what turns the congruence into ``D = 0``; the toy checks both
        so a wrap is caught by ``check_no_wrap`` and a non-conserving amount tuple by this
        predicate.
        """
        ring = self.ring()
        total = ring.zero
        n_in = self.n_inputs
        for input_index in range(n_in):
            total = ring.add(total, proof.amount_messages[input_index])
        for output_index in range(self.n_outputs):
            total = ring.sub(total, proof.amount_messages[n_in + output_index])
        total = ring.sub(total, ring.amount_element(self.fee))
        slot_zero = ring.slots(total)[0]
        if slot_zero != 0:
            return TransactionRejection(
                TransactionError.BALANCE,
                f"e*(sum_in - sum_out - fee) has slot-0 value {slot_zero} != 0 mod q_toy "
                f"(q_toy = {self.params.q_toy})",
            )
        residual = integer_balance_residual(self, proof)
        if residual != 0:
            return TransactionRejection(
                TransactionError.BALANCE,
                f"exact signed integer residual sum_in - sum_out - fee = {residual} != 0 "
                f"(the congruence passes mod q_toy = {self.params.q_toy}, but no integer "
                "conservation holds)",
            )
        return None

    def check_range_relation(self, proof: TransactionProof) -> "TransactionRejection | None":
        """Range on both outputs: ``b(b-1) = 0`` and the 30-plane decomposition, 60 rows.

        Outputs only, as in the design's default (A6 for the alpha/beta accounting is assumed;
        input range by induction A10 is assumed and NOT checked).  The toy checks the slot-wise
        binary condition on every plane, the verifier-visible congruence
        ``e*(A_out - sum_i 2^i b_i) = 0``, the exact integer decomposition (a toy strengthening:
        ``q_toy < 2^30`` cannot carry the real argument ``2^30 - 1 < q``) and the toy value
        bound ``[0, max_atom_v2)``.
        """
        ring = self.ring()
        params = self.params
        n_in = self.n_inputs
        for output_index, digits in enumerate(proof.range_digits):
            amount = proof.amount_messages[n_in + output_index]
            for bit_index, digit in enumerate(digits):
                if ring.mul(digit, digit) != digit:
                    return TransactionRejection(
                        TransactionError.RANGE,
                        f"output {output_index} bit {bit_index}: b^2 != b "
                        f"(slots = {ring.slots(digit)}); not slot-wise binary",
                    )
            decomposed = ring.zero
            for bit_index, digit in enumerate(digits):
                decomposed = ring.add(decomposed,
                                      ring.scale_int(1 << bit_index, digit))
            if ring.slots(ring.sub(amount, decomposed))[0] != 0:
                return TransactionRejection(
                    TransactionError.RANGE,
                    f"output {output_index}: e*(A_out - sum_i 2^i b_i) != 0",
                )
            value = ring.slots(amount)[0]
            exact = sum((1 << bit_index) * ring.slots(digit)[0]
                        for bit_index, digit in enumerate(digits))
            if exact != value:
                return TransactionRejection(
                    TransactionError.RANGE,
                    f"output {output_index}: exact 30-plane decomposition is {exact}, "
                    f"amount message slot-0 value is {value} (q_toy = {params.q_toy} < 2^30 "
                    "cannot make the congruence exact; the real parameters do)",
                )
            if not 0 <= value < params.max_atom_v2:
                return TransactionRejection(
                    TransactionError.RANGE,
                    f"output {output_index}: value {value} outside [0, MAX_ATOM_V2 = "
                    f"{params.max_atom_v2})",
                )
        return None


#: Fix order of the acceptance predicates.  ``verify_toy`` returns the first refusal.
CHECK_ORDER: tuple[str, ...] = (
    "check_shape",
    "check_sizes",
    "check_pad_blocks",
    "check_no_wrap",
    "check_relaxation_units",
    "check_distinct_inputs",
    "check_distinct_tags",
    "check_output_derivation",
    "check_anchor_commitments",
    "check_relations",
    "check_balance_relation",
    "check_range_relation",
)


class TransactionError(enum.Enum):
    """The distinct refusal codes of the toy transaction statement's acceptance predicates.

    The nine documented negative codes are RELATION_1, RELATION_2, DUPLICATE_KEY,
    DUPLICATE_TAG, BALANCE, RANGE, NO_WRAP, PAD_COUNT and SIZE_MISMATCH; the remaining codes
    cover the statement-shape and commitment layer.
    """

    SHAPE = "shape-count-dimension"
    SIZE_MISMATCH = "size-mismatch"
    PAD_COUNT = "pad-count"
    NO_WRAP = "no-wrap-shape"
    RELAXATION_UNIT = "relaxation-unit"
    DUPLICATE_KEY = "duplicate-key"
    DUPLICATE_TAG = "duplicate-tag"
    OUTPUT_COIN = "output-coin-derivation"
    ANCHOR = "anchor-commitment"
    RELATION_1 = "relation-1"
    RELATION_2 = "relation-2"
    BALANCE = "balance-relation"
    RANGE = "range-relation"


@dataclasses.dataclass(frozen=True)
class TransactionRejection:
    """One refusal: a stable code plus a human-readable detail."""

    code: TransactionError
    detail: str


@dataclasses.dataclass(frozen=True)
class TransactionVerdict:
    """Result of ``verify_toy``: accepted, or the first refusing predicate."""

    ok: bool
    failure: TransactionRejection | None = None


# --------------------------------------------------------------------------------------
# 7. Honest construction (toy prover), the toy verifier and the relaxed-c* rewrite.
# --------------------------------------------------------------------------------------

def prove_toy(
    params: TransactionParams,
    *,
    seed: int = 0,
    fee: int | None = None,
    input_values=None,
    output_values=None,
    require_balance: bool = True,
) -> tuple[TransactionStatement, TransactionProof]:
    """Construct an honest toy transaction statement and its witness/statement data.

    Toy only: this is not a prover.  It generates two ledger notes (one per input), derives
    the two output coins from fresh anchors, assembles the 68-component witness
    (``s_1 || rho_w_1 || s_2 || rho_w_2``), builds the four 21-component pad blocks and the
    amount layer, and returns the data ``verify_toy`` checks.  There is no commitment, no
    transcript and no proof; the "witness" is handed to the checker directly (A3/A11 assumed),
    and the two relations are stacked without a one-proof composition (A9 assumed).

    ``require_balance=False`` builds the amount data exactly as supplied; it exists only so a
    negative test can construct a congruent-but-wrapping amount tuple under deliberately
    over-wide parameters (the mint doc W2 shape).  It is not an honest prover mode.
    """
    ring = params.ring()
    matrices = toy_matrices(params)
    rng = random.Random(f"radix/confidential-v2/transaction-toy/prove/{seed}")
    n_in, n_out = params.n_inputs, params.n_outputs
    n_coins = n_in + n_out

    fee = 1 if fee is None else fee
    if not isinstance(fee, int) or isinstance(fee, bool) \
            or not 0 <= fee < params.max_atom_v2:
        raise ValueError(f"fee must be an integer in [0, MAX_ATOM_V2), got {fee!r}")

    # -- input values and the integer balance policy. ----------------------------------
    if input_values is None:
        values_in = [rng.randrange(1, max(2, params.max_atom_v2 // 4) + 1)
                     for _ in range(n_in)]
    else:
        values_in = [int(value) for value in input_values]
        if len(values_in) != n_in:
            raise ValueError(f"expected {n_in} input values, got {len(values_in)}")
    for value in values_in:
        if not 0 <= value < params.max_atom_v2:
            raise ValueError(f"input value {value} outside [0, MAX_ATOM_V2)")
    if output_values is None:
        total_out = sum(values_in) - fee
        if total_out < 0:
            raise ValueError("input values do not cover the fee")
        base, remainder = divmod(total_out, n_out)
        values_out = [base + (1 if position < remainder else 0) for position in range(n_out)]
    else:
        values_out = [int(value) for value in output_values]
        if len(values_out) != n_out:
            raise ValueError(f"expected {n_out} output values, got {len(values_out)}")
    for value in values_out:
        if not 0 <= value < params.max_atom_v2:
            raise ValueError(f"output value {value} outside [0, MAX_ATOM_V2)")
    if require_balance and sum(values_in) - sum(values_out) - fee != 0:
        raise ValueError("input values - output values - fee != 0 (set "
                         "require_balance=False only to build a negative-test tuple)")

    # -- input ledger notes: key P = A*s, coin (t_0, u) from the note opening rho_iota. ---
    secrets: list[RingVec] = []
    note_openings: list[RingVec] = []
    for _input_index in range(n_in):
        secrets.append(tuple(ring.random_short(rng, 5) for _ in range(params.key_width)))
        note_openings.append(tuple(ring.random_short(rng, 2)
                                   for _ in range(params.coin_width)))
    amount_values = values_in + values_out
    amount_messages = tuple(ring.amount_element(value) for value in amount_values)
    input_notes: list[InputNote] = []
    for input_index in range(n_in):
        coin = NoteCoin(
            t_0=ring.mat_vec(matrices.B_c, note_openings[input_index]),
            u=ring.add(ring.dot(matrices.b_c[0], note_openings[input_index]),
                       amount_messages[input_index]),
        )
        input_notes.append(InputNote(
            key=ring.mat_vec(matrices.A, secrets[input_index]),
            coin=coin,
        ))

    # -- four pad blocks and their anchors (T_0, t'); output coins are derived. ---------
    pad_openings = [
        tuple(ring.random_short(rng, 2) for _ in range(params.coin_width))
        for _ in range(n_coins)
    ]
    head_anchors: list[RingVec] = []
    amount_anchors: list[RingElem] = []
    for coin_index, pad in enumerate(pad_openings):
        head_anchors.append(ring.mat_vec(matrices.B_c, pad))
        amount_anchors.append(ring.add(ring.dot(matrices.b_c[0], pad),
                                       amount_messages[coin_index]))
    output_coins = tuple(
        NoteCoin(t_0=head_anchors[n_in + output_index],
                 u=amount_anchors[n_in + output_index])
        for output_index in range(n_out)
    )

    # -- the 68-component witness: 2 x 34 relation witnesses. ---------------------------
    relation_witnesses = tuple(
        RelationWitness(
            secret=secrets[input_index],
            relation_opening=ring.vec_sub(note_openings[input_index],
                                          pad_openings[input_index]),
        )
        for input_index in range(n_in)
    )
    witness = assemble_witness(params, relation_witnesses)

    # -- range digits for the outputs: 30 structural planes, toy values in the low planes.
    range_digits = tuple(
        tuple(ring.constant((value >> bit_index) & 1)
              for bit_index in range(params.range_bits))
        for value in values_out
    )

    tags = tuple(ring.mat_vec(matrices.A_tag, secret) for secret in secrets)
    statement = TransactionStatement(
        params=params,
        inputs=tuple(input_notes),
        output_coins=output_coins,
        fee=fee,
        tags=tags,
        sizes=transaction_layout(params),
    )
    proof = TransactionProof(
        witness=witness,
        pad_openings=tuple(pad_openings),
        head_anchors=tuple(head_anchors),
        amount_anchors=tuple(amount_anchors),
        amount_messages=amount_messages,
        range_digits=range_digits,
        relaxation=tuple(ring.one for _ in range(n_in)),
    )
    return statement, proof


def relax_toy_transaction(proof: TransactionProof, ring: ToyRing,
                          relaxations) -> TransactionProof:
    """Rewrite the extracted witness by a relaxation ``c*`` per input relation.

    Each 24-row relation is homogeneous, so scaling that relation's 34-component witness
    ``(s_i, rho_w_i)`` by ``c*_i`` keeps ``M * (c*_i w_i) = c*_i E_i`` -- the shape the
    extraction step of ``docs/SOUNDNESS-PROOFS.md`` L1 produces.  The anchors, pads and
    committed amount messages are untouched (the commitment equation is exact).  The
    per-input block width is inferred as ``witness_width / len(relaxations)``, i.e. 34 for the
    documented 68-component / two-relation transaction.
    """
    scales = tuple(relaxations)
    if not scales:
        raise ValueError("at least one relaxation c* is required")
    width = proof.witness.width
    if width % len(scales) != 0:
        raise ValueError(f"witness width {width} is not divisible by {len(scales)} "
                         "relaxations")
    block = width // len(scales)
    flat = list(proof.witness.flat)
    for input_index, scale in enumerate(scales):
        if len(scale) != ring.degree:
            raise ValueError("relaxation c* is not a toy ring element")
        start = input_index * block
        for offset in range(start, start + block):
            flat[offset] = ring.mul(scale, flat[offset])
    return dataclasses.replace(
        proof,
        witness=TransactionWitness(tuple(flat)),
        relaxation=scales,
    )


def verify_toy(statement: TransactionStatement,
               proof: TransactionProof) -> TransactionVerdict:
    """Check the toy transaction statement; return the first refusal or acceptance.

    The toy verifier checks the *extracted* 68-component witness against the stacked 48-row
    relation directly (A3/A11 assumed) and is not a proof system.  The two-relation one-proof
    composition is A9 and is **assumed, not modelled**: this function checks the concatenated
    linear equations, nothing about a single SMILE proof over them, and therefore makes no
    soundness claim of any kind.
    """
    for check_name in CHECK_ORDER:
        rejection = getattr(statement, check_name)(proof)
        if rejection is not None:
            return TransactionVerdict(ok=False, failure=rejection)
    return TransactionVerdict(ok=True, failure=None)


# --------------------------------------------------------------------------------------
# 8. Toy diagnostics and negative demonstrations (not verifier capabilities).
# --------------------------------------------------------------------------------------

def toy_amount_values(proof: TransactionProof, ring: ToyRing) -> tuple[int, ...]:
    """The slot-0 values of the four committed amount messages (inputs then outputs).

    TOY DIAGNOSTIC ONLY.  In the real system these are committed messages, hidden from the
    verifier; the toy uses this to report what the equations are describing, never as an
    acceptance predicate in the real construction (the toy's own exact-integer checks use it
    as a model of what the real no-wrap rule makes true).
    """
    return tuple(ring.slots(message)[0] for message in proof.amount_messages)


def integer_balance_residual(statement: TransactionStatement,
                             proof: TransactionProof) -> int:
    """Integer ``sum_in - sum_out - fee`` from the toy amount messages.

    TOY DIAGNOSTIC ONLY (same caveat as ``toy_amount_values``).  When this integer is a
    non-zero multiple of ``q_toy``, the congruence passes while no integer conservation
    holds -- exactly what the no-wrap rule exists to exclude (mint doc section 4.3).
    """
    ring = statement.ring()
    values = toy_amount_values(proof, ring)
    n_in = statement.n_inputs
    return (sum(values[:n_in]) - sum(values[n_in:]) - statement.fee)


def range_row_count(proof: TransactionProof) -> int:
    """The number of range rows/messages the proof carries (30 per output: 60 for 2/2)."""
    return sum(len(group) for group in proof.range_digits)


def pad_component_count(proof: TransactionProof) -> int:
    """The number of pad components the proof carries (4 x 21 = 84 for 2-in/2-out)."""
    return sum(len(pad) for pad in proof.pad_openings)


def demonstration_negatives(params: TransactionParams,
                            statement: TransactionStatement,
                            proof: TransactionProof,
                            ) -> tuple[tuple[str, TransactionStatement,
                                             TransactionProof, TransactionError], ...]:
    """Hand-built negative mutations used by the self-report.

    TOY DEMONSTRATION ONLY.  These are not attacks and the refusals are by construction of the
    toy predicates; in particular the duplicate-tag mutation does not try to also satisfy the
    relations, because the distinctness predicate runs before them.  The tests in
    ``test_transaction_statement.py`` build their own mutations independently.
    """
    ring = params.ring()
    matrices = toy_matrices(params)
    n_in = params.n_inputs
    cases: list[tuple[str, TransactionStatement, TransactionProof, TransactionError]] = []

    # relation 1 / relation 2: alter one public key, leave the witness fixed.
    for input_index in range(n_in):
        inputs = list(statement.inputs)
        key = list(inputs[input_index].key)
        key[0] = ring.add(key[0], ring.one)
        inputs[input_index] = dataclasses.replace(inputs[input_index], key=tuple(key))
        code = TransactionError.RELATION_1 if input_index == 0 else TransactionError.RELATION_2
        cases.append((f"relation-{input_index + 1}: input key altered",
                      dataclasses.replace(statement, inputs=tuple(inputs)), proof, code))

    # duplicate key: the same input note in both input positions.
    cases.append((
        "duplicate-key: the same input note twice",
        dataclasses.replace(statement, inputs=(statement.inputs[0], statement.inputs[0])),
        proof,
        TransactionError.DUPLICATE_KEY,
    ))

    # duplicate tag: both tag rows equal (distinctness runs before the relations).
    if n_in >= 2:
        repeated_tag = statement.tags[-1]
        cases.append((
            "duplicate-tag: equal tag rows",
            dataclasses.replace(statement, tags=tuple(repeated_tag for _ in range(n_in))),
            proof,
            TransactionError.DUPLICATE_TAG,
        ))

    # balance: inflate one output amount message by 1 and re-derive its exact anchor/coin.
    output_position = n_in
    inflated_amount = ring.add(proof.amount_messages[output_position],
                               ring.idempotent(0))
    inflated_anchor = ring.add(ring.dot(matrices.b_c[0],
                                        proof.pad_openings[output_position]),
                               inflated_amount)
    messages = list(proof.amount_messages)
    messages[output_position] = inflated_amount
    anchors = list(proof.amount_anchors)
    anchors[output_position] = inflated_anchor
    balance_proof = dataclasses.replace(proof, amount_messages=tuple(messages),
                                        amount_anchors=tuple(anchors))
    coins = list(statement.output_coins)
    coins[0] = NoteCoin(t_0=coins[0].t_0, u=inflated_anchor)
    cases.append(("balance: output amount inflated by 1 after the fee",
                  dataclasses.replace(statement, output_coins=tuple(coins)),
                  balance_proof, TransactionError.BALANCE))

    # range: a range digit set to the non-binary constant 2.
    digits = list(proof.range_digits[0])
    digits[0] = ring.constant(2)
    cases.append((
        "range: non-binary digit",
        statement,
        dataclasses.replace(proof, range_digits=(tuple(digits),) + proof.range_digits[1:]),
        TransactionError.RANGE,
    ))

    # pad count: all pad blocks missing (0 components where 84 are required).
    cases.append((
        "pad-count: all 84 pad components missing",
        statement,
        dataclasses.replace(proof, pad_openings=()),
        TransactionError.PAD_COUNT,
    ))

    # size mismatch: the witness assembly is one component short / long.
    for width in (proof.witness.width - 1, proof.witness.width + 1):
        flat = proof.witness.flat
        if width < len(flat):
            shortened = flat[:width]
        else:
            shortened = flat + (ring.one,) * (width - len(flat))
        cases.append((
            f"size-mismatch: witness has {width} components",
            statement,
            dataclasses.replace(proof, witness=TransactionWitness(shortened)),
            TransactionError.SIZE_MISMATCH,
        ))

    # no-wrap: a deliberately over-wide parameter set with a wrapping amount tuple (W2 shape).
    broken = dataclasses.replace(params, max_atom_v2=1 << 15)
    wrapped_statement, wrapped_proof = prove_toy(
        broken,
        seed=7,
        input_values=(32_764, 0),
        output_values=(32_767, 32_767),
        fee=32_767,
        require_balance=False,
    )
    cases.append(("no-wrap: (n_out+1)*(MAX_ATOM_V2-1) >= q_toy",
                  wrapped_statement, wrapped_proof, TransactionError.NO_WRAP))

    return tuple(cases)


# --------------------------------------------------------------------------------------
# 9. Runnable self-report.  A green run is algebraic consistency at toy scale only.
# --------------------------------------------------------------------------------------

def _documented_size_checks(params: TransactionParams) -> tuple[tuple[str, bool, str], ...]:
    """Formula re-computation of the documented section 3.7 numbers (no measurement)."""
    layout = transaction_layout(params)
    checks: list[tuple[str, bool, str]] = []
    checks.append(("one relation is 24 x 34",
                   (layout.relation_rows, layout.relation_witness)
                   == (REAL_RELATION_ROWS, REAL_RELATION_WITNESS),
                   f"{layout.relation_rows} rows x {layout.relation_witness} columns"))
    checks.append(("transaction is 48 x 68", (layout.rows, layout.columns) == (48, 68),
                   f"{layout.rows} rows x {layout.columns} columns = 2 relations stacked"))
    checks.append(("witness is 68 = 2 x 34", layout.witness == 68,
                   f"{layout.witness} = {params.n_inputs} x {layout.relation_witness}"))
    checks.append(("four pad blocks add 84", layout.pads == 84,
                   f"{params.n_inputs + params.n_outputs} coins x "
                   f"{params.coin_width} = {layout.pads}"))
    checks.append(("z width is 157", layout.z_width == 157,
                   f"W_0 = {layout.z_width - layout.pads} + {layout.pads} pads = "
                   f"{layout.z_width}"))
    checks.append(("z' width is 68", layout.z_prime_width == 68,
                   f"{layout.z_prime_width} = the 68-component witness"))
    checks.append(("60 range rows for two outputs", layout.range_rows == 60,
                   f"{params.range_bits} planes x {params.n_outputs} outputs = "
                   f"{layout.range_rows}"))
    checks.append(("204 commitment components", layout.components == 204,
                   f"10 head + 48 matrix + 5 descent/aux + 4 second-ring + "
                   f"76 anchor + 60 range + 1 psi = {layout.components}"))
    independent = (layout.components * FULL_ELEMENT
                   + (layout.witness + layout.z_width) * BOUNDED_COMPONENT
                   + 2 * FULL_ELEMENT + 2 * CHALLENGE_BYTES)
    checks.append(("proof is 163,328 B", layout.proof_bytes == independent == 163_328,
                   f"{layout.components}*512 + (68+157)*256 + 2*512 + 2*128 = "
                   f"{layout.proof_bytes}"))
    checks.append(("wire is 408,320 B at 2.5x", layout.wire_bytes == 408_320,
                   f"{layout.proof_bytes} x {params.wire_factor} = {layout.wire_bytes}"))
    documented_drift = [name for name, value in DOCUMENTED_2IN2OUT.items()
                        if getattr(layout, name) != value]
    checks.append(("all documented 2-in/2-out numbers reproduced", not documented_drift,
                   f"drift = {documented_drift}" if documented_drift
                   else "every DOCUMENTED_2IN2OUT field matches the formula"))
    checks.append(("toy no-wrap rule holds",
                   no_wrap_holds(params.q_toy, params.max_atom_v2,
                                 params.n_inputs, params.n_outputs),
                   f"2*({params.max_atom_v2}-1) and 3*({params.max_atom_v2}-1) < "
                   f"q_toy = {params.q_toy}"))
    checks.append(("documented real no-wrap rule holds at 2-in/2-out",
                   real_no_wrap_holds(2, 2)
                   and real_no_wrap_holds(3, 2)
                   and not real_no_wrap_holds(4, 2)
                   and not real_no_wrap_holds(2, 3),
                   "n_in=2 ok, n_in=3 ok, n_in=4 fails; n_out=2 ok, n_out=3 fails "
                   "at q = 4,294,966,337 and M = 2^30 -> n_in <= 3, n_out <= 2"))
    return tuple(checks)


def main() -> int:
    params = TransactionParams.toy()
    layout = transaction_layout(params)
    ring = params.ring()
    checks: list[tuple[str, bool, str]] = []

    def record(name: str, ok: bool, detail: str) -> None:
        checks.append((name, bool(ok), detail))
        print(f"   [{'PASS' if ok else 'FAIL'}] {name}: {detail}")

    print("Confidential V2 - toy transaction statement (two relations, 2-in/2-out)")
    print("=" * 78)
    print("TOY MODEL, NOT A PROOF: scalars over a small prime field, no commitments, no")
    print("hashing, no norms, no Fiat-Shamir and no SMILE.  A9/A3/A11/CB-1 are ASSUMED and")
    print("no security claim of any kind is made.  See the module docstring.")
    print()

    print("1. Documented transaction counts (coin-binding section 3.7; formula arithmetic)")
    print("-" * 78)
    described = params.describe()
    for name in ("inputs", "outputs", "relation_shape", "transaction_shape", "witness",
                 "pad_blocks", "z_width", "z_prime_width", "range_rows", "components",
                 "proof_bytes", "wire_bytes", "wire_factor"):
        print(f"   {name:22s} {described[name]}")
    print()

    print("2. A9 -- the composition is ASSUMED, not modelled and not proven")
    print("-" * 78)
    print(f"   A9_ASSUMED = {A9_ASSUMED}; A9_COMPOSITION_PROVEN = {A9_COMPOSITION_PROVEN}")
    print("   the toy stacks the two 24-row relations into one 48-row / 68-witness system and")
    print("   checks the stacked equations; it does not model a single proof over the stack.")
    print()

    print("3. Toy ring consistency")
    print("-" * 78)
    for name, ok, detail in ring.self_check():
        record(f"ring: {name}", ok, detail)
    print()

    print("4. Documented size arithmetic and the no-wrap rule")
    print("-" * 78)
    for name, ok, detail in _documented_size_checks(params):
        record(name, ok, detail)
    print()

    print("5. Honest 2-in/2-out transaction")
    print("-" * 78)
    statement, proof = prove_toy(params, seed=20261204)
    verdict = verify_toy(statement, proof)
    record("honest 2-in/2-out accepted", verdict.ok,
           "ACCEPTED" if verdict.ok else f"REFUSED: {verdict.failure.code.value}")
    print(f"   verify_toy: {'ACCEPTED' if verdict.ok else 'REFUSED: ' + verdict.failure.code.value}")
    residual = statement.transaction_relation_residual(proof)
    residual_ok = len(residual) == 48 and all(ring.is_zero(value) for value in residual)
    record("48-row stacked relation residual is zero", residual_ok,
           f"{sum(1 for value in residual if not ring.is_zero(value))} nonzero of "
           f"{len(residual)} rows")
    for input_index in range(statement.n_inputs):
        per_input = statement.input_relation_residual(proof, input_index)
        per_ok = len(per_input) == 24 and all(ring.is_zero(value) for value in per_input)
        record(f"24-row relation {input_index + 1} residual is zero", per_ok,
               f"{len(per_input)} rows, "
               f"{sum(1 for value in per_input if not ring.is_zero(value))} nonzero")
    record("witness assembly is 68 = 2 x 34", proof.witness.width == 68,
           f"{proof.witness.width} components")
    record("four pad blocks add 84 components",
           len(proof.pad_openings) == 4 and pad_component_count(proof) == 84,
           f"{len(proof.pad_openings)} blocks / {pad_component_count(proof)} components")
    record("range has 60 rows for two outputs", range_row_count(proof) == 60,
           f"{len(proof.range_digits)} groups totalling {range_row_count(proof)} planes")
    values = toy_amount_values(proof, ring)
    balance = integer_balance_residual(statement, proof)
    record("balance includes the public fee", balance == 0,
           f"amounts in/out = {values[:2]}/{values[2:]}, fee = {statement.fee}, "
           f"integer residual = {balance}")
    print()

    print("6. Relaxed unit-c* extraction shape")
    print("-" * 78)
    c_star_one = ring.from_slots((2, 3, 5, 7))
    c_star_two = ring.from_slots((3, 5, 7, 11))
    relaxed = relax_toy_transaction(proof, ring, (c_star_one, c_star_two))
    relaxed_verdict = verify_toy(statement, relaxed)
    record("relaxed unit-c* transaction accepted", relaxed_verdict.ok,
           "ACCEPTED" if relaxed_verdict.ok else
           f"REFUSED: {relaxed_verdict.failure.code.value}")
    record("relaxed relation residual is zero",
           all(ring.is_zero(value)
               for value in statement.transaction_relation_residual(relaxed)),
           "both relations survive the per-input c* scaling")
    print()

    print("7. 1-in/1-out shape (documented z = 91, z' = 34, 24 rows, 30 range rows)")
    print("-" * 78)
    params_one = TransactionParams.toy(n_inputs=1, n_outputs=1)
    layout_one = transaction_layout(params_one)
    one_statement, one_proof = prove_toy(params_one, seed=5)
    one_verdict = verify_toy(one_statement, one_proof)
    counts_ok = (layout_one.rows, layout_one.z_prime_width, layout_one.z_width,
                 layout_one.range_rows, layout_one.pads, layout_one.components) \
        == (24, 34, 91, 30, 42, 112)
    record("1-in/1-out documented counts", counts_ok,
           f"rows={layout_one.rows}, z'={layout_one.z_prime_width}, z={layout_one.z_width}, "
           f"range={layout_one.range_rows}, pads={layout_one.pads}, "
           f"components={layout_one.components}")
    record("1-in/1-out accepted", one_verdict.ok,
           "ACCEPTED" if one_verdict.ok else
           f"REFUSED: {one_verdict.failure.code.value}")
    print()

    print("8. Negative demonstrations (each refused, with a distinct stable code)")
    print("-" * 78)
    observed: list[TransactionError] = []
    for label, bad_statement, bad_proof, expected in demonstration_negatives(
            params, statement, proof):
        bad_verdict = verify_toy(bad_statement, bad_proof)
        ok = (not bad_verdict.ok and bad_verdict.failure is not None
              and bad_verdict.failure.code is expected)
        if bad_verdict.failure is not None:
            observed.append(bad_verdict.failure.code)
        record(f"negative: {label}", ok,
               f"code = {bad_verdict.failure.code.value if bad_verdict.failure else 'ACCEPTED'}"
               f" (expected {expected.value})")
    required_codes = {
        TransactionError.RELATION_1, TransactionError.RELATION_2,
        TransactionError.DUPLICATE_KEY, TransactionError.DUPLICATE_TAG,
        TransactionError.BALANCE, TransactionError.RANGE, TransactionError.NO_WRAP,
        TransactionError.PAD_COUNT, TransactionError.SIZE_MISMATCH,
    }
    record("the nine required negative codes are distinct and observed",
           required_codes.issubset(set(observed)) and len(set(observed)) == 9,
           f"{len(set(observed))} distinct codes: "
           f"{sorted(code.value for code in set(observed))}")
    print()

    print("9. What this run does NOT establish")
    print("-" * 78)
    print("   - no soundness: A9 (two-relation one-proof composition), A3/A11 extraction, the")
    print("     c*-unit distribution, A6 alpha/beta accounting and A10 input range induction")
    print("     are all assumed, not checked;")
    print("   - no coin binding: A8/CB-1 is assumed and the toy kernel is trivially searchable;")
    print("   - no privacy or anonymity claim of any kind;")
    print("   - no measurement: every count and byte figure is formula arithmetic over")
    print("     documented constants.")
    print()
    success = all(ok for _name, ok, _detail in checks)
    refused = len(set(observed))
    print(f"RESULT: honest 2-in/2-out toy transaction "
          f"{'ACCEPTED' if verdict.ok else 'REFUSED'}, 1-in/1-out "
          f"{'ACCEPTED' if one_verdict.ok else 'REFUSED'}, relaxed unit-c* "
          f"{'ACCEPTED' if relaxed_verdict.ok else 'REFUSED'}, {refused}/9 negative codes "
          f"refused. Toy arithmetic only; A9/A3/A11/CB-1 assumed; no security claim.")
    return 0 if success else 1


if __name__ == "__main__":
    sys.exit(main())
