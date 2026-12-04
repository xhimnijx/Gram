#!/usr/bin/env python3
"""Executable toy statement object for the Confidential V2 spend.

Companion to ``docs/CONFIDENTIAL-V2-DESIGN.md``, ``docs/CONFIDENTIAL-V2-COIN-BINDING.md``
and ``docs/CONFIDENTIAL-V2-MINT.md`` (workstream B/D predecessor).  It turns the design's
equations into a structured Python object with named acceptance predicates, and provides
an honest constructor (``prove_toy``) and a checker (``verify_toy``) that run on exact
integer linear algebra over a *toy* ring.

WHAT THIS IS
------------
The statement of one transaction with ``n_in`` inputs and ``n_out`` outputs, in the shape
of ``docs/CONFIDENTIAL-V2-COIN-BINDING.md`` section 3:

* a ring of ledger notes ``(key P_j, coin C_j = (t_0,j, u_j), hint)`` per input;
* public output keys and derived output coins (the "derive, never accept" byte rule);
* one public tag row ``T_i = A' * s_i`` per input;
* and, per input, the **24-row relation** over the extracted witness ``(s_i, rho_w_i)``::

      rows  1- 4   A   * s_i        = c* * P_iota            ring membership
      row      5   A'  * s_i        = c* * T_i               linkable tag
      rows  6-23   B_c * rho_w_i    = c* * (t_{0,iota} - T_0,i)   coin head (18 rows)
      row     24   <b_c, rho_w_i>   = c* * (u_iota - t'_i)        coin message / binding

  with ``rho_w_i = rho_iota - rho_tilde_i`` honestly, plus the exact (NOT c*-scaled)
  commitment equations for every coin's fresh amounts ``T_0,c = B_c * rho_tilde_c`` and
  ``t'_c = <b_c, rho_tilde_c> + A_c`` (coin-binding doc sections 3.2-3.6).

* the **pad zero-component consensus check** of round-2 review P1
  (``docs/CONFIDENTIAL-V2-PAD-RULE.md`` §3): per input, the verifier derives every ring
  member's coin component ``(t_0,j - T_0,in, u_j - t'_in)`` and refuses the statement if
  any of them is identically zero (``V2Error.ZERO_MEMBER_COMPONENT``).  The rule is cheap
  (one vector equality per member per input: no witness, no lattice work) and
  **index-blind** (it scans every member position and never reads the prover's claimed
  index), and it catches the canonical ``rho_tilde_in = rho_iota`` leak at the true member.
  It is **not** a pad rule: zero, constant, affine-with-public-``delta`` and reused pads
  yield nonzero components and pass it, and no verifier check can test freshness,
  independence or the sampling distribution.  ``test_statement.py`` exercises the refusal,
  the honest/fresh-pad positive controls, index-blindness and those blind spots.

The amount layer is modelled at toy scale, mirroring the slot-0 design's equations
(``docs/CONFIDENTIAL-V2-DESIGN.md`` section 3.3, E6-E9)::

      (E6)  balance:   e * (sum_in A - sum_out A - fee * e) = 0
      (E7)  range:     A_out,j - sum_i 2^i * e * b_{j,i} = 0 ;  b_{j,i}(b_{j,i} - 1) = 0
      (E8/E9) inputs:  (1 - e) * A_in,i = 0        for every input i

E7 carries the amount **weight 1** and weights every digit by ``e``: the output amount
message must equal the slot-0 (``e``-weighted) bit decomposition in the full ring, so the
relation itself forces ``(1 - e) * A_out = 0`` and refuses an output amount with an off-slot
component, instead of relying on a statement-level "encoding convention".  The earlier
plain-digit form ``A_out,j - sum_i 2^i b_{j,i} = 0`` is **not** sufficient and is not the
adopted equation (round-2 review finding C1): a prover can choose binary digits that carry
an off-slot component and an output amount whose off-slot part is exactly their
plain-weighted sum, so the plain-digit residual is zero while the amount is non-canonical.
``test_statement.py`` reproduces that mutant, shows the ``e``-weighted form refuses it, and
carries an honest positive control.  The ``e``-weighting changes the equation, not the
count.  E8/E9 are the canonical-input relations of review finding A3: without them nothing
forced an input amount message to be ``v*e``, and the extraction target class was broader
than CB-1 (``c* * Delta * e``).  The canonicalisation costs two relation challenges: the
adopted 2-in/2-out amount layer has **7 relations** before E8/E9 (2 range + 1 balance +
4 anchor zero-sum) and **9** after.  ``main`` prints both counts;
``amount_relation_blocks`` is the single source of the arithmetic.  The four
challenge-weighted anchor zero-sum relations are counted but not modelled by the toy: it
checks the exact anchor commitment equations in the open instead (A11 assumed).

The no-wrap rule of ``docs/CONFIDENTIAL-V2-MINT.md`` section 4.2 is enforced as a
transaction-shape predicate::

      n_in * (MAX_ATOM_V2 - 1) < q   AND   (n_out + 1) * (MAX_ATOM_V2 - 1) < q

The toy ring is ``R_toy = F_q[X] / (X^d_toy + 1)`` with ``d_toy = 4`` and
``q_toy = 65,537``, chosen so that ``X^4 + 1`` splits into four LINEAR slots over the toy
field.  The real ring ``R_q = Z_q[X]/(X^128 + 1)`` splits into 32 quartic slots; the toy
keeps the product-of-fields structure (so the slot-0 CRT idempotent ``e`` and "unit in
every slot" make sense) but replaces quartic slots by scalars.  Everything is exact
integer arithmetic modulo ``q_toy``; no floating point enters any check.

WHAT THIS IS NOT -- no claim of any kind
----------------------------------------
This is **not** a proof, a prover, a verifier, a measurement, a parameter estimate or a
security test.  It builds no BDLOP commitment, hashes nothing, samples no Gaussian, models
no norms, no Fiat-Shamir transcript and no SMILE recursion.  There are no lattices and no
dimensions beyond a toy ring degree.  A green run means the *equations as written* are
algebraically self-consistent at toy scale and that the negative mutations named in
``test_statement.py`` are refused -- nothing more.  Nothing printed or asserted here may be
quoted as a soundness, privacy or security result.

LABELLED ASSUMPTIONS (none of these is checked here)
----------------------------------------------------
A3 / A11  SMILE knowledge soundness and its extension to the block witness: the real
          verifier never sees ``s, rho_iota, rho_tilde, A``; an extractor is assumed to
          produce ``(s*, rho_w*)`` with ``M * w* = c* * E_iota`` (relaxed by a challenge
          difference ``c*``) and the exact commitment opening.  The toy verifier is handed
          the witness and checks the relation directly; ``prove_toy`` exposes the pad
          openings so the exact commitment equations can be checked in the open.
A8 / CB-1 The short-kernel-target binding assumption (coin-binding doc section 4.2) is
          NOT checked.  The toy hash-free kernel is trivially searchable, which is why the
          binding is an assumption, not a consequence of the algebra.  The toy's
          "substituted value" negative is refused because the witness is held fixed; it is
          not evidence that an adversary cannot find another witness.
c*-UNIT   The extracted relaxation ``c*`` must be a unit in every slot.  The toy checks the
          unit condition on the value it is given (``check_relaxation_units``); it cannot
          model the challenge-space distribution, which is open item 9 of
          ``docs/SOUNDNESS-PROOFS.md``.
A6        Alpha/beta slot accounting for the range checks is assumed; the toy checks
          ``b^2 = b`` slot-wise directly instead of accounting for the challenge.  Honest
          digits are slot-0 message bits, and the toy also models a prover choosing binary
          off-slot digits: E7's ``e``-weighted form refuses the resulting non-canonical
          output (round-2 review finding C1).  That is a check of the equation as written,
          not the α-slot argument, so it is not a proof of full output canonicality.
A9        The two-relation one-proof composition is assumed; the toy checks each input's
          24-row relation separately against a shared statement, and does not model a
          single SMILE proof covering both.
A10       Input range by induction is assumed; the toy range-proves outputs only, as
          ``docs/CONFIDENTIAL-V2-DESIGN.md`` section 3.4 does.  Input amounts are therefore
          NOT range-checked here (the design's conservative variant is not modelled).
FS/NORMS  Fiat-Shamir, rejection sampling, commitment hiding/binding, Gaussian widths and
          response norms are not modelled at all.

Standard library only; no import from ``radix_core``.  Run from the repository root::

    python experiments/confidential_v2/statement.py

The tests live in ``experiments/confidential_v2/test_statement.py``.
"""

from __future__ import annotations

import dataclasses
import enum
import functools
import random
import sys

# --------------------------------------------------------------------------------------
# 1. Real reference constants (documentation only).  These are the numbers of
#    docs/CONFIDENTIAL-V2-DESIGN.md, docs/CONFIDENTIAL-V2-COIN-BINDING.md and
#    experiments/confidential_v2/statement_sketch.py.  They are NOT used by any toy
#    computation; `test_statement.py` cross-checks them against statement_sketch.py so the
#    transcription cannot silently drift.  No real-parameter computation happens here.
# --------------------------------------------------------------------------------------

REAL_Q = 4_294_966_337            # real modulus q = PROTOTYPE_MODULUS (prime)
REAL_D = 128                      # real ring degree, X^128 + 1
REAL_SLOTS = 32                   # real quartic CRT slots, R_q ~ prod F_{q^4}
REAL_RING_SIZE = 1_024            # real ring size SLOTS ** DEPTH
REAL_KEY_ROWS = 4                 # real key rows of A (MATRIX_ROWS)
REAL_KEY_WIDTH = 13               # real key-secret width (MATRIX_COLS / ELL)
REAL_TAG_ROWS = 1                 # real tag rows of A'
REAL_COIN_HEAD_ROWS = 18          # kappa_c: real B_c rows of the note coin
REAL_COIN_WIDTH = 21              # lambda_c: real note-coin opening width
REAL_MAX_ATOM_V2 = 1 << 30        # proposed V2 amount bound 2^30
REAL_RANGE_BITS = 30              # real slot-0 bit planes per amount
REAL_MAX_INPUTS = 2               # recommended MAX_INPUTS_V2
REAL_MAX_OUTPUTS = 2              # recommended MAX_OUTPUTS_V2
REAL_RELATION_ROWS = REAL_KEY_ROWS + REAL_TAG_ROWS + REAL_COIN_HEAD_ROWS + 1  # 24
REAL_RELATION_WITNESS = REAL_KEY_WIDTH + REAL_COIN_WIDTH                      # 34

RingElem = tuple[int, ...]          # one ring element: degree coefficients, mod q_toy
RingVec = tuple[RingElem, ...]      # a vector of ring elements
RingMatrix = tuple[RingVec, ...]    # rows of ring elements


# --------------------------------------------------------------------------------------
# 2. Toy ring arithmetic.  R_toy = F_q[X]/(X^d + 1), d a power of two, chosen so that
#    X^d + 1 splits into d linear factors over F_q (the real ring splits into 32 QUARTIC
#    factors; the toy keeps the product-of-fields structure with scalar slots).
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
    """Divide an ascending-coefficient polynomial by (X - root), returning the quotient.

    The remainder is zero for the polynomials used here (X^d + 1 at a root), but it is
    not returned; callers only use this on multiples.
    """
    degree = len(coefficients) - 1
    descending = list(reversed(coefficients))
    quotient_desc = [descending[0] % q]
    for index in range(1, degree):
        quotient_desc.append((descending[index] + quotient_desc[-1] * root) % q)
    return tuple(reversed(quotient_desc))


class ToyRing:
    """The toy ring F_q[X]/(X^d + 1) with an explicit linear-slot CRT.

    Toy only: ``q`` is a small prime and ``d`` a power of two such that ``X^d + 1`` splits
    into ``d`` linear factors over F_q.  The real R_q has degree 128 and 32 quartic slots;
    the toy has degree 4 and 4 scalar slots.  Elements are ascending coefficient tuples;
    slot values are the evaluations at the d roots of ``X^d + 1``.

    No norm, distribution or security property is modelled: "short" here only means small
    integer coefficients, not a bounded norm.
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
        # The CRT idempotents must behave: slot j of e_k is 1 iff j == k.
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

    def neg(self, value: RingElem) -> RingElem:
        return tuple((-a) % self.q for a in value)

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
        roots_distinct = len(set(self.roots)) == degree
        checks.append(("toy roots distinct", roots_distinct, f"roots = {self.roots}"))
        on_curve = all(pow(root, degree, q) == q - 1 for root in self.roots)
        checks.append(("toy roots satisfy X^d + 1 = 0", on_curve,
                       "X^4 + 1 = 0 at every toy root"))
        sample = tuple((index + 3) % q for index in range(degree))
        roundtrip = self.from_slots(self.slots(sample)) == sample
        checks.append(("CRT round-trip", roundtrip, "from_slots(slots(x)) == x"))
        other = tuple((5 * index + 1) % q for index in range(degree))
        product_ok = self.mul(sample, other) == self.mul(other, sample)
        slot_product_ok = self.slots(self.mul(sample, other)) == tuple(
            (a * b) % q for a, b in zip(self.slots(sample), self.slots(other)))
        checks.append(("toy multiplication is commutative", product_ok,
                       "a*b == b*a in the negacyclic toy ring"))
        checks.append(("toy multiplication is slot-wise", slot_product_ok,
                       "slots(a*b) == slots(a)*slots(b) per slot"))
        unit = self.from_slots(tuple(index + 1 for index in range(degree)))
        inverse_ok = self.is_unit(unit) and self.mul(unit, self.inv(unit)) == self.one
        checks.append(("toy inverse", inverse_ok,
                       "a unit has an inverse in the toy ring"))
        return tuple(checks)


@functools.lru_cache(maxsize=None)
def toy_ring(q: int, degree: int) -> ToyRing:
    """Cached construction of the toy ring for (q, degree)."""
    return ToyRing(q, degree)


# --------------------------------------------------------------------------------------
# 3. Toy parameters.  Every constant is labelled toy; the real reference values above are
#    never constructed (the real ring splits into quartic, not linear, slots).
# --------------------------------------------------------------------------------------

def no_wrap_holds(q: int, max_atom_v2: int, n_in: int, n_out: int) -> bool:
    """The exact no-wrap inequality of docs/CONFIDENTIAL-V2-MINT.md section 4.2.

    Toy arithmetic.  With every amount and the fee in ``[0, MAX_ATOM_V2)`` the balance
    congruence forces the integer difference to be zero only if

        n_in  * (MAX_ATOM_V2 - 1) < q     (largest positive residual)
        (n_out + 1) * (MAX_ATOM_V2 - 1) < q   (largest negative residual, fee is the +1)

    ``fee`` is not a separate argument because the design's inequality folds it into
    ``n_out + 1``.  This is a shape/parameter rule, not a proof: it assumes amounts are
    bounded, which is the range proof (outputs, A6) plus the range induction (inputs, A10,
    both assumed, not modelled).
    """
    if min(n_in, n_out, q, max_atom_v2) < 0:
        raise ValueError("no-wrap inputs must be non-negative")
    return (n_in * (max_atom_v2 - 1) < q
            and (n_out + 1) * (max_atom_v2 - 1) < q)


@dataclasses.dataclass(frozen=True)
class V2Params:
    """Toy parameters for the statement.  Every field is a toy constant.

    The structural widths (key/tag/coin rows, key/coin widths) are transcribed from the
    design and are not downsized, so the 24-row / 34-witness dimension cross-check against
    ``statement_sketch.py`` is meaningful.  The arithmetic constants (q, ring degree, ring
    size, amount bound, range bits) are downsized for a fast standard-library toy.
    """

    #: TOY prime modulus.  Real q = 4,294,966,337 (REAL_Q).  Chosen so X^4 + 1 splits.
    q_toy: int = 65_537
    #: TOY ring degree (X^4 + 1).  Real degree is 128 with 32 quartic slots (REAL_D).
    d_toy: int = 4
    #: TOY ring size in members.  Real ring is 1,024 = 32^2 (REAL_RING_SIZE).
    ring_size: int = 8
    #: TOY copies of the recommended real input/output caps (2-in/2-out).
    max_inputs: int = 2
    max_outputs: int = 2
    #: TOY amount bound 2^12.  Real MAX_ATOM_V2 = 2^30; chosen so the no-wrap inequality
    #: of the mint doc holds at q_toy for the toy shape.
    max_atom_v2: int = 1 << 12
    #: TOY range bit planes (12).  Real slot-0 range uses 30 planes (REAL_RANGE_BITS).
    range_bits: int = 12
    #: Structural widths transcribed from the design (not downsized).
    key_rows: int = 4             # A rows
    key_width: int = 13           # s width (ELL)
    tag_rows: int = 1             # A' rows
    coin_head_rows: int = 18      # B_c rows
    coin_width: int = 21          # rho width (lambda_c)

    def __post_init__(self) -> None:
        if not _is_prime(self.q_toy):
            raise ValueError(f"q_toy must be a prime (toy field), got {self.q_toy!r}")
        if self.d_toy < 2 or self.d_toy & (self.d_toy - 1):
            raise ValueError(f"d_toy must be a power of two >= 2, got {self.d_toy!r}")
        if self.ring_size < 1 or self.max_inputs < 1 or self.max_outputs < 1:
            raise ValueError("ring_size and the count caps must be positive")
        if self.range_bits < 1 or self.max_atom_v2 != 1 << self.range_bits:
            raise ValueError("max_atom_v2 must equal 1 << range_bits (toy power-of-two rule)")
        if self.max_atom_v2 > self.q_toy:
            raise ValueError("max_atom_v2 must not exceed q_toy")
        if min(self.key_rows, self.key_width, self.tag_rows,
               self.coin_head_rows, self.coin_width) < 1:
            raise ValueError("structural widths must be positive")
        # Fail early if the toy ring cannot be built for these two constants.
        toy_ring(self.q_toy, self.d_toy)

    @classmethod
    def toy(cls) -> "V2Params":
        """The canonical toy parameter set used by the tests and by ``main``."""
        return cls()

    def ring(self) -> ToyRing:
        return toy_ring(self.q_toy, self.d_toy)

    def no_wrap_ok(self, n_in: int, n_out: int) -> bool:
        return no_wrap_holds(self.q_toy, self.max_atom_v2, n_in, n_out)


@dataclasses.dataclass(frozen=True)
class ToyMatrices:
    """The toy public matrices (deterministic in the parameters; not the real matrices).

    ``A``   (key_rows x key_width)     ring membership rows
    ``A_tag`` (tag_rows x key_width)   tag rows
    ``B_c`` (coin_head_rows x coin_width)  note-coin head rows
    ``b_c`` (1 x coin_width)           note-coin message row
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
def toy_matrices(params: V2Params) -> ToyMatrices:
    """Deterministic toy matrices for the parameters.  Not the real protocol matrices."""
    ring = params.ring()
    rng = random.Random(
        f"radix/confidential-v2/toy-matrices/{params.q_toy}/{params.d_toy}/"
        f"{params.key_rows}/{params.key_width}/{params.tag_rows}/"
        f"{params.coin_head_rows}/{params.coin_width}"
    )
    return ToyMatrices(
        A=_random_matrix(rng, ring, params.key_rows, params.key_width),
        A_tag=_random_matrix(rng, ring, params.tag_rows, params.key_width),
        B_c=_random_matrix(rng, ring, params.coin_head_rows, params.coin_width),
        b_c=_random_matrix(rng, ring, 1, params.coin_width),
    )


def relation_blocks(params: V2Params) -> tuple[tuple[str, int], ...]:
    """(name, row count) of the per-input relation, in matrix order; 24 rows in total."""
    return (
        ("A (ring membership)", params.key_rows),
        ("A' (linkable tag)", params.tag_rows),
        ("B_c (coin head)", params.coin_head_rows),
        ("b_c (coin message)", 1),
    )


def relation_row_count(params: V2Params) -> int:
    return sum(rows for _name, rows in relation_blocks(params))


def relation_witness_width(params: V2Params) -> int:
    return params.key_width + params.coin_width


#: The number of amount-layer relation challenges of the adopted 2-in/2-out design before
#: the canonicalisation relations E8/E9: ``n_out`` range (E7) + 1 balance (E6) +
#: ``n_coins`` anchor zero-sum (coin-binding doc section 3.4) = 7.  Adding the two
#: canonical input relations E8/E9 gives 9 (review finding A3, PLAN C-25).  E7 itself is
#: amount-weight-1 with ``e``-weighted digits (round-2 review finding C1); that repairs the
#: equation without adding a relation.
AMOUNT_RELATIONS_2IN2OUT_BEFORE_CANONICAL = 2 + 1 + 4
AMOUNT_RELATIONS_2IN2OUT_AFTER_CANONICAL = AMOUNT_RELATIONS_2IN2OUT_BEFORE_CANONICAL + 2


def amount_relation_blocks(n_inputs: int, n_outputs: int
                           ) -> tuple[tuple[str, int, bool], ...]:
    """(name, count, modelled) of the transaction's amount-layer relations.

    The third field says whether the toy executes the relation: range (E7, amount weight 1,
    ``e``-weighted digits), balance (E6) and the canonical-input relations (E8/E9) are
    executed; the challenge-weighted anchor zero-sum relations are counted for the design's
    total but are replaced here by the exact anchor commitment equations checked in the
    open (A11 assumed).  For 2-in/2-out this is 7 relations before E8/E9 and 9 after.
    """
    if n_inputs < 1 or n_outputs < 1:
        raise ValueError("amount relation counts need at least one input and one output")
    return (
        ("E7 range per output (e-weighted digits)", n_outputs, True),
        ("E6 balance", 1, True),
        ("anchor zero-sum (coin-binding 3.4; A11)", n_inputs + n_outputs, False),
        ("E8/E9 canonical input amounts", n_inputs, True),
    )


def amount_relation_count(n_inputs: int, n_outputs: int) -> int:
    """Design relation challenges in the amount layer, 7 before E8/E9 and 9 after."""
    return sum(count for _name, count, _modelled
               in amount_relation_blocks(n_inputs, n_outputs))


def modelled_amount_relation_count(n_inputs: int, n_outputs: int) -> int:
    """Amount-layer relations the toy actually executes (range + balance + E8/E9)."""
    return sum(count for _name, count, modelled
               in amount_relation_blocks(n_inputs, n_outputs) if modelled)


# --------------------------------------------------------------------------------------
# 4. Statement and proof data classes.
# --------------------------------------------------------------------------------------

@dataclasses.dataclass(frozen=True)
class NoteCoin:
    """The ledger note coin ``C = (t_0, u)``.

    ``t_0 = B_c * rho_coin`` (coin_head_rows components) and
    ``u = <b_c, rho_coin> + v * e`` (one component) for the note's hidden value v.
    The toy keeps the value nowhere: only the coin bytes are "public".
    """

    t_0: RingVec
    u: RingElem


@dataclasses.dataclass(frozen=True)
class Note:
    """A ledger note: key vector, value coin, and hint (hint unused by the equations)."""

    key: RingVec
    coin: NoteCoin
    hint: bytes = b""


@dataclasses.dataclass(frozen=True)
class AmountSlot:
    """One position in the transaction's amount-message layout.

    ``role`` is "input" or "output", ``index`` is the position inside that role, ``slot``
    is the amount-message slot the amount lives in (0 in both toy and design), and
    ``range_bits`` / ``range_proven`` record whether that amount carries a range proof.
    The toy mirrors the design's default: outputs are range-proven (A6 assumed), inputs are
    range-bounded only by the range induction A10 (assumed, not modelled).
    """

    role: str
    index: int
    slot: int
    range_bits: int
    range_proven: bool


@dataclasses.dataclass(frozen=True)
class MemberComponent:
    """The 24-row per-member component for one ring member (coin-binding doc section 3.3).

    The 24 components are ``key (4) || tag (1) || coin_head (18) || coin_message (1)``.
    ``coin_head`` and ``coin_message`` are the public ledger coin shifted by the proof's
    fresh anchors: ``t_{0,j} - T_0`` and ``u_j - t'``.
    """

    member_index: int
    key: RingVec
    tag: RingVec
    coin_head: RingVec
    coin_message: RingElem


@dataclasses.dataclass(frozen=True)
class InputWitness:
    """The toy witness for one input.

    ``index`` and ``secret`` are the hidden ring index and key secret; ``note_opening`` is
    the ledger coin opening rho_iota; ``pad_opening`` is the fresh proof-commitment block
    rho_tilde; ``relation_opening`` is the relation witness rho_w.  Honestly
    ``relation_opening = note_opening - pad_opening``; after a c*-relaxation it is scaled by
    c* and the extraction step divides it back (``extract_coin_opening``).

    In the real system none of these is transmitted: A3/A11 extract them.  The toy proves
    and verifies by *assuming* the extraction and checking its output.
    """

    index: int
    secret: RingVec
    note_opening: RingVec
    pad_opening: RingVec
    relation_opening: RingVec


@dataclasses.dataclass(frozen=True)
class V2ToyProof:
    """The proof-side data a toy verifier needs (witness included; see the module header).

    Coin order is inputs first, then outputs.  ``head_anchors[c]`` is the fresh 18-component
    ``T_0 = B_c * rho_tilde`` anchor; ``amount_anchors[c]`` is ``t' = <b_c, rho_tilde> + A``.
    For an output, the pair ``(head_anchors[n_in+j], amount_anchors[n_in+j])`` IS the derived
    output coin (the "derive, never accept" byte rule).  ``amount_messages[c]`` is the
    committed amount message ``A_c = v_c * e`` consumed by balance and range; it is hidden
    in the real system and visible in the toy.
    """

    head_anchors: tuple[RingVec, ...]
    amount_anchors: tuple[RingElem, ...]
    amount_messages: tuple[RingElem, ...]
    range_digits: tuple[tuple[RingElem, ...], ...]
    pad_openings: tuple[RingVec, ...]
    inputs: tuple[InputWitness, ...]
    relaxation: tuple[RingElem, ...]


class V2Error(enum.Enum):
    """The distinct refusal codes of the toy statement's acceptance predicates."""

    SHAPE = "shape-count-dimension"
    NO_WRAP = "no-wrap-shape"
    RELAXATION_UNIT = "relaxation-unit"
    OUTPUT_COIN = "output-coin-derivation"
    ANCHOR = "anchor-commitment"
    RING = "ring-relation"
    TAG = "tag-relation"
    COIN_HEAD = "coin-head-relation"
    COIN_BINDING = "coin-binding-relation"
    BALANCE = "balance-relation"
    CANONICAL_INPUT = "canonical-input-amount"
    RANGE = "range-relation"
    ZERO_MEMBER_COMPONENT = "zero-member-component"
    ANONYMITY = "one-of-ring-anonymity"


@dataclasses.dataclass(frozen=True)
class V2Rejection:
    """One refusal: a stable code plus a human-readable detail."""

    code: V2Error
    detail: str


@dataclasses.dataclass(frozen=True)
class V2Verdict:
    """Result of ``verify_toy``: accepted, or the first refusing predicate."""

    ok: bool
    failure: V2Rejection | None = None


@dataclasses.dataclass(frozen=True)
class ExtractionResult:
    """Output of the simulated relaxed extraction for one input (A3/A11 assumed).

    ``rho_coin`` is the recovered ledger-coin opening; ``head_ok`` / ``message_ok`` are the
    two O-B conclusions: it opens the ledger coin head ``t_0`` and its message, together
    with the committed amount message, explains ``u``.  Conditional on c* being a unit and
    on the coin-binding assumption A8/CB-1, the amount message used by balance is thus the
    note's value; the toy does NOT check A8/CB-1.
    """

    input_index: int
    member_index: int
    unit_ok: bool
    rho_coin: RingVec | None
    head_ok: bool
    message_ok: bool
    amount_message: RingElem

    @property
    def ok(self) -> bool:
        return self.unit_ok and self.head_ok and self.message_ok


# --------------------------------------------------------------------------------------
# 5. The statement object with its acceptance predicates.
# --------------------------------------------------------------------------------------

@dataclasses.dataclass(frozen=True)
class V2Statement:
    """The public statement of one Confidential V2 transaction, at toy scale.

    The public members are the ordered input rings of ledger notes, the output keys and
    derived output coins, the fee, the tag rows, and the amount-message layout.  The
    hidden witness, the committed amount/bit messages and the fresh anchors are proof-side
    (``V2ToyProof``).  No input value and no witness is stored on the statement.
    """

    params: V2Params
    rings: tuple[tuple[Note, ...], ...]
    output_keys: tuple[RingVec, ...]
    output_coins: tuple[NoteCoin, ...]
    fee: int
    tags: tuple[RingVec, ...]
    amount_layout: tuple[AmountSlot, ...]

    # -- convenience -------------------------------------------------------------------
    @property
    def n_inputs(self) -> int:
        return sum(1 for slot in self.amount_layout if slot.role == "input")

    @property
    def n_outputs(self) -> int:
        return sum(1 for slot in self.amount_layout if slot.role == "output")

    @property
    def n_coins(self) -> int:
        return self.n_inputs + self.n_outputs

    def ring(self) -> ToyRing:
        return self.params.ring()

    def matrices(self) -> ToyMatrices:
        return toy_matrices(self.params)

    def _member(self, proof: V2ToyProof, input_index: int) -> Note:
        return self.rings[input_index][proof.inputs[input_index].index]

    @staticmethod
    def _coin_label(statement: "V2Statement", coin_index: int) -> str:
        if coin_index < statement.n_inputs:
            return f"input {coin_index}"
        return f"output {coin_index - statement.n_inputs}"

    # -- member components and the 24-row relation -------------------------------------
    def member_components(self, proof: V2ToyProof,
                          input_index: int) -> tuple[MemberComponent, ...]:
        """The 24-row per-member components for every member of one input's ring."""
        ring = self.ring()
        anchor_head = proof.head_anchors[input_index]
        anchor_amount = proof.amount_anchors[input_index]
        tag = self.tags[input_index]
        return tuple(
            MemberComponent(
                member_index=member_index,
                key=note.key,
                tag=tag,
                coin_head=ring.vec_sub(note.coin.t_0, anchor_head),
                coin_message=ring.sub(note.coin.u, anchor_amount),
            )
            for member_index, note in enumerate(self.rings[input_index])
        )

    def relation_vector(self, proof: V2ToyProof, input_index: int) -> tuple[RingElem, ...]:
        """The left-hand side ``M_i * w_i`` of the 24-row relation (24 ring elements)."""
        ring = self.ring()
        matrices = self.matrices()
        witness = proof.inputs[input_index]
        key_image = ring.mat_vec(matrices.A, witness.secret)
        tag_image = ring.mat_vec(matrices.A_tag, witness.secret)
        head_image = ring.mat_vec(matrices.B_c, witness.relation_opening)
        message_image = ring.dot(matrices.b_c[0], witness.relation_opening)
        return key_image + tag_image + head_image + (message_image,)

    def relation_target(self, proof: V2ToyProof, input_index: int) -> tuple[RingElem, ...]:
        """The right-hand side ``c* * E_iota`` of the 24-row relation (relaxed form)."""
        ring = self.ring()
        member = self._member(proof, input_index)
        component = MemberComponent(
            member_index=proof.inputs[input_index].index,
            key=member.key,
            tag=self.tags[input_index],
            coin_head=ring.vec_sub(member.coin.t_0, proof.head_anchors[input_index]),
            coin_message=ring.sub(member.coin.u, proof.amount_anchors[input_index]),
        )
        relaxation = proof.relaxation[input_index]
        return tuple(ring.mul(relaxation, value)
                     for value in component.key + component.tag + component.coin_head
                     + (component.coin_message,))

    def relation_residual(self, proof: V2ToyProof,
                          input_index: int) -> tuple[RingElem, ...]:
        """``M_i * w_i - c* * E_iota``; all-zero iff the 24-row relation holds."""
        return self.ring().vec_sub(self.relation_vector(proof, input_index),
                                   self.relation_target(proof, input_index))

    # -- acceptance predicates ---------------------------------------------------------
    def check_shape(self, proof: V2ToyProof) -> V2Rejection | None:
        """Counts, dimensions, layout order and fee range (no statement-level canonical rule).

        Canonical amount messages are deliberately **not** a shape rule: a statement-level
        "amounts must be slot-0" test is exactly the gap review finding A3 identified in
        the earlier toys, because the real verifier has no such predicate.  Here the
        canonical property is enforced by the amount relations themselves -- E7 with
        amount weight 1 and ``e``-weighted digits for outputs, E8/E9 for inputs -- so an
        off-slot amount passes this predicate and is refused by ``check_range_relation`` or
        ``check_canonical_input_relation``.
        """
        params = self.params
        degree = params.d_toy
        n_in, n_out = self.n_inputs, self.n_outputs

        def reject(detail: str) -> V2Rejection:
            return V2Rejection(V2Error.SHAPE, detail)

        def ring_vec_ok(value, count: int) -> bool:
            return len(value) == count and all(len(element) == degree for element in value)

        roles = [slot.role for slot in self.amount_layout]
        if roles != ["input"] * n_in + ["output"] * n_out:
            return reject("amount-message layout must list all inputs before all outputs")
        if not 1 <= n_in <= params.max_inputs:
            return reject(f"{n_in} inputs outside [1, {params.max_inputs}]")
        if not 1 <= n_out <= params.max_outputs:
            return reject(f"{n_out} outputs outside [1, {params.max_outputs}]")
        in_index = out_index = 0
        for slot in self.amount_layout:
            if slot.role == "input":
                if slot.index != in_index:
                    return reject(f"input layout index {slot.index} != {in_index}")
                in_index += 1
                if slot.slot != 0 or slot.range_proven or slot.range_bits != 0:
                    return reject("input amounts are slot-0 and not range-proven (A10 assumed)")
            else:
                if slot.index != out_index:
                    return reject(f"output layout index {slot.index} != {out_index}")
                out_index += 1
                if (slot.slot != 0 or not slot.range_proven
                        or slot.range_bits != params.range_bits):
                    return reject("output amounts are slot-0 and range-proven with "
                                  f"{params.range_bits} bits")
        if len(self.rings) != n_in:
            return reject(f"statement has {len(self.rings)} rings for {n_in} inputs")
        for input_index, members in enumerate(self.rings):
            if len(members) != params.ring_size:
                return reject(f"ring {input_index} has {len(members)} members, "
                              f"expected {params.ring_size}")
            for member_index, note in enumerate(members):
                if not ring_vec_ok(note.key, params.key_rows):
                    return reject(f"ring {input_index} member {member_index}: key width")
                if not ring_vec_ok(note.coin.t_0, params.coin_head_rows):
                    return reject(f"ring {input_index} member {member_index}: t_0 width")
                if len(note.coin.u) != degree:
                    return reject(f"ring {input_index} member {member_index}: u not a ring element")
        if len(self.output_keys) != n_out or len(self.output_coins) != n_out:
            return reject("output key/coin count does not match the layout")
        for output_index, key in enumerate(self.output_keys):
            if not ring_vec_ok(key, params.key_rows):
                return reject(f"output {output_index}: key width")
        for output_index, coin in enumerate(self.output_coins):
            if not ring_vec_ok(coin.t_0, params.coin_head_rows) or len(coin.u) != degree:
                return reject(f"output {output_index}: coin dimensions")
        if len(self.tags) != n_in:
            return reject(f"{len(self.tags)} tag rows for {n_in} inputs")
        for input_index, tag in enumerate(self.tags):
            if not ring_vec_ok(tag, params.tag_rows):
                return reject(f"tag row {input_index}: width")
        if len(proof.head_anchors) != self.n_coins:
            return reject("head-anchor count does not match the coin count")
        if not all(ring_vec_ok(anchor, params.coin_head_rows)
                   for anchor in proof.head_anchors):
            return reject("head anchor: width")
        if len(proof.amount_anchors) != self.n_coins or any(
                len(anchor) != degree for anchor in proof.amount_anchors):
            return reject("amount-anchor count/dimensions")
        if len(proof.amount_messages) != self.n_coins:
            return reject("amount-message count does not match the layout")
        for position, message in enumerate(proof.amount_messages):
            if len(message) != degree:
                return reject(f"amount message {position} is not a ring element")
            # Canonicality (A_c = v*e) is NOT checked here: the amount relations do it.
            # See this predicate's docstring and check_canonical_input_relation.
        if len(proof.pad_openings) != self.n_coins or not all(
                ring_vec_ok(pad, params.coin_width) for pad in proof.pad_openings):
            return reject("pad-opening count/dimensions")
        proven_slots = [slot for slot in self.amount_layout if slot.range_proven]
        if len(proof.range_digits) != len(proven_slots):
            return reject(f"{len(proof.range_digits)} range-digit groups for "
                          f"{len(proven_slots)} range-proven amounts")
        for group, slot in zip(proof.range_digits, proven_slots):
            if len(group) != slot.range_bits:
                return reject(f"range-digit group has {len(group)} digits, "
                              f"expected {slot.range_bits}")
            if any(len(digit) != degree for digit in group):
                return reject("range digit is not a ring element")
        if len(proof.inputs) != n_in or len(proof.relaxation) != n_in:
            return reject("witness/relaxation count does not match the input count")
        for input_index, witness in enumerate(proof.inputs):
            if not isinstance(witness.index, int) or not 0 <= witness.index < params.ring_size:
                return reject(f"input {input_index}: witness index outside the ring")
            if not ring_vec_ok(witness.secret, params.key_width):
                return reject(f"input {input_index}: secret width")
            for name in ("note_opening", "pad_opening", "relation_opening"):
                if not ring_vec_ok(getattr(witness, name), params.coin_width):
                    return reject(f"input {input_index}: {name} width")
            if len(proof.relaxation[input_index]) != degree:
                return reject(f"input {input_index}: relaxation c* is not a ring element")
        if not isinstance(self.fee, int) or isinstance(self.fee, bool) \
                or not 0 <= self.fee < params.max_atom_v2:
            return reject(f"fee {self.fee!r} outside [0, MAX_ATOM_V2)")
        return None

    def check_no_wrap(self, proof: V2ToyProof | None = None) -> V2Rejection | None:
        """The mint doc's exact no-wrap inequality for this transaction's shape.

        ``proof`` is unused; the argument keeps the predicate interface uniform.  The rule
        is parameter/count-only (the design cannot see hidden values), so this predicate is
        the consensus shape rule and not a check of any particular amount.
        """
        del proof
        params = self.params
        n_in, n_out = self.n_inputs, self.n_outputs
        positive = n_in * (params.max_atom_v2 - 1)
        negative = (n_out + 1) * (params.max_atom_v2 - 1)
        if positive >= params.q_toy:
            return V2Rejection(
                V2Error.NO_WRAP,
                f"n_in*(MAX_ATOM_V2-1) = {positive} >= q_toy = {params.q_toy}: "
                "the balance congruence need not be an integer equality (wrap reachable)",
            )
        if negative >= params.q_toy:
            return V2Rejection(
                V2Error.NO_WRAP,
                f"(n_out+1)*(MAX_ATOM_V2-1) = {negative} >= q_toy = {params.q_toy}: "
                "the fee-inclusive negative residual can wrap",
            )
        return None

    def check_relaxation_units(self, proof: V2ToyProof) -> V2Rejection | None:
        """The extracted c* must be a unit in every slot (assumed event, checked here)."""
        ring = self.ring()
        for input_index, relaxation in enumerate(proof.relaxation):
            if not ring.is_unit(relaxation):
                return V2Rejection(
                    V2Error.RELAXATION_UNIT,
                    f"input {input_index}: relaxation c* has a zero slot "
                    f"(slots = {ring.slots(relaxation)}); the relaxed equation is vacuous there",
                )
        return None

    def check_output_derivation(self, proof: V2ToyProof) -> V2Rejection | None:
        """An output coin must be the proof's own anchor bytes, never a wire value."""
        n_in = self.n_inputs
        for output_index, coin in enumerate(self.output_coins):
            derived = NoteCoin(
                t_0=proof.head_anchors[n_in + output_index],
                u=proof.amount_anchors[n_in + output_index],
            )
            if coin != derived:
                return V2Rejection(
                    V2Error.OUTPUT_COIN,
                    f"output {output_index}: statement coin != proof-derived anchor "
                    "(derive-never-accept rule of the design)",
                )
        return None

    def check_anchor_commitments(self, proof: V2ToyProof) -> V2Rejection | None:
        """Exact (not c*-scaled) commitment equations for every coin's fresh anchors.

        Assumed A11: in the real protocol the verifier never sees ``rho_tilde``; an
        extracted opening is assumed available and the BDLOP commitment equation is exact.
        The toy exposes the pad openings and checks the equation in the open.
        """
        ring = self.ring()
        matrices = self.matrices()
        for coin_index in range(self.n_coins):
            pad = proof.pad_openings[coin_index]
            derived_head = ring.mat_vec(matrices.B_c, pad)
            if derived_head != proof.head_anchors[coin_index]:
                return V2Rejection(
                    V2Error.ANCHOR,
                    f"{self._coin_label(self, coin_index)}: T_0 != B_c * rho_tilde",
                )
            derived_amount = ring.add(ring.dot(matrices.b_c[0], pad),
                                      proof.amount_messages[coin_index])
            if derived_amount != proof.amount_anchors[coin_index]:
                return V2Rejection(
                    V2Error.ANCHOR,
                    f"{self._coin_label(self, coin_index)}: t' != <b_c, rho_tilde> + A",
                )
        return None

    # -- the four blocks of the 24-row relation ----------------------------------------
    def check_ring_relation(self, proof: V2ToyProof) -> V2Rejection | None:
        """Rows 1-4: ``A * s_i = c* * P_iota`` (ring membership, keys only)."""
        ring = self.ring()
        matrices = self.matrices()
        for input_index, witness in enumerate(proof.inputs):
            member = self._member(proof, input_index)
            image = ring.mat_vec(matrices.A, witness.secret)
            target = ring.vec_scale(proof.relaxation[input_index], member.key)
            if image != target:
                return V2Rejection(
                    V2Error.RING,
                    f"input {input_index}: A*s != c* * P_iota "
                    f"(witness opens member {witness.index})",
                )
        return None

    def check_tag_relation(self, proof: V2ToyProof) -> V2Rejection | None:
        """Row 5: ``A' * s_i = c* * T_i`` (linkable tag from the same witness)."""
        ring = self.ring()
        matrices = self.matrices()
        for input_index, witness in enumerate(proof.inputs):
            image = ring.mat_vec(matrices.A_tag, witness.secret)
            target = ring.vec_scale(proof.relaxation[input_index],
                                    self.tags[input_index])
            if image != target:
                return V2Rejection(
                    V2Error.TAG,
                    f"input {input_index}: A'*s != c* * T (tag not from the opened witness)",
                )
        return None

    def check_coin_head_relation(self, proof: V2ToyProof) -> V2Rejection | None:
        """Rows 6-23: ``B_c * rho_w_i = c* * (t_{0,iota} - T_0,i)`` (opened coin head)."""
        ring = self.ring()
        matrices = self.matrices()
        for input_index, witness in enumerate(proof.inputs):
            member = self._member(proof, input_index)
            image = ring.mat_vec(matrices.B_c, witness.relation_opening)
            head = ring.vec_sub(member.coin.t_0, proof.head_anchors[input_index])
            target = ring.vec_scale(proof.relaxation[input_index], head)
            if image != target:
                return V2Rejection(
                    V2Error.COIN_HEAD,
                    f"input {input_index}: B_c*rho_w != c* * (t_0,iota - T_0)",
                )
        return None

    def check_coin_binding_relation(self, proof: V2ToyProof) -> V2Rejection | None:
        """Row 24: ``<b_c, rho_w_i> = c* * (u_iota - t'_i)`` (amount-message binding row).

        This is the row that carries the amount message: with the exact anchor equations,
        the survivor is "the proof's committed amount equals the ledger coin's message"
        (coin-binding doc section 3.3, equations (7)-(8)).
        """
        ring = self.ring()
        matrices = self.matrices()
        for input_index, witness in enumerate(proof.inputs):
            member = self._member(proof, input_index)
            image = ring.dot(matrices.b_c[0], witness.relation_opening)
            message = ring.sub(member.coin.u, proof.amount_anchors[input_index])
            target = ring.mul(proof.relaxation[input_index], message)
            if image != target:
                return V2Rejection(
                    V2Error.COIN_BINDING,
                    f"input {input_index}: <b_c,rho_w> != c* * (u_iota - t') "
                    "(committed amount not bound to the ledger coin's message)",
                )
        return None

    # -- amount layer ------------------------------------------------------------------
    def check_balance_relation(self, proof: V2ToyProof) -> V2Rejection | None:
        """E6: ``e * (sum_in A - sum_out A - fee * e) = 0`` over the amount messages."""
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
            return V2Rejection(
                V2Error.BALANCE,
                f"e*(sum_in - sum_out - fee) has slot-0 value {slot_zero} != 0 mod q_toy "
                f"(q_toy = {self.params.q_toy})",
            )
        return None

    def check_canonical_input_relation(self, proof: V2ToyProof) -> V2Rejection | None:
        """E8/E9: ``(1 - e) * A_in,i = 0`` for every input (canonical input amounts).

        Review finding A3: without these two relations every amount relation is
        ``e``-weighted, so an input amount message may carry an arbitrary off-slot
        component while the e-weighted balance residual is still zero.  The extraction
        target is then not ``c* * Delta * e`` but a broader class, and CB-1 as stated
        does not cover it.  One relation per input (E8, E9) canonicalises the amount
        before extraction at a cost of two relation challenges (7 -> 9 for 2-in/2-out).
        """
        ring = self.ring()
        off_slot = ring.sub(ring.one, ring.idempotent(0))
        for input_index in range(self.n_inputs):
            message = proof.amount_messages[input_index]
            residual = ring.mul(off_slot, message)
            if not ring.is_zero(residual):
                return V2Rejection(
                    V2Error.CANONICAL_INPUT,
                    f"input {input_index}: (1-e)*A_in != 0 (off-slot components "
                    f"{ring.slots(residual)[1:]}); the committed input amount is not "
                    "v*e, so the extraction target class is wider than CB-1's "
                    "c* * Delta * e",
                )
        return None

    def check_range_relation(self, proof: V2ToyProof) -> V2Rejection | None:
        """E7: ``A_out - sum_i 2^i * e * b_i = 0`` (amount weight 1, digits ``e``-weighted).

        The amount carries weight **1** and every digit is weighted by the slot-0 idempotent
        ``e`` (the repair of round-2 review finding C1).  With the honest slot-0 digits this
        is the full-ring equality ``A_out = sum_i 2^i b_i`` and it forces
        ``(1 - e) * A_out = 0``: the output amount message is canonical in every slot, not
        only in slot 0.  The earlier plain-digit form ``A_out = sum_i 2^i b_i`` did not force
        this -- binary off-slot digits could cancel an off-slot part of ``A_out`` exactly --
        which is the acceptance mutant reproduced in ``test_statement.py``.  The
        ``e``-weighting adds no relation (7 before E8/E9, 9 after); the ``b(b-1) = 0``
        binary checks stay.  Outputs only, as in the design's default (A6 for the alpha/beta
        accounting is assumed; input range by induction A10 is assumed and NOT checked).
        """
        ring = self.ring()
        slot_zero = ring.idempotent(0)
        proven_positions = [position for position, slot in enumerate(self.amount_layout)
                            if slot.range_proven]
        for digits, position in zip(proof.range_digits, proven_positions):
            amount = proof.amount_messages[position]
            for bit_index, digit in enumerate(digits):
                if ring.mul(digit, digit) != digit:
                    return V2Rejection(
                        V2Error.RANGE,
                        f"amount message {position} bit {bit_index}: b^2 != b "
                        f"(slots = {ring.slots(digit)}); not slot-wise binary",
                    )
            decomposed = ring.zero
            for bit_index, digit in enumerate(digits):
                # The digit enters only through e*b: its off-slot components may not cancel
                # an off-slot part of A_out (round-2 review finding C1).
                weighted_digit = ring.mul(slot_zero, digit)
                decomposed = ring.add(decomposed,
                                      ring.scale_int(1 << bit_index, weighted_digit))
            difference = ring.sub(amount, decomposed)
            if not ring.is_zero(difference):
                return V2Rejection(
                    V2Error.RANGE,
                    f"amount message {position}: A - sum_i 2^i*e*b_i != 0 "
                    f"(slots = {ring.slots(difference)}); E7 has amount weight 1 and "
                    "e-weighted digits, so the output amount is not canonical in every slot",
                )
            value = ring.slots(amount)[0]
            if not 0 <= value < self.params.max_atom_v2:
                return V2Rejection(
                    V2Error.RANGE,
                    f"amount message {position}: value {value} outside "
                    f"[0, MAX_ATOM_V2 = {self.params.max_atom_v2})",
                )
        return None

    # -- one-of-ring policy ------------------------------------------------------------
    def zero_component_members(self, proof: V2ToyProof
                               ) -> tuple[tuple[int, int], ...]:
        """(input index, ring position) pairs whose verifier-derived component is zero.

        For input ``i`` and ring member ``j`` the verifier derives the public coin component
        of COIN-BINDING §3.3::

            d_j = (t_0,j - T_0,in, u_j - t'_in)

        and this returns the pairs for which ``d_j`` is identically zero.  Review P1: with
        the canonical pad ``rho_tilde_in = rho_iota`` and an honest amount message,
        ``T_0,in = t_0,iota`` and ``t'_in = u_iota``, so the true member's ``d_j`` is the
        zero vector; the position is public and the effective set for that input is 1
        (PAD-RULE §2).  A consensus rule can refuse any statement containing such a
        component, at the cost of one vector equality per member per input.

        **Index-blind** means the predicate is evaluated from public data only: it scans
        every member position of every input and decides on the component being zero.  It
        does not read ``proof.inputs[i].index``, needs no witness and no extraction, and a
        zero component sitting on a decoy position is refused exactly as one on the true
        member.  It does not mean the check hides *where* the zero is -- that position is
        public arithmetic, and for the canonical leak it is the signer's.

        The check is not a pad-distribution test: a zero, constant, affine-with-public-
        ``delta`` or reused pad yields nonzero components and returns ``()``; those leaks
        remain a wallet rule (PAD-RULE §3).  Toy only: exact structural arithmetic;
        statistical hiding of ``T_0`` and ``t'`` for the other members is assumed
        (commitment hiding) and not tested.
        """
        ring = self.ring()
        zero_pairs: list[tuple[int, int]] = []
        for input_index in range(self.n_inputs):
            for component in self.member_components(proof, input_index):
                if all(ring.is_zero(element) for element in component.coin_head) \
                        and ring.is_zero(component.coin_message):
                    zero_pairs.append((input_index, component.member_index))
        return tuple(zero_pairs)

    def check_no_zero_member_component(self, proof: V2ToyProof) -> V2Rejection | None:
        """Consensus-level refusal of a statement with an identically-zero member component.

        Review P1 / PAD-RULE §3: reject a spend if any input has a ring member whose
        verifier-derived coin component ``(t_0,j - T_0,in, u_j - t'_in)`` is identically
        zero.  One vector comparison per member per input, no witness and no lattice work;
        index-blind by construction (``zero_component_members``).  This catches the
        canonical ``rho_tilde_in = rho_iota`` pad class; an honest fresh pad makes the
        equality hold only with negligible probability.

        It is the one pad-rule sub-rule a verifier can enforce.  It does **not** establish
        freshness, independence or the sampling distribution, and it is blind to the
        zero/constant/affine-with-public-``delta``/reused pads of PAD-RULE §3; those remain
        the wallet/builder rule.  In this tree the predicate is toy-level evidence, not an
        adopted consensus rule.
        """
        zero_pairs = self.zero_component_members(proof)
        if not zero_pairs:
            return None
        described = ", ".join(
            f"input {input_index} member {member_index}"
            for input_index, member_index in zero_pairs
        )
        return V2Rejection(
            V2Error.ZERO_MEMBER_COMPONENT,
            f"verifier-derived coin component (t_0,j - T_0, u_j - t') is identically zero "
            f"for {described}: a consensus rule refuses such a statement (cheap, "
            "index-blind; PAD-RULE §3).  The canonical rho_tilde = rho_iota pad makes the "
            "true member's component zero; a fresh pad does so only with negligible "
            "probability",
        )

    def one_of_ring_leaks(self, proof: V2ToyProof) -> tuple[tuple[int, int], ...]:
        """The structural condition of ``zero_component_members``, read as an anonymity leak.

        Kept as the anonymity classification, not as an acceptance predicate: a zero
        component means the verifier (or any observer) can find the opened member by
        inspection, which is exactly the named-input / Alt-B anonymity leak rejected in
        ``docs/CONFIDENTIAL-V2-COIN-BINDING.md`` §2.  ``verify_toy`` now refuses this
        statement class earlier, with the consensus code
        ``V2Error.ZERO_MEMBER_COMPONENT``; ``check_one_of_ring`` retains the separate
        ``V2Error.ANONYMITY`` classification for callers that want the consequence named.
        """
        return self.zero_component_members(proof)

    def check_one_of_ring(self, proof: V2ToyProof) -> V2Rejection | None:
        """Classify a self-naming (Alt-B style) proof as an anonymity leak.

        This is a policy classification, not the acceptance gate: the consensus predicate
        ``check_no_zero_member_component`` refuses the same structural condition in
        ``verify_toy`` with its own stable code, so this method is not called on the
        verifier path.  It remains to report the anonymity consequence separately (the
        effective anonymity set for that input is 1) and for the analysis that distinguishes
        "the algebra is valid" from "the statement singles out a member".
        """
        leaks = self.one_of_ring_leaks(proof)
        if not leaks:
            return None
        described = ", ".join(
            f"input {input_index} member {member_index}" for input_index, member_index in leaks
        )
        return V2Rejection(
            V2Error.ANONYMITY,
            f"per-member component is identically zero for {described}: named-input "
            "anonymity leak (effective set collapses to 1); the honest construction uses "
            "fresh hiding anchors",
        )


# --------------------------------------------------------------------------------------
# 6. Honest construction (toy prover), simulated extraction, and the toy verifier.
# --------------------------------------------------------------------------------------

def _coin_from_opening(ring: ToyRing, matrices: ToyMatrices, ring_opening: RingVec,
                       value: int) -> NoteCoin:
    """``t_0 = B_c * rho``, ``u = <b_c, rho> + v * e`` (the note-creation equations)."""
    return NoteCoin(
        t_0=ring.mat_vec(matrices.B_c, ring_opening),
        u=ring.add(ring.dot(matrices.b_c[0], ring_opening),
                   ring.amount_element(value)),
    )


def _make_key(ring: ToyRing, matrices: ToyMatrices, secret: RingVec) -> RingVec:
    return ring.mat_vec(matrices.A, secret)


def prove_toy(
    params: V2Params,
    *,
    seed: int = 0,
    n_inputs: int | None = None,
    n_outputs: int | None = None,
    fee: int | None = None,
    input_values=None,
    output_values=None,
    named_input: bool = False,
    require_balance: bool = True,
) -> tuple[V2Statement, V2ToyProof]:
    """Construct an honest toy statement and its witness/statement data.

    Toy only: this is not a prover.  It generates a toy ledger (rings of notes), opens one
    note per input, derives output coins from fresh anchors, and returns the data
    ``verify_toy`` checks.  There is no commitment, no transcript and no proof; the
    "witness" is handed to the checker directly (A3/A11 assumed).

    ``named_input=True`` sets each input's fresh pad to the note's own opening, producing
    the rejected Alt-B self-naming shape (used by the anonymity-leak test).

    ``require_balance=False`` builds the amount data exactly as supplied; it exists only so
    a negative test can construct a congruent-but-wrapping amount tuple under a
    deliberately over-wide parameter set (the mint doc W2 shape).  It is not an honest
    prover mode.
    """
    ring = params.ring()
    matrices = toy_matrices(params)
    rng = random.Random(f"radix/confidential-v2/toy/prove/{seed}")
    n_in = params.max_inputs if n_inputs is None else n_inputs
    n_out = params.max_outputs if n_outputs is None else n_outputs
    if not 1 <= n_in <= params.max_inputs:
        raise ValueError(f"n_inputs must be in [1, {params.max_inputs}], got {n_in}")
    if not 1 <= n_out <= params.max_outputs:
        raise ValueError(f"n_outputs must be in [1, {params.max_outputs}], got {n_out}")
    fee = 1 if fee is None else fee
    if not isinstance(fee, int) or not 0 <= fee < params.max_atom_v2:
        raise ValueError(f"fee must be an integer in [0, MAX_ATOM_V2), got {fee!r}")

    # -- toy ledger: `n_in` independent ordered rings of `ring_size` notes. -------------
    ring_secrets: list[tuple[RingVec, ...]] = []
    ring_notes: list[tuple[Note, ...]] = []
    signer_indices: list[int] = []
    for _input_index in range(n_in):
        secrets: list[RingVec] = []
        notes: list[Note] = []
        for _member_index in range(params.ring_size):
            secret = tuple(ring.random_short(rng, 5) for _ in range(params.key_width))
            opening = tuple(ring.random_short(rng, 2) for _ in range(params.coin_width))
            value = rng.randrange(params.max_atom_v2)
            notes.append(Note(key=_make_key(ring, matrices, secret),
                              coin=_coin_from_opening(ring, matrices, opening, value)))
            secrets.append(secret)
        signer_indices.append(rng.randrange(params.ring_size))
        ring_secrets.append(tuple(secrets))
        ring_notes.append(tuple(notes))

    # -- input values (re-coin the opened notes so the ledger really holds them). ------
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
    note_openings: list[RingVec] = []
    for input_index in range(n_in):
        index = signer_indices[input_index]
        opening = tuple(ring.random_short(rng, 2) for _ in range(params.coin_width))
        note_openings.append(opening)
        members = list(ring_notes[input_index])
        note = members[index]
        members[index] = Note(key=note.key,
                              coin=_coin_from_opening(ring, matrices, opening,
                                                      values_in[input_index]),
                              hint=note.hint)
        ring_notes[input_index] = tuple(members)

    # -- output values and the integer-balance policy. ---------------------------------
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

    # -- witness, anchors and committed amount messages. -------------------------------
    inputs: list[InputWitness] = []
    head_anchors: list[RingVec] = []
    amount_anchors: list[RingElem] = []
    amount_messages: list[RingElem] = []
    pad_openings: list[RingVec] = []
    for input_index in range(n_in):
        index = signer_indices[input_index]
        secret = ring_secrets[input_index][index]
        note_opening = note_openings[input_index]
        if named_input:
            pad_opening = note_opening  # Alt-B: T_0 == t_0 and t' == u for this member
        else:
            pad_opening = tuple(ring.random_short(rng, 2)
                                for _ in range(params.coin_width))
        relation_opening = ring.vec_sub(note_opening, pad_opening)
        amount_message = ring.amount_element(values_in[input_index])
        inputs.append(InputWitness(
            index=index,
            secret=secret,
            note_opening=note_opening,
            pad_opening=pad_opening,
            relation_opening=relation_opening,
        ))
        pad_openings.append(pad_opening)
        head_anchors.append(ring.mat_vec(matrices.B_c, pad_opening))
        amount_anchors.append(ring.add(ring.dot(matrices.b_c[0], pad_opening),
                                       amount_message))
        amount_messages.append(amount_message)

    output_coins: list[NoteCoin] = []
    output_keys: list[RingVec] = []
    for output_index in range(n_out):
        output_secret = tuple(ring.random_short(rng, 5) for _ in range(params.key_width))
        output_keys.append(_make_key(ring, matrices, output_secret))
        pad_opening = tuple(ring.random_short(rng, 2)
                            for _ in range(params.coin_width))
        amount_message = ring.amount_element(values_out[output_index])
        pad_openings.append(pad_opening)
        head_anchor = ring.mat_vec(matrices.B_c, pad_opening)
        amount_anchor = ring.add(ring.dot(matrices.b_c[0], pad_opening), amount_message)
        head_anchors.append(head_anchor)
        amount_anchors.append(amount_anchor)
        amount_messages.append(amount_message)
        output_coins.append(NoteCoin(t_0=head_anchor, u=amount_anchor))

    # -- range digits for the outputs (toy digits are slot-0 message bits, as the design's
    #    range layer commits them; E7's e-weighted digit sum then forces (1-e)*A_out = 0
    #    and, in slot 0, A_out = sum 2^i b_i; round-2 review finding C1). ----------------
    range_digits: list[tuple[RingElem, ...]] = []
    for value in values_out:
        range_digits.append(tuple(
            ring.amount_element((value >> bit_index) & 1)
            for bit_index in range(params.range_bits)
        ))

    tags = tuple(ring.mat_vec(matrices.A_tag, witness.secret) for witness in inputs)
    layout = tuple(
        AmountSlot(role="input", index=input_index, slot=0, range_bits=0,
                   range_proven=False)
        for input_index in range(n_in)
    ) + tuple(
        AmountSlot(role="output", index=output_index, slot=0,
                   range_bits=params.range_bits, range_proven=True)
        for output_index in range(n_out)
    )
    statement = V2Statement(
        params=params,
        rings=tuple(ring_notes),
        output_keys=tuple(output_keys),
        output_coins=tuple(output_coins),
        fee=fee,
        tags=tags,
        amount_layout=layout,
    )
    proof = V2ToyProof(
        head_anchors=tuple(head_anchors),
        amount_anchors=tuple(amount_anchors),
        amount_messages=tuple(amount_messages),
        range_digits=tuple(range_digits),
        pad_openings=tuple(pad_openings),
        inputs=tuple(inputs),
        relaxation=tuple(ring.one for _ in range(n_in)),
    )
    return statement, proof


def relax_toy_proof(proof: V2ToyProof, ring: ToyRing,
                    relaxations) -> V2ToyProof:
    """Rewrite the extracted witness by a relaxation c* per input.

    The relation is homogeneous, so scaling each input's witness ``(s_i, rho_w_i)`` by its
    ``c*`` keeps ``M_i * (c* w_i) = c* * E_iota``; this is the shape the extraction step of
    ``docs/SOUNDNESS-PROOFS.md`` L1 produces and what the relaxed-extraction test checks.
    The anchors and committed messages are untouched (the commitment equation is exact).
    """
    scales = tuple(relaxations)
    if len(scales) != len(proof.inputs):
        raise ValueError(f"expected {len(proof.inputs)} relaxations, got {len(scales)}")
    new_inputs = []
    for witness, scale in zip(proof.inputs, scales):
        if len(scale) != ring.degree:
            raise ValueError("relaxation c* is not a toy ring element")
        new_inputs.append(dataclasses.replace(
            witness,
            secret=ring.vec_scale(scale, witness.secret),
            relation_opening=ring.vec_scale(scale, witness.relation_opening),
        ))
    return dataclasses.replace(proof, inputs=tuple(new_inputs),
                               relaxation=scales)


def extract_coin_opening(statement: V2Statement, proof: V2ToyProof,
                         input_index: int) -> ExtractionResult:
    """Simulated relaxed extraction for one input: recover the ledger coin opening.

    Assumed A3/A11: this is not run by the real verifier and is not checked by
    ``verify_toy``.  Given the relaxed relation witness and the extracted pad opening it
    computes ``H = rho_w* + c* * rho_tilde*`` and ``rho_coin = H / c*`` (coin-binding doc
    section 3.6, equation (13)), then checks that:
      * ``B_c * rho_coin = t_0`` (the ledger coin head opens), and
      * ``<b_c, rho_coin> + A_in = u`` (the committed amount message explains the coin).

    The second check is O-B *conditional on* ``c*`` being a unit and on A8/CB-1; the toy
    does not check CB-1 and its kernel is trivially searchable, so no binding claim follows.
    """
    ring = statement.ring()
    matrices = statement.matrices()
    if not 0 <= input_index < statement.n_inputs:
        raise IndexError(f"input index {input_index} outside [0, {statement.n_inputs})")
    witness = proof.inputs[input_index]
    member = statement._member(proof, input_index)
    relaxation = proof.relaxation[input_index]
    unit_ok = ring.is_unit(relaxation)
    if not unit_ok:
        return ExtractionResult(
            input_index=input_index,
            member_index=witness.index,
            unit_ok=False,
            rho_coin=None,
            head_ok=False,
            message_ok=False,
            amount_message=proof.amount_messages[input_index],
        )
    inverse = ring.inv(relaxation)
    scaled_pad = ring.vec_scale(relaxation, witness.pad_opening)
    h_value = ring.vec_add(witness.relation_opening, scaled_pad)
    rho_coin = ring.vec_scale(inverse, h_value)
    head_ok = ring.mat_vec(matrices.B_c, rho_coin) == member.coin.t_0
    message_ok = ring.add(ring.dot(matrices.b_c[0], rho_coin),
                          proof.amount_messages[input_index]) == member.coin.u
    return ExtractionResult(
        input_index=input_index,
        member_index=witness.index,
        unit_ok=True,
        rho_coin=rho_coin,
        head_ok=head_ok,
        message_ok=message_ok,
        amount_message=proof.amount_messages[input_index],
    )


#: Fix order of the acceptance predicates.  ``verify_toy`` returns the first refusal.
#: ``check_no_zero_member_component`` is the round-2 review P1 consensus rule: it needs only
#: the statement rings and the published anchors (no witness, no extraction), so it runs
#: after the shape/output rules and before the witness-dependent relation checks.
CHECK_ORDER: tuple[str, ...] = (
    "check_shape",
    "check_no_wrap",
    "check_relaxation_units",
    "check_output_derivation",
    "check_no_zero_member_component",
    "check_anchor_commitments",
    "check_ring_relation",
    "check_tag_relation",
    "check_coin_head_relation",
    "check_coin_binding_relation",
    "check_balance_relation",
    "check_canonical_input_relation",
    "check_range_relation",
)


def verify_toy(statement: V2Statement, proof: V2ToyProof) -> V2Verdict:
    """Check the toy statement; return the first refusal or acceptance.

    The toy verifier checks the *extracted* relation directly (A3/A11 assumed) and is not a
    proof system.  It also applies the consensus-level zero-component pad check of round-2
    review P1: a statement whose input has an identically-zero verifier-derived member
    component is refused with ``V2Error.ZERO_MEMBER_COMPONENT``.  The one-of-ring anonymity
    classification (``check_one_of_ring``) is not an acceptance gate any more: the
    consensus predicate refuses that statement class first, with its own stable code.
    """
    for check_name in CHECK_ORDER:
        rejection = getattr(statement, check_name)(proof)
        if rejection is not None:
            return V2Verdict(ok=False, failure=rejection)
    return V2Verdict(ok=True, failure=None)


# --------------------------------------------------------------------------------------
# 7. Toy diagnostics (not verifier capabilities).
# --------------------------------------------------------------------------------------

def toy_amount_values(proof: V2ToyProof, ring: ToyRing) -> tuple[int, ...]:
    """The slot-0 values of the committed amount messages.

    TOY DIAGNOSTIC ONLY.  In the real system these are committed messages, hidden from the
    verifier; the toy uses this to report what the equations are describing, never as an
    acceptance predicate.
    """
    return tuple(ring.slots(message)[0] for message in proof.amount_messages)


def integer_balance_residual(statement: V2Statement, proof: V2ToyProof) -> int:
    """Integer ``sum_in - sum_out - fee`` from the toy amount messages.

    TOY DIAGNOSTIC ONLY (same caveat as ``toy_amount_values``).  The verifier sees only the
    congruence; when this integer is a non-zero multiple of q_toy, the balance predicate
    passes while no integer conservation holds -- exactly what the no-wrap rule exists to
    exclude (mint doc section 4.3).
    """
    ring = statement.ring()
    values = toy_amount_values(proof, ring)
    n_in = statement.n_inputs
    return (sum(values[:n_in]) - sum(values[n_in:]) - statement.fee)


# --------------------------------------------------------------------------------------
# 8. Runnable self-report.  A green run is algebraic consistency at toy scale only.
# --------------------------------------------------------------------------------------

def _with_input_pad(statement: V2Statement, proof: V2ToyProof,
                    input_index: int, pad_opening: RingVec
                    ) -> tuple[V2Statement, V2ToyProof]:
    """Replace one input's pad and re-derive what an honest prover would change.

    The ledger note is untouched; the published anchors become ``T_0 = B_c*pad`` and
    ``t' = <b_c,pad> + A``, and the relation witness becomes ``rho_w = rho_iota - pad``, so
    the 24-row relation and the exact anchor equations stay satisfied.  This isolates a pad
    choice from the rest of the algebra (the witnesses are toy-visible; A3/A11 are assumed
    throughout).  Toy helper for the pad-rule demonstrations and tests.
    """
    ring = statement.ring()
    matrices = statement.matrices()
    witness = proof.inputs[input_index]
    inputs = list(proof.inputs)
    inputs[input_index] = dataclasses.replace(
        witness,
        pad_opening=pad_opening,
        relation_opening=ring.vec_sub(witness.note_opening, pad_opening),
    )
    head_anchors = list(proof.head_anchors)
    amount_anchors = list(proof.amount_anchors)
    pad_openings = list(proof.pad_openings)
    head_anchors[input_index] = ring.mat_vec(matrices.B_c, pad_opening)
    amount_anchors[input_index] = ring.add(
        ring.dot(matrices.b_c[0], pad_opening),
        proof.amount_messages[input_index],
    )
    pad_openings[input_index] = pad_opening
    return statement, dataclasses.replace(
        proof,
        head_anchors=tuple(head_anchors),
        amount_anchors=tuple(amount_anchors),
        pad_openings=tuple(pad_openings),
        inputs=tuple(inputs),
    )


def _demo_zero_component_leak(params: V2Params) -> tuple[bool, str]:
    """Review P1: the canonical pad leak is refused, and the algebra is otherwise valid.

    ``rho_tilde_in = rho_iota`` (the ``named_input`` constructor) makes the true member's
    verifier-derived component identically zero.  The consensus predicate must refuse the
    statement with its own code while every other predicate passes -- the toy would
    otherwise accept a leak, because the algebra of the named statement is valid.  The
    one-of-ring policy classification remains available with the separate ANONYMITY code.
    Toy arithmetic only; no hiding or distribution property is tested.
    """
    statement, proof = prove_toy(params, seed=99, named_input=True)
    verdict = verify_toy(statement, proof)
    expected = tuple((input_index, proof.inputs[input_index].index)
                     for input_index in range(statement.n_inputs))
    zero = statement.zero_component_members(proof)
    algebra_ok = all(getattr(statement, check_name)(proof) is None
                     for check_name in CHECK_ORDER
                     if check_name != "check_no_zero_member_component")
    policy = statement.check_one_of_ring(proof)
    ok = (verdict.failure is not None
          and verdict.failure.code is V2Error.ZERO_MEMBER_COMPONENT
          and zero == expected
          and algebra_ok
          and policy is not None
          and policy.code is V2Error.ANONYMITY)
    detail = (f"rho_tilde = rho_iota (named pad): verdict = "
              f"{verdict.failure.code.value if verdict.failure else 'ACCEPTED'}; "
              f"zero components = {zero}; algebra otherwise valid = {algebra_ok}; "
              f"policy classification = "
              f"{policy.code.value if policy else 'none'}")
    return ok, detail


def _demo_zero_component_limits(params: V2Params) -> tuple[bool, str]:
    """What the consensus check cannot do: a fresh pad passes, and four evasions pass it.

    (1) A fresh random pad is accepted and leaves no zero component.  (2) A zero component
    forced onto a *decoy* member (not the opened one) is refused with the same code --
    index-blind means the rule rejects on the component being zero, not on which position
    carries it.  (3) Zero, constant, affine-with-public-delta and reused pads yield no zero
    component and are accepted by the toy verifier, which is exactly why PAD-RULE keeps the
    wallet rule as defence in depth.  Toy arithmetic only; not a hiding or distribution test.
    """
    ring = params.ring()
    statement, proof = prove_toy(params, seed=20261204)
    coin_width = params.coin_width
    rng = random.Random("radix/confidential-v2/toy/pad-limits")

    # (1) A fresh random pad: accepted, no zero component, rho_w non-zero.
    fresh = tuple(ring.random_short(rng, 2) for _ in range(coin_width))
    fresh_statement, fresh_proof = _with_input_pad(statement, proof, 0, fresh)
    fresh_ok = (verify_toy(fresh_statement, fresh_proof).ok
                and fresh_statement.zero_component_members(fresh_proof) == ()
                and fresh_proof.inputs[0].relation_opening != ring.vec_zero(coin_width))

    # (2) Index-blindness: force the zero component onto a decoy member.
    input_index = 0
    signer = proof.inputs[input_index].index
    decoy = (signer + 1) % params.ring_size
    note = statement.rings[input_index][decoy]
    forced_coin = NoteCoin(t_0=proof.head_anchors[input_index],
                           u=proof.amount_anchors[input_index])
    rings = list(statement.rings)
    members = list(rings[input_index])
    members[decoy] = dataclasses.replace(note, coin=forced_coin)
    rings[input_index] = tuple(members)
    decoy_statement = dataclasses.replace(statement, rings=tuple(rings))
    decoy_verdict = verify_toy(decoy_statement, proof)
    decoy_zero = decoy_statement.zero_component_members(proof)
    blind_ok = (decoy_verdict.failure is not None
                and decoy_verdict.failure.code is V2Error.ZERO_MEMBER_COMPONENT
                and decoy_zero == ((input_index, decoy),)
                and decoy != signer)

    # (3) The four evasions pass the verifier-visible check.
    opening = proof.inputs[0].note_opening
    zero_pad = tuple(ring.zero for _ in range(coin_width))
    constant_pad = tuple(ring.constant(3) for _ in range(coin_width))
    delta = tuple(ring.constant(5) for _ in range(coin_width))
    affine_pad = tuple(ring.add(a, b) for a, b in zip(opening, delta))
    evasions = {
        "zero": zero_pad,
        "constant": constant_pad,
        "affine-public-delta": affine_pad,
    }
    evasion_details: list[str] = []
    evasions_ok = True
    for label, pad in evasions.items():
        variant_statement, variant_proof = _with_input_pad(statement, proof, 0, pad)
        variant_verdict = verify_toy(variant_statement, variant_proof)
        variant_zero = variant_statement.zero_component_members(variant_proof)
        passed = variant_verdict.ok and variant_zero == ()
        evasions_ok = evasions_ok and passed
        evasion_details.append(f"{label}={'pass' if passed else 'refused'}")
    reused_statement, reused_proof = _with_input_pad(
        statement, proof, 1, proof.pad_openings[0])
    reused_ok = (verify_toy(reused_statement, reused_proof).ok
                 and reused_statement.zero_component_members(reused_proof) == ()
                 and reused_proof.pad_openings[1] == reused_proof.pad_openings[0])
    evasions_ok = evasions_ok and reused_ok
    evasion_details.append(f"reused={'pass' if reused_ok else 'refused'}")

    ok = fresh_ok and blind_ok and evasions_ok
    detail = (f"fresh pad accepted, no zero component = {fresh_ok}; "
              f"decoy-position zero refused by the same code = {blind_ok}; "
              f"blind to {', '.join(evasion_details)} = {evasions_ok}")
    return ok, detail


def _demo_off_slot_amounts(params: V2Params) -> tuple[bool, str, bool, str]:
    """Off-slot input/output amounts are refused by the canonical relations (A3 and C1).

    The input mutation keeps every other predicate passing **and** keeps the e-weighted
    balance residual at zero, so the refusal is attributable to E8/E9.  The output mutation
    is the round-2 finding C1 reproduction: binary off-slot digits plus the matching
    off-slot amount make the *plain-digit* residual ``A_out - sum_i 2^i b_i`` exactly zero,
    which the earlier E7 accepted; the corrected ``e``-weighted E7 refuses it while every
    other predicate still passes.  This is the executable counterpart of the two findings,
    not a proof of their extraction claims.
    """
    ring = params.ring()
    statement, proof = prove_toy(params, seed=20261204)
    n_in = statement.n_inputs
    off_slot = ring.idempotent(1)  # slot-1 only: in the kernel of e, not of (1-e)
    slot_zero = ring.idempotent(0)

    def replace_member(target_statement, input_index, member_index, note):
        rings = list(target_statement.rings)
        members = list(rings[input_index])
        members[member_index] = note
        rings[input_index] = tuple(members)
        return dataclasses.replace(target_statement, rings=tuple(rings))

    def decomposed(digits, digit_weight):
        """``sum_i 2^i * (digit_weight * b_i)``; digit_weight is ``one`` or ``e``."""
        total = ring.zero
        for bit_index, digit in enumerate(digits):
            term = ring.mul(digit_weight, digit)
            total = ring.add(total, ring.scale_int(1 << bit_index, term))
        return total

    # (a) Input amount A_in,0 += delta, with the exact anchor and the member coin's u
    #     shifted by the same delta: the 24-row relation and the anchor equations hold,
    #     and only E8/E9 can refuse.
    messages = list(proof.amount_messages)
    anchors = list(proof.amount_anchors)
    messages[0] = ring.add(messages[0], off_slot)
    anchors[0] = ring.add(anchors[0], off_slot)
    index = proof.inputs[0].index
    note = statement.rings[0][index]
    bad_statement = replace_member(
        statement, 0, index,
        dataclasses.replace(note, coin=dataclasses.replace(
            note.coin, u=ring.add(note.coin.u, off_slot))))
    bad_proof = dataclasses.replace(proof, amount_messages=tuple(messages),
                                    amount_anchors=tuple(anchors))
    input_verdict = verify_toy(bad_statement, bad_proof)
    balance_zero = bad_statement.check_balance_relation(bad_proof) is None
    input_ok = (input_verdict.failure is not None
                and input_verdict.failure.code is V2Error.CANONICAL_INPUT
                and balance_zero)
    input_detail = (
        f"off-slot input amount: e-weighted balance residual zero = {balance_zero}; "
        f"verdict = {input_verdict.failure.code.value if input_verdict.failure else 'ACCEPTED'}")

    # (b) Round-2 finding C1: the plane-0 output digit gains a binary slot-1 component and
    #     A_out,0 gains the matching off-slot amount (anchor and derived output coin
    #     follow).  The old plain-digit residual is exactly zero, so the previous E7
    #     accepted the non-canonical amount; the e-weighted E7 refuses it.
    position = n_in
    digits = list(proof.range_digits[0])
    digits[0] = ring.add(digits[0], off_slot)
    off_slot_amount = off_slot
    plain_residual = ring.sub(
        ring.add(proof.amount_messages[position], off_slot_amount),
        decomposed(digits, ring.one))
    e_weighted_residual = ring.sub(
        ring.add(proof.amount_messages[position], off_slot_amount),
        decomposed(digits, slot_zero))
    messages = list(proof.amount_messages)
    anchors = list(proof.amount_anchors)
    messages[position] = ring.add(messages[position], off_slot_amount)
    anchors[position] = ring.add(anchors[position], off_slot_amount)
    coins = list(statement.output_coins)
    coins[0] = dataclasses.replace(coins[0], u=anchors[position])
    groups = list(proof.range_digits)
    groups[0] = tuple(digits)
    bad_statement = dataclasses.replace(statement, output_coins=tuple(coins))
    bad_proof = dataclasses.replace(proof, amount_messages=tuple(messages),
                                    amount_anchors=tuple(anchors),
                                    range_digits=tuple(groups))
    output_verdict = verify_toy(bad_statement, bad_proof)
    output_ok = (output_verdict.failure is not None
                 and output_verdict.failure.code is V2Error.RANGE
                 and ring.is_zero(plain_residual)
                 and not ring.is_zero(e_weighted_residual))
    output_detail = (
        f"binary off-slot-digit output: old plain-digit residual zero = "
        f"{ring.is_zero(plain_residual)}; e-weighted residual zero = "
        f"{ring.is_zero(e_weighted_residual)}; "
        f"verdict = {output_verdict.failure.code.value if output_verdict.failure else 'ACCEPTED'}")
    return input_ok, input_detail, output_ok, output_detail


def main() -> int:
    params = V2Params.toy()
    ring = params.ring()
    print("Confidential V2 - toy statement object")
    print("=" * 78)
    print("TOY MODEL, NOT A PROOF: scalars over a small prime field, 8-member rings, no")
    print("commitments, no hashing, no norms, no Fiat-Shamir and no SMILE.  Nothing here")
    print("is a soundness, privacy or security result.  See the module docstring.")
    print()

    print("1. Toy parameters (every one is toy; real reference in brackets)")
    print("-" * 78)
    for name, toy_value, real_value in (
        ("q (modulus)", params.q_toy, REAL_Q),
        ("d (ring degree)", params.d_toy, REAL_D),
        ("ring size", params.ring_size, REAL_RING_SIZE),
        ("max inputs", params.max_inputs, REAL_MAX_INPUTS),
        ("max outputs", params.max_outputs, REAL_MAX_OUTPUTS),
        ("MAX_ATOM_V2", params.max_atom_v2, REAL_MAX_ATOM_V2),
        ("range bits", params.range_bits, REAL_RANGE_BITS),
        ("key rows / width", f"{params.key_rows} / {params.key_width}",
         f"{REAL_KEY_ROWS} / {REAL_KEY_WIDTH}"),
        ("tag rows", params.tag_rows, REAL_TAG_ROWS),
        ("coin head rows / width", f"{params.coin_head_rows} / {params.coin_width}",
         f"{REAL_COIN_HEAD_ROWS} / {REAL_COIN_WIDTH}"),
    ):
        print(f"   {name:24s} {str(toy_value):>12s}   [real: {real_value}]")
    print(f"   toy ring roots of X^{params.d_toy}+1: {ring.roots}")
    print()

    print("2. Toy ring consistency")
    print("-" * 78)
    ring_ok = True
    for name, ok, detail in ring.self_check():
        ring_ok = ring_ok and ok
        print(f"   [{'PASS' if ok else 'FAIL'}] {name}: {detail}")
    print()

    print("3. The 24-row relation of one input (coin-binding doc section 3.3)")
    print("-" * 78)
    for name, rows in relation_blocks(params):
        print(f"   {name:26s} {rows:3d} rows")
    print(f"   {'total rows':26s} {relation_row_count(params):3d}"
          f"   (real form: {REAL_RELATION_ROWS})")
    print(f"   {'witness width':26s} {relation_witness_width(params):3d}"
          f"   (real form: {REAL_RELATION_WITNESS} = ELL + lambda_c)")
    n_in, n_out = params.max_inputs, params.max_outputs
    print(f"   amount layer (design relation challenges for {n_in}-in/{n_out}-out,"
          " review A3):")
    for name, count, modelled in amount_relation_blocks(n_in, n_out):
        note = "executed here" if modelled else "counted, not modelled (A11)"
        print(f"     {name:44s} {count:3d}  ({note})")
    print(f"     {'total':44s} {amount_relation_count(n_in, n_out):3d}"
          f"  ({AMOUNT_RELATIONS_2IN2OUT_BEFORE_CANONICAL} before E8/E9)"
          f"  ({modelled_amount_relation_count(n_in, n_out)} executed)")
    print()

    print("4. Honest 2-in/2-out toy transaction")
    print("-" * 78)
    statement, proof = prove_toy(params, seed=20261204)
    verdict = verify_toy(statement, proof)
    print(f"   input rings: {len(statement.rings)} x {len(statement.rings[0])} members; "
          f"outputs: {statement.n_outputs}; fee: {statement.fee}")
    print(f"   verify_toy: {'ACCEPTED' if verdict.ok else 'REFUSED: ' + verdict.failure.code.value}")
    if verdict.failure is not None:
        print(f"   detail: {verdict.failure.detail}")
    for input_index in range(statement.n_inputs):
        extraction = extract_coin_opening(statement, proof, input_index)
        print(f"   simulated extraction (A3/A11 assumed) input {input_index}: "
              f"unit={extraction.unit_ok} head={extraction.head_ok} "
              f"message={extraction.message_ok}; amount message slot-0 = "
              f"{ring.slots(extraction.amount_message)[0]}")
    print(f"   toy amount values (diagnostic, hidden in the real system): "
          f"{toy_amount_values(proof, ring)}")
    print(f"   integer balance residual: {integer_balance_residual(statement, proof)}")
    print()

    print("5. Canonical-amount rules (review A3; round-2 finding C1; executable counterpart)")
    print("-" * 78)
    input_ok, input_detail, output_ok, output_detail = _demo_off_slot_amounts(params)
    print(f"   [{'PASS' if input_ok else 'FAIL'}] {input_detail}")
    print("   E8/E9: (1-e)*A_in = 0 refuses it; the e-weighted balance residual is zero")
    print(f"   [{'PASS' if output_ok else 'FAIL'}] {output_detail}")
    print("   E7 amount weight 1 + e-weighted digits: A_out = sum_i 2^i*e*b_i forces")
    print("   (1-e)*A_out = 0.  The plain-digit form A_out = sum_i 2^i b_i accepted the")
    print("   binary off-slot-digit mutant (round-2 C1); the corrected equation refuses it")
    print("   and costs no relation.  These refusals come from the relations, not from a")
    print("   statement-level canonical-slot rule (the gap review A3 found in the toys).")
    print()

    print("6. Pad zero-component consensus check (round-2 review P1; PAD-RULE sections 2-3)")
    print("-" * 78)
    leak_ok, leak_detail = _demo_zero_component_leak(params)
    print(f"   [{'PASS' if leak_ok else 'FAIL'}] {leak_detail}")
    print("   the canonical rho_tilde = rho_iota pad's true-member component is identically")
    print("   zero; a consensus rule refuses it cheaply and index-blind, with a distinct code")
    print("   (zero-member-component).  The algebra of the named statement is otherwise valid.")
    limits_ok, limits_detail = _demo_zero_component_limits(params)
    print(f"   [{'PASS' if limits_ok else 'FAIL'}] {limits_detail}")
    print("   the check is NOT a pad rule: zero, constant, affine-with-public-delta and reused")
    print("   pads pass it, and freshness/independence/the sampling distribution are")
    print("   verifier-unenforceable -- those stay the wallet rule of PAD-RULE section 1.")
    print()

    print("7. No-wrap inequality (mint doc section 4.2)")
    print("-" * 78)
    positive = params.max_inputs * (params.max_atom_v2 - 1)
    negative = (params.max_outputs + 1) * (params.max_atom_v2 - 1)
    print(f"   toy: n_in*(M-1) = {positive} < q_toy = {params.q_toy};  "
          f"(n_out+1)*(M-1) = {negative} < q_toy = {params.q_toy}: "
          f"{params.no_wrap_ok(params.max_inputs, params.max_outputs)}")
    print(f"   real: 3*(2^30-1) = {3 * (REAL_MAX_ATOM_V2 - 1):,} < q = {REAL_Q:,}: "
          f"{no_wrap_holds(REAL_Q, REAL_MAX_ATOM_V2, 3, 2)}")
    print(f"   real: 4*(2^30-1) = {4 * (REAL_MAX_ATOM_V2 - 1):,} >= q = {REAL_Q:,}: "
          f"{not no_wrap_holds(REAL_Q, REAL_MAX_ATOM_V2, 4, 2)} -> n_in <= 3")
    print(f"   real: (3+1)*(2^30-1) >= q: "
          f"{not no_wrap_holds(REAL_Q, REAL_MAX_ATOM_V2, 2, 3)} -> n_out <= 2")
    print()

    print("8. What this run does NOT establish")
    print("-" * 78)
    print("   - no soundness: A3/A11 extraction, the c*-unit distribution, A6 alpha-slot")
    print("     accounting, A9 two-relation composition and A10 range induction are assumed;")
    print("   - no coin binding: A8/CB-1 is assumed and the toy kernel is trivially searchable;")
    print("   - no privacy: commitment hiding, ZK/simulation and decoy policy are not")
    print("     statistical claims; the zero-component check is a structural statement rule,")
    print("     not a hiding, freshness or distribution test (it is blind to zero, constant,")
    print("     affine and reused pads -- demonstrated above);")
    print("   - no measurement: every count is formula arithmetic over toy constants.")
    print("   What it does establish: the equations as written are algebraically consistent")
    print("   at toy scale, the canonical pad leak is refused by the zero-component rule,")
    print("   and the named mutations -- including the off-slot amount")
    print("   negatives of review A3 and the round-2 C1 binary off-slot-digit output --")
    print("   are refused by the relations themselves.")
    print()
    success = verdict.ok and ring_ok and leak_ok and limits_ok and input_ok and output_ok
    print(f"RESULT: honest toy statement {'accepted' if verdict.ok else 'REFUSED'}, "
          f"canonical pad leak {'refused' if leak_ok else 'NOT refused'}, "
          f"pad-check limits {'demonstrated' if limits_ok else 'NOT demonstrated'}, "
          f"off-slot amounts {'refused' if input_ok and output_ok else 'NOT refused'}.  "
          "Toy arithmetic only; no security claim.")
    return 0 if success else 1


if __name__ == "__main__":
    sys.exit(main())
