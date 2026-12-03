"""Candidate B's post-quantum ring signature: SMILE set membership behind a 4-call API.

``RS.Setup`` / ``RS.KeyGen`` / ``RS.Sign`` / ``RS.Ver`` from Appendix C, with the
set-membership proof of Figs. 7-9 as the signing core. This is the "ring
transform" in the sense the objective uses it: the proof already hides *which*
public key is being opened (that is what the set matrix and the Fig. 8 recursion
do), so the transform is the API, the ring lookup, and the message binding --
not another layer of algebra.

What is and is not here:

* the signature is non-interactive Fiat-Shamir over the whole transcript, with
  the message absorbed into ``c'`` (p. 43);
* the ring is a tuple of public keys of size ``l^m``; a keygen output that is not
  in the ring is refused rather than silently signing;
* no rejection sampling and no bimodal Gaussian (see ``setmembership``), so the
  signatures are roughly twice the paper's 18.7 KB;
* research component: no security claim without independent review.
"""

from __future__ import annotations

import random
from dataclasses import dataclass

from . import csprng
from . import ring, setmembership as S
from .params import SMILE, SmileParameters
from .ring import Poly


class RingSignatureError(ValueError):
    """The ring, the key, or the signature is malformed."""


@dataclass(frozen=True)
class Parameters:
    """The ring signature's public parameters.

    ``tag_matrix`` holds the rows of ``A'``. When it is non-empty the proof runs
    over ``A_ext = [A; A']`` and the tag ``T = A' s`` is derived from the same
    witness, which is the construction a reviewer recommended after the separate
    tag proof was found forgeable.
    """

    keys: S.Keys
    matrix: tuple[tuple[Poly, ...], ...]
    depth: int
    tag_matrix: tuple[tuple[Poly, ...], ...] = ()
    #: Zero rows appended after the tag rows (P0-1b, the value-class filter).
    #:
    #: A zero row is what makes value binding *exact algebra* rather than a hardness
    #: assumption: the proved matrix is ``M = [A; A'; 0]``, so ``(M w)_last = 0`` for every
    #: witness ``w``. A ring member whose per-member component on that row is anything other
    #: than zero is therefore **not in the image of M at all** -- no witness exists, short or
    #: long. The prover puts the anchor ledger's class bit there (0 when the member is
    #: recorded as holding the declared value), so only members that hold the declared value
    #: can ever be opened. See `radix_core/candidate_b/lattice/value_binding.py`.
    class_rows: int = 0
    #: The ring algebra this statement was built over. `SmileParameters` and
    #: `Parameters` are different objects -- the first carries modulus, ring degree and
    #: matrix width, the second carries the actual matrices -- and three separate modules
    #: broke by assuming one was the other. Exposing it here means a module that has a
    #: `Parameters` never has to guess which type it is holding.
    smile: SmileParameters = SMILE

    def __post_init__(self) -> None:
        if self.depth != self.keys.depth:
            raise RingSignatureError("parameter depth disagree")
        if not self.matrix:
            raise RingSignatureError("A must have at least one row")
        # Derive the width from the rows rather than from the default parameters:
        # a statement can be built at a different ell (the noise-aware statement needs
        # ell = 17), and pinning it to SMILE.matrix_cols made every such statement
        # impossible to construct. The check below is against THIS object's manifest,
        # not the module-level default -- that is the distinction the earlier fix missed:
        # dropping the check entirely let a 12-column A sit under a 13-column manifest,
        # and every consumer then disagrees about ell (``keygen`` samples
        # ``smile.matrix_cols`` components and ``ring.dot`` refuses the 12-wide rows).
        width = len(self.matrix[0])
        if width < 1:
            raise RingSignatureError("A must have at least one column")
        if width != self.smile.matrix_cols:
            raise RingSignatureError(
                "A's width must match the matrix_cols of the SmileParameters it was "
                "built under"
            )
        for row in self.matrix + self.tag_matrix:
            if len(row) != width:
                raise RingSignatureError("every row of A must have the same width")
        if type(self.class_rows) is not int or self.class_rows < 0:
            raise RingSignatureError("class_rows must be a non-negative integer")
        if self.keys.count != len(self.matrix) + len(self.tag_matrix) + self.class_rows:
            raise RingSignatureError("the key height must match A_ext")

    @property
    def ring_size(self) -> int:
        return S.SLOTS**self.depth

    @property
    def tag_rows(self) -> int:
        return len(self.tag_matrix)

    @property
    def extended(self) -> tuple[tuple[Poly, ...], ...]:
        """The proved matrix ``M = [A; A'; 0]``; the trailing rows are identically zero."""
        if not self.class_rows:
            return self.matrix + self.tag_matrix
        width = len(self.matrix[0])
        zero = tuple((0,) * self.smile.ring_degree for _ in range(width))
        return self.matrix + self.tag_matrix + tuple(zero for _ in range(self.class_rows))


def setup(
    rng: random.Random,
    depth: int,
    parameters: SmileParameters | None = None,
    tag_rows: int = 0,
    class_rows: int = 0,
) -> Parameters:
    """RS.Setup: sample the proof keys, the matrix A and (optionally) A' and the zero rows."""
    sm = SMILE if parameters is None else parameters
    if tag_rows < 0:
        raise RingSignatureError("tag_rows must not be negative")
    if class_rows < 0:
        raise RingSignatureError("class_rows must not be negative")

    def row() -> tuple[Poly, ...]:
        return tuple(ring.sample_uniform(rng, sm) for _ in range(sm.matrix_cols))

    matrix = tuple(row() for _ in range(sm.matrix_rows))
    tag_matrix = tuple(row() for _ in range(tag_rows))
    keys = S.setup(rng, depth, sm, row_count=sm.matrix_rows + tag_rows + class_rows)
    return Parameters(
        keys=keys,
        matrix=matrix,
        depth=depth,
        tag_matrix=tag_matrix,
        class_rows=class_rows,
        smile=sm,
    )


def keygen(
    parameters: Parameters, rng: random.Random, params: SmileParameters | None = None
) -> tuple[tuple[Poly, ...], tuple[Poly, ...]]:
    """RS.KeyGen: a short secret and its public key A s."""
    return S.keygen(rng, parameters.matrix, params)


def _nonce_stream(secret: tuple[Poly, ...], message: bytes, domain: bytes,
                  statement_digest: bytes, params: SmileParameters | None = None):
    """The prover's randomness, derived from the secret, the message and the statement.

    `secret` is encoded canonically so the derivation depends on every coefficient; `domain`
    separates this use from any other derivation in the codebase; `statement_digest` is
    `setmembership.ring_digest` of the **same** statement the proof is made over, so two signings
    of one message over two different rings cannot share a mask. Leaving the ring out was
    AUDIT-1 finding F2: both proofs verify, the challenges differ, and
    ``z1' - z2' = (c1' - c2') * s`` hands over the witness.
    """
    sm = SMILE if params is None else params
    material = b"".join(ring.encode(poly, sm) for poly in secret)
    return csprng.derive_nonce(material, message, domain, statement=statement_digest)


def sign(
    parameters: Parameters,
    secret: tuple[Poly, ...],
    public: tuple[Poly, ...],
    ring_keys: tuple[tuple[Poly, ...], ...],
    message: bytes,
    rng: random.Random,
    params: SmileParameters | None = None,
) -> S.Proof:
    """RS.Sign: prove knowledge of a preimage of one key in `ring_keys`.

    **`rng` no longer supplies the prover's mask.** The mask is derived from
    `(secret, message, domain, ring digest)`: the digest is `setmembership.ring_digest` over A and
    the ordered ring keys -- the same digest the Fiat-Shamir transcript absorbs -- so signing the
    same message over two different rings draws two independent masks. Without that binding the
    responses differ to `(c1' - c2') * s` and the witness is recoverable from two verifier-accepted
    proofs (AUDIT-1 F2). The caller `rng` is kept because every existing caller passes one and
    removing it would be an API break with no benefit; it is unused, and that is deliberate rather
    than an oversight.
    """
    sm = SMILE if params is None else params
    if parameters.tag_rows:
        raise RingSignatureError("these parameters carry tag rows; use sign_tagged")
    if len(ring_keys) != parameters.ring_size:
        raise RingSignatureError("the ring must have l^m public keys")
    try:
        index = ring_keys.index(public)
    except ValueError:
        raise RingSignatureError("the public key is not in the ring") from None
    statement = S.Statement(matrix=parameters.matrix, keys=ring_keys, depth=parameters.depth)
    return S.prove(
        parameters.keys,
        statement,
        secret,
        index,
        message,
        _nonce_stream(
            secret, message, b"radix/domain/ring-signature",
            S.ring_digest(statement, sm), sm,
        ),
        sm,
    )


def verify(
    parameters: Parameters,
    ring_keys: tuple[tuple[Poly, ...], ...],
    message: bytes,
    signature: S.Proof,
    params: SmileParameters | None = None,
) -> bool:
    """RS.Ver: check the signature against the ring."""
    if len(ring_keys) != parameters.ring_size:
        return False
    if parameters.tag_rows:
        return False
    try:
        statement = S.Statement(
            matrix=parameters.matrix, keys=ring_keys, depth=parameters.depth
        )
    except (TypeError, ValueError):
        return False
    return S.verify(parameters.keys, statement, signature, message, params)


def _proof_size(
    depth: int, rows: int, parameters: SmileParameters | None = None
) -> int:
    """Exact encoded size of a proof of this shape, measured from the encoder itself.

    The previous implementation restated ``Proof.encode``'s layout as an element-count
    formula and multiplied every element by four bytes. That was correct before the
    responses were bounded and packed into signed 16-bit fields, and wrong afterwards:
    it priced ``z`` and ``z'`` at 4 bytes per coefficient, so it reported the
    pre-compression 32,512 B for what the encoder actually writes as 21,760 B. The
    failure was invisible because the formula was only called by a slow test.

    Building a proof of the required shape and asking the real encoder for its length
    cannot drift from the wire format: ``Proof.encode`` is the same method
    ``RS.Sign`` returns and the other implementation reads. This is the same device
    ``spend.encoded_proof_bytes`` uses so the chain derives its input limit from the
    encoder rather than from a number written beside it.

    ``rows`` is the height of the proved matrix -- ``k`` for the plain relation,
    ``k + k'`` when the tag rows of ``A_ext`` are folded in.
    """
    sm = SMILE if parameters is None else parameters
    width = S.masking_width(depth, sm, rows)
    poly = (0,) * sm.ring_degree
    proof = S.Proof(
        commitment=(poly,) * (sm.challenge_dim + rows + 2 * depth + 1),
        h=poly,
        omega=poly,
        challenge=poly,
        challenge_prime=poly,
        response_prime=(poly,) * sm.matrix_cols,
        response=(poly,) * width,
    )
    return len(proof.encode())


def size_bytes(
    depth: int,
    rows: int | None = None,
    parameters: SmileParameters | None = None,
) -> int:
    """Wire size of an untagged ring signature at this depth (the proof, plus nothing).

    ``rows`` is the height of ``A`` and defaults to the manifest's ``matrix_rows``;
    pass it only for a statement whose matrix is a different height. At the default
    parameters and depth 2 this is 21,760 bytes (``PERFORMANCE.md``,
    ``docs/COMPRESSION.md``, ``docs/PROOF-BUDGET.md`` §2.2) -- the value
    ``docs/CONSENSUS.md`` and ``ARCHITECTURE-DECISION.md`` used to call 32,512 when
    the responses were still stored as 32-bit residues.
    """
    sm = SMILE if parameters is None else parameters
    return _proof_size(depth, sm.matrix_rows if rows is None else rows, sm)


def tagged_size_bytes(
    depth: int,
    tag_rows: int,
    rows: int | None = None,
    parameters: SmileParameters | None = None,
    class_rows: int = 0,
) -> int:
    """Wire size of a tagged signature: the extended proof plus the published tag.

    The proof is made over ``A_ext = [A; A'; 0]``, i.e. ``rows + tag_rows + class_rows`` rows,
    so the commitment gains one component per row and the response ``z`` widens by the same
    amount. The tag ``T = A' s`` is transmitted beside the proof as ``tag_rows`` full ``R_q``
    elements (``radix_testnet.chain.encode_tag``), and this includes those bytes. The class
    components are *not* transmitted: they are derived from the ledger.

    At depth 2 with ``rows = 4``: ``tag_rows = 1, class_rows = 0`` gives 22,528 + 512 = 23,040 B
    (a spent proof plus its published tag); ``class_rows = 1`` adds 768 B to the proof.
    """
    sm = SMILE if parameters is None else parameters
    if type(tag_rows) is not int or tag_rows < 0:
        raise RingSignatureError("tag_rows must be a non-negative integer")
    if type(class_rows) is not int or class_rows < 0:
        raise RingSignatureError("class_rows must be a non-negative integer")
    base_rows = sm.matrix_rows if rows is None else rows
    tag_bytes = tag_rows * sm.ring_degree * 4
    return _proof_size(depth, base_rows + tag_rows + class_rows, sm) + tag_bytes


def tag_of(
    parameters: Parameters,
    secret: tuple[Poly, ...],
    params: SmileParameters | None = None,
) -> tuple[Poly, ...]:
    """T = A' s: one polynomial per tag row."""
    sm = SMILE if params is None else params
    if not parameters.tag_rows:
        raise RingSignatureError("these parameters have no tag rows")
    if len(secret) != sm.matrix_cols:
        raise RingSignatureError("the secret must have ell components")
    return tuple(ring.dot(row, secret, sm) for row in parameters.tag_matrix)


def _members(
    parameters: Parameters,
    ring_keys: tuple[tuple[Poly, ...], ...],
    tag: tuple[Poly, ...],
    class_bits: tuple[tuple[Poly, ...], ...] | None,
) -> tuple[tuple[Poly, ...], ...]:
    """Build the proved ring: each member's key, then the tag, then its class components.

    The order matches ``A_ext = [A; A'; 0]``: the class components sit on the zero rows, so any
    member stamped with a non-zero component is outside the image of the proved matrix.
    """
    if not parameters.class_rows:
        return tuple(key + tag for key in ring_keys)
    if class_bits is None:
        raise RingSignatureError("this statement has class rows; one component per member is required")
    if len(class_bits) != len(ring_keys):
        raise RingSignatureError("one class component per ring member is required")
    # A class component MUST be the constant 0 or 1. The chain derives constants from the ledger, but this
    # function is the API, and with a non-constant component the zero row would only force `c*·b = 0` --
    # satisfiable by a zero-divisor challenge difference without forcing `b = 0` (C-5 extraction review).
    # The check is cheap relative to a proof: one tuple comparison per member.
    zero = (0,) * parameters.smile.ring_degree
    one = (1,) + (0,) * (parameters.smile.ring_degree - 1)
    members = []
    for key, bits in zip(ring_keys, class_bits):
        bits = tuple(bits)
        if len(bits) != parameters.class_rows:
            raise RingSignatureError("a class component must have one polynomial per class row")
        for component in bits:
            if component != zero and component != one:
                raise RingSignatureError(
                    "a class component must be the constant 0 or 1; the value filter is only sound for "
                    "constants (docs/CONSENSUS-SPEC.md §8.2)"
                )
        members.append(key + tag + bits)
    return tuple(members)


def sign_tagged(
    parameters: Parameters,
    secret: tuple[Poly, ...],
    public: tuple[Poly, ...],
    ring_keys: tuple[tuple[Poly, ...], ...],
    message: bytes,
    rng: random.Random,
    params: SmileParameters | None = None,
    class_bits: tuple[tuple[Poly, ...], ...] | None = None,
) -> tuple[S.Proof, tuple[Poly, ...]]:
    """Sign over the extended ring {(pk_j, T, class_j)}, where every member shares T.

    The mask is derived from `(secret, message, domain, extended ring digest)`; `rng` is unused
    for the same reason as in `sign`, and the digest covers the extended statement
    `A_ext = [A; A'; 0]` with the tag T and each member's class component folded in. The tagged
    domain is distinct from the untagged one, so the two protocols can never derive the same
    mask from the same secret.

    One witness, one proof. The tag rows are part of the proved relation, so a
    forger cannot choose T independently of the secret it opened; the zero rows are part of it
    too, so a forger cannot even *state* a member the ledger does not record as holding the
    declared value (P0-1b).
    """
    sm = SMILE if params is None else params
    if not parameters.tag_rows:
        raise RingSignatureError("these parameters have no tag rows")
    if len(ring_keys) != parameters.ring_size:
        raise RingSignatureError("the ring must have l^m public keys")
    tag = tag_of(parameters, secret, sm)
    try:
        own = ring_keys.index(public)
    except ValueError:
        raise RingSignatureError("the public key is not in the ring") from None
    members = _members(parameters, ring_keys, tag, class_bits)
    target = members[own]
    statement = S.Statement(
        matrix=parameters.extended,
        keys=members,
        depth=parameters.depth,
    )
    proof = S.prove(
        parameters.keys,
        statement,
        secret,
        own,
        message,
        _nonce_stream(
            secret, message, b"radix/domain/tagged-signature",
            S.ring_digest(statement, sm), sm,
        ),
        sm,
    )
    return proof, tag


def verify_tagged(
    parameters: Parameters,
    ring_keys: tuple[tuple[Poly, ...], ...],
    tag: tuple[Poly, ...],
    message: bytes,
    signature: S.Proof,
    params: SmileParameters | None = None,
    class_bits: tuple[tuple[Poly, ...], ...] | None = None,
) -> bool:
    """Check the proof against the extended ring built from the published tag and class bits."""
    sm = SMILE if params is None else params
    try:
        if not parameters.tag_rows or len(tag) != parameters.tag_rows:
            return False
        if len(ring_keys) != parameters.ring_size:
            return False
        statement = S.Statement(
            matrix=parameters.extended,
            keys=_members(parameters, ring_keys, tag, class_bits),
            depth=parameters.depth,
        )
    except (TypeError, ValueError):
        return False
    return S.verify(parameters.keys, statement, signature, message, sm)



