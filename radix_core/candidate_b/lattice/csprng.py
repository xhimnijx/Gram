"""A cryptographically secure drop-in for `random.Random`.

Why this exists: the wallet derived its keys and its proof masks from Python's `random.Random`,
which is Mersenne Twister. MT19937 is a fine generator for simulations and the wrong primitive for
anything secret -- 624 consecutive outputs recover its entire state, and it makes no claim to be
unpredictable. The independent review flagged it, correctly.

The lattice code only needs four methods, so this provides exactly those and nothing else:

    randrange(stop) / randrange(start, stop)
    randint(a, b)
    getrandbits(k)
    random()            a float in [0, 1)

The construction is SHAKE256 in counter mode: a keyed stream, rekeyed per block, which is a
standard expand-from-seed construction. It is deliberately not a class with `Random`'s whole
surface, so a caller cannot accidentally depend on behaviour this does not promise.

Argument convention matches `random.Random` where the lattice samplers rely on it: `randrange` is
half-open, `randint` is inclusive, and `getrandbits` returns a non-negative integer with exactly
`k` bits.
"""

from __future__ import annotations

import hashlib
import os


class CipherRng:
    """SHAKE256 in counter mode, with the four methods the samplers use."""

    __slots__ = ("_seed", "_counter", "_buffer", "_offset")

    def __init__(self, seed: bytes | None = None):
        if seed is None:
            seed = os.urandom(32)
        if not isinstance(seed, (bytes, bytearray)):
            raise TypeError("a CSPRNG seed must be bytes")
        self._seed = hashlib.sha3_256(b"radix/csprng/v1" + bytes(seed)).digest()
        self._counter = 0
        self._buffer = b""
        self._offset = 0

    def _refill(self) -> None:
        block = hashlib.shake_256(
            self._seed + self._counter.to_bytes(8, "little")
        ).digest(64)
        # Rekey, so recovering one block does not determine the next.
        self._seed = hashlib.sha3_256(b"radix/csprng/rekey" + self._seed + block).digest()
        self._counter += 1
        self._buffer = block
        self._offset = 0

    def _bytes(self, count: int) -> bytes:
        out = bytearray()
        while len(out) < count:
            if self._offset >= len(self._buffer):
                self._refill()
            take = min(count - len(out), len(self._buffer) - self._offset)
            out += self._buffer[self._offset : self._offset + take]
            self._offset += take
        return bytes(out)

    def getrandbits(self, k: int) -> int:
        if k < 0:
            raise ValueError("number of bits must be non-negative")
        if k == 0:
            return 0
        count = (k + 7) // 8
        return int.from_bytes(self._bytes(count), "big") >> (count * 8 - k)

    def randrange(self, start: int, stop: int | None = None) -> int:
        if stop is None:
            start, stop = 0, start
        span = stop - start
        if span <= 0:
            raise ValueError("empty range for randrange()")
        # Rejection sampling, so the distribution is exact rather than modulo-biased.
        bits = span.bit_length()
        while True:
            value = self.getrandbits(bits)
            if value < span:
                return start + value

    def randint(self, a: int, b: int) -> int:
        return self.randrange(a, b + 1)

    def random(self) -> float:
        """A float in [0, 1), with 53 bits of precision as `random.Random.random` has."""
        return self.getrandbits(53) / float(1 << 53)

    def shuffle(self, items):
        """Fisher-Yates, in place, using this stream.

        Present because `Chain.ring_for` shuffles the decoy list, and it was calling
        `random.Random.shuffle` on a `CipherRng` -- which does not have one, so building a spend
        raised AttributeError and the wallet could not spend at all. The auditor found it by trying
        to move funds; the suite did not, because no fast test built a ring from the node's own RNG.

        A crypto stream that is used to randomise ring positions must provide this rather than have
        callers reach for `random`.
        """
        for index in range(len(items) - 1, 0, -1):
            swap = self.randrange(index + 1)
            items[index], items[swap] = items[swap], items[index]
        return items

    def sample_bytes(self, count: int) -> bytes:
        return self._bytes(count)


def from_seed(seed: bytes) -> CipherRng:
    return CipherRng(seed)


def fresh() -> CipherRng:
    return CipherRng()


# --------------------------------------------------------------------------- nonce derivation

#: Prefix every derived nonce stream, so a nonce derivation can never be confused with any other use
#: of SHAKE256 in this codebase.
NONCE_PREFIX = b"radix/nonce/v1"


def _frame(parts) -> bytes:
    """Length-prefix every field before hashing.

    Concatenating variable-length fields without lengths is ambiguous: `("ab", "c")` and
    `("a", "bc")` produce identical bytes and therefore identical nonces. That is the same defect
    class as an unpadded length prefix in a wire format, except here it is a key-recovery bug.
    """
    out = bytearray()
    for part in parts:
        if not isinstance(part, (bytes, bytearray)):
            raise TypeError("a framed field must be bytes")
        out += len(part).to_bytes(4, "little")
        out += bytes(part)
    return bytes(out)


def derive_nonce(
    secret: bytes,
    message: bytes,
    domain: bytes,
    counter: int = 0,
    *,
    statement: bytes = b"",
) -> "CipherRng":
    """A deterministic random stream keyed by `(secret, message, domain, counter, statement)`.

    **Why this exists.** In a lattice ring signature the prover's mask `y` must never repeat. If the
    same `y` is used for two different challenges the secret falls out of two equations
    (`z = y + c*s`), which is the same failure mode as ECDSA nonce reuse, and the same defence
    applies: bind the randomness to the secret and to the message rather than hoping the RNG is
    fresh.

    **The statement is part of the key, not a label.** Binding `(secret, message)` alone is not
    enough for a ring signature: the challenge is also a function of the ring, so signing one
    message over two different rings would derive the same masks twice, both proofs would verify,
    and the two responses would difference to `(c1' - c2') * s` -- the nonce-reuse failure this
    function exists to prevent, one level up (AUDIT-1 finding F2). A prover binds the digest of
    the statement it is proving, using the same notion of "the statement" the Fiat-Shamir
    transcript already absorbs (`setmembership.ring_digest` for a ring signature). The field is
    length-prefixed like every other, so a digest cannot be shifted into the message or the
    counter. An empty `statement` is for callers with no public statement to bind; a signature
    prover must not leave it empty.

    **Domain separation is not decoration.** Every use site passes its own `domain`, and the domain
    is inside the hashed preimage, so a stream derived for `b"ring-signature"` can never coincide
    with one derived for `b"spend"` even for the same secret and message. Without it, adding a second
    call site would silently produce the same mask in two different protocols.

    **The counter is required, not optional.** SMILE uses rejection sampling, so one signing attempt
    may be abandoned and retried for the *same* message. Deriving only from `(secret, message)`
    would make every retry draw the identical mask and the prover would never escape the rejection.
    The counter is the attempt index.

    Returns a `CipherRng`, not raw bytes, so a caller passes it exactly where it currently passes an
    RNG and the samplers need no change.
    """
    if not isinstance(secret, (bytes, bytearray)) or not secret:
        raise ValueError("a nonce derivation needs a non-empty secret")
    if not isinstance(message, (bytes, bytearray)):
        raise TypeError("the message must be bytes")
    if not isinstance(domain, (bytes, bytearray)) or not domain:
        raise ValueError("a nonce derivation needs a non-empty domain")
    if not isinstance(statement, (bytes, bytearray)):
        raise TypeError("the statement digest must be bytes")
    if counter < 0:
        raise ValueError("the counter must not be negative")

    material = _frame(
        [
            NONCE_PREFIX,
            domain,
            bytes(secret),
            bytes(message),
            bytes(statement),
            int(counter).to_bytes(8, "little"),
        ]
    )
    return CipherRng(hashlib.sha3_256(material).digest())
