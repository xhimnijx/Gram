"""Lattice one-time-addressing algebra. NO meta-address interface lives here.

The leaking meta-address interface was withdrawn and archived. See
`archive/stealth-leaking-meta-address/README.md` and the guard test
`tests/test_stealth_meta_address_is_withdrawn.py`.

The construction this algebra serves is ePrint 2025/112 §5.3:

    p = k + XOF(S)          the stealth secret
    P = A·p                 the stealth public key
    T = A'·p = T_K + A'·XOF(S)

`XOF(S)` must be **short** -- with a uniform shift `p` is uniform and the key does not
decrypt, which C2 showed is a correctness failure rather than a style preference. And the
tag needs a **public image** `T_K = A'·k` in the meta-address, so the sender can compute
`T` without ever holding `p`.

WHAT USED TO BE HERE, AND MUST NEVER COME BACK
-----------------------------------------------
This module used to define `meta_address(spend_key)`, returning
`{"spend": tuple(spend_key), "tag": tag_of(spend_key)}`: the **secret spend key `k`**
under a public-looking name. Its sender helper then answered `A·k` from that value, so a
payer holding the "meta-address" and the shared secret `S` (which the payer encapsulates
itself) could form `p = k + XOF(S)` and spend the note. The dict was a secret-key record
dressed as an address, and seven green tests certified it -- including
`test_the_sender_never_holds_the_stealth_secret`, which checked that no dict key was
literally named `"secret"`, not that the sender could not compute the secret.

The published interface now lives in `radix_testnet/stealth.py`, where `MetaAddress`
publishes only `K = A·k`, `T_K = A'·k` and an ML-KEM viewing key, and no sender-facing
function accepts a spend secret. The withdrawn interface and its misleading test are in
`archive/stealth-leaking-meta-address/`, demonstrated rather than described.

WHY THIS FILE STILL EXISTS
--------------------------
`radix_testnet/stealth.py` -- the sound replacement -- imports this module for the ring
algebra used by its own public interface (`short_shift`, `public_of`, `tag_of`,
`recipient_derive`, `StealthError`). That is a genuine dependency; deleting the file
would break the shipped package, so the leak was removed from the interface and this
file was kept as an algebra library. The archive README records the dependency and the
follow-up (moving these helpers into `radix_testnet/stealth.py`, after which the file can
be deleted outright).

Every ring operation goes through `_ring(parameters)`. That helper exists because three
previous attempts at this module failed by confusing `Parameters` (matrices) with
`SmileParameters` (modulus and degree) -- each fix revealing the next call site. One
resolution point, used everywhere, is the fix for that class of error rather than for one
instance of it.
"""

from __future__ import annotations

import hashlib

from radix_core.candidate_b.lattice import ring
from radix_core.candidate_b.lattice.params import SMILE, SmileParameters


class StealthError(ValueError):
    """A secret or a derivation is malformed."""


#: Shift width. Two, matching Kyber-768/1024's CBD parameter, so that `p = k + delta`
#: stays inside 4 and the proof's `mu = 5` holds with room.
SHIFT_ETA = 2


def _ring(parameters) -> SmileParameters:
    """The ring algebra for whatever parameter object a caller holds.

    Accepts a `SmileParameters`, an `RS.Parameters` (which now carries `.smile`), or None.
    """
    if parameters is None:
        return SMILE
    if isinstance(parameters, SmileParameters):
        return parameters
    smile = getattr(parameters, "smile", None)
    return smile if isinstance(smile, SmileParameters) else SMILE


def _columns(parameters) -> int:
    """The matrix width, from whichever object actually knows it."""
    matrix = getattr(parameters, "matrix", None)
    if matrix:
        return len(matrix[0])
    return _ring(parameters).matrix_cols


def _rows(parameters) -> tuple:
    return tuple(getattr(parameters, "matrix", ()) or ())


def _tag_rows(parameters) -> tuple:
    return tuple(getattr(parameters, "tag_matrix", ()) or ())


def _centred(value: int, sm: SmileParameters) -> int:
    return value - sm.modulus if value > sm.modulus // 2 else value


def short_shift(shared_secret: bytes, parameters=None) -> tuple:
    """`XOF(S)` as a short polynomial vector, centred binomial of width `SHIFT_ETA`."""
    if not shared_secret:
        raise StealthError("a shared secret is required")
    sm = _ring(parameters)
    out = []
    for index in range(_columns(parameters)):
        digest = hashlib.shake_256(
            b"radix/stealth/shift/v1" + shared_secret + index.to_bytes(4, "little")
        ).digest(sm.ring_degree * 2)
        coefficients = []
        for position in range(sm.ring_degree):
            # Two-bit chunks: a binomial count of at most SHIFT_ETA, so the difference
            # lies in [-SHIFT_ETA, SHIFT_ETA]. The first version used four-bit chunks,
            # which gives a range of four and makes the shift wider than the parameter
            # it is named after.
            low = digest[2 * position] & 0x03
            high = digest[2 * position + 1] & 0x03
            value = bin(low).count("1") - bin(high).count("1")
            coefficients.append(value % sm.modulus)
        out.append(tuple(coefficients))
    return tuple(out)


def public_of(secret: tuple, parameters=None) -> tuple:
    sm = _ring(parameters)
    return tuple(ring.dot(row, secret, sm) for row in _rows(parameters))


def tag_of(secret: tuple, parameters=None) -> tuple:
    sm = _ring(parameters)
    return tuple(ring.dot(row, secret, sm) for row in _tag_rows(parameters))


def recipient_derive(spend_key: tuple, shared_secret: bytes, parameters=None) -> tuple:
    """The recipient's side: `p = k + delta`, which no sender can compute.

    The sender-side half of this construction is `radix_testnet.stealth.make_payment`,
    which adds the shift's public image to published keys instead of forming `p`.
    """
    sm = _ring(parameters)
    shift = short_shift(shared_secret, parameters)
    return tuple(ring.add(a, b, sm) for a, b in zip(spend_key, shift))


def norm_inf(vector: tuple, parameters=None) -> int:
    sm = _ring(parameters)
    worst = 0
    for poly in vector:
        for value in poly:
            worst = max(worst, abs(_centred(value, sm)))
    return worst
