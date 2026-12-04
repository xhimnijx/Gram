"""D4: the unit, the decimals and the supply cap, in exactly one place.

The plan requires a frozen constant table that lives in one code location. This is it. Everything
else imports from here, so a display bug and a consensus bug cannot disagree about what an atom is.

The cap is not a monetary preference; it is a **soundness bound**. The trace-paired balance argument
is a congruence modulo `q`, so it yields integer balance only while every total stays below `q/2`.
Changing these numbers is changing what the balance proof means, which is why they are here with the
derivation rather than scattered through the code.
"""

from __future__ import annotations

import re

from radix_core.candidate_b.lattice.params import SMILE

#: Atoms in one displayable unit. Two decimal places.
ATOMS_PER_UNIT = 100

#: Decimals to show. `ATOMS_PER_UNIT` must be `10 ** DECIMALS`.
DECIMALS = 2

#: The total supply cap, in atoms. 5,701,000 units.
#:
#: The **minted** schedule (heights 1..TAIL_END_BLOCKS-1) sums to exactly this cap: genesis has no coinbase
#: recipient and mints nothing, so height 0's 2,000-atom emission is never created. The emission function's
#: arithmetic total over heights 0..TAIL_END_BLOCKS-1 is therefore 570,102,000 (2,000 higher), an artefact of
#: including the unminted genesis block. The balance argument requires the whole supply below `q / 2`; the cap
#: is 570,100,000, leaving 3.77x headroom. (The 2026-12-04 "D16 halt at height 1,000,070" claim was a
#: misreading of this and is retracted: no consensus change is needed.)
SUPPLY_CAP_ATOMS = 570_100_000

#: The modulus bound the cap exists to respect.
MAX_SOUND_ATOMS = SMILE.modulus // 2


#: The one spelling a rendered amount may use (E-8): an optional minus, a whole part with no
#: leading zeros, and at most `DECIMALS` fraction digits. No grouping, no exponent, no `+`,
#: no whitespace. `parse_units` is deliberately STRICTER than `int()`/`float()` because a value
#: that parses two ways is two amounts, and a payment amount must have exactly one spelling.
_CANONICAL_AMOUNT = re.compile(
    rf"(?P<sign>-?)(?P<whole>0|[1-9][0-9]*)(?:\.(?P<fraction>[0-9]{{1,{DECIMALS}}}))?\Z"
)


def units_of(atoms: int) -> float:
    """Convert atoms to a float, for arithmetic where a float is acceptable.

    **Not a formatter.** Binary floating point cannot represent every hundredth exactly, so
    anything that is displayed or fed back into consensus must use `format_atoms` / `parse_units`
    (integer-only) instead. See `docs/UNITS.md`.
    """
    return atoms / ATOMS_PER_UNIT


def atoms_of(units: float) -> int:
    """Convert displayable units (a float) to atoms, refusing a value that is not a whole atom.

    **Not a parser.** For display text use `parse_units`, which cannot be fooled by float
    representation: `0.29 * 100` is `28.999999999999996`, so a float path needs an epsilon and a
    rounding decision. `parse_units` has neither.
    """
    scaled = round(units * ATOMS_PER_UNIT)
    if abs(units * ATOMS_PER_UNIT - scaled) > 1e-6:
        raise ValueError(f"{units} units is not a whole number of atoms")
    return scaled


def format_atoms(atoms: int) -> str:
    """`12345` -> `"123.45"`, without a float in the path.

    The single renderer every surface uses (E-8). Exactly `DECIMALS` fraction digits, never a
    thousands separator, never scientific notation, never a trailing `.`; a negative value carries
    a leading `-` on the whole amount (`-1` atom is `"-0.01"`). Atoms are integers, so this cannot
    round: there is no value it is unable to represent.
    """
    if type(atoms) is not int:
        raise TypeError(f"an amount is integer atoms, not {type(atoms).__name__}")
    sign = "-" if atoms < 0 else ""
    whole, fraction = divmod(abs(atoms), ATOMS_PER_UNIT)
    return f"{sign}{whole}.{fraction:0{DECIMALS}d}"


def parse_units(text: str) -> int:
    """`"123.45"` -> `12345`, exactly; refuse anything that is not a canonical amount.

    The inverse of `format_atoms` over the values it can produce. Accepted: `"0"`, `"1"`,
    `"1.2"`, `"1.23"`, `"-0.01"`. Refused by name, with the reason: more than `DECIMALS` fraction
    digits, a leading `+`, leading zeros (`"01.00"`), grouping (`"1,234.56"`), whitespace, an
    exponent, an empty string, and non-text (including a float, which would already have lost
    precision). There is no rounding: a caller that needs a different precision must decide that
    itself, explicitly, rather than have a parser round money silently.
    """
    if not isinstance(text, str):
        raise ValueError(
            f"an amount must be text like '12.34', not {type(text).__name__}: sending an amount "
            "through a float loses the atom before it is parsed"
        )
    match = _CANONICAL_AMOUNT.fullmatch(text)
    if match is None:
        raise ValueError(
            f"{text!r} is not a canonical amount: expected digits with at most {DECIMALS} "
            "decimal places, no grouping, no leading '+', no exponent"
        )
    whole = int(match.group("whole"))
    fraction = match.group("fraction") or ""
    atoms = whole * ATOMS_PER_UNIT + int(fraction.ljust(DECIMALS, "0") or "0")
    return -atoms if match.group("sign") else atoms
