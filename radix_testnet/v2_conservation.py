"""Experimental mint/conservation rules for Confidential V2 (owner decision D15).

**Not activated. Nothing here is wired into consensus, and no claim depends on it yet.** This module is the
executable form of the checkable parts of `docs/CONFIDENTIAL-V2-MINT.md`: the block reward identity, the
system conservation identity, the shape/no-wrap bound, and the D16 supply-schedule status. It deliberately does
**not** change `radix_testnet.chain`'s constants or checks; the shipped protocol remains P0-1b.

What is real here: arithmetic over the existing emission schedule and constants.
What is not: proof-level conservation (commitments, range proofs, coin binding). Those are assumptions CB-1/A8,
A9, A10 in `docs/CONFIDENTIAL-V2-ASSUMPTIONS.md`, and they are not enforced by this module.
"""

from __future__ import annotations

import functools
from dataclasses import dataclass

from radix_core.candidate_b.lattice.params import SMILE

from . import chain as chain_module
from . import units

#: V2 caps the per-amount range far below q so that even the largest reachable sum of amounts
#: stays below the modulus. Derivation is in `docs/CONFIDENTIAL-V2-MINT.md` section 4.
MAX_ATOM_V2 = 1 << 30

#: Shape bounds that make the no-wrap inequality sound. 3*(M-1) < q and (2+1)*(M-1) < q.
MAX_INPUTS_V2 = 3
MAX_OUTPUTS_V2 = 2

#: The default 2-in/2-out recommendation from the mint document.
RECOMMENDED_INPUTS = 2
RECOMMENDED_OUTPUTS = 2


class ConservationError(ValueError):
    """A V2 conservation/no-wrap input is malformed or violates a stated rule."""


def _require_int(name: str, value: object, *, minimum: int = 0) -> int:
    if type(value) is not int:
        raise ConservationError(f"{name} must be an int")
    if value < minimum:
        raise ConservationError(f"{name} must be at least {minimum}")
    return value


@dataclass(frozen=True)
class BlockReward:
    """The public V2 block arithmetic: `R = E - T + F`, with `T` burned."""

    height: int
    emission: int
    treasury: int
    fees: int
    miner: int
    created: int


def block_reward_v2(height: int, fees: int = 0) -> BlockReward:
    """The block reward under the V2 mint rule.

    `E = emission(height)`; the treasury takes 10% of the *emission* and it is burned; fees go
    entirely to the miner. `created = E + fees` is the amount of new value the block introduces
    (the mint side); `miner + treasury = created`, and `treasury` is unspendable.
    """
    _require_int("height", height)
    _require_int("fees", fees)
    emission = chain_module.emission(height)
    treasury = emission * chain_module.TREASURY_BPS // 10000
    miner = emission - treasury + fees
    if miner + treasury != emission + fees:  # paranoia: keep the identity machine-checked
        raise ConservationError("block reward identity does not hold")
    return BlockReward(
        height=height,
        emission=emission,
        treasury=treasury,
        fees=fees,
        miner=miner,
        created=emission + fees,
    )


def conservation_residual(
    unspent_atoms: int, genesis_atoms: int, minted_atoms: int, burned_atoms: int
) -> int:
    """`unspent - (genesis + minted - burned)`; zero when the system identity holds.

    This is the identity from `docs/CONFIDENTIAL-V2-MINT.md` section 3: total value in unspent
    notes equals genesis plus everything minted minus everything burned. In V1 this was an
    accounting identity over public values; in V2 it must be about *opened* values, so a green
    residual here is only the arithmetic half of the argument.
    """
    for name, value in (
        ("unspent_atoms", unspent_atoms),
        ("genesis_atoms", genesis_atoms),
        ("minted_atoms", minted_atoms),
        ("burned_atoms", burned_atoms),
    ):
        _require_int(name, value)
    return unspent_atoms - (genesis_atoms + minted_atoms - burned_atoms)


def conservation_holds(
    unspent_atoms: int, genesis_atoms: int, minted_atoms: int, burned_atoms: int
) -> bool:
    return conservation_residual(unspent_atoms, genesis_atoms, minted_atoms, burned_atoms) == 0


def no_wrap_ok(n_in: int, n_out: int, *, max_atom: int = MAX_ATOM_V2) -> tuple[bool, str]:
    """The V2 shape/no-wrap rule: both worst-case sums must stay below `q`.

    With `M = max_atom`, the integer balance difference is bounded by
    `n_in*(M-1)` on the input side and `(n_out+1)*(M-1)` on the output side (the extra term is
    the fee). Both must be `< q`. The earlier design sentence "at most 4 amounts" omitted the
    fee term; this function is the corrected rule (`docs/CONFIDENTIAL-V2-MINT.md` section 4).
    """
    _require_int("n_in", n_in)
    _require_int("n_out", n_out)
    _require_int("max_atom", max_atom, minimum=1)
    if max_atom >= SMILE.modulus // 2:
        return False, "max_atom must be below q/2"
    q = SMILE.modulus
    input_bound = n_in * (max_atom - 1)
    output_bound = (n_out + 1) * (max_atom - 1)
    if input_bound >= q:
        return False, f"{n_in} inputs at {max_atom - 1} each reach {input_bound} >= q"
    if output_bound >= q:
        return False, (
            f"{n_out} outputs plus the fee at {max_atom - 1} each reach {output_bound} >= q"
        )
    return True, "ok"


def shape_limits() -> dict:
    """The consensus shape constants the V2 rules need, with the derivation recorded."""
    return {
        "max_inputs": MAX_INPUTS_V2,
        "max_outputs": MAX_OUTPUTS_V2,
        "recommended_inputs": RECOMMENDED_INPUTS,
        "recommended_outputs": RECOMMENDED_OUTPUTS,
        "max_atom": MAX_ATOM_V2,
        "modulus": SMILE.modulus,
        "rule": "n_in*(M-1) < q and (n_out+1)*(M-1) < q",
    }


@functools.lru_cache(maxsize=1)
def schedule_total_atoms() -> int:
    """Every atom the shipped emission schedule can emit (heights 0..TAIL_END_BLOCKS-1)."""
    return sum(
        chain_module.emission(height) for height in range(chain_module.TAIL_END_BLOCKS)
    )


@functools.lru_cache(maxsize=1)
def first_cap_excess_height() -> int:
    """The first height at which cumulative emission would exceed `SUPPLY_CAP_ATOMS`.

    Returns `TAIL_END_BLOCKS` when the schedule fits. The shipped constants exceed the cap
    before the tail end (D16): this function documents the halt point rather than hiding it.
    """
    cumulative = 0
    cap = units.SUPPLY_CAP_ATOMS
    for height in range(chain_module.TAIL_END_BLOCKS):
        cumulative += chain_module.emission(height)
        if cumulative > cap:
            return height
    return chain_module.TAIL_END_BLOCKS


def supply_status() -> dict:
    """The D16 status of the shipped schedule, as data a test or a doc can quote."""
    total = schedule_total_atoms()
    cap = units.SUPPLY_CAP_ATOMS
    excess_height = first_cap_excess_height()
    return {
        "schedule_total_atoms": total,
        "supply_cap_atoms": cap,
        "excess_atoms": total - cap,
        "first_cap_excess_height": excess_height,
        "tail_end_blocks": chain_module.TAIL_END_BLOCKS,
        "chain_halts_early": excess_height < chain_module.TAIL_END_BLOCKS,
        "note": (
            "D16: the shipped schedule and cap disagree; see docs/BLOCKED.md. This is data, "
            "not a fix, and no consensus constant is changed here."
        ),
    }
