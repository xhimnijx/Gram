"""Experimental mint/conservation rules for Confidential V2 (owner decision D15).

**Not activated. Nothing here is wired into consensus, and no claim depends on it yet.** This module is the
executable form of the checkable parts of `docs/CONFIDENTIAL-V2-MINT.md`: the block reward identity, the
system conservation identity, the shape/no-wrap bound, and the supply-schedule status. It deliberately does
**not** change `radix_testnet.chain`'s constants or checks; the shipped protocol remains P0-1b.

Corrections after the adversarial slice review (`docs/CONFIDENTIAL-V2-SLICE-REVIEW.md`, findings F1-F10):

* `created` is the value **placed into outputs** (`miner = E - T + F`); the 10% treasury and any fees burned
  because a block has no coinbase are `burned`, not created (F1, F4, F5).
* MINT-5's reward range `0 <= R < 2^30` (equivalently the block fee-sum cap) is enforced (F2).
* The supply status is the **minted path** (heights 1..TAIL_END-1): it sums to exactly the cap. The earlier
  claim that the caps halt the chain at height 1,000,070 was wrong -- it counted genesis's emission, which is
  never minted (F3). D16 is retracted in `docs/BLOCKED.md`.
* The hard shape bound is separated from the recommended 2-in/2-out shape (F6); the no-wrap rule is the exact
  inequality, with no undocumented extra guard (F7); and the public-fee leak is stated (F10).
"""

from __future__ import annotations

import functools
from dataclasses import dataclass

from radix_core.candidate_b.lattice.params import SMILE

from . import chain as chain_module
from . import units

#: V2 caps every amount (and the reward) below this so the worst-case sums stay under the modulus.
MAX_ATOM_V2 = 1 << 30

#: Hard consensus bound implied by the no-wrap inequality for `M = 2^30`.
HARD_MAX_INPUTS = 3
HARD_MAX_OUTPUTS = 2
#: The recommended default shape (a size/verification choice, not the hard bound).
RECOMMENDED_INPUTS = 2
RECOMMENDED_OUTPUTS = 2

#: The fee is public in V2 (`docs/CONFIDENTIAL-V2-MINT.md` §2.3): a stated leak, not a hidden amount.
FEE_IS_PUBLIC = True

#: Value enters only through the genesis allocation and one derived reward note per block (MINT-1).
GENESIS_ALLOCATION_ATOMS = 4_000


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
    """The public V2 block arithmetic.

    With a coinbase: `miner = created = E - T + F`, `treasury = T = E // 10` is burned.
    Without a coinbase: nothing is minted or owed to the treasury; every fee is burned and
    `created = 0`, so `created + burned = fees` (review finding F1: the earlier identity over-booked
    a treasury burn by `T` on a reachable empty-coinbase block).
    """

    height: int
    emission: int
    treasury: int
    fees: int
    miner: int
    created: int
    burned: int
    has_coinbase: bool
    reward_note_written: bool


def block_reward_v2(height: int, fees: int = 0, *, has_coinbase: bool = True) -> BlockReward:
    """The V2 block arithmetic per `docs/CONFIDENTIAL-V2-MINT.md` §1.1/§3.2, MINT-5 enforced.

    With a coinbase: `E = emission(height)`, treasury `T = E // 10` (burned), miner/reward
    `R = E - T + F`; MINT-5 requires `0 <= R < MAX_ATOM_V2 = 2^30`, hence the block fee cap from
    `fee_cap_for_height` (height 1: 1,073,740,023 atoms).

    Without a coinbase: nothing is minted, `T = 0` (the treasury exists only when emission is
    minted), `R = 0`, every fee is burned; `created = 0`, `burned = fees`, and the identity is
    `created + burned = fees`. This corrects review finding F1.

    Genesis (height 0) still raises: it mints nothing and has no coinbase recipient.
    """
    _require_int("height", height)
    _require_int("fees", fees)
    if type(has_coinbase) is not bool:
        raise ConservationError("has_coinbase must be a bool")
    if height == 0:
        raise ConservationError("genesis mints nothing; there is no height-0 block reward")
    emission = chain_module.emission(height)
    if has_coinbase:
        treasury = emission * chain_module.TREASURY_BPS // 10000
        miner = emission - treasury + fees
        if miner >= MAX_ATOM_V2:
            raise ConservationError(
                f"reward {miner} is at or above MAX_ATOM_V2 = {MAX_ATOM_V2} (MINT-5)"
            )
        created = miner
        burned = treasury
        if created + burned != emission + fees:
            raise ConservationError("block reward identity does not hold")
        reward_note_written = miner > 0
    else:
        treasury = 0
        miner = 0
        created = 0
        burned = fees
        if created + burned != fees:
            raise ConservationError("empty-coinbase block identity does not hold")
        reward_note_written = False
    return BlockReward(
        height=height,
        emission=emission,
        treasury=treasury,
        fees=fees,
        miner=miner,
        created=created,
        burned=burned,
        has_coinbase=has_coinbase,
        reward_note_written=reward_note_written,
    )


def fee_cap_for_height(height: int) -> int:
    """The largest block fee sum MINT-5 allows at `height` (with a coinbase)."""
    _require_int("height", height)
    emission = chain_module.emission(height)
    treasury = emission * chain_module.TREASURY_BPS // 10000
    return MAX_ATOM_V2 - (emission - treasury) - 1


def conservation_residual(
    unspent_atoms: int, genesis_atoms: int, minted_atoms: int, burned_atoms: int
) -> int:
    """`unspent - (genesis + minted - burned)`; zero when the system identity holds.

    `burned_atoms` is the **total** burn: the treasury share of every block plus any fees burned by
    coinbase-less blocks. This is the identity from `docs/CONFIDENTIAL-V2-MINT.md` §3; a green residual
    is only the arithmetic half -- V2 needs it about opened values, which is the unproven part.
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
    """The exact V2 shape/no-wrap rule: both worst-case sums must stay below `q`.

    `n_in*(M-1) < q` and `(n_out+1)*(M-1) < q`; the extra output term is the fee. With `M = 2^30` this
    gives `n_in <= 3` and `n_out <= 2`. No additional `max_atom` guard is applied: the inequality is the
    rule (`docs/CONFIDENTIAL-V2-MINT.md` §4.2).
    """
    _require_int("n_in", n_in)
    _require_int("n_out", n_out)
    _require_int("max_atom", max_atom, minimum=1)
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
    """The hard shape bound and the recommended default, separated (F6)."""
    return {
        "hard_max_inputs": HARD_MAX_INPUTS,
        "hard_max_outputs": HARD_MAX_OUTPUTS,
        "recommended_inputs": RECOMMENDED_INPUTS,
        "recommended_outputs": RECOMMENDED_OUTPUTS,
        "max_atom": MAX_ATOM_V2,
        "fee_is_public": FEE_IS_PUBLIC,
        "modulus": SMILE.modulus,
        "rule": "n_in*(M-1) < q and (n_out+1)*(M-1) < q",
    }


@functools.lru_cache(maxsize=1)
def minted_schedule_atoms() -> int:
    """Every atom the **minted** path can emit: heights 1..TAIL_END-1 (genesis mints nothing)."""
    return sum(
        chain_module.emission(height) for height in range(1, chain_module.TAIL_END_BLOCKS)
    )


@functools.lru_cache(maxsize=1)
def schedule_total_including_genesis() -> int:
    """The emission function's arithmetic sum including height 0's unminted 2,000 atoms."""
    return sum(
        chain_module.emission(height) for height in range(chain_module.TAIL_END_BLOCKS)
    )


def supply_status() -> dict:
    """The supply arithmetic, with the D16 misreading corrected.

    The minted path sums to exactly `SUPPLY_CAP_ATOMS`, so the cap is reached on the last tail block and
    the chain is immortal. The emission-function total is 2,000 atoms higher only because it includes
    height 0, whose reward is never minted (genesis has no coinbase recipient; `docs/CONSENSUS-SPEC.md`
    §13.5 and MINT-4). The earlier "halts at height 1,000,070" claim (D16) is retracted.
    """
    minted = minted_schedule_atoms()
    cap = units.SUPPLY_CAP_ATOMS
    total = schedule_total_including_genesis()
    return {
        "minted_schedule_atoms": minted,
        "supply_cap_atoms": cap,
        "minted_reaches_cap_exactly": minted == cap,
        "minted_excess_atoms": minted - cap,
        "emission_function_total_atoms": total,
        "unminted_genesis_emission_atoms": total - minted,
        "chain_halts_early": minted > cap,
        "note": (
            "D16 retracted 2026-12-04: the minted path (heights 1..TAIL_END-1) sums to exactly the cap; "
            "the extra 2,000 atoms in the emission-function total belong to height 0, which genesis never "
            "mints. No consensus change is needed; the earlier halt claim is withdrawn."
        ),
    }
