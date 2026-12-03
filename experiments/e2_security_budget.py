"""E-2 -- the security-budget model, computed from the chain's own constants.

Everything here is derived from `radix_testnet.chain` rather than typed in, because this project has been burned six
times by numbers that were copied rather than derived. The one thing that cannot be derived is the coin price, which
has no market -- so the model is a TABLE over price rather than a point estimate, and the attacker cost is stated as
an assumption.

Run:  python experiments/e2_security_budget.py
"""

from __future__ import annotations

import json
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
from radix_testnet import chain as C  # noqa: E402

# ---- stated assumptions, all of which are inputs to be argued with --------------------------------
ASSUMPTIONS = {
    # SHA-256 ASIC-class hardware, 2026-era. 25 J/TH is a mid-range published figure for current
    # generation SHA-256 miners; the model is linear in it, so a reader can substitute their own.
    "joules_per_terahash": 25.0,
    "electricity_usd_per_kwh": 0.05,
    # Mining hardware is a sunk cost for an incumbent and a PURCHASE for an attacker; at 51% of an
    # existing network the attacker must acquire roughly the honest fleet, so hardware capex matters
    # for a short attack. Figured at $20/TH for ASIC resale, amortised over one year here.
    "asic_usd_per_terahash": 20.0,
    "hardware_amortisation_years": 1.0,
    # Two decimals: 1 unit = 100 atoms.
    "atoms_per_unit": 100,
}

SECONDS_PER_YEAR = 365 * 24 * 3600
BLOCKS_PER_YEAR = SECONDS_PER_YEAR / C.TARGET_INTERVAL
FINALITY_SECONDS = C.FINALITY_DEPTH * C.TARGET_INTERVAL


def emission_at(height: int) -> int:
    return C.emission(height)


def miner_revenue_atoms(height: int) -> int:
    """The miner's slice of the emission at `height`. Fees are extra and are zero in the baseline."""
    total = emission_at(height)
    treasury = total * C.TREASURY_BPS // 10000
    return total - treasury


def annual_miner_revenue_atoms(start_height: int = 0) -> int:
    """Miner revenue in the first 12 months of blocks, summing the real schedule."""
    blocks = int(BLOCKS_PER_YEAR)
    return sum(miner_revenue_atoms(start_height + h) for h in range(blocks))


def cost_per_hash_usd() -> float:
    """Marginal energy cost of one SHA-256 attempt, from the stated assumptions."""
    joules_per_hash = ASSUMPTIONS["joules_per_terahash"] * 1e-12
    usd_per_joule = ASSUMPTIONS["electricity_usd_per_kwh"] / 3.6e6
    return joules_per_hash * usd_per_joule


def hashrate_for_target(target: int) -> float:
    """Hashes per second the network must be doing to produce a block every TARGET_INTERVAL."""
    return C.expected_hashes_per_block(target) / C.TARGET_INTERVAL


def main() -> None:
    print("=== E-2 security budget ===\n")
    print("Derived from chain constants (not typed in):")
    print(f"  block interval           {C.TARGET_INTERVAL} s")
    print(f"  genesis target           2**{C.GENESIS_TARGET.bit_length() - 1}")
    print(f"  hardest target (MIN)     2**{C.MIN_TARGET.bit_length() - 1}")
    print(f"  expected hashes @ genesis {C.expected_hashes_per_block(C.GENESIS_TARGET):,}")
    print(f"  expected hashes @ MIN     {C.expected_hashes_per_block(C.MIN_TARGET):,}")
    print(f"  imputed hashrate @ genesis {hashrate_for_target(C.GENESIS_TARGET):,.0f} H/s")
    print(f"  imputed hashrate @ MIN     {hashrate_for_target(C.MIN_TARGET):,.0f} H/s")
    print(f"  blocks per year          {BLOCKS_PER_YEAR:,.0f}")
    print(f"  finality depth           {C.FINALITY_DEPTH} blocks ~ {FINALITY_SECONDS/3600:.1f} h")

    year_atoms = annual_miner_revenue_atoms()
    year_units = year_atoms / ASSUMPTIONS["atoms_per_unit"]
    first_block_units = miner_revenue_atoms(0) / ASSUMPTIONS["atoms_per_unit"]
    last_reward_height = C.TAIL_END_BLOCKS - 1
    print("\nMiner revenue:")
    print(f"  first block              {miner_revenue_atoms(0):,} atoms = {first_block_units:g} units")
    print(f"  at height {last_reward_height:,}     {miner_revenue_atoms(last_reward_height):,} atoms")
    print(f"  first 12 months          {year_atoms:,} atoms = {year_units:,.0f} units")
    print(f"  annualised emission ends at block {C.TAIL_END_BLOCKS:,} "
          f"(~{C.TAIL_END_BLOCKS / BLOCKS_PER_YEAR:.1f} years), then fees only")

    marginal = cost_per_hash_usd()
    capex_per_second = (
        ASSUMPTIONS["asic_usd_per_terahash"] * 1e-12
        / (ASSUMPTIONS["hardware_amortisation_years"] * SECONDS_PER_YEAR)
    )
    print("\nStated attacker cost assumptions:")
    print(f"  marginal energy          ${marginal:.3e} per hash "
          f"({ASSUMPTIONS['joules_per_terahash']:g} J/TH at "
          f"${ASSUMPTIONS['electricity_usd_per_kwh']:g}/kWh)")
    print(f"  amortised hardware       ${capex_per_second:.3e} per hash-second "
          f"(${ASSUMPTIONS['asic_usd_per_terahash']:g}/TH over "
          f"{ASSUMPTIONS['hardware_amortisation_years']:g} yr)")

    print("\n51% attack cost by coin price (to match, then exceed, the honest hashrate):")
    print(f"{'price $/unit':>14} {'annual security budget $':>26} {'1 hour':>12} {'day':>12} {'finality window':>16}")
    table = []
    for price in (0.001, 0.01, 0.1, 1.0, 10.0, 100.0):
        budget_year = year_units * price
        per_second = budget_year / SECONDS_PER_YEAR
        row = {
            "price_usd_per_unit": price,
            "annual_security_budget_usd": round(budget_year, 2),
            "hour_usd": round(per_second * 3600, 2),
            "day_usd": round(per_second * 86400, 2),
            "finality_window_usd": round(per_second * FINALITY_SECONDS, 2),
        }
        table.append(row)
        print(f"{price:>14g} {budget_year:>26,.0f} {row['hour_usd']:>12,.0f} "
              f"{row['day_usd']:>12,.0f} {row['finality_window_usd']:>16,.0f}")

    print("\nWhat this model does and does not say:")
    print("  * The security budget IS the miners' revenue. An attacker who must out-hash the")
    print("    network pays about that much to do it, per unit of time they hold the majority.")
    print("  * It is dominated by coin price, which has no market here, so the table is the")
    print("    honest form of the answer and the price is the owner's assumption to make.")
    print("  * Double-spend exposure is bounded by what can be reversed in the attack window,")
    print(f"    and finality is {C.FINALITY_DEPTH} blocks (~{FINALITY_SECONDS/3600:.1f} h) deep.")
    print("  * NOT modelled: exchange depth, the cost of acquiring enough ASICs, hashrate")
    print("    rental markets, or self-interested miners defending the chain.")

    out = pathlib.Path("experiments/e2-results")
    out.mkdir(parents=True, exist_ok=True)
    payload = {
        "assumptions": ASSUMPTIONS,
        "derived": {
            "blocks_per_year": BLOCKS_PER_YEAR,
            "finality_seconds": FINALITY_SECONDS,
            "genesis_target": C.GENESIS_TARGET,
            "min_target": C.MIN_TARGET,
            "expected_hashes_at_genesis": C.expected_hashes_per_block(C.GENESIS_TARGET),
            "expected_hashes_at_min_target": C.expected_hashes_per_block(C.MIN_TARGET),
            "imputed_hashrate_genesis_hs": hashrate_for_target(C.GENESIS_TARGET),
            "imputed_hashrate_min_target_hs": hashrate_for_target(C.MIN_TARGET),
            "first_year_miner_revenue_atoms": year_atoms,
            "first_year_miner_revenue_units": year_units,
            "marginal_cost_usd_per_hash": marginal,
        },
        "by_price": table,
    }
    (out / "security-budget.json").write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    print(f"\nwrote {out / 'security-budget.json'}")


if __name__ == "__main__":
    main()
