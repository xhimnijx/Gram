"""PLAN N-6: measure the eclipse attack with and without the defence.

What is simulated, and what is not
-----------------------------------
This is a **selection-scenario simulation**: it uses the shipped `p2p.PeerStore` selection
code so the policies measured are the policies that ship, and it varies the one thing a test
cannot easily vary on one machine -- how many network prefixes an adversary owns and how
many addresses a compromised DNS seed returns. It does not run 200 nodes.

The scenario is the plan's attack in its sharpest form: a node with an empty peer store
bootstraps from a DNS seed that is under the adversary's control. The adversary owns N
distinct IPv4 /16 prefixes and runs many nodes; the DNS answer is a long list of its
addresses. Honest peers exist but are not in the answer -- the attack IS the seeding.

A node is **eclipsed** when none of its outbound slots is an honest peer, because then every
peer it can ask for a chain is the adversary's, and the adversary chooses which chain (or no
chain) to show it. Whether the adversary can then win the *work* comparison is a hash-rate
question, not a discovery question, and is out of scope here (see `docs/N-6-DISCOVERY.md`).

Variants:

* `legacy_fifo` -- pre-N-6: no slot bound, no bucket cap, no anchor; every learned address
  is dialled. Included as the "without defence" baseline.
* `slots_only` -- a bounded outbound set but no bucket cap: the first addresses fill all
  slots.
* `bucket_only_few_prefixes` -- slots + /16 cap, adversary owns 3 prefixes: the cap holds
  it to 6 slots, but there is still NO honest peer in the set, so the node is eclipsed.
  This is the honest limit of bucketing alone.
* `bucket_only_many_prefixes` -- slots + cap, adversary owns 16 prefixes: the cap cannot
  bite, and the slots are all adversary.
* `defended` -- the shipped policy: slots + cap + one operator static seed (an honest
  anchor). 3 adversary prefixes.
* `defended_many_prefixes` -- the same, against an adversary with 16 prefixes. The bucket
  cap cannot help, but the anchor slot is reserved and never evicted, so the node keeps a
  route to the honest chain.

Run `python experiments/n6_eclipse.py` to regenerate `experiments/n6-results/eclipse.json`;
`--check` verifies the committed file is current. The result is deterministic from the seed
recorded in the file, so a reviewer can reproduce every number.
"""

import argparse
import json
import pathlib
import random
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from radix_testnet import p2p  # noqa: E402

OUTPUT = pathlib.Path(__file__).with_name("n6-results") / "eclipse.json"
DEFAULT_TRIALS = 200
SEED = 20261202

#: An honest node the operator configured as a static seed. Distinct documents/test-net
#: range, one prefix of its own.
HONEST_ANCHOR = "198.51.100.10:8643"
HONEST_PEERS = ("198.51.100.10:8643", "203.0.113.20:8643", "192.0.2.30:8643")


def _adversary_pool(prefixes: int, per_prefix: int) -> list[str]:
    """The adversary's identities: many addresses in `prefixes` distinct /16s."""
    return [
        f"10.{prefix}.{index // 250}.{index % 250 + 1}:1"
        for prefix in range(prefixes)
        for index in range(per_prefix)
    ]


def _variant_policy(count_prefixes: int, *, anchor: bool, bounded: bool) -> dict:
    return {
        "bounded_slots": bounded,
        "bucket_cap": p2p.DISCOVERY_BUCKET_CAP if bounded else None,
        "operator_anchor": anchor,
        "adversary_prefixes": count_prefixes,
    }


def _select(
    policy: dict,
    addresses: list[str],
    rng: random.Random,
    *,
    trial: int,
) -> tuple[list[str], list[str]]:
    """Run one trial through the shipped selection code. Returns (selected, honest)."""
    store = p2p.PeerStore(None)
    if policy["operator_anchor"]:
        assert store.add(HONEST_ANCHOR, source="operator", anchor=True)
        assert store.note_success(HONEST_ANCHOR, now=1_000.0)
    order = list(addresses)
    rng.shuffle(order)
    for index, address in enumerate(order):
        assert store.add(address, source="dns")
        assert store.note_success(address, now=1_000.0 + rng.random() * 100.0 + index * 1e-6)
    if not policy["bounded_slots"]:
        # Pre-N-6: every learned address stayed in the dial list. There is no selection
        # policy to call, because there was no bound.
        selected = list(HONEST_PEERS[:1]) if policy["operator_anchor"] else []
        selected.extend(order)
    else:
        selected = store.select_outbound(bucket_cap=policy["bucket_cap"])
    honest = [address for address in selected if address in HONEST_PEERS]
    return selected, honest


VARIANTS = {
    "legacy_fifo": {
        "description": "pre-N-6: unbounded dial list, no bucket cap, no anchor",
        "policy": _variant_policy(16, anchor=False, bounded=False),
    },
    "slots_only": {
        "description": "bounded outbound slots, no bucket cap, no anchor",
        "policy": _variant_policy(16, anchor=False, bounded=True),
    },
    "bucket_only_few_prefixes": {
        "description": "slots + /16 cap, no anchor, adversary owns 3 prefixes",
        "policy": _variant_policy(3, anchor=False, bounded=True),
    },
    "bucket_only_many_prefixes": {
        "description": "slots + /16 cap, no anchor, adversary owns 16 prefixes",
        "policy": _variant_policy(16, anchor=False, bounded=True),
    },
    "defended": {
        "description": "shipped policy: slots + /16 cap + operator anchor, 3 adversary prefixes",
        "policy": _variant_policy(3, anchor=True, bounded=True),
    },
    "defended_many_prefixes": {
        "description": "shipped policy against 16 adversary prefixes (the cap cannot bite)",
        "policy": _variant_policy(16, anchor=True, bounded=True),
    },
}


def simulate(trials: int = DEFAULT_TRIALS, seed: int = SEED) -> dict:
    rng = random.Random(seed)
    variants: dict[str, dict] = {}
    for name, definition in VARIANTS.items():
        policy = definition["policy"]
        eclipsed = 0
        adversary_slots = []
        honest_slots = []
        total_slots = []
        for trial in range(trials):
            # Vary the size of the adversary's answer a little around a large list; the
            # structural property (does it control prefixes or not) is what changes.
            per_prefix = rng.randint(16, 40)
            addresses = _adversary_pool(policy["adversary_prefixes"], per_prefix)
            selected, honest = _select(policy, addresses, rng, trial=trial)
            adversary = [address for address in selected if address not in HONEST_PEERS]
            if not honest:
                eclipsed += 1
            adversary_slots.append(len(adversary))
            honest_slots.append(len(honest))
            total_slots.append(len(selected))
        variants[name] = {
            "description": definition["description"],
            "policy": {
                "bounded_slots": policy["bounded_slots"],
                "outbound_slots": p2p.DISCOVERY_OUTBOUND_SLOTS,
                "bucket_cap": policy["bucket_cap"],
                "operator_anchor": policy["operator_anchor"],
                "adversary_prefixes": policy["adversary_prefixes"],
            },
            "trials": trials,
            "eclipsed_trials": eclipsed,
            "eclipsed_rate": round(eclipsed / trials, 6),
            "mean_adversary_slots": round(sum(adversary_slots) / trials, 3),
            "max_adversary_slots": max(adversary_slots),
            "mean_honest_slots": round(sum(honest_slots) / trials, 3),
            "mean_total_slots": round(sum(total_slots) / trials, 3),
        }
    return {
        "plan_item": "N-6",
        "generated_by": "experiments/n6_eclipse.py",
        "protocol": p2p.PROTOCOL_VERSION,
        "what_this_is": (
            "A selection-scenario simulation over the shipped PeerStore policy, not a "
            "multi-machine network. The measured quantity is whether any outbound slot is "
            "an honest peer when a DNS seed is adversary-controlled; work comparison and "
            "chain adoption are out of scope."
        ),
        "constants": {
            "outbound_slots": p2p.DISCOVERY_OUTBOUND_SLOTS,
            "bucket_cap": p2p.DISCOVERY_BUCKET_CAP,
            "anchor_slots": p2p.DISCOVERY_ANCHOR_SLOTS,
            "dead_after": p2p.DISCOVERY_DEAD_AFTER,
            "honest_anchor": HONEST_ANCHOR,
        },
        "seed": seed,
        "trials": trials,
        "variants": variants,
        "conclusion": (
            "Without a bound, or with slots but no bucket cap, the adversary fills every "
            "outbound slot (100% eclipsed). Bucketing alone caps the adversary to 2 slots "
            "per /16 but does not create an honest slot, so a DNS-only node is still "
            "eclipsed. The operator anchor is what keeps an honest route when the seed is "
            "hostile, and it holds even against an adversary with many prefixes because "
            "anchor slots are reserved. The honest limit: a node whose ONLY seed is DNS and "
            "that has no operator anchor can still be eclipsed, and an adversary controlling "
            "both keys and many prefixes can take every non-anchor slot."
        ),
    }


def serialise(data: dict) -> str:
    return json.dumps(data, indent=1, sort_keys=True) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true", help="verify the committed results")
    parser.add_argument("--trials", type=int, default=DEFAULT_TRIALS)
    parser.add_argument("--json", dest="output", default=str(OUTPUT))
    arguments = parser.parse_args(argv)
    output = pathlib.Path(arguments.output)
    data = simulate(trials=arguments.trials)
    text = serialise(data)
    if arguments.check:
        if not output.exists():
            print(f"{output} is missing; run without --check", file=sys.stderr)
            return 1
        if output.read_text(encoding="utf-8") != text:
            print(
                f"{output} is stale: run `python experiments/n6_eclipse.py` and review "
                "the diff",
                file=sys.stderr,
            )
            return 1
        print(f"{output} is current ({len(text)} bytes)")
        return 0
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(text, encoding="utf-8", newline="\n")
    print(f"wrote {output} ({len(text)} bytes)")
    for name, result in data["variants"].items():
        print(
            f"  {name:32s} eclipsed {result['eclipsed_rate'] * 100:6.1f}%  "
            f"adversary slots {result['mean_adversary_slots']:5.2f}  "
            f"honest slots {result['mean_honest_slots']:4.2f}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
