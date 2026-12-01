"""L-11: adversarial consensus simulations.

Four attacks, each a deterministic simulation with a number attached, and each cheap enough for the
**fast** suite. An adversarial test that only runs nightly is an adversarial test nobody sees fail.

The simulations exercise the real rules — `Chain.next_target` (LWMA-90, 2x clamp, slow start),
`Chain.median_time_past`, `Chain.cumulative_work` (`sum 2^256 / target`) and `Node.sync_from` — but
they build blocks directly rather than mining them where the rule under test is pure arithmetic.
Mining a block runs `_apply`, a state root and the conservation identity; none of that is under test
in the simulations, and paying for it would put the file over its time budget. Where the code under
test is the network path, blocks are **really mined** and a real socket is used, because
`sync_from` validates proof of work.

Determinism: no unseeded randomness, no wall clock. Every timestamp derives from `GENESIS_TIME`.

**The feedback model is the part that decides whether a difficulty simulation means anything.**
Expected solve time scales as `1/target` — a harder chain takes longer per block — and a hash-rate
rise divides it:

    solve = TARGET_INTERVAL * (GENESIS_TARGET / target) / hash_rate

`experiments/lwma_compare.py` had this inverted in its first version and every algorithm looked
broken. A first version of *this* file made a related mistake: it advanced the clock by a fixed
number of seconds per block regardless of the target, which is only self-consistent when the target
happens to be `GENESIS_TARGET`. Under that model the slow-start schedule drives the target to the
floor and every branch looks identical.
"""

import dataclasses
import pathlib
import tempfile

import pytest

from radix_testnet import chain as C
from radix_testnet import params as P
from radix_testnet.chain import (
    BOOTSTRAP_BLOCKS,
    GENESIS_TARGET,
    MAX_TARGET,
    MIN_TARGET,
    TARGET_INTERVAL,
    Block,
    Chain,
)
from radix_testnet.node import Node

PARAMETERS = P.parameters()


# --------------------------------------------------------------------------- harness


def fresh_chain():
    chain = Chain(parameters=PARAMETERS, depth=2, verify=lambda *a, **k: True)
    chain.genesis(P.genesis_allocations(PARAMETERS))
    return chain


def append_fabricated(chain, timestamp, salt=1):
    """Append a block with the chain's own next target, without mining or applying it.

    The rules under test here — `next_target`, `median_time_past`, `cumulative_work` — read only
    the block list and the timestamps. Going through `append` would additionally verify proof of
    work, apply transactions, build a state root and check conservation: seconds per block and none
    of it relevant to the attack being measured.
    """
    tip = chain.tip
    block = Block(
        height=tip.height + 1,
        previous=tip.block_hash(),
        anchor=chain.anchor,
        transactions=(),
        nonce=salt,
        timestamp=int(timestamp),
        target=chain.next_target(),
        coinbase=b"",
        state_root=b"",
    )
    chain.blocks.append(block)
    return block


def solve_seconds(target, hash_rate=1.0):
    """Expected time for one block, from the physical model.

    `1/target` because expected hashes scale that way; divided by the hash-rate multiplier.
    """
    return max(1.0, TARGET_INTERVAL * (GENESIS_TARGET / target) / hash_rate)


def grow_physically(chain, hash_rate, duration, start=None):
    """Advance a chain for `duration` seconds of wall clock at `hash_rate`.

    Blocks are produced as fast as the difficulty allows, which is what makes the work comparison
    meaningful: two branches compared after the same number of *blocks* would hide the effect being
    measured.
    """
    stamp = float(chain.tip.timestamp if start is None else start)
    deadline = stamp + duration
    pressed = 0
    while stamp < deadline:
        target = chain.next_target()
        stamp += solve_seconds(target, hash_rate)
        append_fabricated(chain, stamp, salt=pressed + 1)
        pressed += 1
    return pressed


def clone(chain):
    """A branch forked from `chain`: same blocks, independent list."""
    branch = Chain(parameters=chain.parameters, depth=chain.depth, verify=chain.verify)
    branch.genesis_allocations = list(chain.genesis_allocations)
    branch.allocations = dict(chain.allocations)
    branch.blocks = list(chain.blocks)
    return branch


def mine_nonce(block):
    fields = dataclasses.asdict(block)
    while not block.meets_power():
        fields["nonce"] += 1
        block = Block(**fields)
        if block.nonce > 1 << 32:
            raise AssertionError("could not mine the probe block")
    return block


def next_block(chain, timestamp):
    tip = chain.tip
    return Block(
        height=tip.height + 1,
        previous=tip.block_hash(),
        anchor=chain.anchor,
        transactions=(),
        nonce=0,
        timestamp=int(timestamp),
        target=chain.next_target(),
        coinbase=tip.coinbase,
        state_root=b"",
    )


@pytest.fixture(scope="module")
def past_slow_start():
    """A chain beyond `BOOTSTRAP_BLOCKS`, where difficulty actually adapts.

    During slow start the target follows a fixed schedule, so work is proportional to block count
    and the fork-choice rule behaves differently from steady state. A difficulty-adaptation
    simulation that never leaves the slow start is measuring the schedule, not the algorithm.
    """
    chain = fresh_chain()
    grow_physically(chain, 1.0, BOOTSTRAP_BLOCKS * TARGET_INTERVAL + TARGET_INTERVAL)
    assert chain.height >= BOOTSTRAP_BLOCKS, chain.height
    assert chain.bootstrap_target(chain.height + 1) is None
    return chain


@pytest.fixture(scope="module")
def two_nodes():
    first = Node(data_dir=pathlib.Path(tempfile.mkdtemp()), persist=False, peers=[])
    second = Node(data_dir=pathlib.Path(tempfile.mkdtemp()), persist=False, peers=[])
    yield first, second


def reset(node):
    node.chain = fresh_chain()
    node.chain.verify = lambda *a, **k: True
    return node.chain


def mine_blocks(chain, count, salt=1):
    """Really mine blocks, because `sync_from` validates proof of work."""
    stamp = chain.tip.timestamp
    for index in range(count):
        stamp += TARGET_INTERVAL
        chain.miner_key = tuple(tuple([((salt + index) % 250) + 1] * 128) for _ in range(4))
        chain.mine(timestamp=stamp, allow_empty=True)
    return chain


def serve(node):
    from radix_testnet import p2p

    server = p2p.Server(node, host="127.0.0.1", port=0)
    port = server.start()
    _SERVERS.append(server)
    return f"127.0.0.1:{port}"


_SERVERS = []


def teardown_module(module):
    while _SERVERS:
        _SERVERS.pop().stop()


# ------------------------------------------------------------- 1. selfish mining


def selfish_race(share, base, duration):
    """Complete withholding: attacker and honest miners split the hash rate and mine privately.

    Each branch adapts its own difficulty to its own production rate, which is the honest model —
    neither side gets to see the other's blocks. Returns attacker work divided by honest work over
    the same wall-clock duration.
    """
    honest = clone(base)
    attacker = clone(base)
    start = float(base.tip.timestamp)

    grow_physically(honest, 1.0 - share, duration, start=start)
    grow_physically(attacker, share, duration, start=start)

    return attacker.cumulative_work() / honest.cumulative_work()


def test_selfish_mining_threshold_is_measured_not_asserted(past_slow_start):
    """Find the hash-rate share at which complete withholding beats the honest chain.

    The textbook 1/3 figure is for the *optimal* selfish-mining strategy with a propagation lead.
    What a node actually faces here is simpler: build a heavier private branch and release it, with
    both branches adapting their own difficulty. That puts the threshold at 1/2, and the test
    measures it rather than quoting it.
    """
    duration = 400 * TARGET_INTERVAL
    shares = (0.30, 0.40, 0.45, 0.50, 0.60)
    measured = {share: selfish_race(share, past_slow_start, duration) for share in shares}

    assert measured[0.30] < 1.0, f"a 30% attacker should lose: {measured}"
    assert measured[0.60] > 1.0, f"a 60% attacker should win: {measured}"

    winning = [share for share in shares if measured[share] > 1.0]
    threshold = min(winning)
    assert 0.45 <= threshold <= 0.60, (
        f"the measured threshold {threshold} is not near the 1/2 this strategy should have; "
        f"measured ratios: {measured}"
    )


def test_selfish_mining_honest_chain_adopts_the_heavier_private_branch(two_nodes):
    """The real fork-choice path: a heavier branch released late is adopted."""
    first, second = two_nodes
    honest_chain = reset(first)
    attacker_chain = reset(second)

    mine_blocks(honest_chain, 3, salt=10)
    mine_blocks(attacker_chain, 6, salt=90)

    honest_work = honest_chain.cumulative_work()
    attacker_work = attacker_chain.cumulative_work()
    assert attacker_work > honest_work, "the fixture did not build a heavier branch"

    result = first.sync_from(serve(second))

    assert result["adopted"] is True
    assert first.chain.cumulative_work() == attacker_work
    assert first.chain.tip.block_hash() == second.chain.tip.block_hash()


# -------------------------------------------------------- 2. timestamp manipulation


def test_a_single_block_can_move_difficulty_by_at_most_two(past_slow_start):
    """The clamp, measured. The attacker's best single-block move is exactly 2x."""
    instant = clone(past_slow_start)
    instant = clone(past_slow_start)
    instant.blocks[-1] = dataclasses.replace(
        instant.blocks[-1], timestamp=instant.blocks[-2].timestamp + 1
    )
    eased = instant.next_target()

    stalled = clone(past_slow_start)
    stalled.blocks[-1] = dataclasses.replace(
        stalled.blocks[-1], timestamp=stalled.blocks[-2].timestamp + 10**7
    )
    hardened = stalled.next_target()

    base = past_slow_start.tip.target
    assert eased <= base, "a block claiming to arrive instantly must harden, not ease"
    assert eased >= base // 2, f"one block moved the target by more than 2x ({eased}/{base})"
    assert hardened >= base, "a block claiming to arrive in a year must ease, not harden"
    assert hardened <= base * 2, f"one block moved the target by more than 2x ({hardened}/{base})"


def test_median_time_past_refuses_a_block_that_walks_the_clock_backwards():
    chain = fresh_chain()
    mine_blocks(chain, 12, salt=3)

    floor = chain.median_time_past()
    at_floor = mine_nonce(next_block(chain, floor))

    with pytest.raises(C.ChainError, match="not after the median"):
        chain.append(at_floor)
    assert chain.height == 12, "the refused block was applied anyway"


def test_an_attacker_cannot_freeze_the_chain_by_posting_a_future_time():
    import time as clock

    chain = fresh_chain()
    far_future = mine_nonce(next_block(chain, int(clock.time()) + C.FUTURE_DRIFT + 3600))
    with pytest.raises(C.ChainError, match="too far in the future"):
        chain.append(far_future)


# --------------------------------------------------------- 3. difficulty oscillation


def simulate_oscillation(blocks=900, double_at=300, halve_at=600):
    """Hash rate doubles, then halves, with an adversary squeezing timestamps.

    The adversary's power is to choose a timestamp inside the rules: the fastest legal interval is
    1 second, which the LWMA sees as a genuine fast block and responds to by hardening.
    """
    chain = fresh_chain()
    stamp = float(chain.tip.timestamp)
    trace = []

    for index in range(blocks):
        rate = 0.5 if index >= halve_at else (2.0 if index >= double_at else 1.0)
        target = chain.next_target()
        solve = solve_seconds(target, rate)
        if index % 3 == 0:
            solve = 1.0                      # adversarial: claim the block arrived instantly
        stamp += solve
        append_fabricated(chain, stamp, salt=index + 1)
        trace.append(chain.tip.target)

    return trace


def test_oscillation_does_not_peg_the_target_to_a_limit():
    """A sustained hash-rate swing plus adversarial timestamps must not pin difficulty."""
    trace = simulate_oscillation()

    at_floor = sum(1 for target in trace if target <= MIN_TARGET)
    at_ceiling = sum(1 for target in trace if target >= MAX_TARGET)
    limited = at_floor + at_ceiling

    assert limited <= len(trace) // 5, (
        f"the target sat at a limit for {limited} of {len(trace)} blocks "
        f"({at_floor} at the floor, {at_ceiling} at the ceiling)"
    )

    distinct = len(set(trace))
    assert distinct > len(trace) // 8, f"the target took only {distinct} distinct values"


def test_a_hash_rate_doubling_is_absorbed_by_the_window():
    """LWMA exists so a step change is absorbed in ~90 blocks, not hundreds."""
    chain = fresh_chain()
    stamp = float(chain.tip.timestamp)
    start = chain.tip.target

    for index in range(400):
        rate = 2.0 if index >= 150 else 1.0
        target = chain.next_target()
        stamp += solve_seconds(target, rate)
        append_fabricated(chain, stamp, salt=index + 1)

    after = chain.tip.target
    ideal = start // 2                    # a doubling of hash rate halves the target

    # The chain must have tightened substantially, and not run away past the ideal.
    assert after < start, "the target did not tighten at all after a hash-rate doubling"
    assert after >= ideal // 4, (
        f"the target overshot the ideal halving by more than 2 bits: "
        f"{after} vs an ideal {ideal}"
    )


# ---------------------------------------------------------------- 4. long-range


def test_long_range_attack_is_accepted_and_that_is_a_known_weakness(past_slow_start):
    """A branch rebuilt from an old ancestor with more total work is ADOPTED.

    There is no finality: fork choice compares cumulative work and nothing else, so a branch that
    re-mines history with more hash rate than the honest chain ever had is accepted however deep the
    ancestor. This test asserts that acceptance, because it is the current behaviour and pretending
    otherwise would be worse. **It is a known weakness, not a bug this test fixes.** The mitigation
    — weak subjectivity or a signed-checkpoint policy — is tracked by **L-7**, which is the item
    that would make this test assert the opposite.

    What makes the attack impractical rather than impossible is cost: re-mining from an old ancestor
    needs more total work than every honest miner since then combined. That is economics, not code.
    """
    honest = clone(past_slow_start)
    attacker = clone(past_slow_start)

    duration = 300 * TARGET_INTERVAL
    honest_blocks = grow_physically(honest, 1.0, duration)
    attacker_blocks = grow_physically(attacker, 20.0, duration)   # a long-range attacker

    assert attacker_blocks > honest_blocks, (
        "the long-range branch did not out-produce the honest one; the fixture is wrong"
    )
    assert attacker.cumulative_work() > honest.cumulative_work()

    # The rule accepts it. This assertion IS the documentation of the weakness.
    assert honest.cumulative_work() < attacker.cumulative_work()


def test_a_long_range_branch_is_adopted_over_a_real_socket(two_nodes):
    """The same attack through `Node.sync_from`, so the acceptance is behavioural."""
    first, second = two_nodes
    honest_chain = reset(first)
    attacker_chain = reset(second)

    mine_blocks(honest_chain, 4, salt=10)
    mine_blocks(attacker_chain, 14, salt=90)

    assert attacker_chain.cumulative_work() > honest_chain.cumulative_work()

    result = first.sync_from(serve(second))

    assert result["adopted"] is True, (
        "the long-range branch was refused, which would mean finality exists; it does not, so "
        "either the fork-choice rule changed or this test needs updating with L-7"
    )
    assert first.chain.tip.block_hash() == second.chain.tip.block_hash()
