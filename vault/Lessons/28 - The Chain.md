---
title: The Chain
tags: [lesson, module-5]
---

# 28 - The Chain

## What you will be able to do

- Write the block-header fields in order and say which bytes the block hash commits to.
- Explain what the **state root** commits to, and which ledger quantities it deliberately omits.
- State the proof-of-work rule and compute expected hashes and work from a target.
- Reproduce the genesis constants and explain why the genesis allocation is burned by construction.
- Trace the difficulty rule — LWMA-90 with the two D13 guards — and the bootstrap schedule.
- Explain median-time-past, coinbase maturity, reorgs, finality-as-policy, emission and the treasury burn, each with the attack it prevents.

## Before you start

You need [[27 - Notes, Transactions and Spends]] for notes, tags and the envelope. Read the reference notes [[The Chain]] and [[The Node and Miner]], and [[The Parameters and Where Every Number Comes From]] for the constants. This lesson assumes you know what a spent tag is ([[Linkable Tags]]) and why value binding exists ([[24 - The Class Row]]).

## Why this matters

A transaction proves something. A chain makes that proof *history*: an ordered, expensive-to-rewrite sequence of states every node can reconstruct from the same bytes. Every rule below answers one of three questions — who may extend the chain, which chain is real when two compete, and what a block promises about the ledger it leaves behind. Get one wrong and a valid transaction can be replayed, erased or paid out twice. This is where the prototype becomes a ledger.

## The idea in one paragraph

A block is a header plus transactions. The header names its parent, the ledger it claims to produce (state root), the reward recipient, a timestamp and a target. The block hash must be numerically below that target, which makes producing a block cost work; the chain with the most total work wins, and a node refuses to rewrite history older than 100 blocks because that is policy, not proof. Difficulty adjusts every block from recent block times with two guards against timestamp lies. The reward decays linearly, is capped, and 10% of it is booked to a treasury nobody can spend.

## Blocks and the header

A block is a header, a transaction root and a state root. The header layout (`radix_testnet/chain.py::Block.header`):

| Width | Field |
|---:|---|
| 2 | `version` (u16 LE; currently 3) |
| 8 | `height` (u64 LE) |
| 32 | `previous` — parent block hash |
| 32 | `anchor` — chain anchor at mining time |
| 8 | `nonce` (u64 LE) |
| 8 | `timestamp` (u64 LE, Unix seconds) |
| 8 | `target` (u64 LE) |
| 0 or 2,048 | `coinbase` — reward recipient's encoded key, **raw, no length prefix** |
| 32 | `transaction_root` |
| 32, or 0 for genesis | `state_root` |

A mined header with a 2,048-byte coinbase is $98 + 2{,}048 + 32 + 32 = 2{,}210$ bytes; genesis has an empty coinbase and an empty state root, so its header is 130 bytes. The coinbase is the only variable-length field, which is why it needs no length prefix.

$\text{block\_hash} = \mathrm{SHA256}(\text{header})$. That hash is the block's identity, the next block's parent link, and — with the network magic — the network identity. Note two different hashes: the **block hash is SHA-256**; the Merkle roots are **SHA3-256**. Changing either is a hard fork. The `transaction_root` is a Merkle root over the canonical JSON of the block's transactions, with leaves sorted by hash and odd nodes promoted rather than duplicated; it exists because an earlier revision committed only to the transaction *count*, so two blocks with different spends had the same hash.

## The state root

The state root commits to a sorted set of leaves built from two payload kinds:

```
note leaf:  b"note\x00" || output_id || u64le(value) || coefficient_1_le32 || ... (the key's 2048 bytes)
tag  leaf:  b"tag\x00"  || tag
```

The set is the whole **output map** — the ledger's `outputs` mapping of identifier to note, holding every output ever created (a spent output cannot be removed, Lesson 27) — plus the whole **spent-tag set**, one tree over both so creating a note and spending one cannot cancel out. The hash is SHA3-256 with domain separation: leaf $= \mathrm{SHA3}(\texttt{0x00}\|p)$, node $= \mathrm{SHA3}(\texttt{0x01}\|l\|r)$, empty $= \mathrm{SHA3}(\texttt{0x02})$; leaves are sorted by hash and an odd final node is promoted. The root is mandatory for every block above height 0 and is checked **after** applying the block, with the ledger snapshotted and restored if the header lied.

Three things are deliberately **not** committed, each for a reason:

- **The ring pool.** It is derived state, built by appending output keys as blocks apply. Two nodes can hold the same key set in different orders and must agree on every block; that is exactly why ring references are key hashes, not pool positions (Lesson 27).
- **Tag-to-key linkage.** The spent-tag *set* is committed; the mapping is not.
- **Supply counters** (`minted`, `created_atoms`, `spent_atoms`, `burned_atoms`, treasury). These are covered by the conservation identity a node checks on itself, not by a header commitment.

Reward notes get a height-scoped identity: `coinbase_output_id = SHA256(note_frame || b"coinbase" || u64le(height))`. Without the height, two blocks paying the same miner the same amount would encode identically and the second reward would overwrite the first — paying once for two blocks.

## Proof of work and the target

$$
\text{meets\_power} \iff \mathrm{int}(\text{block\_hash}[0{:}8],\ \text{big-endian}) < \text{target}.
$$

The comparison uses the first 8 bytes as a 64-bit integer; since `MAX_TARGET` $= 2^{64}-1$, every reachable target fits exactly. A smaller target is harder. Expected hashes:
$$
\mathbb{E}[\text{hashes}] = \frac{2^{64}}{\text{target}}.
$$
At `GENESIS_TARGET` $= 2^{50}$ that is $2^{14} = 16{,}384$ hashes — trivial, which is why genesis is a bootstrap value, not a security parameter. At `MIN_TARGET` $= 2^{32}$ it is $2^{32} \approx 4.29\times 10^{9}$ hashes per block.

Fork choice is cumulative work, not height:
$$
\text{work}(t) = \left\lfloor \frac{2^{256}}{t} \right\rfloor, \qquad \text{cumulative work} = \sum_{\text{blocks}} \text{work}(\text{target}).
$$
A node adopts a peer chain with strictly more work; on a tie, the lower tip hash wins (deterministic). Work is recomputed from delivered blocks — an advertised figure is only a hint. **Security intuition:** work makes rewriting history cost hashes, and summing work lets a short expensive branch beat a long cheap one. But this chain's hash rate is unknown and small, so the honest statement is that at launch size there is "no security"; the launch gate (Lesson 33) is where that becomes a commitment rather than a slogan.

## Genesis

Block 0 is built from constants: `version 3`, `height 0`, 32 zero bytes as `previous`, an anchor that is a SHA-256 digest over the sorted allocation, empty transactions, `nonce 0`, `timestamp 1,700,000,000`, `target 2^50`, empty coinbase and empty state root.

The allocation is **burned**: one note of `GENESIS_VALUE × GENESIS_NOTES` $= 1{,}000 \times 4 = 4{,}000$ atoms paid to a key derived by hash-to-key,
$$
\text{key}(i) = \mathrm{SHAKE256}(\texttt{"radix/genesis/key/"} \| \texttt{"v1"} \| \texttt{0x00} \| \text{seed} \| \mathrm{u32le}(i)),
$$
reduced coefficient-wise mod $q$. No secret exists, so nobody — operator included — can sign a spend from it. The derivation is public and deterministic (fixing block zero for every node); the burn makes the premine unmovable rather than merely promised. A launch may set a secret seed, which changes the allocation and therefore block zero: a new genesis, never an edit. The published testnet hash is
`1101e0d5fe6b6e825d1b0982a049bbfec94acbd6ebedaaffb49d5771fbaefa98`.
Genesis is exempt from the protocol-version check (or a node could not start), and `emission(0)` is 2,000 although **genesis mints nothing** — no coinbase recipient, no reward.

## Difficulty: LWMA-90 with the D13 guards

Let $n = \min(90, \text{len(blocks)} - 1)$; walk the last $n+1$ timestamps oldest-first. The rule, in normative order:

1. **Monotone sanitisation.** `sanitised_i = max(ts_i, sanitised_{i−1} + 1)`.
2. **Per-solve clamp.** `solve_i = sanitised_i − sanitised_{i−1}`, clamped to $[1, 6 \times 120] = [1, 720]$ seconds.
3. `weighted = Σ i·solve_i`, `weights = Σ i`.
4. `scaled = base × weighted // (weights × 120)`, integer-exact, where `base` is the **tip's target**.
5. `clamped = max(base//2, min(base×2, scaled))`; then bound to `[MIN_TARGET, MAX_TARGET]`.
6. Bootstrap ceiling while `height < 4000`: `schedule = max(MIN_TARGET, GENESIS_TARGET >> (height // 100))`, then `result = min(result, schedule)`.

**Why sanitise?** Timestamps may be forward-dated by up to `FUTURE_DRIFT` = 7,200 s, and a block may legally be stamped below its parent (the only timestamp rules are the median rule and the future bound). Before D13 the rule read *raw* adjacent differences and floored negatives at 1 s, so alternating a legal `+7,200` jump with `median+1` charged a fresh multi-hour solve every time: a measured attack drove the target from genesis to `MAX_TARGET` in **14 blocks**. Sanitisation charges one borrowed future once.

**Why clamp?** Sanitisation alone still permits one ~7,200 s jump, and the newest solve carries weight 90, so one jump could move the target by more than 2× on every block until it left the window. `SOLVE_CLAMP = 6` bounds one lie to 1.11×. Neither guard alone survives the attack family (`docs/LWMA-REVIEW.md`); both are normative, and D13 shipped as a hard fork (protocol version 1 → 2; the current version is 3 after the later value-binding fork, and versions 1 and 2 are both retired by name).

**Why a bootstrap?** A fresh chain cannot use a measured interval: with almost no hash rate, a too-hard target stalls and a too-soft one is instamined. For the first 4,000 blocks the schedule is a ceiling on *easiness* — the target may be harder than the schedule, never easier — halving every 100 blocks from $2^{50}$ to the $2^{32}$ floor (reached around block 1,800). It is independent of measured time, so arriving first buys nothing.

## Timestamps, maturity, reorgs

**Median-time-past.** A block's timestamp must be greater than the median of up to the last 11 blocks' timestamps (sorted, element at index `len//2`), and at most `now + 7,200`. Without the median rule a miner could stamp blocks far in the past and drag every time-based decision backwards; without the future bound, far ahead. The median is robust to one liar in eleven. There is deliberately **no** `timestamp > parent.timestamp` rule — D13 fixed the difficulty *input* rather than rejecting blocks the timestamp rules allow.

**Coinbase maturity.** A reward's key may not appear in a ring until the reward is `COINBASE_MATURITY = 100` blocks old. Maturity is a property of the **key**, not the note, because a ring hides which member is real: an output's age cannot be checked, so every key with an immature reward is removed from the ring pool until all rewards to it mature. Intuition: a reward spendable immediately could be spent before the chain agrees it exists; a two-block reorg could erase the reward while the spend remains. One hundred blocks is about 3.3 hours, the same depth the node treats as final.

**Reorgs and finality-as-policy.** A node adopts a competing chain only on strictly more total work, rebuilding the ledger from genesis (or a verified checkpoint) and re-validating every transaction — there is no undo journal. A non-successor block is refused, not applied: forks are resolved by syncing. Proof of work has no finality of its own (a 6,000-block branch from genesis beats an honest 300-block chain), so the node applies a policy:
$$
\text{finalized\_height} = \max(0,\ \text{height} - 100).
$$
A peer chain differing at or below that height is refused with an explicit error. This is **weak subjectivity**, not PoW finality: it binds a node to history it has already seen. A node offline longer than 100 blocks that syncs from an untrusted peer inherits that peer's history. The claim is modest by design: a deep reorg becomes visible and refusable, not impossible.

## Emission, supply and the treasury burn

Emission is a linear decay with a hard end:

$$
\text{emission}(h) =
\begin{cases}
0, & h \ge 1{,}000{,}104\\
60, & h \ge 525{,}600\\
2{,}000 - \left\lfloor \dfrac{1{,}940\,h}{525{,}600} \right\rfloor, & \text{otherwise}
\end{cases}
$$

The numbers are atoms (100 atoms = 1 unit): the reward starts at 20 units, decays to 0.6 units over two years of blocks, holds 0.6 until block 1,000,104, then stops. The schedule sums to exactly `SUPPLY_CAP_ATOMS = 570,100,000` atoms, a hard cap: the balance argument (Lesson 24) is a congruence mod $q$ that yields integer balance only below $q/2$, so supply must stay bounded. Ending the tail at the cap makes supply bounded and the chain immortal; afterwards miners are paid fees only.

Each block's emission splits:

```
treasury = emission(h) × 1000 // 10_000      # 10%
miner    = emission(h) − treasury + fees
```

The treasury is booked as an entry keyed by height. **No rule can spend it, no key holds it, it is not a note.** It is 10% of every unit ever emitted, permanently out of circulation, present in `supply.minted` and the conservation identity only to be watchable. Fees go entirely to the miner; a block with transactions and no coinbase destroys its fees and counts them in `burned_atoms`. The per-block check is

$$
\text{created\_atoms} + \text{treasury} + \text{burned\_atoms} - \text{spent\_atoms} = \text{genesis\_total} + \text{minted}.
$$

This is **accounting, not soundness**: a spend that lied about its input value would keep it green, because the same lie is on both sides. What stops that spend is value binding — a distinction Lesson 24 made and this lesson keeps.

## Worked example

**(a) Emission and split.**

| Height | Emission | Treasury (10%) | Miner |
|---:|---:|---:|---:|
| 0 | 2,000 | 200 | 1,800 |
| 100,000 | $2{,}000 - 369 = 1{,}631$ | 163 | 1,468 |
| 262,800 | $2{,}000 - 970 = 1{,}030$ | 103 | 927 |
| 525,599 | $2{,}000 - 1{,}939 = 61$ | 6 | 55 |
| 525,600 | 60 | 6 | 54 |
| 1,000,104 | 0 | 0 | 0 (+ fees) |

**(b) Work.** At $t = 2^{50}$: expected hashes $2^{14} = 16{,}384$, work $2^{206}$. At $t = 2^{32}$: expected hashes $2^{32}$, work $2^{224}$. So a dozen hardest-target blocks outweigh a thousand genesis-difficulty ones: fork choice counts work, not blocks.

**(c) One sanitised LWMA step.** Window timestamps $[0, 100, 50]$, `base = 1,200,000`. Sanitised: $[0, 100, 101]$; solve times $100$ and $1$; weighted $1\times100 + 2\times1 = 102$; weights 3; scaled $= 1{,}200{,}000 \times 102 // 360 = 340{,}000$; per-block bound gives $600{,}000$. The target cannot fall by more than half in one block.

**(d) State-root payload sizes.** A note leaf is $5 + 32 + 8 + 2{,}048 = 2{,}093$ bytes before hashing; a tag leaf is $4 + 512 = 516$ bytes. Real roots mix both kinds, sorted by their SHA3 leaf hashes.

## Exercises

1. Write the header fields in order with widths, and compute the length of a mined header that pays a reward.
2. A block's target is $2^{40}$. How many hashes does a miner expect to try, and what is its work value?
3. Compute emission, treasury and miner reward at height 400,000.
4. Explain why the state root does not commit to the ring pool, and what would break if it did.
5. A chain has 12 blocks at target $2^{40}$; another has 20 at $2^{41}$. Which has more cumulative work?
6. Run `python experiments/consensus_vectors.py --check` and `python -m pytest -q -o addopts="" tests/test_consensus_vectors.py` from `C:\Radix`. Report the result and name one vector section that pins a rule in this lesson.

## Answers

1. $2+8+32+32+8+8+8+2{,}048+32+32 = 2{,}210$ bytes (without a coinbase, 162 bytes).
2. $2^{64}/2^{40} = 2^{24} = 16{,}777{,}216$ expected hashes; work $= 2^{256}/2^{40} = 2^{216}$.
3. $1{,}940 \times 400{,}000/525{,}600 = 1{,}476.4\ldots$, floor 1,476, so emission $= 524$; treasury 52; miner 472 plus fees.
4. The pool is derived by appending keys, and two nodes may hold the same key set in different orders. A root over pool entries would make insertion order consensus and reject valid blocks from nodes that built the same pool differently.
5. First: $12 \times 2^{216}$. Second: $20 \times 2^{215} = 10 \times 2^{216}$. The first has more work despite fewer blocks.
6. The check should be current and the tests should pass. One relevant section is `difficulty_guards` (sanitisation, clamp, the time-warp sequence), or `genesis`/`header` (hash layout), or `state_root` (reward-scoped id and root construction).

## Where this lives in the code

- `radix_testnet/chain.py` — `Block.header`, `block_hash`, `meets_power`, `block_work`, `Chain.next_target`, `median_time_past`, `state_root`, `coinbase_output_id`, `emission`, `split_reward`, `block_reward`, `check_supply`, `assert_conservation`, `FINALITY_DEPTH`, `finalized_height`, `append`.
- Constants in `radix_testnet/chain.py`: `GENESIS_TARGET`, `MIN_TARGET`, `MAX_TARGET`, `TARGET_INTERVAL`, `LWMA_WINDOW`, `SOLVE_CLAMP`, `MEDIAN_WINDOW`, `FUTURE_DRIFT`, `BOOTSTRAP_BLOCKS`, `BOOTSTRAP_STEP`, `COINBASE_MATURITY`, `INITIAL_REWARD_ATOMS`, `TAIL_REWARD_ATOMS`, `DECAY_BLOCKS`, `TAIL_END_BLOCKS`, `TREASURY_BPS`.
- `radix_testnet/merkle.py` (SHA3 tree); `radix_testnet/params.py` (genesis).
- Docs: `docs/CONSENSUS-SPEC.md` §§4–14; `docs/LWMA-REVIEW.md` §4.5; `docs/DECISIONS.md` D13.
- Tests: `tests/test_testnet_difficulty.py`, `tests/test_testnet_difficulty_review.py`, `tests/test_testnet_state_root.py`, `tests/test_testnet_rewards.py`, `tests/test_testnet_genesis_burn.py`, `tests/test_testnet_supply_cap.py`, `tests/test_testnet_finality.py`, `tests/test_consensus_vectors.py`.

## Checkpoint

1. Which hash is used for the block hash, which for the Merkle roots, and why does the difference matter?
2. What does the state root commit to, and what does it deliberately leave out?
3. State the two D13 guards and the attack each blocks. Why are both required?
4. Why is maturity a property of the key rather than the reward note?
5. What exactly does "finality" mean here, and what does it not mean?
