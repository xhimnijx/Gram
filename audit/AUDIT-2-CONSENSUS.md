# AUDIT-2 — Consensus: blocks, rewards, state root, difficulty, fork choice

Independent consensus audit of `radix_testnet/` in the post-quantum private-payment prototype at
`C:\Radix`. I did not write this code and I have not assumed it works: every finding below is
either reproduced by running the code against the tree, or labelled UNVERIFIED. The only file this
audit wrote is this report; no source file was modified and `git` was not used.

**The blunt question.** Can this chain create a coin nobody paid for, or make two honest nodes
disagree about the same block?

- Coins nobody paid for: **yes** — C-3 (fabricated input values, known as P0-1, real proof,
  ledger shown). Also, as a *latent* path: H-2 (checkpoint replay mints rewards for blocks that
  never passed proof of work).
- Two honest nodes disagreeing about the same block: **yes** — C-1 (a node rejects a peer's block
  because the transaction is in its *own mempool*) and C-2 (a node mines a block whose transactions
  are anchored to an old tip, which every peer and every replay refuses). Both are reachable in the
  shipped relay/mine flow.

## Audited revision and method

The repository was being edited by other agents while this audit ran. `git` was forbidden, so the
tree is pinned by SHA-256. **Every reproduction in this report was re-run against these exact
contents** (final re-run at the revision below; `chain.py` changed twice during the audit — a
`coinbase_output_id` addition at 22:06 and a `ring_for` shuffle at 22:33 — and both earlier
revisions were re-checked where they differed):

| file | bytes | sha256 (first 16) | last write (local) |
|---|---:|---|---|
| `radix_testnet/chain.py` | 54238 | `3b20aea12c18046b` | 2026-12-01 22:33:05 |
| `radix_testnet/node.py` | 37520 | `c367402876f55b8e` | 2026-12-01 16:14:14 |
| `radix_testnet/checkpoint.py` | 5971 | `016b22cbbdf8defb` | 2026-11-09 22:52:26 |
| `radix_testnet/merkle.py` | 4287 | `47c93bf5a2fb2428` | 2026-11-10 16:35:50 |
| `radix_testnet/units.py` | 1995 | `04b3155f60dabc9e` | 2026-11-10 16:30:16 |
| `radix_testnet/params.py` | 10305 | `75a9ddb6deb20b93` | 2026-12-01 20:21:29 |
| `radix_testnet/store.py` | 16405 | `f35f99b72e322807` | 2026-12-01 22:25:29 |
| `docs/CONSENSUS-SPEC.md` | 23741 | `0cf19efb43a88498` | 2026-12-01 17:48:58 |
| `docs/vectors/consensus-v1.json` | 75329 | `0272b0c907c3e1c9` | 2026-12-01 21:05:48 |

Method: read `chain.py`, `node.py`, `checkpoint.py`, `params.py`, `units.py`, `merkle.py`,
`store.py`, `docs/CONSENSUS-SPEC.md` top to bottom; compare the spec against the code and the code
against the spec; then attack. Reproductions were run as inline `python -` programs (no scratch
files were written into the repository). Where a proof would cost 40–90 s with the Python backend
(or the Rust tagged seam is currently broken — see AUDIT-3 M-3), the proof **verifier is stubbed**
and the report says so; the rules under test in those findings (tag bookkeeping, anchor freshness,
header parsing, ring-pool arithmetic) run **before** the signature check and are independent of it.
C-3 was reproduced end-to-end with a **real** tagged proof.

Test-suite state at the audited revision: `python -m pytest -q tests/test_testnet_rewards.py` →
**13 passed** (18.8 s); a consensus-focused subset (`state_root`, `conservation`, `mempool`,
`limits`, `validation`, `coinbase_identity`, `checkpoint_sync`, `txid`, `merkle`) → **68 passed**
(194.8 s). The full fast suite was green earlier in the audit (`938 passed, 1 xfailed`); it was
**red in the middle of the audit** because the in-flight `coinbase_output_id` change had not yet
propagated to four reward tests — that is a moving-target artefact of concurrent integration, not a
finding; those four tests pass again at the audited revision (13 passed in
`tests/test_testnet_rewards.py`).

## Summary of findings

| # | Severity | Finding | Status |
|---|---|---|---|
| C-1 | **CRITICAL** | `pending_tags` (local mempool state) is consulted when validating a *foreign block*, so a node refuses a peer's block that confirms a transaction in its own mempool; evicted transactions poison the set permanently. Honest nodes diverge on the same block. | Verified |
| C-2 | **CRITICAL** | Locally mined blocks are never anchor-checked: a transaction in the mempool that is stale (anchored to an older tip) is mined by `Chain.mine`, locally accepted, and refused by `Chain.rebuild` / every peer. The node's own chain becomes unverifiable; permanent split. | Verified |
| C-3 | **CRITICAL** (known P0-1) | Input values are not bound to notes. A real tagged proof declaring a 1,000,000,000-atom input against a 4,000-atom note is accepted and mined; the recipient holds 999,999,990 atoms while the chain has minted 2,000. The conservation identity is satisfied because both sides move by the same lie. | Verified, real proof; already tracked as P0-1/S-01 |
| H-1 | HIGH (latent) | `Node.sync_from` decides with the peer's *advertised* `work` from `hello`; the delivered chain's work is never recomputed or compared. A peer claiming 10^100 work caused a node with 213.1-bit work at height 120 to adopt a 2-block chain with 207.6-bit work, rewriting "finalized" history. | Verified |
| H-2 | HIGH (latent) | The checkpoint replay path calls `Chain._apply` directly, bypassing version, size, height-link, target, proof-of-work, timestamp and state-root checks; a node with a checkpoint adopted 3 fabricated blocks (wrong parents, wrong targets, empty state roots) that paid the attacker 3 × 1800 atoms. `restore()` also omits `minted/spent/created/burned`, so the same path is broken for any reward-paying chain. | Verified (reachability: no production caller, see L-2) |
| M-1 | MEDIUM | `check_finality` returns without any comparison when the peer's chain is shorter than the finalized height, so a short conflicting chain below finality is not refused. | Verified |
| M-2 | MEDIUM | `check_limits` accepts any coinbase length divisible by 512; the exact-length check happens in `_decode_key` **after** every transaction proof has been verified (validation-order defect / DoS surface). | Verified |
| M-3 | MEDIUM | Coinbase maturity is enforced by *key* membership in the ring pool, but any ordinary output paying that key inserts it immediately. The 100-block maturity rule can be bypassed: an immature reward key was ringed and its spend admitted. | Verified |
| M-4 | MEDIUM | Ring indices are outside the signed message and the "1024 distinct keys" guard counts integers, not keys; negative indices alias pool positions. A 1024-entry ring resolving to 512 distinct keys is accepted, and all-negative re-indexing changes the transaction id while keeping the signature valid (malleability). | Verified (consensus guard); duplicate-member proof acceptance UNVERIFIED |
| M-5 | MEDIUM | Difficulty: the code computes `int(base * (average / 120))`, the normative spec says `int(base * average / 120)`. The two differ by one target atom on ~35 % of realistic inputs; a chain with code target `353687807191806` has spec target `353687807191807`. Target equality is consensus, so a spec-literal implementation splits. | Verified |
| M-6 | MEDIUM | The normative spec is stale/self-contradictory in several places a reimplementation must follow: genesis (§4 still the BIP-39 phrase; the code burns hash-to-key), `output_id` (§9 omits the new coinbase height scoping), §14 notes B/F/H describe code that no longer exists, §5 vs §12.1 disagree on coinbase lengths, and §12's order omits `check_version`. The vectors cover only the genesis state root, so none of this is caught. | Verified |
| L-1 | LOW | The block header's `anchor` field is never validated; a block whose header anchor is `0xff…ff` is accepted. | Verified |
| L-2 | LOW | Fork choice is dead code in the shipped product: `sync_from` has no caller (no route, no loop, no `--peer` handling) although the CLI help says the peer is used "to sync from". A node that falls behind can never catch up; H-1/H-2 are latent because of this. | Verified (grep) |
| L-3 | LOW | `_with_prospective_state_root` snapshots everything except `pending_tags`, then runs `_apply` (which discards pending tags). A failed/aborted mining path silently loses mempool double-spend bookkeeping. | Verified (code) |
| L-4 | LOW | The documented emission total is stale: `units.py` and the supply-cap test docstring say the schedule totals 570,093,820 atoms and the cap "rounds up"; the schedule actually totals exactly 570,100,000 = `SUPPLY_CAP_ATOMS`. | Verified (computation) |
| I-1 | INFO | The state root commits to outputs and spent tags but not to `treasury`, `minted`, `immature` or the ring pool; a divergence in those is caught only by the accounting identity. | Observation |

Counts: **3 CRITICAL, 2 HIGH, 6 MEDIUM, 4 LOW, 1 INFO (16 findings)**.

---

# Findings

## C-1. A node rejects a peer's block because the transaction is in its own mempool (CRITICAL)

**Severity: CRITICAL — honest-node chain split, reachable in the default relay/mine flow. Verified.**

**Where:** `radix_testnet/chain.py:614` (`submit` adds the transaction's tags to `pending_tags`),
`radix_testnet/chain.py:617-622` (`_check_spend` refuses a tag that is in `spent_tags` **or
`pending_tags`**), `radix_testnet/node.py:233` (peer block path calls
`append(..., verify_transactions=True)`), `radix_testnet/chain.py:401-427` (`admit` evicts from the
mempool without removing the evicted transaction's tags), `radix_testnet/chain.py:894-965`
(`append` never reconciles the mempool).

**What is wrong.** `_check_spend` is used for two different questions and conflates two different
sets of state:

1. *Mempool admission* ("is this new spend a double spend of something local?") legitimately needs
   `pending_tags`.
2. *Foreign-block validation* ("does this block apply to the chain?") must not depend on this
   node's **local** mempool. `_apply(verify_transactions=True)` calls `_check_spend` for every
   transaction in a peer block, so a block is rejected with
   `double spend: this tag has already been used` whenever the validating node happens to hold the
   same transaction as *pending*. Pending is exactly the state a relayed transaction is in.

The same conflation makes evictions permanent: `admit` can evict a payload from `mempool`, but
`submit` has already put its tags in `pending_tags`, and the only code that ever removes a pending
tag is `_apply` when the transaction is applied in a block (`chain.py:1057`) or `mine` clearing the
whole mempool. After **one** eviction the evicted transaction's tag stays in `pending_tags` for the
life of the process: the node refuses a perfectly good block containing that transaction and
refuses to re-admit it.

**Why it matters.** This is the normal two-node flow: the sender submits a transaction (`submit`
accepts it and sets `pending_tags`), relays it to a miner, the miner mines it and broadcasts the
block back — and the **sender rejects the block that confirms its own transaction**. The sender's
chain stays one block behind; it can then mine the same transaction into its own competing block at
the same height, giving two honest nodes different tips with equal work and no shipped code path to
converge (L-2). It also means any node that relays transactions is prone to refusing the block that
includes them, and a 64-entry mempool eviction permanently turns one node into a censor of that
transaction.

**Reproduction** (stubbed verifier; the tag rule fires before the verifier, so the proof is
irrelevant to this defect — the repo's own fast tests use the same technique):

```python
import random
from radix_testnet import chain as C, params as P
from radix_testnet.chain import Chain, GENESIS_TIME, TARGET_INTERVAL, ChainError
from radix_testnet.tagged import TaggedSpend
from radix_core.candidate_b.lattice.spend import Output

C.SIGNATURE_ENCODER = lambda sig: b"\x01\x02"      # avoid a 40-90 s proof; not part of the rule
C.SIGNATURE_DECODER = lambda blob, depth, rows: "SIG"
p = P.parameters()
def keyof(f): return tuple(tuple([f] * 128) for _ in range(4))
source, miner, dest = keyof(7), keyof(9), keyof(11)
def funded():
    ch = Chain(parameters=p, depth=2, verify=lambda *a, **k: True)
    ch.genesis([(source, 4000)]); return ch
def tagged(ch, salt=3, fee=10):
    idx = (tuple(ch.ring_for(source, random.Random(5))),)
    sp = TaggedSpend(anchor=ch.anchor, input_values=(1000,),
        rings=tuple(tuple(ch.pool[i] for i in ring_) for ring_ in idx),
        outputs=(Output(key=dest, value=1000 - fee),), fee=fee,
        signatures=("SIG",), tags=((tuple([salt] * 128),),))
    return sp, idx

a = funded(); spend, idx = tagged(a)
a.submit(spend, idx)                       # A: transaction in mempool, tag in pending_tags
b = funded(); b.miner_key = miner           # B: peer with the same genesis
b.submit(spend, idx); blk = b.mine(timestamp=GENESIS_TIME + TARGET_INTERVAL)
ctrl = funded(); ctrl.append(blk, verify_transactions=True)   # control: no pending tx
try:
    a.append(blk, verify_transactions=True); print("A accepted (BAD)")
except ChainError as e:
    print("A rejects the peer block:", e)
```

Observed:

```
A rejects the peer block: double spend: this tag has already been used
control chain accepted the same block (height 1)
```

Eviction poisoning, same session:

```python
ch = funded(); first, fidx = tagged(ch, salt=1, fee=1); ch.submit(first, fidx)  # cheap: will be evicted
for k in range(C.MEMPOOL_MAX):                                                   # push it out
    sp, i2 = tagged(ch, salt=10 + k, fee=10 + k); ch.submit(sp, i2)
print(len(ch.mempool), len(ch.pending_tags))     # 64 65  <- one leaked tag
peer = funded(); peer.miner_key = miner; peer.submit(first, fidx)
blk = peer.mine(timestamp=GENESIS_TIME + TARGET_INTERVAL)
ch.append(blk, verify_transactions=True)         # -> ChainError: double spend ...
```

Observed: `mempool 64 pending_tags 65`; the evicting chain refuses a block containing the evicted
transaction (`double spend: this tag has already been used`) and refuses to re-admit it.

A real 40–90 s proof was not needed for either half: both failures are raised by the tag test at
`chain.py:621` before `self.verify(...)` on line 630.

**Suggested fix.** Split the two questions. Block validation (`_apply`) must consult only
`spent_tags`; mempool admission (`submit`) may additionally consult `pending_tags`. Then reconcile
the mempool whenever a block is applied: drop mempool entries whose tags are now spent and remove
their tags from `pending_tags` (and do the same for `admit`'s evicted entry, or derive
`pending_tags` from the mempool instead of keeping a second set). Regression tests: (1) relay a
transaction, let a peer mine it, and require the sender to accept the block; (2) evict a
transaction, let a peer mine it, and require acceptance.

---

## C-2. Locally mined blocks can contain stale-anchor transactions that every peer refuses (CRITICAL)

**Severity: CRITICAL — the node's own chain becomes unverifiable; permanent split. Verified.**

**Where:** `radix_testnet/chain.py:623` (`_check_spend` requires the spend's anchor to equal the
**current** tip, and is only called when `verify_transactions=True`), `radix_testnet/chain.py:809`
(`mine` applies with `verify_transactions=False`), `radix_testnet/chain.py:698-739`
(`_with_prospective_state_root` also applies with `verify_transactions=False`),
`radix_testnet/chain.py:894-965` (`append` never revalidates/prunes the mempool when the tip
advances), `radix_testnet/node.py:619-641` (`Node.mine`).

**What is wrong.** A transaction is anchor-checked exactly once, at `submit`, against the tip at
submission time. If the tip then advances (a peer block arrives) before the node mines, the mempool
entry's anchor is stale. `Chain.mine` does not check it (it applies its own block with the verifier
off), so the node produces and accepts a block whose transaction is anchored to an **older** block.
Every other validator — `Chain.rebuild` from genesis, and `Node.handle_p2p`'s
`append(verify_transactions=True)` — applies the same transaction at height `parent+1` and compares
its anchor with the parent hash: `the spend is anchored to a different block`. The freshly built
chain is therefore **not reproducible by its own validator**, and peers refuse it.

**Why it matters.** Two honest nodes disagree about the same block and about which chain is valid.
The mining node cannot recover by syncing: its chain has one more block (more cumulative work), so
it refuses the peers' shorter chain; the peers cannot adopt its chain because replay raises. This
is a permanent split requiring operator intervention, and it can be triggered by ordinary timing
(a peer's block lands while the local mempool is non-empty and relaying failed or raced).

**Reproduction** (stubbed verifier; the anchor rule runs before the verifier):

```python
d = funded(); spend2, idx2 = tagged(d, salt=4); d.submit(spend2, idx2)  # anchor = genesis
e = funded(); e.miner_key = miner
blk1 = e.mine(timestamp=GENESIS_TIME + TARGET_INTERVAL, allow_empty=True)  # peer block, no tx
d.append(blk1, verify_transactions=True)                                  # D follows; mempool NOT pruned
blk2 = d.mine(timestamp=GENESIS_TIME + 2 * TARGET_INTERVAL)               # includes stale-anchor tx
print("D height:", d.height)                     # 2  -> locally accepted
C.Chain.rebuild(p, 2, [(source, 4000)], d.blocks,
                verify=lambda *a, **k: True, verify_transactions=True)    # what a peer does
```

Observed:

```
D locally mined stale-anchor block: height 2
rebuild/peer replay refuses D's own chain: the spend is anchored to a different block
```

**Suggested fix.** Make `mine` produce blocks that `append` would accept. The cheapest sound fix is
to revalidate the mempool against the new tip in `append` (drop transactions whose anchor is not
the new tip) and to have `mine`/`pending_transactions` filter (or refuse) entries whose anchor is
not `self.anchor`; the belt-and-braces version is to validate the block through the same
`_check_spend` path before applying it. Add a regression test that mines immediately after following
a peer block and then rebuilds the chain from genesis.

---

## C-3. Input value is not bound to notes — a valid proof mints arbitrary value (CRITICAL, known P0-1)

**Severity: CRITICAL (inflation). Known and documented as P0-1 / S-01; confirmed here end-to-end with
a real proof and a ledger.** The audit brief explicitly asks whether the supply identity can be
satisfied by an inflated chain; the answer is yes.

**Where:** `radix_testnet/chain.py:625-631` (`_check_spend` checks only declared balance and the
proof), `radix_testnet/tagged.py:61-71` (`balanced` is `sum(input_values) == sum(outputs) + fee`),
`radix_testnet/chain.py:1059` (`_apply` adds declared `input_values` to `spent_atoms`),
`radix_testnet/chain.py:813-841` (`total_supply`/`assert_conservation`), and the signing message
`radix_core/candidate_b/lattice/spend.py:142-153` (input values are signed data, not a statement
about a note).

**What is wrong.** A ring signature proves "I know a secret opening one ring member" and the
balance argument is a congruence over the *declared* values. Nothing checks that
`input_values[i]` is the value of the note the signer controls. A spender with any spendable note
of value 4,000 can therefore sign (with the real prover) a message declaring one billion atoms in,
one billion minus fee out, and the verifier accepts: the proof is valid *for that lie*. The
conservation identity then reads `notes_ever + treasury + burned − spent == genesis + minted` and
is **satisfied**, because the fabricated value moves `notes_ever` and `spent` by the same amount.

**Why it matters.** The currency mints without limit. This is not a coding slip to be patched in a
validator branch; it needs value binding (commitments + range proof) so the input values are
proven against real notes. It is already tracked as P0-1 and the repo has a test that asserts the
forgery is accepted (`tests/test_testnet_inflation_regression.py`, marked slow), which I ran: both
tests pass.

**Reproduction** (real tagged proof, Python backend; ~85 s):

```python
import random
from radix_testnet import chain as C, params as P, tagged as T
from radix_testnet.chain import Chain
from radix_testnet.wallet import Wallet, address_of, parse_address
from radix_core.candidate_b.lattice.spend import Output

p = P.parameters()
faucet = Wallet(seed=P.faucet_seed(), parameters=p)
recipient = Wallet(seed=b"audit2-inflation-recipient2", parameters=p)
chain = Chain(parameters=p, depth=P.DEPTH)
chain.genesis([(faucet.accounts[0].public, 4000)])      # the honest holding is 4,000 atoms
faucet.scan(chain)
source = faucet.accounts[0]
idx = (tuple(chain.ring_for(source.public, random.Random(2026))),)
spend = T.build_tagged_spend(p, secrets=(source.secret,), publics=(source.public,),
    rings=(tuple(chain.pool[i] for i in idx[0]),),
    input_values=(1_000_000_000,),                       # <-- fabricated: real note is 4,000
    outputs=(Output(key=parse_address(address_of(recipient.accounts[0].public)), value=999_999_990),),
    fee=10, anchor=chain.anchor, rng=random.Random(7))
chain.submit(spend, idx)
chain.miner_key = tuple(tuple([9] * 128) for _ in range(4))
chain.mine(timestamp=1_800_000_000, allow_empty=False)
recipient.scan(chain)
print(chain.total_supply())
print("recipient balance:", recipient.balance)
```

Observed (final re-run at `chain.py` sha `3b20aea1…`):

```
REV-CHECK P0-1: recipient holds 999999990 | genesis+minted = 6000 | accounting consistent = True
supply report = {'notes_ever': 1000005800, 'treasury': 200, 'spent': 1000000000, 'burned': 0,
                 'minted': 2000, 'genesis': 4000, 'circulating': 6000, 'consistent': True}
```

The recipient holds **999,999,990 atoms** while the chain has ever created/minted only **6,000**. The
`/api/status` supply report says `consistent: True` and `circulating: 6000`. This is exactly the
"supply invariant satisfied by an inflated chain" case.

**Suggested fix.** P0-1: value commitments per output, a range proof, and a spend relation proving
the inputs open real notes and balance holds as a proven relation. Until then no testnet claim about
bounded supply is meaningful; the existing regression test should be inverted with the fix.

---

## H-1. `sync_from` trusts the peer's advertised work instead of the chain it delivers (HIGH, latent)

**Severity: HIGH (fork-choice soundness). Latent: `Node.sync_from` is not called by any shipped
path (L-2). Verified over a real socket.**

**Where:** `radix_testnet/node.py:332-335` (`remote_work = int(hello.get("work", 0))` decides
adoption), `:336-348` (equal-work tie-break uses `hello`'s `tip` string), `:350-383` (fetch,
validate, adopt): the delivered blocks' own work is never computed and compared with `local_work`,
and the delivered tip is never compared with the advertised tip.

**What is wrong.** `hello` is unaudited peer input. The fork-choice rule in the spec
(`docs/CONSENSUS-SPEC.md` §14) is "adopt the peer's chain when the peer's **cumulative work** is
strictly greater". The code adopts when the peer **claims** greater work; the chain that arrives is
validated block-by-block but its total work is never checked against either the claim or the local
chain. A peer can therefore force adoption of a lighter (and conflicting) branch.

**Why it matters.** Fork choice stops being most-work: a peer can drag a node onto a shorter branch
and, combined with M-1, rewrite history the node had already treated as finalised. Two honest nodes
never lie, so honest-vs-honest convergence is not affected; the attack is an untrusted peer
(or a compromised relaying node) against a syncing node.

**Reproduction** (real sockets; honest node at height 120; attacker chain of height 2 on the same
genesis but conflicting at height 1; `hello` inflates `work`):

```python
class LyingNode(Node):
    def handle_p2p(self, message):
        reply = super().handle_p2p(message)
        if message.get("type") == "hello":
            reply["work"] = 10 ** 100          # never checked against the blocks it will send
        return reply
# honest chain: 120 empty blocks; attacker chain: 2 empty blocks, same genesis, fork at height 1
honest = Node(...); honest.chain = honest_chain
lying = LyingNode(...); lying.chain = attack_chain; srv = p2p.Server(lying, port=0); srv.start()
honest.sync_from(addr)
```

Observed:

```
honest log2 work: 213.1 | attack chain log2 work: 207.6
check_finality: no refusal (finalized height 20)
sync_from adopted: True | height 2 | work decreased: True | tip is attacker's: True
```

The honest node abandoned a 213.1-bit chain for a 207.6-bit one and now sits on a fork that
conflicts with its own history at height 1.

**Suggested fix.** Use `hello` only as a hint. After fetching, compute
`cumulative_work` from the delivered blocks and require it to be strictly greater than local (and,
for the tie case, compare the delivered tip, not the advertised one) before adopting. Add a test
with a lying `hello` and an honest `getchain`.

---

## H-2. Checkpoint replay bypasses all block validation and mints rewards for fabricated blocks (HIGH, latent)

**Severity: HIGH (chain forgery / unearned emission). Latent: `refresh_checkpoint()` has no
production caller (L-2). AUDIT-3 independently reported the same bypass as M-4 from the ops angle;
this report adds the consensus/ledger consequences verified below.**

**Where:** `radix_testnet/checkpoint.py:124-138` (`replay_from` loops over blocks and calls
`chain._apply(block, ...)` directly — only heights are checked), `radix_testnet/checkpoint.py:93-121`
(`restore` rebuilds the chain from a snapshot and pads `blocks` with `None`), and
`radix_testnet/node.py:360-367` (`sync_from` uses the checkpoint path **before** `check_finality`),
`:385-405` (`_replay_from_checkpoint`).

**What is wrong.** `Chain.append` is the only place that enforces version, limits, height/previous
link, required target, `meets_power`, median-time-past, future drift and the state root. The
checkpoint replay never calls it. `_apply` checks only double-spend tags, coinbase decoding and the
conservation identity. So once `_checkpoint` is set and the peer's chain agrees with it at the
checkpoint block hash (which commits only to the prefix), **everything after the checkpoint is
accepted on the peer's word**: arbitrary parents, arbitrary targets (including `MAX_TARGET`), no
proof of work, arbitrary timestamps, empty state roots — and coinbases that pay the attacker the
schedule's emission. The checkpoint's "agreement check" does not commit to the suffix.

A second defect in the same path: `checkpoint.restore` restores `outputs`, `pool`, `spent_tags`,
`treasury` and `immature` but **not** `minted`, `spent_atoms`, `created_atoms` or `burned_atoms`.
Consequently `replay_from` raises `conservation violated` for any chain that ever paid a reward
(demonstrated below), i.e. checkpoint sync does not work for a normal chain; and if that assertion
were relaxed to "make checkpoints work", the supply cap and the accounting would **reset** at the
checkpoint. Both are consensus-relevant.

**Reproduction — (a) fabricated blocks adopted and paid.** A reward-free 110-block chain (no
coinbase) is used so that `restore`'s missing counters do not trip conservation; a real node is
given a checkpoint, and a lying peer supplies the honest prefix plus three fabricated successors:

```python
prefix = fresh()
for i in range(110):
    prefix.mine(timestamp=..., allow_empty=True)        # miner_key None -> no coinbase, treasury {}
node = Node(...); node.chain = prefix
node.refresh_checkpoint()                                # True at height 110
attacker = keyof(...)                                    # attacker's reward key
cb = b"".join(ring.encode(poly, SMILE) for poly in attacker)
fabricated = [Block(height=111+j, previous=b"\xaa"*32, anchor=b"\x00"*32, transactions=(),
                    nonce=0, timestamp=GENESIS_TIME + 10**6 + j,
                    target=C.MAX_TARGET, coinbase=cb, state_root=b"") for j in range(3)]
class Lying(...):  # hello: work=10**100; getchain: prefix.blocks + fabricated
node.sync_from(addr)
```

Observed:

```
refresh_checkpoint: True
sync_from: {'adopted': True, 'height': 113, 'from_checkpoint': True}
node height: 113 | adopted tip is fabricated: True
state roots of adopted blocks: [0, 0, 0] | parent links wrong: [True, True, True]
attacker rewards: [1800, 1800, 1800] | minted: 6000
chain afterwards is unusable: cumulative_work raises AttributeError: 'NoneType' object has no attribute 'target'
```

The node adopted three blocks with no proof of work, wrong parent links, an arbitrary target and no
state root, and paid the attacker 3 × 1800 atoms (plus 200 treasury per block, `minted` 6000). The
padded `None` blocks also make the adopted `Chain` unusable for `cumulative_work`, median-time-past
and `/api/status`.

**Reproduction — (b) broken for reward-paying chains.** A normal 3-block chain (`miner_key` set,
minted 6000, treasury 800) is snapshotted and one successor replayed:

```
replay_from raises: ChainError: conservation violated: notes_ever 5800 + treasury 800 - spent 0
                    != genesis 4000 + minted 2000
```

**Suggested fix.** Route checkpoint replay through `Chain.append` (or a shared `validate_block`
function) so every rule is enforced for the suffix; compare the delivered prefix to local history
at the finality depth before adopting; include `minted`, `spent_atoms`, `created_atoms` and
`burned_atoms` in the checkpoint snapshot/restore; do not pad `blocks` with `None` for anything that
needs history (or make history-dependent methods reject a pruned chain explicitly). Run
`check_finality` before the checkpoint path. Add a test that a fabricated suffix is refused.

---

## M-1. Finality check silently skips chains shorter than the finalized height (MEDIUM)

**Severity: MEDIUM (defence in depth; with H-1 it becomes a rewrite of finalized history).
Verified.**

**Where:** `radix_testnet/node.py:309-311`:

```python
settled = self.chain.finalized_height()
if not settled or len(blocks) <= settled:
    return
if blocks[settled].block_hash() != self.chain.blocks[settled].block_hash(): ...
```

**What is wrong.** The function compares exactly one height (`settled`). When the peer's chain is
shorter than `settled`, it returns without comparing anything at all — even though the chain
obviously conflicts somewhere below finality (it is not a prefix of ours). A two-block chain
therefore bypasses L-7 entirely against a 120-block node (finalized height 20).

**Why it matters.** The finality policy is the only defence most-work fork choice has against
long-range/rewrite attacks; it does not apply to short competing chains as written.

**Reproduction.** In the H-1 session: `honest.check_finality(list(attack_chain.blocks), p2p)`
returned without raising, with `honest.chain.finalized_height() == 20`, while
`attack_chain.blocks[1].block_hash() != honest_chain.blocks[1].block_hash()` (conflict at height 1,
below finality).

**Suggested fix.** Compare the common prefix: for `h` in `range(0, min(len(blocks), settled+1))`
require `blocks[h].block_hash() == self.chain.blocks[h].block_hash()` (genesis is already checked
via `hello`, but compare it anyway), and refuse immediately on a mismatch; a shorter chain that is
not a prefix of ours conflicts below finality by definition. Add a test with a short conflicting
chain.

---

## M-2. Coinbase length is only partially checked before expensive verification (MEDIUM)

**Severity: MEDIUM (validation order / DoS surface). Verified.**

**Where:** `radix_testnet/chain.py:364-367` (`check_limits` only checks
`len(coinbase) % (ring_degree*4)`), `radix_testnet/chain.py:1090-1097` (`_decode_key` requires
exactly `matrix_rows * ring_degree * 4 = 2048`), `radix_testnet/chain.py:894-965` (`append` order:
limits → height/link/target/PoW/timestamp → `_apply` = verify every transaction → coinbase decode).

**What is wrong.** A coinbase of length 512 (one polynomial) is a multiple of 512, so `check_limits`
accepts it. It can never be valid: `_decode_key` rejects anything that is not 2048 bytes, but that
test runs *after* `_apply` has decoded and verified every transaction in the block. The spec's §5 is
explicit that only an empty (genesis/no-recipient) or 2048-byte coinbase is well formed, and its
§12.1 puts coinbase bounds in the limits step. The repo's own test even asserts the partial
behaviour (`tests/test_testnet_validation.py::test_an_aligned_coinbase_key_is_accepted`).

**Why it matters.** It violates the stated rule that cheap refusals precede expensive ones (L-1):
a peer can make the node verify up to `MAX_TRANSACTIONS` real proofs inside a block whose header was
always malformed. Measured cost is ~105 ms per proof with the Rust verifier and 20–38 s per proof
with the Python verifier (`prover.py`), so this is a real (if modest) CPU amplification surface, and
it makes the refusal non-deterministic in cost.

**Reproduction** (stubbed verifier counting invocations):

```python
mal = Block(height=1, previous=blk.previous, anchor=blk.anchor, transactions=blk.transactions,
            nonce=0, timestamp=blk.timestamp, target=blk.target,
            coinbase=b"\x01"*512, state_root=blk.state_root)
mine the nonce; C.check_limits(mal)          # no error
calls = []; c2 = funded(); c2.verify = lambda *a, **k: (calls.append(1), True)[1]
c2.append(mal)
```

Observed:

```
check_limits accepted the 512-byte coinbase
refused: coinbase key has the wrong length | verifier calls before refusal: 1
```

**Suggested fix.** In `check_limits`, require `len(block.coinbase) in (0, SMILE.matrix_rows *
SMILE.ring_degree * 4)` before any transaction is looked at, and add a test that the verifier is not
invoked for a block with a mis-sized coinbase.

---

## M-3. Coinbase maturity can be bypassed by re-using the reward key in an ordinary output (MEDIUM)

**Severity: MEDIUM (defeats a consensus rule; enables spending a reward before confirmation).
Verified.**

**Where:** `radix_testnet/chain.py:1099-1117` (`_mature_coinbase`: a reward key is added to `pool`
only after 100 blocks), `radix_testnet/chain.py:1051-1054` (`_apply` adds the key of **every**
transaction output to `pool` immediately, with no check), `radix_testnet/chain.py:590-603`
(`ring_for`: rings are drawn from `pool`).

**What is wrong.** The maturity rule is enforced structurally: "an immature key is not in the ring
pool, and a ring can only reference the pool" (`chain.py:1101-1104`). But pool membership is by
*key*, not by output. A miner can create a transaction with an output of any value paying the same
key as its immature coinbase; that output is applied immediately, the key enters `pool`, and the
100-block gate is gone for that key. The immature reward note itself is still in `outputs`; since a
ring signature hides which note it spends, the reward can now be declared as the ringed spend's
input. (With P0-1 open it can also simply declare any value.)

**Why it matters.** The maturity window exists so a reorg cannot spend a reward into a chain that
no longer contains it. Bypassing it re-opens spend-before-confirmation for a miner's own rewards,
and it contradicts the consensus spec's claim that maturity is structurally enforced.

**Reproduction.**

```python
ch = funded(); ch.miner_key = miner
ch.mine(timestamp=GENESIS_TIME + TARGET_INTERVAL, allow_empty=True)
rid = coinbase_output_id(Output(key=miner, value=1800), 1)
print(rid in ch.immature, miner in ch.pool)          # True False
sp, idx = tagged(ch, salt=6, fee=10)
sp = dataclasses.replace(sp, outputs=(Output(key=miner, value=100), Output(key=dest, value=890)))
ch.submit(sp, idx); ch.miner_key = None
ch.mine(timestamp=GENESIS_TIME + 2 * TARGET_INTERVAL)   # ordinary block paying the reward key
print(rid in ch.immature, miner in ch.pool)          # True True  <-- bypass
# a spend whose ring contains the immature reward key is admitted:
ch.submit(TaggedSpend(anchor=ch.anchor, input_values=(1800,),
                      rings=(tuple(ch.pool[i] for i in ch.ring_for(miner, random.Random(9))),),
                      outputs=(Output(key=dest, value=1790),), fee=10,
                      signatures=("SIG",), tags=((tuple([4]*128),),)),
          (ch.ring_for(miner, random.Random(9)),))
```

Observed:

```
immature reward: True | reward key in pool: False
after self-output: reward still immature: True | reward key now in pool: True
a spend whose ring contains the immature reward key was ADMITTED (mempool=1)
```

**Suggested fix.** This is the same root cause as W-2 (keys are not one-time): the only structural
fix is one-time addressing, so an output key is never a reused identity. A defence that helps in the
meantime: refuse ordinary transaction outputs whose key is currently in `immature` (cheap check),
and/or track pool eligibility per creating height rather than per key — neither is fully sound while
a ring hides which member is spent. Document the limitation if it is accepted.

---

## M-4. Ring indices are outside the signed message and distinctness is counted on integers (MEDIUM)

**Severity: MEDIUM (anonymity-set and malformed-ring rule not enforced; transaction-id malleability).
Consensus-guard part verified; whether the verifier accepts a duplicate-member ring is UNVERIFIED.**

**Where:** `radix_testnet/chain.py:627-629` (`for ring_ in indices: if len(set(ring_)) != DECOYS`),
`radix_testnet/chain.py:1163-1195` (`spend_from_wire` resolves `pool[index]`, so negative indices
wrap), `radix_testnet/chain.py:1054` (pool accepts duplicate keys from outputs),
`radix_core/candidate_b/lattice/spend.py:142-153` (the signed message contains the network magic,
anchor, input values, output count/notes and fee — **not** ring indices), and
`radix_core/candidate_b/lattice/ring_signature.py:263-285` (`verify_tagged` checks only
`len(ring_keys) == ring_size`; no distinctness check).

**What is wrong.** Two separate weaknesses:

1. **The "1024 distinct keys" rule is checked on index integers, not on the keys they resolve to.**
   Python negative indexing means index `i` and index `i - len(pool)` resolve to the same key. A
   signer can therefore build 1024 distinct integers whose resolved ring has far fewer distinct
   keys — 512 with `[0..511] + [-L..-L+511]` — and `_check_spend` accepts it. The code's own comment
   calls distinct members "a soundness condition, not a preference" (`chain.py:536-540`).
   Whether the proof system tolerates the duplicate statement keys is UNVERIFIED (would need a real
   proof; the default Rust tagged prover seam is currently broken, and each Python proof is 40–90 s).
2. **Indices are not authenticated.** They are not in the signed message, and only the *resolved*
   ring keys are used by the verifier. Replacing every index with its negative alias keeps the
   resolved key sequence identical, so a valid proof stays valid while the transaction id
   (`transaction_id = SHA256(domain || canonical_payload)`, which includes `ring_indices`) changes.
   Any relay or block producer can therefore re-index a valid transaction into a different id
   without invalidating it. `seen_txs` relay-dedupe, mempool keys and the ids shown to wallets are
   all id-based.

Additionally the pool does not de-duplicate keys added by transaction outputs, so duplicate-key
rings are reachable even without aliasing.

**Why it matters.** The advertised privacy claim is "sender anonymity within a 1024-key ring"; the
consensus layer accepts rings with fewer distinct keys. Transaction malleability lets a third party
change a transaction's id (not its effect, since tags prevent double spending), which breaks the
id-based bookkeeping the node relies on. Both need an adversary in the relay/block-production path.

**Reproduction** (stubbed verifier for the ring; the guard runs before verification):

```python
base = ch                                   # any chain with a funded source key
L = len(base.pool)
good = list(base.ring_for(source, random.Random(11)))   # 1024 distinct pool indices
aliased = good[:512] + [i - L for i in good[:512]]      # 1024 distinct INTS
print(len(set(aliased)), len(set(base.pool[i] for i in aliased)))   # 1024 512
sp3 = dataclasses.replace(tagged(base), rings=(tuple(base.pool[i] for i in aliased),))
base._check_spend(sp3, (tuple(aliased),))                # accepted
alt = [i - L for i in good]
print(tuple(base.pool[i] for i in alt) == tuple(base.pool[i] for i in good))  # True -> same proof
```

Observed:

```
indices distinct: True | distinct resolved keys: 512
_check_spend accepted it
all-negative alias: distinct ints True | resolved sequence identical: True
```

**Suggested fix.** Resolve indices once and require 1024 **distinct keys**, rejecting negative or
out-of-range indices outright (canonical non-negative indices only); de-duplicate `pool` on insert.
Better: commit the resolved ring (or the indices) into the signed message so ids cannot be rewritten
without the spender's signature; add a transaction-id vector covering the re-indexing case.

---

## M-5. Difficulty formula in the normative spec differs from the code by floating-point rounding (MEDIUM)

**Severity: MEDIUM (interoperability: target equality is consensus, so implementations following the
spec split). Verified.**

**Where:** `radix_testnet/chain.py:684`:
`scaled = int(base * (average / TARGET_INTERVAL)) if average else base // 2`;
`docs/CONSENSUS-SPEC.md:279` (`scaled = int(base · average / TARGET_INTERVAL)`) and its note E at
`:298-300` ("a reimplementation MUST match the exact rounding of `int(base · average / 120)`").

**What is wrong.** In IEEE-754 double arithmetic `base * (average / 120)` and
`base * average / 120` are different expressions and round differently. The spec's formula and note
tell an implementer to use the second; the code implements the first. This is not academic: on
random reachable targets and realistic 60–300 s solve averages the two differ for ~35 % of inputs
(176,269 of 500,000 sampled). In the clamp window a one-atom target difference is not masked:
`append` requires `block.target == next_target()` exactly (`chain.py:914-919`), so two
implementations that round differently refuse each other's blocks permanently.

**Reproduction.** Build a synthetic 4006-block chain (heights past `BOOTSTRAP_BLOCKS`, so no
slow-start ceiling) with a chosen tip target and 90 solve times, then compare the code's
`Chain.next_target()` with the spec's formula implemented literally:

```python
chain.next_target()                 # code:  int(base * (average / 120))   -> 353687807191806
spec_next_target(chain.blocks)      # spec:  int(base * average / 120)     -> 353687807191807
```

Observed: base `271819901179624`, 90 solve times in 60..240, code target `353687807191806`, spec
target `353687807191807`, delta 1; `len(blocks) == 4006`, `bootstrap_target(4006) is None` (so the
ceiling does not hide it).

**Suggested fix.** Make the spec state the exact expression the code uses (`int(base *
(average / TARGET_INTERVAL))`), or (better for interoperability) make the arithmetic integer-exact —
e.g. `scaled = base * weighted // (weights * TARGET_INTERVAL)` — and treat it as a consensus change:
regenerate the vectors and add a vector that pins this exact case. Note that either way the current
"rounding of `int(base · average / 120)`" text is wrong for the code.

---

## M-6. The normative specification is stale and self-contradictory in places a reimplementation must follow (MEDIUM)

**Severity: MEDIUM (a spec-built node produces different block hashes/state roots and is refused by
this node — a whole-network split). Verified against code and vectors.**

**Where / what is wrong.** `docs/CONSENSUS-SPEC.md` says "where this document and the code disagree,
the code is correct and this document has a bug", and §14 claims to list every such disagreement.
It does not; the following are still wrong at the audited revision:

1. **§4 genesis** (`CONSENSUS-SPEC.md:81-107`) still says the allocation is
   `Wallet.from_mnemonic("abandon … about")` and quotes `GENESIS_MNEMONIC`. The code burns the
   allocation: `radix_testnet/params.py:113-159` derives hash-to-key outputs from
   `GENESIS_SEED`/`GENESIS_VERSION` (no secret exists), and `Chain.genesis` commits it. A node
   implemented from §4 derives a different block zero and a different network.
2. **§9 state root / `output_id`** (`:226-237`, specifically `:233`): the spec defines
   `output_id = SHA256(note_frame)`. During this audit `chain.py` gained
   `coinbase_output_id(note, height) = SHA256(note_frame || b"coinbase" || u64le(height))`
   (`chain.py:452-465`, used at `:1078`) so two equal rewards no longer overwrite each other
   (W-2 fix). Every reward-paying block now has a state root that the spec does not describe.
   **No vector catches this**: `experiments/consensus_vectors.py` vectors the state root only for
   genesis (`state_root_vectors`), i.e. an empty ledger; a spec-built node disagrees on the first
   block that pays a reward.
3. **§14 notes B, F and H are descriptions of a code that no longer exists**: note B (`:436-439`)
   says there is no version field (there is; §5 was updated); note F (`:455-458`) says
   `Block.work()` uses `ceil(2^64/target)` (it now delegates to `block_work`, `chain.py:205-213`);
   note H (`:460-466`) says the state root is optional in `append` (it is mandatory for `height >
   0`, `chain.py:949-954`). §9's block quote at `:255-258` repeats H.
4. **§5 vs §12.1 on the coinbase length**: §5 (`:125-131`) says a header of any other length is
   malformed and a mined coinbase is 2048 bytes; §12.1 step 1.5 (`:312`) only requires a multiple
   of 512. The code follows the weaker rule in `check_limits` and refuses later (M-2).
5. **§12 validation order** (`:302-324`) does not include `check_version`, which `append` runs
   **first** (`chain.py:902`) — an observable difference in which refusal fires.
6. Cross-reference rot: the spec points at "section 15, note F" / "section 14, note H" while notes
   live in §15/B… — cosmetic, but a reimplementation reading only this document cannot tell which
   sections are normative and which are changelog.

The vectors are generated from the code, so they pin behaviour, but they do not cover
(2): no vector includes a block reward, and the only state-root vector is genesis.

**Why it matters.** The document is the only artefact a second implementation has. Every one of the
above makes a faithful reimplementation produce a different block hash (header version/ordering
already fixed, genesis allocation, coinbase output identity) or a different required target (M-5),
which is a hard split, not a warning.

**Reproduction.** Direct comparison: run
`python -c "from radix_testnet import params as P; print(P.genesis_record()['allocation'])"` and
compare with §4; run `python experiments/consensus_vectors.py --check` (passes) and inspect that
`docs/vectors/consensus-v1.json`'s `state_root` array has exactly one entry
(`{'name': 'genesis', ...}`) while `chain.coinbase_output_id` exists in no vector; read §14 B/F/H
against `chain.py:205-213`, `:944-949`, `:317-337`.

**Suggested fix.** Update §4 to the burned allocation (describe the derivation and the seed/version
commitment), §9 to the coinbase-scoped reward identity, remove or rewrite §14 notes B/F/H, reconcile
§5/§12.1, add `check_version` to the §12 order, and extend `experiments/consensus_vectors.py` with a
reward-paying-block state root, a coinbase-output id, and the exact `next_target` rounding case
(M-5). Regenerate the vector file and the spec together.

---

## L-1. The block header's `anchor` field is never validated (LOW)

**Severity: LOW (dead consensus field / header malleability). Verified.**

**Where:** `radix_testnet/chain.py:894-965` (`append` never compares `block.anchor` with anything;
only transaction anchors are checked, in `_check_spend`), spec §5 (`CONSENSUS-SPEC.md:117`:
"`anchor` — the chain anchor at mining time").

**What is wrong.** A block's own `anchor` field is part of its hash but is never checked against the
parent, the tip, or anything else. A peer (or a miner) can put arbitrary bytes there; two nodes
still agree (both ignore it), so it is not a split — but the field is not consensus, only hash
padding, and any tooling that reads it is trusting unverified data.

**Reproduction.**

```python
good = c2.mine(timestamp=GENESIS_TIME + TARGET_INTERVAL, allow_empty=True)
bad = dataclasses.replace(good, anchor=b"\xff"*32)
mine the nonce; c3.append(bad)          # accepted
```

Observed: `accepted block with anchor 0xffffffff at height 1` (correct anchor was the parent hash).

**Suggested fix.** Either validate `block.anchor == self.anchor` (parent hash) in `append`, or
remove the field and update the header format/spec — do not leave a field in the header that the
validator does not read.

---

## L-2. Fork choice is not wired into the shipped node; the CLI advertises sync that never happens (LOW)

**Severity: LOW (liveness/expectations; also why H-1/H-2 are latent). Verified by grep over the
tree.**

**Where:** `radix_testnet/node.py:318` (`sync_from`), `:407` (`refresh_checkpoint`) — no caller in
`node.py`, `app.py`, `cli.py` or elsewhere; `radix_testnet/cli.py:208-212`:
`--peer` help = "peer to sync from and push blocks to (repeatable)". `command_node` passes the peer
list to the `Node` and starts the listener, and `broadcast_block` pushes, but nothing ever *pulls*.

**What is wrong / why it matters.** A node that misses a block (or one built at height 0 next to a
populated peer) never catches up on its own: only broadcasts are wired. The CLI documents a sync
that does not exist, and every fork-choice mitigation (H-1's missing check, M-1, L-7 finality) is
dead code in the product. Operationally, C-1 and C-2's splits are permanent for exactly this
reason.

**Reproduction.** `Select-String -Path radix_testnet\*.py -Pattern 'sync_from'` finds only the
definition/comments (no call site); `pytest tests/test_testnet_fork_choice.py` exercises
`sync_from` directly.

**Suggested fix.** Wire a sync trigger (at startup against configured peers, on a timer, and/or on
a block-rejection signal), or change the CLI text and documentation to say no sync exists. The
existence of untested-by-default code paths is how H-1/H-2 stayed unnoticed.

---

## L-3. `_with_prospective_state_root` does not restore `pending_tags` (LOW)

**Severity: LOW (state leak on an aborted mining path). Verified by code reading.**

**Where:** `radix_testnet/chain.py:698-739`: the snapshot saves outputs, pool, spent tags,
immature, treasury, minted, spent/created/burned counters and the block count — but not
`pending_tags`; the `finally` block restores the same list. `_apply` (called on line 716) does
`self.pending_tags.discard(tag)` (`:1057`).

**What is wrong.** The speculative apply mutates `pending_tags` and the rollback does not undo it.
If a mine aborts between the speculative apply and the real one (a raised exception in the nonce
loop or in `_apply`), the mempool still holds transactions whose tags are no longer considered
pending: a conflicting spend of the same note can then be admitted, and mining will later fail on
the tag already-in-`spent_tags` check. Narrow window, but it is an incomplete snapshot in the one
function whose contract is "apply, read, roll back".

**Suggested fix.** Save `saved_pending_tags = set(self.pending_tags)` and restore it in the
`finally` block (or stop mutating pending tags inside `_apply`; see C-1).

---

## L-4. The documented emission total is stale (LOW)

**Severity: LOW (documentation/hygiene; does not affect consensus). Verified by computation.**

**Where:** `radix_testnet/units.py:22-27` ("the emission schedule totals 570,093,820 atoms …
This rounds the schedule total up"), repeated in `tests/test_testnet_supply_cap.py`'s module
docstring. `tests/test_testnet_rewards.py` asserts the opposite:
`sum(emission(1..TAIL_END_BLOCKS-1)) == SUPPLY_CAP_ATOMS`.

**What is wrong.** The actual sum is exactly 570,100,000 = `SUPPLY_CAP_ATOMS`; the cap is not a
round-up of 570,093,820. `chain.TAIL_END_BLOCKS` was chosen so the schedule lands exactly on the cap
(verified below). Two documents state a number that is 6,180 atoms off.

**Reproduction.**

```python
total = sum(C.emission(h) for h in range(1, C.TAIL_END_BLOCKS))
print(total, C.SUPPLY_CAP_ATOMS, total == C.SUPPLY_CAP_ATOMS)
```

Observed: `570100000 570100000 True`.

**Suggested fix.** Update the docstrings (or derive the figure in the test) so the documented
derivation matches the code.

---

## I-1. The state root does not commit to `treasury`, `minted`, `immature` or the ring pool (INFO)

**Severity: INFO (defence in depth / observation).**

**Where:** `radix_testnet/chain.py:869-889` (`state_root` commits to the note map and the sorted
spent tags only); spec §9 (`CONSENSUS-SPEC.md:226-237`) describes the same two sets.

**Observation.** The ledger's accounting counters, the treasury balance, the set of immature
rewards and the ring pool are all consensus-relevant state, but none is inside the header
commitment. They are currently derivable deterministically from the blocks, so two correct nodes
agree; a divergence caused by a bug or a different replay path is caught only by
`assert_conservation` (and not at all if the bug is balanced — see C-3). Extending the state root to
include them would make the header catch such divergences but is a format change.

**Suggested fix (if desired).** Include `minted`, `treasury` per height, and the immature set in the
state-root payload; regenerate vectors/spec. Otherwise record the omission as a known limit.

---

# Areas checked and found sound

The following I checked and did **not** find a defect in (this is not a claim that they are
secure — it is what I could verify):

- **Emission schedule and supply cap.** `emission` matches the spec at every branch boundary
  (`0..3`, `DECAY_BLOCKS-1`, `DECAY_BLOCKS`, `DECAY_BLOCKS+1`, `TAIL_END_BLOCKS-1`,
  `TAIL_END_BLOCKS`); it is non-increasing; total emission over heights 1..TAIL_END-1 is exactly
  `SUPPLY_CAP_ATOMS` (570,100,000) and `check_supply` accepts equality, refuses cap+1 and refuses
  negative totals. The cap cannot be exceeded by honest block application, and the schedule stops
  at `TAIL_END_BLOCKS` as documented.
- **Reward split and fee accounting.** Treasury takes `emission * TREASURY_BPS // 10000` of the
  emission only; `miner + treasury == emission`; fees go to the miner, are paid from the spend's
  output-balance slack, and are burnt (`burned_atoms`) when a reward-recipient-less block carries
  them; `block_reward` floors negative fee totals (`max(0, total_fees)`), and a negative fee cannot
  pass the real verifier because `_u64` (`radix_core/.../spend.py:44-47`) raises for it and
  `verify_tagged_spend` returns False. `minted` is persisted (store v2 + migration) and recomputed
  by `Chain.rebuild`, so it does not reset on restart in the normal path.
- **Difficulty arithmetic.** The LWMA window is `min(90, len(blocks)-1)` solve times, the weight is
  the position (newest counts 90×), solve times are floored at 1 s, the per-block change is clamped
  to `[base//2, base*2]` (verified with solve=1 and solve=10⁷ at genesis), MIN/MAX targets clamp,
  and the slow-start ceiling matches the schedule (`bootstrap_target(0,99,100,1799,1800,3999,4000)
  == [2^50, 2^50, 2^49, 2^33, 2^32, 2^32, None]`). The *window off-by-one* flagged in
  `docs/LWMA-REVIEW.md` is not present in the code (the code's loop indexes the earlier block of
  each solve time correctly); the algorithmic oscillation this base=tip choice causes is a known,
  documented deviation (PLAN L-4), not a bug in the arithmetic. The only defect I found here is
  the spec/code rounding mismatch (M-5).
- **Timestamps.** `median_time_past` is the median of the last (up to) 11 timestamps including the
  tip, index `len//2`; the rule is strict `>`; the future bound is `now + FUTURE_DRIFT`; genesis is
  exempt from the version rule. Matches spec §10/§5 and the repo's timestamp tests.
- **Proof of work.** Block hash is SHA-256 over the header (version first, both roots included);
  `meets_power` compares the first 8 bytes big-endian against `target`; `append` requires
  `target == next_target()` **before** checking the hash, and the target is always clamped into
  `[MIN_TARGET, MAX_TARGET]`, so `meets_power` cannot be trivially satisfied by a malformed target.
- **State root, normal path.** For `height > 0` an empty root is refused; the root is recomputed
  after applying and compared; the ledger is snapshotted before the apply and restored on any
  mismatch (`chain.py:933-965`). The repo's negative tests confirm the chain is unchanged after a
  bad root. The root commits to note ids, values and every key coefficient plus sorted spent tags
  (M-1/I-1 note omissions, none of which produce disagreement between correct nodes on the same
  blocks).
- **Merkle construction.** SHA3-256 domain-separated leaf/node/empty prefixes, leaves sorted before
  combining, odd node promoted rather than duplicated, 32-byte leaf length enforced — the
  second-preimage ambiguity of the Bitcoin construction is avoided.
- **Transaction ordering.** `pending_transactions` sorts by the canonical transaction id, and the
  transaction root uses the same canonical JSON encoder as the id; two nodes with different arrival
  orders build the same block (repo tests cover this; code inspected).
- **Version gating.** `check_version` refuses both a newer and an older protocol version for
  `height > 0` and exempts genesis; `Block.from_wire` defaults a missing version to 0 so a
  pre-versioning block is explicitly refused.
- **Genesis determinism and commitment.** The shipped allocation is derived from
  `GENESIS_SEED`/`GENESIS_VERSION` by hash-to-key (no secret), sorted canonically for the anchor
  digest, so two independent nodes agree on block zero; the spec simply no longer describes it
  (M-6).
- **Consensus persistence.** `store.STATE_VERSION = 2` persists `target`, `coinbase`, `state_root`,
  `minted`, `spent_atoms`, `created_atoms`, `burned_atoms`, `immature`, `treasury`,
  `genesis_allocations`, outputs, spent tags and the extra pool, with a forward-migration registry
  and atomic write-back; a restart continues the same difficulty and cap (store code and repo tests
  inspected; store.py was edited concurrently at 22:25).

# What I could not check

- **Whether the proof system tolerates a duplicate-member ring** (M-4 part 1). This needs a real
  proof over a ring with repeated statement keys: the Python backend costs 40–90 s per proof and
  the default Rust tagged proving seam is currently broken (AUDIT-3 M-3), so I report the
  *consensus guard* as broken and the cryptographic tolerance as **UNVERIFIED**. This does not
  affect the verified part of M-4 (the guard counts integers; indices are unauthenticated).
- **Network-level fork resolution as shipped.** `sync_from` has no production caller (L-2), so I
  could only drive it directly; I could not observe two real nodes resolving a fork end-to-end
  through the shipped binaries.
- **The economic/dynamic behaviour of the difficulty algorithm** (selfish mining, oscillation,
  long-range): those are covered by repo simulations and known open items (PLAN L-4/L-11); I did
  not build an independent LWMA reference implementation, so I cannot independently confirm the
  measured oscillation numbers.
- **Anything outside consensus.** Transport authentication, DoS amplification, wallet/key handling
  and the Rust prover are AUDIT-1/AUDIT-3 scope; I reference them where they affect reachability.
- **A stable final revision.** The tree changed during the audit (`chain.py` at 22:06 and 22:33,
  `store.py` 22:25, `wallet.py` 22:14, `radix_core/.../setmembership.py` 22:11, plus test edits).
  All findings above are verified against the hashes in the table at the top; C-1/C-2/M-2/M-3/M-4
  and the sound-area checks were re-run against `chain.py` sha `3b20aea1…` at the end. If the tree
  keeps moving, the findings should be re-confirmed against the integrated result — in particular
  the W-2 reward-identity change (M-6 item 2) is a consensus-format change that still needs its
  spec and vector update.
- **Whether the omitted `anchor` validation (L-1) is intended.** The field is in the spec but
  unused in the validator; I could not tell whether the intent is to validate it or to remove it.
