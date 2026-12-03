# Genesis: deterministic, versioned, and committed

Every node must agree on block zero without talking to anyone. This document says exactly how
that allocation is produced, how a third party reproduces it, and — in the later sections — what is
still wrong with it.

**The published hash itself lives in [`docs/GENESIS-HASH.md`](GENESIS-HASH.md)**, together with the
exact inputs that produce it, the history of every superseded hash and the reason each changed, and
the honest status of third-party reproduction. This document is about *what the allocation is*; the
hash record is about *what value it has*. If you only need to check someone's genesis, start there.

## The derivation

```
GENESIS_VERSION  "v1"                          radix_testnet/params.py
genesis_seed()   RADIX_GENESIS_SEED  or  b"radix-testnet-genesis-v1"
allocation       [( burned_key(0), GENESIS_VALUE * GENESIS_NOTES )]      # burned, not a wallet
burned_key(i)    SHAKE256("radix/genesis/key/" || version || 0x00 || seed || u32le(i))
                 expanded into the ring: no secret exists, so nobody can spend it
genesis_phrase() mnemonic( sha3_256("radix/genesis/phrase/" || version || 0x00 || seed)[:16] )
genesis_wallet() Wallet.from_mnemonic(phrase, parameters, version)       # node phrase only, holds 0
```

The allocation is a single note of 4,000 atoms to a **hash-to-key output**, not to any wallet (see
"The allocation is burned" below). Nothing is transmitted: a peer cannot hand you an allocation,
because every node computes it.

**Why a phrase still exists**, rather than a raw seed: the node persists a recovery phrase beside
its chain and refuses to start without one (`node.py`). The phrase is therefore *derived* from the
seed so a fresh node has one, but the wallet it opens holds **nothing** — the genesis coins are on
the burned key. The phrase is not the BIP-39 test vector, so no phrase anyone can type from memory
opens genesis.

## The commitment

```
commitment = sha256( "radix/genesis/v1" || version || 0x00 || concat( sort( key_bytes || value_u64 ) ) )
```

It covers the **version** as well as the allocation, so bumping `GENESIS_VERSION` changes the
commitment even if the allocation happens to repeat. A genesis change can never be silent: the
commitment moves, and therefore block zero moves.

## Reproducing it

A third party needs nothing but this repository:

```powershell
python -c "from radix_testnet import params as P; import json; print(json.dumps(P.genesis_record(), indent=2))"
```

That prints the version, the hex allocation, the commitment and the genesis block hash. To check
somebody else's record:

```powershell
python -c "
from radix_testnet import params as P
record = {'version': 'v1', 'commitment': '...', 'genesis_block_hash': '...', 'value': 4000, 'allocation': [...]}
print(P.verify_genesis_record(record))
"
```

Two stronger checks live in this tree, and both are documented in
[`docs/GENESIS-HASH.md`](GENESIS-HASH.md):

```powershell
python scripts/genesis.py check      # this checkout against the published record, and every old hash
python scripts/verify_genesis.py     # the specification re-implemented, standard library only
```

`tests/test_testnet_genesis_tooling.py::test_three_independent_parties_reproduce_the_same_genesis`
runs three separate interpreter processes and gets one commitment and one hash. That demonstrates
determinism across processes; it is **not** three independent parties — same machine, same author.
No independent third party has reproduced the hash yet, and `docs/GENESIS-HASH.md` records that
status and what would change it.

## Operator control

Set `RADIX_GENESIS_SEED` to a secret only you hold and the genesis changes completely — different
phrase, different wallet, different allocation, different commitment, different block zero:

```powershell
$env:RADIX_GENESIS_SEED = "a seed only the operator knows"
```

That is the mechanism by which a launch differs from a testnet.

## The allocation is burned

**The genesis coins are unmovable.** The allocation pays keys derived by *hash-to-key*, not by key
generation:

```
material = "radix/genesis/key/" || GENESIS_VERSION || 0x00 || genesis_seed() || index (u32 LE)
raw      = SHAKE256(material), read as matrix_rows * ring_degree little-endian u32 values
key      = each value reduced into the ring
```

A normal key is `A·s` for a sampled secret `s`, so somebody can sign for it. This key was never
produced that way and no `s` is derived anywhere, so the coins it holds cannot be spent by anyone —
not the operator, not a reader of this repository, not whoever knows the seed. This is what Bitcoin's
genesis output does.

Determinism is untouched: every node computes the same key from the same seed, so two nodes that have
never spoken still agree on block zero. That is the whole reason the allocation is derived rather
than transmitted, and the burn does not weaken it.

`tests/test_testnet_genesis_burn.py` is the evidence, and it is explicit about what it can and cannot
show. "No secret exists" is a negative claim no finite test can prove; what the tests establish is
the chain of facts that makes it as strong as it can be short of an audit:

1. the key is hash-to-key output, shaped exactly like a real key and deterministic;
2. it is **not** the image of `A·s` for any of 32 sampled secrets, and not any wallet's key;
3. **a spend against it cannot be produced at all** — the prover refuses with *"the secret does not
   open the claimed ring member"*, which is stronger than a proof that fails to verify, because there
   is no malformed proof to exploit;
4. a spend the attacker *can* authorise still verifies, so (3) is not passing because signatures are
   broken.

### What this costs

A node now starts with an **empty faucet**. Coins enter the testnet only through mining rewards. That
is the correct economy for a burned premine, and it means tests and examples that need to spend must
fund a wallet explicitly — `params.spendable_allocations(wallet)` and `tests/support.py`'s
`fund_node`. The escape hatch lives in the test tree on purpose: the burn must be unconditional in
anything shipped.

## What was still wrong, and why it is closed

Before the burn this document recorded the opposite limitation:

> With the default seed committed in this repository, a reader can derive the genesis key and spend
> the genesis coins.

That is now false. The mechanism that made it true — the allocation key being *some wallet's* public
key — no longer exists, because no wallet is derived for the allocation at all.

The three options this document listed are now settled: **the burn was chosen.** The operator-seed
and audited-manifest routes remain available for a launch that wants a spendable premine, and both
are still valid; they are simply not what this chain does.


## Defect found while doing this

`radix_testnet/params.py` exposes **two different faucet derivations** and they are not the same
wallet:

| function | seed | holds genesis? |
|---|---|---|
| `genesis_wallet()` | derived phrase from `GENESIS_SEED` | **yes** |
| `faucet_seed()` → `Wallet(seed=...)` | `b"radix-testnet-faucet-v1"` | **no — balance 0** |

Measured: the genesis receiver holds 4,000 atoms; `Wallet(seed=faucet_seed())` holds **0**.

Several slow-marked tests build their faucet with `Wallet(seed=P.faucet_seed())` and then assert it
holds genesis funds, for example `tests/test_testnet_end_to_end.py` (`assert faucet.balance == 4000`).
Those assertions cannot pass. They are slow-marked, so a fast suite never sees them — which is why
this survived.

The `faucet_seed()` helper is unused by the chain; it should be removed or renamed so nobody else
picks it up expecting the genesis wallet.

## Format change

Block zero has changed several times in this tree's history, and the most recent change was a
protocol bump rather than a genesis change: D13 made the protocol version 2, the version is header
field 0, so **every block hash changed, genesis included**. The complete record — the current hash,
its exact inputs, and every superseded hash with the reason it moved — is in
[`docs/GENESIS-HASH.md`](GENESIS-HASH.md).

The two values this section used to publish, both from before the version field existed, were:

| | genesis block hash |
|---|---|
| before (BIP-39 test vector) | `34365ea1ba52230b…` — **superseded** |
| after (derived from `GENESIS_SEED`) | `04b947060138f31d…` — **superseded** |

They are kept here as the record of that specific change, not as current values. A hash recorded
without "superseded" next to it is how somebody ends up checking the wrong chain.

Every existing `chain.json` from before D13 is invalid: a node will compute a different
`next_target` history and a different tip from the one it persisted, and D13-era state files are
refused by name at load. Delete the state directory or start a fresh one. This is deliberate — a
genesis that could change without invalidating chains would be a genesis that could change
silently.
