# Genesis: deterministic, versioned, and committed

Every node must agree on block zero without talking to anyone. This document says exactly how
that allocation is produced, how a third party reproduces it, and — in the last section — what is
still wrong with it.

## The derivation

```
GENESIS_VERSION  "v1"                          radix_testnet/params.py
genesis_seed()   RADIX_GENESIS_SEED  or  b"radix-testnet-genesis-v1"
genesis_phrase() mnemonic( sha3_256("radix/genesis/phrase/" || version || 0x00 || seed)[:16] )
genesis_wallet() Wallet.from_mnemonic(phrase, parameters, version)
allocation       [( wallet.accounts[0].public , GENESIS_VALUE * GENESIS_NOTES )]
```

The allocation is a single note of 4,000 atoms to the first account of a derived wallet. Nothing
is transmitted: a peer cannot hand you an allocation, because every node computes it.

**Why a phrase at all**, rather than a raw seed: the node persists a recovery phrase beside its
chain and refuses to start without one (`node.py`). A wallet built from a raw seed has no phrase,
and the node would fail on first run. The phrase is therefore *derived* from the seed — the point
is that it is not the BIP-39 test vector, so no phrase anyone can type from memory opens genesis.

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

`tests/test_testnet_genesis_tooling.py::test_three_independent_parties_reproduce_the_same_genesis`
does exactly this with **three separate interpreter processes**, so it demonstrates independence
rather than asserting it.

## Operator control

Set `RADIX_GENESIS_SEED` to a secret only you hold and the genesis changes completely — different
phrase, different wallet, different allocation, different commitment, different block zero:

```powershell
$env:RADIX_GENESIS_SEED = "a seed only the operator knows"
```

That is the mechanism by which a launch differs from a testnet.

## What is still wrong

**With the default seed committed in this repository, a reader can derive the genesis key and
spend the genesis coins.** This is the honest limitation, and it is not a bug that can be fixed by
changing a constant:

> Determinism and unspendability cannot both come from a value that is in the tree. If two nodes
> must agree without communicating, the thing they agree on must be public; if it is public, so is
> the key.

Removing the BIP-39 test vector raises the bar — genesis is no longer opened by a phrase printed in
every tutorial — but it does not close the hole. Closing it requires one of:

1. **A burn.** Derive the genesis key by hashing to a lattice point rather than by key generation,
   so no valid secret exists and the allocation is unspendable by anyone, forever. This is what
   Bitcoin's genesis output does. It requires the faucet to be funded by something other than
   genesis, which means changes in `node.py` and in the tests that assert the faucet's balance.
2. **An operator seed, always.** Remove the default and require `RADIX_GENESIS_SEED` at startup.
   Everyone runs their own genesis unless they share the seed out of band. Correct for a launch,
   inconvenient for a testnet.
3. **An audited allocation manifest** committed before launch, with the keys generated offline and
   only their public halves published. This is what a real genesis ceremony produces.

None of these is an edit to `params.py` alone, which is why this document records the decision
rather than making it.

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

Block zero changes with this work:

| | genesis block hash |
|---|---|
| before (BIP-39 test vector) | `34365ea1ba52230b…` |
| after (derived from `GENESIS_SEED`) | `04b947060138f31d…` |

Every existing `chain.json` is therefore invalid: a node will compute a different `next_target`
history and a different tip from the one it persisted. Delete the state directory or start a fresh
one. This is deliberate — a genesis that could change without invalidating chains would be a
genesis that could change silently.
