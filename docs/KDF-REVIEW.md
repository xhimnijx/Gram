# KDF review: how the wallet seed is derived

**Status:** reviewed 2026-12-01. Covers `radix_testnet/mnemonic.py` only. It is a review of a
decision, not an audit of the scheme — see "What this review does not cover".

## What is in use

```
wallet_seed(phrase, version="v1") =
    PBKDF2-HMAC-SHA256(
        password = lower-trimmed phrase,
        salt     = "radix/wallet/" + version,
        iterations = 600_000,
        dklen    = 32,
    )
```

Measured on the development machine, median of five runs: **243 ms** per derivation.
`SEED_ITERATIONS` is 600,000 and is pinned by a test, because an iteration count is a security
parameter and a silent change would silently weaken it.

### It is not BIP-39's derivation, deliberately

BIP-39 specifies a *different* KDF, and this wallet does not use it:

| | BIP-39 | this wallet |
|---|---|---|
| hash | HMAC-SHA512 | HMAC-SHA256 |
| iterations | 2,048 | **600,000** |
| salt | `"mnemonic"` + passphrase | `"radix/wallet/"` + version |
| output | 64 bytes | 32 bytes |
| measured cost | **1.4 ms** | **243 ms** |

The two derivations differ, and `tests/test_mnemonic_conformance.py` asserts that they cannot
converge by accident.

**What the deviation buys:**

1. **A version tag inside the salt.** The same phrase under a different `q`, ring size or account
   count derives different keys, because `keygen` depends on the parameters. With the version in
   the salt, a parameter change becomes `v2` and every `v1` phrase still opens the wallet it always
   did. BIP-39 has no such slot; a BIP-39 wallet cannot rotate its derivation without orphaning
   phrases.
2. **A work factor 171 times BIP-39's** (600,000 vs 2,048 iterations at 243 ms vs 1.4 ms). This is
   the difference between a stolen phrase file being attacked at roughly four guesses per second
   per core and being attacked at roughly seven hundred.

**What it costs:** interoperability. A user cannot type this phrase into a standard BIP-39 tool and
get the same wallet. That is why `bip39_seed` exists — it implements the standard derivation so the
phrase can be recovered elsewhere and so the *encoding* can be checked against the official
vectors. It is interoperability only, and must never become the wallet's derivation without saying
loudly that every existing wallet is invalid.

**Why not change `wallet_seed` to BIP-39 now:** it would change every wallet's seed. The version is
already in the salt, so the mechanism to introduce a new derivation exists; adopting BIP-39 would
be `v2`, not an edit to `v1`.

## Why PBKDF2 at all, rather than something invented here

Because the phrase encoding is BIP-39 and staying on the BIP-39-standard *family* keeps the
deviation to one auditable line: the salt and iteration count. An invented KDF would be a second
thing to review. PBKDF2-HMAC-SHA256 is in the Python standard library (`hashlib`), so there is **no new
dependency on the key path** — a real consideration for a project that has deliberately kept its
dependency list to two packages.

## What an attacker with the wallet file can and cannot do

**Can:**

- Run an offline dictionary attack at **~4 guesses per second per core** against a leaked phrase
  file. On a machine with 32 cores that is roughly 128 guesses per second, or 4.6 × 10⁵ per hour.
  Against a *random* 128-bit phrase that is irrelevant — 2¹²⁸ guesses is not reachable. Against a
  *human-chosen* phrase, or one with a leaked partial, it is the whole game.
- Parallelise across GPUs. PBKDF2-SHA256 is exactly the primitive GPUs are best at: it needs almost
  no memory, so a board that runs SHA-256 at hundreds of gigahashes per second runs this at a
  corresponding rate. The 600,000 iterations raise the price per guess; they do not change the
  shape of the attack.

**Cannot:**

- Recover the phrase from a *derived public key* or from on-chain data. The derivation is one-way,
  and the public key does not admit a cheaper preimage than the private key does.
- Use a precomputed table. The salt contains the derivation version but not the phrase, so a
  rainbow table over all phrases is the same size as the phrase space.

## The trade this review is really about: PBKDF2 versus Argon2id

PBKDF2 is **compute-hard**: each guess costs CPU time and almost no memory. That is a weakness
against an adversary with parallel hardware, because the cost is the one resource an attacker can
buy in bulk.

Argon2id is **memory-hard**: each guess costs a configurable amount of RAM as well as time, which
makes parallel attack expensive in the resource GPUs and ASICs are short of. For an offline attack
against a stolen phrase file it is unambiguously stronger.

It is not used here, for three reasons, in order:

1. **BIP-39 mandates PBKDF2.** Deviating from the iteration count and the salt is a deliberate,
   visible choice; deviating from the *primitive* would make the phrase non-recoverable by every
   tool in existence while still being called BIP-39 in the docs. That is a worse lie than the
   iteration count.
2. **Argon2id is not in the standard library.** It would be a third dependency on the key path, and
   a memory-hard function in Python is also much slower per unit of security than in C.
3. **The threat model is dominated by phrase entropy, not by the KDF.** A 128-bit phrase from
   `secrets.token_bytes` is not brute-forceable under any of these KDFs. The KDF matters for
   *guessed* phrases and for the margin on a leaked file, and 243 ms per guess is a real margin.

**Recommendation.**

- **Keep PBKDF2-HMAC-SHA256 at 600,000 iterations for `wallet_seed`.** It is the BIP-39 family, it
  costs nothing on the dependency path, and the work factor is 171 times the standard's. Changing it
  is a `v2` decision, not a review finding.
- **Do not lower the iteration count** without recording why. 243 ms is imperceptible for a wallet
  unlock and is the entire defence against a guessed phrase.
- **If the threat model ever includes a stolen phrase file plus a motivated attacker**, the change is
  `v2` with Argon2id (or PBKDF2 at a much higher count), and it must ship with a migration path:
  old phrases keep deriving `v1` seeds, new ones derive `v2`. The version-in-salt design already
  makes that possible.

## What this review does not cover

- **No memory-hardness.** The GPU/ASIC comparison above is analysis, not measurement. No GPU attack
  was run against this KDF.
- **No audit.** This is one reviewer reading one file. It is not a cryptographic audit and does not
  become one by being written down.
- **NFKD normalisation is exact in `bip39_seed` and approximate in `wallet_seed`.** BIP-39 requires
  NFKD on both the phrase and the passphrase. `wallet_seed` uses lower-case, trim and single-space,
  which is equivalent for the English word list and is a genuine deviation for non-ASCII input. A
  wallet created from a non-ASCII phrase would not be reproducible by a BIP-39 implementation even
  with the same salt, because the pre-hash bytes differ.
- **The phrase file itself is stored in plaintext** (mode 0600). The KDF protects a *stolen* file;
  it does not protect a file that is readable. Encrypting it at rest is a separate item and is not
  done.
- **No side-channel analysis.** `same_wallet` uses `hmac.compare_digest` and the KDF is constant in
  control flow, but no timing measurement was made.
- **No review of what the seed is used for.** How `wallet_seed` feeds `keygen`, and whether the
  per-account derivation is sound, is out of scope here.
