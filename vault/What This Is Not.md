---
title: What This Is Not
tags: [honesty, scope]
---

# What this is not

A list of things a reader might reasonably assume, and which are false.

## It is not a cryptocurrency

No token, no value, no audit. A peer-to-peer layer and consensus both exist now; the
testnet can run several nodes, though by default it runs one on
localhost. `radix_core/launch.py` contains the mainnet gate and it is **closed** — it
requires a signed audit manifest that does not exist.

## It is not audited

Several independent reviews have examined the cryptography informally, including an independent cryptographer's
Scope A/B review on 2026-12-04 (`docs/AUDITS/2026-12-04-independent-cryptographer.md`). That is not an audit
certification. Transport (C-14) and the structural analysis (C-17) remain unaudited, and the app packaging has
not been reviewed. [[What Reviewers Found]] and [[The Fourth Review]] list what they did and did not do.

## It is not 128-bit secure

The lattice estimator **has** been run (2026-12-01; reproduced 2026-12-03): the binding relation B0 is 2^153.9 classical / 2^179.5 MATZOV, but only for **generic** lattice attacks -- the module structure is not modelled, which is why the root-Hermite margins below remain a heuristic. The measured margins (~3.6–3.8 bits of root-Hermite
slack) are inputs to that analysis, not its conclusion. The 2026-12-04 review also found the proof system's own
knowledge-error floor (≈2^-120.6), so "128-bit security" is not supported: the proven floor is about 121–124 bits,
and the claim is an open owner decision (`docs/BLOCKED.md` §5). `STATUS.md` says: *nothing in this repository may
claim 128-bit security.*

## It is not anonymous in the way Monero is

- The ring is drawn from a pool that, on a fresh chain, is mostly **deterministic
  decoys**.
- Amounts are **carried in the clear** by the wallet. The range constraint itself now
  exists inside the proof; the gap is the wiring, not the cryptography.
- One keypair can be spent once, so activity clusters by account
  ([[The Wallet and Its Accounts]]).

The *cryptographic* anonymity of a single spend is real — the verifier learns nothing
about the index — but the system around it is a harness.

## It is not fast enough everywhere

Proving is fast (0.5 s). **Verification is 110 ms on desktop against a 100 ms target**
and has no margin on a phone ([[Performance Measurements]]).

## It is not complete

Missing: the relaxed carry bound, the value-commitment wiring, one-time addressing in the
wallet, and the audit. Range proofs, a fee market, consensus and networking are no longer
on this list. [[Status and Honest Limitations]] is the list.

## It is not the first or the best

SMILE is someone else's protocol. This project's contributions are a faithful
implementation, a sound tag extension, a verified Rust port, and an honest evidence
trail. The interesting claim is not "new cryptography" but "verified implementation".

## What it *is*

A working, cross-verified implementation of a published post-quantum private payment
protocol, with a testnet attached, whose parameters have not yet been priced. That
sentence is deliberately narrow because it is the one that survives scrutiny.
