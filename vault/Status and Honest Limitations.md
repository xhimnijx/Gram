---
title: Status and Honest Limitations
tags: [honesty, status]
---

# Status and honest limitations

*Last updated 2026-12-04, after the independent review recorded in
`docs/AUDITS/2026-12-04-independent-cryptographer.md`.*

The one-page summary a supervisor should read. Everything here is also stated in the
repository's `STATUS.md`, and none of it is softened for presentation.

## What this is

A **research prototype** of a post-quantum, privacy-preserving cryptocurrency:

- a Python reference implementation of SMILE (ePrint 2021/564) with a same-witness
  linkable tag;
- a complete local testnet (chain, node, miner, wallet, CLI, GUI);
- a Rust port of the entire prover and verifier, cross-verified in both directions;
- a packaged desktop app.

## What this is not

> [!danger] Not a cryptocurrency
> No value. No audit. Consensus and a peer-to-peer network now exist -- see the
> correction below -- and the mainnet gate in
> `radix_core/launch.py` is closed by design and requires a signed audit manifest that
> does not exist.

> [!danger] No security claim
> Not "128-bit secure". Not "secure". The parameters have been **priced against generic lattice attacks**
> (C-2, 2026-12-01, reproduced 2026-12-03): relation A is **2^158.0** and the binding relation B0 is
> **2^153.9** classical, with a ±15-bit band. But the 2026-12-04 review found that SMILE's own knowledge-error
> floor at these parameters is about **2^-120.6**, so the *proven* soundness of the proof system is roughly
> **121-124 bits, not 128** -- an open claim-level issue. And no estimator price, and no review, is a
> certification audit.* classical / 2^179.5 MATZOV, bounding **generic** lattice attacks only, with a +/-15-bit band -- the qualifier about structure stands. The
> measured margins (~3.7 bits of root-Hermite slack) are inputs to that analysis, not
> its conclusion.

## The 2026-12-04 V2 design review

The confidential-amounts design (D15) was independently reviewed on 2026-12-04. The verdict is **unproven, not
dead**: nothing in the design supports a coin-binding, value-binding, confidentiality or anonymity claim as
written. The decisive point is A11 — the extraction's `c*` multiplier is larger than the entire stated margin,
so the value-binding reduction does not close at these parameters. The pad can also be chosen to reveal the
index, the amount messages are not forced to be slot-0 only, and the A6 alpha-slot argument was not actually
written (its draft does not support a `2^-120` claim). The shipped protocol remains P0-1b with public amounts;
the owner decision is D17 in `docs/BLOCKED.md`, and the full record is
`docs/AUDITS/2026-12-04-confidential-v2-design-review.md`.

## The open items, in order of importance

| # | Item | Why it blocks a claim |
|---|---|---|
| 1 | ~~**Lattice estimator run**~~ | **Done 2026-12-01** (commit `67e4e7d`; reproduced 2026-12-03): relation A 2^158.0, binding relation B0 **2^153.9** classical / 2^179.5 MATZOV, generic-lattice attacks only, +/-15-bit band. Evidence: `docs/ESTIMATOR.md`. |
| 2 | **Discrete Gaussian sampler** | The mask rounding is `O(1/s)` from the paper's distribution. Negligible at `s ~ 2^11`, but not the same object. |
| 3 | **Theorem B.1 restatement and the A3 floor** | The paper's analysis is written for the split modulus; adopting the irreducible modulus moves outside it. The 2026-12-04 review also found A3's knowledge-error floor (≈2^-120.6) missing from the project's error terms. Both are open. |ith field residues. Expected to come out better, but it is unproven. |
| 4 | ~~**Verification performance**~~ | Measured in Rust: **227.8 ms to prove, 60.4 ms to verify** (C-13's target is 100 ms to verify; the phone measurement is still missing). |
| 5 | ~~**One-time addressing (B2)**~~ | Implemented end to end (receive, scan, claim, spend) and covered by the W-5/W-2 work. |

## Deliberate simplifications in the testnet

These are stated in `TESTNET.md` too:

- **No persistence of trust.** The chain file is trusted on load and not re-verified.
- **The faucet seed is a public constant.** Anyone running the harness can spend the
  same units. This is why there is no encrypted keystore: encrypting a seed printed in
  the source would imply a property the harness does not have.
- **Trivial proof of work** (`POW_BITS = 10`) for block shape, not security.
- **Deterministic parameters** so node, wallet and tests agree; a real deployment takes
  a reviewed manifest.
- **One-time addressing is derived but not wired.** The lattice construction works and is
  tested; a wallet still addresses outputs directly to a public key, so a key is spendable
  once.

## What *is* solidly established

To balance the list above, these are not hedged:

- The cryptographic transcription is correct and has been confirmed by several independent reviews, including
  the 2026-12-04 review's paper-vs-code pass.
- The Python and Rust implementations agree on **actual proofs**, in both directions.
- Every layer of the port has a known-answer test from the reference.
- The real defects found in review are fixed, with regression tests -- except the findings the 2026-12-04
  review filed, which are recorded and being worked.
- The performance numbers are measured on a named machine with the build settings
  recorded.

## The one-sentence version

*"A faithful, cross-verified implementation of a published lattice protocol, with a
working testnet attached, whose parameters have not yet been priced."*

That sentence is the whole project. Anything beyond it would be an overclaim.


## Correction, 2026-11-10

Everything above was accurate when written. Four things have changed and are stated here
rather than rewritten in place, so the record shows what moved:

- **Consensus exists.** Proof of work, LWMA-90 difficulty with a slow start, median-time-past,
  fork choice on total work, emission with a treasury, coinbase maturity, and fees paid to
  the miner.
- **A peer-to-peer layer exists.** Relay, whole-chain sync with fork reconciliation,
  authenticated transport, two-hop discovery, checkpointed sync. Peer frames **are** encrypted (AES-256-GCM, protocol 5); the fact that two nodes are talking is not hidden.
- **The range constraint is inside the proof.** Two alpha challenges per amount, bit
  polynomials committed and never sent, a non-binary bit refused by the proof, and both
  implementations agreeing on a 22,784-byte proof. The *wallet* still carries amounts in the
  clear, and the relaxed carry bound is unfinished.
- **`B0` is 2^167, not 2^175.** Reducing `k'` from 4 to 1 shrank the commitment width.
