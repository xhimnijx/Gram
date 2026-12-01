# Audit remediation tracker

Findings from the independent-context audits, with status. **This is not a substitute for a
professional audit**: the auditors are fresh instances of the same model, working from the same
repository with no prior context. That removes the author's blind spots, which is real, but it does
not bring different training, different tooling, legal accountability, or an outside reputation.

`docs/PLAN.md` C-3 remains open until a firm with those things signs.

| # | Finding | Severity | Status |
|---|---|---|---|
| A3-C1 | Rust prover derived every mask from the constant seed 2026, one stream for all proofs | CRITICAL | **Partly fixed** — Python side derives a fresh CSPRNG seed per proof and refuses 2026; the Rust `Rng` is still an LCG and masks are still not message-bound |
| A3-H1 | p2p "authentication" is a shared password, not an identity; replay accepted; MAC offline-crackable | HIGH | Open — this is N-2 |
| A3-H2 | Unauthenticated peer forces ~100-200 ms of proof verification per message while holding the global lock; unbounded threads | HIGH | Open |
| A3-H3 | Every fresh node's wallet is the repo-derivable genesis wallet, so anyone with the source can spend mining rewards | HIGH | **Opened by the burn, not closed by it** — see below |
| A3-H4 | HTTP RPC has no auth/CSRF; a cross-origin POST changed settings and the address book | HIGH | Open |
| A3-M1 | Lock/persistence race: `RuntimeError: dictionary changed size during iteration` | MEDIUM | Open |
| A3-M2 | Recovery phrase printed to stdout, so it lands in the systemd journal | MEDIUM | Open |
| A3-M3 | Wallet could not spend at all — `CipherRng` had no `shuffle` | MEDIUM | **FIXED** (`c63cf92`) |
| A3-M4 | Latent checkpoint-replay PoW bypass (UNVERIFIED reachability) | MEDIUM | Open |
| A3-M5 | Other lock gaps | MEDIUM | Open |
| A3-L*, A3-I* | Six low, three informational | LOW/INFO | Open, listed in `AUDIT-3-OPERATIONAL.md` |

## Fixed here, and why each mattered

**A3-M3 — the wallet could not spend.** `Chain.ring_for` shuffles its decoys with whatever generator
it is handed, and the wallet hands it `csprng.fresh()`, which had no `shuffle`. Every real spend
raised `AttributeError`. The suite missed it because every existing test passed its own
`random.Random(seed)`, which does have `shuffle` — the only path a user takes was the only path
untested.

Writing the regression test then found a second, worse defect: `ring_for` returned
`[mine, *decoys]`, so **the key being spent sat at position 0 of every ring ever built.** The decoys
were shuffled and the spender was not. Both fixed in `c63cf92`, with six fast tests.

**A3-C1 — the fixed prover seed.** `rust_backend.prove(..., seed=2026)` meant every proof drew its
masks from one stream. `z1 - z2 = (c1 - c2)*s` recovers the secret from two signatures, which is the
ECDSA nonce-reuse failure. The default is now `None` and a fresh CSPRNG seed is derived per proof,
and passing 2026 explicitly is refused.

**What that does not fix.** The Rust `Rng` is an LCG (`value = value * 6364136223846793005 + …`), not
a cryptographic generator, and its output is not bound to the message. A random seed makes each proof
independent, which removes the shared-stream attack, but an LCG's output is predictable from a few
samples and the masks still do not depend on what is being signed. Fixing that properly is the same
change C-6 made in Python — derive from secret and message with domain separation — and it needs the
Rust prover rebuilt, which this machine cannot do (no `cargo`). Recorded as open, not closed.

## A3-H3 is subtler than it looks, and the burn did not close it

The burn makes the **genesis allocation** unspendable. It does not change where a **node's mining
rewards** go: a fresh node still credits its own deterministically derived faucet wallet, which
anyone with the repository can reconstruct. So a node that mines has its rewards spendable by
whoever reads the source.

That was true before the burn and is still true. The difference is that the burn removed the excuse:
the genesis premine is now safe, so the remaining exposure is the node's operating wallet, which
needs an operator-supplied seed (`RADIX_GENESIS_SEED`) or a generated-and-escrowed one. Tracked as a
follow-up; it is a configuration and key-management decision, not a code defect I should invent an
answer to.

## Order I would fix the rest in

1. **A3-H2** (DoS) — a remote peer can make the node burn CPU while holding the lock. Cheapest to
   exploit, cheapest to fix: bound the work before the lock and before parsing.
2. **A3-H1 / N-2** (peer identity) — a shared password cannot attribute or revoke. Replaces the
   transport's whole trust model.
3. **A3-H4** (RPC) — CSRF on a fund-moving API is a browser tab away from theft.
4. **A3-M1, A3-M5** (locks) — real crashes, reachable.
5. **A3-M2** (phrase in the journal) — one-line change with a large consequence.
