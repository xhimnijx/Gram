# Audit remediation tracker

Findings from the independent-context audits, with status. **This is not a substitute for a
professional audit**: the auditors are fresh instances of the same model, working from the same
repository with no prior context. That removes the author's blind spots, which is real, but it does
not bring different training, different tooling, legal accountability, or an outside reputation.

`PLAN.md` C-3 remains open until a firm with those things signs.

**Last updated 2026-12-02. Suite: 1562 passed, 1 skipped (POSIX-only test), 0 xfailed.** PLAN P0-1 landed after this list was written; the forgery below is closed, the confidentiality half of C-1 is not.

## Status by finding

### Operational audit (`audit/AUDIT-3-OPERATIONAL.md`)

| # | Finding | Severity | Status |
|---|---|---|---|
| A3-C1 | Rust prover derived every mask from the constant seed 2026 | CRITICAL | **Python FIXED**; Rust RNG is still an LCG and masks are not message-bound — needs a cargo build |
| A3-H1 | p2p "authentication" is a shared password, not an identity | HIGH | **FIXED** — protocol v3, Ed25519 identity, hybrid ML-KEM session keys, no downgrade |
| A3-H2 | Unauthenticated peer forces proof verification while holding the lock | HIGH | **Largely fixed** — token-bucketed before the work, 8 KiB pre-auth cap, connection caps. One verification still runs under `node.lock` |
| A3-H3 | Every fresh node's wallet is the repo-derivable genesis wallet | HIGH | **OPEN** — the burn closed the *premine*, not the node's mining wallet |
| A3-H4 | HTTP RPC had no auth/CSRF | HIGH | **FIXED** — cross-origin state changes 403, JSON required, body bounded before read, deadline, Host guard |
| A3-M1 | Lock/persistence race | MEDIUM | Open |
| A3-M2 | Recovery phrase printed to stdout | MEDIUM | **FIXED** — no phrase on any startup/service path; fingerprint and file path instead |
| A3-M3 | Wallet could not spend (`CipherRng` had no `shuffle`) | MEDIUM | **FIXED**, and it found a second defect: the spender sat at ring position 0 always |
| A3-M4 | Checkpoint-replay PoW bypass | MEDIUM | **FIXED** — replay goes through `Chain.append`, and refuses without the node's own validated history |
| A3-M5 | Other lock gaps | MEDIUM | Open |
| A3-L*, A3-I* | Six low, three informational | LOW/INFO | Open, listed in the report |

### Consensus audit (`audit/AUDIT-2-CONSENSUS.md`)

| # | Finding | Severity | Status |
|---|---|---|---|
| C-1 | Block validation consulted our own mempool's `pending_tags` | CRITICAL | **FIXED** — admission and validation separated; `pending_tags` derived, not maintained |
| C-2 | `mine` mined stale-anchor transactions, splitting the node off permanently | CRITICAL | **FIXED** — the queue is revalidated against the anchor, and a stale transaction is dropped |
| C-3 | Value binding / the 10⁹ forgery | CRITICAL | **PARTIAL — the forgery is closed (PLAN P0-1); the confidentiality half (C-1) is open** |
| H-1 | Adoption trusted the peer's *claimed* work | HIGH | **FIXED** — work is measured from the delivered blocks |
| H-2 | Checkpoint replay accepted fabricated blocks with no PoW | HIGH | **FIXED** |
| M-* | finality skips short chains, 512-byte coinbase, maturity via ordinary output, ring-index duplication, difficulty off-by-one, stale spec | MEDIUM | Open |

### Proof audit (`audit/AUDIT-1-PROOF.md`)

| # | Finding | Severity | Status |
|---|---|---|---|
| F1 | Range and carry commitments not in the Fiat-Shamir transcript | HIGH | **FIXED** — absorbed before `c'` is drawn, on prover and verifier; attack test asserts refusal |
| F2 | Prover nonce not bound to the ring — mask reuse across rings | HIGH | **FIXED** in Python; the Rust prover still binds nothing |
| F3 | `balance.build` cannot return a witness for any balanced spend | MEDIUM | Open — no current caller |
| F4-F5 | Stale doc parameters, `OverflowError` instead of `False` | LOW/INFO | Open |
| F6 | Stale slow suite: missing `tagged_size_bytes`, pre-compression `size_bytes`, and a determinism assertion that contradicted C-6 | LOW | **FIXED** — both helpers are now measured from `Proof.encode`; the determinism test asserts same-ring determinism and different-ring mask separation; `tests/test_candidate_b_ring_signature.py` + `tests/test_candidate_b_tagged_ring.py` pass. See `docs/PROOF-BUDGET.md` §5.3 |

## What is genuinely closed, and the shape of what it took

Nine findings that mattered most are fixed, and in every case the fix was **reproduced before it was
believed**. That is not process theatre: three of them were defects introduced the same day by work
that had passed its own tests.

The clearest lesson of the day is about false green. Three separate times, a green signal covered an
artefact nobody had checked:

1. **P0-3 was never ticked.** The script used `str.replace`, which does nothing on a miss, and printed
   success unconditionally.
2. **A duplicate `addopts` key was committed**, because the test command I ran before committing
   overrode the broken config instead of reading it.
3. **The "KNOWN BROKEN" tag path had no evidence.** Its strict xfail was swallowing a stale-API
   exception, so the forgery test had never executed the attack. The suite said "1 xfailed" for as
   long as the label had existed.

All three have the same shape: the artefact changed and the verification did not look at it. The
response is now mechanical — ticks refuse when the line is missing and re-read the file afterwards,
and the forgery is asserted **positively** in the archive so it cannot go stale again.

## Residuals from C-8 (one-time addressing), recorded so they are not lost

C-8 changed the note frame (an optional `hint`), so `docs/CONSENSUS-SPEC.md` is stale in two places:
section 9's `note_frame` needs the optional third element and the v1/v2 envelope rule, and section 12's
validation order gains the activation check. The committed vectors and the genesis record are
UNCHANGED, so this is prose only -- which is exactly why it will be forgotten unless it is written down.

Three smaller ones, none reachable today:
- the node's QR encoder tops out at 2,953 bytes and a meta-address is 5,010 characters, so the GUI
  degrades to "no QR available". Inherent to a 3.7 KB address; a usability cost, not a privacy one.
- `radix_testnet/codec.py` has an unused untagged `spend_to_dict`/`spend_from_dict` pair that would drop
  a hint. Unreachable, because the testnet uses `chain.spend_to_wire`.
- `radix_core/candidate_b/lattice/stealth.py` STILL publishes the secret spend key in its
  `meta_address`. It is no longer used by the wallet, but it is still importable and still green under
  its own tests. It should be archived like `tag.py` was, and its misleading test
  (`test_the_sender_never_holds_the_stealth_secret`, which checks only that no dict key is *named*
  "secret") retired rather than left to certify a leak.

## Still blocking, in order of consequence

1. **C-3 / P0-1 — the confidentiality half.** The 10⁹ forgery is now **refused by the real
   verifier in both proof backends**: each input signature is checked against a value-adjusted ring
   statement derived from the anchor state, so a declared value must be the value of a note the
   spender can open (`docs/SOUNDNESS-PROOFS.md`, `docs/CONSENSUS-SPEC.md` §8.2,
   `tests/test_testnet_inflation_regression.py`). What remains is P0-1's other sentence: amount
   commitments, output range proofs and balance as a relation proven *inside* the proof. Amounts
   are still public, so that is C-1's open construction, not a wiring task — the structural
   obstacle is stated in `docs/PAPER.md` §8. The value binding adds **no new assumption** in its shipped form (zero row and a
   constant class component, conditional on SMILE extraction) and remains unreviewed -- see
   `docs/SOUNDNESS-PROOFS.md`. (The public shift and its inhomogeneous module-SIS assumption were
   retired on 2026-12-03 when an independent review broke them.)
2. **Two-implementation agreement is broken.** F1 changed the transcript; the checked-in Rust binaries
   predate it, so they reject fresh Python proofs. The *format* is still compatible — the Rust verifier
   distinguishes "decoded but invalid" from "malformed" — but the invariant this project treats as
   sacred needs a `cargo` rebuild to be true again. **This machine has no Rust toolchain.**
3. **The Rust prover seeded an LCG and bound its masks to nothing.** Both were fixed on 2026-12-03: the seeded constructor is gone (the stream is keyed by the proving transcript, closing the mask-binding gap and the C1 seed-on-argv defect), and Python's fix is unchanged.
4. **A3-H3** — a node's mining rewards still go to a repo-derivable wallet.
5. **C-3 the audit item** — a professional audit. Three fresh agents found roughly twenty-five real
   defects, which is evidence the approach has value and also evidence of how much a real auditor
   would find.
