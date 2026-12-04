# A review request: is the class-row value binding sound?

**For:** a cryptographer with a few days, or an audit firm scoping one.

**What changed (2026-12-04).** This brief used to ask for review of a **public-shift** construction (`K_j = P_j − g·V`)
and an inhomogeneous-module-SIS assumption. That construction was reviewed, **broken** the same day, and retired: a
planted key let a spend declare any amount with a genuine proof the real verifier and chain accepted
([`docs/VALUE-BINDING-REVIEW.md`](docs/VALUE-BINDING-REVIEW.md),
[`docs/VALUE-BINDING.md`](docs/VALUE-BINDING.md) — now a superseded record). The shipped construction is different: a
**zero row** in the proved matrix, with one constant class component per ring member. This brief describes that one.

## What you are being asked to check

One question, with two halves:

> **S1 — spend authority.** If a spend is accepted, was it produced by someone holding the opened member's secret, and is
> that member one the anchor ledger records at the declared value?
>
> **S2 — one spend per key.** Is the tag a function of that same secret, so the ledger's spent-tag registry refuses a
> second spend of that key?

The written argument is [`docs/SOUNDNESS-PROOFS.md`](docs/SOUNDNESS-PROOFS.md) — assumptions → lemma → lemma → theorem,
with the exact code and paper citation each step uses, and a list of what is **not** proven (§8). It is the primary
document; this brief is the map.

## The construction, in one page

**Scheme.** The ring signature is a careful transcription of SMILE (ePrint 2021/564) over
`R_q = Z_q[X]/(X^128+1)`, with `q = 4,294,966,337`. `q ≡ 1 (mod 64)` and `q ≢ 1 (mod 128)`, so `ord_256(q) = 4` and
`R_q ≅ ∏_{s=1..32} F_{q^4}` — 32 quartic slots. A ring has 1,024 = 32² members (`depth = 2`).

**The one original piece.** The proved matrix is

```
A_ext = [ A ; A' ; 0 ]      (k0 = 4 key rows, k' = 1 tag row, class_rows = 1)
```

and each member is `pk_j ‖ T ‖ b_j`, where `b_j` is the member's **class component**: the constant `0` if the anchor
ledger records that key at the declared value, `1` otherwise. `b_j` is derived from the ledger, never from the spend's own
claim, and the lane refuses any non-constant component. The third block is identically zero, so a member stamped `1`
cannot be opened by any witness.

**Why that works.** SMILE's rewinding extractor gives the *relaxed* relation `A_ext · s* = c* · E_ι` (not
`A_ext · w = E_ι`), where `c* = c' − c~'` is the challenge difference. On the zero row this reads `0 = c* · b_ι`. Since
`b_ι` is a **constant**, `b_ι = 1` forces `c* = 0`, which the extractor excludes; so the extracted member's class
component is `0`, i.e. the ledger records that member at the declared value.

**The tag.** The same extracted `s*` satisfies the tag block, so the tag is determined by the opened key **where `c*` is
a unit**. A second accepted spend with a different tag would require either `c*` to vanish in some slot (a zero divisor)
or a solution to M-SIS on the tag rows. The non-unit event is estimated at `32/q^4 ≈ 2^-123` under a uniform-slot
heuristic — **the exact marginal for SMILE's challenge space is an open item (§8 item 9), not a derived bound.**

## What that claim depends on, honestly

| Assumption | State |
|---|---|
| SMILE knowledge soundness (**A3**) | **Not proven in this repository.** The load-bearing external assumption; every lemma is conditional on it. |
| M-SIS binding (**A1**) at two instances | `A` (512×1664, **2^158.0** classical) for opening uniqueness; the BDLOP commitment B0 (1280×3968, **2^153.9** classical / 2^179.5 MATZOV) for commitment binding. Generic-attack estimates only, ±15-bit band. |
| Fiat–Shamir (**A4**) | Random-oracle model, SHAKE256. |
| Rejection sampling (**A5**) | ZK only; the verifier never samples. |
| The `c*`-unit marginal in L3 | **Open.** Heuristic only (§8 item 9). |
| Structural risk | [`docs/C-17-STRUCTURAL.md`](docs/C-17-STRUCTURAL.md): the module rotation group is an isometry the estimator does not model, worth at most 8 bits under an unproven premise. **C-17 is reopened** because the full automorphism group was not computed (§6.1). |

**What is claimed:** a spend cannot invent value, and cannot be spent twice. **What is not claimed:** anonymity beyond
the effective set `n_V` ([`docs/ANONYMITY.md`](docs/ANONYMITY.md)), hidden amounts (D9 keeps amounts public; C-1 is
reopened because its closure was ambiguous — see [`docs/C-1-VALUE-BINDING.md`](docs/C-1-VALUE-BINDING.md) §4.4b), or any
security level against structure.

## Where to look

1. [`docs/SOUNDNESS-PROOFS.md`](docs/SOUNDNESS-PROOFS.md) — the argument, its assumptions, and §8's eight open items.
2. [`docs/CONSENSUS-SPEC.md`](docs/CONSENSUS-SPEC.md) §8.2 — the rule the chain actually enforces.
3. The code: `radix_core/candidate_b/lattice/ring_signature.py` (`_members`, `_prove_once`, `verify`),
   `proof_rust/src/prover.rs` / `verifier.rs`, and `radix_testnet/tagged.py` (how the chain derives the class bits).
4. [`docs/REVIEWS-2026-12-03.md`](docs/REVIEWS-2026-12-03.md) and
   [`docs/C-SECTION-REVIEW-2026-12-03.md`](docs/C-SECTION-REVIEW-2026-12-03.md) — what earlier adversarial passes
   found and what was fixed; do not re-report a fixed item without saying why the fix is wrong.
5. The vectors and the differential evidence: `docs/vectors/`, `tools/spec/hash_vectors.mjs` (independent hashing
   implementation), `tools/spec/consensus_math.mjs` (independent consensus arithmetic), `tools/spec/wire_vectors.mjs`
   (independent wire codec), and `tests/test_differential_rust.py`.

## What a review that finds nothing must still do

An audit that checks the code matches the paper will not find the next HAWK-style break, because HAWK's break was
mathematics, not implementation. The useful questions here are:

* Does A3 really give `A_ext · s* = c* · E_ι` with the stated preconditions, and is the M-SIS branch covered by A1?
* Is the `c*`-unit marginal in L3 actually bounded below `2^-128` for SMILE's challenge space, or is `32/q^4` too
  optimistic?
* Is the class-row filter exact, or can a zero-divisor `c*` hide a nonzero class component in a slot?
* Is the tag really a function of the opened key, or only of the same witness relation?
* Does the module rotation group do more than the 8-bit enumeration saving assumes? (C-17's reopened premise.)

If a finding is real, the project's convention is to record it, reproduce it with a command, and fix or reopen the item —
see [`docs/BLOCKED.md`](docs/BLOCKED.md) for the current list.

**Contact:** open an issue on the repository, or reply to the review request in [`REVIEW-REQUEST.md`](REVIEW-REQUEST.md).
