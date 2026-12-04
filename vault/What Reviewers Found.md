---
title: What Reviewers Found
tags: [reviews, security, honesty]
---

# What reviewers found

Several independent reviews have examined this work, and this note records what they found, including the
defects, because a project that hides its bugs is not trustworthy. The first two were adversarial
reviews in November 2026 (`REVIEW-FINDINGS.md`); three more ran in December 2026
(`docs/REVIEWS-2026-12-03.md`); and on 2026-12-04 an independent cryptographer reviewed the value-binding
argument and the SMILE transcription (`docs/AUDITS/2026-12-04-independent-cryptographer.md`).

The readable summaries are here and in [[The Fourth Review]]; the full records are the files above.

## The defects, in order of severity

### Q4 — The first tag could be forged (withdrawn)

The original design proved the tag with a separate sigma protocol. A reviewer showed
the tag proof bound only a *derived* row, not the individual components, so a cheater
could supply an unrelated witness.

**The author reproduced the forgery before the reviewer finished writing it up**
(`experiments/tag_forgery_repro.py`). The construction was withdrawn and replaced by
the same-witness extension in [[Linkable Tags]].

### Q3′ — The challenge-difference soundness was ~24 bits, not 128

At the original split modulus, the extraction argument divides by `c − c̃` and that
value must be invertible. In the split regime, `R_q ≅ Z_q^{128}`, so invertibility
requires all 128 coordinates non-zero, and two random ternary challenges agree
somewhere with probability ≈ `2^-24.4`.

**Fix:** choose `q` so the quartic factors are irreducible
(`q = 4,294,966,337`), which makes each slot a field and the failure probability
`~2^-123`. See [[The NTT and the Quartic Decomposition]].

### Q6 — The extracted index was not an index

Reviewer 2 argued that no modulus could fix this, because `r_i` is always a fourth
power. **Reviewer 1 showed that argument was scoped to the split regime**, and this
project verified computationally that at `q = 4,294,966,337` zero of the 32 `r_i` are
fourth powers — so the slots are fields and `v(v−1) = 0` really does force a 32-entry
binary vector.

**Reviewer 2 then retracted the claim explicitly in the record.** That is what a good
review looks like.

### Q5′ — The masking was unsound

The original code used a uniform `2^20` mask and an infinity-norm check. Reviewers
showed this made the *response* bound, not the secret bound, the security parameter —
about `2^50` rather than `2^128`.

**Fix:** Gaussian masks with `Rej1` at a calibrated width, and a true ℓ₂ verifier
bound. See [[Norms and Why They Matter]].

### Q2 — The paper itself is wrong in one place

The `e₁` term in Fig. 9 line 12 is placed at order `c` in the print but must be at
order `c²` for the honest prover's check to pass. Both reviewers agreed the *code* is
right and **the paper double-counts**.

## The corrections reviewers made to *their own* earlier claims

This is worth recording because it is the strongest evidence that the review was real
rather than performative:

| Claim | By | Retracted how |
|---|---|---|
| "No modulus rescues the slot-constancy hole" | Reviewer 2 | Retracted in writing: the argument silently assumed `256 ∣ q−1` |
| "The extraction threshold is `2^-8`" | Reviewer 2 | Retracted: `p` is the point mass of the *reduction*, giving `q^-4 ≈ 2^-128` |
| "`s, s′ ≈ 2^{13–14}` with rejection rate 1.2–1.5" | Reviewer 1 | Retracted: at that width the rate is 1.005–1.02; `M = √(3/2)` sits at `s ≈ 1.57T` |

All three retractions were recorded in `REVIEW-FINDINGS.md` **in place**, with the
retracted text visible, rather than deleted. A wrong number in an audit record should
be seen to be wrong.

## What the reviewers confirmed

- The Fig. 7–9 transcription is correct (with the one paper erratum above).
- The unit checks are necessary and were correctly identified as missing.
- `m = 1` must be refused, and for a stronger reason than the original docstring gave:
  with no `B` block the constraint `⟨1, v_i⟩ = 1` is never proved at all.
- The Rust port and the refusal of `--backend rust` when the binary is missing.

## The 2026-12-04 independent review (Scope A and B)

The reviewer could not break the value-binding argument (S1/S2), and confirmed that the extraction relation
the code uses is the paper's actual relation. The findings, in their words:

- **F1 -- the proof system's own error floor was missing from the soundness theorem.** SMILE's knowledge
  error at these parameters is $32\cdot p^{d/\ell} \approx 2^{-120.6}$, and the per-challenge term is
  about $2^{-124}$, so the *proven* soundness is roughly **121-124 bits, not 128**. Whether this caps
  practical security or is looseness in the paper's proof needs Fiat-Shamir loss accounting; either way
  the "128-bit" framing is an open claim-level issue, not an implementation bug.
- **F2 -- the tag-uniqueness reduction was stated against the wrong matrix** ("M-SIS on the tag rows") and
  was under-priced for the both-forged case. Corrected reductions keep it above 128 bits; the document is
  being fixed.
- **F3 -- the normative consensus spec still contained the retired public-shift text** in §8.2, and
  `PAPER.md` quoted the old W=33 geometry ($\sigma = 2665.5$, $\beta = 244{,}992$ instead of
  $\sigma \approx 2583.4$, $\beta = 230{,}144$). A documentation-currency defect; being fixed.
- **F4 -- the M-relation is an extension of the paper, not printed in it**, and several verifier or
  transcript deviations sit outside the paper's theorems; `SOUNDNESS-PROOFS.md` §3 described the forking
  direction backwards.
- **F5 -- latent Rust/Python divergences** (the $\ell_\infty$ boundary, `statement_rings`, range-layer
  transcript absorption, raw-Rust class constancy): real, but unreachable on today's consensus path.
- **F6/F7 -- local-trust shortcuts:** `Chain._apply(verify_transactions=False)` skips more than its docstring
  said (not peer-reachable), and `TaggedSpend` did not type-check outputs (mining then refuses).
- **F8 -- positive:** chain statement derivation, tag registry, reorg/persistence, and the estimator's two
  M-SIS instances all checked out.

Scope C (transport) and Scope D (structural) were **not** audited; A3 was not re-derived and no extractor
exists. The review is evidence, not certification. Full record:
`docs/AUDITS/2026-12-04-independent-cryptographer.md`.

## What no reviewer has done

- Run a lattice estimator. **Now done** (C-2): A **2^158.0**, B0 **2^153.9** classical, generic attacks
  only, ±15-bit band.
- Audited the Rust port end-to-end. The 2026-12-04 review checked Rust/Python parity on the shipped tagged
  path and found no consensus-breaking divergence (only the latent F5 items); the transport (C-14) and the
  structural analysis (C-17) remain unaudited.
- Reviewed the testnet, the app or the packaging. Still true.

[[Status and Honest Limitations]] lists what that leaves open.

## The 2026-12-04 Confidential V2 design review

A fresh independent review of the V2 *design* (not code — there is none) found: the amount messages are not
canonical, so a real SMILE proof carrying an off-slot amount verifies (A3); the pad can be set to the note opening,
which reveals the index (D1); the `c*`-scaled extraction cannot close inside the CB-1 margin (A2/A11); A6 is not
written and its own arithmetic yields at most ~`2^-120` with no margin (C1/C2); the empty-coinbase mint identity
was wrong (F1); and several parameter/ZK figures were for a superseded layout (E1/G1). The design is not dead —
the pad/anchor idea reduces to a standard, plausibly-hard SIS instance — but no V2 claim is supported. The record
is `docs/AUDITS/2026-12-04-confidential-v2-design-review.md`; the route decision is D17 in `docs/BLOCKED.md`.