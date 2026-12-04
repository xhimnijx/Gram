# Independent cryptographic review — 2026-12-04

**Status: record of a review as received.** The reviewer audited the tree at commit `821988b` ("docs: a print-ready
AUDIT-BRIEF.pdf"), read Scope A (value binding) and Scope B (SMILE implementation and transcript), and reported the
findings below. **This is not a certification audit**: Scope C (transport) and Scope D (structural cryptanalysis) were
not audited, the SMILE extraction theorem (A3) was not re-derived, and no extractor is implemented or mechanised. The
reviewer changed no tracked file; their scratch directory was removed and the tree was left clean.

**Recorder's note.** This document records the review as supplied. The follow-up work it implies — the normative-spec
fix (F3), the corrected tag reduction (F2), the error-floor statement (F1), the precision pass (F4), and the latent
divergence fixes (F5–F7) — is tracked in `PLAN.md` / `docs/BLOCKED.md`. Where this record and an older document
disagree, **the finding stands until the fix lands**; the audit record is not rewritten to match the code.

---

## How the review was done (as reported)

Read the audit brief and every document it named, read the implementation, read ePrint 2021/564 (full version,
pages 20–46), ran the repository's own reproduction commands, built and verified real Rust proofs end-to-end, and ran
independent workstreams: paper-vs-code, Rust-vs-Python, chain/ledger, and red-team. Reported reproduction:
43 fast value-binding/soundness tests pass; 14 differential-Rust + inflation tests pass; 3 relation-soundness tests
pass; `scripts/check_docs_truth.py` reports consistent; 2,622 tests collect.

## Bottom line

The reviewer **could not break it**: no execution trace was found in which the shipped verifier and chain accept a
spend whose opened member does not hold the declared value, or fund two spends from one value. The P0-1b class-row
argument (S1) is sound *conditional on the SMILE extraction assumption*, and the extraction relation the code uses was
verified against the paper's actual statement (p. 34 / p. 41), not a misreading.

Two things remained wrong or overstated, and neither is an implementation bug:

1. **F1 — the proof system's own error floor is missing from the theorem.** SMILE's extraction threshold at these
   parameters is ≈2^-120.6, so the paper's analysis does not deliver 128-bit soundness, and
   `docs/SOUNDNESS-PROOFS.md` §7's error list omitted that term.
2. **F2 — L3's tag-uniqueness reduction was stated against the wrong matrix and is under-priced** for the case where
   both spends are forged. It is still over 128 bits, so there is no practical break.

Everything else was normative-spec staleness, latent Rust/Python divergence, or defence-in-depth.

## Findings

| # | Finding | Severity | Status |
|---|---|---|---|
| F1 | A3's knowledge-error floor (32·p^{d/ℓ} ≈ 2^-120.6; per-challenge term ≈2^-124) is absent from the soundness theorem; the "128-bit" framing is unsupported by the paper's analysis | Medium–High (claim level) | Confirmed from paper |
| F2 | L3/S2 tag reduction cited "M-SIS on the tag rows" (wrong matrix; not an M-SIS instance in that inhomogeneous form) and was not covered by the priced M-SIS instance when both spends are forged (up to ~2.4 bits of cost, still >128) | Medium | Confirmed by derivation |
| F3 | Retired P0-1 **shift** text was still in the **normative** consensus spec §8.2, plus stale σ/β in PAPER.md §4; the docs-truth gate covers neither | Medium (spec currency / fork risk) | Confirmed, quoted |
| F4 | The claimed M-relation is an extension of the paper, not printed in it; several verifier/transcript deviations are outside the paper's theorems; §3 described the forking backwards | Low–Medium (precision of the load-bearing assumption) | Confirmed |
| F5 | Latent Rust/Python divergences: ℓ∞ boundary off-by-one; `statement_rings()` vs `rings`; range/carry transcript absorption; raw-Rust class constancy | Low (unreachable today) | Reproduced at predicate/proof level |
| F6 | `Chain._apply(verify_transactions=False)` skips **all** consensus checks, not just signatures; the docstring said otherwise. Not network-reachable | Low (local trust) | Reproduced |
| F7 | `TaggedSpend` accepts non-`Output` objects: the payload admitted can differ from the one verified (mining then refuses on conservation, so no inflation) | Low | Reproduced |
| F8 | Positive: chain statement derivation, tag registry, reorg/persistence are clean; A1's estimator instances exactly match the paper's two M-SIS assumptions (prices are **generic lattice attacks only, with a ±15-bit band**: 2^158.0 and 2^153.9 classical) | — | Verified |

### F1 detail

The paper gives p ≈ 2^-31.4 for q ≈ 2^32 and d/ℓ = 4 (Lemma A.1, p. 31); the extractor needs ε ≥ 32·p^{d/ℓ}
(Theorem B.1, p. 34); the cheating-prover success is bounded by 2p^{d/ℓ} + q^{-d/ℓ} (p. 39). So:

- knowledge error `32·p^{d/ℓ} = 32·(2^-31.4)^4 ≈ 2^-120.6`;
- per-challenge soundness error `≈ 2p^{d/ℓ} + q^{-d/ℓ} ≈ 2^-124 … 2^-123`.

Hence the **proven** soundness of the shipped proof system is on the order of **121–124 bits, not 128**.
`params.SECURITY_BITS = 128` and the "128-bit security" framing need this term stated, or the parameters changed. (The lattice prices 2^158.0 / 2^153.9 elsewhere in this record are **generic-attack estimates with a ±15-bit band**; F1 is a separate, proof-system term.)
The reviewer is explicit about the caveat: whether this caps practical security or is only looseness in the paper's
proof cannot be settled without the Fiat–Shamir loss accounting, which neither the paper's sketch nor this repository
does — and that absence is itself part of the finding.

### F2 detail

`A'` is a 1×13 module matrix (128×1664 integers). SIS on it alone is weak, and the equation
`A'·(s* − c*·s) = c*·(T′ − T)` is inhomogeneous — not an M-SIS instance in that form. The correct reductions are:

- **Against an honest tag:** `y = s* − c*·s ∈ ker A` with `‖y‖ ≤ ‖s*‖ + ‖c*·s‖ ≤ 2β′ + 128·μ√(ℓd) ≈ 2^17.6 + 2^14.7
  ≈ 2^17.72` — within 0.16 bits of the priced `2β′ = 2^17.56`, so the committed A instance (~2^158.0) covers it
  essentially.
- **Both spends forged:** `x = c₂s₁ − c₁s₂ ∈ ker A` with `‖x‖ ≤ 128(‖s₁‖+‖s₂‖) ≤ 2^8·2β′ ≈ 2^24.56` worst case
  (typical ~2^22–2^23). The committed instance was priced at `2β′`; extrapolating the estimator's own sensitivity
  (~0.3 bits of cost per bit of target) this is up to ~2.4 bits lower (≈2^155.6) — still far above 128, but the claim
  "A1 rules it out" was not correct as written.

### F3 detail

`docs/CONSENSUS-SPEC.md` §8.2 is the **normative** rule, and it still described the retired public-shift rule:
"the forged input's own member is shifted and has no witness", "the adjusted member for a value the real note does not
hold has no obtainable short preimage". This directly contradicted the class-row rule stated 30 lines above in the same
section; an implementer working from the normative text would build the retired rule and fork off. `PAPER.md` repeated
it, and PAPER.md §4 quoted σ = 2665.5, β = 244,992 (the old W = 33 geometry) where the current shipped geometry gives
σ ≈ 2583.4, β = 230,144.

### F4 detail

Verified against the paper: (a) the extracted relation `A·s* = c*·pk_ι` — **verified**, p. 34/41; (b) `c*` is a
difference of two distinct first-challenge draws, `c* ≠ 0` — **verified**, p. 41, and the paper does **not** require
`c*` invertible; (c) the single-member target with a trailing class component is **inferred** row-wise, not printed;
(d) the extractor excludes `c* = 0` but allows non-unit `c*` — **verified**.

Not literally covered by the paper: the extension to `M = [A; A′; 0]` / `E_ι` (the extraction proof never uses
`pk ∈ Im(A)` or nonzero rows, so it follows — but it is an extension); Fiat–Shamir **knowledge** soundness for
arbitrary statements (Theorem C.4 is unforgeability for rings of honestly generated keys); the added unit checks on
`c, c′`; the ring digest inside the `c′` hash; and the extra ℓ∞ checks. Separately,
`docs/SOUNDNESS-PROOFS.md` §3 described the forking **backwards** (pairs share the final challenge and differ in
`c′`); the paper's pairs share the first challenge and differ in the final challenge, and the relation is scaled by
the first-challenge difference.

### F5–F7 detail

- **F5(a) ℓ∞ boundary:** Python rejects `min(v, q−v) > 12σ`; Rust rejected `centered ≤ −12σ || ≥ 12σ`. One exact
  coefficient value (±31,001 for z, ±20,075 for z′) is accepted by Python and rejected by Rust. Crafted-proof-only,
  but the inequality should agree.
- **F5(b) `statement_rings()`:** Python `tagged.verify_tagged_spend` honours `proof_rings`; the Rust wrapper used
  `spend.rings`. Reproduced: a `TaggedSpend` with `proof_rings ≠ rings` gives Python `False`, Rust `True`. Unreachable
  because the chain always passes a value-bound spend whose `proof_rings` is cleared.
- **F5(c):** Python absorbs `t-range`/`t-carry` before drawing `c′`; Rust does not, has no range prover, and has no
  independent relation challenges. A consensus split only if the unwired layer is ever wired.
- **F5(d):** the raw Rust verifier has no class-row concept and accepts non-constant class components (reproduced
  with a genuine Rust proof over a `b = X` decoy; the Python wrappers reject it). `SOUNDNESS-PROOFS.md` §8 item 10 was
  stale in both directions: the wrappers *do* enforce constancy now; the raw binary *cannot*.
- **F6:** `Chain._apply(verify_transactions=False)` skips balance, anchor, ring membership, value bounds and statement
  derivation — not only signatures as the docstring claimed. A hand-built forged block appended with
  `verify_transactions=False` leaves a ~10^9-atom spendable output in *that node's* ledger. `node.py` always passes
  `True` for peer data, so it is not network-reachable; the parameter needs an assertion and a corrected docstring.
- **F7:** `TaggedSpend` does not type-check `outputs`; an object whose `.value` returns one number during verification
  and another during `spend_to_wire` makes `submit` accept a payload different from the one verified (mining then
  refuses on conservation, so no inflation). A type check in `__post_init__`, or re-decoding and re-verifying at
  `submit`, makes the "submitted = mined" contract explicit.

## Answers to the seven questions in the audit brief

1. **A3 for the M-relation:** the paper's Theorem B.1 yields exactly `A·s* = c*·pk_ι`; the M-extension is row-wise
   faithful but not printed, and Fiat–Shamir *knowledge* soundness for arbitrary statements is not Theorem C.4. So:
   plausible, not literally proven.
2. **Class filter exact for every reachable `c*`:** yes. Constants plus `c* ≠ 0` suffice; a zero-divisor `c*` is
   irrelevant to L2 (it only conditions L3). Confirmed.
3. **Is the tag a function of the opened key:** yes for a fixed witness; a second tag needs a non-unit `c*`
   (~2^-123) or M-SIS. The written reduction was wrong (F2); the conclusion is not.
4. **Is `32/q^4` too optimistic:** mildly — the paper's `p ≈ 2^-31.4` gives `32p^4 ≈ 2^-120.6`; the relevant floor
   is ~2^-120…2^-124, above 2^-128.
5. **α-slot / `h[0:4]` / product-per-slot:** the range layer is unwired; `h[0:4]` is present and coefficient-domain
   in both languages. No consensus interaction today; not audited.
6. **C-17:** not audited. The automorphism premise remains unproven; only scaled analogues are computed.
7. **Does Rust enforce everything Python does:** on the shipped tagged path, **yes** — no consensus-breaking
   divergence found (checks, transcript order/labels, norms, units, prefix, class-row assembly, codec, two-way proof
   acceptance all reproduced equal). The four latent divergences in F5 are the exceptions.

## What the reviewer did not check

A3 itself (no extractor is implemented or mechanised, and the full rewinding proof was not re-derived); the exact
value of `p` for this modulus (the paper's 2^-31.4 at q ≈ 2^32 was assumed); ZK/A5; the range/carry/balance layer;
C-17 structural analysis; transport and the network protocol (Scope C); the Fiat–Shamir loss accounting needed to turn
F1 into a concrete security level; and the wallet/faucet/desktop/consensus network surface. The reviewer's own
warning: a review that only reads the class row and the paper would reach the same S1 conclusion and would still be
unable to place a number on S2.

## Workspace note (as reported)

No tracked file was changed; the reviewer's scratch directory was deleted and `git status` was clean at `821988b`.
A one-shot Windows permission repair was needed at the start (the sandbox could not provision workspace write); it was
rolled back with the tool's recovery record and the original DACL verified restored. Test dependencies were installed
only under `%TEMP%`.
