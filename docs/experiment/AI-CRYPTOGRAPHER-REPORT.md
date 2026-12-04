# AI cryptographer role report — what I verified, what I assume, what remains

> **AI role-play experiment — no human/independent review, no third-party audit, no security guarantee.**

**Status and authority.** This is the AI-only experiment's cryptographer-role report (D20,
`docs/EXPERIMENT-AI-ONLY.md`), written for internal decisions under the owner's explicit instruction to assume the
project's own analyses are correct. It is not a cryptographer's review, not an audit, and not a security
guarantee, and no external reviewer has seen it. It supports `docs/experiment/CLAIM-LEVEL-DECISION.md`; that
document decides what may be published, this one records what the role actually re-derived, accepted and would
still worry about.

## 1. What I re-derived or verified from the tree

**S1/S2 shape and statement derivation.** The proved matrix gains one identically zero row
(`ring_signature.Parameters.extended` returns `[A; A'; 0]`), every ring member carries a constant class
component on it, and `verify_tagged` builds the statement from the published tag plus those components. The chain
does not trust the transaction: `radix_testnet/tagged.py::value_bound` discards any caller-supplied class list and
re-derives `b_j` from the anchor-state value classes, and `chain.py` snapshots those classes before a block's
first transaction so all transactions in a block see one anchor. `docs/CONSENSUS-SPEC.md` §8.2 is the normative
rule and matches the code. Duplicate tags inside one transaction are refused (`chain.py`, "same tag twice"), and
`Chain.spent_tags` is checked and extended at block application, so the one-spend-per-key property is proof plus
ledger state, as the written argument says.

**L1 and the class-row proof (L2).** I re-read `docs/SOUNDNESS-PROOFS.md` §§3–4 and the correction recorded in
`docs/REVIEWS-2026-12-03.md` §3. The extraction relation is the relaxed `M·s* = c*·E_ι`; the zero row therefore
gives `0 = c*·b_ι`, and a constant `b_ι = 1` forces `c* = 0` (the extractor's excluded event, quoted ≈2^-181).
The constant requirement is enforced in the API (`ring_signature._members` rejects any component that is not the
constant 0 or 1) and again at the Rust wrapper (`rust_backend._class_components_are_constants`); the raw Rust
verifier has no class-row concept (F5d), so the wrapper is the boundary — an interface fact, not a break in the
shipped path. Nothing here re-proves SMILE: A3 is taken as the load-bearing assumption.

**L3 and the F2 correction.** The same extracted `s*` satisfies both the `A` and `A'` blocks, so the tag is
key-determined where `c*` is a unit. I re-derived the two F2 bounds: against an honest tag the kernel vector is
`≤ 2β' + 128·μ·√(ℓd) ≈ 2^17.74`, about 0.18 bits above the priced `2β' = 2^17.56` (the review says ~0.16); when
both spends are forged, `≤ 2^7·2β' = 2^24.56`, which is ~2.1–2.4 bits under-priced on the committed A instance
(≈2^155.9; the review quotes ≈2^155.6) — still far above the tag term and above the claim. The written reduction
is now correct; the conclusion did not change. The residual error term is the probability that `c*` is a
non-unit: the project's `32/q^4 ≈ 2^-123` is a uniform-slot heuristic that the review showed is slightly
optimistic against the paper's own F1 floor (open item 9), so the honest tag term is ~2^-120.6, not a separate
128-bit claim.

**F1.** I recomputed the review's arithmetic from the quoted paper constants: `32·(2^-31.4)^4 = 2^-120.600` and
`2·p^4 + q^-4 = 2^-124.469`. That is the project's **121–124-bit proven band, not 128**, and it is the binding
term in the published claim. `SECURITY_BITS = 128` is the paper's parameter target, not a soundness statement.

**A6 and A7.** `docs/ALPHA-SLOTS.md` says the α-slot soundness argument is not written; the 2026-12-04 V2 review
corrected the earlier "written but not audited" phrasing. A7 is a caller invariant of the slot layer (the layer
refuses `K ≥ 2^30`), not consensus: `MAX_ATOM = q//2` per in/out value is enforced, but there is no
per-transaction sum bound. Both concern L4, which is implemented but not wired, so neither bears on the shipped
S1/S2 claim; both constrain any future S3 claim.

**M-SIS prices.** I read the committed artifact `docs/vectors/estimator-sis.json` (estimator commit `67e4e7d`):
A 512×1664 at `2^157.97` (2^158.0) and B0 1280×3968 at `2^153.88` (2^153.9), MATZOV 2^182.25/2^179.46. They are
**generic-attack estimates only with a ±15-bit band**; the delta model's B0 2^169.4 is the superseded optimistic
figure and must not be quoted as current. C-17's rotation isometry is worth at most 8 bits under the most
favourable accounting (2^145.9 for B0), inside the band.

**C-17.** I re-ran the two pure-Python C-17 scripts: `experiments/c17_galois.py` and
`experiments/c17_lattice_automorphisms.py` both print `OK` (Galois stabiliser `{1}`; the rotation `Z/256` is the
unconditional automorphism). The two Sage/fpylll-dependent scripts (ring facts, CRT lift) were not re-run here.

**Gates and suites.** The soundness/tag suite: 67 passed, 4 skipped (Rust halves of the inflation regression —
`prove_request.exe` stale, no `cargo` in PATH) in 306.43 s. `scripts/check_docs_truth.py` is consistent; docs-truth
plus launch-gate tests 44 passed; `experiments/formal_arith/verify_arithmetic.py` passed all 25 selected checks;
the scratch arithmetic is recorded in the decision document.

## 2. What I accept as assumption

Per D20 I accept, for internal decisions: **A3** SMILE knowledge soundness (external, unproven here, no
mechanised extractor); **A1** the two M-SIS prices as generic-attack estimates with their ±15-bit band;
**A4** Fiat–Shamir in the random-oracle model; **A5** rejection-sampling ZK (not used by soundness); **A6/A7**
as recorded; the F1/F2/F4 corrections as already landed in the tree; the 2026-12-04 review record as received
(not an audit); C-17's conditional negative; and the review's Q7 finding that the Rust and Python paths agree on
the shipped tagged path (with F5's latent divergences noted). I also accept the scope boundary that V2 is
unclaimed (D17/D19) and is not evidence for anything here.

## 3. Residual risks, ranked

1. **F1 has no Fiat–Shamir loss accounting.** The floor is quoted from the paper's sketch; whether 2^-120.6 caps
   practical security or is proof looseness is open. The claim's "121" is a nearest-integer reading of a 120.6-bit
   floor, so floor-based counting makes the defensible wording "at least 120.6 bits".
2. **A3 is unproven and unmechanised.** The M-extension to `[A; A'; 0]`, the added unit checks and the transcript
   absorb are project additions outside the paper's printed theorems; Fiat–Shamir *knowledge* soundness for
   arbitrary statements is not the paper's unforgeability theorem (F4). This is the largest single gap and it is
   external.
3. **The tag term is partly heuristic.** The `c*`-unit marginal is not derived for the paper's challenge space
   (open item 9), and F2's both-forged case is under-priced by ~2.1–2.4 bits (still above the claim).
4. **C-17 is conditional.** The full isometry group of the 1664-dimensional lattice was not computed; B0 and the
   tagged relation were not recomputed in C-17; specialised module-lattice algorithms are not modelled. The
   lattice numbers are generic prices, not a structural proof.
5. **Boundary implementation risks.** The raw Rust verifier lacks the class-row concept and must not face
   untrusted input directly; the independent-relation-challenge mode is Python-only today. F5's latent
   divergences are unreachable on the current path but are one wiring change from mattering. The Rust end-to-end
   inflation variant did not run in this session (stale binary, no toolchain).
6. **Unwired layer.** A6 is unwritten and A7 is not consensus, so range/carry/balance (S3) is not claimable; it
   also has no coin binding, so nothing here supports an amount-confidentiality claim.
7. **Anonymity is n_V, and hiding is unproven.** The effective set is public information-theoretically; the
   signature-level hiding rests on the ZK simulation argument, which is believed but not written
   (`docs/ZK-CONSTRAINTS.md` §1, A5). n_V is not a cryptographic anonymity guarantee.
8. **No real review.** C-3/C-4, E-3, E-5, X-5 remain for humans; the experiment label and the "no value, no
   currency" posture must stay on every surface.

## 4. Recommendation to the owner

**Proceed to launch-candidate under the stated claim level — not as a claim of 128-bit or confidential money,
and not as a security guarantee.** The shipped construction is the best-supported thing in the tree: the class
row is exact given the extraction theorem, the tag reduction is corrected, the lattice margin and the F1 floor
are stated, and the 121–124-bit band is the honest maximum on today's evidence. The risk that remains is
concentrated in assumptions the project cannot close alone (A3, the F1 FS accounting, C-3), which is why the
launch must be a monitored research network with no value and why the label is non-negotiable.

Conditions of the recommendation: D21 recorded with the exact `CLAIM-LEVEL-DECISION.md` §1/§3.1 wording; the
README, site and `AUDIT-BRIEF.md` changed only to the approved sentences; the experiment label and the
public-amounts/n_V/C-3 statements everywhere the claim appears; no sale, custody, exchange or investment use; and
the sensitivity triggers in the decision document treated as claim-suspending. A real cryptographer's review
(C-3) is still required before any external claim. If A3 is refuted or does not transfer to the extended matrix,
if a structural break is found (C-17 or elsewhere), if the F1 floor is shown to be materially worse, or if the
parameters change without re-pricing, the recommendation is **stop**, not reword.

---

**AI role-play experiment — no human/independent review, no third-party audit, no security guarantee.**
