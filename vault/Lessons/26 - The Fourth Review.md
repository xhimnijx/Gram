---
title: The Fourth Review
tags: [lesson, module-4]
---

# 26 - The Fourth Review

## What you will be able to do

- Describe the 2026-12-04 independent review: its scope (A and B), what the reviewer read, ran and built.
- State the bottom line: it could not break S1 or S2, and it confirmed the paper's extraction relation is what the code uses.
- Summarise findings F1–F8, with the severity and status the record gives each.
- Say what has to change, and which finding is a claim-level decision rather than a code fix.
- List what was **not** audited, and explain why an independent review is evidence, not certification.

## Before you start

- Lessons 22–25, especially [[24 - The Class Row]] and [[25 - The Soundness Proof Tour]].
- [[What Reviewers Found]] — the earlier rounds (2026-11-08 and 2026-12-03), and why retractions were recorded in place.
- [[Status and Honest Limitations]] — the project's standing statement of what it is not.
- [[Claim to Evidence Map]] — how claims are supposed to be tied to evidence.

## Why this matters

The project has now been read adversarially by more than one independent party, and the value-binding construction survived the fourth review — with a caveat and a correction. That is genuinely good news, and it is exactly the kind of news that produces overclaims. "An independent cryptographer could not break it" is not "it is secure", and "reviewed" is not "certified". This lesson teaches both halves: what the review found, and how much the finding is worth.

## The idea in one paragraph

An independent reviewer read the brief, the documents, the implementation and the relevant pages of the paper, ran the project's own reproduction commands, and built and verified real Rust proofs. They tried to break the two claims that matter — a spend must be backed by a real note, and a key cannot be spent twice — and could not. They also found that the proof system's own error floor was missing from the theorem (so the proven level is 121–124 bits, not 128), that one reduction was stated against the wrong matrix, and a set of documentation and implementation-currency defects. The construction survived; the claims were corrected; the project is still not certified.

## The review in context

The vault's [[What Reviewers Found]] records the earlier rounds: two adversarial reviews on 2026-11-08 and three on 2026-12-03. This is the **2026-12-04** review, the one the course calls the fourth. Its full record is `docs/AUDITS/2026-12-04-independent-cryptographer.md`; this lesson is the readable summary.

The record is explicit about what it is: "record of a review as received", **not a certification audit**. The reviewer audited the tree at commit `821988b`, changed no tracked file, and left the tree clean. The record states the rule that governs disagreements: "Where this record and an older document disagree, the finding stands until the fix lands; the audit record is not rewritten to match the code." The follow-up work the findings imply is tracked in `PLAN.md` / `docs/BLOCKED.md`.

## What was reviewed, and how

**Scope A — value binding**: the class-row statement derivation, the relaxed extraction on the zero row, the constant requirement, the tag's interaction, and the chain's use of all of it. **Scope B — SMILE implementation and transcript**: the prover and verifier as implemented, the Fiat–Shamir transcript, and the extraction relation the code relies on.

The reviewer read the audit brief and every document it named, read the implementation, read the full version of ePrint 2021/564 (pages 20–46), ran the repository's reproduction commands, and built and verified real Rust proofs end to end. Four workstreams were run: paper-versus-code, Rust-versus-Python, chain/ledger, and red-team. The report is concrete: **43** fast value-binding/soundness tests pass; **14** differential-Rust + inflation tests pass; **3** relation-soundness tests pass; `scripts/check_docs_truth.py` reports consistent; **2,622** tests collect.

## The bottom line

The reviewer **could not break it**. No execution trace was found in which the shipped verifier and chain accept a spend whose opened member does not hold the declared value, or in which two spends are funded from one value. The P0-1b class-row argument (S1) is sound **conditional on the SMILE extraction assumption**, and the extraction relation the code uses was checked against the paper's actual statement (p. 34 / p. 41), not against a misreading. That last point matters: the project is a transcription, and two implementations can agree with each other while both misread the paper.

Two things remained wrong or overstated, and the record is careful that neither is an implementation bug: the proof system's own error floor was missing from the theorem (F1), and the tag-uniqueness reduction was stated against the wrong matrix and under-priced when both spends are forged (F2). Everything else was normative-spec staleness, latent Rust/Python divergence, or defence-in-depth.

## The findings F1–F8

| # | Finding | Severity | Status |
|---|---|---|---|
| F1 | A3's knowledge-error floor ($32\cdot p^{d/\ell}\approx 2^{-120.6}$; per-challenge $\approx 2^{-124}$) is absent from the theorem; "128-bit" is unsupported by the paper's analysis | Medium–High (claim level) | Confirmed from paper |
| F2 | The tag reduction cited "M-SIS on the tag rows" (wrong matrix; not M-SIS in that form) and was under-priced when both spends are forged (up to ~2.4 bits, still >128) | Medium | Confirmed by derivation |
| F3 | Retired P0-1 shift text was still in the **normative** spec §8.2, plus stale $\sigma/\beta$ in `PAPER.md` §4; the docs-truth gate covered neither | Medium (spec currency / fork risk) | Confirmed, quoted |
| F4 | The claimed M-relation is an extension of the paper, not printed in it; several verifier/transcript deviations are outside the paper's theorems; §3 described the forking backwards | Low–Medium (precision) | Confirmed |
| F5 | Latent Rust/Python divergences: $\ell_\infty$ boundary off-by-one; `statement_rings()` versus `rings`; range/carry transcript absorption; raw-Rust class constancy | Low (unreachable today) | Reproduced |
| F6 | `Chain._apply(verify_transactions=False)` skips **all** consensus checks, not just signatures; docstring said otherwise. Not network-reachable | Low (local trust) | Reproduced |
| F7 | `TaggedSpend` accepts non-`Output` objects: the payload admitted can differ from the one verified (mining then refuses on conservation) | Low | Reproduced |
| F8 | Positive: chain statement derivation, tag registry, reorg/persistence clean; A1's estimator instances match the paper's two M-SIS assumptions | — | Verified |

**F1 — the missing error floor.** SMILE's extractor needs $\varepsilon \ge 32\cdot p^{d/\ell}$ (Theorem B.1, p. 34); with the paper's $p \approx 2^{-31.4}$ at $q \approx 2^{32}$ and exponent $d/\ell = 4$, the knowledge error is $32\cdot(2^{-31.4})^4 \approx 2^{-120.6}$, and the cheating-prover bound is $2p^{d/\ell} + q^{-d/\ell} \approx 2^{-124}$. So the **proven** soundness of the proof system is about **121–124 bits, not 128**, and `params.SECURITY_BITS = 128` with the "128-bit" framing needs the term stated — or the parameters changed. The reviewer is explicit: whether this caps practical security or is looseness in the paper's proof cannot be settled without the Fiat–Shamir loss accounting that neither the paper nor the repository does. The project records the framing as an open decision.

**F2 — the tag reduction.** [[25 - The Soundness Proof Tour]] has the full computation. In one paragraph: $A'$ is a $1\times 13$ module matrix and SIS on it alone is weak; the displayed equation is inhomogeneous and is not an M-SIS instance in that form. The correct reductions go to the key rows $A$: against an honest tag, $y = s^* - c^* s \in \ker A$ has norm $\le 2\beta' + 128\mu\sqrt{\ell d} \approx 2^{17.72}$, within 0.16 bits of the priced $2^{17.56}$; when both spends are forged, $x = c_2 s_1 - c_1 s_2 \in \ker A$ reaches $2^{24.56}$ worst case (typical $2^{22}$–$2^{23}$), worth up to ~2.4 bits against the priced $A$ instance — about $2^{155.6}$, still far above 128. The conclusion (the tag is key-determined) is unaffected; the written reduction was.

**F3 — the normative spec still described the retired construction.** `docs/CONSENSUS-SPEC.md` §8.2 is the normative rule, and it still contained sentences from the retired public-shift design — "the forged input's own member is shifted and has no witness", "the adjusted member for a value the real note does not hold has no obtainable short preimage" — thirty lines below the class-row rule. An implementer working from the normative text would build the retired rule and fork off the network. `PAPER.md` repeated the text and quoted $\sigma = 2665.5$, $\beta = 244{,}992$ (the old $W = 33$ geometry) where the shipped parameters give $\sigma \approx 2{,}583.4$, $\beta = 230{,}144$. The docs-truth gate checked neither.

**F4 — precision about the load-bearing assumption.** The audit verified against the paper: the extracted relation $A\cdot s^* = c^*\cdot pk_\iota$; that $c^*$ is a difference of two distinct first-challenge draws, and the paper does **not** require it invertible; and that the extractor excludes $c^* = 0$ but allows a non-unit $c^*$. It also found what the paper does not literally cover: the extension to $M = [A; A'; 0]$ with the trailing class component (the extraction proof never uses $pk \in \mathrm{Im}(A)$ or non-zero rows, so it follows row-wise — but it is an extension); Fiat–Shamir **knowledge** soundness for arbitrary statements (Theorem C.4 is unforgeability for rings of honestly generated keys); the added unit checks on $c, c'$; the ring digest inside the $c'$ hash; and the extra $\ell_\infty$ checks. Separately, `docs/SOUNDNESS-PROOFS.md` §3 described the forking order the wrong way round relative to the paper. None of this changes the conclusion; all of it changes how strong the claim is allowed to be.

**F5 — latent Rust/Python divergences.** Four, all unreachable on the shipped path: (a) the $\ell_\infty$ boundary is an off-by-one — Python rejects $\min(v, q-v) > 12\sigma$, the reviewed Rust code rejected $\le -12\sigma \lor \ge 12\sigma$, so one exact value ($\pm 31{,}001$ for $z$, $\pm 20{,}075$ for $z'$) is accepted by Python and rejected by Rust; (b) Python's `tagged.verify_tagged_spend` honours `proof_rings`, the Rust wrapper used `spend.rings`, so `proof_rings ≠ rings` gives Python `False`, Rust `True` (unreachable because the chain clears `proof_rings`); (c) Python absorbs the range/carry commitments before drawing $c'$, Rust does not and has no range prover — a split only if the unwired layer is wired; (d) the raw Rust verifier has no class-row concept and accepts non-constant class components (reproduced with a genuine Rust proof over a $b = X$ decoy; the Python wrappers reject it).

**F6 — `Chain._apply(verify_transactions=False)`.** The flag skips **all** consensus checks — balance, anchor, ring membership, value bounds and statement derivation — not only signatures as the docstring claimed. A hand-built forged block appended with the flag leaves a ~$10^9$-atom spendable output in *that node's* ledger. `node.py` always passes `True` for peer data, so it is not network-reachable; the fix is an assertion plus a corrected docstring.

**F7 — `TaggedSpend` does not type-check outputs.** An object whose `.value` returns one number during verification and another during `spend_to_wire` makes `submit` accept a payload different from the one verified — and mining then refuses on conservation, so no inflation results. A type check in `__post_init__`, or a re-decode-and-re-verify at `submit`, makes the "submitted = mined" contract explicit.

**F8 — the positive finding.** The chain's statement derivation, the tag registry, and reorg/persistence were found clean, and A1's two estimator instances were found to match the paper's two M-SIS assumptions exactly. F8 needs no fix; it is the part of the audit that says the layer the class row depends on is doing what the documents claim.

Two answers from the record's seven are worth carrying forward: the class filter is exact for every reachable $c^*$ (constants plus $c^*$ non-zero suffice; a zero divisor is irrelevant to L2), and on the shipped tagged path Rust enforces what Python enforces — F5's four divergences are the exceptions.

## What has to change as a result

1. **A claim-level decision (F1).** The theorem's error list gains the knowledge-error and per-challenge terms, and "128-bit" must either be restated as ~121–124 bits proven or answered by different parameters. This is a decision about what the project claims, not a bug fix. Even the restatement has a stated limit: the Fiat–Shamir loss accounting needed to turn the floor into a concrete security level is missing from both the paper's sketch and this repository.
2. **Written-argument corrections (F2, F4).** L3's reduction is rewritten against the key rows with the two norm bounds and the ~2.4-bit worst case; the theorem's error list gains F1's term. F4's precision pass records the M-relation extension, the Fiat–Shamir knowledge-soundness deviation, the corrected forking description, and the added unit checks / ring digest / $\ell_\infty$ checks as deviations.
3. **Currency and defence-in-depth (F3, F5, F6, F7).** The retired-shift sentences are removed from the normative §8.2; `PAPER.md`'s stale $\sigma/\beta$ are corrected; the docs-truth gate learns to see both. The four Rust/Python divergences are fixed. `verify_transactions=False` gains an assertion and an honest docstring. `TaggedSpend` type-checks its outputs (or `submit` re-verifies the payload it will mine).

The record's governance rule applies throughout: the finding stands until the fix lands.

## What was not audited

- **Scope C — transport and the network protocol.** Not audited.
- **Scope D — structural cryptanalysis** (the C-17 question). Not audited; C-17's premise remains unproven and the item is reopened.
- **A3 itself.** The SMILE extraction theorem was not re-derived; no extractor is implemented or mechanised. The argument remains conditional on it.
- **The exact value of $p$ for this modulus.** The paper's $2^{-31.4}$ at $q \approx 2^{32}$ was assumed.
- **Zero knowledge and A5**, the **range/carry/balance layer**, and the **Fiat–Shamir loss accounting** needed to turn F1 into a concrete level.
- **The wallet, faucet, desktop, exchange and consensus-network surface.**

The reviewer's own warning is worth carrying: a review that reads only the class row and the paper would reach the same S1 conclusion and would still be unable to place a number on S2. A review can agree with you and still not have checked the thing you most need checked.

## Evidence is not certification

The record's status line is unambiguous: "This is not a certification audit." The project remains a research prototype with no audit certification, no value, and no deployment; the mainnet gate is closed by design and requires a signed audit manifest that does not exist. [[Status and Honest Limitations]] is the standing statement, and nothing in this review changes it.

Three cautions belong here. **Absence of a break is not a proof of security** — the reviewer looked for execution traces of a break and did not find one; that raises confidence, it does not quantify it. **The scope was two claims on one path** — transport and structural risk were not in it, and the project's other surfaces have their own open items. **An independent review is evidence of a particular kind** — adversarial reading, reproducible in its findings, not a signature, certificate or warranty. The value-binding review of 2026-12-03 has the same honesty at a smaller scale: an AI agent with no signing key, explicitly not a substitute for a human professional audit. Treat both as strong evidence, and neither as the finish line.

## Worked example

**(a) Reproduce F1.** With $p = 2^{-31.4}$ and $d/\ell = 4$:

$$(2^{-31.4})^4 = 2^{-125.6}, \qquad 32\cdot 2^{-125.6} = 2^{5-125.6} = 2^{-120.6}.$$

Per challenge: $2\cdot 2^{-125.6} + q^{-4} \approx 2^{-124.6} + 2^{-128} \approx 2^{-124}$. The proof system's own terms are 121–124 bits; the gap to the claimed 128 is 4–7.4 bits. No lattice number changes — the sentence "128-bit soundness" is what is unsupported.

**(b) Reproduce F2's two bounds.** $2\beta' = 2\cdot 96{,}512 = 193{,}024 = 2^{17.56}$; the honest-tag term adds $128\mu\sqrt{\ell d} \approx 2^{14.7}$, giving $2^{17.72}$ — $0.16$ bits above the priced target, covered by the $2^{158.0}$ instance. Both forged: $128\cdot 2\beta' = 2^7\cdot 2^{17.56} = 2^{24.56}$, 7 bits above the target; at ~0.3 bits of cost per target bit, up to ~2.4 bits lower, $2^{158.0-2.4} = 2^{155.6}$. Not a break.

**(c) Reproduce the Rust boundary in F5(a).** The $12\sigma$ bounds are $31{,}001$ for $z$ ($12 \times 2{,}583.44 = 31{,}001.28$) and $20{,}075$ for $z'$ ($12 \times 1{,}672.98 = 20{,}075.76$). Python rejects a centred coefficient strictly greater than the bound; the reviewed Rust code rejected values at or beyond it. The coefficients exactly at those values are the disagreement — one per response type, which is why the audit calls it crafted-proof-only.

**(d) Reproduce the review's test picture.** The reviewer ran the project's own commands: the fast value-binding/soundness suite (43 tests), the differential-Rust + inflation suite (14), the relation-soundness suite (3), `scripts/check_docs_truth.py`, and a full collection (2,622 tests). You can run two of them:

```powershell
python -m pytest -q tests/test_value_binding_is_fixed.py tests/test_soundness_class_component_boundary.py
python scripts/check_docs_truth.py
```

## Exercises

1. What are Scope A and Scope B, and which two claims was the review testing? Which scopes were not audited?
2. State the bottom line in one sentence. What exactly did the reviewer confirm about the extraction relation, and why does that matter for a transcription project?
3. For each of F1, F2, F3, say whether it is a claim-level issue, a written-argument issue, or a documentation-currency issue, and what has to change.
4. Reproduce F1's arithmetic. Why is the finding "121–124 bits, not 128" rather than "the lattice estimate is wrong"?
5. Reproduce F2's two bounds. Which M-SIS instance covers the honest-tag reduction, and why is the both-forged case still not a practical break?
6. F5, F6 and F7 are latent or defence-in-depth. For each, say in one sentence why the shipped chain is not broken today.
7. Why is an independent review "evidence, not certification"? Give three distinct reasons, including one about scope and one about the nature of the claim.
8. Run `python -m pytest -q tests/test_value_binding_is_fixed.py tests/test_soundness_class_component_boundary.py` and `python scripts/check_docs_truth.py`. Report what passed, and one thing each command does **not** verify.

## Answers

1. Scope A is value binding (the class-row construction and its statement derivation); Scope B is the SMILE implementation and transcript. The claims are S1 (spend authority: the opened member is recorded at the declared value) and S2 (one spend per key). Scope C (transport) and Scope D (structural cryptanalysis) were not audited.
2. The reviewer could not break S1 or S2 on the shipped path. They confirmed that the extraction relation the code uses matches the paper's actual statement (p. 34 / p. 41) rather than a misreading. That matters because two implementations can agree with each other and both be wrong about the source; only a check against the source catches that.
3. F1 is claim-level: the missing error floor changes what "128-bit" may mean, and the fix is either restating the claim as ~121–124 bits or changing parameters. F2 is a written-argument issue: the reduction names the wrong matrix and under-prices the both-forged case; the conclusion stands, the text must be rewritten against $A$. F3 is documentation-currency with fork risk: the normative §8.2 still describes the retired shift, so an implementer could build the wrong rule; the fix is to remove the stale text and widen the docs gate.
4. $(2^{-31.4})^4 = 2^{-125.6}$; times $2^5$ is $2^{-120.6}$; the per-challenge term is about $2^{-124}$. The M-SIS prices are unchanged ($2^{153.9}$/$2^{158.0}$); what changes is the proof system's own knowledge error, which is the smaller number and therefore the one that bounds the proven level.
5. Honest tag: $2\beta' = 2^{17.56}$ plus $128\mu\sqrt{\ell d} \approx 2^{14.7}$ gives $2^{17.72}$, 0.16 bits above the target, covered by the $A$ instance ($2^{158.0}$). Both forged: $128\cdot 2\beta' = 2^{24.56}$, 7 target bits above $2^{17.56}$; at ~0.3 bits per target bit that is at most ~2.4 bits, giving $2^{155.6}$, still far above 128 — an under-pricing, not a break.
6. F5: all four are unreachable on the shipped path (the chain clears `proof_rings`, passes a value-bound spend, does not use the unwired range layer, and does not use the raw Rust verifier as the consensus verifier). F6: `node.py` always passes `verify_transactions=True` for peer data, so the shortcut is local-only. F7: mining re-checks conservation and refuses the mismatched payload, so the mismatch cannot mint.
7. (i) The record says it is not a certification audit, and the project remains unaudited as a certification. (ii) Its scope was two claims on one path; transport, structural risk and A3 were outside it. (iii) "Could not break it" is absence of evidence, not a proof; the quantified claims still rest on assumptions and error terms, one of which F1 shows needs restating. An independent review is strong adversarial evidence; a certificate is a different object.
8. The tests should pass; `check_docs_truth.py` should report consistent. The tests do not verify A3, the raw Rust verifier, or any proof-theoretic claim; the docs gate pins quoted numbers, not the correctness of an argument.

## Where this lives in the code

- `docs/AUDITS/2026-12-04-independent-cryptographer.md` — the full record: status header, method, bottom line, F1–F8, the seven answers, what was not checked.
- `docs/SOUNDNESS-PROOFS.md` — §2 assumptions, §4 L2, §5 L3, §7 theorem, §8 open items (F1/F2 change §5 and §7).
- `docs/CONSENSUS-SPEC.md` §8.2 — the normative rule F3 is about; `docs/DECISIONS.md` D14 — the construction's decision record.
- `radix_testnet/chain.py` — `_apply` (F6's flag and docstring), `_check_spend` / `value_bound` (the derivation F8 calls clean).
- `radix_testnet/rust_backend.py`, `proof_rust/src/bin/verify_request.rs` — the wrapper/raw-verifier boundary F5(d) is about.
- `radix_core/candidate_b/lattice/params.py` — `SECURITY_BITS = 128`, the constant F1 is about.
- Earlier rounds: `REVIEW-FINDINGS.md` and `docs/REVIEWS-2026-12-03.md`; readable summary [[What Reviewers Found]].
- Tests and gates: `tests/test_value_binding_is_fixed.py`, `tests/test_soundness_class_component_boundary.py`, `scripts/check_docs_truth.py`.

## Checkpoint

1. What did the 2026-12-04 reviewer do, in what scope, and what was the bottom line?
2. Which finding is a claim-level decision, and why can it not be closed by a documentation edit alone?
3. Summarise F2 and F3 in one sentence each.
4. Name four things not audited, including two scopes and the central external assumption.
5. Why is an independent review evidence rather than certification?
6. What does F8 add to the picture, and why is a positive finding worth recording?
