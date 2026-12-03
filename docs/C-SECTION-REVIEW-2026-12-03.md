# C-section adversarial review, 2026-12-03

Three independent reviewers were pointed at the C-section's open items with one instruction: **try to refute the
document, reproduce what you claim, and report reasoning separately from reproduction.** This record is the index of
their findings, what I reproduced myself, what was fixed, and what remains open. Their reports are summarised, not
quoted in full; the evidence is the code, the documents and the tests.

**Reviewers:** `soundness-attacker` (C-5's proof document against the code and SMILE paper), `estimator-auditor` (C-2's
estimator evidence and every published figure), `c15-attacker` (C-15's third implementation).

---

## 1. C-5, `docs/SOUNDNESS-PROOFS.md`: two HIGH findings, both real

### 1.1 HIGH — S1 claimed more than the extraction gives (REPRODUCED by reading + the paper)

§0 stated S1 as *"knows a secret `s` such that `A·s` is a key in the proved ring"*, while L1 and A3 give the **relaxed**
relation `A_ext·s* = c*·E_ι`, and SMILE's Theorem B.1 also has an "or a solution to M-SIS" branch. The document itself
records the relaxation as a prior error (§3), yet S1 and the theorem still asserted the un-relaxed form.

**Fixed:** S1 is now stated conditionally: the extracted relation is relaxed; either a short secret or the extractor's
M-SIS branch (excluded by A1); the anchor-stamp conclusion is conditioned on that. L1 now states the paper's actual
preconditions (two pairs, `c − c~` invertible, heavy-row aborts, M-SIS branch, B0).

### 1.2 HIGH — L3 ignored the same relaxation, used the wrong M-SIS instance, and its error term was ~2^58 optimistic
(REPRODUCED: estimator artifact labels `A` 157.97 vs `B0` 153.88; project's own `2^-123` accounting)

L3's step 2 said binding makes the opening unique and therefore the tag is key-determined. With the relaxed relation,
a second tag gives `A'·(s* − c*·s) = c*·(T' − T)`, so tags can differ **in the slots where `c*` vanishes** unless
`s* = c*·s`. The theorem's single error term (`c* = 0`, ≈2^-181) does not cover `c*` being a non-zero **zero divisor**;
under the project's own uniform-slot accounting that event is `32/q^4 ≈ 2^-123` (`REVIEW-FINDINGS.md:263`,
`docs/C-1-VALUE-BINDING.md:327`). The document also quoted the B0 figure (2^153.9, the commitment relation) for
key-opening uniqueness, which is the `A` instance (2^158.0).

**Fixed:** L3 rewritten: tag determined where `c*` is invertible; differing tags require a zero slot or M-SIS on the tag
rows; opening uniqueness is the `A` instance; the non-unit event and its heuristic value are stated, and the exact
marginal is a new open item (§8 item 9). A1's row now lists both instances. The theorem's error term and proof corrected.

## 2. C-5, remaining findings: documentation precision (all REPRODUCED by source inspection)

| # | Finding | Fix |
|---|---|---|
| 3 | **Rust entry points bypass the class-component constant rule**: `rust_backend.prove_tagged`/`verify_tagged_spend` accepted a member whose class component was `X` (the reviewer built such a proof; Rust accepted, Python `tagged` rejected). The chain was safe only because `tagged.py` re-derives constants. | `rust_backend` now validates every component is the constant 0/1 (verifier fails closed, prover raises before any crypto); 7 tests in `tests/test_soundness_class_component_boundary.py`. |
| 4 | L1/A3 did not state SMILE's real preconditions or its M-SIS branch. | L1 restated; A3 stays the external assumption. |
| 5 | S3/A7 overclaimed consensus: `MAX_ATOM = q//2 = 2,147,483,168 > 2^30`, and no per-transaction sum bound exists; the `K = 30` bound is in the unwired slot layer. | A7 rewritten as a caller invariant of the unwired layer; S3 says *committed* amounts with no coin binding. |
| 6 | The retracted "needs no hardness assumption" claim still shipped in `site/index.html` and `radix_testnet/params.py`. | Both corrected to state that the step needs SMILE knowledge soundness (A3). |
| 7 | BDLOP description said the proof commits `s` and the masks. | Corrected: it commits the relation's message block; `s` is the witness, masks are responses. |
| 8 | "V8 tag" was listed inside `setmembership.verify`, which does not have it (`tag_keys` raises). | Corrected: the tag is folded into the statement by `verify_tagged`. |
| 9 | A5 (rejection sampling) listed as used by soundness; the verifier never samples. | A5 now "ZK only". |
| 10 | D1 was described as an open slot-amount defect; it is fixed and lives in `balance.py`. | Corrected; the formal-arithmetic verifier reports it passing. |
| 11 | Proof listing omitted transmitted `omega` and absorbed `w`. | Corrected. |

**Not a defect:** L2 (zero row + constant `b_ι`) was checked and is correct. §8's existing items were checked against
the repo and stand.

## 3. C-2, the estimator figure: the artifact is sound, the claims around it were not

**Reproduced by the auditor:** `experiments/estimate_sis_real.py` regenerated `docs/vectors/estimator-sis.json` in the
documented WSL/micromamba environment **byte-identically** (sha256 match), estimator commit `67e4e7d`; A = 2^158.0
classical / 2^182.2 MATZOV, B0 = 2^153.9 / 2^179.5. The delta model gives B0 = 2^169.4 at the shipped width (W=31).

Findings and fixes:

| # | Finding | Fix |
|---|---|---|
| 1 | **HIGH** — the docs-truth gate checks only numbers, against the committed JSON, and its `HISTORICAL_LINE` exemption matched "delta model", letting stale 2^154.8 figures pass. Eight documents still said the estimator **had never been run** (STATUS.md, four `vault/` files, three more with variants). | STATUS corrected; `vault/` totals corrected (7 files); a new gate check `find_false_negations()` fails on those phrases in current documents (dated records exempt), with a probe test. The gate's figure-only weakness is recorded here as remaining work. |
| 2 | **HIGH** — `C-17-STRUCTURAL.md` §7 assigned B0 relation A's geometry (1664 / q^512 / 2^17.558) and then quoted B0's 2^153.9. | Rewritten with both geometries and results correctly paired. |
| 3 | **HIGH** — the same section's arithmetic: `2^153.9−8 = 2^146.8` and "18.8 bits above 128". | Corrected to 2^145.9 / 17.9 bits; the conclusion (above 128) is unchanged. |
| 4 | **MEDIUM-HIGH** — `STATUS.md` contradicted itself on the estimator. | Fixed (see #1). |
| 5 | **MEDIUM** — reproduction instructions contradicted the committed scripts (old W=33 transcript presented as current; the "exact run" block priced W=33 / 4224; `estimate_sis.py` reported 2^169.4 as "the published figures"; a "cannot go stale" claim). | Transcript marked as a dated record; exact-run block updated to W=31 / n=3968 / length_bound 235,667,456; the "twelve bits below 2^167" sentence corrected to ~15 bits below 2^169.4; band paragraph rewritten to distinguish the delta-model table's bands from the estimator figure's bands. |
| 6 | **MEDIUM** — the "band, not a point" caveat had three mutually inconsistent values across documents. | Canonical statement now: A 2^158.0 (band 2^143–2^173); B0 2^153.9 (band 2^139–2^169), generic attacks only. PLAN C-2's superseded 2^154.8 figures are struck through with the correction. |
| 7 | **MEDIUM** — most publications omitted the band. | Site (both places), PAPER claim 5, STATUS, C-17 and ESTIMATOR now state it. |
| 8 | **MEDIUM** — the only audit mention quotes the superseded 2^154.8 and calls the run unverified; therefore C-2's "referenced by the audit" clause is unmet. | Recorded here; `audit/` is a dated record and is not rewritten. C-2 remains open on that clause, with C-3 the formal blocker. |
| 9 | **LOW** — artifact metadata is thin; nothing in CI re-runs the estimator; `_git_commit()` writes "unknown" without `/opt/lattice-estimator`. | Recorded as remaining work (not fixed this round). |

**Verdict on C-2:** the artifact is sound, committed and reproducible; the surrounding claims were not. What C-2 lacks
is the audit that must cite it, and the gate should eventually enforce the caveat/band, not just the number.

## 4. C-15, the third implementation: real but weaker than claimed

**Reproduced by the reviewer, then by me:** removing `Object.keys().sort()` from the JS canonicaliser still reported
15/15 on the committed vectors (they are pre-sorted); a zeroed `genesis_hash` passed; a Python-correct non-ASCII payload
was rejected (JavaScript does not escape non-ASCII, `json.dumps` does); `{}` passed as "0/0 agree"; a payload integer
above 2^53 was silently rounded; malformed hex was silently truncated.

**Fixed in `tools/spec/hash_vectors.mjs` and `docs/vectors/canonicalisation-v1.json`:**

* a Python-compatible encoder (code-point key order, `\uXXXX` escapes, surrogate pairs, control characters, safe-integer
  range) and **9 canonicalisation vectors** covering exactly the cases the consensus vectors never exercise;
* the genesis hash is checked from committed bytes; hex inputs are validated; required sections and a non-zero check
  count are enforced (exit 2 when the checker cannot run meaningfully); coverage is reported per file;
* the docs and tests were corrected, including the false claim that the Python/Rust differential suite covers the wire
  codec (it does not — Rust has no transaction codec), so the wire layer has **no** independent implementation yet.

`docs/C15-THIRD-IMPLEMENTATION.md` now states what is and is not covered, the two claimed-independence limits (Python
generates the vectors; both use OpenSSL), and the remaining C-15 clause: the wire codec.

---

## What this review did not settle

* C-3/C-4 (independent audits) — external, unchanged.
* The exact `c*`-unit marginal for SMILE's challenge space — new open item 9 in §8 of the proof document.
* The docs-truth gate still verifies figures, not caveats, and does not re-run the estimator — a noted weakness.
* The Rust verifier's class-component enforcement is at the Python boundary; `proof_rust` itself still accepts arbitrary
  components (the reviewer's point 3 second half). Recorded in §8 item 10.
