# C-section adversarial review, 2026-12-03

> **Dated record.** This is the index of an adversarial review performed on 2026-12-03: its findings are statements
> about the tree on that date. Where later changes supersede one, the live claims are in `PLAN.md` and the linked
> documents, not here.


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

## Second pass, same day: are the CLOSED C-items honestly closed?

Two reviewers audited the items the plan lists as done. The rule they tested is the project's own: an item is ticked only
when its **literal** done-when is satisfied. Result: **three honest, two ticked with an unmet clause.**

### Honest (reproduced)

* **C-8 (stealth end to end).** `tests/test_testnet_stealth_end_to_end.py` (6 passed): pays a meta-address twice,
  scans with the view key, spends both, distinct tags, replay refused; fast tiers 41 passed. The hint is committed in
  `spend.encode`, the activation gate is real, and the one unit-only path (below-activation refusal) is disclosed by the
  evidence rather than over-claimed.
* **C-11 (decoder fuzzing in CI).** `tests/test_proof_fuzz.py`: 8 passed, 2,962 cases in 0.27 s, exact per-generator
  counts and a wall bound asserted; the corpus is committed with a manifest. The finding was that "runs in CI" was
  *implicit* -- no CI step names it, so a future `pytest.mark.slow` would silently drop the budget. Pinned by
  `tests/test_c11_fuzz_in_ci.py`.
* **C-12 (retired tag path).** `tag.py` is gone (`find_spec` returns None), the AST import scan finds zero imports in
  `radix_core/`/`radix_testnet/`, no `xfail` remains, and the archived forgery evidence asserts the old verifier
  *accepts* the forgery and is executed by the live test. 10 passed.

### Reopened: ticked while their own evidence says a clause is unmet

* **C-13 (proof cost "measured on the declared target device") -- reopened.** `docs/PROOF-BUDGET.md:6,400-402` says in
  as many words that **no target device was ever declared**, so the first branch is unsatisfiable; the "or the budget is
  renegotiated" branch is not satisfied by an unsigned D11 (C-13's evidence does not cite D7 or D11 at all). The item
  was ticked under a weaker standard than its own text. Its numbers are also stale (130.9 ms / "~50-60 ms per input"
  quoted; the tree measures 65.9 / 58.4 / 75.4 ms), and the device suite it rests on is **red**: 4 failed, 6 passed in
  `tests/test_f1_prover_device.py` (stale source pins). Reopened with this reason in PLAN; BLOCKED section 3.
* **C-14 (post-quantum transport) -- reopened.** The implementation is real and was reproduced (ML-KEM-768 sizes
  1184/1088/32, hybrid combiner, transcript-salted HKDF, downgrade refusal, 15 transport tests passed, interop vectors
  present). But the done-when also says **audited**, and the item's own evidence says it has not been
  (`docs/TRANSPORT-ENCRYPTION.md:3`). Ticking it with an admitted-open conjunct is exactly the rule violation this
  pass exists to catch. Its evidence text is also stale (says protocol v3 unencrypted; `p2p.py` is v5 with every frame
  AEAD-sealed). Reopened; BLOCKED section 1, because the blocker is a person, not code.

### What this changed

The plan's closed count moved down by two, which is the point: a tick that survives an unmet done-when is worse than an
open item, because it stops anyone from looking. The two reopened items now say what would close them -- a declared
device (or a signed renegotiation) and an independent audit.

### Same pass: the closed crypto/primitive items (C-6, C-7, C-9)

A third reviewer audited the closed crypto items. **C-6 and C-7 are honestly closed** (CSPRNG: nonces are SHA3-256 over
a length-prefixed domain frame and wired into both signature paths; the only `random.Random` instantiations are public
matrix generation and public decoys. KDF: 600,000-iteration PBKDF2 for the seed, scrypt profile 2 for new envelopes,
legacy profile 1 read-only, no silent downgrade — reproduced by decoding a real keystore). **C-9 is functionally honest
but its evidence was one generation out of date**, which is its own kind of false claim:

* the plan and `address.py`'s own docstring still described the **pre-rename** format: three-letter prefixes
  `rtx`/`rdv`/`rst`/`rmn` instead of `gram`/`grmd`/`grms`/`grmn`, a meta-address of 5,010 instead of **5,011** and a
  plain address of 2,748 instead of **2,749** (both re-measured against `address_length()` and a real encode);
* the drift reached **14 live documents** and the SDK READMEs — every one of them teaching a reader an address that no
  longer validates;
* the keystore documentation still said `N = 2^15` after profile 2 (`N = 2^17`) became what new envelopes use — the
  code is *stronger* than its documents.

All corrected, and the docs-truth gate gained a **retired-prefix rule** (`rtx`/`rdv`/`rst`/`rmn` may not appear in a
current document; dated records keep theirs), so this cannot silently recur. A stale comment about where the
zero-knowledge masks come from was corrected too (they come from `derive_nonce`; the generator only picks decoys).

### Third pass, same day: C-17, the structural analysis

A cryptographer audited **C-17** (structural cryptanalysis of the module lattice), the last closed crypto item that had
not been attacked. Result: **the security conclusion survives; the tick does not.**

**Reproduced (all four shipped scripts pass):** q = 4,294,966,337 is prime; q ≡ 1 (mod 64) and `ord_256(q) = 4`; the
32 irreducible quartic factorisation and the CRT; `Aut(R_q) ≅ (Z/4)^32 ⋊ S_32` (order 2^181.663); the order-128 group
`G`, the order-256 rotation `T`, and `Aut(Λ⊥(A)) ∩ H = ⟨T⟩` for the actual A; the lift gap (2^35.5 against the
2^17.56 target). The auditor also extended the stabiliser check to the actual P0-1b matrix `[A; A'; 0]`: rank 5 per
slot, the zero class row preserved, `T` acts, `σ_k` stabiliser `{1}` -- no member-count or slot-route saving, as the
document argues.

**Findings, and what was done:**

1. **HIGH -- the done-when's first clause is unmet.** The item says the *automorphism group of `Λ⊥(A)`* is written
   down; the document writes down `Aut(Λ⊥(A)) ∩ H` and says explicitly that the full isometry group was not
   computed. The 8-bit bound also relies on the unproven premise that orbit pruning cannot save more than `|Aut|`.
   **Reopened**, with the closing action stated (`docs/C-17-STRUCTURAL.md` §6.1).
2. **HIGH -- this item's own closure arithmetic was stale and the docs gate could not see it.** The plan said
   `2^154.8 → 2^146.8, still 18.8 bits`; the current figures are `2^153.9 → 2^145.9, 17.9 bits`. The gate's
   `HISTORICAL_LINE` exemption matched the bare word "recorded" (and later "delta model"/arrows), so the line exempted
   itself. **Fixed, and the exemption tightened**: `record`, `dated`, arrows and `delta model` no longer excuse a line
   by themselves; a probe case now pins that "recorded 2026-12-01" does not hide a superseded figure.
3. **MEDIUM -- the "decisive number" was not the best decomposition output.** The experiment minimises slot norm; an MDS
   kernel codeword (weight 5; 0/715 rank-deficient 4-subsets) lifted and optimised reaches `2^33.46`, i.e. **15.9 bits**
   over the bound, not 18. The document's own multiplier row (17.1 over) already contradicted "every output is
   17.9-18.0". **Corrected to 15.9-18.0 with the margin restated as ~16 bits.**
4. **MEDIUM -- arithmetic:** `2^153.9 − 15 = 2^139.8` should be `2^138.9`. **Corrected.**
5. **MEDIUM -- publication incomplete:** `ESTIMATOR.md` never received the unmodelled-isometry qualifier the document's
   §7 explicitly delegated. **Applied**, and `SECURITY-NOTES.md` keeps its "provisional pending C-17" wording as the
   dated record it is.

Net: C-17 joins C-13 and C-14 as reopened-with-a-stated-reason, and the plan's closed count drops by one more. The
security conclusion -- the slot decomposition is not the attack, and no saving scales with the ring size -- was
confirmed, which is what the item was for; the group it named is still not written down.

### Fourth pass, same day: C-1, the value-binding research closure

A cryptographer audited **C-1** (the closed value-binding / range-proof research item, resolved negatively by D9). The
negative result reproduces; the closure and its cost basis do not.

**Reproduced:** the slot decomposition and the obstruction experiments (`experiments/value_binding_obstruction.py`,
exit 0; the 200/200 digit-splice and balanced-pair-splice results exactly), the `LinearRelation` summed-residual defect
and its opt-in repair, and the 85,248-byte prototype (a real 30-bit build verified in %TEMP%, 198 s) with the 25.7x
arithmetic against 8,296 B.

**Findings, and what was done:**

1. **HIGH -- the budget denominator was a withdrawn target.** D7 (recorded *before* D9) withdrew the 8.3 KB row; the
   operative budget is **120 KB wire per 2-in/2-out spend**. Against it the prototype is **1.78x**, and the paper's own
   confidential transaction (~66 KB wire) is **0.55x -- inside the budget**, not "8x over". The same dead denominator
   appears in C-1, D9, `ZK-CONSTRAINTS.md` and user-facing `EXCHANGE-INTEGRATION.md`. **Corrected in all four.** (The
   audit also noted the shipped 2-in/2-out envelope is already 2.05x that row before any confidential layer, which D11
   says.)
2. **HIGH -- the item's own report says the done-when is unmet while the plan ticks it.** `docs/C-1-VALUE-BINDING.md`
   says the done-when is "not met"; the plan's later paragraph says it "is met again" by P0-1b. P0-1b delivered a
   construction, C-5's argument and proofs in both languages -- for **public-amount value binding**, not for the range
   proof the research question was about. **C-1 reopened** until the owner restates which done-when reading the tick
   means.
3. **HIGH -- "unreachable" is stronger than the evidence.** The in-system slot-0 layer is conditional but exists, its
   balance half is a public check *outside* the proof, and no construction is proved impossible for the system. The
   supportable claim is that the paper's coefficient-domain encoding is inexpressible in the current relation class.
   **Scoped** in C-1, D9's correction note and `EXCHANGE-INTEGRATION.md`.
4. **MEDIUM-HIGH -- the product-set lemma is a sketch, not a theorem.** It ignores the coefficient-domain `h`-prefix and
   global norm checks, and its constructive half is asserted, not tested; the auditor offered a counterexample candidate
   (structural v-message splice). The *negative* result does not depend on the universal form, so it stands; the
   document now says so, and `ZK-CONSTRAINTS.md` §6.1 already called this the load-bearing open question.
5. **MEDIUM -- D9's first premise was false when recorded**, and its cost basis used the withdrawn budget. A dated
   correction note was added to D9; the decision itself (amounts stay public) is unchanged, because its other two
   reasons do not depend on the premise.

Net: the plan's closed count dropped to 97 of 154, and the docs-truth gate now *computes* that headline from the
checkboxes -- the reopening of C-1 immediately made the old number fail, which is the first time that check caught a
change in the plan itself.

### Fifth pass, same day: the front door

An auditor read the documents a newcomer meets first. The docs-truth gate was green; everything found lives in prose
the gate does not scan.

**The high finding:** the **cryptographer brief and the public site still asked reviewers to study the retired, broken
public-shift construction.** `cryptographer.md` described `K_j = P_j - g*V` and "inhomogeneous module-SIS" as the
project's original construction, and the site's footer called it "the most valuable thing anyone could do" — while
`docs/VALUE-BINDING.md` is marked SUPERSEDED, the review that broke it is of record, and the shipped rule is the class
row in `CONSENSUS-SPEC.md` §8.2. A reader following the front door would spend their scarcest resource on dead
cryptography. **The brief was rewritten** around the shipped construction (zero row, relaxed extraction, L1/L2/L3,
assumptions, the reopened C-17 premise, and the open `c*`-unit item); the site footer and `README` now point at
`docs/SOUNDNESS-PROOFS.md`.

Also fixed:

* **PLAN's own header was stale** — "100 of 160 checkboxes, 21 half done, 159 tracked" while the checkboxes said 97 of
  154 tracked. It now states the derived sentence, and the docs-truth gate **checks PLAN's header as well as BLOCKED's**
  (so the number cannot drift silently in either place).
* **STATUS's "security position"** described the retired shift; it now describes the class row, points at
  `SOUNDNESS-PROOFS.md` (with `VALUE-BINDING.md` kept as the superseded record), fixes the 2,300+/24.3 MiB/42x figures,
  and replaces the open list with the current one (reopened C-1/C-13/C-14/C-17 included).
* **`PLAIN-ENGLISH.md` was wholesale stale** — 404 checks (2,620 collected), 32.5 KB/20 s proofs (23,296 B/228 ms),
  "No wallet for this design" (there is a desktop wallet), a broken "What we do NOT have" section, and estimator
  figures missing the band. Rewritten against the current tree.
* **Smaller:** the docs index said "Sixty documents" (91), listed retired `WIRE-V5.md` as current, and called 100
  loopback listeners "a real 100-node network"; `android/README.md` still offered a withdrawn prebuilt APK; `PERFORMANCE.md`
  contradicted itself about the Rust port and quoted 21,760 B; `README`/site said Python 3.12+ when `pyproject.toml`
  allows 3.11. All corrected, and `21,760` is now a stale token in the gate.

What this pass confirms: the gate's limits are real — it checks numbers, sites and named claims, not whether the
front page still describes the shipped system. The next stale front door it finds should be caught by a human reading
it, which is why this pass exists.

### Sixth pass, same day: auditing our own C-17 evidence

The C-17 analogue experiment was new code written by this project to settle a reopened item, so it got the same treatment
as everything else: an adversarial re-read, then a stronger version.

**Two defects found in the first version, both fixed:**

1. **It compared group orders, not groups.** `|Aut(L⊥(A))| = 2n` is necessary but not sufficient for
   `Aut(L⊥(A)) = ⟨T⟩` -- a cyclic group of the same order could be generated by a different isometry. The
   experiment now verifies the rotation is an orthogonal lattice automorphism (integral in basis coordinates) and that
   **every computed generator, conjugated back into ambient coefficient coordinates, is an exact power of T**. The claim
   is now group equality, and it is the stronger statement.
2. **The ambient conjugation was inverted.** For lattice points `zB`, a generator `U` acts as `z' = zU`, so its ambient
   map is `B⁻¹UB`, not `BUB⁻¹`; and the rotation itself was built from the mod-q multiplication matrix
   (where `-1` appears as `q-1`) instead of the integer signed shift. Both were caught because the first run returned
   `generators_are_rotations: false`; the fixed run returns true on all nine instances.

**The result after the fixes:** all nine instances (n = 8 at dimensions 16 and 24, n = 16 at dimension 32) have
automorphism group *exactly* `⟨T⟩`. `Aut = ⟨T⟩` is now supported by an equality check at two ring sizes,
which is what the C-17 premise needs -- though still not a proof for the real 1664-dimensional lattice, and the
dimension-48 analogue does not finish inside a practical budget. The artifact records both the result and the
not-computed case.

This is the pattern the project keeps repeating: the first version of an argument is where the error is, and the way to
find it is to try to disprove it.

## What this review did not settle

* C-3/C-4 (independent audits) — external, unchanged.
* The exact `c*`-unit marginal for SMILE's challenge space — new open item 9 in §8 of the proof document.
* The docs-truth gate still verifies figures, not caveats, and does not re-run the estimator — a noted weakness.
* The Rust verifier's class-component enforcement is at the Python boundary; `proof_rust` itself still accepts arbitrary
  components (the reviewer's point 3 second half). Recorded in §8 item 10.
