---
title: The Testing Pyramid
tags: [lesson, module-6]
---

# 34 - The Testing Pyramid

## What you will be able to do

- Name the six assurance layers of this project and the question each one answers.
- Explain what a fast unit test, a differential harness, a mutation audit, an independent vector
  suite, a docs-truth gate and a slow real-proof suite can and cannot establish.
- Read a test result and say whether it is a *gate* or decoration.
- Reproduce the counts: 2,676 collected tests, and the 38/38, 48/48 and 46/46 vector checks.
- State plainly what no test in this repository proves.

## Before you start

You need [[25 - The Soundness Proof Tour]] for the claims the tests are supposed to support, and
[[26 - The Fourth Review]] for what happens when the assurance layers themselves are wrong.
[[How the Port Was Verified]] is the story of the differential harness;
[[Test Inventory]] and [[Claim to Evidence Map]] are the reference versions of this lesson's tables.
Finish at least modules 0–2 before reading Layer 2.

## Why this matters

A test suite is not security. But in a project with no audit, the evidence is all you have, and the
difference between evidence and decoration is the difference between "the forgery is refused" and
"the code has a test with `forgery` in its name". This project has been burned by both kinds: a
strict `xfail` that never ran the attack, a differential suite that errored in its fixture so nobody
noticed the retired construction, and tests that stayed green when their fix was deleted. The layers
in this lesson exist because of those failures.

## The idea in one paragraph

Each layer answers a different question. Fast unit tests ask "did the arithmetic and the wiring
change?". The differential harness asks "do two implementations agree on the same object?". A
mutation audit asks "if I remove the fix, does this test actually fail?". Independent vectors ask "can
a second transcription of the specification reproduce the bytes?". The docs gate asks "does any
document still quote an old number?". The slow suite asks "does the real cryptography run end to
end?". No layer asks "is the cryptography sound?" — that is assumption A3's job, and no test in this
repository can do it.

## The six layers at a glance

| Layer | Question it answers | Does *not* prove | Cost |
|---|---|---|---|
| fast unit suite, 2,477 tests | the algebra, API contracts and wiring are what they were | correctness of the crypto scheme | minutes |
| differential harness | Python and Rust agree on the same statement, message and encoding | that either is right | seconds to minutes, skips without Rust |
| mutation audit | each security test fails when its fix is removed | that the fix is complete | manual, one 2026-12-02 audit so far |
| independent vectors, 132 checks | a second transcription reproduces the bytes | independence of *design*; no proof-system coverage | seconds |
| docs-truth gate | no current document states a superseded figure | that the prose is true (only numbers and named claims) | a second |
| slow real-proof suite, 145 tests | the real prover/verifier/node path works | anything beyond the tested inputs | tens of minutes |

## Layer 1 — the fast unit suite

`python -m pytest -q -m "not slow"` selects **2,477** of the **2,622** collected tests and deselects
**145**. These are the arithmetic identities (`glue(slots(x)) == x`, NTT versus naive multiplication),
codec round-trips, parameter checks, and the wiring tests that read a call site or a default. They are
the layer you run on every change, and they catch the commonest failure: a refactor that silently
changes a value.

Two examples of what "wiring" means. `tests/test_value_binding_is_fixed.py` (3 tests) pins that a
member the ledger does not record at the declared value has no witness, that the builder refuses the
declaration by name *before* sampling a mask, and that the class component is a pure function of the
ledger. `tests/test_soundness_class_component_boundary.py` (7 tests) pins the constant-component rule
at the API boundary. Neither computes a proof: that is deliberate, and it is why they can run in
seconds.

## Layer 2 — the differential harness

`docs/DIFFERENTIAL.md` registers **69 consensus rules** and records, per rule, which second
implementation checks it: 6 with a full Rust cross-check, 3 partial, 37 with an independent
specification implementation, and **40 covered by at least one cross-implementation check**; 12 are
Python-only. The Rust side is a prover/verifier library, not a chain: it has no transaction codec, no
ledger, no difficulty rule, so most ledger rules simply cannot be cross-checked there. The report says
this per rule rather than hiding it behind "we cross-verify".

The strong leg is `tests/test_differential_rust.py` (10 tests, marked slow, skipped visibly when Rust
binaries are absent or older than their sources). One real tagged proof is built by the Rust prover
through the node's seam; the **same statement and message** are handed to the Python and the Rust
verifier, and the verdicts must agree — on the honest case and on deliberately broken ones. Both
directions matter: a Rust proof accepted by Python, and a Python proof accepted by Rust. A matching
challenge `c` is the strongest single signal: the verifier recomputes it from the proof's own
commitments, so agreement means the ten-absorb, three-label transcript is byte-identical across
languages. What the harness cannot do is prove correctness: both implementations were written by the
same author from the same mental model, and it hands both sides a statement built in Python — the
exact shape that let a broken construction stay green in two implementations.

## Layer 3 — the mutation audit

A test that passes with its fix present is not evidence. `docs/P0-REGRESSION-AUDIT.md` (2026-12-02)
inverted the question for every closed P0 item: **revert the fix, re-run the test, require it to
fail**. Its method matters: fixes were reverted by in-memory monkeypatch (no file touched) or by a
temporary textual edit whose byte-identical original was restored in a `finally` and whose SHA-256 was
re-checked; no test was marked `xfail` or `skip` to accommodate the audit.

Result: 9 P0 items, 8 closed, and **8/8 closed items have a regression test that genuinely fails when
the fix is reverted**. It also found what green numbers hide: `tests/test_testnet_fork_choice.py`, the
module `PLAN.md` named as P0-4's evidence, stayed **3 passed / 3 passed** under the
`cumulative_work = len(blocks)` mutation because every branch mined at the same target; and the
equal-work tie-break test passed with the tie-break removed. Three coverage gaps were closed with new
tests in `tests/test_p0_regression_gaps.py`; four limitations remain documented, including that P0-7
is open and that two real-crypto tests are nightly-only. A sample of four closed non-P0 security fixes
was also mutation-tested (C-12, A-2, C-11, S-05) — all four gate — but roughly thirty closed
security-fix claims were **not** audited and must not be read as green.

## Layer 4 — the independent-implementation vectors

Three small Node programs, each written from the specification, each checked against committed vector
files:

| Script | Checks | Covers |
|---|---|---|
| `tools/spec/hash_vectors.mjs` | **38/38** | canonical encoding, transaction id, sorted-leaf Merkle roots, block header and hash, genesis hash, note frame and coinbase output ids |
| `tools/spec/wire_vectors.mjs` | **48/48** | header/inventory/handshake/transcript/HKDF/X25519/Ed25519/AEAD and every documented rejection; ML-KEM decapsulation is *skipped* (Node has no ML-KEM API, so only the HKDF consuming it is re-derived) |
| `tools/spec/consensus_math.mjs` | **46/46** | emission, miner/treasury split, block work, median time past, LWMA with both D13 guards, and the integer-rounding case that a float spelling got wrong |

The history here is the lesson: the first hash checker claimed "every committed vector" while
ignoring the genesis hash, passed "0/0" on an empty file, and reported 15/15 with the canonicaliser's
key sort removed. The 2026-12-03 review reproduced five such defects; all are fixed with regression
tests. Independence is bounded: Python generates the vectors, so a wrong definition shared by Python
and its vectors is invisible, and the same author/session wrote the specification implementation.
These are second *transcriptions*, not independent parties.

## Layer 5 — the docs-truth gate

`python scripts/check_docs_truth.py` derives from the code the values documents quote most often —
proof size, tagged size, protocol and envelope versions, masking width, the estimator's B0 dimension
and figures, relation A's figure, the genesis hash — and fails a current document that states a
superseded one unless the document declares itself a dated record. It also fails on a superseded
genesis hash, a retired address prefix (`rtx`, `rdv`, `rst`, `rmn`), the phrase "the estimator has not
been run", a test file cited but missing, a broken site link, and an estimator figure quoted without
its generic-attack and ±15-bit caveats. Its sharpest check is structural: the **closed-count headline
is computed from `PLAN.md`'s checkboxes**, so the plan and every document that repeats it cannot drift
apart. When C-1 was reopened on 2026-12-04, the old number immediately failed — the first time the
checker caught a change in the plan itself.

The gate's limits are real and recorded: it checks numbers, sites and named claims, not whether the
front page still describes the shipped system. A green gate is not a green project.

## Layer 6 — the push gate and the slow suite

The CI split is a deliberate trade. On push/PR, three Python versions run `-m "not slow"`, plus Rust,
SDK, docs, SBOM and dependency-audit jobs; the **slow** job (`pytest -m "slow"`, real proofs) runs on a
schedule or by hand, is commented at "about ninety minutes", and has a 150-minute timeout. The
`rust-backend-seam` job builds both binaries and runs the value-binding forgery module, because the
G-1 mutation audit found the `[rust]` parameter had not been gated anywhere: the slow job does not
build Rust, so it skipped, and the push gate never ran it. The README's rule follows from this: a
green push gate is not a green proof path.

## What tests do not prove

- **No test here proves the cryptography sound.** Soundness is the reductions in
  `docs/SOUNDNESS-PROOFS.md`, conditional on A3, and no test runs an extractor.
- **Agreement is not correctness.** Two implementations by one author can be wrong together; a
  differential test is a conformance check, not a proof.
- **Mutation audits are sample-based.** 8/8 P0 items and 4 sampled fixes gate their fixes; ~30 closed
  security-fix claims were not mutation-tested.
- **The docs gate checks figures, not prose.** It cannot tell that a sentence now describes a retired
  construction.
- **The estimator is generic-attack only**, with a ±15-bit band, and does not model the module
  rotation group (C-17). Its digits are not a security level.
- **No outside party has reproduced the genesis hash**, and there is no audit certification.

## Worked example: one claim, six layers

Claim: *"The inflation forgery is refused."*

1. **Fast unit:** `tests/test_value_binding_is_fixed.py` — 3 passed; statement derivation and the
   by-name refusal, no proof computed.
2. **Slow real crypto:** `tests/test_testnet_inflation_regression.py` — 8 passed in 72.6 s, both
   `[python]` and `[rust]`: a genuine proof over the attacker's lying statement is refused, an honest
   spend still verifies.
3. **Differential:** the forged statement goes through both verifiers
   (`test_the_two_verifiers_agree_that_a_forged_input_value_is_refused`), and the Rust boundary rejects
   a non-constant class component.
4. **Mutation:** the P0-1 audit replaced `chain.T.value_bound(spend, note_values)` with `spend` and the
   same tests **failed** (`2 passed` → `2 failed`, `DID NOT RAISE ChainError`). That makes the test
   evidence rather than decoration.
5. **Docs gate:** the figure checks confirm 23,296 / 23,808 / protocol 3 / envelope 6 stay consistent
   with the code.
6. **Independent vectors:** **none** cover the proof system — the JavaScript implementations stop at
   the hashing, wire and arithmetic layers.

Honest conclusion: the claim is a well-evidenced **regression property** of the shipped code, not a
proof of value binding (that is L1/L2 conditional on A3, as Lesson 37 reads). The counts add up:
$2{,}622 = 2{,}477 + 145$; $38+48+46 = 132$ independent vector checks.

## Exercises

1. Run `python -m pytest --collect-only -q` and confirm 2,622; then with `-m "not slow"` and
   `-m "slow"` and confirm 2,477/145. Why must the slow tests not be deleted to make CI faster?
2. Explain the difference between a passing test and a *gating* test, using one of the audit's two
   green-under-mutation findings.
3. Run the three Node scripts and report their exact output lines. Which check does the wire script
   say it cannot perform, and why?
4. A test asserts `Chain.append`'s `verify_transactions` default is `False`. What defect does that
   catch, and what could still go wrong that this test cannot see? Relate it to P0-6's lock test.
5. The docs gate exempts "dated records". Explain why that exemption is necessary and how it could be
   abused.
6. Of 69 differential rules, 40 have at least one cross-implementation check. What fraction is that,
   and what would you say if someone claimed "the consensus rules are cross-verified"?
7. Design a test that would be green whether or not a fix exists. The audit gives you two examples
   (a structurally tautological txid agreement; a sequential equal-work tie test). Why are these
   worse than no test?

## Answers

1. Collection counts, not results: 2,622 total, 2,477 not slow, 145 slow. Deleting slow tests would
   make the push gate fast and the proof path unwatched; the project instead schedules the slow suite
   and documents that a PR can merge a proof-path regression the nightly catches (limitation 6.4).
2. A passing test shows the code does what the test asserts. A gating test shows it *stops* being true
   when the fix is removed. The fork-choice module passed identically under the
   `cumulative_work = len(blocks)` mutation because block count ordered its chains the same way; the
   tie test passed with the tie-break removed. Both are decoration for those defects.
3. `hash vectors agree: 38/38 checks across block_hash, canonical, genesis, merkle, note, txid`;
   `wire vectors agree: 48/48 checks across aead, aead_frame, aead_rejection, ed25519,
   handshake_frame, header, header_rejection, hkdf, inventory, inventory_rejection, transcript,
   x25519`, with the printed skip of ML-KEM-768 decapsulation because Node has no ML-KEM API;
   `consensus arithmetic agrees: 46/46 checks across difficulty, emission, guard, median, reward,
   rounding, work`.
4. It catches a fail-open default that would apply peer blocks without verifying transactions. It
   cannot see whether every caller passes the flag — the peer worker's explicit
   `append(block, verify_transactions=True)` needed a source assertion *and* a real-block behavioural
   test. For P0-6 the lock test is a source assertion: a missing short critical section will usually
   still pass a smoke race test because of the GIL and the test's own lock.
5. A number that was true on a date is a record, not a lie, and the vault and review records need to
   keep their history. It can be abused by declaring a document a record so its stale numbers escape
   the gate; the C-17 audit found exactly this, with a line exempting itself via the word "recorded",
   and the exemption was tightened with a probe test.
6. $40/69 \approx 58\%$. The honest sentence is: "40 of 69 registered consensus rules have at least
   one second implementation; Rust covers six fully and three partially; 12 rules are Python-only
   with a stated reason, and no single cross-check proves a rule correct."
7. E.g. `test_the_node_and_the_chain_agree_on_the_id` (the node calls the chain function, so it cannot
   disagree) or the sequential tie test. They are worse than no test because they raise a green count
   and can be cited as evidence; the audit's rule is that such a line should be removed or replaced
   by a pinned vector.

## Where this lives in the code

- `docs/P0-REGRESSION-AUDIT.md` — the mutation audit and its gaps.
- `docs/DIFFERENTIAL.md` — the rule-by-rule differential matrix and its limits.
- `docs/C15-THIRD-IMPLEMENTATION.md` — the three JavaScript implementations and their coverage.
- `tools/spec/hash_vectors.mjs`, `tools/spec/wire_vectors.mjs`, `tools/spec/consensus_math.mjs`.
- `scripts/check_docs_truth.py`, `tests/test_docs_truth.py`.
- `tests/test_differential_rust.py`, `tests/test_value_binding_is_fixed.py`,
  `tests/test_testnet_inflation_regression.py`, `tests/test_p0_regression_gaps.py`,
  `tests/test_c15_mechanised_spec.py`, `tests/test_c15_wire_vectors.py`,
  `tests/test_c15_consensus_math.py`.
- `.github/workflows/ci.yml` and `.github/workflows/docs.yml` — the gate split.
- `pyproject.toml` — the `slow` marker and `addopts = "-ra -n auto"`.

## Checkpoint

1. Which layer would catch a wrong Merkle leaf prefix, and which would not?
2. What does a mutation audit establish that 100% coverage cannot?
3. Why is "Python and Rust agree" weaker than it sounds?
4. What number does the docs gate derive from `PLAN.md`, and why is that check special?
5. State one claim the whole suite cannot prove, in one sentence.
