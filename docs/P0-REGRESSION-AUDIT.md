# P0 regression audit (PLAN G-1)

**Audited:** 2026-12-02, against commit `b5b0ed4` (the HEAD when the audit started).
The experiments whose mutation target lives in `node.py` (P0-2's call site and both
P0-6 experiments) were re-validated at `d520d19` after N-6 landed; verdicts were
identical.

**Question:** for every **closed** P0 item, is there a regression test that would
**FAIL if the fix were reverted**? A test that passes with the fix present is not
evidence; only a test that fails with the fix absent is.

**Verdict:**

- **9 P0 items enumerated: P0-1 … P0-9.** Eight are closed; **P0-7 is open** (its
  own plan text says its 10^9 clause is deliberately unsatisfiable), so **G-1 itself
  cannot be ticked yet regardless of this audit's result**.
- **8 / 8 closed items have at least one regression test that genuinely fails when
  the fix is reverted.** Each was demonstrated by mutation, not by inspection.
- **Three coverage gaps were found and are now closed** with new tests in
  `tests/test_p0_regression_gaps.py`: two in P0-4's named evidence and one in P0-6's.
- **Four gating limitations remain documented, not closed** (section 6): the Rust
  half of P0-1 skips in the only scheduled CI job that would run it; the real-crypto
  tests for P0-1/P0-2 are nightly-only; P0-6's race freedom has no deterministic
  behavioural test; and P0-7 is open.

The method and every result are below so the claims can be re-run or contradicted.

---

## 1. Method

For each closed P0 item:

1. Read the fix's *Evidence* line in `PLAN.md` and the claim it makes, then find the
   test(s) the evidence names, and the test(s) that actually assert the fixed
   behaviour.
2. Run the test **unmutated** — it must pass, or it is not evidence.
3. **Revert the fix** and re-run the same test — it must fail. A revert that leaves
   the test green is a finding, not a pass.
4. Record whether the test is in the fast gate (`pytest -m "not slow"`), the
   scheduled slow job, or can skip on the CI platform.

**How the fix was reverted.** Two mechanisms, chosen by what the test can observe:

- **in-memory monkeypatch**, loaded as a pytest plugin (`-p`), for fixes that are
  runtime calls — nothing on disk is touched;
- **temporary textual edit**, for tests that read source text or parse the AST, and
  for the inline state-root enforcement in `Chain.append`. The byte-identical
  original was kept, restored in a `finally`, and the restored SHA-256 re-checked.

No production file was left modified. No test was marked `xfail`, `skip` or edited
to accommodate the audit. Nothing in the audit ran the full suite.

**Where it ran.** The working tree was being edited by another agent for most of the
audit (N-6), and HEAD moved twice underneath the audit. At one point commit
`a62b4f8` was temporarily un-runnable — `node.py` referenced `p2p.PeerStore` while
the committed `p2p.py` did not yet define it — until `d520d19` committed the pair.
To keep the experiment isolated from in-flight edits, it ran against a `git archive`
snapshot of `b5b0ed4` in a temp directory. That is a *cleaner* target than a moving
working tree, and it is the commit whose test suite the plan's "73 of 160 closed"
status describes. The node.py-dependent mutations were re-run at `d520d19` after N-6
landed (section 8, point 7).

The mutation harness (scratch, not committed) applied each revert, ran the targeted
test, and restored the tree. Its per-experiment results are reproduced in Appendix A.

---

## 2. Summary

| Item | Closed? | Regression test that was mutated | Fails without the fix? | Fast gate? | Note |
|---|---|---|---|---|---|
| P0-1 | yes | `test_testnet_value_binding.py::test_the_chain_derives_the_statement_from_the_ledger_not_from_the_spend` (fast) and `test_testnet_inflation_regression.py::test_the_forgery_is_rejected_by_the_real_verifier` (slow, both backends) | **yes** | fast unit + nightly real-crypto | `[rust]` param skips in CI's slow job (gap 6.1) |
| P0-2 | yes | `test_testnet_integrity.py::test_append_is_fail_closed_by_default` (fast) and `test_testnet_peer_block_verification.py::test_a_peer_block_with_a_bad_proof_is_refused_by_default` (slow) | **yes** | fast source/default + nightly behaviour | peer worker's explicit `verify_transactions=True` gated by source assertion + real-proof behaviour |
| P0-3 | yes | `test_testnet_state_root.py` (two tests) and `test_testnet_merkle.py` | **yes** | fast | three independent mutations, all fail |
| P0-4 | yes | `test_testnet_consensus_work.py::test_cumulative_work_sums_over_blocks_and_targets`; **new** `tests/test_p0_regression_gaps.py::test_a_shorter_chain_with_more_work_is_adopted` and `::test_a_tie_breaks_the_same_way_when_each_node_sees_the_other_unmodified` | **yes** | fast | the module `PLAN.md` names as evidence was **green under both mutants**; gaps 5.1–5.2 |
| P0-5 | yes | `test_testnet_integrity.py` — the four `restart` tests | **yes** | fast | one combined mutation reverting all five persisted fields fails all four |
| P0-6 | yes | `test_testnet_concurrency.py::test_every_mutating_path_holds_the_lock`; **new** `tests/test_p0_regression_gaps.py::test_getchain_snapshots_the_chain_under_the_lock` | **yes** | fast | source assertions; no deterministic behavioural race test (limitation 6.3) |
| P0-7 | **NO** | — | n/a | n/a | open; G-1 blocked by it (gap 6.2) |
| P0-8 | yes | `test_testnet_txid.py::test_the_vector_is_pinned` and `::test_key_order_does_not_change_the_id` | **yes** | fast | Rust clause remains vacuous, as the plan itself states |
| P0-9 | yes | `tests/test_hygiene.py` (all four rules) | **yes** | fast | one injected violation per rule, all four fail |

**Counts: 9 P0 items audited; 8 closed; 8/8 have a test that genuinely fails
without the fix; 3 gaps found and closed; 4 gating limitations documented.**

---

## 3. Item-by-item evidence

Each block gives: the fix being undone, the exact mutation, and the observed
baseline → mutant result. "Pass → fail" means the same test passed unmutated and
failed with the fix reverted.

### P0-1 — bind value to notes (closed)

**Mutation A (fast, in-memory).** `chain.py` refers to the tagged module as `T`, and
`Chain._check_spend` ends with
`if not bool(self.verify(self.parameters, T.value_bound(spend, note_values)))`.
The mutation replaces `chain.T` with a proxy whose `value_bound` returns the spend
unchanged — exactly the pre-P0-1 raw-ring verification.

- baseline: `1 passed` — `test_the_chain_derives_the_statement_from_the_ledger_not_from_the_spend`
- mutant: `1 failed` — same test, at the assertion that the statement handed to the
  verifier is the value-adjusted one.

**Mutation B (real cryptography, both backends).** Same mutation, run against
`test_testnet_inflation_regression.py::test_the_forgery_is_rejected_by_the_real_verifier`.

- baseline: `2 passed` (69 s) — **both `[python]` and `[rust]` parametrisations ran
  on this machine** because the Rust binary is built and current.
- mutant: `2 failed` — both parametrisations fail with
  `Failed: DID NOT RAISE ChainError` at the `pytest.raises` around `chain.submit`.
  The 10^9-atom forgery was accepted once the verifier stopped deriving the
  adjusted statement.

This is the item that matters most, and both layers gate it: the fast test proves
the *derivation* is wired, the slow test proves the *consequence* with real proofs.

### P0-2 — verify foreign transactions on every path (closed)

**Mutation A (in-memory).** `Chain.append`/`_apply` defaults set back to
`verify_transactions=False`.

- `test_testnet_integrity.py::test_append_is_fail_closed_by_default`:
  pass → fail (`assert False is True` on the parameter default).
- `test_testnet_peer_block_verification.py::test_a_peer_block_with_a_bad_proof_is_refused_by_default`:
  pass (66 s) → fail (`DID NOT RAISE ChainError`).

**Mutation B (tree edit, the historical defect as one change).** `append` default
False **and** the peer worker's
`self.chain.append(block, verify_transactions=True)` changed to
`self.chain.append(block)`.

- source assertions `test_a_peer_block_is_appended_with_verification` and
  `test_a_peer_block_is_applied_under_the_lock`: pass → fail (the literal call is
  gone from the worker's source).
- behavioural `test_testnet_consensus_real_proofs.py::test_a_block_with_a_bad_proof_is_refused_not_adopted`
  (real proofs, real authenticated p2p transport, Rust backend): pass → fail, with
  the node logging `block.accepted` for the bad block.

The behaviour test is nightly-only and the source assertion is what the push gate
runs; together they cover both the default and the call site.

### P0-3 — commit the header to its contents (closed)

Three mutations, one per clause:

| Reverted | Test | Baseline → mutant |
|---|---|---|
| `Block.transaction_root()` returns a digest of the transaction **count** | `test_testnet_state_root.py::test_two_blocks_with_different_spends_never_share_a_hash` + `test_testnet_integrity.py::test_the_block_hash_commits_to_the_transactions` | 2 passed → 2 failed |
| the state-root comparison **and** the empty-root refusal are removed from `Chain.append` | `test_testnet_state_root.py::test_a_block_with_a_wrong_state_root_is_rejected_and_the_chain_is_unchanged` | pass → fail (`DID NOT RAISE ChainError`) |
| odd Merkle nodes are **duplicated** instead of promoted | `test_testnet_merkle.py::test_promotion_does_not_admit_a_duplicate_last_ambiguity` | pass → fail (the `[a,b,c]` and `[a,b,c,c]` roots collide) |

### P0-4 — fork choice by cumulative work (closed; two evidence gaps)

**Mutation A.** `Chain.cumulative_work()` returns `len(self.blocks)` — the defect
the item exists to fix ("work was block count").

| Test | Baseline → mutant | Verdict |
|---|---|---|
| `test_testnet_consensus_work.py::test_cumulative_work_sums_over_blocks_and_targets` | pass → fail | **gates the fix** |
| `tests/test_testnet_fork_choice.py` — the module `PLAN.md` names as P0-4's evidence | **3 passed → 3 passed** | **does not gate it** — every branch in that module mines at the same target, so block count orders them identically |
| new `test_a_shorter_chain_with_more_work_is_adopted` | pass → fail | gates it at the node level (see gap 5.1) |

**Mutation B.** The exact-work tie is no longer broken by the lower tip hash
(`if not remote_tip or remote_tip >= local_tip` → `if not remote_tip`, in both the
advertised-work and measured-work comparisons).

| Test | Baseline → mutant | Verdict |
|---|---|---|
| `test_testnet_fork_choice.py::test_equal_work_ties_break_the_same_way_on_both_nodes` | **pass → pass** | **does not gate the tie-break direction** — it syncs sequentially, so the second node compares against a chain the first has already adopted (gap 5.2) |
| new `test_a_tie_breaks_the_same_way_when_each_node_sees_the_other_unmodified` | pass → fail | gates it: each node is compared against an independent copy of the other's unchanged branch |

A single earlier run of the fork-choice module under mutation A showed one failure
of the 100-block test that did not reproduce in two clean re-runs (3 passed each).
It is recorded as flakiness noise, not as mutation evidence.

### P0-5 — persist all consensus state (closed)

**Mutation (in-memory).** The store stops writing `minted`, the per-block `target`
and `coinbase`, the `immature` map and the `treasury` map: `_state_meta` drops
`minted`, `_block_row` substitutes the genesis target and an empty coinbase,
`_insert_immature`/`_insert_treasury` become no-ops.

All four restart tests fail, one per persisted field:

- `test_a_restart_does_not_reset_the_supply_cap` — minted resets to 0;
- `test_a_restart_does_not_reset_the_difficulty` — target history is lost, so
  `next_target()` diverges;
- `test_a_restart_keeps_coinbase_addresses_and_maturity` — coinbase keys blanked,
  immature/treasury maps empty;
- `test_an_immature_reward_still_matures_after_a_restart` — pre-restart rewards no
  longer mature.

Baseline: `4 passed`; mutant: `4 failed`.

### P0-6 — single-writer node (closed; one evidence gap)

**Mutation A (tree edit).** The `with self.lock:` is removed from
`Node._verify_tx_work` (replaced with a no-op `if True:` at the same indentation).

- `test_testnet_concurrency.py::test_every_mutating_path_holds_the_lock`:
  pass → fail with `_verify_tx_work mutates the chain without the lock`.

**Mutation B (tree edit).** The `with self.lock:` is removed from the `getchain`
branch of `Node.handle_p2p`, which is where the chain slice for a peer reply is
copied.

- **new** `test_getchain_snapshots_the_chain_under_the_lock`: pass → fail with
  "the getchain branch reads the chain without node.lock" (gap 5.3).
- No pre-existing test failed. This clause of P0-6's evidence line
  ("peer append, `getchain`, mining and submission all hold the one lock") was
  **not** actually asserted anywhere.

### P0-7 — ledger-wide conservation invariant (**open**)

Not auditable as a closed item: it is unticked in `PLAN.md`, and its own text says
the "10⁹ test trips the invariant" clause is deliberately asserted **false**
because the conservation identity cannot catch an internally balanced lie. Its
partial work has fast tests (`tests/test_testnet_conservation.py`, 8 tests), and the
boundary test `test_the_forgery_does_NOT_trip_this_invariant` is honest about what
the identity cannot see. **But no regression test can close P0-7, because P0-7 is
not closed.** G-1 therefore remains unticked after this audit.

### P0-8 — one canonical transaction id (closed)

**Mutation (in-memory).** `chain.canonical_payload` goes back to `str(payload)` (the
defect: `str(dict)` depends on insertion order, and the encoder was not the same one
the mempool key used).

- `test_testnet_txid.py::test_the_vector_is_pinned`: pass → fail (canonical bytes
  and the pinned id both change).
- `test_testnet_txid.py::test_key_order_does_not_change_the_id`: pass → fail.
- `test_nested_key_order_does_not_change_the_id` was not run in the mutation batch;
  the pinned vector is the stronger gate and it failed, so the encoder change is
  caught regardless.

Note: `test_the_node_and_the_chain_agree_on_the_id` is structurally tautological
(`node.transaction_key` calls `chain.transaction_id` by construction); the pinned
vector, not that test, is what would catch a regression. That is not a gap because
the pinned vector exists, but the weak test should not be mistaken for independent
evidence.

### P0-9 — purge debug and dead code from the verifier (closed)

**Mutation (tree edit).** One block appended to
`radix_core/candidate_b/lattice/setmembership.py` re-introduces, together:

- a bare `print(...)` outside a `__main__` guard,
- a `RADIX_DEBUG_VERIFY` environment variable name,
- a function defined twice,
- a statement after `return`.

Baseline: `4 passed`; mutant: `4 failed` — every one of the four hygiene rules
fired, including the specific duplicate/unreachable rule the item was about.

---

## 4. Are the tests in the gate that runs?

CI (`.github/workflows/ci.yml`, read at audit time):

- **push / PR:** `pytest -q -m "not slow"` on Python 3.11, 3.12 and 3.13, Ubuntu.
- **scheduled / manual:** `pytest -q -m "slow"` on Python 3.12, **no Rust build**.
- **rust job:** `cargo build` then `pytest tests/test_testnet_rust_backend.py` only.

| P0 | Fast gate runs it? | Scheduled slow job? | Platform skip |
|---|---|---|---|
| P0-1 | yes — the derivation unit test | yes — `[python]`; **`[rust]` skips** (no binary built) | `[rust]` skipped unless `proof_rust` is built and current |
| P0-2 | yes — default + call-site source assertions | yes — real-block behaviour | none |
| P0-3 | yes | n/a | none |
| P0-4 | yes (after this audit; `test_testnet_consensus_work.py` and the new tests) | n/a | none |
| P0-5 | yes | n/a | none |
| P0-6 | yes (source assertions + new test) | n/a | none |
| P0-8 | yes | n/a | none |
| P0-9 | yes | n/a | none |

No P0-named test skips on this audit platform (Windows): the Rust binary was built
and current, so the `[rust]` parametrisation ran.

---

## 5. Gaps found and **closed** (new tests)

All three new tests live in `tests/test_p0_regression_gaps.py`; the module is fast,
has no skips, and each test was verified to fail under the corresponding mutation and
to pass unmutated (section 3 and Appendix A).

### 5.1 P0-4: the named evidence cannot tell work from block count

`PLAN.md` cites `tests/test_testnet_fork_choice.py` as P0-4's evidence, but every
chain in that module is mined at the same target, so "120 blocks" and "more work"
order the two branches the same way. With `cumulative_work` reverted to
`len(self.blocks)`, the whole module still passes (3 passed). The work-vs-count rule
was gated only by an arithmetic assertion in `test_testnet_consensus_work.py`, never
by `Node.sync_from`.

**New test:** `test_a_shorter_chain_with_more_work_is_adopted` builds a 10-block
branch mined 1 s apart (target halves each block, so work grows) and a 20-block
branch mined at the 120 s interval, asserts the shorter branch carries more work,
and requires `Node.sync_from` to adopt it in both directions. Under the
`len(blocks)` mutant the heavier peer advertises 10 blocks against 20 and is refused
before anything is fetched — the test fails at the first assertion. Regression
strength: it is a node-level behaviour, not an arithmetic identity.

### 5.2 P0-4: the tie-break test does not test the tie-break

`test_equal_work_ties_break_the_same_way_on_both_nodes` syncs sequentially: after
the first node adopts, the second compares against a chain the first has already
adopted. Removing the "lower tip hash wins" rule entirely (both sides always
adopt) leaves it green — the dangerous outcome in a real network is two nodes
adopting each other's chains concurrently and staying split, and this test cannot
see that shape.

**New test:** `test_a_tie_breaks_the_same_way_when_each_node_sees_the_other_unmodified`
re-mines independent copies of both branches and compares each node against an
unmodified copy of the other. It asserts the direction explicitly: only the node on
the higher tip adopts, both end on the lower tip hash. It fails under the
always-adopt mutant and passes unmutated.

### 5.3 P0-6: `getchain` locking is claimed but untested

The P0-6 evidence line says the one lock covers "peer append, `getchain`, mining and
submission". The test asserts the lock on `_verify_block_work`, `_verify_tx_work`,
`submit_raw` and `mine` — **not** on `handle_p2p`'s `getchain` branch, where the
chain slice for a peer reply is copied under `node.lock`. Deleting that `with
self.lock:` leaves the suite green.

**New test:** `test_getchain_snapshots_the_chain_under_the_lock` asserts the lock is
present in the `getchain` branch *and* that the snapshot copy happens after the lock
is taken. It fails when the lock is removed.

---

## 6. Gaps found and **not closed** (documented)

### 6.1 P0-1's "both backends" clause is not gated in CI

P0-1's *done when* requires the forgery to be rejected "in both proof backends".
The test parametrises `[python]` and `[rust]`, and the Rust parameter skips when the
binary is absent or stale. In CI:

- the scheduled slow job runs the module but **does not build Rust**, so `[rust]`
  is skipped there;
- the rust job builds the binaries but runs only `tests/test_testnet_rust_backend.py`,
  which checks the prover/verifier seam, not the P0-1 forgery.

On a machine with the binary built (this audit machine) both parametrisations ran
and both failed under mutation, so the *test* is sound; the *gate* is incomplete.
Closing this needs a CI change (build Rust in the slow job, or add the inflation
module to the rust job) — outside this audit's write scope. Until then, a rust-only
regression in value binding could ship without a red CI run.

### 6.2 P0-7 is open, so G-1 cannot be ticked

No regression test can close G-1 while an item in the family is unticked. P0-7's own
text records that one of its clauses is deliberately impossible; the remaining
question is a plan/decision question (close or amend P0-7), not a test question.

### 6.3 P0-6's race freedom has no deterministic behavioural test

The deterministic gate for P0-6 is source inspection: the test reads the source of
the four mutating paths and asserts each holds `node.lock`. The behavioural tests
(`test_a_concurrent_reader_and_miner_do_not_tear`,
`test_http_readers_survive_concurrent_mining`) are smoke tests: they can catch a
gross corruption, but a missing lock on a short critical section will usually pass
because the GIL and the test's own `with node.lock:` blocks hide the window. This
audit did not find a way to make a race fail deterministically, and does not claim
one. The source assertion is the gate; that is a weaker form of evidence than a
behavioural failure, and it is stated rather than dressed up.

### 6.4 Two real-crypto P0 tests are nightly-only

P0-1's real-verifier test and P0-2's real-signed-block test are marked `slow`; the
push gate runs `-m "not slow"`. They gate the scheduled nightly job, not a PR. The
fast tests that shadow them (statement derivation; fail-closed default and call-site
assertions) are real gates, but a PR can merge a proof-path regression that only the
nightly catches. This is a deliberate trade in the project (a 90-minute push gate
gets ignored) and is recorded here so nobody mistakes "fast suite green" for
"proof path green".

---

## 7. Secondary: security-fix claims outside the P0 family

The same method was applied to a **bounded sample** of closed non-P0 items whose
Evidence line claims a security fix. This is not exhaustive; see 7.2.

### 7.1 Sampled items

| Item | Reverted | Regression test | Baseline → mutant | Fast gate? |
|---|---|---|---|---|
| **C-12** | `radix_core/candidate_b/lattice/tag.py` recreated in the launch tree | `test_tag_is_withdrawn.py::test_the_withdrawn_module_is_out_of_the_launch_tree` | pass → fail (`is_file()` true) | yes |
| **A-2** | every bind address treated as loopback (`node.is_loopback_bind` always True) | `test_testnet_rpc_send_binding.py::test_a_non_loopback_bind_address_disables_the_route` (9 parametrisations) | 9 passed → 9 failed | yes |
| **C-11** | `decode_bounded` silently zero-pads a short buffer again instead of refusing it | `test_proof_fuzz.py::test_truncated_bounded_response_is_refused_not_zero_padded` | pass → fail (`DID NOT RAISE`) | yes |
| **S-05 / N-4** | `relay_tx` no longer builds its peer through the one authenticated helper | `test_testnet_consensus_work.py::test_relay_authenticates_like_everything_else` | pass → fail (source assertion) | yes |

All four have a test that fails when the fix is reverted.

### 7.2 Security-fix claims not audited this pass

A keyword scan of `PLAN.md` finds roughly thirty closed items whose Evidence
paragraphs claim a security or safety fix (for example `L-4` time-warp/D13,
`L-8` proof-of-burn, `L-11` adversarial consensus, `C-8` stealth leak, `C-9` address
checksum, `C-13` proof budget, `C-17` structural cryptanalysis, `N-2` peer identity,
`N-8` DoS, `N-10` sync, `N-11` memory bound, `N-12` wire spec, `W-3` keystore,
`W-5` watch-only, `A-3` explorer privacy, `T-1` consensus matrix, `T-6` chaos).
Auditing all by mutation is a multi-session job. **They are not verified by this
audit and must not be read as green.** The three failure shapes this project has
hit before (a test that checks a field *name*, an `xfail` that never runs the
attack, a suite that skips on the CI platform) are exactly the shapes that a
mutation check catches, so this list is the recommended next pass.

Two of them deserve a specific note because the plan itself already records the
weakness:

- **T-4 / F2** — the differential suite claims the F2 malleability fix; the fix
  touched `chain.py` and the differential matrix. Its regression test is the
  differential rule check, not a pinned vector, and was not audited.
- **L-4 / D13** — the time-warp fix has a dedicated review test file; it is the most
  recent security fix in the tree and was not audited here.

---

## 8. What this audit could **not** verify

1. **CI as executed.** CI was read, not run. The CI findings (6.1, 6.4) are from the
   workflow definitions; a real scheduled run could differ (e.g. a cached Rust
   binary in some environment).
2. **The Rust half of P0-1 on CI.** Demonstrated on this machine with a built
   binary; whether a given CI runner has one is outside the repository.
3. **Absence of races (P0-6).** No deterministic behavioural test exists; the audit
   can only show the source-level gate is load-bearing (6.3).
4. **The full test suite.** Only the audited tests were run, per the constraint that
   other agents were active. A new test could in principle collide with an
   unrelated fixture; the three new tests are module-isolated and fast.
5. **P0-7** — open, so untestable as a closed item.
6. **Non-P0 security claims** — only the four-item sample in section 7 was
   mutation-tested; the list in 7.2 is explicitly unverified.
7. **The commit `d520d19` re-validation** covered only the experiments whose target
   is `node.py` (P0-2's call site and both P0-6 experiments). The rest were run
   against `b5b0ed4`. Of the files those mutations touch, `chain.py`, `merkle.py`,
   `value_binding.py`, `setmembership.py` and the P0-5 store writer functions are
   unchanged between the two commits; the only `store.py` change in that range is a
   new genesis-mismatch refusal in `_plan_write` (X-2), which does not touch the five
   persisted fields or their writers. The N-6/X-2 work did change `node.py`, `p2p.py`
   and added discovery/genesis tests, which is why the node.py-dependent experiments
   were re-run.

---

## 9. Reproduction

The three new tests:

```
python -m pytest -q -n 0 tests/test_p0_regression_gaps.py
```

The mutations are small enough to re-apply by hand. Each experiment is: run the
test unmutated (must pass), apply the revert below, re-run (must fail), undo.

| Item | Revert (in memory unless marked *edit*) |
|---|---|
| P0-1 | make `chain.T.value_bound(spend, note_values)` return `spend` |
| P0-2 (default) | `Chain.append`/`Chain._apply` default `verify_transactions=False` |
| P0-2 (call site, *edit*) | write `self.chain.append(block)` in `_verify_block_work`; change the `append` default to `False` |
| P0-3 (header) | `Block.transaction_root()` returns a digest of `len(self.transactions)` |
| P0-3 (state root, *edit*) | delete the two state-root checks in `Chain.append` |
| P0-3 (Merkle, *edit*) | in `merkle.root`, append `_parent(level[-1], level[-1])` for the odd node |
| P0-4 (work) | `Chain.cumulative_work()` returns `len(self.blocks)` |
| P0-4 (tie, *edit*) | replace both `if not remote_tip or remote_tip >= local_tip:` with `if not remote_tip:` |
| P0-5 | drop `minted` from `_state_meta`; write genesis target/empty coinbase in `_block_row`; no-op `_insert_immature`/`_insert_treasury` |
| P0-6 (worker, *edit*) | replace `with self.lock:` in `_verify_tx_work` with `if True:` |
| P0-6 (getchain, *edit*) | replace the `with self.lock:` in `handle_p2p`'s getchain branch with `if True:` |
| P0-8 | `chain.canonical_payload = lambda payload: str(payload).encode()` |
| P0-9 (*edit*) | append a print, a `RADIX_DEBUG_VERIFY` name, a duplicate function and an unreachable statement to `setmembership.py` |
| C-12 | create `radix_core/candidate_b/lattice/tag.py` |
| A-2 | `node.is_loopback_bind = lambda host: True` |
| C-11 | pad short input to the expected length before calling the real `decode_bounded` |
| S-05 | make `inspect.getsource(Node.relay_tx)` contain no `self._peer(` |

`*edit*` mutations were applied to a `git archive` copy of the commit, restored in a
`finally`, and the restored file hash checked. The new tests' source is plain Python
with no harness dependency.

---

## Appendix A — full experiment results

Every row: the test was run unmutated (must pass) and with the fix reverted (must
fail, except where marked "expected green" to demonstrate a gap).

| # | Item | Mutation | Unmutated | Mutated | Restored |
|---|---|---|---|---|---|
| 1 | P0-1 | raw-ring statement (fast) | 1 passed | 1 failed | n/a |
| 2 | P0-1 | raw-ring statement, real proofs, both backends | 2 passed (69 s) | 2 failed | n/a |
| 3 | P0-2 | verify_transactions default False | 1 passed | 1 failed | n/a |
| 4 | P0-2 | default False, real signed block | 1 passed (66 s) | 1 failed | n/a |
| 5 | P0-2 | default False + peer worker omits flag | 2 passed + 1 passed | 2 failed + 1 failed | SHA-256 verified |
| 6 | P0-3 | header commits to tx count | 2 passed | 2 failed | n/a |
| 7 | P0-3 | state-root enforcement removed | 1 passed | 1 failed | SHA-256 verified |
| 8 | P0-3 | Merkle odd node duplicated | 1 passed | 1 failed | SHA-256 verified |
| 9 | P0-4 | cumulative_work = block count — consensus_work test | 1 passed | 1 failed | n/a |
| 10 | P0-4 | cumulative_work = block count — **named fork_choice module** | 3 passed | **3 passed (gap)** | n/a |
| 11 | P0-4 | cumulative_work = block count — new shorter-chain test | 1 passed | 1 failed | n/a |
| 12 | P0-4 | tie-break removed — **existing tie test** | 1 passed | **1 passed (gap)** | SHA-256 verified |
| 13 | P0-4 | tie-break removed — new independent-copy test | 1 passed | 1 failed | SHA-256 verified |
| 14 | P0-5 | five persisted fields dropped | 4 passed | 4 failed | n/a |
| 15 | P0-6 | `_verify_tx_work` lock removed | 1 passed | 1 failed | SHA-256 verified |
| 16 | P0-6 | `getchain` lock removed — new test | 1 passed | 1 failed | SHA-256 verified |
| 17 | P0-8 | canonical_payload = str(payload) | 2 passed | 2 failed | n/a |
| 18 | P0-9 | print + env var + duplicate + unreachable | 4 passed | 4 failed | SHA-256 verified |
| 19 | C-12 | withdrawn `tag.py` recreated | 1 passed | 1 failed | file removed, verified |
| 20 | A-2 | every bind treated as loopback | 9 passed | 9 failed | n/a |
| 21 | C-11 | truncated response zero-padded | 1 passed | 1 failed | n/a |
| 22 | S-05 | unauthenticated relay call site | 1 passed | 1 failed | n/a |

The two "3 passed / 3 passed" and "1 passed / 1 passed" rows are the audit's findings:
a green count under mutation is exactly what a non-gating test looks like.

## Appendix B — files changed by this audit

- **Added:** `tests/test_p0_regression_gaps.py` — three tests, listed in section 5.
- **Added:** this document.
- **Not changed:** no production file, no existing test, no `PLAN.md`, no CI
  workflow. The temporary mutation edits were confined to a temp snapshot of
  `b5b0ed4`.
