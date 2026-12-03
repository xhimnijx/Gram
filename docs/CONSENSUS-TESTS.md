# Consensus tests: what is stubbed, and what is real

**Status: T-1.** This document is the explicit classification PLAN.md T-1 asks for: every node/chain
test module that substitutes the **verifier** and/or the **signature codec**, and for each one,
whether the substitution could hide a consensus defect. It also records the real-proof adversarial
suite T-1 added (`tests/test_testnet_consensus_real_proofs.py`) and what it costs.

The rule this document exists to make enforceable:

> A test whose **purpose** is a consensus verdict must not stub the verifier. A test whose purpose is
> plumbing -- HTTP routing, persistence, relaying, indexing, difficulty arithmetic -- may stub it as
> a speed seam, but the trade must be written down here rather than discovered by accident.

`tests/test_consensus_tests_matrix.py` reads the matrix below and fails if a stubbed test module is
unclassified, if a classified module no longer stubs, or if the T-1 scenario list drifts from the
tests that actually exist. Adding a stubbed verifier test therefore requires a row here; that is the
point, not bureaucracy.

## How to read the matrix

* **verifier stub** -- the module replaces `Chain.verify` (directly, or through `Chain(verify=...)`
  / checkpoint `restore(verify=...)`) with a lambda, a counter or a predicate.
* **codec stub** -- the module replaces `chain.SIGNATURE_ENCODER` / `SIGNATURE_DECODER`, so
  "signatures" are placeholder objects rather than encoded proofs.
* **could the stub mask a consensus defect?**
  * **No** -- the module's claim is independent of whether a proof verifies. The stub is inert with
    respect to the claim: headers, hashes, accounting, storage, limits, encoding, indices, timing or
    routing never consult the verdict.
  * **Narrow** -- the verdict is adjacent to the claim: the module asserts that the verifier is
    *consulted*, *which statement* it is handed, that a refused item is not relayed, that two
    storage modes agree, etc. The stub is appropriate for that rule, but the module cannot show the
    verdict itself is correct. The row says where real cryptography covers the verdict.
  * **Yes** -- the module's stated claim requires a real verdict and only a stub stands in. T-1
    added the real-proof version; the stubbed test is kept as the cheap structural check.

The signature codec is not the verifier: a codec stub changes where a proof *comes from*, not
whether it is checked. Modules that stub both are marked `verifier+codec` because both seams matter
to a reader -- but the `could mask?` column is about the verifier.

## The matrix

| module | stubbed | could it mask a consensus defect? | why / where the real proof lives |
|---|---|---|---|
| `tests/test_adversarial_consensus.py` | verifier | **No** | Fork-choice/difficulty/timestamp simulations over fabricated headers; no transaction is ever applied, so no verdict arises. |
| `tests/test_chain_tool.py` | verifier | **No** | Backup, restore and integrity tooling; the fixture chain supplies state, no spend is verified. |
| `tests/test_chaos.py` | verifier+codec | **Narrow** | Deep-reorg/partition scenarios apply fabricated txs to measure ledger rebuild; byzantine-peer tests refuse bad headers, targets, state roots and coinbases, which are proof-independent. Real-proof block refusal over the same transport: T-1. |
| `tests/test_consensus_audit2_checkpoint.py` | verifier | **No** | Checkpoint snapshot/restore/replay and tamper refusal; a snapshot is a state claim, not a proof verdict. |
| `tests/test_consensus_audit2_medium.py` | verifier+codec | **Narrow** | Audit regressions *around* the verifier (which statement it is handed, ring distinctness, maturity, coinbase); a targeted predicate stands in for the verdict deliberately. Value-binding/ring-reference real proofs: `test_testnet_value_binding.py`, `test_testnet_ring_key_references.py`, `test_testnet_inflation_regression.py`, T-1. |
| `tests/test_consensus_audit2_mempool.py` | verifier+codec | **Narrow** | Mempool-versus-ledger bookkeeping. A rejecting stub is used where the point is that a refusal must not poison pending tags; the verdict is not the claim. |
| `tests/test_consensus_vectors.py` | verifier | **No** | Reproduces committed header/hash/transaction-id vectors; proof bytes are pinned by the vector files and the proof tests, not decoded here. |
| `tests/test_differential_consensus.py` | verifier | **Narrow** | Rule-registry/differential harness; a verify spy records calls rather than deciding soundness. Cross-implementation proof comparison: `test_differential_rust.py`. |
| `tests/test_ledger_properties.py` | verifier+codec | **Narrow** | Property invariants over fabricated spends. It documents itself that a spend which lies about its input value keeps conservation true, so the stub cannot hide a P0-1 forgery here; that forgery is tested for real in `test_testnet_inflation_regression.py`. |
| `tests/test_s3_index.py` | verifier+codec | **No** | Ring-pool/note-set index contents and order; no verdict is claimed. |
| `tests/test_genesis_publication.py` | verifier | **No** | Genesis identity and hash publication only: it asserts the published hash, the superseded history, and that a node REFUSES to start on a genesis mismatch. No block or transaction verdict is claimed, and the stub only lets a node boot. |
| `tests/test_p0_regression_gaps.py` | verifier | **Narrow** | These are the mutation-derived gap tests from the G-1 audit: a shorter chain with more work is adopted, a tie breaks the same way when neither node sees the other's adoption, and `getchain` snapshots under the lock. Each fails when its fix is reverted, so the stub cannot mask the property under test -- but the proofs are not the subject and are not real here. |
| `tests/test_s1_database.py` | verifier+codec | **Narrow** | Storage only: it asserts the state root, ledger, block hashes and tips are IDENTICAL through the database as through JSON, so the stub cannot mask a consensus difference -- both sides use the same verifier and the claim is store-equivalence, not soundness. One test deliberately does NOT stub: `test_a_real_proof_chain_keeps_its_state_root_through_the_store` builds a genuine SMILE proof with the shipped wallet and verifies it with the node's real verifier. |
| `tests/test_s5_pruning.py` | verifier+codec | **Narrow** | Asserts archival and pruned modes accept/reject identically; both sides use the same verifier, so the claim is mode-equality, not soundness. Pruning never drops proof-relevant state (docs/S-5-PRUNING.md). |
| `tests/test_store_migrations.py` | verifier | **No** | Storage schema versioning and migrations only. |
| `tests/test_testnet_adoption.py` | verifier | **Narrow** | Tests the wiring/default flags of adoption and says so: "a block carrying a bad proof ... needs a real transaction". Real-proof adoption refusal: T-1. |
| `tests/test_testnet_advertised_work.py` | verifier | **No** | Fork choice by measured work; claims are about header work, not spends. |
| `tests/test_testnet_burned_treasury.py` | verifier+codec | **No** | Emission/treasury accounting and RPC wording. |
| `tests/test_testnet_chain.py` | verifier+codec | **Narrow** | Genesis/submit/mine basics. Its "a spend whose signature fails is refused" uses `verify=lambda False`, which tests wiring, not the verdict. Real verdict: `test_testnet_end_to_end.py`, `test_testnet_inflation_regression.py`, T-1. |
| `tests/test_testnet_checkpoint.py` | verifier | **No** | Snapshot round-trip and serialisation; no proof verdict. |
| `tests/test_testnet_coinbase_identity.py` | verifier | **No** | W-2 reward identity (two identical rewards must not collapse); no proofs. |
| `tests/test_testnet_concurrency.py` | verifier | **No** | Locking/torn-read scenarios. The stubbing assignment is `node.verify = ...`, which nothing consults -- the chain's real verifier still runs; it is inert and worth deleting, but it cannot mask anything. |
| `tests/test_testnet_consensus_work.py` | verifier | **No** | Cumulative-work arithmetic and wiring-by-inspection; the stub chain mines empty blocks only. |
| `tests/test_testnet_conservation.py` | verifier | **No** | Accounting identity. The module states explicitly that a balanced forgery does NOT trip conservation (that is why P0-1 exists); real forgery coverage: `test_testnet_inflation_regression.py`. |
| `tests/test_testnet_difficulty.py` | verifier | **No** | LWMA/target/clamp arithmetic only. |
| `tests/test_testnet_difficulty_review.py` | verifier | **No** | Review pins after D13: equality against the fixed reference, honest-dynamics no-op/before-after, and the time-warp attack neutralised with guard attribution (sanitisation + solve clamp); arithmetic only. |
| `tests/test_testnet_dos_hardening.py` | verifier+codec | **Narrow** | Queue bounds, per-peer CPU budgets, "a rejected peer block is never relayed". The refusal there is a fork, not a proof; the no-relay property is independent of *why* the block was refused. Real-proof refusal + non-adoption over the transport: T-1. |
| `tests/test_testnet_finality.py` | verifier | **No** | Finality depth and conflict rules, height-based. |
| `tests/test_testnet_fork_choice.py` | verifier | **No** | Work-based fork choice; empty blocks only. |
| `tests/test_testnet_genesis_burn.py` | verifier | **No** | The load-bearing burn test uses the **real** verifier; the stub is in the control test, which then calls the real `T.verify_tagged_spend` directly, so the chain stub is never consulted. |
| `tests/test_testnet_gossip.py` | verifier+codec | **Narrow** | Inventory relay, dedup, mempool sync. The verifier is used as an accept/reject knob and call counter; the claim is relay behaviour. Real-proof relay refusal: T-1. |
| `tests/test_testnet_integrity.py` | verifier | **No** | Header/transaction-root commitments; the "a peer block is appended with verification" check is by **source inspection** of the call site (`_verify_block_work`), and the restart tests use empty blocks, so no verdict is exercised or claimed. Real-proof verdict over the transport: T-1. |
| `tests/test_testnet_limits.py` | verifier | **No** | Block size/count/proof-byte limits; proof bytes are measured from the envelope, never decoded. |
| `tests/test_testnet_multi_input.py` | verifier+codec | **Narrow** | Fast parts are selection/structure/limit checks. W-1's real-crypto tests are `slow` in the same module and run under **both** backends (`test_a_two_input_spend_is_proven_and_verified_with_real_cryptography`, `test_an_honest_input_cannot_carry_a_forged_one`). The node adds no spend-shape rule -- `_admit_transaction_locked` delegates to `Chain.submit` -- so there is no separate node-level multi-input gap. |
| `tests/test_testnet_node.py` | verifier+codec | **Narrow** | The HTTP surface through a real socket: routing, status, persistence, logging. Its one mining test uses the stub. Real crypto end to end: `test_testnet_end_to_end.py`; real-proof block over the node transport: T-1. |
| `tests/test_testnet_ordering.py` | verifier | **No** | Block determinism: content order and transaction root, no verdict. |
| `tests/test_testnet_peer_block_verification.py` | verifier | **Narrow** | Builds a **real** spend but replaces the verifier with `lambda False` on purpose: the claim is that `Chain.append` consults the verifier by default, not that the verdict is right. The real-proof version of its headline ("a peer block with a bad proof is refused") is T-1. |
| `tests/test_testnet_peer_dos.py` | verifier+codec | **Narrow** | Verification-budget accounting with counting verifiers; whether work is charged is the claim, not whether a proof passes. |
| `tests/test_testnet_rbf.py` | verifier+codec | **Narrow** | Replacement policy: same tags, higher fee, same inputs. The replacement's own proof is never produced for real here; the proof path is the ordinary spend path, which T-1 covers. |
| `tests/test_testnet_rewards.py` | verifier | **No** | Emission, treasury slice and coinbase maturity arithmetic. |
| `tests/test_testnet_ring_key_references.py` | verifier+codec | **Narrow** | S-4 reproduction with a ring-binding predicate (the stub checks that the right ring reached it); the module's last test, `test_a_real_proof_survives_the_pool_reordering`, uses a real proof and the real verifier. Node-level decoy substitution: T-1. |
| `tests/test_testnet_ring_rng.py` | verifier | **No** | Ring sampling and RNG independence; no verdict. |
| `tests/test_testnet_signed_checkpoints.py` | verifier | **No** | Signed-checkpoint policy; signature policy, not spend proofs. |
| `tests/test_testnet_state_root.py` | verifier | **No** | Header state-root commitment; tamper refusal is proof-independent. |
| `tests/test_testnet_stealth.py` | verifier | **No** | C-8 meta-address/one-time-addressing rules, no spend verdict. |
| `tests/test_testnet_stealth_wire.py` | verifier+codec | **No** | Note encoding and signed-message framing; no verdict claim. |
| `tests/test_testnet_supply_cap.py` | verifier | **No** | Emission-cap arithmetic. |
| `tests/test_testnet_sync_redesign.py` | verifier | **Narrow** | Headers-first sync bounds and state-root refusal; fabricated chains are used only for tests that are **never adopted**. Real-proof chain refusal: T-1's adoption test. |
| `tests/test_testnet_timestamps_and_replay.py` | verifier | **No** | Median-time-past, drift window and replay domains; timestamps only. |
| `tests/test_testnet_two_nodes.py` | verifier | **Narrow** | Block propagation over real sockets, with the verifier stubbed -- so a block carrying a bad proof would pass this module. Real-proof block path over a real transport: T-1. |
| `tests/test_testnet_txid.py` | verifier | **No** | Canonical transaction id; the verifier stub only controls whether a submission is admitted while the id is inspected. |
| `tests/test_testnet_validation.py` | verifier | **No** | Block-validation rules that run before verification (coinbase shape, version, limits, duplicate transactions). |
| `tests/test_testnet_value_binding.py` | verifier+codec | **Narrow** | Fast P0-1 machinery: the shift, the adjustment rule, and *which statement* the chain hands the verifier (captured by a pass-through predicate). The real-proof rejection is `test_testnet_inflation_regression.py` (chain) and T-1 (node, block and adoption paths). |
| `tests/test_testnet_versioning.py` | verifier | **No** | Protocol version and activation-height rules. |
| `tests/test_testnet_wallet_recovery.py` | verifier | **No** | Recovery-phrase checks; no verdict. |
| `tests/test_testnet_watch_only.py` | verifier | **No** | W-5 watch-only scanning/reporting; no spending proofs. |
| `tests/test_packaging.py` | verifier | **No** | Packaging, systemd, Docker and the upgrade/rollback path. It asserts that an install starts and that a chain survives an upgrade; no block, transaction or proof verdict is claimed, and the stub only lets a node boot. |
| `tests/test_s8_disk_full.py` | verifier+codec | **Narrow** | The disk-full degraded mode: persist raises ENOSPC, mining is refused, reads keep serving, status reports it, and the flag clears on a later successful save. It stubs the verifier only to build nodes cheaply; the properties are about storage failure handling, not about any transaction or proof verdict, so a stub cannot mask a consensus defect here. |

Two helper files outside the test glob carry the same seam and are used by the modules above:
`tests/explorer_support.py` (node with a stub verifier for explorer views) and
`tests/bench_watch_only_scan.py` (a benchmark, not a gate). They do not run as tests; the modules
that consume them are classified above.

The matrix currently has 53 rows: 34 **No** and 19 **Narrow**, none **Yes**. That is a real finding,
not an omission: reading each module against what it claims, the only modules whose headline touched
a verdict (`test_testnet_peer_block_verification.py`, `test_testnet_adoption.py`,
`test_testnet_integrity.py`, `test_testnet_two_nodes.py`) were each deliberately testing the seam --
"is the verifier consulted?" -- rather than the verdict, and T-1 added the verdict where the block
transport was otherwise untested. "Yes" is kept in the vocabulary for the case a reader must not
mistake: a test that asserts *a spend is refused* on the strength of proof material while stubbing
the verifier is **Yes**, and its stub is masking the consensus claim, not merely accelerating a
plumbing test.

Modules with **no** verifier stub and real cryptography today: `tests/test_testnet_end_to_end.py`,
`tests/test_testnet_inflation_regression.py`, `tests/test_testnet_multi_input.py` (slow half),
`tests/test_testnet_ring_key_references.py` (slow half), `tests/test_testnet_stealth_end_to_end.py`,
`tests/test_testnet_faucet.py` (real-proof tests skip if the Rust backend is unbuilt),
`tests/test_differential_rust.py` and `tests/test_testnet_rust_backend.py`.

## T-1: the real-proof adversarial suite

`tests/test_testnet_consensus_real_proofs.py` (slow) closes the gap the matrix marks **Narrow** for
the block/adoption transport paths. `tests/test_chaos.py`'s own docstring already tells its reader
that "the slow T-1 suite covers verification itself"; this is that suite. It generates two real
proofs once in a module-scoped fixture -- one honest spend built by the shipped wallet, and one
**genuine** proof of the P0-1 forgery built the pre-P0-1 way (the prover really signs the lie, so the
refusal can only be the value binding) -- and then drives every attack at a node over the real
authenticated p2p transport. Each negative asserts the specific refusal reason, that the chain
fingerprint is unchanged, that the node still serves, and that the honest version of the same block
is ACCEPTED by the same node over the same path (`refuse_then_accept`).

| attack | rule the node must refuse with | test |
|---|---|---|
| honest control (accepted) | none -- the real proof must verify and the block must apply | `tests/test_testnet_consensus_real_proofs.py::test_the_honest_real_spend_is_accepted_over_the_real_transport` |
| tampered signed message ("bad proof") | the real verifier: "the ring signature does not verify" | `tests/test_testnet_consensus_real_proofs.py::test_a_block_with_a_bad_proof_is_refused_not_adopted` |
| forged input value (P0-1) | the value-bound statement, via the real verifier | `tests/test_testnet_consensus_real_proofs.py::test_a_block_that_forges_its_input_value_is_refused` |
| substituted decoy (S-4) | the real verifier: the proof binds the keys | `tests/test_testnet_consensus_real_proofs.py::test_a_block_that_substitutes_a_decoy_is_refused` |
| duplicate tag | "double spend: this tag has already been used" | `tests/test_testnet_consensus_real_proofs.py::test_a_block_spending_one_tag_twice_is_refused` |
| wrong anchor | "the spend is anchored to a different block" | `tests/test_testnet_consensus_real_proofs.py::test_a_block_anchored_to_a_different_block_is_refused` |
| forged transaction over the tx relay path | the real verifier, and the mempool stays empty | `tests/test_testnet_consensus_real_proofs.py::test_a_relayed_forged_transaction_is_refused_and_the_honest_one_admitted` |
| forged / invalid-proof spend inside a heavier peer chain (sync adoption) | `Chain.rebuild` verifies the peer's transactions: "does not validate" | `tests/test_testnet_consensus_real_proofs.py::test_a_peer_chain_carrying_a_forged_spend_is_not_adopted` |

**Are the negatives load-bearing?** A negative test that refuses for the wrong reason would be
worse than none, so the suite was mutation-tested by patching the *node* with the defect each test
is supposed to catch (an experiment, not a committed test):

* `node.chain.verify = lambda *a, **k: True` (a node that never checks a proof): the tampered-message,
  forged-value and substituted-decoy blocks are **accepted**, height 1. The suite fails.
* `chain.append` forced to `verify_transactions=False` (the S-02 defect): the wrong-anchor block is
  also **accepted**, and so are the three proof attacks. The suite fails.
* duplicate-tag block: refused by the honest node with "double spend"; a node whose tag *check* is
  skipped but whose tag *set* still records accepts it; a node whose tag set never records refuses it
  by the **state root** instead -- a different reason, which the test's `match=` rejects. The
  duplicate block is otherwise fully valid (balanced, correct state root) precisely so the tag rule
  is the only thing that can accept-or-refuse it on the honest path.

Observed on the reference machine (Rust backend, 2026-12-02), one line per attack:

```
bad proof (tampered message)                           -> the ring signature does not verify
forged input value (P0-1, genuine proof over the lie)  -> the ring signature does not verify
substituted decoy (S-4)                                -> the ring signature does not verify
duplicate tag                                          -> double spend: this tag has already been used
wrong anchor                                           -> the spend is anchored to a different block
    each: fingerprint unchanged; node still serving at height 0; honest block accepted on the same node
adoption of forged chain                               -> the peer's chain does not validate: the ring signature does not verify
    (the same refusal is asserted for a peer chain carrying the tampered-message block)
    honest chain adopted through the same path: True, height 1
```

**Economics.** The proof material is generated once per module (`world` fixture) and shared. The
backend is Rust when `rust_backend.available()` is true (the binary exists and is not older than its
sources), otherwise the Python reference implementation: the scheduled CI job that runs `-m slow`
does not build Rust, and a module that skipped there would pass without testing anything. Blocks are
mined at `chain.MAX_TARGET` (the regtest seam `tests/test_chaos.py` already uses) because the real
genesis target would put ~2^14 nonce attempts, each re-hashing a 57 KB transaction root, in front of
every attack -- measured 11.5 s per block. Difficulty has its own modules; every other header rule
and the proof rules stay at their real values.

Measured cost on the reference machine (2026-12-02, 8 tests, one module):

| backend | proof build | proof verify | module wall time |
|---|---|---|---|
| Rust | 0.6 s | 0.4 s | **15.6 s** (13-16 s across runs) |
| Python reference | 37.7 s | 12.5 s | **182 s** (measured by forcing the fallback: `RADIX_PROVE_BIN` pointed at a non-existent binary) |

The Python column is the conservative case CI actually gets; it is the price of not skipping. The
fast suite gains only the matrix gate below (about 2 s, dominated by parsing every test module).

## What still has no real-proof coverage

Named rather than implied, so a later reader does not over-read the matrix:

* **Replacement (RBF) proofs.** `test_testnet_rbf.py` exercises the replacement policy with the codec
  stub. A replacement is an ordinary tagged spend with a different message, so the proof path is the
  one T-1 covers -- but no node-level test produces a real replacement proof.
* **Checkpoint replay of a real spend.** Checkpoint modules round-trip state with a stub verifier;
  whether replay *verifies* proofs is asserted by the flag/default tests, not by a real proof.
* **Pruned-versus-archival equality with real proofs.** S-5 tests the two modes against the same
  verifier, which is the claim it makes. It does not run a real spend through both modes.
* **Multi-input at node level.** Real two-input proofs are covered at chain level under both backends
  (`test_testnet_multi_input.py`); the node adds no spend-shape rule of its own.
* **Long-range/finality attacks** are about header work, not proofs, and are simulated in
  `test_adversarial_consensus.py` by design.

## Keeping this current

* Adding a stubbed verifier/codec test? Add a row; `tests/test_consensus_tests_matrix.py` fails until
  you do, naming the missing module.
* Writing a test whose purpose is a consensus verdict? Do not stub the verifier. Put it in the slow
  suite behind a module-scoped proof fixture (see T-1's `world`) and, if it drives a peer, over the
  real transport.
* Commands: `python -m pytest -q -m "not slow"` (fast gate, includes this matrix check) and
  `python -m pytest -q -m slow tests/test_testnet_consensus_real_proofs.py` (the real-proof suite).
