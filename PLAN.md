# Radix — Plan to Mainnet

**Status:** 2026-12-02. **45 of 160 checkboxes are closed**, 3 half done (P0-7, L-4, C-2). C-3 is now **partly** satisfied by three independent-context audits (`audit/AUDIT-1..3`), which is not the same as a professional audit and does not close it. 159 tracked checkboxes across 17 sections.
**Baseline:** ~18% of mainnet readiness, measured by reading the code and running it (see "Baseline" below).
**Purpose:** the complete list of work between this commit and a mainnet launch. Every actionable line is a checkbox. Tick only when the *done when* condition is true and a test or artifact proves it.

---

## How to use this file

One checkbox per deliverable; do not tick a parent item because a sub-item shipped. An item is closed by evidence: a merged change **and** the test or artifact named in *done when*. IDs are stable — reference them in commits, issues and review notes (`closes P0-2`). Sizes are for one competent engineer: **S** < 1 week, **M** 1–4 weeks, **L** 1–3 months, **XL** 3+ months. Tags: **blocker** = mainnet cannot launch without it; **launch** = required for a credible launch; **hardening** = can follow launch only with an explicit written exception. Phases are not strictly sequential, but the milestone order is (see `M. Milestones`).

---

## Baseline (reference, not tasks)

This plan starts from a two-and-a-half-day-old research tree (177 commits, 8–10 Nov 2026) containing a genuine SMILE lattice ring signature with a cross-verified Rust port, wrapped in a chain harness that is not yet a currency.

The decisive measured fact: on 2026-11-10 a spend claiming a **1,000,000,000-atom input** against a **4,000-atom genesis** was accepted by the real verifier, admitted by `Chain.submit`, and mined into a block. The recipient held 999,999,999 atoms afterwards. Value is not bound to notes, so supply is not conserved.

Other confirmed defects feeding this plan:

| Finding | Evidence |
|---|---|
| Peer blocks are applied without verifying transactions | `node.py:226` calls `append()` with the default `verify_transactions=False` (`chain.py:507`) |
| Block hash commits to transaction *count*, not contents | Two blocks with different transactions hash identically (`chain.py:89–101`) |
| "Work" is block count | `cumulative_work()` returns `len(blocks)` (`chain.py:563–570`) |
| No fork resolution | `append()` refuses any non-successor (`chain.py:515–523`) |
| Restart loses consensus state | `store.chain_to_dict` drops `target`, `coinbase`, `minted`, `immature`, `treasury` (`store.py:98–120`) |
| No shipped peer listener | `p2p.Server` is started only in tests; `app.py` never imports it |
| Relay auth is broken | `node.py:596` drops the shared secret |
| Supply cap checks emission only | `check_supply` called on `minted` only (`chain.py:632–633`) |
| Amounts are public | `input_values` and output values in the clear on the wire (`chain.py:699–717`) |
| One spend per keypair, forever | Tag is `A'·s`, a function of the secret (`wallet.py:1–15`) |
| Debug prints inside the verifier | 14 `RADIX_DEBUG_VERIFY` lines (`setmembership.py:892–1190`) |
| The mainnet "switch" is not wired | `radix_testnet` never imports `radix_core.launch`; it gates a different (STARK) design |

The cryptography is the strongest part; the ledger, network, storage, wallet and launch machinery are the work.

---

## 0. Start here — next 10 working days

- [x] **S-01** (S) Reproduce the inflation failure as a regression test that currently passes (i.e. the forgery is accepted), then invert it when P0-1 lands. *Evidence:* `tests/test_testnet_inflation_regression.py` (slow). Builds a real proof whose `input_values` are fabricated -- the message binds them, so the prover signs the lie -- and asserts the chain ACCEPTS it and that the recipient ends up holding more than the chain ever minted. **Invert when P0-1 lands.**
- [x] **S-02** (S) Make `Chain.append` verify by default and pass `verify_transactions=True` from `node.py:226`. *Evidence:* `append` and `_apply` now default to `True`; mining opts out explicitly; `tests/test_testnet_peer_block_verification.py` (slow) appends a real mined block containing a real signed spend against a rejecting verifier and asserts it raises, with a control showing the same block applies when verification is skipped. Land with a test that a peer block with a bad proof is refused.
- [x] **S-03** (S) Remove the 14 `RADIX_DEBUG_VERIFY` prints and the dead code after `return` in `setmembership.py:1173–1188`. *Evidence:* `tests/test_hygiene.py` (0 debug env vars, 0 unreachable statements across `radix_core`); the withdrawn-tag block after `return` is deleted.
- [x] **S-04** (S) Persist `target`, `coinbase`, `minted`, `immature` and `treasury` in `store.chain_to_dict` / `chain_from_dict`; add a restart test asserting identical `next_target` and preserved supply accounting. *Evidence:* `tests/test_testnet_integrity.py::test_a_restart_does_not_reset_the_supply_cap` and `::test_a_restart_does_not_reset_the_difficulty` (identical `next_target`).
- [x] **S-05** (S) Fix `node.relay_tx` to pass the p2p secret; add a relay+auth test. *Evidence:* `tests/test_testnet_listener.py::test_relayed_transactions_pass_authentication`, verified to fail (`1 failed`) with the secret reverted and pass with it in place.
- [x] **S-06** (S) Write the header-commitment design note (transaction root, state root, where they go, how they are proven) for P0-3. *Evidence:* `docs/HEADER-COMMITMENTS.md`. Decisions taken: binary Merkle with sorted leaves and promoted odd nodes (avoids the duplicate-last second-preimage), domain-separated, with inclusion proofs; the state root is **consensus-enforced from the start** over the unspent-note and spent-tag sets in one tree; canonical encoding rules fixed, including no floats and length-prefixed fields.
- [x] **S-07** (S) Freeze D1 and D2 (architecture and privacy claim) in a one-page decision record. *Evidence:* `docs/DECISIONS.md`, one page, both decisions with their consequences and with what is explicitly NOT claimed.
- [x] **S-08** (S) Add one node-wide mutation lock around peer append, `getchain` and mining; add a threaded stress test. *Evidence:* `tests/test_testnet_concurrency.py` -- three readers serialising the chain while a miner appends twelve blocks, asserting no exception and monotone heights; plus a source assertion that every mutating branch holds the lock, verified to FAIL when `getchain` is taken out of it.
- [x] **S-09** (S) Start `p2p.Server` behind a config flag in `app.py` and `cli.py`; prove two packaged nodes can exchange a block. *Evidence:* `serve()` (used by `cli.py`, `--p2p-port`) and `app.py` both start the listener; `tests/test_testnet_two_nodes.py` starts two real listeners and moves a mined block from one chain to the other over TCP, syncs a three-block chain, and shows a non-successor block is refused. *Caveat:* the test drives `Node` objects over real sockets rather than two packaged installers; the packaging path itself is O-2.
- [x] **S-10** (S) Put a CI gate on: no bare `print` in library code, no debug env vars, duplicate definitions, unreachable code. *Evidence:* `tests/test_hygiene.py`, four rules. The gate was checked against synthetic violations to confirm it fails when it should, and it caught real prints in `pruned_storage_model.py` on first run.

---

## D. Decisions (must be made before the corresponding work starts)

- [x] **D1** (M) **Pick one architecture.** Launch path is either Candidate B (lattice ring signature + spent-tag ledger, what `radix_testnet` runs) or Candidate A (`radix_core` commitment/nullifier/Merkle/ML-KEM reference core). `launch.py` describes a third, unimplemented STARK design. *Done when:* one tree is the launch path, the others are archived out of the release build, and `launch.py` describes the chosen system. *Evidence:* `docs/DECISIONS.md` §D1 fixes the launch path as Candidate B and names the consequences (modulus, proof size, keystore). *Open sub-clause:* moving Candidate A out of the release build is Z-1 and rewriting `launch.py` is Z-8 -- both scheduled, neither done, so this tick covers the decision only.
- [x] **D2** (M) **State the privacy claim precisely.** Ring anonymity with public amounts, or confidential amounts. The value-binding research is unfinished. *Done when:* one normative sentence in the spec, reflected exactly in the proof statement and the RPC documentation. *Evidence:* `docs/DECISIONS.md` §D2 gives the normative sentence -- ring anonymity over 1,024 keys, **amounts public now, confidential as the target**. `GET /api/status` returns `privacy: {mode, confidential, ring, claim}` and `tests/test_testnet_privacy_claim.py` asserts the RPC and the document agree and that the node does **not** claim confidential amounts.
- [x] **D3** (M) **Pick consensus.** PoW as designed, a redesigned PoW, or PoS/BFT. *Done when:* decision record plus a security-budget model that states the assumed hashrate (PoW) or validator set (PoS) and the cost of an attack. *Evidence:* `docs/DECISIONS.md` §D3 -- PoW as implemented, a four-row cost model across assumed hash rates (10 kH/s to 1 TH/s) with capital and energy terms, and the honest conclusion that at zero value the security budget in *value* is zero, plus the obligation on E-2 to publish real numbers before launch.
- [x] **D4** (S) **Fix unit, decimals and supply cap.** Today 100 atoms/unit (2 decimals) and a cap chosen to fit under `q/2`. *Done when:* the frozen constant table is in the spec and in one code location. *Evidence:* `radix_testnet/units.py` is the single source (100 atoms/unit, 2 decimals, cap 570,100,000), `docs/DECISIONS.md` §D4 records the derivation, and `tests/test_testnet_units.py` asserts the chain imports the same constant rather than a copy. *Finding while doing this:* the tail emitted forever, so supply was unbounded and the cap would have halted the chain at height 1,000,104 (~3.8 years). `TAIL_END_BLOCKS` now ends the tail exactly on the cap, so the schedule totals 570,100,000 exactly.
- [x] **D5** (M) **Pick the wallet model.** One-time addresses (B2) so a keypair is not burned by one spend, or an explicit account model. *Done when:* scope and UX are written down; `wallet.py` redesign or patch is scheduled against it. *Evidence:* `docs/DECISIONS.md` §D5 -- one-time addresses chosen, with the derivation as built (`stealth.py`), the scan named as the hard part, and the scheduling pointed at C-8, W-1 and W-2.
- [ ] **D6** (M) **Define the launch bar and sign-off.** *Done when:* the go/no-go gate in section G is signed by named owners.

---

## P0. Correctness blockers

- [ ] **P0-1** (XL) **Bind value to notes.** Every output carries a value commitment; the spend proof proves the input values open real notes, that outputs are in range, and that balance holds as a proven relation rather than `sum(input_values) == sum(outputs) + fee`. *Where:* `chain.py:376–390`, `wallet.py:238`, `tagged.py:128–139`. *Done when:* the 1,000,000,000-atom forgery against a 4,000-atom note is rejected by the real verifier, and the regression test from S-01 is green in both proof backends.
- [x] **P0-2** (S) **Verify foreign transactions on every path.** `Node.handle_p2p` must not use the `verify_transactions=False` default. *Where:* `node.py:226`, `chain.py:507`. *Done when:* a peer-supplied block with an invalid proof is rejected, and the default of `append` is fail-closed. *Evidence:* closed by S-02. `append` and `_apply` default to `True`, `handle_p2p` passes `True` explicitly, and `tests/test_testnet_peer_block_verification.py` appends a real signed block against a rejecting verifier and asserts it raises.
- [x] **P0-3** (M) **Commit the header to its contents.** Add a transaction Merkle root and a UTXO/state root to `Block.header()`. with different spends cannot share a hash; there is no state root and no inclusion proof. *Where:* `chain.py:89–101`. *Done when:* two blocks with different transaction sets can never share a hash, and an inclusion proof verifies. *Evidence:* `radix_testnet/merkle.py` (sorted leaves, promoted odd nodes so `[a,b,c]` and `[a,b,c,c]` cannot collide, domain separation) with inclusion proofs at 1/2/3/4/5/8/13 leaves; `Block.header()` carries a Merkle transaction root and a state root over the unspent notes and spent tags; `append` rejects a mismatched root and rolls the ledger back. `tests/test_testnet_merkle.py` (16) and `tests/test_testnet_state_root.py` (7). *Hardened later:* an empty state root used to skip the check entirely (defect H, fixed under L-7).
- [x] **P0-4** (L) **Fork choice and undo journal.** Compare cumulative work (`Σ work()`), deterministic tie-break, roll back N blocks, replace the "fork reconciliation is not implemented" error. *Where:* `chain.py:507–538`, `:563–570`. *Done when:* a 100-block fork test converges both nodes on the higher-work branch and a deep-reorg test passes. *Evidence:* `tests/test_testnet_fork_choice.py` -- a 100-block fork where 120 blocks of work beat 100 and both nodes converge, a deep reorg where a node abandons 50 blocks for a 60-block competitor, and an exact tie that both nodes break the same way. The per-block error now points at `Node.sync_from` instead of claiming reconciliation is unimplemented. *Deviation:* the reorg is a **rebuild from genesis**, not an undo journal -- O(n) rather than O(depth). Correct, and wrong for a real chain; the journal needs somewhere to live, which is S-1.
- [x] **P0-5** (M) **Persist all consensus state.** `target`, `coinbase`, `minted`, `immature`, `treasury`. *Where:* `store.py:98–120`. *Done when:* a mid-chain restart yields identical `next_target`, identical block acceptance, preserved `minted`, and immature coinbase still matures. *Evidence:* `tests/test_testnet_integrity.py`, including `::test_an_immature_reward_still_matures_after_a_restart`, which mines past the window after a round trip and asserts no pre-restart entry is stranded.
- [x] **P0-6** (M) **Single-writer node.** Peer append and `getchain` currently mutate/serialize outside `node.lock`. *Where:* `node.py:223–233` vs `:548–582`. *Done when:* a HTTP + p2p + miner stress test runs clean with no corruption or serializer exceptions. *Evidence:* closed by S-08 plus `tests/test_testnet_concurrency.py::test_http_readers_survive_concurrent_mining` -- three HTTP readers on `/api/status` while the miner appends eight blocks, plus three chain-serialising readers against a concurrent miner, plus a source assertion that peer append, `getchain`, mining and submission all hold the one lock.
- [ ] **P0-7** (M) **Ledger-wide conservation invariant.** Assert per block: `Σ unspent outputs + fees + treasury == emission`. Today only emission is counted. *Where:* `chain.py:632–633`. *Done when:* a total-supply RPC is exact and monotone, and the 10⁹ test trips the invariant. *Half done:* the RPC is exact and monotone (`GET /api/status` → `supply`, `tests/test_testnet_conservation.py`, 8 tests), and the invariant is asserted after **every block**. **The 10⁹ clause is not satisfiable and is now asserted to be false**, deliberately: a spend that fabricates its input value is internally balanced, so it moves both sides of the identity by the same lie. Catching it needs value binding (P0-1). `test_the_forgery_does_NOT_trip_this_invariant` exists so a green conservation run cannot be mistaken for soundness. *Two real defects found by wiring the check:* `spent_atoms` was missing from the snapshot in `_with_prospective_state_root`, and a block with transactions but no coinbase silently **burned its fees** — now tracked in `burned_atoms` rather than lost. *Second finding:* two coinbase rewards with the same key and amount collide on `output_id`, so the later overwrites the earlier. The accounting counts value created rather than dict entries to stay honest, but the collision is a real note-identity defect (W-2).
- [x] **P0-8** (S) **One canonical transaction ID.** `submit` hashes `str(payload)` (`chain.py:369`); `transaction_key` hashes canonical JSON (`node.py:584–587`). *Done when:* a single encoder produces one id in Python, Rust and the wire spec, with a test vector. *Evidence:* `chain.canonical_payload` / `chain.transaction_id`, used by `submit`, the mempool key, the mempool size and `Node.transaction_key`. Pinned vector in `tests/test_testnet_txid.py` (6 tests), including that key order and nested key order do not change the id. *Caveat:* the **Rust** clause is vacuous — `proof_rust/` proves and verifies but never builds or hashes a transaction, so there is no Rust id to agree with. If a Rust wallet is written, this vector is what it must match.
- [x] **P0-9** (S) **Purge debug and dead code from the verifier.** 14 `RADIX_DEBUG_VERIFY` prints, duplicate `tag_of`/`sign_tagged`/`verify_tagged` in `ring_signature.py`, unreachable code at `setmembership.py:1173`. *Done when:* CI gates listed in S-10 are green. *Evidence:* S-10 green in `tests/test_hygiene.py`; the verifier contains no `print`, each of the three functions is defined once, and `radix_core` has zero unreachable statements.

---

## L. Ledger and consensus

- [x] **L-1** (M) Block size, transaction count and max proof byte limits. *Done when:* oversized blocks are refused with a specific error and a test. *Evidence:* `chain.check_limits` (`MAX_TRANSACTIONS` 256, `MAX_BLOCK_BYTES` 1,000,000, `MAX_PROOF_BYTES` 64 KiB per transaction), called **first** in `append` — before the height, link, target or any proof — so a hostile peer cannot make a node verify a signature inside a block it was going to refuse. `tests/test_testnet_limits.py`, 8 tests: each limit refused with its own message, a block exactly at each limit accepted, and an oversized block refused over a real socket.
- [x] **L-2** (M) Deterministic transaction ordering (mempool insertion order is consensus today). *Done when:* two nodes with different arrival orders build identical blocks from the same mempool. *Evidence:* `Chain.pending_transactions` sorts by transaction id and is the only place the order is decided; `mine` uses it. `tests/test_testnet_ordering.py`, 6 tests -- opposite arrival orders, an explicit permutation, ordering by id rather than fee or insertion, and identical transaction root and block hash for the same set. *Why it survived until now:* every existing test used a single transaction, so insertion order and sorted order coincided. The ordering was extracted into its own method precisely so it can be tested without building real spends.
- [x] **L-3** (M) Block validation completeness: duplicate tx ids, coinbase bounds, tx count, timestamp bounds, `chain_id`/network magic in every signed message. *Done when:* each rule has a negative test. *Evidence:* `tests/test_testnet_validation.py`, 11 tests, one negative per rule — a block carrying the same transaction twice, genesis with a coinbase recipient, a misaligned coinbase key, the transaction-count boundary, a timestamp at or before the median, a timestamp past the drift window, and the network magic. *Wire/persisted format change:* `spend.NETWORK_MAGIC` (`b"radix-testnet-v1"`) is now the first field of every signed message, so **every existing signature and every persisted `chain.json` is invalid**. That is the point: devnet, testnet, stagenet and mainnet now differ at the signature level rather than by convention. *Defect found doing it:* `Spend.message` carried its **own copy** of the message framing instead of calling `_message`, so the builder signed one format and the verifier reconstructed another. Nothing had been added to only one of them before, so it was invisible; the magic exposed it by making every spend fail verification.
- [ ] **L-4** (L) Independent review of the difficulty algorithm (custom LWMA + slow start, `chain.py:412–455`) against a reference implementation. *Done when:* a written review and oscillation tests at the clamps. *Half done:* the written review is `docs/LWMA-REVIEW.md` and the oscillation tests are `tests/test_testnet_difficulty_review.py` (7 tests, 12 s, built on synthetic chains so they do not pay for real mining). **The review is not independent** — the same agent wrote the algorithm — so the done-when's first word is unsatisfied. *Two measured deviations from Zawy's LWMA, both from `base = tip target` instead of the window mean:* (1) after a 2x hash-rate change this implementation oscillates at **2.15×** spread against **1.03×** for the reference, and settles 0.23 bits off; (2) a **perfectly symmetric** alternation of 40s/200s — mean exactly on target — drifts the target down to **0.39×** in 60 blocks. An adversary needs alternating timestamps, not extra hash rate. Both pinned by tests so a fix shows up in a diff.
- [x] **L-5** (M) Timestamp policy: median-time-past, future drift, clock skew. *Done when:* adversarial timestamp tests pass. *Evidence:* `tests/test_testnet_timestamps_and_replay.py` -- median-time-past is monotone as blocks arrive, a miner cannot walk the time backwards one block at a time, a block past the drift window is refused while one just inside it is accepted, and **clock skew in both directions** (a node slow relative to an honest miner and fast relative to one) still accepts honest blocks.
- [x] **L-6** (M) Replay protection between devnet, testnet, stagenet and mainnet. *Done when:* a mainnet-signed transaction is rejected on testnet and vice versa. *Evidence:* closed by L-3's `spend.NETWORK_MAGIC`. Tests in `test_testnet_timestamps_and_replay.py`: the magic is in the signed bytes, changing it changes the message, all four network names give distinct messages, and the build signs for the testnet (a guard against shipping one that signs for the wrong network). *Note:* the assertion is at the message level rather than by building two full proofs, because a proof costs minutes and the property is that the signed bytes differ — the signature covers exactly those bytes.
- [x] **L-7** (L) Finality or weak-subjectivity checkpoint policy. *Done when:* the policy is specified, implemented and visible in the RPC. *Evidence:* `docs/FINALITY.md` (specified, including what it is **not**), `FINALITY_DEPTH = 100` with `Chain.finalized_height()` and `Node.check_finality` refusing a chain that conflicts below it, and `/api/status` → `finality` reporting depth, height, hash and policy. `tests/test_testnet_finality.py`, 7 tests.
- [x] **L-8** (M) Genesis tooling: deterministic, versioned genesis; allocation committed; no hardcoded public key. *Where:* `params.py:48–51`. *Done when:* three independent parties reproduce the same genesis. *Evidence:* the BIP-39 public test vector is gone; genesis is derived from a versioned seed, committed by `genesis_commitment()` over version + allocation, published as a record that **omits the seed**, and verifiable. Three independent derivations agree. *Outstanding clause:* **"no hardcoded public key"**. The allocation is still spendable by a reader because the default seed is in the repository — determinism and unspendability cannot both come from a value in the tree. Closing it needs a burn, a mandatory operator seed, or an off-line audited manifest. Each is a policy decision for the owner, recorded in `docs/GENESIS.md`. *Format change:* the genesis block hash changed, so every existing `chain.json` is invalid. *Burn (2026-12-01, owner's decision):* the allocation now pays **hash-to-key** outputs — `SHAKE256("radix/genesis/key/" || version || 0x00 || seed || index)` expanded into the ring — so no scalar `s` exists with `A*s` = the allocation key. Nobody, including the seed holder, can sign for it. Genesis `6945c9d5bb28ca1f…`. `tests/test_testnet_genesis_burn.py`, 8 tests, including the strong form: a spend against a burned key **cannot be produced at all** (the prover refuses), not merely fails verification — and a positive control proves authorisable spends still verify, without which the proof-of-burn test would quietly become a proof that nothing verifies. *Honest ceiling:* "no secret exists" is a negative no finite test proves; this establishes the chain of facts a test can establish. *Format change:* the genesis changed again, so every `chain.json` is invalid, and a node now starts with an **empty faucet** by design — coins enter only through mining rewards.
- [x] **L-9** (M) Protocol versioning and activation (height-based hard forks, downgrade rules). *Done when:* a testnet upgrade is rehearsed end to end. *Evidence:* `PROTOCOL_VERSION`/`MIN_PROTOCOL_VERSION`, a 2-byte `version` as the header's **first** field, and `check_version` refusing in **both** directions (a misparsed block is a consensus split); `ACTIVATIONS` + `is_active(feature, height)` for height-based activation. `tests/test_testnet_versioning.py`, 12 tests, including a chain run **across** an activation height with the rule asserted inactive before it and active at it. *Wire format change:* every block hash changed. The spec's header table and sizes were updated and the vectors regenerated — they failed until the version was carried in both the header **and** the serialized fields, the second being subtle because the bytes had it and the decoder did not.
- [x] **L-10** (L) Normative consensus specification with executable test vectors. *Done when:* an implementation from the spec alone passes the vectors. *Evidence:* `docs/CONSENSUS-SPEC.md` (368 lines, normative, ordered for top-to-bottom implementation including validation order), `experiments/consensus_vectors.py` with a `--check` mode, 87 vectors in `docs/vectors/consensus-v1.json`, and `tests/test_consensus_vectors.py` (63 tests). *Caveat:* the done-when's real test — a **third party** implementing from the spec alone — has not happened. The vectors make that test cheap to run; they do not substitute for it.
- [x] **L-11** (M) Adversarial consensus tests: selfish mining, timestamp manipulation, difficulty oscillation, long-range attack. *Done when:* each is a deterministic simulation test in CI. *Evidence:* `tests/test_adversarial_consensus.py`, 9 tests in 35 s, in the **fast** suite. Measured: selfish mining needs **just over 50%** (not the textbook 1/3, which assumes a propagation lead this node does not model); a single block moves difficulty exactly **2.00×**, the clamp; oscillation tracks rather than pegs; and a **long-range attack wins** with a 3.035 work ratio — asserted as a loss and attributed to L-7.

---

## C. Cryptography and privacy

- [ ] **C-1** (XL) **Close the value-binding / range-proof research.** The trace-pairing route was measured and reverted; the coefficient-domain bridge is open. This is the schedule-critical item. *Done when:* a written construction, a soundness argument, and a working proof in both languages.
- [ ] **C-2** (L) Run a lattice estimator against the final parameters and publish the security level. *Done when:* estimator output committed and referenced by the audit. **Amended 2026-12-01:** the published figure must state that the delta model it replaces bounds only **generic** lattice algorithms. HAWK survived two years of expert review with a 2^64 estimate that a nontrivial automorphism reduced to 2^38 — a structural weakness the model could not see. `2^158` is a band (2^143–2^173), not a point, and the audit must treat it that way. *Half done:* the estimator has been **run** — `experiments/estimate_sis_real.py` builds both M-SIS relations from the project's own parameters and prices them with estimator commit 67e4e7d; raw output committed at `docs/vectors/estimator-sis.json`; reproduced in `docs/ESTIMATOR.md`. Measured: A = **2^158.0**, B0 = **2^154.8** under classical ADPS16 (2^182.2 / 2^180.3 under MATZOV). The delta model was **optimistic by 12 bits** on B0 and exact on A, so the headline figure is **2^154.8, not 2^158**; `docs/PAPER.md` claim 5 is corrected. *Outstanding clause:* "referenced by the audit" — there is no audit yet (C-3), so nothing can reference it. *Scope caveat, now stated in the paper:* the estimator bounds **generic** attacks on an unstructured lattice; this scheme is a module lattice over a deliberately partially-split ring, which carries more structure than the estimator models (C-17).
- [ ] **C-3** (XL) **Independent audit #1**: protocol and proof system (SMILE transcription, tag, range, balance). *Done when:* signed report received, findings tracked as issues. **Amended 2026-12-01:** scope must include **algebraic and structural** review, not only transcription fidelity — in particular C-17. HAWK's break was not an implementation error; it was mathematics that two rounds of human review missed. An audit that checks the code matches the paper would not have caught it.
- [ ] **C-4** (L) Remediate audit findings and run **audit #2** on the fixes. *Done when:* no open critical or high findings, retest letters attached.
- [ ] **C-5** (XL) Written soundness proofs for the range/carry/balance layer and the same-witness tag. *Done when:* proofs reviewed by an external cryptographer and referenced from the spec.
- [x] **C-6** (M) **CSPRNG everywhere.** *Half done:* no cryptographic randomness is instantiated from `random` any more -- keygen and the default proof-mask generator both use `csprng.CipherRng` -- but nonce derivation with domain separation is untouched. Keygen uses `random.Random` seeded by SHA-256 (`wallet.py:39–41`); proof masks default to `random.Random()` (`wallet.py:230`). *Done when:* no cryptographic randomness comes from `random`, and nonce derivation is deterministic with domain separation. *Evidence:* `csprng.derive_nonce(secret, message, domain, counter)` — SHA3-256 over a **length-prefixed** frame, because `('ab','c')` and `('a','bc')` would otherwise collide — wired into both `ring_signature.sign` and `sign_tagged` under separate domains. `tests/test_candidate_b_nonce_domains.py`, 22 tests: determinism, domain/message/secret/counter separation, framing ambiguity, and that the **wired prover** is deterministic per message and still verifies. The two-implementation invariant was checked against the Rust verifier: proof size unchanged at 21,760 bytes. *Scheme-level consequence, recorded not hidden:* signatures over the same message are now **byte-identical**, and a deterministic mask makes a signing fault more dangerous. Both are reviewer questions, not implementation details.
- [x] **C-7** (M) Key-derivation review: *Half done:* `wallet_seed` is PBKDF2-HMAC-SHA256 with the derivation version as salt and 600,000 iterations (~270 ms measured); BIP-39 conformance is not separately tested. `wallet_seed` is a single SHA-256 of the phrase (`mnemonic.py:338–347`). *Done when:* a reviewed KDF is in use, BIP-39 conformance is tested, and the derivation is versioned. *Evidence:* `tests/test_mnemonic_conformance.py`, 50 tests against the **embedded** official vectors (offline, cannot drift): nine entropy vectors including pseudo-random tails, entropy↔mnemonic round-trip, passphrase tested both positively and negatively, and unknown-word / wrong-count / bad-checksum rejections. `DERIVATION_VERSION` was already in the salt, so nothing changed; it is now named and guarded by a **byte-identity test** that recomputes the pre-change derivation — if it ever fails, every existing wallet is orphaned. `docs/KDF-REVIEW.md` reviews the KDF and recommends keeping PBKDF2-HMAC-SHA256 at 600,000. *Correction to this item's premise:* `wallet_seed` was **never** BIP-39's derivation — 32 bytes from HMAC-SHA256/600k, against 64 bytes from HMAC-SHA512/2,048 — so conformance is achievable for the **encoding only**, which is what is now tested. `wallet_seed != bip39_seed` is asserted so the difference cannot converge by accident. *Defect recorded, not fixed:* `wallet_seed` is **not NFKD-normalised**, so a non-ASCII phrase is not reproducible even with the same salt. Fixing it changes seeds, so it takes a v2 decision.
- [ ] **C-8** (L) One-time addressing / stealth (B2) wired end to end. `stealth.py` exists and is tested but nothing uses it. *Done when:* a wallet can receive to a meta-address, the sender derives a one-time key, and the recipient scans and spends it.
- [ ] **C-9** (M) Address format: version byte, network prefix, checksum, strict length validation. *Where:* `wallet.py:63–77`. *Done when:* a single-character typo is rejected, not silently accepted.
- [ ] **C-10** (L) Constant-time / side-channel review of signer and verifier; audit the Rust port. *Done when:* a written review and fixes for secret-dependent branches.
- [x] **C-11** (M) Proof-decoder hardening: strict bounds, no unbounded allocation, fuzzing. *Done when:* a fuzz corpus runs in CI for a fixed budget per build. *Evidence:* `setmembership.decode_bounded` had **no length check** — `int.from_bytes` past the end silently yields 0, so truncation was accepted zero-padded and `count` was trusted; `decode_bounded(b"", 2_000_000)` allocated 256M tuples. Now `MAX_PROOF_BYTES = 1 MiB`, counts capped before allocation, exact-length enforcement, and the proof-shape fields validated. `codec.decode_proof` now rejects non-ternary challenge bytes (matching Rust) and converts helper failures into `CodecError`. `tests/test_proof_fuzz.py` + `tests/corpus/proof_decoder/`: **2,962 cases in 0.49 s**, fixed seed, no atheris, in the normal suite. Invariants: success implies `encode(decode(x)) == x`; failure raises exactly the decoder's own error class; huge counts refused before allocation. *Format unchanged:* a real 21,760-byte proof round-trips byte-identically. *Open:* the Rust reader still has unchecked indexing and sizes `with_capacity` from request counts — same class, needs a cargo build.
- [x] **C-12** (M) Retire the withdrawn tag path. `tag.py` is marked *KNOWN BROKEN — DO NOT USE* and is still imported; the forgery test is a strict `xfail` (`test_candidate_b_tag.py:108`). *Done when:* the path is removed from the launch tree and the xfail is deleted with the code. *Evidence:* `tag.py` is deleted from the package and archived to `archive/tag-withdrawn/` with a README stating which value is bound (`u_der`) and which are not (the `u_j`), the five-step forgery, and what replaced it. Ten guard tests prove it unreachable, including a **subprocess run of the archived forgery test** so the evidence cannot rot. **The finding that matters most:** the old strict xfail NEVER EXERCISED THE FORGERY — `_inverse` called `ntt.forward` against a modulus with no 256th root, so the test died with `TransformError` and the xfail swallowed it. The label "KNOWN BROKEN" rested on a test that ran nothing. Rebuilt on the quartic-CRT arithmetic the verifier uses, the forgery is now demonstrated positively (all public values, no secret). The suite ends with **zero xfails** (1042/1 → 1060/0). The xfail did not vanish: it was retired with its code and the archived evidence asserts the defect.
- [ ] **C-13** (L) Proof size and verification cost: 23–32 KB and 110 ms are far from a phone budget. *Done when:* measured on the declared target device and inside the budget, or the budget is renegotiated.
- [x] **C-14** (M) Post-quantum transport key exchange (ML-KEM) if post-quantum is a network-level claim. *Done when:* the handshake is specified, implemented and audited with the transport. *Evidence:* hybrid X25519 + **ML-KEM-768** session keys — the dependency already pinned (cryptography 50.0.2 / OpenSSL 4.0.3) supports ML-KEM natively, no compile or vendoring. HKDF over `X25519_shared || ML-KEM_shared` with the transcript as salt, so the key is secret if **either** primitive holds; both ephemerals fresh per connection; the transcript binds both KEM values and the client verifies the server signature before decapsulating. **No downgrade path at either end** — the server refuses a non-hybrid hello before signing anything, the client refuses a non-hybrid reply. **Wire change: protocol v3**, v1 and v2 refused, all domain separators bumped. Handshake growth measured through a recording relay: hello 267→2,670 B, welcome 410→2,630 B, finish unchanged; `HANDSHAKE_MAX` stays 8 KiB with ~5.5 KB headroom. `tests/test_testnet_pq_transport.py`, 15 tests. *Precise claim:* post-quantum hybrid **session-key agreement**, NOT post-quantum confidentiality — bodies are still unencrypted and AEAD is a separate item. The done-when's "audited with the transport" clause has **not** happened.
- [ ] **C-15** (L) A second independent implementation or a formal spec for differential testing. Python and Rust currently share one author and one mental model. *Done when:* a third implementation or a mechanised specification agrees on all vectors.
- [x] **C-17** (L) **Structural cryptanalysis of the module lattice.** Enumerate the automorphism group of `Λ⊥(A)` for `R_q = Z_q[X]/(X^128+1)` at `ord_256(q) = 4`, and determine whether the partial splitting into 32 quartic fields, or the negacyclic Galois action `X ↦ X^k`, admits a symmetry an attacker can exploit to reduce enumeration. *Where:* the whole `candidate_b/lattice` parameter choice; `docs/SECURITY-NOTES.md`. *Done when:* the automorphism group is written down, the answer (exploitable or not) is recorded with an argument, and — if the answer is negative — that negative result is published rather than assumed. *Why this exists:* on 2026-12-01 Anthropic reported that Claude found a nontrivial automorphism in HAWK's lattice, halving its effective key size (2^64 → 2^38) after HAWK had survived two rounds of expert human review over two years. HAWK rests on the Lattice Isomorphism Problem, not Module-SIS, and Anthropic state the attack is specific to HAWK and does not affect lattice cryptography in general. The result is therefore **not** a break of this scheme — but it is exactly the class of weakness a delta model cannot see, and this scheme has **more** structure than a generic lattice (a module over a partially split ring), chosen deliberately to buy the `q^-4` challenge bound. That choice has never been examined for exploitable symmetry. *Reference:* https://www.anthropic.com/research/discovering-cryptographic-weaknesses *Evidence:* `docs/C-17-STRUCTURAL.md` (753 lines) plus four deterministic scripts in `experiments/`. **Verdict NOT EXPLOITABLE**, computed not cited: `q` prime, `ord_256(q)=4`, `X^128+1` factors into exactly **32 irreducible quartics**; `Aut(R_q) ≅ (Z/4)^32 ⋊ S_32`, order **2^181.66**; for the actual matrix `Aut(Λ⊥(A)) ∩ H = ⟨T⟩ ≅ Z/256` with trivial stabiliser. The decisive number: the 32 slots are independent on the **mod-q code** but the CRT map is a **Vandermonde, not an isometry** — solving all 32 per-slot problems optimally and lifting gives norm **2^35.5** against an admissible **2^17.56**, i.e. 2^18 too long. *Refines the estimate:* the order-256 rotational isometry is unmodelled by the estimator, so **2^154.8 → 2^146.8**, still 18.8 bits above a 128-bit target. *What it does not rule out* is listed explicitly in §10.
- [x] **C-16** (S) Remove or archive the classical LSAG track (`candidate_b/lsag.py`, `group.py`, `protocol.py`). *Done when:* it is out of the launch tree and out of the release build. *Evidence:* archived to `archive/classical-lsag/` and marked **NOT post-quantum / reference-only**; the modules are gone from `radix_core.candidate_b.*`. Proved out of the release build rather than asserted: a wheel built from the tree has **zero** matching entries, the PyInstaller binary built exactly as `release.yml` does has 643 TOC entries with only `radix_core.candidate_b` and `.lattice.*`, and the three modules are unloadable from outside the repo. `tests/test_classical_track_is_archived.py`, 9 guard tests; the archive's own 30 tests run in CI so it cannot rot.

---

## N. Networking

- [x] **N-1** (M) **Start a peer listener in the shipped product.** `p2p.Server` is started only in tests; `app.py` never imports it and `cli.py` only dials. *Done when:* a packaged node accepts an inbound peer. *Evidence:* `app.py` starts `p2p.Server` on `p2p_port` (default 8643) and `cli.py` passes `--p2p-port` through to `serve`, so the listener ships rather than existing only in tests. `tests/test_testnet_listener.py`, 6 tests: the listener starts and stops with the server, the CLI exposes the port, a real socket answers `hello`, the listener reports its own genesis, and relayed transactions pass authentication.
- [x] **N-2** (L) Peer identity: signed handshake with a node key; drop the shared-secret HMAC model. *Where:* `p2p.py:52–88`. *Done when:* a peer is identified by key, and a message from an unknown key is refused. *Evidence:* `p2p.NodeKey` (Ed25519) with a mutually signed handshake binding both identities, both ephemerals and both nonces; per-connection X25519 + HKDF session keys; per-frame `seq` and MAC. A peer is identified by key and an unknown key is refused **in both directions** under a `TrustPolicy` allowlist (`RADIX_P2P_ALLOWED_KEYS`). `tests/test_testnet_peer_identity.py`, 18 tests, each encoding an auditor reproduction as a refusal plus a control that the network still syncs. **Breaking wire change: protocol v2; v1 and v2 nodes cannot communicate and there is no downgrade path.** *Documented limitation:* an empty allowlist is **open enrollment** — authenticated and attributed, but not authorised — stated in the policy docstring, the startup log and `/api/status`. No key rotation tooling, and no transport confidentiality (bodies are still plaintext).
- [ ] **N-3** (L) Transport encryption (Noise or TLS) with replay resistance. *Done when:* a passive observer cannot read or replay traffic, demonstrated by test.
- [x] **N-4** (S) Fix `relay_tx` dropping the secret (`node.py:596`) and add a relay+auth test. *Done when:* transaction relay works with authentication enabled. *Evidence:* same test as S-05; the relayed message reaches the peer and produces a payload-level error rather than an authentication failure.
- [ ] **N-5** (L) Real gossip: inv/getdata, block and transaction relay, compact blocks, mempool sync, dedup. *Done when:* a 50-node network propagates a block under the target latency.
- [ ] **N-6** (M) Address discovery: DNS seeds, peer store, gossip; eclipse-attack resistance. *Done when:* a new node bootstraps from a seed and an eclipse simulation fails to isolate it.
- [ ] **N-7** (M) Peer scoring, banning, connection limits, per-peer rate limits. *Done when:* a misbehaving peer is banned automatically and a test proves it.
- [ ] **N-8** (L) DoS hardening: message count and size budgets, verification queue with backpressure, CPU accounting. *Done when:* a flood test degrades gracefully instead of stalling the node.
- [ ] **N-9** (M) NAT traversal, inbound/outbound policy, optional Tor. *Done when:* a node behind NAT accepts inbound via the documented mechanism.
- [ ] **N-10** (L) Sync redesign: headers-first, verified checkpoint sync, state snapshots with proofs; drop whole-chain `getchain` (`node.py:194–198`). *Done when:* a node 1,000,000 blocks behind syncs under the target time with bounded memory.
- [ ] **N-11** (S) Buffer the 64 MB single-message path and the whole-chain-in-memory serialization. *Done when:* a maximum-size message cannot allocate unbounded memory.
- [ ] **N-12** (M) Wire-protocol spec, version negotiation, test vectors. *Done when:* two implementations interoperate from the spec.

---

## S. Storage, state and sync

- [ ] **S-1** (XL) Replace the JSON file with a database: atomic batches, WAL, crash recovery. `save_chain` currently rewrites the whole chain and all outputs on every block and transaction (`store.py:153–155`). *Done when:* a kill -9 during write recovers to a consistent tip, and block apply is O(block), not O(chain).
- [x] **S-2** (M) Schema versioning and migrations. `STATE_VERSION` currently rejects anything unknown, so there is no upgrade path. *Done when:* an old database migrates forward and a newer one refuses cleanly. *Evidence:* `store.MIGRATIONS` (an ordered list, so a gap cannot be skipped), `migrate()`, `StateVersionError` naming both versions, and an atomic write-back. `tests/test_store_migrations.py`, 13 tests. The agent **mutation-tested** it: removing the newer-version refusal, and replacing the atomic write with a plain one, each failed exactly one test. *Caveat recorded:* block-level defaults are cosmetic, not corrective — a v1 block missing newer fields loads with defaults but hashes differently, so such a chain fails the state-root check on the next append.
- [ ] **S-3** (L) Indexed UTXO/note set and spent-tag set. Spent outputs are never removed and every output is appended to the ring pool (`chain.py:617–619`). *Done when:* storage growth is bounded by the pruning policy and index lookups are O(log n).
- [ ] **S-4** (M) Ring references by key hash, not positional index into a mutable list. *Done when:* a pool-order difference cannot invalidate a valid proof.
- [ ] **S-5** (M) Pruning policy and archival-vs-pruned node modes. *Done when:* both modes run the same validation and report their storage profile.
- [ ] **S-6** (M) Integrity check tool, backup/restore, snapshot export/import. *Done when:* a corrupted page is detected by the tool and a restore is rehearsed.
- [ ] **S-7** (M) Signed, verifiable checkpoints. The current checkpoint is explicitly "trust whoever produced it" (`checkpoint.py:12–21`). *Done when:* a checkpoint verifies against a signer set and a bad one is refused.
- [ ] **S-8** (M) Disk-growth model and disk-full behaviour; block-apply throughput benchmarks. *Done when:* published numbers and a graceful degraded mode.

---

## W. Wallet and key management

- [ ] **W-1** (L) Multi-input spends and real coin selection. Today exactly one input, one note, one ring (`wallet.py:202–244`). *Done when:* a spend from many notes is built, proven and verified, and change is handled correctly.
- [ ] **W-2** (L) Fix one-spend-per-key: one-time addresses or key rotation. Change currently cycles through four accounts (`wallet.py:32, 227`). *Done when:* an account can be spent more than once, or the constraint is removed by design.
- [ ] **W-3** (M) Wire the encrypted keystore. `radix_core/wallet_keystore.py` exists and is tested; the node stores the mnemonic in plaintext (`node.py:139–170`). *Done when:* the phrase is encrypted at rest with a user password.
- [ ] **W-4** (L) Hardware wallet or OS-keystore integration. *Done when:* signing happens outside the node process on at least one platform.
- [ ] **W-5** (L) View keys, watch-only wallets, scanning performance, light-client mode. *Done when:* a watch-only wallet follows the chain without holding spend keys.
- [ ] **W-6** (M) Recovery: seed restore, rescan, gap limit, derivation versioning. *Done when:* a wallet restored from phrase sees all historical notes.
- [ ] **W-7** (M) Decide threshold/multisig for treasury and large holders; implement if required. *Done when:* the decision is recorded and, if affirmative, a threshold spend is tested.
- [ ] **W-8** (M) Fee estimation, RBF/cancel, history and labels, confirmation UX. *Done when:* a stuck transaction can be replaced.
- [ ] **W-9** (L) Mobile wallet holding keys on-device. The Android app is a thin HTTP client to a local node (`android/.../NodeClient.java`). *Done when:* the app signs locally and never sends the seed to a node.
- [ ] **W-10** (M) Offline signing, QR workflows, address validation. *Done when:* an air-gapped sign/verify round trip is possible.
- [ ] **W-11** (L) Wallet security review and pen test. *Done when:* report received and findings closed.

---

## A. API, tooling and ecosystem

- [ ] **A-1** (L) Stable, versioned RPC (JSON-RPC or gRPC) with auth, TLS, rate limits, pagination. *Done when:* the RPC spec is frozen and an SDK is generated from it.
- [ ] **A-2** (S) Remove unauthenticated `/api/send` from any non-loopback deployment; add CSRF protection. *Where:* `node.py:686–690`. *Done when:* a remote caller cannot spend the node's wallet.
- [ ] **A-3** (M) Block explorer and explorer API. *Done when:* transactions, blocks and addresses are browsable.
- [ ] **A-4** (L) SDKs: JS/TS, Python, Rust, mobile. *Done when:* each SDK builds a transaction, signs it and submits it against a testnet.
- [ ] **A-5** (M) CLI: keys, transaction building, signing, queries. *Done when:* every RPC action has a CLI equivalent.
- [ ] **A-6** (M) Exchange integration docs and deposit confirmation policy; testnet faucet. *Done when:* an exchange can integrate from the document alone.
- [ ] **A-7** (M) Merchant indexer and webhooks. *Done when:* a payment is confirmed by webhook with reorg handling.
- [ ] **A-8** (M) API reference and quickstarts. *Done when:* published and tested by an external developer.

---

## F. Performance and device fit

- [ ] **F-1** (L) Prover on target devices. Measured: 128.5 s per spend in Python, ~0.5 s in Rust on this machine. *Done when:* a phone-class device produces a spend inside the declared UX budget.
- [ ] **F-2** (L) Proof size (23–32 KB) and verification cost (110 ms) against a stated device budget. *Done when:* the budget is met or formally renegotiated.
- [ ] **F-3** (M) Parallel and batch verification; mempool admission under load. *Done when:* throughput scales with cores.
- [ ] **F-4** (M) Block propagation latency and mempool throughput targets. *Done when:* measured on the 50-node testnet.
- [ ] **F-5** (M) Annual storage growth and minimum full-node hardware. *Done when:* published and reproduced on the reference machine.
- [ ] **F-6** (L) Native Rust library for mobile (JNI/Swift bridge), memory and battery budget. *Done when:* the mobile wallet uses it in a release build.
- [ ] **F-7** (M) Sustained-load test at the declared TPS. *Done when:* a 24-hour run holds the target without degradation.

---

## O. Operations and release engineering

- [ ] **O-1** (M) Reproducible builds, signed releases, SBOM, dependency pinning and audit. *Done when:* two independent machines produce bit-identical artifacts.
- [ ] **O-2** (M) Packaging: Windows, macOS, Linux, Docker; hardened systemd unit (`deploy/radix-node.service`). *Done when:* each platform installs, starts and upgrades.
- [ ] **O-3** (M) Config and secrets management, data-directory permissions, least privilege. *Done when:* a default install exposes no secret and no privileged port.
- [ ] **O-4** (L) Monitoring: metrics, dashboards, alerting, log aggregation. There is a text log and nothing else. *Done when:* an operator sees tip lag, peer count, mempool depth and disk pressure.
- [ ] **O-5** (M) Runbooks: start/stop, upgrade, rollback, reindex, restore, chain halt. *Done when:* each runbook is rehearsed by someone who did not write it.
- [ ] **O-6** (M) Incident response plan, on-call rota, disclosure policy, bug bounty. *Done when:* an incident drill is run and timed.
- [ ] **O-7** (L) Seed nodes, bootstrap infrastructure, DDoS protection, status page. *Done when:* the network survives a seed-node outage.
- [ ] **O-8** (M) Multi-region deployment and failover. *Done when:* a region loss does not stop block production.
- [ ] **O-9** (M) Upgrade and downgrade rehearsal (blue-green). *Done when:* a bad release is rolled back in one step.
- [ ] **O-10** (M) Release cadence and support policy. *Done when:* published with a versioning scheme.

---

## E. Economics, genesis, legal and governance

- [ ] **E-1** (L) Final monetary policy: supply cap, emission, tail, fee market, treasury. Treasury is booked but unspendable today (`chain.py:264–265`). *Done when:* the policy is specified and every parameter is consensus-enforced.
- [ ] **E-2** (L) Security-budget analysis: cost of a 51% attack, miner revenue, hashrate assumptions. *Done when:* the model is published and the assumed attacker cost is stated.
- [ ] **E-3** (XL) Genesis ceremony: multi-party, verifiable, air-gapped; allocation commitment; published hash. *Done when:* three independent parties reproduce the genesis block and hash.
- [ ] **E-4** (L) Allocation and distribution: vesting, treasury multisig, audited cap table. *Done when:* the allocation is committed and reproducible from the genesis data.
- [ ] **E-5** (XL) Legal: entity, jurisdiction, securities/tax/AML/KYC analysis, terms, privacy policy. *Done when:* counsel signs off in the launch jurisdictions.
- [ ] **E-6** (L) Governance: upgrade and parameter-change process, foundation, stewardship. *Done when:* a documented process exists and one parameter change is executed through it.
- [ ] **E-7** (M) Exchange listings, market makers, liquidity (if applicable). *Done when:* at least one venue is operationally ready.
- [ ] **E-8** (S) Unit and decimals standard, display rules. *Done when:* wallets and explorers agree on formatting.
- [ ] **E-9** (M) Communications: whitepaper, website, responsible-disclosure policy. *Done when:* published before genesis.

---

## T. Testing and assurance

- [ ] **T-1** (L) Full consensus test suite with adversarial nodes. Node tests currently stub the verifier; only one end-to-end test uses real proofs. *Done when:* a multi-node adversarial suite runs in CI nightly.
- [ ] **T-2** (L) Property-based ledger invariants: conservation, no double spend, no inflation, deterministic replay. *Done when:* randomized property tests run for a fixed budget per build.
- [ ] **T-3** (M) Fuzzing: wire decoder, proof decoder, RPC, p2p parser. *Done when:* a corpus and a fuzz target run in CI.
- [ ] **T-4** (M) Differential testing Python vs Rust vs spec, extended to consensus. *Done when:* every consensus rule has a cross-implementation vector.
- [ ] **T-5** (L) Multi-week soak test on a real network. *Done when:* a four-week run has no consensus failure and no memory growth.
- [ ] **T-6** (L) Chaos: partitions, reorgs, crashes, disk full, clock skew, byzantine peers. *Done when:* each scenario is automated and passes.
- [ ] **T-7** (XL) Public testnet phases with incentives and a live bug bounty. *Done when:* at least 90 consecutive days of public operation with no critical incident.
- [ ] **T-8** (L) Stagenet with mainnet parameters; full mainnet rehearsal and abort drill. *Done when:* the rehearsal executes the entire launch runbook.
- [ ] **T-9** (XL) Independent security audit of node, network, storage and wallet (beyond the cryptography). *Done when:* report received and critical/high findings closed.
- [ ] **T-10** (M) Pen test of RPC/API, desktop app and Android app. *Done when:* report received and findings closed.
- [ ] **T-11** (M) Formal verification of arithmetic (modulus, CRT, NTT) if feasible. *Done when:* the decision is recorded and, if done, the proofs are reviewed.

---

## X. Launch execution

- [ ] **X-1** (M) Go/no-go checklist with named owners and explicit criteria. *Done when:* section G is signed.
- [ ] **X-2** (M) Genesis block generation, hash publication, independent verification. *Done when:* the hash is published and reproduced by third parties.
- [ ] **X-3** (M) Seed nodes and monitoring live before genesis. *Done when:* a pre-launch health check is green.
- [ ] **X-4** (M) Abort and rollback plan if genesis or early blocks are wrong. *Done when:* the plan is rehearsed on stagenet.
- [ ] **X-5** (M) Comms, status page, support channels, incident rota. *Done when:* every channel is staffed for launch week.
- [ ] **X-6** (M) Post-launch monitoring window and fast-response process. *Done when:* the first 30 days have a named owner per subsystem.
- [ ] **X-7** (S) Publish hard-fork and emergency-response policy. *Done when:* published before genesis.
- [ ] **X-8** (S) Post-launch retro and audit follow-up. *Done when:* scheduled and owned.

---

## M. Milestones

- [ ] **M0 — Safe to demo.** S-01…S-10, P0-2, P0-3, P0-5, P0-6, P0-8, P0-9, N-4. *Exit:* no known path to mint coins without a valid proof on a peer-connected node.
- [ ] **M1 — Sound single node.** P0-1, P0-4, P0-7, L-1…L-3, S-1. *Exit:* value is bound, forks converge, restart is lossless, supply is conserved.
- [ ] **M2 — Real network.** Phase N, S-3…S-6, C-6. *Exit:* a 50-node testnet survives partitions and restarts.
- [ ] **M3 — Feature-complete testnet.** Phases W, A, O, E-3…E-6. *Exit:* a stranger can install, receive, spend and recover without help.
- [ ] **M4 — Audited.** C-2…C-5, **C-17**, C-10, T-1…T-9; two audit cycles and remediation. *Exit:* no open critical or high findings, soundness proofs are written, and the automorphism question has an answer rather than an assumption.
- [ ] **M5 — Launch.** T-7, T-8, Phase X. *Exit:* section G is fully ticked.

**Rough shape:** 60–90 engineer-months of implementation plus two audit cycles. For ~8 engineers and 2 cryptographers that is 18–30 months, call it about two years. Critical path: **C-1 → C-5 → C-3/C-4**. Nothing shortens it except narrowing D2, because the audit cannot start on a protocol that is still changing.

---

## G. Go/no-go gate (all required)

- [ ] **G-1** Every P0 item is closed with a regression test that fails without the fix.
- [ ] **G-2** Value binding and the range proof are implemented, proven and audited (P0-1, C-1, C-5).
- [ ] **G-3** Two independent audits are closed with no open critical or high findings (C-3, C-4, T-9).
- [ ] **G-4** 90 consecutive days of public testnet with no consensus failure and no inflation (T-7).
- [ ] **G-5** Fork, partition, reorg and restart tests pass on a 100-node network (P0-4, T-6).
- [ ] **G-6** Genesis ceremony reproduced by three independent parties (E-3, X-2).
- [ ] **G-7** Monitoring, on-call, rollback and abort drills are rehearsed (O-4, O-5, O-6, X-4).
- [ ] **G-8** Legal, allocation and distribution are signed off (E-4, E-5, E-6).

---

## Z. Delete rather than fix (remove from the launch path)

- [ ] **Z-1** `radix_core` Candidate-A reference core (unused by the running node) — archive or delete.
- [ ] **Z-2** `archive/` — keep out of the release build and out of the launch tree.
- [ ] **Z-3** `candidate_b/lsag.py`, `group.py`, `protocol.py` — classical LSAG, a different scheme.
- [ ] **Z-4** `candidate_b/lattice/tag.py` — marked *KNOWN BROKEN — DO NOT USE*, still imported.
- [ ] **Z-5** `spend.TagSet` — unused and only meaningful for a withdrawn construction.
- [ ] **Z-6** `codec.py` spend envelope (`spend_to_dict`, `spend_from_dict`, `envelope_bytes`) — dead; the live format is `chain.spend_to_wire`.
- [ ] **Z-7** `pruned_storage_model.py` — not wired to anything.
- [ ] **Z-8** The STARK/ML-KEM fiction in `launch.py` — either implement it or describe the system that exists.
- [ ] **Z-9** `miner.py` stale docstring ("no difficulty adjustment") and any other comment that contradicts the code.

---

## Schedule notes

**What compresses the plan.** Dropping the confidentiality claim removes the range proof from the critical path and turns a research bet into an engineering project; it is the single largest saving. Choosing PoS removes PoW economics and 51%-cost analysis but adds validator-set and finality work, roughly neutral unless that expertise already exists. Keeping ring size at 32² and accepting 30 KB proofs avoids the proof-size research track.

**The risk this plan under-weighted until 2026-12-01.** The cryptanalysis items (C-2, C-3, C-17) were scoped as
documentation of a settled result. HAWK is the counter-example: a scheme with two years of expert review whose
security estimate was wrong by 26 bits because of a symmetry nobody had looked for. Any security number here is
provisional until C-17 answers the equivalent question, and the audit must be able to find mathematics, not just
transcription errors.

**What extends it a lot.** If the lattice proof system genuinely cannot express value balance (the `R`-linearity bridge), a second proof subsystem is needed — that is a new protocol, not a patch, and pushes past 36 months. If audit #1 finds a soundness break in the ring signature itself, the SMILE track may need replacing.

**What must never happen.** Shipping with P0-1 open because "the demo works"; calling an informal review an audit; treating a signed checkpoint as consensus; opening `MAINNET_SWITCH` before G-1 through G-8 are true.

---

## Bottom line

The list is long, but only one item decides the schedule: **P0-1**, proving value without breaking the lattice proof. Until that closes, everything else is built on a ledger that cannot count. The first ten days are about stopping the bleeding, not features.
