# F-3 — Batch and parallel verification, and mempool admission under load

**Status: the verification stage is batched and parallel, throughput scales with cores, and the
mempool is shown to be limited by policy rather than by CPU. The fast path is differential-tested
against the shipped one. It is NOT wired into the node — `radix_testnet/` was out of this item's
write scope while other agents were working in it — so every block and mempool number that uses it
is a measured **counterfactual** on the real code path with the verifier swapped in this process,
and §8 states the exact two-file change that would wire it.**

The question F-3's done-when asks is *"throughput scales with cores"*. It does:

| question | answer | evidence |
|---|---|---|
| Is true algebraic batching available in SMILE as implemented? | **No.** The descent — `set_matrix` and the Fig. 8 recursion over a 1,024-member ring — is **84.9%** of a verification (pre-port; the set-matrix part is now ~2.9x faster, see §2's dated note) and depends on that proof's own `c'` and gammas. The only step a random-linear-combination batch check could amortise is the final equation: **0.13%** of the work. Two proofs of a block share nothing but the statement. | `proof_rust` stage timings, §2; `bench_batch` |
| What was built instead? | **Setup batching plus parallel proofs**: the keys and matrix are serialised once per block instead of once per proof, one verifier process per block instead of eight, and the independent proofs are verified across cores. | §3 |
| Does verification throughput scale with cores? | **Yes, sub-linearly.** On this 6C/12T machine, sustained verification goes **8.02 → 58.08 proofs/s** from 1 to 12 threads (**7.24×**); at the 6 physical cores it is **4.48×** (75% efficiency). It stops at ~7× because the per-verification working set (~7 MB) exceeds the per-core share of the 16 MB L3, not because of any dependency in the verifier. | §4 |
| Block of eight proofs, verification stage | shipped sequential **1,912.8 ms** → batched/parallel **316.8 ms** = **6.04×** (batching alone 1.76× at one thread, parallelism a further 3.44×). 34% of the result is serial Python encode + file I/O + Rust parse. | §4, §5 |
| `Chain.append`, full eight-transaction block | measured **3,611.4 ms** today → **1,763.2 ms** projected with the same glue and the batch verifier = **2.05×**; the verification share falls **2,204.5 → 356.3 ms (6.19×)**. The remaining cost is Python glue, unchanged by F-3. | §5 |
| Mempool admission | **Policy, not CPU.** As shipped on the measured revision (`node.py` `ab5546…`, §6): **0.263 tx/s** (8 transactions take 30.5 s; the cause is `PEER_VERIFY_BURST=2/10 s = 0.2 tx/s` by construction). The same code with the bucket lifted: **2.355 tx/s**; owner path **2.336 tx/s**. CPU headroom over the 0.667 tx/s target is **3.5×**. Parallel verification cannot raise a policy ceiling, and a one-transaction admission cannot use a batch. | §6 |
| Are fast and correct the same thing? | **Differentially tested**: 16 Python tests and 2 new Rust tests. Valid proofs accepted; tampered proof, substituted decoy, mismatched tag and wrong anchor each rejected by both paths and at every thread count; one bad proof flips only its own verdict; an undecodable proof is a verdict, not an abort; a malformed request exits 2; the fast encoders are byte-identical to the reference encoders. | §7 |

---

## 1. The question F-3 actually asks

`docs/LATENCY.md` §7.1 lists the changes that would take a full block from ~5.6 s of per-hop
validation to ~0.8–1.1 s, and one of them is *"batch/parallel verification (F-3)"*. F-3's item says
"Parallel and batch verification", and its done-when is "throughput scales with cores". Those are
three different questions wearing one name, and this document answers them separately:

1. **True algebraic batching** — can N proofs be verified with fewer operations than N independent
   verifications (shared NTTs, vectorised slots, one ring-pool pass)? Answer: no, and §2 measures
   the ceiling.
2. **Batching the setup** — can the per-proof *overhead* be shared (one request, one process, keys
   decoded once)? Answer: yes, and it is worth 1.76× on a block all by itself.
3. **Parallelism** — can the independent proofs use the cores? Answer: yes, and it is worth 3.44×
   more on top, measured.

A node needs all three answers, because "throughput scales with cores" is only meaningful once
(2) has removed the serial per-proof overhead that would otherwise cap the return from (3).

## 2. Is there algebraic structure to batch? Measured: no

The verifier's stages, timed with an observer hook on a real tagged proof at the shipped statement
shape (depth 2, `k=4` matrix rows plus one tag row, 1,024-member ring). `verifier.rs` gained a
`verify_observed` entry point exactly for this measurement. The hook marks the *start* of each
stage, so the elapsed time recorded at mark X is the time spent in the stage that ran before X;
the table reports the stage that ran, not the mark.

| stage | ms | share |
|---|---:|---:|
| bounds (norm checks) | 0.02 | 0.02% |
| units (challenge units + `w = B_0 z − c t_0`) | 3.99 | 3.36% |
| head (`ring_digest` over the 2.6 MB ring + transcript head) | 8.21 | 6.92% |
| c-prime draw | 0.04 | 0.04% |
| z-prime absorb | 0.00 | 0.00% |
| values (`A z'`) | 0.83 | 0.70% |
| f | 3.99 | 3.36% |
| **descent (`set_matrix` + Fig. 8 recursion)** | **100.70** | **84.86%** |
| gamma-m draws | 0.20 | 0.17% |
| final_x | 0.07 | 0.06% |
| total-10 / total-11 / total-12 | 0.18 | 0.15% |
| inner | 0.04 | 0.03% |
| h absorb | 0.00 | 0.00% |
| alphas / betas draws | 0.23 | 0.19% |
| c draw + range sum | 0.02 | 0.01% |
| **final equation (challenge check + `lhs` construction)** | **0.16** | **0.13%** |
| final equality compare | 0.00 | 0.00% |
| **one verification** | **118.7** | 100% |

`proof_rust/src/bin/bench_batch.rs` measures the same thing on its own rig, and prints the numbers
rather than asserting them: **descent 84.9%, final equation 0.13%**. The one step a random-linear-
combination batch check could amortise across proofs is therefore **0.13%** of the work; even
amortising it perfectly cannot pay for the challenge that would be drawn to do it.

> **Update 2026-12-03: the table above is pre-port, and its set-matrix share has fallen.**
> `set_matrix` was moved to the slot domain (`docs/PROOF-BUDGET.md` §3.1): the stage is
> **2.88x** faster on a captured real spend, so the set-matrix part of the descent is no
> longer 100.7 ms-equivalent. The descent share falls from **84.9%** to roughly **70%**
> and one verification from 118.7 ms to ~60 ms in-process (measured 58.4 ms), but the
> conclusion of this section does not move: the recursion still depends on each proof's
> own `c'` and gammas, and the final equation is still ~0.1% of the work.

Why the descent cannot be shared, from the code: `set_matrix` is `P = [-c' · pk_j]` — the set matrix
is built **from that proof's own `c'`** — and the recursion then consumes that proof's own gammas.
Two proofs over the same statement share the statement, and nothing else. The statement itself
(2.6 MB of ring, 33 KB matrix) is *input*, not algebra: batching can send it once, which is exactly
what §3 does.

The one shared computation that does exist is the ring digest: if two proofs were made over the
*same* ring, `ring_digest` (6.9% of a verification) could be cached. In a block the transactions
draw different decoys, so this never happens in practice, and on this machine it is 8 ms of 119 ms
anyway. It is noted so a reader can see the statement is complete rather than lucky.

**Conclusion.** There is no true batching of SMILE algebra in this implementation. That is a
finding, not a failure: the ceiling is 0.13%, measured. The word "batch" below always means
*batching the setup and the process*, and the speedup in §4 is *parallelism*.

## 3. What was built

Three pieces, none of which touches a consensus format:

| file | what it is |
|---|---|
| `proof_rust/src/verifier.rs` | `BatchEntry`/`BatchItem` and `verify_batch(keys, items, threads)`: a work-stealing thread pool over independent entries. Results are per-entry and in input order. A panic in one verification is a `false` for that entry only (`catch_unwind` inside the worker), so attacker bytes fail closed instead of taking the batch down. Also `verify_observed`, the stage-timing hook §2 uses. |
| `proof_rust/src/bin/verify_batch_request.rs` | The subprocess: reads one batch request, prints one verdict per line (`1`/`0`) in request order, exit 2 for a malformed *request*, `--threads N`, `--stats`. Magic `RADIXVB1` so a stale binary fails loudly. |
| `radix_core/candidate_b/lattice/batch_verify.py` | The Python side: request encoder (fast packers verified byte-identical to `ring.encode`/`Proof.encode`), `verify_batch(keys, entries, threads=0)`, `tagged_spend_entries` and `verify_tagged_spends` for the node's spend shape. Refuses a stale binary (`stale()`), refuses a malformed verdict stream, and refuses to build a batch of mixed parameter sets. |

**The request format** (documented in the binary's header) carries the public keys (`B_0`, the `b_i`,
the range and carry rows), the matrix `A_ext`, and then per proof: message, 1,024-member ring,
relations, proof bytes. A block of eight proofs is **21.52 MB**, against 8 × 2.97 MB = 23.76 MB for
the shipped path — the saving is smaller than one might guess because the ring dominates and is
per-proof; the big saving is that the Python side no longer *serialises the keys eight times* and
the process start is paid once.

**Determinism.** Every verdict is a pure function of its entry, computed exactly once, and returned
in input order. Thread count and scheduling change only how long the call takes. The batch binary's
`--stats` output is the only non-deterministic output and it goes to stderr; the verdict stream on
stdout is identical at every thread count (§7 asserts it in two separate processes).

**No wire-format change.** `PROTOCOL_VERSION` is untouched (at the revision this change landed;
D13 later moved the *block* protocol version to 2 and retired 1 — that is the difficulty fix, not
this batch change), no block or transaction byte changed, and the batch request is an internal
process boundary — not a consensus object. Nothing is invalidated by this change. (The batch
program's own format is versioned by its magic string, and
`tests/test_f3_batch_verify.py` pins the encoder's exact bytes against the reference encoders.)

## 4. Throughput scales with cores

Two measurements, because they answer different questions. The **pure-Rust** table isolates the
verifier from Python: 24 proofs, one request, `--stats` reports the parallel phase itself. 24 is
divisible by 1, 2, 3, 4, 6, 8 and 12, so the rate is core scaling and not wave quantisation. The
**Python end-to-end** table is the real interface a node would call: request construction, file
write, and the subprocess.

### 4.1 The parallel phase (Rust, `verification` stage only, 24 tagged proofs)

Machine quiet at the time (CPU 1.8% before, 1.3% after). Same run also in
`experiments/f3-results/verify.json`; `bench_batch` reproduces the shape independently
(8.52 → 58.67 proofs/s, 6.91× at 12 threads).

| threads | verify ms | proofs/s | speedup | efficiency |
|---:|---:|---:|---:|---:|
| 1 | 2,991.0 | **8.02** | 1.00× | 100% |
| 2 | 2,047.5 | 11.72 | 1.46× | 73% |
| 3 | 1,206.5 | 19.89 | 2.48× | 83% |
| 4 | 963.3 | 24.91 | 3.10× | 78% |
| **6** (physical cores) | 667.6 | **35.95** | **4.48×** | **75%** |
| 8 | 509.5 | 47.11 | 5.87× | 73% |
| 12 (logical threads) | 413.2 | **58.08** | **7.24×** | 60% |

### 4.2 The interface a node would call (8 proofs = one block, end-to-end)

| threads | total ms | build | write | subprocess | speedup vs 1 thread | Rust verify ms | Rust parse ms |
|---:|---:|---:|---:|---:|---:|---:|---:|
| 1 | 1,089.6 | 77.1 | 7.9 | 1,004.6 | 1.00× | 960.8 | 23.0 |
| 2 | 789.0 | 76.9 | 7.9 | 705.0 | 1.38× | 620.4 | 25.8 |
| 3 | 586.5 | 75.7 | 8.0 | 503.3 | 1.86× | 468.1 | 23.8 |
| 4 | 498.8 | 78.8 | 7.9 | 408.2 | 2.18× | 364.8 | 23.8 |
| 6 | 455.4 | 78.3 | 7.8 | 361.3 | 2.39× | 286.0 | 23.9 |
| 8 | **316.8** | 76.4 | 7.8 | 233.1 | **3.44×** | 187.0 | 35.9 |
| 12 | 335.7 | 77.1 | 7.8 | 237.6 | 3.25× | 182.6 | 23.4 |

p50 of four runs each; the full samples are in the result file. The shipped path on the same block
is 8 × 239.1 ms = **1,912.8 ms**, so:

* **batching alone** (one process, keys encoded once, one file) at one thread: **1.76×**;
* **parallelism** on top, 1 → 8 threads: **3.44×**;
* **together**: **6.04×** (1,912.8 → 316.8 ms).

This table is the isolated verification stage. §5 measures the same change *inside* `Chain.append`,
where the append's own per-transaction overhead adds a little to both sides (2,204.5 → 356.3 ms,
6.19×); the two agree on the mechanism and differ only in what is counted.

### 4.3 Where the scaling stops, and why

The parallel phase keeps improving to 12 threads (7.24×). What stops earlier is the *end-to-end*
call, at 3.44× on eight threads, and the two bounds are measurable:

1. **A serial part that does not shrink.** Python serialises the 21.52 MB request (77.1 ms) and
   writes it (7.9 ms), and Rust parses it before any worker starts (23.0 ms): ~108 ms. At one thread
   the call is 1,089.6 ms, so if the parallel part scaled perfectly an eight-thread call would be
   ~231 ms; it is 316.8 ms because the parallel part itself scales 5.14× (960.8 → 187.0 ms), not
   8×. The serial part is 34% of the best measured total — a share, not an Amdahl constant.
2. **Wave quantisation on a block.** A block is eight proofs. Six threads run 6 + 2 (two waves),
   which is why 6 threads (2.39×) is worse than 8 (3.44×) even though six is the physical core
   count. A node batching exactly one block per call should use eight threads on this machine or
   accept ~2.4×; the 24-proof measurement is the one that shows what the cores can do when the
   batch divides the thread count.

Inside the parallel phase, the sub-linear part (75% efficiency at six physical cores, 60% at twelve
logical) is consistent with L3 pressure rather than dependencies: one verification's working set is
the `set_matrix` output (128 × 1,024 quartic entries = **4.19 MB**) plus the statement ring
(2.6 MB) ≈ 7 MB, so three concurrent verifications already exceed this CPU's 16 MB L3. That is an
explanation consistent with the data, not a proof — cache counters were not read, and an
allocation-free verifier would be a different experiment. The 2-thread point is the noisiest
(1.46× here, 1.64–1.70× in other runs).

The practical reading: **throughput scales with cores to the hardware's memory behaviour, and the
ceiling on a block is now the serial Python↔Rust boundary, not the proof algebra.**

## 5. Block validation: `Chain.append` before and after

Eight-transaction block, 984 KB, real tagged proofs, quiet machine (CPU 0.5%). `verify_transactions`
is `Chain.append`'s own switch, and `chain.verify` is its verification hook, so "stubbed" is the
same code with only the proof check removed — the cleanest measurement of the verification share.

| measurement | ms (p50, n=2) |
|---|---:|
| `append` with the real verifier (today) | **3,611.4** |
| `append` with the verifier stubbed | 1,406.9 |
| `append(verify_transactions=False)` (decode + apply only) | 36.3 |
| decode + value binding for the block's transactions | 1,400.9 |

| derived | ms |
|---|---:|
| proof-verification share of `append` | 2,204.5 |
| batch verification of the same eight value-bound proofs (8 threads) | **356.3** |
| **verification-stage speedup** | **6.19×** |
| projected `append` with batch verification | **1,763.2** (**2.05×** vs today) |

The projection is `stub append + batch call`: everything the batch call needs beyond that (decode,
value binding) the stubbed path already pays, and F-3 changes none of the remaining glue. It is
labelled a projection because a real integration validates and applies in one pass (§8); the honest
claim is "the verification stage drops 6.2×, so the block append that contains it drops 2.05×".

**One-transaction block.** A one-input proof is a batch of one: there is no concurrency to win, and
only the request encoding and the process start are saved. Measured: append 428.4 ms, verifier
stubbed 179.8 ms, batch-of-one 153.8 ms, projection 333.5 ms (1.28×). That is the expected shape and
it is why the full-block number, not the one-spend number, is the F-3 result.

**What this does and does not fix.** It does not reach `docs/LATENCY.md` §7.1's ~0.8–1.1 s per-hop
projection, because that projection also assumes the async relay and the glue reduction (the
decode/binding/membership work S-3 has begun, `docs/S-3-INDEXING.md`). It removes the verification
term from the critical path: after F-3 the largest single term of a full-block append is Python
glue, which is the next item on §7.1's list.

## 6. Mempool admission under load: the limit is policy, not CPU

Measured on a quiet machine (CPU 8.8%; the small residue is another agent's load). The two
counterfactuals are made **on the node object in the measuring process** — removing
`node.peer_verify_budget.take` and replacing `node.chain.verify` with a batch-backed call. They are
not changes to `radix_testnet/node.py` (out of F-3's write scope). The shipped path is measured
with the shipped constants.

**Revision note, because the tree moved while this was being measured:** these numbers are of
`radix_testnet/node.py` SHA-256 `ab5546…`, which is also the revision `docs/LATENCY.md` measured.
After this measurement landed, a separate change (N-8) added a verification queue to `node.py` and
raised `PEER_VERIFY_BURST` from 2 to 8 — i.e. it began implementing exactly the fix this section's
finding calls for. So the "as shipped" row below is *the revision F-4 and F-3 measured*, not
necessarily today's node; the CPU ceiling in the same table is what any new budget has to be sized
against, and it does not move. The current node path should be re-measured by whoever lands N-8, as
its own evidence.

| path | 8 transactions take | rate | target 0.667 tx/s |
|---|---:|---:|---|
| peer-relayed, **as shipped** (first call admits 2 of 8, then retried to completion) | **30.47 s** | **0.263 tx/s** | **MISSED 2.5×** |
| peer-relayed, token bucket lifted | 3.40 s | **2.355 tx/s** | MET 3.5× |
| peer-relayed, bucket lifted + batch verifier (`Chain.verify` hook) | 2.73 s | **2.931 tx/s** | MET 4.4× |
| owner path (`submit_raw`, no policy) | 3.42 s | **2.336 tx/s** | MET 3.5× |
| four peers admitting concurrently, one node, bucket lifted | 3.35 s | 2.391 tx/s | no throughput gain from concurrency |

**The answer.** The shipped peer path admits at 0.2 tx/s *by construction*: `PEER_VERIFY_BURST=2`
per `PEER_VERIFY_INTERVAL=10 s`. The same code with the bucket lifted admits at 2.355 tx/s, and the
operator path — same verifier, no bucket — at 2.336 tx/s. **The limit is policy, not CPU.** This is
`docs/LATENCY.md` §4.4's verdict reproduced on a quieter machine (0.263 vs its 0.256 tx/s) with the
counterfactual added: the CPU carries 3.5× the target even while the verifier is sequential, so the
fix is the capacity-scaled budget (`docs/LATENCY.md` §7.2), not more cores.

**What F-3 does and does not add here.**

* A one-transaction-at-a-time admission cannot use a batch: the batch hook's 2.931 tx/s comes from
  the cheaper request encoding (86.9 ms → about 10 ms; measured in §4.2's `build` column and in
  `block.json`) and the single already-started process, not from concurrency. It is a 19% cut in
  per-transaction cost (423.2 → 341.5 ms), real but modest.
* The four-thread row is the important negative result: **one node's admission is serialised by
  `node.lock`, which is held across verification.** Four peers did not get 4× — they got the
  serial rate (3.35 s against 3.40 s for the same eight admissions one at a time) with inflated
  per-call latencies (p50 1,631 ms because a caller waits on the lock). More cores do not help
  admission until admission stops holding the lock across verification — a verification queue
  (PLAN N-8) or optimistic dedup-then-verify-then-check-again, which is a `radix_testnet` design
  change and not this item's.
* The Python reference backend is the one place CPU genuinely binds: 0.084 tx/s cannot meet the
  target (`docs/LATENCY.md` §4.4), and no amount of batching across a block fixes a 11.9 s
  per-transaction verifier. It must not be a running configuration.

## 7. Correctness: the fast path and the shipped path agree, including the negatives

The evidence has four layers.

**7.1 Rust unit tests** (`proof_rust/src/verifier.rs`, run by `cargo test --release`):

* `parallel_verification_agrees_with_sequential` (pre-existing) — `verify_many` agrees with
  sequential on three proofs and flips exactly one on tampering;
* `batch_verification_agrees_with_sequential_on_every_input` (new) — three proofs over **three
  different statements and three different messages**, so the batch is not a repeat of one input;
  verdicts equal the sequential answer at 1, 2, 3 and 5 threads; a tampered proof, a substituted
  decoy and a wrong message each flip only their own entry; a malformed item is a verdict, not an
  abort;
* `observed_stages_match_the_traced_stages` (new) — the observer hook `verify_observed` reports the
  same stages as `verify_traced`, so the stage timing of §2 is the real verifier and not a copy.

**7.2 Python differential tests** (`tests/test_f3_batch_verify.py`, 16 tests, marked `slow`) — on
**real tagged proofs** built by the Rust prover against the testnet parameters and value-adjusted
exactly as `Chain._check_spend` adjusts them:

| case | shipped sequential | batch | agrees |
|---|---|---|---|
| valid block (8 proofs) | accepted | accepted | yes |
| two-input spend (2 entries) | accepted | accepted | yes |
| tampered proof (response coefficient flipped) | rejected | rejected | yes |
| substituted decoy (one ring member replaced, honest member untouched) | rejected | rejected | yes |
| mismatched tag (proof checked against another transaction's tagged statement) | rejected | rejected | yes |
| wrong anchor (message changed) | rejected | rejected | yes |
| undecodable proof among valid ones | shipped path rejects at decode | `[true, false, true]` | survivors keep their verdicts |
| mixed batch, one bad proof | — | `[true, false, true]` in either order | only the bad entry flips |

and, on the same inputs: verdicts identical at **1, 2, 3, 4, 6, 8 and 12 threads**; two separate
processes on the same request bytes print identical output; the same request serialises
byte-identically twice; the fast encoders equal `ring.encode` / `Proof.encode` on every polynomial of
a proof (consensus bytes); a truncated, bad-magic or trailing-byte request exits **2** rather than
answering; a batch of mixed parameter sets is refused before it is run; and the **Python reference
verifier** independently agrees on the honest spend and rejects the re-anchored one.

**7.3 The property that matters most, stated plainly.** A batch verifier's failure mode is not "it
crashes": it is "N-1 good proofs make a bad one look good", or "a malformed item aborts and the
caller treats the abort as a failure", or "the answer depends on which core checked what". The tests
above cover each: per-entry verdicts in request order, `BatchItem::Invalid` → `false` without
aborting, `catch_unwind` per entry, and thread-count/order/process invariance.

**7.4 Exact commands run** (targeted modules, not the full suite, while other agents were active):

```
cargo test --release                                  # 72 lib tests + 3 + 1 integration: all pass
python -m pytest tests/test_f3_batch_verify.py -n 0 -q              # 16 passed
python -m pytest tests/test_hygiene.py tests/test_testnet_rust_backend.py \
                 tests/test_differential_rust.py -n 0 -q           # 20 passed
```

## 8. What would wire it into the node (not applied here)

`radix_testnet/` was outside this item's write scope (other agents were working in it), so the node
still verifies one proof per subprocess. The integration is two changes, both small:

1. **`radix_testnet/rust_backend.py::verify_tagged_spend`** — build one batch for the spend's inputs
   instead of a subprocess per input. Exact replacement:

   ```python
   from radix_core.candidate_b.lattice import batch_verify as BV

   def verify_tagged_spend(parameters, spend) -> bool:
       if not spend.balanced:
           return False
       if not BV.available():
           return _verify_tagged_spend_sequential(parameters, spend)  # current body
       return all(BV.verify_tagged_spends(parameters, [spend]))
   ```

   This alone only helps a two-input spend (the two inputs' proofs verify in one process) and, for
   a one-input spend, still avoids the reference encoder's 86.9 ms request build — but it does not
   parallelise anything across transactions. The real gain is change 2; wiring change 1 alone keeps
   the one-process-per-transaction serialisation.

2. **`radix_testnet/chain.py::Chain.append` / `_check_spend`** — split `_check_spend` into the
   non-proof rules (tags, balance, anchor, ring membership, value bounds) and the proof check, then
   in `append`: run the rules for every transaction, collect the `value_bound` spends, verify them
   **all in one batch**, then `_apply(block, verify_transactions=False)`. The current signature
   already supports the second half; the first half is a mechanical split of one function. The
   batch entry point is:

   ```python
   spends = []   # value_bound spend per transaction, anchor-state note values
   ...
   if not all(BV.verify_tagged_spends(self.parameters, spends)):
       raise ChainError("a transaction in the block does not verify")
   ```

   This is the change that turns §5's 6.19× verification-stage saving into a 2.05× block append.
   Since this measurement, a verification queue (N-8) has landed in `node.py`: its worker
   (`_verify_block_work` / `_verify_tx_work`) already owns a whole block or transaction off the
   relay thread, which is the natural place to call the block-level batch — the queue makes
   batching *across* transactions possible without the block path holding the chain lock on the
   receive thread. Batching belongs on top of N-8, not instead of it.

There is no wire-format change in either, so **no version bump and nothing is invalidated**.

**Two caveats for whoever applies it.** (a) The batch request carries the ring per proof: 21.52 MB
for a block, serialised in Python at 77 ms. The permanent fix is to move the ring pool into the
Rust verifier and send key references, which is a larger architecture change; the measured 34%
serial floor in §4.3 is that interface, not an artefact of this implementation. (b) Verification
inside `Chain.append` currently runs on the thread that holds the chain lock; batching it holds the
lock for the batch instead of for each proof. That is a smaller total hold, but the lock is a
correctness boundary (AUDIT-2 C-1) and the change should be reviewed as one.

## 9. What this measurement cannot claim

* **It is one desktop process.** No 50-node testnet, no WAN, no cross-host scheduling; subprocess
  start is 7.4 ms here and would differ elsewhere.
* **The node is not using it yet** (§8). Every block/mempool number that depends on the batch path
  is a counterfactual measured by replacing the verifier hook on the object; the shipped-code
  numbers (239.1 ms/proof, 0.263 tx/s) are real.
* **The machine was shared.** CPU load is recorded in every result file: verify 3.4%, mempool 8.8%,
  block 0.5%. The block section is the cleanest; the verify numbers drift by up to ~10% between
  runs, and the 2-thread point in §4.1 is the noisiest (1.46× here, 1.70× in another run).
* **The L3 explanation is an explanation.** The working-set size is arithmetic (4.19 MB set matrix +
  2.6 MB ring) and 16 MB is the CPU's L3, but no cache counters were read.
* **`radix_testnet/` changed during the work.** All three committed result files were produced on
  `chain.py` SHA-256 `29c5bd7b…` (S-3's indexed key pool, already in place, so the glue measured in
  §5 is post-S-3) and `node.py` `ab5546…` (the revision `docs/LATENCY.md` also measured). After the
  mempool section was measured, `node.py` changed again (N-8's verification queue and a raised
  `PEER_VERIFY_BURST` — see the revision note in §6). The verify and block numbers do not involve
  `node.py` at all; the mempool numbers describe the revision named above. The batch path is
  independent of both changes.
* **The batch interface's serial cost is measured, not solved.** 77 ms of Python encoding per block
  is 34% of the best total; a pool-in-Rust design would remove it and is not attempted here.
* **Full-block end-to-end latency is still not met** (`docs/LATENCY.md` T-1): F-3 removes the
  verification term, but the async relay and the remaining glue are separate items, and this
  document does not re-measure propagation.
* **Not measured:** NUMA, other CPUs, ARM/phones, larger rings (`DECOYS = 1024` only), more than
  eight proofs per block (the wire caps a block at eight today), and the 24-proof sustained workload
  reuses the eight real proofs three times — legitimate for a rate measurement (identical work per
  verification) but not eight independent statements.

## 10. Reproducing

```bash
# build (all binaries; the verifier changed, so every seam binary must be current)
cd proof_rust && cargo build --release

# the Rust-side evidence: stage split + algebraic-batching ceiling + parallel speedup
./target/release/bench_batch            # or cargo run --release --bin bench_batch

# the measurements this document is built on (~3.5 min total; ~70 s / ~65 s / ~36 s)
python experiments/f3_parallel.py verify     # batch vs shipped, scaling, differential
python experiments/f3_parallel.py mempool    # admission before/after, concurrency
python experiments/f3_parallel.py block      # append before/after
python experiments/f3_parallel.py all

# the correctness gate
python -m pytest tests/test_f3_batch_verify.py -n 0 -q
cargo test --release
```

Results are in `experiments/f3-results/`:

| file | what it backs |
|---|---|
| `verify.json` | shipped per-proof cost and decomposition, batch of 8 at 1–12 threads, sustained 24-proof scaling, differential summary, stage timings, machine report, module SHA-256s, CPU load |
| `mempool.json` | owner path, peer path as shipped, bucket lifted, batch hook, four concurrent peers, policy constants |
| `block.json` | `Chain.append` real/stubbed/apply-only, decode+binding, batch verification, projection, one-transaction block |
| `rust_bench_batch.txt` | the pure-Rust benchmark's full output (stage split, sustained scaling), kept as text because it is a program's report, not a measurement harness's result |
