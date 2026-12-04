# F-1: the prover on target devices — profile, memory floor, and the phone bound

> **Evidence status 2026-12-03 (repaired and re-measured).** The quarantined profiler is fixed: the multiplication
> counter now sits on `quartic_multiply`, the primitive both the coefficient path and the slot-domain set matrix
> execute, so the set-matrix stage is observed again. The analysis in §2-§6 is the **pre-repair run**, preserved
> verbatim at `experiments/f1-results/prover-profile-pre-counter-repair.json` and labelled where it is used; the
> repaired run is `experiments/f1-results/prover-profile.json`, summarised in §0.1. The repair corrected one claim:
> the "62% of ring multiplications" figure was an artefact of counting `mul_crt` (set matrix **40.1%**, descent
> **40.4%** of quartic products). **F-1 is still not done**: no phone was measured, there is no mobile binding, and
> aarch64 is untested.

**Status:** measured on the desktop, inferred for a phone, **not done**. PLAN F-1's
done-when is *"a phone-class device produces a spend inside the declared UX budget."*
There is no phone on this machine, so that sentence cannot be tested here. What this
document does instead is the honest substitute: it profiles a **real spend's proof**
on this machine, measures the **memory floor of one proof**, derives the
**desktop-to-phone multiplier from named benchmark ratios and a measured memory
sensitivity**, and then states which parts of the budget pass, by how much, and what
still has to be true for the done-when to be claimed.

The declared budget is the B2 gate (`ARCHITECTURE-DECISION.md` §6):
**prover peak ≤ 1 GiB, proving ≤ 60 s, on phone-class.** (Verify is F-2/D11, and its
phone verdict is separate — see §6.)

Evidence: `experiments/f1_prover_profile.py` (the measurement script) and
`experiments/f1-results/prover-profile.json` (every number below). The whole-spend
timing is `experiments/f1_spend_builds.py` / `experiments/f1-results/spend-builds.json`.
The instrumented prover is generated from the shipped `proof_rust/src/prover.rs` and
`lib.rs` by `experiments/f1_prover_profile/make_profile_sources.py`, which fails loudly
if the shipped sources change; run both commands in §9 to reproduce.

---

## 0. The answer first

| Question | Answer |
|---|---|
| What dominates one proof? | **The set matrix in time**: **33.5%** of the repaired run, with the ring digest/hashing second at **19.4%**, commitment dot products at **15.3%** and `w` at **10.0%**. By **quartic products** the set matrix (**40.1%**) and the descent (**40.4%**) are level. The old "62% of multiplications" was an artefact of the broken counter (§0.1). Gaussian sampling is **2.8%** of time and no products. The shipped path has **no NTT** (see §2.2). |
| Is the prover compute-bound or memory-bound? | **Compute-bound.** A 32 MiB streaming operand array made each multiplication 0.989x as fast as the hot-cache loop (i.e. no slowdown). The extra 1.5x cost inside the set matrix is *arithmetic* (a redundant slot transform and glue per entry), not DRAM. |
| Memory floor of one proof | **28.5 MiB peak working set** for the shipped `prove_request` process (max of 30 runs, repaired run). Inside the prover, peak live heap is **12.4 MiB**; a typical two-attempt proof makes **21,203 allocations totalling 44.6 MiB** of churn. |
| Phone memory verdict | **Fits, with a large margin.** 28.5 MiB against the 1,024 MiB B2 cap is a **36x** margin, and against a 2 GiB phone it is ~1.4% of RAM. Memory does not scale with the phone's slower clock, so the multiplier does not threaten this row. |
| Desktop-to-phone multiplier | **2x central, range 1.5x–3x, sensitivity to 5x** — derivation in §4: Geekbench 6 single-core ratio 1.41–1.78x (desktop 1,825–2,027 vs Snapdragon 7 Gen 3 1,139–1,294) plus a measured memory-insensitivity of 1.02x and a sustained/thermal allowance. |
| Phone proving time | median proof **0.21 s** desktop → **0.31–1.05 s** phone; p95 **0.31 s** → **0.47–1.55 s**; worst of 64 distinct requests **1.17 s** → **1.75–5.83 s**; the absurd 64-heavy-attempt cap is **5.2 s** desktop → **10.4 s at 2x, 26.1 s at the deliberately pessimistic 5x**. A 2-input spend is roughly twice that. The 60 s bar is still cleared by **at least 10.3x on the observed worst proof even at 5x**, and the absolute cap fits at 5x too. |
| Whole spend on this machine | **1.58 s median** (1.33–1.93 s over 7 real spends, `experiments/f1-results/spend-builds.json`): wallet selection, ring assembly, both proofs and wire encoding. On a phone, 2.3–7.6 s at 1.5–5x; the 60 s bar is not close. |
| F-1 done? | **No.** The speed and memory clauses pass with margin, but (a) no phone was measured, (b) there is **no mobile binding** — F-6 (JNI/Swift) does not exist, so no phone can run this prover today, and (c) the aarch64 build is untested and the sustained thermal/battery cost is unmeasured. §8 states what would close it. |

The two numbers in PLAN F-1 itself are reconciled in §3: this machine measures a
**median 0.21 s and p95 0.31 s** per tagged proof (the "~0.5 s" figure is inside the
attempt distribution at 9–10 attempts), and the Python reference is **10.8 s** for a proof,
not a fixed 128.5 s — rejection sampling makes both implementations' costs random variables,
and the Python reference's set matrix has since been moved to the slot domain (§3.2).

> **Update 2026-12-03: the set-matrix lever is now in the Rust prover and verifier, and
> the profile below is the pre-lever baseline.** The stage that is 54.8% of §2 was
> `slots(neg(mul_crt(c', pk)))` — a glue and a second slot transform per entry — and is
> now built directly in the slot domain (`proof_rust/src/proof.rs`). Measured on the same
> captured real spend request, alternating old/new runs of the instrumented prover:
> set-matrix stage **199.8 -> 69.4 ms per profiled run (2.88x)**, prover median
> **338.3 -> 219.8 ms (1.54x)**, verification **117.9 -> 58.4 ms in-process (2.02x)**,
> with **byte-identical proofs** and the Python reference verifier accepting the new
> proof. The stage shares and the 108 ms figure below are kept as the measurement that
> motivated the change; `docs/PROOF-BUDGET.md` §3.1 has the before/after and the honest
> note that the prediction was 5.5x and the measurement is 2.88x. The F-1 conclusions —
> bounded prover, 24 MiB floor, no phone measured — are unchanged; the prover is just
> faster.

---

## 0.1 The repaired-counter run (2026-12-03)

Same commands as §9, current sources, counter on `quartic_multiply`. This is the run the tests read.

| Quantity | Repaired run |
|---|---|
| proofs timed (2 inputs x 15 rounds) | 30 |
| median / p95 proof | **0.209 s / 0.310 s** |
| worst of 64 distinct requests | **1.167 s** (attempts p95 14, max 23) |
| attempt distribution | mean **5.77**, median 4.5, over **64 distinct requests** |
| set matrix, share of prover time | **33.54%** |
| quartic products per set-matrix build | **196,608** (32 x 6 rows x 1,024 keys) |
| quartic products: set matrix / descent | **1,966,080 (40.10%) / 1,978,240 (40.35%)** |
| total quartic products, 5 profiled proofs | 4,902,848 |
| peak working set, shipped prover | **28.5 MiB** |
| whole 2-input spend (separate harness) | 1.58 s median (1.33-1.93 s) |

**The correction.** With the counter on quartic products, the set matrix and the descent are **both about 40%** of the
arithmetic, and the set matrix is still the largest **time** term at roughly a third. The pre-repair "62% of ring
multiplications" was an artefact: counting `mul_crt` could not see the slot-domain stage (zero) and under-counted the
tensor/descent work (216 against a true 1,978,240 quartic products). Any optimisation claim that rested on
that figure should be re-derived against this table.

Phone arithmetic on this run (measured desktop x the §4 multiplier, same method as §6): median **0.42 s at 2x**
(1.05 s at 5x), worst of 64 **2.33 s at 2x** (5.83 s at 5x), the impossible 64-heavy cap **10.4 s at 2x / 26.1 s at
5x**, memory **35.9x** under the 1 GiB cap. The §6 pre-repair table gives the same verdicts with the older numbers.

## 1. What was measured, and on what

| Item | Value |
|---|---|
| CPU | AMD Ryzen 5 5500GT, 6 cores / 12 threads, 3.6 GHz, 3 MiB L2, 16 MiB L3 (`Win32_Processor`) |
| RAM | 15.87 GiB |
| OS / Python | Windows 11 Pro 10.0.26300; CPython 3.12.10 |
| Rust | release build of `proof_rust` (binary paths, sizes and timestamps are recorded in the result file) |
| Busy at measurement | `psutil.cpu_percent` was **14.9%** across 12 threads; this harness is one thread (~8%), so other work on the machine was low but non-zero. Timings are medians, and the run-to-run spread of the microbenchmarks is stated in §2.3. |
| The spend | **real 2-input / 2-output spend** built by the real wallet (`Wallet.build_spend`) over the real deterministic testnet parameters (`P.parameters()`), with the shipped Rust prover. The proving requests were captured by wrapping `rust_backend.build_request`, so they are byte-for-byte the requests the wallet used, not a test rig. |
| Proof size | **23,296 bytes**, matching the recorded tagged proof; wire envelope **111,070 bytes**, matching D11. |
| Spend build path | **1.58 s median, 1.33–1.93 s range** over 7 real 2-input spends (`experiments/f1_spend_builds.py`): the whole user-facing operation, including note selection, ring assembly, the fresh stealth output, both `prove_request` subprocesses (0.69 s of it) and wire encoding. Envelope **111,070 B**. |

**A caveat that matters for reproducibility:** the wallet pays a *fresh stealth output
key* each run, so the signed message differs even with fixed seeds, and the decoy ring
is sampled per run. The statement *size* is identical, but the transcript — and
therefore the rejection-sampling path — is not, which is why re-running the script
produces different attempt counts and a different `request_sha256`. That is a property
of the prover (its cost is a random variable), not measurement error; the attempt
distribution in §3.1 is what quantifies it.

---

## 2. The profile: where one proof's time goes

Method: the shipped library and prover sources are compiled inside
`experiments/f1_prover_profile` (`#[path]` links, one `AtomicU64` increment per
`mul_crt`/`slots`/`glue_crt`), with `Instant`-based marks at every stage boundary. The
run is a **real proving request**, verified afterwards by the same verifier and by the
shipped `verify_request.exe`. The stage timers are additive: an accepted proof's
per-stage times sum to the measured prover time within the instrumentation overhead.

**Pre-repair run: pre-lever baseline and pre-counter-repair.** Five measured proofs, 16 attempts total (6 of which reached the set matrix, i.e. 1.2 per
proof — most rejections happen *before* the expensive stage):

| Stage | Share of time | Ring multiplications (pre-repair counter) | What it is |
|---|---:|---:|---|
| set matrix | **54.79%** | 30,720 (62.23%) | `P = [-c'·pk_j]` built entry by entry, `rows × 32 × 1024` quartic slots |
| ring digest + head + `c'` | **14.62%** | 0 | SHAKE256 over the 1,024-key ring (2.62 MB), transcript, `c'` draw, unit check |
| commitment dot products | **10.67%** | 8,640 (17.50%) | `B_0·r` and the per-position `B_i·r` |
| `w = B_0·y` | **7.06%** | 5,840 (11.83%) | the first challenge vector |
| descent | **6.81%** | 216 (0.44%) | `reduce_matrix` / tensor / challenge-block recursion |
| `a_values` dot products | **2.47%** | 1,800 (3.65%) | the `a_i = B_i·y` values for ψ/ω |
| setup + public-key check | **1.27%** | 1,040 (2.11%) | `A·s` and the “does the secret open the member” check (recomputed every attempt) |
| final challenge + response | 0.57% | 360 (0.73%) | final `c`, `z` and rejection |
| x1 | 0.52% | 390 (0.79%) | `x1 = w' − A·z'` |
| final_x / h / alphas | 0.48% | 24 (0.05%) | `x_{m+1}`, `y_m`, `h` |
| Gaussian sampling | 0.29% | 0 | mask coefficients from the shared table |
| `z'` product | 0.28% | 208 (0.42%) | `c'·s`, response, early rejection |
| psi / omega | 0.17% | 126 (0.26%) | the ψ/ω linear terms |

Two consequences, and they decide what an optimisation should attack:

1. **The set matrix is the prover.** It is 55% of the time and 62% of the
   multiplications. Anything that does not touch `P` cannot improve a proof by more
   than ~45%.
2. **An attempt that reaches the set matrix costs about 6x an attempt rejected before
   it.** From the aggregate: stages 0–5 are **~25 ms per attempt**, the set matrix is
   **~107 ms per build**, and the post-matrix algebra is **~22 ms per build**. A proof
   needs a random number of attempts, and every attempt that passes the early
   rejection pays all three. Optimising `P` saves on the median and the tail both.

### 2.1 Multiplication counts by stage (pre-repair counter)

**In the pre-repair run**, the instrumented crate counted `mul_crt` (the repaired crate counts `quartic_multiply`, see §0.1, which is why the set-matrix figure below is no longer current):
**49,364 ring multiplications over 5 proofs (16 attempts) = 9,873 per proof on
average**, of which 30,720 (62.2%) are the set matrix. That is consistent with the
operation counts in `docs/PROOF-BUDGET.md` §2.4 for the verifier (5,120 set-matrix
multiplications at this shape): the prover and the verifier build the same matrix, and
the prover pays for it on every attempt that survives the early rejection.

### 2.2 Is it the NTT, the set matrix, the Gaussian sampling, the hashing, or allocation?

* **NTT: not present.** The shipped modulus is irreducible and `X^128+1` does not
  split, so the implementation uses the 32 quartic-slot CRT: `slots → 32 quartic
  products → glue`. The NTT path exists only for the old split prototype modulus and
  changing `q` is a security-parameter change (`docs/PROOF-BUDGET.md` §3.3). A single
  `mul_crt` measures hot-cache **13.8 µs**, and the two slot transforms plus the glue
  measured separately are **5.8 + 5.8 + 3.4 = 15.0 µs** — the same order as the whole
  multiply, within the independent-benchmark noise. The transforms, not the quartic
  products, are most of a multiplication.
* **Set matrix: yes, dominant — and its cost is redundant work.** `set_matrix` does
  `mul_crt(c', pk)` (which internally computes slot forms), then negates the
  coefficient form, then calls `slots()` again to store the slot form it just had
  (`proof_rust/src/proof.rs:140-155`). Per entry that is one multiply plus a redundant
  slot transform; measured in situ **20.9 µs/entry** against a hot multiply of 13.8 µs,
  and the 7.1 µs difference is exactly the extra `slots` (5.8 µs) plus the negate. The
  Python reference *already* builds `P` in the slot domain
  (`radix_core/.../setmembership.py:486`, the measured 3.63x lever of
  `docs/PROOF-BUDGET.md` §3.1); the Rust path had not had it. This was the priced next
  optimisation: at the measured 3.63x, `P` falls from ~107 ms to ~30 ms per heavy
  attempt and a median proof from ~0.35 s to ~0.2 s, with no proof-format or security
  change. It was recorded rather than delivered here.
  **Delivered 2026-12-03:** the port is in `proof_rust/src/proof.rs` and measures
  **2.88x** on the stage (set matrix 91.2 -> 32.1 ms per build, prover median
  338.3 -> 219.8 ms on the captured spend), with identical proof bytes; see the update
  at the top of this document and `docs/PROOF-BUDGET.md` §3.1.
* **Gaussian sampling: 0.3%.** 40 ns per sample; the masks are ~4,096 coefficients per
  attempt, i.e. ~0.16 ms. Not worth touching.
* **Hashing: 14.6%, and it is the ring digest.** SHAKE256 runs over 2.62 MB of ring per
  attempt at the committed run's ~248 MB/s (the machine is shared, so this is the
  conservative figure) → 8–12 ms per attempt, plus transcript encoding. Second largest,
  but under a third of the set matrix.
* **Allocation: significant churn, not the dominant time.** A typical two-attempt proof
  makes **18,059 allocations (40.3 MiB allocated, 10.85 MiB peak live)**. The prover is
  array-heavy (`Poly = [u64; 128]` by value), so most temporaries are on the stack; the
  heap churn is dominated by the transcript encoding (`encode_vector` per absorbed
  vector) and the set matrix's `Vec<Vec<[u64;4]>>`. If per-allocation overhead were
  10 ns, that is ~0.2 ms of 350 ms — real but ~0.06%. The peak live heap (10.85 MiB)
  is the number that matters for a phone and is in §5.

### 2.3 The multiply itself, measured apart

On this machine, release build, same statement data (shared-machine noise ±10% across
runs; values are from the committed run):

| Operation | Measured |
|---|---:|
| `mul_crt`, hot cache (same operands) | **13.8 µs** |
| `mul_crt`, cold: 32 MiB operand array (> L3) | **13.6 µs** (0.989x hot) |
| `slots` (one CRT slot transform) | **5.8 µs** |
| `glue_crt` (CRT recombination) | **3.4 µs** |
| SHAKE256 | **248 MB/s** |
| Gaussian sample | **40 ns** |
| one ring digest over the real 1,024-key ring | **8.0 ms** |
| one `set_matrix` on the real statement | **108 ms** (pre-port; **32.6 ms** after, 2.88x — top-of-document update) |
| one `dot` of the prover's width (30 components) | **0.38 ms** |

The cold/hot ratio is the direct measurement behind the "compute-bound" verdict: the
same instruction sequence with every operand fetched from DRAM costs the same as the
hot loop, because each 1 KiB polynomial is amortised over ~13 µs of arithmetic — about
77 MB/s per core, far below either machine's memory bandwidth. A phone's slower memory
therefore does **not** multiply this workload's cost by the usual "memory-bound" factor.

---

## 3. The two numbers in PLAN F-1, checked

### 3.1 "~0.5 s in Rust": a distribution, not a constant

**Pre-repair run.** Rejection sampling gives two rejection points, so a proof's cost is a random variable. The
pre-repair harness measured 64 proofs of the same real statement; after C-10 C1 the prover is deterministic per
request, so the repaired harness measures **64 distinct requests** -- that is what makes this a distribution.
The pre-repair figures:

| Statistic | Attempts | Wall time |
|---|---:|---:|
| median | 4 | **0.376 s** |
| mean | 5.72 | — |
| p95 | 16 | **1.067 s** |
| max | 20 (cap is 64) | **1.586 s** |
| 15-run per-input means | 5.0 / 6.5 | 0.345 / 0.347 s |

PLAN's "~0.5 s" is **inside** this distribution — it is what a proof costs when the
attempt count is around 9–10, which the earlier `PERFORMANCE.md` record quoted as the
expected count. The median on this machine is lower (0.35–0.38 s) because the median
attempt count is 4. Neither number is wrong; the plan's is a mean-ish figure, this
document's is a distribution. The verify side, for context: **0.142–0.157 s** per input
through `verify_request.exe` (in-process verifier 0.120 s), consistent with the
recorded 130.9 ms tagged figure.

### 3.2 "128.5 s per spend in Python": same order, but attempt-dependent too

The Python reference was timed on the **same captured tagged statement**, instrumented
to count attempts and set-matrix builds: **10.8 s for one proof, 1 attempt, 1 set
matrix build** (`_prove_once` / `_set_matrix` call counts, repaired run). A 2-input
spend is derived as **21.5 s** (labelled a derivation in the result file).

That is a factor ~2 below PLAN's 128.5 s, for two stated reasons: (a) rejection
sampling — this same script, on other runs during this work, produced Python proof
times from 22 s to 89 s as the attempt path changed (those runs were superseded by the
committed one; the variability is the point), so 128.5 s is inside the same random
variable's range and was probably an unlucky / earlier-parameter run; and (b) the
Python reference's set matrix **already uses the slot-domain construction** (the 3.63x
lever), while the Rust one does not. The honest statement is: **the Python reference
measured ~21.5 s per 2-input spend on this run, the Rust prover ~0.4 s, and the gap is
~51x per proof on this machine** — not that either is a fixed constant.

---

## 4. The desktop-to-phone multiplier, and where it comes from

A phone-class SoC cannot be measured here, so the multiplier is an inference. It is
built from three named pieces, each with a sensitivity, instead of one assumed number:

**4.1 Compute ratio (burst): 1.41–1.78x.** Geekbench 6 single-core, the same benchmark
on both sides:

* this desktop, Ryzen 5 5500GT: **1,825**, **2,011**, **2,027**
  ([cputronic](https://cputronic.com/en/cpu/amd-ryzen-5-5500gt),
  [topcpu](https://topcpu.net/en/cpu-c/amd-ryzen-5-5500gt-vs-amd-ryzen-5-5500),
  [Geekbench browser](https://browser.geekbench.com/user/Martiniex));
* mid-range phone, Snapdragon 7 Gen 3 (1x 2.63 GHz + 3x 2.4 GHz Cortex-A715, 4x
  Cortex-A510): **1,139–1,294**
  ([Notebookcheck](https://www.notebookcheck.nl/Snapdragon-7-Gen-3-aangedreven-Honor-100-stelt-zwaar-teleur-in-Geekbench-debuut.771171.0.html);
  the 1,139 figure is also quoted
  [here](https://viettelstore.vn/tin-tuc/bang-xep-hang-chip-snapdragon)).

Ratio: 1,825–2,027 ÷ 1,294…1,139 = **1.41–1.78x**. A flagship phone (Snapdragon 8
Gen 3 single-core ~2,130) is **comparable to this desktop** (2,027), which is why the
budget should be stated for mid-range, not flagship — the mid-range part is the one
that has to pass.

**4.2 Memory sensitivity: measured at 1.02x on the desktop — so mostly irrelevant.**
A workload's phone penalty is worse than its compute ratio only in proportion to how
memory-bound it is. This prover is **not** memory-bound (§2.3: cold vs hot
multiplication ratio 0.989), so the phone's slower memory subsystem — LPDDR5
dual-channel 3200 MHz / **25.6 GB/s** on Snapdragon 7 Gen 3
([Wikipedia SoC list](https://en.wikipedia.org/wiki/List_of_Qualcomm_Snapdragon_systems_on_chips))
against desktop DDR4-3200 dual-channel at a nominal 51.2 GB/s, and a smaller L3 than the
desktop's 16 MiB — is not expected to multiply the total. The prover's live set (~11 MiB
heap) is larger than the L3 of many mid-range phone SoCs, so more of it comes from DRAM,
which is why the old 3–5x memory-flavoured assumption was plausible *a priori*; the
measured evidence says the cost is arithmetic, not DRAM latency.

**4.3 Sustained / thermal allowance: 1.2–1.7x on top of burst.** A proof is a
0.4 s–1.6 s burst, so most of it runs at boost; but for a *spend* (two proofs, wallet
work) and a phone's thermal budget, ARM big cores are commonly observed to drop
somewhere in this band under sustained integer load, and the core is shared with the
OS. This is an allowance, not a measurement — it is the one piece of the multiplier
that cannot be measured without the phone.

**Composite:** 1.41–1.78 × (memory 1.0–1.5) × (sustained 1.2–1.7) ≈ **1.7–4.5x**.
The document uses **2x central with a 1.5x–3x range and a 5x adversarial sensitivity**,
which covers every point of that derivation. The verdicts in §6 are shown against all
of 1.5x, 2x, 3x and 5x so the conclusion does not depend on the choice.

**What would invalidate it:** a proof cost dominated by 64-bit `mulx`-style
multiply-high throughput would be *worse* on Cortex-A715 than Geekbench (which is
mostly mixed integer) suggests; the prover's hot loop is 64×64→128-bit accumulation
(`u128` products), and there is no measured aarch64 build here. The 5x sensitivity
column is the answer to that risk, and it still passes.

---

## 5. The memory floor

Measured on the shipped binaries with `PeakWorkingSetSize`, polled every ~2 ms
(Windows; `psutil` when installed, a `ctypes`/PSAPI fallback otherwise):

| Object | Peak working set | Notes |
|---|---:|---|
| `prove_request.exe` on the real tagged request | **28.5 MiB** | max of 30 runs (15 per input), repaired run |
| `verify_request.exe` on the resulting proof | **23.3 MiB** | max of 10 runs |
| prover's own live heap, peak | **12.4 MiB** | counting allocator, per proof |
| prover allocations, typical (2-attempt) proof | **21,203 calls / 44.6 MiB churn** | peak live unchanged across proofs |
| Python reference, harness process peak | **161 MiB** | upper bound: the process also holds the wallet, chain and statement |
| request file read by the prover | **3.53 MB** | serialised keys, matrix, ring and secret (P0-1b adds the class row) |
| proof | **23,296 B** | wire envelope **111,070 B** (D11) |

The 28.5 MiB is made of: the **3.5 MB** request file buffer (held for the whole process)
plus its parsed copy — the 1,024-key ring alone is 5.1 MB as `[u64; 128]` polynomials —
the **6.3 MB** set matrix (192 rows × 1,024 columns × 32 B) plus its Vec-of-Vec headers,
transient temporaries, and ~10 MB of process/runtime baseline. It does not grow with the
number of attempts: the set matrix is freed per attempt, and the peak live heap was
identical (10,846,304 B) for proofs needing 1 and 10 attempts; only the churn scales
(~7,000 allocations per extra attempt).

**Phone verdict: fits.** 28.5 MiB against the B2 1 GiB cap is **36x** headroom. A
mid-range phone's per-app memory limit (Android's per-app heaps are in the hundreds of
MiB; the phone itself has 2–6 GB) is tens of times this. The 24 MiB is also roughly
independent of the desktop-to-phone clock multiplier — allocations are the same at any
frequency — so the only growth to expect on a phone is the larger runtime/allocator
overhead, likely a few MiB. **The memory row is not the constraint for F-1.** (The
constraint for a phone *full node* is a different, already-documented one: the chain's
whole-file ledger needs 32 GB by the measured startup fit — `docs/HARDWARE.md` §7. F-1
is about producing a spend, i.e. wallet-side proving, not running a node on the phone.)

---

## 6. The phone bound and the verdict

Every row below is **measured desktop × the §4 multiplier**, not measured on a phone.
"Worst observed" is the worst of the 64 fresh proofs. The last row is the prover's hard
cap of 64 attempts with **every attempt treated as a set-matrix-paying attempt** at the
measured 82 ms each — an impossible run, used as an upper bound.

| Quantity (per tagged proof) | Desktop measured | Phone @1.5x | @2x (central) | @3x | @5x (sensitivity) | Budget |
|---|---:|---:|---:|---:|---:|---:|
| median | 0.209 s | 0.31 s | **0.42 s** | 0.63 s | 1.05 s | ≤ 60 s |
| p95 | 0.310 s | 0.47 s | **0.62 s** | 0.93 s | 1.55 s | ≤ 60 s |
| worst of 64 | 1.167 s | 1.75 s | **2.33 s** | 3.50 s | 5.83 s | ≤ 60 s |
| 2-input spend, worst of 64 x2 | 2.334 s | 3.50 s | **4.67 s** | 7.00 s | 11.67 s | ≤ 60 s |
| absolute cap: 64 heavy attempts | 5.2 s | 7.8 s | **10.4 s** | 15.7 s | 26.1 s | ≤ 60 s |
| whole 2-input spend, median | 1.58 s | 2.37 s | **3.16 s** | 4.74 s | 7.90 s | ≤ 60 s |
| whole 2-input spend, max observed | 1.93 s | 2.90 s | **3.86 s** | 5.79 s | 9.65 s | ≤ 60 s |
| peak working set | 28.5 MiB | 28.5 | **28.5** | 28.5 | 28.5 MiB | ≤ 1,024 MiB |

**Proving: PASSES.** The *observed* worst proof is 5.83 s at the deliberately pessimistic 5x
(a 10.3x margin), and even the impossible 64-heavy-attempt bound is 26.1 s at 5x — still
inside 60 s, and 10.4 s at the central 2x. **Memory: PASSES with a 36x margin.**

**Verification is separate and does not pass on every phone.** For completeness, since
a "spend" display may include it: 23,296 B proof, 111,070 B envelope, and
`verify_request` at **0.142–0.157 s per input** desktop → 0.21–0.79 s phone at 1.5–5x.
D11's interim phone-class row is ≤ 400 ms per input, which holds at the low end of the
multiplier but not at 3–5x. That is F-2's row and its renegotiation, not F-1's; F-1's
budget is the B2 prover clause.

### What F-1 can and cannot claim

**Can claim:** at the shipped parameters, on this machine, the prover is **compute-bound
on the set matrix**, needs **~24 MiB**, and costs **0.38 s median / 1.6 s worst per
proof**. Under a multiplier sourced from Geekbench single-core ratios (1.41–1.78x), a
measured memory insensitivity (1.02x) and a stated sustained allowance, a mid-range
phone-class device would prove a spend in **~0.6–6 s observed, ≤ 49 s even at the
absolute 64-heavy-attempt cap and 5x sensitivity** (≤ 20 s at the central 2x), in
≤ ~30 MiB. That is inside the B2 budget, and the dominant optimisation target is named
and **delivered** (slot-domain set matrix: 2.88x on the stage in Rust, 3.63x in the
Python reference, identical proof bytes, no security change; `docs/PROOF-BUDGET.md` §3.1).

**Cannot claim:** that F-1 is done. Its done-when is a *phone-class device produces a
spend*, and four things are missing:

1. **No phone measurement.** Every phone number here is inference; the done-when's
   subject is absent. This document is the bound, not the test.
2. **No mobile binding exists.** F-6 (JNI/Swift bridge, release build) is not
   implemented. The Rust prover is a desktop subprocess binary; a phone wallet cannot
   call it. A phone cannot produce a spend today even if the arithmetic would fit.
3. **No aarch64 build was made or measured.** The 64×64→128-bit multiply path may map
   less favourably on Cortex-A715 than on Zen 3; the 5x sensitivity column covers it but
   is unmeasured, and the compiler/allocator/runtime on Android is not the one measured.
4. **Thermals, battery and sustained use are unmeasured.** A one-off 2 s proof and a
   wallet that proves every payment are different thermal loads; the §4.3 allowance is a
   guess, not a measurement.

A phone-class device is therefore **plausible within budget** (the margins are 10.3x on
the observed worst proof, 2.3x even at the absolute 64-attempt/5x corner, and 36x on
memory), but **F-1 stays open** until an actual device runs the same workload through a
real mobile binding.

---

## 7. What would make this wrong

Stated so the bound can be attacked rather than trusted:

* **The attempt tail is heavier than measured.** The p95 was 14 attempts and the max 23
  in 64 distinct requests; the prover's cap is 64. The absolute "every attempt pays the matrix"
  bound is 5.2 s desktop / 26.1 s at 5x — the row that is deliberately impossible still
  fits 60 s.
* **The set matrix is worse on ARM.** The dominant stage is `mul_crt`-heavy; if
  Cortex-A715's multiply-high latency is 3x worse relative to Geekbench than assumed,
  the 5x column applies and the answer still passes.
* **A phone's allocator adds more than expected.** The measured floor is 28.5 MiB; even
  a 4x allocation overhead is 114 MiB against a 1 GiB cap.
* **The new stealth/ring work adds a per-spend cost not measured here.** The measured
  spend includes two proofs, wallet scanning and serialisation (1.58 s median desktop),
  but not a node's block/state work. A full node is not a phone workload (see §5 note).

---

## 8. What would close F-1

1. **Build `proof_rust` for `aarch64-linux-android`** (and the JNI/Swift bridge of F-6),
   then run `prove_request` on the device with the same captured request shape;
2. **repeat the 64-proof attempt distribution there** and record the max, p95, attempts
   and `PeakWorkingSetSize` — the exact harness in this document, with the binary path
   swapped;
3. **run one real `Wallet.build_spend`** on-device for the end-to-end UX number;
4. **soak it** (a sustained proving loop, battery and thermal) — the same shortened-soak
   method as F-7.

Expected from the bound above: 0.6–2 s per proof, ~2–6 s per 2-input spend, ~25–75 MiB.
If the device instead lands above ~10 s or ~100 MiB, the multiplier's assumptions are
wrong and this document should be corrected, not explained away.

---

## 9. Reproducing

```powershell
# the instrumented prover's sources are generated from proof_rust; this fails loudly if
# the shipped prover/lib changed, so a stale profile cannot be mistaken for current code
python experiments/f1_prover_profile/make_profile_sources.py
& "$env:USERPROFILE\.cargo\bin\cargo.exe" build --release --manifest-path experiments/f1_prover_profile/Cargo.toml

# measure: real wallet spend -> captured request -> shipped prover timing, peak RSS,
# attempt distribution, instrumented stage profile, Python reference proof
python experiments/f1_prover_profile.py --rounds 15 --profile-rounds 5 --attempt-sweep 64

# whole-spend wall time on the deployed path (7 fresh chains/wallets, real spend each time)
python experiments/f1_spend_builds.py --count 7

# the numbers in this document come from
#   experiments/f1-results/prover-profile.json
#   experiments/f1-results/spend-builds.json
```

The measurement degrades gracefully: `--skip-python` omits the Python reference proof;
if `psutil` is absent the peak-RSS poller falls back to `GetProcessMemoryInfo` through
`ctypes` and records the same field. The request contains the witness secret, so it is
written to a temporary directory and deleted — only its SHA-256 is committed.
