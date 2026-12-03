# F-7: the sustained-load soak — what was declared, what was run, and what is still missing

**Status: INCOMPLETE.** PLAN F-7's done-when is *"a 24-hour run holds the target without
degradation."* **A 24-hour run was not performed**; no session can honestly produce one
in the time available. **This is not a 24-hour run, and it is reported as PASS nowhere.**
What this deliverable contains is:

1. **a soak harness that can run the 24-hour test**, with pass criteria declared *before*
   the measurement and written into the result file;
2. **a shortened run of that harness** at the chain's declared throughput, with its
   measured throughput, latency drift, memory growth, error rate and size stability;
3. an explicit statement of **the fraction of 24 hours actually covered** and of the
   projection to 24 hours, marked as a projection.

The shortened run's overall verdict is **INCOMPLETE_SHORTENED**, not PASS. The harness
cannot return PASS for a run shorter than 86,400 seconds, by construction and by test.
That is the point: a soak that reports "passed" after ten minutes is exactly the false
green this project has spent the night finding in other places.

Evidence:

* `experiments/f7_soak.py` — the harness (also the document writer for the result);
* `experiments/f7-results/soak-declared-shortened.json` — the run's result;
* `experiments/f7-results/soak-declared-shortened.journal.jsonl` — one JSON line per
  transaction, written as it completed, so the evidence survives an interrupted run;
* `tests/test_f7_soak.py` — pins the criteria, the shortened-run verdict, the
  derivation of the target, and that a healthy synthetic 24-hour journal *can* pass.

---

## 0. The answer first

| Question | Answer |
|---|---|
| Was a 24-hour run done? | **No.** 2,694.9 s were run — **3.12 % of 24 hours**. |
| Did it hold the declared target? | **Yes, for the window measured**: achieved **0.075 tx/s** against the declared **0.075 tx/s** chain throughput (D7 band 0.07–0.15), with **0** missed slots, **0** errors, and constant proof sizes. |
| Did anything degrade? | **Not measurably in this window**: prove median 0.317 s (p95 1.023 s, max 1.642 s), verify median 0.136 s; last-quarter/first-quarter transaction-work ratio **0.926 x**; harness RSS went 121.32 → 120.57 MiB (**-0.75 MiB**, flat) over the run. |
| What would 24 hours look like? | **No measurable drift in this window.** The prove and verify slopes are exactly zero, so their 24-hour projection is the measured median (0.317 s / 0.136 s). The transaction-work and RSS least-squares extrapolations are non-physical (a negative duration, shrinking memory), so the harness refuses to report them as projections and keeps the raw numbers only — that refusal is the evidence that a 45-minute window cannot project a day. Caveat in §4. |
| Is F-7 done? | **No.** The remaining clause is literal: 24 hours. The harness is ready to run it; this machine did not. |

---

## 1. What "the declared TPS" is, and why the soak uses 0.075 tx/s

The target is not chosen for the measurement; it is derived from the chain's own
constants and the shipped wire size:

| Quantity | Value | Source |
|---|---:|---|
| block interval | 120 s | `radix_testnet/chain.py: TARGET_INTERVAL` (D8) |
| block size limit | 1,000,000 B | `chain.py: MAX_BLOCK_BYTES` |
| measured 2-in/2-out envelope | 111,070 B | D11 / F-2, re-measured in this harness |
| spends per block at that envelope | 9 | `MAX_BLOCK_BYTES // envelope` |
| **chain throughput** | **9 / 120 = 0.075 tx/s** | D11's measured column |
| declared band | **0.07–0.15 tx/s** | D7 (`docs/DECISIONS.md`) |

The soak therefore runs at **0.075 tx/s**, one 2-input/2-output spend every
**13.333 s**. A *transaction* in this harness is a full 2-input spend: **two tagged
proofs** and **two verifications** over the real testnet statement, scheduled as one
unit. That is the same unit the chain's throughput is stated in.

One distinction that matters: `docs/LATENCY.md` T-2 sets a **0.667 tx/s mempool
admission** target, which is a different quantity (how fast mempool work is accepted,
with F-4 measuring it and missing it on the peer path). F-7's "declared TPS" is the
**chain throughput** above; inflating this soak to 0.667 tx/s would be measuring a
different target, so the harness is run at the declared chain rate and both the target
and the distinction are in the result file.

---

## 2. The pass criteria, declared before the measurement

Copied from `experiments/f7_soak.py: PASS_CRITERIA` as the run writes them into its
result file. **A criterion is evaluated on whatever run happens; only `duration` can
make the overall verdict PASS**, so a shortened run is always INCOMPLETE.

| Criterion | Pass condition | Why this one |
|---|---|---|
| `duration` | actual run ≥ **86,400 s**, and it was requested to be | The done-when's own subject. Nothing else can substitute. |
| `throughput` | completed / run seconds ≥ **0.07 tx/s** (D7 low end) | "Holds the target" means the declared rate, not a rate the machine likes. |
| `schedule` | ≤ **1%** of slots overrun their slot (13.333 s) | A transaction that cannot finish inside its slot is degradation even if the average looks fine. |
| `errors` | zero failed proofs, zero rejected fresh proofs, all exit codes 0 | Any error rate is a failure at declared load. |
| `latency_no_degradation` | last-quarter median transaction work ≤ **1.25x** first-quarter, and the 24-hour extrapolated slope moves prove and verify medians by ≤ **25%** | Slow degradation is the failure mode a short run can miss. Requires ≥8 transactions; fewer is "not measurable", never "pass". |
| `memory_no_growth` | harness RSS growth ≤ **32 MiB**; every prover/verifier child peak ≤ **1,024 MiB** (B2 cap) | A leak is the second failure mode. The 24-hour extrapolation is reported but is not used to pass a shortened run. |
| `size_stability` | every proof the same size as the first; envelope ≤ **120,000 B** (D7) | Silent size drift would move the throughput calculation itself. |

The verdict logic is: `PASS` only when duration ≥ 86,400 s and every other criterion
passes; `FAIL` if a full run fails a criterion; `FAIL_INTERIM` if a shortened run fails
a criterion that does not need 24 hours to evaluate; **`INCOMPLETE_SHORTENED`** if the
run is too short but the measurable criteria pass. The committed run is
**INCOMPLETE_SHORTENED**.

---

## 3. What the harness does, and what it does not

For each scheduled slot, `experiments/f7_soak.py`:

1. **proves** both inputs of a real 2-input spend by invoking the shipped
   `proof_rust/target/release/prove_request.exe` with a freshly derived seed;
2. **verifies** each proof by invoking the shipped `verify_request.exe` — a rejected
   fresh proof is an error, not a warning;
3. records wall time, child peak working set, proof size and harness RSS, appends one
   JSON line to the journal, and sleeps until the next slot;
4. **never catches up**: if work overruns a slot, the next transaction starts as soon
   as possible, which is how the achieved rate falls below target. That behaviour is
   the measurement, not a bug.

The proving requests are captured from a **real wallet spend** at start-up
(`Wallet.build_spend` with the shipped Rust backend), so the request shape, the tagged
statement, the proof and the verifier are the shipped ones; the envelope is encoded with
the real codec and measured (111,070 B, matching D11). One statement is reused for all
transactions. That is honest for a *cost* test — the per-proof work is identical on a
real chain — and it is stated in the result file.

**Not tested by this harness**, stated in the result file as well:

* block mining and difficulty adjustment;
* p2p relay and mempool admission (F-4 measures those, and misses its own targets);
* disk persistence, `save_chain`, reorg rebuilds (S-1/S-8 measure those);
* a phone's thermals and battery (no phone exists here — F-1's limitation);
* multiple concurrent clients: the load is one sequential client at the declared rate.

So this is a soak of **the dominant CPU path of a node at the declared chain
throughput** — proving and verifying every transaction — not a soak of the whole node.
That is the part F-7's "without degradation" most plausibly exposes (latency creep,
leaks, rejection-sampling behaviour over time), and it is what the harness can measure
honestly. The omitted parts are named rather than implied covered.

---

## 4. The shortened run

| | |
|---|---|
| command | `python experiments/f7_soak.py --duration-seconds 2700 --rate 0.075` |
| requested duration | 2,700 s (45 min) |
| **actual duration** | **2,694.9 s** |
| **fraction of the required 24 h** | **3.12 %** |
| transactions completed | **203** (two proofs and two verifications each) |
| achieved throughput | **0.075 tx/s** (declared 0.075, band 0.07–0.15) |
| missed slots | **0** of 203 |
| errors | **0** |
| warm-up (not counted) | 1.09 s — one transaction before the clock starts, so table initialisation and page cache are not mistaken for drift |

### Latency

| Phase | median | p95 | max | samples |
|---|---:|---:|---:|---:|
| prove (per proof) | **0.317 s** | **1.023 s** | **1.642 s** | 406 |
| verify (per proof) | **0.136 s** | **0.174 s** | **0.302 s** | 406 |
| transaction work (2 proofs + 2 verifies, no sleep) | **0.969 s** | **1.889 s** | **3.296 s** | 203 |

The prove distribution is the rejection-sampling distribution from
`docs/F1-PROVER-DEVICE-FIT.md` §3.1: the median proof is a few tenths of a second and
the p95 is around a second because an unlucky attempt path costs more. A soak that
reported only the mean would hide that tail; this one records every proof.

### Drift and memory

| Quantity | Measured |
|---|---:|
| first-quarter median transaction work | 0.954 s |
| last-quarter median transaction work | 0.883 s |
| last/first ratio | **0.926 x** |
| prove-time slope | 0.000 s/hour |
| verify-time slope | 0.000 s/hour |
| harness RSS, baseline → final | 121.32 → 120.57 MiB (**-0.75 MiB** growth) |
| prover child peak RSS (max of all proofs) | **24.4 MiB** (B2 cap 1,024) |
| verifier child peak RSS | 23.3 MiB |
| proof size | 23,296 B for every proof |
| envelope | 111,070 B (D7 budget 120,000) |

### Verdict from the harness

> INCOMPLETE: 2695 s of the required 86400 s (3.12% of 24 h). The measurable interim criteria passed. This is not evidence that a 24-hour run holds.

### The projection to 24 hours — **a projection, not a measurement**

The harness fits a least-squares slope to each quantity over the run and extrapolates it
to 24 hours, but it **refuses to print a projection that is not physically possible**.
That guard fired on this run, and the refusal is itself the evidence:

| Quantity | Measured median | Raw OLS change over 24 h | Projected at 24 h |
|---|---:|---:|---|
| prove | 0.317 s | 0.000 s | **0.317 s** (slope is exactly 0.0) |
| verify | 0.136 s | 0.000 s | **0.136 s** (slope is exactly 0.0) |
| transaction work | 0.969 s | **-3.86 s** | **not reported**: a projected duration of -2.89 s is not a duration; the slope is noise over 45 min |
| harness RSS growth | 0 (baseline) | **-44.59 MiB** | **not reported**: memory cannot shrink by 44 MiB over a day; the slope is noise (measured growth was -0.75 MiB) |

So what 24 hours would look like, stated as the best available inference: **the medians
stay where they are** — ~0.32 s per proof, ~0.14 s per verification, ~0.97 s of work per
transaction, RSS flat around 121 MiB — *if* no long-horizon effect (thermal throttling, a
slow leak, cache pressure) appears. The prove and verify slopes are exactly zero, so the
extrapolation for them is the measured median rather than an invented trend. The
transaction-work and RSS fits are noise on this window, and the harness says so instead
of clamping them into a confident-looking number; the raw values are kept under
`projection.raw_least_squares` in the result file.

**Caveat, stated as the harness states it:** a slope fitted on a shortened run is
evidence about the measured window, not proof about a day; thermal throttling and slow
leaks can appear later. The results are marked `is_projection: true` in the result file
and must not be quoted as a 24-hour measurement. If a projection is written into a plan
as if it were the measurement, the plan has been damaged by this document, not helped.

---

## 5. What the shortened run does say

Within the window measured:

* **The declared throughput is achievable, comfortably.** A 2-input spend costs
  0.969 s of work inside a 13.333 s slot — the load occupies roughly
  7.3 % of one core. The chain's declared 0.075 tx/s is not CPU-bound on this
  machine; that is consistent with F-3 (58 proofs/s parallel verification) and F-4
  (an 8-proof block verifies in ~317 ms at 8 threads).
* **No drift.** The last quarter is 0.926 x the first in transaction work
  (a ratio below 1 means the *later* work was faster; either way it is inside the
  ±25% band with room).
* **No growth.** The harness process RSS moved -0.75 MiB over 203
  transactions, and the prover/verifier child peaks are the same ~24 MiB measured in
  F-1 across the whole run.
* **No errors and no size drift.** Every proof verified in the shipped verifier, every
  proof had the same 23,296-byte size, and the envelope is inside D7's 120 KB budget.

What it **cannot** say is the thing F-7 asks: that this holds for 24 hours. Memory
leaks that grow linearly but slowly, file-cache pressure, allocator fragmentation,
thermal throttling and long-horizon scheduler effects are exactly the failures a 45-min
window can miss. The projection suggests none of them *has shown up yet*; that is a
reason to run the real test, not a substitute for it.

---

## 6. Why a 24-hour soak is plausible but unproven

Two separate arguments, kept separate:

**Measured capacity headroom (strong).** The soak's own numbers: one 2-input spend takes
0.969 s of a 13.333 s slot, so the declared rate uses 7.3 % of one core.
F-3 measured 58.08 proofs/s of verification on 12 threads and a 6x speedup from
batching; F-4 measured a full 8-spend block verifying in 316.8 ms at 8 threads. The
declared TPS is not near any measured limit, on this hardware.

**Long-horizon stability (weak — this is what 24 hours buys).** The failures that
appear only over a day are not capacity failures. A slow leak, a cache that fills, a
monotonic clock jump, an allocator that fragments or a thermal envelope that closes
after an hour would not be visible in 45 minutes. The measured RSS is flat and the
prover's peak live heap is identical after 1 and 10 attempts (F-1 §5), which is
*encouraging* — but "the first 3% of a day was stable" is not "the day was stable".

**What a real 24-hour run would need to survive, and would check:** 6,480 scheduled
transactions (`0.075 tx/s x 86,400 s`), ~12,960 proofs; the same criteria as §2, with
the duration criterion finally able to pass; and a machine that is left alone — the
journal exists so a crash leaves evidence, but the verdict requires the actual run to
reach 86,400 s.

---

## 7. How to run the real test

```powershell
cd C:\Radix

# 24 hours at the declared chain throughput (0.075 tx/s). The harness refuses to run
# if the Rust prover is missing or stale; it journals every transaction as it completes.
python experiments/f7_soak.py --duration-seconds 86400 --rate 0.075 `
    --out experiments/f7-results/soak-24h.json

# afterwards
python -c "import json; r=json.load(open('experiments/f7-results/soak-24h.json')); print(r['verdict'], r['verdict_text'])"
```

Expected from this machine, as a projection only: ~6,480 transactions, ~12,960 proofs,
median proof ~0.35 s / verify ~0.14 s, steady memory. The run passes only if the result
file says `PASS`, which requires the actual duration to be at least 86,400 s.

Re-run the criteria tests after committing a real run:
`python -m pytest tests/test_f7_soak.py -q`.

---

## 8. Reproducing the shortened run

```powershell
python experiments/f7_soak.py --duration-seconds 2700 --rate 0.075
```

The harness writes `experiments/f7-results/soak-declared-shortened.json` and its
`.journal.jsonl`. The result records machine, module hashes and binary SHA-256s, so the
numbers cannot silently outlive the code they measured. If `proof_rust` is rebuilt
after the run, the recorded hashes no longer match the tree and the evidence must be
re-taken rather than reused.

**Provenance note.** The committed result was **re-summarised from its unchanged JSONL
journal** after the projection reliability guard was added to the harness
(`python experiments/f7_soak.py --recompute-from-journal ...`). The transactions,
timings and journal are the original measurement; only the derived summary and the
projection section changed. The result file records this with
`"regenerated_from_journal": true` and a note, so a re-summary cannot be mistaken for a
re-measurement.
