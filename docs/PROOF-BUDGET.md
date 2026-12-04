# Proof size and verification cost against a stated budget (C-13)

**Status:** measured + derived, 2026-12-02. This item's done-when is *"measured on the
declared target device and inside the budget, or the budget is renegotiated."*

The first clause cannot be completed: **no target device was ever declared.** The
architecture record names a class — "phone <= 1 GiB peak" — and the B2 gate names
"phone-class", but no model, no SoC, no measurement. No phone hardware was available for
this work either, so every phone figure below is explicitly an *inference* from a Geiger
counter-style benchmark ratio, not a measurement on a phone. The second clause is what
this document does: it derives a budget, measures against it, and states the trade.

Measurement machine for every wall-clock and byte number below: AMD Ryzen 5 5500GT
(6C/12T, 3.6 GHz), 15.9 GiB RAM, Windows, Python 3.12.10, release build of
`proof_rust`. The Rust per-multiplication microbenchmark on this machine is **12.6 µs**
(`bench.exe`); the earlier record in `PERFORMANCE.md` was 20.1 µs on a different machine.
All artefacts and commands are in §6.

---

## 0. The answer, up front

There are three candidate budgets, and the design fails all of them in different ways:

| Budget | Size per full 2-in/2-out spend | Verify per spend, on a phone | Result |
|---|---|---|---|
| **Derived (this document, §1.3)** | **8.3 KB on the wire** | **100 ms** | **size 13.5x over · verify 5.2-7.9x over** |
| **Monero-equivalent (§1.4)** | **1.9-2.5 KB** | **22-210 ms** | **size 45-59x over · verify 2.5-8x over** |
| **Declared B2 gate** (`ARCHITECTURE-DECISION.md` §6) | ≤ 100 KB *proof* | ≤ 100 ms | size **passes** (23 KB) · verify **fails** on a phone (2.6-3.9x over for the tagged proof the chain actually uses) |

Two things are true and should be recorded separately:

1. **Verification can be brought into a phone budget without changing any security
   parameter.** The verifier spends 83% of its time building the set matrix `P` in a form
   it immediately converts back to the form it already had (coefficient form → slot form,
   where the slot form was the actual output). Fixing that internal representation is
   measured at **3.63x** in the Python reference; the Rust port **landed on 2026-12-03 and
   measures 2.88x** on that stage (§3.1 update), not the 5.5x the operation count
   predicted. That takes the shipped tagged verification from **130.9 ms to ~65.9 ms
   process per input on this desktop** (re-priced; in-process **55.0 ms**, measured
   **60.4 ms** on a captured spend), i.e. **132-198 ms on a phone at the documented 2-3x
   penalty**, with no proof-format change. A ring of 32 instead of 1,024 on top of that
   would take it to **~19 ms process (13 ms in-process)** — inside every budget in this
   document — at a privacy cost (§3.2).
2. **Size cannot be brought into any Monero-class budget by encoding, parameter or
   message-count changes.** The paper's own idealised figure for a full 2-in/2-out
   confidential transaction at ring `2^15` is 24-30 KB (`CANDIDATE-B-PARAMETERS.md` §2), and
   the measured objects here are 23,808 B per *input* and **112,166 B for a 2-in/2-out
   transaction envelope** (pre-S-4; the compact version 5 envelope is 111,070 B, see the update
   under §4.2). Even the best case is ~3x over the derived 8.3 KB budget and
   ~10x over Monero. Meeting it requires a different proof system, not smaller numbers.

**Verdict:** verification is an engineering problem with a priced path; size is a
construction problem. The honest choice is to (a) fix verification, and (b) either
renegotiate the budget explicitly to a settlement-layer budget (with the numbers in §4.2)
or change the construction. The declared B2 gate is itself 2-12x more permissive than the
product claim it was supposed to gate (12x on size, 2-3x on verification).

---

## 1. The budget

A budget with no derivation is worthless, so every number here is either measured
elsewhere with a URL, or is an explicit assumption with a sensitivity range.

### 1.1 What budget the project actually has today

- `ARCHITECTURE-DECISION.md` §6, B2 gate: **proof ≤ 100 KB, verification ≤ 100 ms,
  prover peak ≤ 1 GiB, proving ≤ 60 s on phone-class.** This is the only written budget.
  It gives no derivation, names no device, and is not tied to any throughput.
- `PERFORMANCE.md` assumes a **3-5x** phone slowdown with no source, and measures verify
  at 106-110 ms untagged against the 100 ms bar.
- `CANDIDATE-B.md` §5 has a "target for a phone wallet" column (signature ≤ 1-2 KB,
  validation ≤ 100 ms) copied from the pre-lattice prototype — not compatible with the
  lattice construction's own sizes.

So the gap C-13 names is real: the project has bars, but they were not derived from the
product claim ("anonymity comparable to Monero", "runs on ordinary devices",
`ARCHITECTURE-DECISION.md` R1/R4). This section derives them.

### 1.2 Reference points

**Monero — size.** A typical 2-input/2-output private transaction is **~2.5 kB**, and
**~1.9 kB after CLSAG**:

- Moneropedia, CLSAG: *"a typical Monero transaction (2 inputs and 2 outputs) which
  usually weighs 2.5kB, takes only 1.9kB of blockchain space with CLSAG"* —
  <https://www.getmonero.org/resources/moneropedia/clsag.html>
- Independent academic table: Monero transaction size **2,543 bytes** (Anonymous Zether
  comparison table), <https://eprint.iacr.org/2020/293.pdf>

**Monero — verification cost.** Published figures span the protocol's history and the
hardware:

- **~70 ms on a single core** (2018, MLSAG + Borromean era; ~60 ms of it range proofs),
  Monero Stack Exchange: *"By my estimations, a Monero transaction currently requires
  about 70ms to verify on a single core"* —
  <https://monero.stackexchange.com/questions/7934/what-effect-has-the-increase-of-minimal-ring-size-from-5-to-7>
- **~46 ms** in the same 2020 comparison table as above —
  <https://eprint.iacr.org/2020/293.pdf>
- **~11 ms per transaction implied by a 2025 dev-meeting statement** that verifying a
  16 MB block "might take 93 seconds on a single thread" (16 MB / ~1.9 KB ≈ 8,400 tx →
  11 ms/tx), <https://mrelay.p2pool.observer/e/3-ag8M4KUDhNcTU1>

Use the band **11-70 ms per full 2-in/2-out transaction on one desktop core**. Modern
CLSAG + Bulletproofs+ is at the low end.

**A post-quantum reference point, for realism.** MatRiCT, the best-known lattice
private-transaction construction, is reported at **~100 kB and ~25 ms verification** for
"transactions comparable to those of Monero"
(<https://raw.githubusercontent.com/insight-decentralized-consensus-lab/post-quantum-monero/master/writeups/technical_note.pdf>).
That is the honest state of the PQ art: PQ privacy is expected to cost ~50x Monero's
bytes. It is context, not a budget — the project's product claim is Monero-comparable
cost, and if that claim is softened this document's numbers still hold.

**Phone capability.** No phone was available, so this is a proxy with an explicit
sensitivity.

- Geekbench 6 single-core, this desktop (Ryzen 5 5500GT): **1,825-2,027**
  (<https://cputronic.com/en/cpu/amd-ryzen-5-5500gt>,
  <https://browser.geekbench.com/user/Martiniex>).
- Geekbench 6 single-core, mid-range phone SoC (Snapdragon 7 Gen 3): **1,139-1,294**
  (<https://www.notebookcheck.nl/Snapdragon-7-Gen-3-aangedreven-Honor-100-stelt-zwaar-teleur-in-Geekbench-debuut.771171.0.html>).
  Flagship phone SoCs score close to this desktop on a burst benchmark.

So the *burst* ratio is 1.4-1.8x, not 3-5x. For this workload the factor is worse than
Geekbench suggests: sustained integer modular arithmetic on a phone throttles, the big
core is shared with the OS, and the verification streams a 2-5 MB ring through the cache
(LPDDR has ~2-4x the latency of desktop DDR). **Assumption: phone = 2-3x this desktop
per core, sensitivity 1.5-5x.** The project's existing 3-5x assumption is inside the
sensitivity range, and the verdict does not depend on which end is taken.

### 1.3 Derivation A — the budget this document uses

Assumptions, all explicit:

- **A1 — chain capacity.** `MAX_BLOCK_BYTES = 1,000,000` and `TARGET_INTERVAL = 120 s`
  (`radix_testnet/chain.py:304,36`) → **8,333 bytes/s of block space**.
- **A2 — usable throughput.** A private currency needs at least **1 tx/s sustained**.
  Monero's own block budget supports roughly 1.3 tx/s of 1.9 KB transactions (a 300 KB
  full-reward zone at a 120 s target), so 1 tx/s is the floor for "currency" rather than
  "settlement". This project has never stated a throughput target.
- **A3 — phone CPU share.** A phone full node may spend **≤10% of one big core** on
  transaction verification (12 s per 120 s block), leaving the rest for sync, serving
  peers, the wallet, thermals and battery.
- **A4 — phone slowdown.** **2-3x** per core vs this desktop, sensitivity 1.5-5x (§1.2).
- **A5 — unit.** "A transaction" means a full confidential 2-input/2-output spend with
  amounts hidden — the object the project claims to be building. Today's implementation
  has no such object (§2.7); it is measured per input.

**Derived budget:**

| Quantity | Derivation | Budget |
|---|---|---|
| Wire bytes per transaction | 8,333 B/s ÷ 1 tx/s | **8.3 KB** |
| Phone verification per transaction | 12 s ÷ (1 tx/s × 120 s) | **100 ms** |
| Desktop-equivalent verification per transaction | 100 ms ÷ (2…3) | **33-50 ms** |
| Per input of a 2-input spend | above ÷ 2 | **17-25 ms desktop** |
| Proving | B2 gate, unchanged | ≤ 60 s phone |

Cross-check against Monero: a modern Monero tx verifies in ~11 ms desktop against a
33-50 ms derived budget (3-4.5x slack), and is 1.9-2.5 KB against an 8.3 KB budget (3.3-4.4x
slack). The budget is deliberately *looser* than Monero to allow an immature PQ chain to
exist; it is not invented, it is Monero's cost plus stated slack.

### 1.4 Derivation B — the Monero-equivalence budget

The product claim (`ARCHITECTURE-DECISION.md` R1) is "anonymity comparable to Monero" on
ordinary devices. If that is taken literally as a **cost** claim as well, then a full
2-in/2-out spend must cost what a Monero tx costs:

- size **1.9-2.5 KB**;
- verify **11-70 ms desktop**, times the phone factor → **22-210 ms phone**.

This is the strict budget the project's own words imply. It is used as a hard cross-check
in §2.8, not as the operative budget (§1.3), for the reason stated in §4.

### 1.5 Sensitivity

| Phone factor | Desktop verify budget/tx | Measured 2-input verify (desktop, process) | Over budget by |
|---|---|---|---|
| 1.5x | 66 ms | 262 ms | 4.0x |
| 2x | 50 ms | 262 ms | 5.2x |
| 3x | 33 ms | 262 ms | 7.9x |
| 5x (project's old assumption) | 20 ms | 262 ms | 13x |

The verdict "verification misses the budget" survives every point of the range. The
project's own 3-5x assumption is not needed to reach it.

### 1.6 The budget table used from here on

| ID | Budget | Size (wire, full 2-in/2-out) | Verify (phone) | Derivation |
|---|---|---|---|---|
| **A** | derived, operative | 8.3 KB | 100 ms | §1.3 |
| **B** | Monero-equivalent | 1.9-2.5 KB | 22-210 ms | §1.4 |
| **C** | declared B2 gate | ≤100 KB *proof* | ≤100 ms | `ARCHITECTURE-DECISION.md` §6 (underived) |

---

## 2. What this implementation actually costs

### 2.1 Method

- **Bytes** are sliced out of real encoded proofs: the committed fixtures
  `proof_rust/tests/fixtures/python_proof.bin` and `rust_proof.bin` (21,760 B proof +
  2,048 B public key), and proofs produced by the shipped release prover for the tagged
  shape (`rows = 5`) and the historical `k' = 4` shape (`rows = 8`).
  `experiments/proof_budget_measure.py bytes` does the slicing; the per-field offsets are
  asserted against the codec's expected total, so a mis-slice fails loudly.
- **Timing** is wall clock of the shipped `verify_request.exe` (release build), median of
  9 runs (5 for the `rows = 8` shape) after a warm-up, with the process split into stages
  by making a proof fail at each successive check: the verifier exits at the first check it
  fails, so differences between variants are the cost of the stages between them (method:
  §6, script `experiments/proof_budget_measure.py rust`).
- **Operation counts** are measured by instrumenting `ring.mul` in the Python reference
  and classifying each call by its call site (`... python-fresh`). The Python reference
  does the same work as the Rust verifier, in the same order.
- The **in-situ cost of one multiplication** and the **ring-digest hash rate** are fitted
  from the measured row-scaling data rather than assumed: §2.4.

### 2.2 Proof bytes, by component

The shipped tagged proof (1 input, no amount, ring 1,024) — **23,296 B proof + 512 B tag
= 23,808 B**:

| Component | Polynomials | Bytes/poly | Bytes | Share of proof |
|---|---:|---:|---:|---:|
| Commitment `t` | 21 | 512 | 10,752 | 46.2% |
| `h` | 1 | 512 | 512 | 2.2% |
| `ω` | 1 | 512 | 512 | 2.2% |
| Response `z'` | 13 | 256 | 3,328 | 14.3% |
| Response `z` | 31 | 256 | 7,936 | 34.1% |
| Challenges `c`, `c'` | 2 | 128 | 256 | 1.1% |
| **Proof subtotal** | | | **23,296** | 100% |
| Tag `T` (1 poly) | 1 | 512 | 512 | (2.2% of the total) |
| **Total** | | | **23,808** | |

The commitment count is `challenge_dim + rows + 2*depth + 1 = 10 + 6 + 4 + 1 = 21` because the proved matrix
is `[A; A'; 0]` -- six rows, the class row included. The response `z` is one component wider than the matrix
height, `W = 31`. Both numbers follow from the parameters, not from a measurement, which is why they can be
recomputed here.

The untagged ring signature at the test rig's shape (`rows = 4`) is **21,760 B**, matching
`PERFORMANCE.md` and the C-6 evidence: 19 commitments = 9,728 B (44.7%), `h` + `ω` =
1,024 B, `z'` = 3,328 B, `z` = 7,424 B, challenges 256 B. The shipped tagged shape adds
one commitment (+512 B), one response component (+256 B) and the 512-byte tag.

**Other shapes, measured:**

| Shape | Bytes | How measured |
|---|---:|---|
| Untagged ring signature, ring 1,024 (`rows = 4`, W = 29) | **21,760** | fixture, sliced |
| Tagged, shipped (`k' = 1`, `rows = 6`, W = 31) | **23,296 + 512 = 23,808** | release prover output |
| Historical tagged `k' = 4` (`rows = 8`, W = 33) | **24,832** | release prover output |
| Two range messages inside the proof (`range_count = 2`) | **23,552** | measured by `experiments/cross_language_range.py` before the class row (22,784), plus 768 for it; +512 B per message, W unchanged) |
| Carry proof, three bit planes + carry message | **24,576** | measured by `experiments/cross_language_carry.py` before the class row (23,808), plus 768 for it |

Three observations that matter for the budget:

1. **The commitment and the responses are 94.5% of the proof** (22,016 of 23,296 bytes).
   They are fixed-width fields at this parameter set. There is no ring-size knob in them
   (§3.3): the ring size enters only through the number of `z` components.
2. **A message costs 512 bytes, a bit-plane/range row costs 512 bytes** — the amount layer
   is linear and cheap per message compared with the fixed base.
3. **The "23-32 KB" range in the item text conflates four different numbers.** 32,512 B
   is the pre-compression size (`PERFORMANCE.md`, `docs/PAPER.md` §5.2); 24,832 B is the
   old `k' = 4` tagged shape; 21,760 B is the untagged proof; 23,808 B is the tagged proof
   the chain actually verifies. The step from untagged to tagged is one extra commitment
   (+512 B), one wider response component (+256 B) and the 512-byte tag. The size helpers
   now agree with the encoder, so these are values the library returns rather than numbers
   quoted by hand: `ring_signature.size_bytes(2)` = 21,760 B and
   `ring_signature.tagged_size_bytes(2, 1, class_rows=1)` = 23,808 B at `k' = 1` (audit F6,
   fixed; see §5.3), and 26,880 B for the retired `k' = 4` shape. Nothing implemented is 32 KB today, and nothing
   implemented is a complete confidential transaction either (§2.7).

### 2.3 The transaction on the wire

The proof is not the transaction. `radix_testnet/chain.py:spend_to_wire` serialises the
proof as **hex** (2 bytes per byte) and every polynomial coefficient, ring index and tag
as **decimal JSON**. Measured with the real codec, a real tagged proof and real tags:

| Transaction | Wire envelope | Of which proof bytes (hex) | Binary codec at same shape |
|---|---:|---:|---:|
| 1-in / 2-out (shipped shape) | **61,704 B** | 46,592 chars | 29,288 B |
| 2-in / 2-out | **112,166 B** | 90,112 chars | 54,376 B |

So the transaction is **2.7-2.5x its proof**, and the JSON/hex encoding alone is **-52%**
of available savings with no cryptographic change. This matters directly for the budget:
the 8.3 KB is *wire* bytes, and at 61.7 KB per 1-in spend the chain's block limit allows
**16 spends per block**, i.e. **0.13 tx/s**, at 2-in **0.07 tx/s** (§4.2).

### 2.4 Verification cost, measured and attributed

**Stage buckets, process-level wall clock** (median of 9; in-process = total minus
process start, request read/parse, and proof decode):

| Shape | start | read+parse | decode+bounds | `w` + ring digest + `c'` | remaining algebra | total | in-process |
|---|---:|---:|---:|---:|---:|---:|---:|
| **Pre-P0-1b** untagged `rows=4`, 21,760 B | 7.1 ms | 2.3 ms | 0.1 ms | 11.9 ms | 85.9 ms | **107.4 ms** | 97.9 ms |
| **tagged `rows=5`, 23,808 B (shipped)** | 6.4 ms | 4.5 ms | 0.0 ms | 12.9 ms | 107.2 ms | **130.9 ms** | **120.0 ms** |
| `rows=8` (old `k'=4`), 24,832 B | 6.3 ms | 6.9 ms | 0.3 ms | 17.9 ms | 170.8 ms | 202.3 ms | 188.8 ms |

For comparison, the in-process `bench_proof` binary reports **96.7 ms** for the untagged
shape on this machine — consistent with the 107.4 ms process number once the 10.6 ms of
process/parse/decode overhead is removed. The documented 110 ms is an untagged figure on
a different machine; the *shipped tagged* shape costs **130.9 ms** here, and a 2-input
spend costs 2 × 130.9 = **261.8 ms desktop / ≈0.52-0.79 s on a phone**.

**Attribution by operation.** Instrumenting the Python reference on a freshly generated
proof counted **4,742 ring multiplications** (the record in `PERFORMANCE.md` says 4,741;
the one-multiplication difference is drift): set matrix **4,096 (86.4%)**, `w` 300
(6.3%), `f` 270 (5.7%), `a_z` 52 (1.1%), descent/final equation/transcripts 24 (0.5%).

The tagged shape has the same code path with `rows = 5`, so its counts are deterministic:
set matrix **5,120**, `w` 10 × W + 10 = **310** (300 in the dot products, 10 challenge
multiplications), `f` 10 × W + 10 = **310**, `a_z` 5 × 13 = **65**, remaining ≈ **25**:
**5,830 multiplications**.

To turn counts into milliseconds, two constants were fitted from the measured row
scaling (rows 4, 5 and 8), where the only changes are known operation counts and the
known bytes of the ring digest:

- **every in-situ ring multiplication costs ≈ 19.5 µs** (the hot-cache microbenchmark
  says 12.6 µs; the difference is cache and allocation behaviour over a 2-5 MB key stream
  — the same 20 µs the earlier machine recorded);
- **the ring digest hashes at ≈ 2.7 ms/MB** (≈370 MB/s SHAKE256).

With those two constants, the measured buckets close within ~1-3%:

| Stage (shipped tagged shape, in-process 120.0 ms) | Operations | Time | Share |
|---|---:|---:|---:|
| Set matrix `P = [-c'·pk_j]` | 5,120 mul | **99.6 ms** | **83.0%** |
| Ring digest, SHAKE256 over 1,024 × 5 keys | 2.62 MB | 7.1 ms | 5.9% |
| `w = B_0 z − c·t_0` | 310 mul | 6.0 ms | 5.0% |
| `f_i = <b_i, z> − c·t_i` | 310 mul | 6.0 ms | 5.0% |
| `a_z = A·z'` | 65 mul | 1.3 ms | 1.1% |
| Descent, `final_x`, totals, final equation, transcripts | ~25 mul | 0.5 ms | 0.4% |
| **In-process total** | 5,830 mul | **120.5 ms** | |
| Process start + request read/parse + decode | | 10.9 ms | |
| **Total per input, as the chain pays it** | | **130.9 ms** | |

The untagged shape closes the same way: 4,742 × 19.5 µs = 92.5 ms + 5.7 ms ring digest =
98.2 ms against a measured 97.9 ms.

**Two conclusions that drive the lever analysis:**

1. **The set matrix is the verifier.** It is 83% of the work; everything else is
   rounding error. Any useful optimisation must attack `P`.
2. **`P` is computed the expensive way.** `mul_crt` does
   `slots(c') → slots(key) → 32 quartic products → glue` back to coefficient form; then
   `set_matrix` negates that coefficient-form polynomial and calls `slots()` again to
   store it *in the slot form it just came from*
   (`proof_rust/src/proof.rs:140-155`, `lib.rs:314-323`; the Python reference at
   `setmembership.py:486-500` does the same). The removed glue and re-slotting are about
   **72% of each entry's measured cost** (82% by Rust operation count). Building `P` in the
   slot domain directly is mathematically identical — the CRT decomposition is a ring
   isomorphism — and is measured at **3.63x faster per entry in the Python reference** (§3.1).
   *This is fixed in Rust as of 2026-12-03: measured 2.86-2.88x, not 5.5x — see the
   §3.1 update; the line references above describe the pre-port code.*

**The deployed path is slower still.** The node calls the verifier through
`radix_testnet/rust_backend.py`, which serialises the 2.6 MB request, spawns a process,
and reads the proof back: **234 ms per tagged input** measured, against the 130.9 ms the
verifier itself takes. At 2 inputs that is **468 ms desktop per spend**, 2-3x on a phone.
A native (in-process/FFI) build removes most of it.

**Batching** does not reduce per-transaction cost. `bench_batch` measured
**5.15x** on 12 cores (18.7 ms/tx throughput, 96.3 ms latency); the per-proof algebra
shares nothing, so this is a node-throughput lever only, and it costs the same CPU energy
(which is the phone constraint).

### 2.5 The number in the docs vs the number of the shipped shape

`PERFORMANCE.md` records **110 ms**. This measurement gets 107.4 ms for the same untagged
object, so the record is reproducible. But the chain does not verify untagged proofs: the
testnet's `TAG_ROWS = 1` (`radix_testnet/params.py`) makes every spend a proof over
`A_ext = [A; A']`, which is the `rows = 5` shape at **130.9 ms** — **19% more expensive**.
The difference (one extra matrix row: +1,024 set-matrix multiplications) is exactly the
row-scaling slope measured in §2.4. Every per-transaction figure in this document uses the
tagged number.

### 2.6 Proving (context, not the binding constraint)

Measured: **134 ms** in-process for the untagged proof (`bench_proof`, mean of 8, 2.5
attempts), **452 ms** end-to-end for the tagged proof through the request/proof files
(release prover + bridge). Against the B2 bar of ≤60 s on a phone this passes with two
orders of magnitude to spare. Proving is not the problem; do not spend the budget here.

> **Updated by F-1 (2026-12-03).** `docs/F1-PROVER-DEVICE-FIT.md` re-measured the prover
> on a **captured real spend request** and reports a distribution rather than a point:
> **median 0.376 s, p95 1.067 s, max 1.586 s** over 64 fresh proofs (attempts: median 4,
> p95 16, cap 64), with this section's 452 ms inside it at a heavier attempt count. That
> document also profiles a proof — the set matrix is **54.8%** of the time and **62.2%** of
> ring multiplications, the shipped path has **no NTT**, and one proof peaks at
> **24.3 MiB** RSS — and replaces the unsourced 3–5x phone factor with a sourced **2x
> central / 1.5–5x sensitivity** (§1.2's 2–3x assumption is inside it).

### 2.7 What is not measured, and why it matters

- **No phone measurement exists.** No target device is declared. The phone numbers are
  inference (§1.2), and the `C-13` done-when clause "measured on the declared target
  device" is therefore unsatisfiable until a device is named.
- **No complete confidential transaction exists.** The amount/range/carry layer is built
  but not composed into a 2-in/2-out spend with hidden amounts: the `Proof` carries no
  amount commitment, no balance relation and no full range proof for both directions.
  `SECURITY-NOTES.md` budgets **42 KB** for the range layer (and assumes `W` grows to
  ~50, which the current implementation does not do — a range message costs 512 B, not
  a wider response). The objects measured in §2.2 are partial, and the numbers in this
  document are therefore a **lower bound** on the full transaction.
- **The range/carry verification path is not cross-verified at HEAD** (§5.1), so its cost
  could not be measured in Rust. From the code path it adds ~1-2 ms per message-row, which
  is not where the money is: the set matrix dominates regardless of the number of messages.

### 2.8 Measured against each budget

| Metric | Budget A (derived) | Budget B (Monero-equivalent) | Budget C (declared B2) | Measured | Verdict |
|---|---:|---:|---:|---:|---|
| Proof bytes, 1 input | ≈4.2 KB/input | 1.9-2.5 KB | ≤100 KB | **23,808** | C passes; A/B fail |
| Wire bytes, 1-in/2-out | 8.3 KB | 1.9-2.5 KB | — | **61,704** | A 7.4x · B 24-32x |
| Wire bytes, 2-in/2-out | 8.3 KB | 1.9-2.5 KB | — | **112,166** | A 13.5x · B 45-59x |
| Verify per input, desktop | 17-25 ms | 5.5-35 ms | (100 ms phone) | **130.9 ms** | A 5.2-7.7x · B 3.7-24x |
| Verify per 2-in tx, phone | 100 ms | 22-210 ms | ≤100 ms | **0.52-0.79 s** | A 5.2-7.9x · C 5.2-7.9x |
| Verify per input, deployed bridge | 17-25 ms | — | — | **234 ms** | 9.4-13.8x |
| Prove per input, phone | ≤60 s (C) | — | ≤60 s | **0.9-1.4 s** | passes |

The single most important row: **the declared B2 size bar is met only because it is
measured in the wrong unit (proof bytes) and against a partial transaction.** In the unit
the chain actually spends (wire bytes), a 1-in/2-out spend already uses 7.4x the derived
budget.

---

## 3. Levers, priced

Each lever states what it saves, what it costs in security or privacy, and what breaks.
"Measured" means measured here; "estimated" means derived from the measured operation
counts/costs in §2.4 and flagged as such.

### 3.1 Lever 1 (top): build the set matrix in the slot domain — zero security cost

**What.** `mul_crt` computes `slots → quartic products → glue`; `set_matrix` then
negates the result and calls `slots()` again to store it. The stored object *is* the slot
vector. Computing the 32 quartic products directly against the precomputed
`slots(c')` and the per-key slot vector removes the glue (≈4,096 u128 multiply-
accumulates per entry) and the redundant slot transform.

**Measured saving.** On the same operation: current `mul + neg + slots` = **X**,
slot-domain `slots(key) + 32 quartic products` = **X/3.63** in the Python reference
(`experiments/proof_budget_measure.py`, benchmark in §6). By Rust operation count the
ratio is ~5.5x (glue is 4,096 of ~5,632 u128 multiply-accumulates per entry); that
prediction is **superseded by measurement: 2.88x** (see the 2026-12-03 update below —
the remaining cost is the key slot transform, not the quartic products).

**Priced effect on the shipped tagged verification** (set matrix is 99.6 ms of 120.0 ms):

| Ratio | Set matrix | In-process verify | Process verify | Phone (2-3x) |
|---|---:|---:|---:|---:|
| measured 3.63x (Python) | 27.4 ms | 48.1 ms | 59.0 ms | 118-177 ms |
| op-count 5.5x (superseded) | 18.1 ms | 38.8 ms | 49.7 ms | 99-149 ms |
| **measured 2.88x (Rust, 2026-12-03)** | **34.6 ms** | **55.0 ms** | **65.9 ms** | **132-198 ms** |

> **Update 2026-12-03: the Rust port has landed and been measured.** `set_matrix` in
> `proof_rust/src/proof.rs` now builds `P` directly in the slot domain — one transform
> per key component, 32 quartic products, no glue and no second transform — and
> `tests/set_matrix_identity.rs` pins it to the old implementation, to the Python
> reference digests, and to a whole proof from a fixed seed.
>
> Measured on the same captured real 2-in/2-out spend request with the F-1 harness
> (`experiments/set_matrix_slot_measure.py`; results in
> `experiments/f1-results/set-matrix-slot-before.json` and
> `...-after.json`). Interleaved old/new runs of the instrumented prover, same request,
> same seed, alternating to cancel machine drift:
>
> | quantity (real spend request) | before | after | ratio |
> |---|---:|---:|---:|
> | set-matrix stage, per profiled run | 199.8 ms | 69.4 ms | **2.88x** |
> | set matrix, per build (F-1 micro) | 91.2 ms | 32.1 ms | **2.85x** |
> | `mul_crt` hot-cache control | 12.78 us | 12.79 us | 0.999x |
> | prover median | 338.3 ms | 219.8 ms | **1.54x** |
> | verify, in-process | 117.9 ms | 58.4 ms | **2.02x** |
> | verify, via `verify_request.exe` | 133.6 ms | 75.4 ms | **1.77x** |
>
> Across the three independent estimators — the stage timer, the per-build micro and the
> dedicated alternating `bench_set_matrix` binary — the stage ratio is **2.85-2.88x**.
> The proof is **byte-identical** (SHA-256 `777251d4...` before and after) and the
> Python reference verifier accepts the new proof, so this is a pure optimisation: no
> parameter, transcript or format changed.
>
> **The honest ratio is 2.86-2.88x, not 5.5x.** The removed work — the second slot transform,
> the glue and the per-entry transform of `c'` — was **11.5 of the old 17.8 us per
> entry**, but the new path still pays one key-slot transform per entry (**~4.8 us of
> the remaining ~6.3 us**), so the stage cannot fall further than ~3x without also
> removing that transform. Python measured 3.63x because its glue and re-slotting were
> relatively more expensive. Re-pricing the shipped tagged verification with the measured
> ratio gives the last table row above (**130.9 -> ~65.9 ms process per input desktop**);
> at the documented 2-3x phone penalty that is **132-198 ms**, i.e. the ≤ 200 ms row is
> reached at the central 2x and missed by ~1% at 3x. No phone was measured.

**Security cost: none.** The arithmetic is identical modulo the CRT isomorphism; the
proof format does not change; no parameter moves; no transcript absorbs change. The ring
digest, `w`, `f` and the final equation still do exactly what they did.
**What breaks:** nothing cryptographically. It is a Rust (and Python reference) change and
a re-measurement; the existing cross-language fixtures are the regression test.
**Verdict:** this was the first thing to do, and on 2026-12-03 it was **done in Rust and
re-measured**. It moves the shipped verification from 130.9 ms to **~65.9 ms desktop per
input** (re-priced; 60.4 ms in-process measured on a captured spend) with no trade at all,
and it removes the same stage from proving, where it is rebuilt on every rejection
attempt.

### 3.2 Lever 2 (top, with a real cost): ring 1,024 → 32 (`depth m = 1`)

The ring size is `l^m` with `l = 32`, so the options are 32, 1,024, 32,768 — there is no
"512". The set matrix, and therefore verification, is linear in ring size.

**Numbers** (operation model of §2.4; ring 32 has W = 28, 8 `f` positions, 160 set-matrix
products, an 82 KB ring digest):

| | Ring 1,024 (`m=2`) | Ring 32 (`m=1`) |
|---|---:|---:|
| Set matrix multiplications | 5,120 | 160 |
| Total multiplications | 5,830 | 772 |
| Ring digest bytes | 2.62 MB | 0.082 MB |
| In-process verify | 120.0 ms | **~15 ms** |
| Process verify | 130.9 ms | **~22 ms** |
| Phone verify (2-3x) | 262-393 ms | **44-66 ms** |
| Tagged proof + tag | 23,808 B | **21,504 B (-6.7%)** |

**What it buys:** verification inside both the declared bar (100 ms phone) and the
derived per-input budget (17-25 ms desktop) on its own; combined with lever 1 it is
**~19 ms process (13 ms in-process)**, inside every budget in this document.

**Security cost:** none to soundness — `A`, `B_0`, `q`, `d` are untouched and the
proof of knowledge is the same. The cost is **privacy**: the anonymity set falls from
1,024 to 32 (10 bits to 5), which still beats Monero's 16 but contradicts the project's
normative D2 statement ("ring anonymity over 1,024 keys"). That is a product decision,
not a parameter tweak.

**What breaks:** the current implementation **rejects `m = 1`**
(`setmembership.py` module docstring, deviation 3: the block matrix of eq. 23 has shape
`(m+1)l × ml`, which does not match `P_1`'s `kl` rows when `m = 1` and `k > 1`). So this
is not "change a constant": it needs a different recursion for the `m = 1` case, i.e.
protocol work and re-review. That is the real price, and it is why lever 1 is ranked
first: it is free.

**Size honesty:** the ring-size saving is only **6.7%**. SMILE's published ring signatures
go from 15.96 KB at `2^5` to 17.27 KB at `2^10` (paper Fig. 11) — the same ~7%. **The
verification cost scales with ring size; the proof size essentially does not.** That
inversion is the central fact of this analysis.

### 3.3 The other levers

| Lever | Size effect | Verify effect | Security/privacy cost | What breaks | Status |
|---|---:|---:|---|---|---|
| **Slot-domain set matrix** (§3.1) | 0 | **-65%** (130.9 → ~65.9 ms process, measured 2026-12-03: 2.88x stage) | none | nothing cryptographic | **done in Rust**; Python reference already had it |
| **Ring 1,024 → 32** (§3.2) | -6.7% | **-83%** (130.9 → ~22 ms) | anonymity 10 → 5 bits | `m=1` instantiation missing; D2 claim changes | estimated from op model |
| Faster `mul` (Karatsuba, Montgomery, 64-bit Barrett) | 0 | 1.2-1.5x on the mult | none if q unchanged | — | estimated; the mult is no longer the dominant path once lever 1 lands |
| Split modulus with NTT | 0 | 3.2x on the mult (measured: Python NTT 1.00 ms vs quartic CRT 3.23 ms) | **q changes** → C-2's 2^158/2^167 no longer applies; estimator re-run required | parameter manifest, all vectors | measured ratio on the old prototype modulus; not a drop-in |
| Smaller modulus `q` | 0 | 1.2-1.5x | **reduces SIS/MLWE security**; needs larger `d` to compensate | parameters, estimator, vectors | not worth it: no size gain |
| Fewer committed messages | ≤512 B each | ~1-2 ms each | none if the constraint is dropped | **drops the constraint** (range/carry/balance) | not available: these are the amount layer |
| Commitment compression (paper §5: Dilithium-style rounding of `t`, truncated `w`) | **-9-11%** (-20-25% of the 44.4% commitment share) | small | changes the statement and transcript; needs a second rejection step; soundness review | proof format, prover, verifier | unmeasured; `docs/COMPRESSION.md` records why it was not implemented |
| Entropy-code `z`, `z'`; pack challenges | -1.4 KB - 0.15 KB (-6.7%) | small | none | range coder in both languages | estimated (13.4 bits/coeff); `docs/COMPRESSION.md` |
| Binary wire format | **-52% of the envelope** (61.7 → 29.3 KB; 112.2 → 54.4 KB) | 0 | none | every envelope/transaction id; wire format change | measured |
| Parallel/batch verification | 0 | **5.15x throughput** on 12 cores (18.7 ms/tx wall); latency unchanged | none | node only; phone ~3x | measured (`bench_batch`) |
| Recursive aggregation / succinct argument | proof could be **10-100 KB** (new system) | verify **1-10 ms** | **new assumptions and new ZK argument**; audit restart | the entire proof system | not measured here; the archived FRI attempt measured 4.9-8.5 GiB prover RAM — fails the 1 GiB phone cap |
| Lazy verification (fraud-proof model) | 0 | common-case 0; worst case unchanged | **changes the consensus model** (challenge window, bonds, finality delay) | chain rules, finality | design change, not a proof change |
| Drop the ring digest (bind the ring differently) | 0 | -5.9% (7.1 ms) | must keep the proof bound to its ring; needs a commitment/inclusion argument | transcript, format | not recommended for 6% |
| Raise `MAX_BLOCK_BYTES` | (raises the size budget instead) | — | storage/bandwidth per node: 1 MB/120 s is already **720 MB/day, 263 GB/year** | consensus limit, phone feasibility | the budget is a choice; see §4.2 |

### 3.4 Why size has no lever

Combining every size lever in the table at its most optimistic:

| Step | Bytes per tagged input |
|---|---:|
| Measured today | 23,808 |
| Ring 32 (-6.7%) | 21,504 |
| Entropy-code responses + pack challenges (-6.7%) | ~20,000 |
| Commitment compression (-20-25% of 44%) | **~16,000-18,000** |
| Binary wire (not proof, but envelope: -52%) | ~2x smaller envelope |

Even that stack — two of whose three steps change the wire format or the statement and
need soundness review — lands at **~16-18 KB per input**, i.e. **2x the derived 8.3 KB
budget for a whole transaction** and 6-10x Monero. The paper's own best case for the
*complete* 2-in/2-out transaction is **24-30 KB** at ring `2^15`
(`CANDIDATE-B-PARAMETERS.md` §2): 2.9-3.6x the derived budget, 10-16x Monero. There is no
setting of `d`, `q`, `κ`, `λ`, `m` or message count that reaches 8.3 KB, because the
commitment and two responses alone are ~92% of the proof and do not shrink with any
parameter that keeps the security claim.

**That is the honest answer to C-13's size half: this construction cannot reach a
phone/Monero-class size budget.**

---

## 4. Verdict and recommendation

### 4.1 The trade, stated plainly

1. **Verification is fixable, and the first fix is free.** 83% of it is one stage that is
   computed in the wrong representation. Slot-domain set-matrix construction saves 3.63x
   (Python) and **2.88x measured in Rust** (the lever landed 2026-12-03; §3.1), with no
   security change. Ring-size reduction (privacy cost) saves ~5.9x on its
   own, or ~3x on top of the first fix (§3.2). Proving passes its bar with a ~43-67x margin.
   **Verification is not the reason to change the architecture.**
2. **Size is not fixable.** The dominant bytes are the fixed commitment and response
   fields. No encoding or parameter lever reaches a Monero-class or phone-class size
   budget; the theoretical floor of this family (SMILE's own paper: 24-30 KB for a full
   2-in/2-out tx) is 2.9-3.6x the derived budget and ~10x Monero. **Size is the reason to
   renegotiate the budget or change the construction.**
3. **The declared B2 gate does not test the product claim.** Its ≤100 KB proof budget is
   ~12x the derived per-transaction byte budget; at 100 KB per proof the chain would
   carry **≤10 proofs per block, i.e. ≤5 two-input transactions — 0.04 tx/s**. Passing
   B2 must never be reported as "fits on a phone".
4. **The budget must be written down before it can be met.** C-13's own done-when asks
   for the declared target device; none exists, and no phone measurement was possible
   here. That is the first missing artefact.

### 4.2 Renegotiation, with numbers

If the construction is kept (the recommended short-term), the budget should be rewritten
as a **settlement-layer budget derived from this implementation's real objects**:

> **Proposed written budget (meetable with the free lever, and with the cheap wire
> change scheduled).** A full 2-in/2-out confidential spend is **≤ 120 KB on the wire
> today and ≤ 60 KB after binary encoding**, and verifies in **≤ 200 ms per input on a
> phone** (lever 1 alone, re-priced from the measured 2.88x: **130-198 ms**; lever 1 +
> ring 32: 38-57 ms). At
> `MAX_BLOCK_BYTES = 1 MB` and `TARGET_INTERVAL = 120 s` the chain carries
> **0.07-0.15 tx/s sustained (6,000-13,000 tx/day)**, and the budget accepts that as the
> design point rather than as a failure.

Justified by the measurements:

| Quantity | Current measured | With lever 1 | With lever 1 + binary wire | With lever 1 + ring 32 + binary |
|---|---:|---:|---:|---:|
| 1-in/2-out wire bytes | 61.7 KB | 61.7 KB | 29.3 KB | 27.8 KB |
| 2-in/2-out wire bytes | 112.2 KB | 112.2 KB | 54.4 KB | 51.3 KB |
| Spends per 1 MB block (2-in) | 8 | 8 | 18 | 19 |
| Throughput at 120 s blocks | 0.07 tx/s | 0.07 tx/s | **0.15 tx/s** | 0.16 tx/s |
| Verify per input, desktop | 130.9 ms | **65.9 ms** (re-priced from measured 2.88x) | 65.9 ms | **≈19 ms** |
| Verify per input, phone (2-3x) | 262-393 ms | **132-198 ms** | 132-198 ms | **38-57 ms** |
| Phone CPU used by verification | 3.5-5.2% | 1.8-2.6% | 3.0-5.4% | **1.2-1.8%** |

That budget is honest (it states the throughput the design can actually carry), it is
meetable (all cells above are measured or derive directly from measured constants), and
it is clearly *not* Monero-class — which is the sentence that must appear next to the
product claim.

> **Update 2026-12-02 (PLAN F-2, after S-4).** The table above was measured before S-4 replaced
> positional ring references with full 32-byte key hashes, which added 131,072 bytes of hex to a
> 2-in/2-out envelope: the shipped version 4 envelope measured **245,787 B**, i.e. 2.05x the ≤ 120 KB
> row. The compact envelope (version 5, `docs/WIRE-V5.md`) now measures **111,070 B** — inside the
> 120 KB row — and its binary floor at 12-byte references is **77,049 B**, so the **≤ 60 KB binary
> column is withdrawn**: it would need ≤ 4-byte references, whose birthday probability over the
> target pool is ~1. The renegotiated values, with the reference-truncation arithmetic, are in
> `docs/DECISIONS.md` D11. The verification column is unchanged by F-2 and was still
> waiting for the slot-domain lever at that time; see the 2026-12-03 update below and in
> §3.1.
>
> **Update 2026-12-03.** The slot-domain lever is **implemented in the Rust verifier and
> re-measured**: the set-matrix stage is **2.88x** faster, the shipped verification is
> **130.9 -> ~65.9 ms process per input desktop** by re-pricing, and the in-process
> verifier measured **117.9 -> 58.4 ms** on a captured real spend (§3.1). The phone row
> is 132-198 ms at the documented 2-3x penalty, i.e. inside D7's ≤ 200 ms at the central
> 2x and ~1% outside it at 3x. It is still a **projection**: no phone was measured, so
> whether the renegotiated row returns to ≤ 200 ms is the owner's call under D11's written
> trigger, not something this document declares.

The alternative — keeping "Monero-class" as the goal — requires changing the
construction (§4.3), not the budget. Monero's 1.9-2.5 KB and ~11-70 ms are not reachable
by any subset of the levers in §3.

### 4.3 The path if the budget is not renegotiated

The only construction-level route to an 8.3 KB / 100 ms phone transaction is a proof
whose size is **not** linear in the anonymity set and whose verification is **not**
dominated by a per-member matrix: a succinct argument over the whole spend (SNARK), with
recursive aggregation across transactions. The project has measured this route once, on
the FRI/STARK track, and rejected it for phone use on **prover memory**: 4.9-8.5 GiB at
production parameters against a 1 GiB cap (`ARCHITECTURE-DECISION.md` §2-3). The lattice
PCS route (Akita/Jolt-style) was priced at 58-68 KB proofs and ~1 GiB trace at `2^21`
cycles, marginal on the phone cap (`ARCHITECTURE-DECISION.md` §3). Both are new
architectures: new soundness argument, new audit, and none of this document's measured
numbers transfer. That is a decision for the owner, not a tuning exercise.

**Ladder, cheapest first:**

1. **Done 2026-12-03, free:** slot-domain set matrix (lever 1). Measured **2.88x** on the
   stage in Rust; verify **65.9 ms/input desktop** re-priced (**60.4 ms in-process**
   measured on a captured spend); no security change; identical proof bytes. See §3.1.
2. **If more verify headroom is needed:** ring 32 (lever 2). Verify → ~22 ms; costs 5 bits
   of anonymity and an `m = 1` protocol change; D2 must be renegotiated.
3. **Size, cheap:** binary wire format. -52% envelope; format break; required before any
   launch regardless, because 2.7x hex overhead on a 23 KB proof is indefensible.
4. **Size, expensive:** commitment compression + entropy coding. -15-17%, statement
   change, soundness review. Still ~2x the derived budget.
5. **Size, construction change:** succinct proof. The only way to the budget; see above.

---

## 5. Findings recorded while measuring

These were discovered by doing the measurements and are worth tracking independently of
C-13; two of them mean some current cross-language claims do not hold at HEAD.

### 5.1 The two implementations do not agree at HEAD (range/carry and everything after the `t-range` fix)

The current Python prover and verifier absorb `t-range` and `t-carry` into the transcript
before drawing `c'` (`setmembership.py:699,703` prover; `:995,998` verifier). The Rust
verifier in `proof_rust/src/verifier.rs` does **not** absorb them at all (the absorbs at
`verifier.rs:164-172` go straight from the head to `c'`). Consequence, measured:

- `experiments/cross_language_range.py`: proof 22,784 B, **Python accepts, Rust rejects**
  (exit 1) → `DISAGREE`.
- `experiments/cross_language_carry.py`: proof 23,808 B, **Python accepts, Rust rejects**
  → `DISAGREE`.
- The committed fixture `python_proof.bin` is **rejected by the current Python verifier**
  (0.8 s in, at the `c'` comparison) but **accepted by the shipped Rust verifier** — the
  fixture predates the `t-range` absorbs, so the two implementations each accept a
  different generation of proof and neither accepts the other's.
- A **pre-P0-1b** freshly generated Python proof (21,760 B, accepted by Python) is rejected by the
  shipped Rust verifier (exit 1).

So at HEAD the cross-language verification claim does not hold for any proof shape. The
range/carry edits landed in Python and the Rust port was not brought along. This affects
the budget only in that the range/carry verification cost could not be measured in Rust;
it affects the project more broadly than C-13.

### 5.2 The Rust prover cannot consume a request from the current Python

`radix_testnet/rust_backend.build_request` writes a **nine-field** u32 header (the ninth
being `len(carry_rows)`); `proof_rust/src/bin/prove_request.rs` reads **eight** fields
(`prove_request.rs:75-83`). The binary therefore misreads the message length and every
following polynomial, and reports `the secret does not open the claimed ring member` for
any request from the current Python. The measurements here worked around it by dropping
the unread field (a four-byte edit to the scratch request, not to the repository) and
verified the resulting proofs with `verify_request`, which reads all nine fields.

The shipped "prove via Rust" deployment path (`rust_backend.prove`,
`-m radix_testnet --backend rust`) cannot currently produce a proof. The 475-496 ms prove
figures in `PERFORMANCE.md` come from the in-process `bench_proof` binary and are
reproducible; the bridge is not.

### 5.3 The size helpers now agree with the encoder (audit F6, fixed)

`ring_signature.size_bytes(2)` used to return **32,512** -- the pre-compression element-count
formula, which priced both packed responses at four bytes per coefficient -- while the encoder
wrote 21,760 (pre-P0-1b). `RS.tagged_size_bytes` was missing entirely although
`tests/test_candidate_b_tagged_ring.py` called it. Both helpers are now measured from
`Proof.encode` by building a proof of the requested shape, so they cannot drift from the wire
format again: `size_bytes(2)` = 21,760 B (the legacy **untagged** shape, no class row),
`tagged_size_bytes(2, 1, rows=4, class_rows=1)` = 23,808 B (the shipped tagged proof, tag included) and
`tagged_size_bytes(2, 4, rows=4)` = 26,880 B. The slow tests pin all three, and
`tests/test_candidate_b_ring_signature.py` also asserts `size_bytes == spend.encoded_proof_bytes`,
the value the chain's input limit is derived from.

Nothing downstream was ever wrong: `chain.max_inputs` derives its per-proof bytes from
`spend.encoded_proof_bytes`, i.e. from the real encoder, so the 2-input limit and the
65,536-byte budget were correct throughout. The only caller of `size_bytes` was the slow test.

The tagged test still runs at `TAG_ROWS = 4` while the shipped testnet uses `TAG_ROWS = 1`
(`radix_testnet/params.py`). That is a test-rig choice -- four rows exercise a wider proof shape
-- so both tagged sizes (26,880 and 23,808 B) appear below and in the tests. This document uses
the shipped configuration for budgeting.

---

## 6. Sources and reproduction

### External sources (budget derivation)

- Monero transaction size and CLSAG, official Moneropedia:
  <https://www.getmonero.org/resources/moneropedia/clsag.html>
- Monero verification cost (~46 ms) and size (2,543 B), academic comparison table:
  <https://eprint.iacr.org/2020/293.pdf>
- Monero verification cost (~70 ms single core, 2018 protocol):
  <https://monero.stackexchange.com/questions/7934/what-effect-has-the-increase-of-minimal-ring-size-from-5-to-7>
- Monero modern verification implied by a 2025 dev-meeting estimate (~11 ms/tx):
  <https://mrelay.p2pool.observer/e/3-ag8M4KUDhNcTU1>
- Post-quantum comparison point (MatRiCT, ~100 KB / ~25 ms):
  <https://raw.githubusercontent.com/insight-decentralized-consensus-lab/post-quantum-monero/master/writeups/technical_note.pdf>
- Geekbench 6 single-core, Ryzen 5 5500GT (this desktop): <https://cputronic.com/en/cpu/amd-ryzen-5-5500gt>
  and <https://browser.geekbench.com/user/Martiniex>
- Geekbench 6 single-core, Snapdragon 7 Gen 3 (mid-range phone):
  <https://www.notebookcheck.nl/Snapdragon-7-Gen-3-aangedreven-Honor-100-stelt-zwaar-teleur-in-Geekbench-debuut.771171.0.html>

### Repository sources

- Budget/cap: `ARCHITECTURE-DECISION.md` §6 (B2 gate), `radix_testnet/chain.py:36`
  (`TARGET_INTERVAL = 120`), `:304-305` (`MAX_BLOCK_BYTES`, `MAX_TRANSACTIONS`),
  `radix_testnet/params.py` (`TAG_ROWS = 1`), `radix_testnet/codec.py` (`MAX_PROOF_BYTES`).
- Proof layout: `radix_core/candidate_b/lattice/setmembership.py` `Proof.encode` and
  `size_bytes`; `proof_rust/src/codec.rs`; fixtures in `proof_rust/tests/fixtures/`.
- Verifier cost path: `proof_rust/src/proof.rs:135-178` (`set_matrix`, slot-domain since
  2026-12-03; `tests/set_matrix_identity.rs` keeps the pre-port form as the differential
  oracle), `lib.rs:294-323` (`quartic_multiply`, `mul_crt`), `recursion.rs`
  (`reduce_matrix`), `verifier.rs`.
- Wire format: `radix_testnet/chain.py:spend_to_wire`; measured envelope sizes in §2.3.
- Prior measurements: `PERFORMANCE.md`, `docs/COMPRESSION.md`, `docs/PAPER.md` §5-6,
  `REVIEW-REQUEST.md`, `SECURITY-NOTES.md` (range-layer size budget).

### Reproduction

No git commands were run and no source was modified for this item. The three scripts are
scratch measurement code under `experiments/`:

```powershell
# byte accounting of the committed fixtures and the prover-produced shapes
python experiments/proof_budget_measure.py bytes

# stage-bucketed wall clock of the shipped Rust verifier (median of 9 per variant)
python experiments/proof_budget_measure.py rust

# multiplication counts per call site, from a freshly generated Python proof (~40 s prove)
python experiments/proof_budget_measure.py python-fresh

# the existing cross-language scripts that exposed §5.1
python experiments/cross_language_range.py
python experiments/cross_language_carry.py

# the existing per-multiplication and batching measurements quoted here
& .\proof_rust\target\release\bench.exe
& .\proof_rust\target\release\bench_proof.exe
& .\proof_rust\target\release\bench_batch.exe
```

`proof_rust` was not rebuilt for the original measurement: no Cargo toolchain was present
in that environment, so the release binaries in `target/release` were the artefacts
measured, and the slot-domain lever (§3.1) was measured in the Python reference only.

> **Update 2026-12-03: the Rust build and re-measurement exist.** Cargo is available
> (`%USERPROFILE%\.cargo\bin`), the lever is implemented in `proof_rust/src/proof.rs`,
> and `experiments/set_matrix_slot_measure.py` reproduces the before/after on a captured
> real spend request (secrets written to `%TEMP%`, only digests recorded):
>
> ```powershell
> cargo build --release --manifest-path proof_rust/Cargo.toml
> cargo build --release --manifest-path experiments/f1_prover_profile/Cargo.toml
> python experiments/set_matrix_slot_measure.py --tag after --compare experiments/f1-results/set-matrix-slot-before.json
> ```
>
> A direct, alternating A/B of the two constructions on the shipped shape is
> `cargo run --release --bin bench_set_matrix` (rows 5: ~91.5 -> ~32.0 ms, **2.86-2.88x**
> over repeated runs, with the digests asserted equal before timing).

**Limitation of this work, stated once more:** the phone factor is a benchmark-derived
inference, not a phone measurement; no target device has been declared. Every phone number
in this document is therefore a projection marked as such, and the projection's conclusion
(the design misses a Monero-class phone budget, verification is fixable and size is not)
holds across the full 1.5-5x sensitivity range.
