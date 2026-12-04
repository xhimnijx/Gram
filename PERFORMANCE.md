# Performance

What a spend costs, measured where it can be measured and modelled where it cannot.
**Dated record: this page describes the 2026-11 Python-reference run.** The Rust port has since become the real
prover and verifier, so the Rust numbers below are no longer a model; the current measured figures are in
[`docs/PROOF-BUDGET.md`](docs/PROOF-BUDGET.md) (228 ms prove, 60 ms verify) and the current proof is 23,296 B,
not the pre-P0-1b 21,760 B quoted in the tables.

## Instrumentation

`ring.MUL_COUNT` counts ring multiplications. One proof at depth 2 (ring 1024),
`q = 4,294,966,337`, Gaussian masks with rejection:

| phase | ring multiplications | wall time (CPython) | time per multiplication |
|---|---|---|---|
| prove | 14,450 | 57.7 s | 4.0 ms |
| verify | 4,741 | 20.7 s | 4.4 ms |

The measured cost of one quartic-CRT multiplication in CPython is 3.23 ms. So:

* prove: `14,450 x 3.23 ms = 46.7 s` against 57.7 s actual -- **81%** of the time;
* verify: `4,741 x 3.23 ms = 15.3 s` against 20.7 s actual -- **74%** of the time.

The residual is hashing (SHAKE256), mask sampling and the non-multiplication
reductions. A cost model that explains ~80% of the runtime from one measured
constant is good enough to project with, which is what the third table does.

## The Rust arithmetic, measured

`proof_rust`, release build, same `q` and `d`. Six Rust tests, plus a
cross-language checksum (`experiments/rust_crosscheck.py`) that ties the port to
the Python reference bit for bit.

| implementation | per ring multiplication |
|---|---|
| Python, NTT (only exists at the split modulus) | 1,000 us |
| Python, quartic CRT | 3,233 us |
| **Rust, quartic CRT** | **20.1 us** |
| Rust, naive convolution (reference) | 22.2 us |

Getting to 20.1 us took two measurements: the first version was **71.2 us**, three
times *slower* than the naive convolution, because `mul_mod` did a `u128`
division; Barrett reduction took it to 34.2 us, and accumulating each slot residue
in `u128` with one reduction per residue took it to 20.1 us.

## Measured prove and verify times

The Rust port now runs the real prover and the real verifier, so these are
measurements, not projections. Depth 2 (ring 1024), `q = 4,294,966,337`, release
build, eight proofs:

| | before the slot-domain set matrix | **current** |
|---|---|---|
| proof size | 21,760 bytes | **23,296 bytes** (23,808 tagged; P0-1b added the class row) |
| **prove** | 496 ms | **227.8 ms** |
| **verify** | 110 ms | **60.4 ms** (in process), **75.6 ms** through the binary |
| attempts per proof | 9.75 | ~4 median (cap 64) |

The attempt count is not a defect. There are two rejection points: `z'` early,
before the expensive part, and `z` at the very end. Each accepts with probability at
least `1/(2M^2) = 1/3`, so about nine attempts in total is the expected cost, of
which roughly three reach the set matrix.

### The 2.86x that produced those numbers

The set matrix was **54.8% of a proof** and its cost was redundant arithmetic: it built each entry as
`slots(neg(mul_crt(c', pk)))`, but `mul_crt` already computes `slots(c')` and `slots(pk)` and then glues the result
back to coefficient form -- which the outer `slots()` immediately undid. It also recomputed `slots(c')` for every one
of the `rows x 1024` entries.

The quartic CRT is a ring isomorphism, so `slots(-c' * pk) = (-slots(c')) (*) slots(pk)`. Porting the
Python reference's slot-domain construction to Rust (the Python side already had it) measured, on a real captured
2-in/2-out spend:

| quantity | before | after | ratio |
|---|---:|---:|---|
| set-matrix stage | 199.2 ms | 69.7 ms | **2.86x** |
| prover median | 338.7 ms | 227.8 ms | **1.49x** |
| verify, in-process | 117.6 ms | 60.4 ms | **1.95x** |
| set-matrix share of a proof | 57.5% | **31.7%** | -- |

The `mul_crt` hot control measured **0.999x** across the same runs, so that is the change and not machine drift. The
output is **byte-identical**: the old implementation is kept as a differential oracle in
`proof_rust/tests/set_matrix_identity.rs` and compared entry-for-entry over seven adversarial inputs, and a real
23,296-byte proof's SHA-256 is pinned by that test. The optimisation itself is byte-identical; the digest *baseline*
was re-pinned later, on purpose, when the prover's mask stream stopped coming from a caller-supplied seed
(C-10 finding C1) -- the proof bytes changed because the masks changed, not because this optimisation did.

**Why not the 5.5x the operation count predicted:** the new path still pays one key-slot transform per entry, so the
stage cannot fall below about 3x without caching statement key slots.

### Against the launch bar

| phase | measured (desktop) | phone, at 2-3x | bar | verdict |
|---|---|---|---|---|
| prove | **227.8 ms** | 0.5-0.7 s | <= 60 s | **passes with a large margin** |
| verify | **60.4 ms** | **132-198 ms** | <= 200 ms (D11 original) | **now inside it, by projection** |
| verify | 60.4 ms | 132-198 ms | <= 400 ms (D11 interim) | **passes** |

**D11's written trigger has fired.** D11 said that if verification landed inside the <= 200 ms row, the interim
400 ms allowance should be revisited. At a 2-3x phone multiplier it projects to 132-198 ms, which is inside both
rows. That re-pricing is recorded in `docs/DECISIONS.md` D7/D11; the formal decision is the owner's to sign,
because a projection is not a phone measurement.

The remaining levers, none measured:

1. **Batch verification.** A node verifying many transactions amortises the set matrix, which is still 31.7% of a
   proof. This is the standard answer and is probably sufficient.
2. **Cache the statement key slots.** The remaining dominant term is one `slots(key)` transform per entry.
3. **A faster multiplication.** ~13 us hot is not close to optimal; Montgomery form would move everything
   proportionally.
4. **Smaller ring.** A security parameter, so not free.

### What this replaces

`PERFORMANCE.md` previously projected 0.36 s to prove and 0.13 s to verify from the
dominant work scaled by a per-multiplication cost. The measured figures are 0.50 s
and 0.11 s: the same order, both slightly off, and the sign of the verify error was
not predictable. That is the argument for measuring.

## The node's verification path

A node spends its time verifying, not proving, so routing verification through Rust
matters more than the prover numbers above. Measured on one tagged spend through
`prover.verify_tagged`:

| backend | verification |
|---|---|
| python | 40.3 s |
| **rust** (subprocess per input) | **0.44 s** |

**91x**, and the answers agree — which is the part that matters, not the ratio. The
0.44 s is ~110 ms of verification plus process start and serialisation; the gap will
widen on a machine with less Python overhead to lose.

To use it:

```powershell
cd proof_rust
cargo build --release --bin prove_request --bin verify_request
cd ..
python -m radix_testnet --backend rust
```

If either binary is missing, the backend refuses rather than falling back.

## What this means for the original question

"Will users wait these extortionate times between transactions?" No:

* the 57 s and 21 s figures are CPython with deliberately unoptimised loops;
* the signer's cost is ~0.36 s of *offline* computation before broadcast;
* the verifier's cost is the one that matters, ~0.13 s modelled on desktop, which
  is a throughput question for the network rather than a wait for the user;
* block time will dwarf all of it either way.

The honest caveat: verify is the phase that needs attention, and it will need
either batching or a faster multiplication before the 100 ms bar is credible on a
phone.

## Reproducing

```powershell
python experiments/mask_calibration.py
python experiments/rust_crosscheck.py
& .\scripts\rust.ps1 run --release --bin bench -Directory proof_rust
```
