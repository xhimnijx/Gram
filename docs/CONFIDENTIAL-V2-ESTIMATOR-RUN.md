# Confidential V2 — the C-2 estimator run (PLAN C-35; D17 prerequisite)

**Status: measured artifact, not a claim.** Date: 2026-12-04. Owner item: [`PLAN.md`](../PLAN.md) C-35 (the C-2
run [`D17`](DECISIONS.md) requires before a claim decision); instances in
[`CONFIDENTIAL-V2-PRICING.md`](CONFIDENTIAL-V2-PRICING.md) §2/§6, method in [`ESTIMATOR.md`](ESTIMATOR.md),
artifact [`vectors/estimator-sis-v2.json`](vectors/estimator-sis-v2.json) from
[`experiments/estimate_sis_v2.py`](../experiments/estimate_sis_v2.py). **Generic-attack estimates only, quoted
with the project's ±15-bit band: not a security level, not a soundness proof, no claim.** D17 option (b)
(unclaimed prototype) is unchanged and the V2 claim track stays paused; the shipped
[`vectors/estimator-sis.json`](vectors/estimator-sis.json) was not written.

## 1. What was run

The four V2 instances, with the pricing plan's labels and conventions (`n = rows·d`, `m = columns·d`,
`q = SMILE.modulus = 4,294,966,337`, `d = 128`, `beta'(W) = 464·W·16`):

| label | object | `n × m` (integers) | ring dims | target (norm 2) |
|---|---|---|---|---|
| `B0-V2-C1` | C-1 2-in/2-out BDLOP mask | 1280×20736 | 10×162 | `8·d·beta'(162)` = 1,231,552,512 = 2^30.20 |
| `B0-V2-1x1` | single-descent mask | 1280×11648 | 10×91 | `8·d·beta'(91)` = 691,798,016 = 2^29.37 |
| `B_c` | note-coin head key | 2304×2688 | 18×21 | placeholder `2·beta'(68)` = 1,009,664 = 2^19.95 |
| `[B_c;b_c]` | note-coin key plus amount row | 2432×2688 | 19×21 | same placeholder |

The note-coin target is a **placeholder, not a bound**: the A11 extraction step has not supplied the
opening/witness norm (PLAN C-27), so the pricing plan fixes `2·beta'(68)` as a labelled sensitivity target. The
`[B_c;b_c]` run prices the combined kernel only — a kernel vector has `<b_c,h> = 0` by definition, so it is
**not** the CB-1 extraction-path target, which needs `<b_c,h>_0 ≠ 0` (PLAN C-26).

[`experiments/estimate_sis_v2.py`](../experiments/estimate_sis_v2.py) is adapted from the shipped
[`experiments/estimate_sis_real.py`](../experiments/estimate_sis_real.py). Every row is built from code constants
(`SMILE`, `v2_statement.b0_layout()`, `response_bound()`, the coin-layout constants) and asserted against the
pricing plan's table (`PINNED_TARGETS`), so a parameter change fails the run instead of leaving a published
figure standing (D14). Both cost models are run; per-model status and time are recorded; only the new artifact is
written, and the shipped one is only read (`--verify-shipped`).

## 2. Environment and exact commands

The documented WSL environment was checked before the run: WSL2 Ubuntu, micromamba at `/opt/mamba`, env `est`
(conda-forge SageMath 10.10 with fpylll), estimator checkout at `/opt/lattice-estimator` with
`git rev-parse HEAD` = `67e4e7d7f658b572128c22698a0fb6226e1e8358` (short `67e4e7d`, the shipped run's commit).

```bash
# environment check: reproduce the shipped rows read-only
wsl -d Ubuntu -e bash -c "cd /mnt/c/Radix && MAMBA_ROOT_PREFIX=/opt/mamba \
  PYTHONPATH=/mnt/c/Radix:/opt/lattice-estimator \
  /opt/bin/micromamba run -n est python experiments/estimate_sis_v2.py --verify-shipped --timeout-seconds 300"

# the artifact run
wsl -d Ubuntu -e bash -c "cd /mnt/c/Radix && MAMBA_ROOT_PREFIX=/opt/mamba \
  PYTHONPATH=/mnt/c/Radix:/opt/lattice-estimator \
  /opt/bin/micromamba run -n est python experiments/estimate_sis_v2.py"
```

The check reproduced both shipped rows within 0.01 bit — `A` at 2^157.97 classical / 2^182.25 MATZOV and `B0` at
2^153.88 / 2^179.46 (generic attacks only; ±15-bit band; not a security level) — so the run below used
the same estimator commit and environment as the committed C-2 vector. The default 900 s wall-clock box per
`SIS.estimate` call was never approached (each model call finished in 0.03 s or less); **no instance timed out**,
every row records `"status": "estimated"`, and the artifact was written in one pass without hand editing.

## 3. Results

From [`vectors/estimator-sis-v2.json`](vectors/estimator-sis-v2.json) (ADPS16 = classical, MATZOV = quantum;
generic attacks only):

| label | `n × m` | log2 target | ADPS16 classical | MATZOV quantum |
|---|---|---:|---:|---:|
| `B0-V2-C1` | 1280×20736 | 30.20 | **2^122.06** | 2^149.06 |
| `B0-V2-1x1` | 1280×11648 | 29.37 | **2^131.98** | 2^158.54 |
| `B_c` | 2304×2688 | 19.95 (placeholder) | no finite cost (∞) | no finite cost (∞) |
| `[B_c;b_c]` | 2432×2688 | 19.95 (placeholder) | no finite cost (∞) | no finite cost (∞) |

**Two rows produced bit-prices; two did not.** With the project's ±15-bit band the classical figures are
2^107.1–2^137.1 for `B0-V2-C1` and 2^117.0–2^147.0 for `B0-V2-1x1`. MATZOV is a different attack model, not
inside the classical band, and is not a quantum-security claim.

**The C-1 mask prices below the 128-bit line at its central value, and that is the run's most important number.**
The shipped `B0` target was 2^27.81; the adopted C-1 mask's target is 2^30.20, 2.39 bits looser, because
`beta'(W)` is linear in the response width while the SIS determinant depends only on the 10 row blocks. The
attack dimension is chosen from `(n, q, target)`, so the wider response buys no generic hardness; the price falls
31.8 bits from the shipped mask's 2^153.88, i.e. 5.9 bits below 2^128 with the ±15-bit band straddling the line.
This does not say the scheme is broken and is not a security level — most of what matters is unpriced (§4) — but
a claim decision must confront the measurement, not a formula.

**The note-coin rows have no bit-price.** The estimator's Euclidean SIS model returns `rop = +infinity` when the
target lies below the norm that lattice reduction can reach at any block size up to the solution-lattice
dimension (the modelled root-Hermite factor would have to be below 1). The placeholder target 2^19.95 is about
11 bits below the Gaussian-heuristic `lambda_1` that the pricing plan's §3 computes for these kernels (2^31.08 at
18 rows, 2^32.60 at 19). The JSON records `"status": "infinite"`, `"log2_rop": null` and a `detail` string —
never a non-strict JSON `Infinity`. An infinite cost is a regime boundary of the generic model, not "infinite
security"; it is consistent with, but does not measure, the 11.13 / 12.66-bit heuristic margins.

## 4. What the numbers mean — and do not

- **Generic attacks on an unstructured lattice** of the stated dimension and determinant; the partially-split
  ring, the `Z/256` isometry and the module structure are not modelled (C-17 found at most 8 bits of reduction on
  the shipped instance; the same caveat applies).
- **Not a security level and not a soundness proof.** The ±15-bit band is the project's quoting convention for
  target sensitivity, not a confidence interval; the knowledge-error floor (A6: 203 roots, honest total
  ≈2^-119.46) and the `c*`-unit marginal are not modelled.
- The B0 rows price the **mask relation alone**, not proof soundness, extraction or ZK; the note-coin rows return
  no number and CB-1 (PLAN C-26) remains unpriced.
- **No claim follows.** D17 option (b) stands: route (i) continues as an explicitly unclaimed prototype, with the
  scaled-down CB-1 experiment (PLAN C-34) also outstanding.

## 5. What remains unpriced

The note-coin binding at a **derived** norm (A11's opening/witness norm, C-27, and the restated CB-1 reduction,
C-26); the F2 width fixed point; the note-coin heuristic margins; the α-slot / knowledge-error budget; C-17's
structural reduction; and the non-lattice costs (proving, verification, ZK). The estimator speaks to one generic
SIS relation, not to the scheme.

## 6. Reproducing

The commands in §2 reproduce the result; the estimator commit is part of the record because the cost models
change between releases. If the estimator is updated, the numbers change with it and this artifact becomes a
dated record, not a contradiction. `--quick` (the two fast note-coin rows) and `--only LABEL[,LABEL]` (diagnostic
subset) exist for smoke tests and write nothing; the committed artifact can only be produced by a full run, and
carries `estimator_commit`, `environment`, `command`, `date`, the script SHA-256, both model values per row, and
the warning "Generic attacks on an unstructured lattice only".
