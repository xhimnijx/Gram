# The estimator run

## RESULT: it has been run. 2026-12-01

The estimator now runs here, in WSL Ubuntu under a conda-forge Sage environment created with
micromamba. `experiments/estimate_sis_real.py` builds the two M-SIS relations from the project's own
parameters (not from remembered numbers) and prices them:

| relation | n | m | log2(bound) | ADPS16 (classical) | MATZOV |
|---|---|---|---|---|---|
| A | 512 | 1664 | 17.56 | **2^158.0** | 2^182.2 |
| B0 | 1280 | 3968 | 27.81 | **2^153.9** | 2^179.5 |

Estimator commit 67e4e7d. Raw output committed at `docs/vectors/estimator-sis.json`.

**Re-run 2026-12-03 and reproduced to the bit:** `ADPS16_classical 2^158.0` and `MATZZOV_quantum 2^182.2` for A, `ADPS16_classical 2^153.9` and `MATZOV_quantum 2^179.5` for B0, with the committed JSON unchanged by the run. The environment described at the bottom of this file still exists (`/opt/mamba` env `est`, estimator at `/opt/lattice-estimator` at `67e4e7d`), so the numbers are reproducible on this machine rather than merely recorded from one.

**Two things follow, one good and one not.**

The good: relation A reproduces the delta model's 2^158.0 **exactly**. Two independent methods
agreeing to the bit on one instance is real evidence that both are computing the same thing.

The bad: relation B0 comes out at **2^153.9, about 15 bits below** the **2^169.4** the delta model gives for
the shipped width (the superseded `2^167` belonged to the older `W = 33`). The delta model was optimistic on exactly the instance
that matters, because B0 is the binding relation for the widest commitments. The headline figure for this scheme is
therefore **2^153.9, not 2^158**, and `docs/PAPER.md` has been corrected rather than the number quietly kept.

**Unmodelled isometry (C-17).** The module rotation group `Z/256` is an isometry of the price lattice
that the estimator does not model; the most favourable enumeration accounting makes it worth at most
**8 bits** on the SVP-oracle work, which would move the weakest figure from `2^153.9` to `2^145.9` --
still 17.9 bits above 128 and inside the +/-15-bit band. C-17 found no larger structural leak, and the
headline number does not change.

**What these numbers do NOT bound.** The estimator prices a **generic** attack on an unstructured
lattice of the given dimension and determinant. This scheme's lattice is a *module* lattice over
`Z_q[X]/(X^128+1)` with a deliberately partially-split ring, which is more structure than a generic
lattice carries and which the estimator does not model at all. C-17 exists because the HAWK break was
exactly this kind of structural weakness surviving two rounds of human review.

### Reproducing

```bash
wsl -d Ubuntu -e bash -c "cd /mnt/c/Radix && MAMBA_ROOT_PREFIX=/opt/mamba \
  PYTHONPATH=/mnt/c/Radix:/opt/lattice-estimator \
  /opt/bin/micromamba run -n est python experiments/estimate_sis_real.py"
```

The environment is micromamba at `/opt/mamba`, env `est`, with `sage` and `fpylll` from conda-forge
(Ubuntu's own `sagemath` package does not exist for this release) and the estimator checked out at
`/opt/lattice-estimator`.


The outstanding item, and what actually blocks it.

**HISTORICAL SUMMARY (superseded 2026-12-01):** the run was never blocked on cryptographers; it was blocked on SageMath, which does not run natively on Windows. It was solved with a conda-forge Sage environment under WSL micromamba, which is still present on this machine, and the run is reproducible.

---

## HISTORY (2026-11-10): what was attempted before it worked

> **This section is historical.** It records why the run was blocked for a period. The blocker was resolved on 2026-12-01 and the result is at the top of this file. It is kept because 'we tried these five things and they failed' is the useful record for the next person who hits a Sage-on-Windows problem.

What was attempted, and what happened:

Run on the Windows 11 machine, Python 3.14.3, empty WSL.

### `pip install lattice-estimator`

```
$ python -m pip install lattice-estimator
ERROR: Could not find a version that satisfies the requirement lattice-estimator
       (from versions: none)
ERROR: No matching distribution found for lattice-estimator
```

Not on PyPI. The project lives at `github.com/malb/lattice-estimator` and is installed
from source.

### `pip install git+https://github.com/malb/lattice-estimator.git`

Installs without error. Then:

```
$ python -c "import estimator"
ModuleNotFoundError: No module named 'sage'
```

The estimator is written against **SageMath**, not plain Python.

### `pip install fpylll`

```
error: failed-wheel-build-for-install
Failed to build installable wheels for some pyproject.toml based projects
       fpylll
```

`fpylll` needs a C++ toolchain (and `cysignals`); there is none on this machine, and
there are no wheels for Python 3.14.

### `wsl --status`

```
The Windows Subsystem for Linux is not installed.
```

So there is no Linux environment here to fall back on.

---

## What does work here

*The transcript below is the 2026-11-10 delta-model output at the then-shipped `W = 33`; it is kept as a dated record. The current output is in "What is available without Sage".*

`experiments/estimate_sis.py` — the root-Hermite delta model, computed from the formulas
and **checked against the figures already published**, so nobody has to trust our
arithmetic:

```
$ python experiments/estimate_sis.py --check
relation                                   n  det^(1/n)      delta  block  classical   quantum
A (k=4, tagged width W=33)              1664     2^9.85   1.003218    541    2^158.0   2^143.3
B0 (W=33)                               4224     2^9.70   1.002992    598    2^174.7   2^158.5

check: both instances reproduce the published figures (2^158 and 2^175).
```

Writing it corrected two of my own errors, which is the argument for having it:

1. **Relation `A` uses `2*beta'`, not `2*beta`.** The extractor subtracts two responses
   from the *`z'`* mask over `MATRIX_COLS`, while `B_0` is bounded by `8*d*beta`. Mixing
   them gave `2^125.9` instead of `2^158` — a 32-bit error from one wrong variable.
2. **The published figures were truncated, not rounded.** `0.292 * 541 = 157.97`, and
   the first version of the document printed `2^157` because the formatting used `%d`.
   Both reviewers said `2^158`; they were right and the document was wrong.

**What the delta model is not:** a security proof, or a substitute for an estimator. It
assumes BKZ behaves as the geometric-series model says, ignores SVP-call costs, and
speaks to the *assumption*, not the scheme. `SECURITY-NOTES.md` says the same at length.

---

## What a working machine needs

Any of:

- **A Linux machine** (the spare Ubuntu laptop qualifies) with SageMath:
  `sudo apt-get install -y sagemath`
- **macOS** with Sage via Homebrew (`brew install sage`) or conda.
- **WSL2 on this machine**: `wsl --install -d Ubuntu`, then `apt-get install sagemath`.

Then:

```bash
git clone https://github.com/malb/lattice-estimator.git
cd lattice-estimator
sage -pip install -e .
sage -python -c "import estimator; print('ok')"
```

---

## The exact run

```python
from estimator import SIS, Q

q = 4294966337

# Relation A: k = 4 rows, ell = 13 columns over R_q, target 2*beta' = 193,024
SIS(d=4, n=13, q=q, m=4, length_bound=193024, norm=2)

# Relation B0: kappa = 10 rows, W = 31 columns, target 8*d*beta = 235,667,456
SIS(d=10, n=31, q=q, m=10, length_bound=235667456, norm=2)
```

Both are module-SIS over `R_q = Z_q[X]/(X^128+1)` with `d = 128`. The module dimensions above are the unrolled
dimensions divided by `d`; if the tool wants the unrolled form, pass `n = 1664` and `n = 3968` (the 2026-12-03 review
found this block still priced the pre-`P0-1b` `W = 33` / `n = 4224` geometry) with the same `length_bound`.

`python experiments/estimate_sis.py --homework` prints the current values from the code,
so this section cannot go stale after a parameter change.

---

## What to record

For each relation: the BKZ block size, the classical Core-SVP cost, the quantum
Core-SVP cost, and **which model** was used (Core-SVP, or a refined model with SVP call
costs). Then update:

- `SECURITY-NOTES.md` — replacing the delta-model paragraph with a measured one, and
  saying which model produced it.
- `STATUS.md` — the estimator row, which now states the run and its figures rather than "no run".
- `REVIEW-REQUEST.md` — the item that is currently open.

If the estimator disagrees with the delta model, **the estimator wins** and the
parameter conversation restarts. That is the point of running it.

---

## Related

- `experiments/estimate_sis.py` — the checked delta model and the estimator arguments
- [`SECURITY-NOTES.md`](SECURITY-NOTES.md) — what the numbers mean and do not
- [`REVIEW-REQUEST.md`](../REVIEW-REQUEST.md) — where this was asked


## What is available without Sage (added 2026-11-10)

`experiments/estimate_sis.py` reports the **named cost models** rather than a single
exponent, which is what the reviewer asked for:

- **ADPS16** = `0.292 * b`, the classical Core-SVP convention of Alkim, Ducas, Poppelman and
  Schwabe, quoted throughout the NIST submissions;
- **MATZOV** = `0.265 * b`, the quantum convention from the MATZOV report.

Current output, from `python experiments/estimate_sis.py --check`:

| relation | n | det^(1/n) | delta | block | ADPS16 | MATZOV | band |
|---|---|---|---|---|---|---|---|
| A (k = 4, W = 31) | 1664 | 2^9.85 | 1.003218 | 541 | **2^158.0** | 2^143.3 | 2^143-2^173 |
| B0 (W = 31) | 3968 | 2^10.32 | 1.003060 | 580 | **2^169.4** | 2^153.7 | 2^154-2^184 |

The band is +/-15 bits from C2's measured sensitivity of about 15 bits per half-bit of target. It is not a
point estimate and the output says so.

**Two different tables, one label.** The rows above are the **delta model's** output (`estimate_sis.py`), and their
bands are centred on *its* figures (2^158.0 and 2^169.4). The **published** figures come from the real estimator
(`estimate_sis_real.py`, commit 67e4e7d) and have their own bands: relation A 2^158.0 -> **2^143-2^173**, binding
relation B0 2^153.9 -> **2^139-2^169** (MATZOV 2^179.5 is a different attack model, not inside the classical band).
Quoting B0's band as 2^154-2^184 would be the delta model's band around 2^169.4, not the estimator's around 2^153.9 --
the C-2 review found the project quoting exactly that mix.

`--check` pins both rows to the current parameters, which is the only reason the `B0` figure
was caught being stale: reducing `k'` from 4 to 1 shrank `W` from 33 to 30, dropping `B0`'s
dimension from 4224 to 3840 (now 3968 with the P0-1b class row) and its estimate by 8 bits. Neither reviewer priced that
coupling and neither did the implementation.

Running the reference `lattice-estimator` would check the *dimensions and determinants*
against a reference implementation. It would not change the model -- and the model is
generic-attack pricing, not a soundness proof. A lattice price above 2^128 does **not** by
itself establish a 128-bit soundness claim: the proof system has its own knowledge-error floor,
`32*p^{d/ell} ~ 2^-120.6` (see `docs/SOUNDNESS-PROOFS.md` section 7 and `docs/BLOCKED.md`
section 5), which the estimator does not model.

## The V2 instances are not priced yet (2026-12-04)

The Confidential V2 construction needs new estimator runs; the shipped numbers below do not cover it. The
exact targets, commands, output artifact and label-pinning requirements are in
[`docs/CONFIDENTIAL-V2-PRICING.md`](CONFIDENTIAL-V2-PRICING.md). **The V2 run is now done** (C-35, 2026-12-04):
`docs/vectors/estimator-sis-v2.json` prices `B0-V2-C1` (1280×20736, target 2^30.20) at **2^122.06 classical /
2^149.06 MATZOV** and `B0-V2-1x1` (1280×11648) at 2^131.98 / 2^158.54 (generic attacks only, ±15-bit band), and
records `B_c`/`[B_c;b_c]` as unpriced (`infinite`) pending the A11 norm. The full record and commands are in
[`docs/CONFIDENTIAL-V2-ESTIMATOR-RUN.md`](CONFIDENTIAL-V2-ESTIMATOR-RUN.md). `A` (512×1664) and the shipped `B0`
(1280×3968) keep the numbers already quoted here.