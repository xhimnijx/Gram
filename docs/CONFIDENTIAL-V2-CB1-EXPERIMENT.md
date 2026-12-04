# Confidential V2 — the scaled-down CB-1 experiment (C-34 / D17 prerequisite)

**Status: experiment record, 2026-12-04. Scaled and illustrative; not V2's security level, not a claim.**
Record of the scaled-down CB-1 search in
[the A11 analysis](CONFIDENTIAL-V2-A11-ANALYSIS.md) §5 (PLAN C-34, D17 prerequisite): tiny random
instances (`d = 2, 4, 8`; `q = 5`/`17`, plus a `q = 101` check), not the adopted `d = 128`,
`q = 4,294,966,337` instance. D17 (unclaimed prototype) is unchanged.

## 1. What CB-1 is

CB-1 (informal), [coin-binding](CONFIDENTIAL-V2-COIN-BINDING.md) §4.2: given the public 18 × 21 matrix
`B_c` over `R_q = Z_q[X]/(X^128+1)` and one row `b_c`, it is hard to produce a *short* `h` with
`B_c·h = 0` and `(⟨b_c,h⟩)_0 ≠ 0` (prover path), or with `B_c·h = 0` and `⟨b_c,h⟩ = c*·Δ·e`, `Δ ≠ 0`
(extraction path; `e` the slot-0 idempotent). A11 prices the CB-1 region at `2β′(68) ≈ 2^19.95`, the
c*-scaled object at `2^24.8`–`2^29.2`, and `λ1(ker B_c) ≈ q^{18/21} = 2^27.43`; the targets are 7.48
and 2.63 bits below that root and 1.77 above. A `d = 128` break is unreachable, so §5 names the scaled
instance as the decisive missing artefact.

## 2. Scaled parameters and the scaling rule

`B_c`, `b_c` are deterministic from a seed (SHAKE-256 counter mode, uniform in `Z_q`). `q` is the
smallest prime `≡ 1 (mod 2d)`, so `X^d+1` splits: 5 at `d = 2`; 17 at `d = 4, 8`. The kernel lattice has
`n = 21d` (42, 84, 168), determinant `q^{18d}` (rank `18d`: 36, 72, 144); its basis comes from the RREF
of the integer `18d × 21d` negacyclic matrix and is reduced with fpylll LLL+BKZ(40) or pure-Python LLL.
Slot functionals are evaluations at the `d` roots (slot 0 = smallest). V2 has 32 *quartic* slots
(`q ≡ 65 mod 256`); the fully split ring has `d` *linear* slots, so the scalar slot-0 test is stricter
and labels are symmetric.

Targets scale by the determinant root, `ρ_i = 2^(t_i − 27.428571)·q^{18/21}` for
`t_i = 19.95, 24.8, 29.2`, preserving A11's margins (−7.48, −2.63, +1.77 bits). This does not preserve
the ratio to the Gaussian-heuristic shortest vector, whose constant `√(21d/2πe)` shrinks with `d`.

## 3. What was run

* `d = 2, q = 5`: three seeds (20261204–20261206), pure-Python LLL on Windows (Python 3.12.10) and
  fpylll 0.6.4 in WSL; both agree (slot-0 minimum 6.245 at seed 20261204).
* `d = 4, q = 17`, `d = 8, q = 17`: three seeds each, fpylll LLL+BKZ(40, two loops).
* Sensitivity `d = 2, q = 101`: three seeds, fpylll.

Each instance verifies `B_c·h ≡ 0 mod q` for every reduced vector, computes the product polynomial and
slot values, and searches reduced rows/pairs/triples/random combinations for the shortest vector, the
shortest nonzero slot-0 functional, and the extraction form. A second reduction forces every
non-slot-0 functional to zero (`⟨b_c,h⟩ = Δ·e`, `c* = 1`; a general ternary `c*` only rescales the
target). Full run: 92/92 checks, exit 0.

**Timeout/resources.** `--timeout 300` applies only inside the pure-Python LLL; fpylll cannot be
interrupted, so block sizes stayed under it. Observed: 0.2–0.5 s per `d = 2` instance, 3.5 s per
`d = 4`, 17–22 s per `d = 8`, 81 s wall for the full 9-instance WSL run; pure `d = 2` took 4.1–4.5 s
per instance. A `d = 8` BKZ(60) attempt exceeded 300 s and was abandoned; it is not part of the record.

## 4. Results

Norms are Euclidean; slot-0 / extraction min are the smallest found with `(⟨b_c,h⟩)_0 ≠ 0` / in the
extraction sublattice; "found" means within the scaled bound and re-verified. The raw shortest kernel
vector is always `q·e_i` (norm `q`, zero functionals), so only slot-0 is informative. Gaussian-heuristic
lengths: 6.24, 25.15, 35.57.

| instance (3 seeds) | reduction s | scaled bounds ρ | slot-0 / extraction min | 2^19.95 | 2^24.8 | 2^29.2 |
|---|---:|---|---:|---|---|---|
| d=2, q=5 | 0.007–0.009 / 1.79–2.11 | 0.022 / 0.642 / 13.56 | 6.25–6.93 / 7.35–7.81 (pure: 6.25–7.42 / 7.14–7.75) | 0/3 below unit | 0/3 below unit | 3/3 |
| d=4, q=17 | 2.00–2.59 | 0.064 / 1.834 / 38.72 | 29.75–30.13 / 32.53–33.42 | 0/3 below unit | 0/3 2^-328 | 3/3 |
| d=8, q=17 | 9.89–13.53 | 0.064 / 1.834 / 38.72 | 46.03–47.74 / 48.20–50.14 | 0/3 below unit | 0/3 2^-737 | 0/3 reduction-limited |

`d = 2, q = 5` shows fpylll / pure-Python; `2^-328` is the Gaussian heuristic's log2 expected count;
"below unit" means the bound is below the smallest possible nonzero norm.

**Honest reading.** (i) `2^19.95`: 0/9, but bounds 0.022/0.064 are below the smallest possible nonzero
norm — unreachable by arithmetic; nothing follows. (ii) `2^24.8`: 0/9, the important negative:
`ρ_2/GH = 2^-2.63/√(21d/2πe) ≤ 2^-3.25` at `d = 2`, falling with `d`, so the Gaussian heuristic expects
essentially no vectors there in any reduced instance; the class is a density/estimator question (C-2),
not a search question. (iii) `2^29.2`: found at `d = 2` (both moduli; extraction form too) and `d = 4`,
not at `d = 8` (best slot-0 46–48 vs bound 38.72 while the Gaussian count is `2^16` — a reduction
limit, not hardness). But the scaled target is 2.18× and 1.54× GH at `d = 2, 4` against 0.27× at V2, so
the witnesses falsify the CB-1 analogue only at those toys and do not transfer. The experiment is
easier than V2 wherever it finds anything and cannot reach A11's decisive class; it neither falsifies
nor supports CB-1 at the adopted parameters.

## 5. Limitations

1. **Scaled parameters are not V2's security level.** `d = 128`, `q = 4,294,966,337` and the
   2688-dimensional kernel were never reduced.
2. **A negative result is evidence-for-a-regime only.** Not finding a witness says nothing about CB-1;
   finding one falsifies the CB-1 analogue at that scaled point only.
3. **Estimator and lattice-reduction behaviour at `d = 128` is not established.** No claim about V2's
   `λ1`, BKZ reachability or attack cost follows; reduced norms are upper bounds, "shortest" is best
   found (not exhaustive); the pure fallback uses floating-point Gram–Schmidt, validated only against
   fpylll at `d = 2`.
4. **The scaling convention matters.** Det-margin scaling keeps norms representable but relatively
   higher against GH; target/GH-preserving scaling puts all bounds at or below the unit norm at `d = 2`,
   leaving no non-vacuous search.
5. **Slot structure and random instances.** Linear versus quartic slots; the scalar test is stricter;
   `B_c`/`b_c` are KDF-uniform, not the V2 CRS or a key; `b_c` has no amount-row structure; the
   extraction path is modelled with `c* = 1` only.
6. **No claim.** D17 remains option (b), the unclaimed prototype, pending this experiment,
   C-2 pricing (C-35) and a new independent review ([decisions](DECISIONS.md)).

## 6. Reproduction

Pure-Python fallback from the repository root:
`python experiments/confidential_v2/cb1_scaled.py --d 2 --seeds 3`. Full recorded run (WSL; observed
Python 3.14.10, fpylll 0.6.4; deterministic for the stated seeds):

```text
wsl -d Ubuntu -e bash -lc 'MAMBA_ROOT_PREFIX=/opt/mamba /opt/bin/micromamba run -n est python /mnt/c/Radix/experiments/confidential_v2/cb1_scaled.py --d 2 4 8 --seeds 3 --bkz-block 40'
```

Sensitivity: append `--d 2 --q 101 --seeds 3 --bkz-block 40` (33/33 checks). Without fpylll the default
run restricts itself to `d = 2` and says so. The script prints `RESULT` lines and exits 0 when checks
pass (92/92); `python scripts/check_docs_truth.py` and
`python scripts/check_markdown_links.py` pass.
