# Confidential V2 — parameter-pricing plan (review G1/G2/G6; PLAN C-32)

**Status: PLAN, not evidence.** Date: 2026-12-04. Owner item: [`PLAN.md`](../PLAN.md) C-32. **None of the V2
pricing in this document is measured.** Every V2 number below is formula or heuristic arithmetic, labelled as
such; it is **not** a security estimate and may not be quoted as one. The only measured estimator output in the
tree is the committed file [`vectors/estimator-sis.json`](vectors/estimator-sis.json)
(`experiments/estimate_sis_real.py`, estimator commit `67e4e7d`), and it prices the **shipped** instances `A`
and `B0` only — generic attacks, with the project's ±15-bit band, not a security level. The review that opened
C-32 is [the 2026-12-04 design review](AUDITS/2026-12-04-confidential-v2-design-review.md) (§2 G1, G2, G6; §5
items 2 and 8). The adopted statement and size figures are pinned separately in the
[figure ledger](CONFIDENTIAL-V2-FIGURE-LEDGER.md); this plan covers only the **binding-instance repricing**
and the width fixed point.

## 1. What must be priced, and why the old figures cannot be reused

The review found that the ledger, design and ZK plan still named binding instances for a layout that is no
longer the adopted one: `B0` at the retired `W = 52` geometry (1280×6656) rather than the adopted response
width, and no published instance for the note-coin key at all. It also found that the cited "6.2 / 7.5-bit"
margins are the determinant-only heuristic at the **superseded 162-component width**, so they answer the
wrong question, and that the width fixed point (design F2) has a hard ceiling. C-32's done-when is therefore:
**an estimator run covering `B0`, `B_c` and `[B_c;b_c]` at the adopted instances, a decision on the F2
ceiling, and sizes/`MAX_PROOF_BYTES` with provenance.** This document specifies exactly those instances,
conventions, commands and artifacts; it does not perform the run. The canonical-amount prerequisite is
PLAN C-25 — its executable counterpart is in `experiments/confidential_v2/statement.py` — because CB-1's target
is only `c*Δe` once amounts are canonical, and canonicality must cover both sides. Inputs are canonicalised by
E8/E9, `(1−e)·A_in,i = 0`; outputs by E7 with amount weight 1 and `e`-weighted digits,
`A_out,j − Σ_i 2^i·e·b_{j,i} = 0` together with `b_{j,i}(b_{j,i}−1) = 0`, which forces `(1−e)·A_out,j = 0` at
zero extra relation cost (the E8/E9 canonicalisation is what moves the amount-layer count 7 → 9; the E7 repair
adds nothing, and MINT's mandatory range-all-four shape re-counts the relation set in A6/C-29). The plain-digit
form `A_out,j − Σ_i 2^i·b_{j,i} = 0` is **not** sufficient and is not the adopted
equation: round-2 finding C1 ([record](AUDITS/2026-12-04-confidential-v2-design-review-round2.md)) reproduced a
binary off-slot-digit output whose plain-digit residual is zero while `A_out` is non-canonical; the corrected
equation refuses it, and `test_statement.py` carries that negative plus an honest positive control. The
restated CB-1 itself is C-26.

Three different objects are in play and must not be conflated:

| Object | What it is | Binding relevance |
|---|---|---|
| key matrix `A` | shipped 4×13 ring matrix, unchanged | the 512×1664 M-SIS instance is unchanged |
| BDLOP commitment `B0` | 10 rows over the response width `W` | mask/response binding; V2 widens `W` |
| note coin `[B_c; b_c]` | 18+1 rows × 21 columns over `R_q` | CB-1, the new load-bearing assumption |

## 2. The exact instances to price

Common constants: `q = 4,294,966,337`, ring degree `d = 128`, negacyclic `R_q = Z_q[X]/(X^128+1)`. Instances
are written in unrolled integer dimensions, `n = rows·d` and `m = columns·d` — the convention of the committed
run (`experiments/estimate_sis_real.py` passes `SIS.Parameters(n=…, m=…, q=…, length_bound=…, norm=2)`),
not of the module-form snippet in [`ESTIMATOR.md`](ESTIMATOR.md) §"The exact run".

Length-bound conventions (the shipped response-bound conventions, which reproduce the committed rows exactly):

- `β′(W) = 464·W·16` (that is `σ·W·√(2d)` with `σ = 464·√W`, `d = 128`; the project's response bound);
- key/tag extraction instance: target `2β′(ELL) = 2β′(13) = 193,024 = 2^17.56`;
- full-mask instances: target `8·d·β′(W) = 8·128·464·W·16`, which reproduces the shipped `B0` target
  `8·d·β′(31) = 235,667,456 = 2^27.81` to the bit (review G8);
- note-coin instances: target is the **witness/pad norm**, which the A11 extraction step has not supplied
  (C-27); the run must use an explicitly labelled placeholder, not a number presented as a bound.

| Label | Object | `n × m` (integers) | Ring dims | Length bound (formula) | log2 | Status |
|---|---|---|---:|---:|---:|---|
| `A` | key matrix | 512×1664 | 4×13 | `2β′(13) = 193,024` | 17.56 | **stays**: 2^158.0 classical / 2^182.2 MATZOV, generic-attack estimate only, ±15-bit band (2^143–2^173) |
| `B0` | shipped BDLOP mask | 1280×3968 | 10×31 | `8·d·β′(31) = 235,667,456` | 27.81 | **stays**: 2^153.9 classical / 2^179.5 MATZOV, generic-attack estimate only, ±15-bit band (2^139–2^169) |
| `B0-V2-C1` | V2 BDLOP mask, C-1 composed 2-in/2-out | 1280×20736 | 10×162 | `8·d·β′(162) = 1,231,552,512` | 30.20 | **re-run**, no V2 price exists; the adopted C-1 statement |
| `B0-V2-1x1` | V2 BDLOP mask, 1-in/1-out (single descent) | 1280×11648 | 10×91 | `8·d·β′(91) = 691,798,016` | 29.37 | **re-run**, no V2 price exists |
| `B_c` | note-coin head key | 2304×2688 | 18×21 | witness/pad norm — underived; placeholder `2β′(68) = 1,009,664` | 19.95 | **re-run with a labelled placeholder** |
| `[B_c;b_c]` | note-coin key + amount row | 2432×2688 | 19×21 | same placeholder | 19.95 | **re-run with a labelled placeholder** |

Two corrections that make this table different from the old documents. First, `A` does **not** change: the
34-column (one relation) or 68-column (transaction) object is the **proved** matrix's key block `[A|0]`, whose
coin columns are zero, not a binding instance (review G1). Second, `B0` changes because the response width
changes: **C-1, the adopted statement** ([DECISIONS](DECISIONS.md) D18; the A9 composition recommended by the
round-2 review), has `W_0 = 78`, `pads = 84`, so the 2-in/2-out response width is **`W = 162`** and its `B0` is
`10 × 162` ring = **1280×20736** integers, target `8·d·β′(162) = 1,231,552,512 = 2^30.20`
(`v2_statement.b0_layout()`, formula arithmetic). `W = 91` for 1-in/1-out, which has one descent and is
unchanged by C-1. The superseded D0 2-in/2-out **1280×20096 (`W` = 157)** is not the adopted instance and must not
be quoted for V2, and neither may the retired 1280×6656 (`W` = 52) (round-2 S1/S4).

The note-coin rows deserve a caveat of their own. Per review A1, the decisive prover-side CB-1 instance is a
short `h` with `B_c·h = 0` and `(⟨b_c,h⟩)_0 ≠ 0` — a short-kernel problem on the **18-row** `B_c`. The
19-row `[B_c;b_c]` run prices the combined kernel only: a kernel vector has `⟨b_c,h⟩ = 0` by definition, so
that run is not the extraction-path target and cannot be presented as one (C-26 must state the reduction).
Both are priced because the published heuristic margin cites both, but the labels must say which question each
answers.

## 3. The G6 / F2 ceiling: what the margin arithmetic already rules out

Design F2 is the loop "wider witness ⇒ larger β′ ⇒ stronger binding needed ⇒ more coin rows ⇒ wider witness".
The review's arithmetic: binding compares `λ₁(ker B_c) ≈ q^{κ_c/λ_c}·√(λ_c·d/(2πe))` against the witness/pad
norm, while hiding requires `κ_c < λ_c` (otherwise `t_0` determines `ρ` and the value). With the placeholder
target `2β′(68) = 2^19.95` this gives, in the reviewer's heuristic arithmetic, a margin that **peaks at
≈14.8 bits**; at the reviewer's example point `(λ_c, κ_c) = (21, 20)` it is ≈14.2 bits, and ≈10.7 bits
determinant-only (the same formula with the exact `q` gives ≈10.5; the 0.2-bit difference is log-rounding in
the review, not a new estimate). Nothing here is measured.

The adopted-layout margins, with the Gaussian-heuristic constant `√(λ_c·d/(2πe)) = 2^3.65` that the design's
earlier `λ₁ ≈ q^{18/21} = 2^27.43` omitted (review G2), are formula arithmetic as follows. For the 18-row
`B_c`, `λ₁ ≈ 2^31.08`; for the 19-row `[B_c;b_c]`, `λ₁ ≈ 2^32.60`. Against the one-relation target
`2β′(34) = 2^18.95` that is **12.13 / 13.66 bits** (Gaussian-heuristic) or **8.48 / 10.01 bits**
(determinant-only); against the transaction target `2β′(68) = 2^19.95` it is **11.13 / 12.66 bits** or
**7.48 / 9.01 bits**. So the adopted det-arithmetic margins are the review's **8.5 / 7.5 bits** (34-/68-component
witnesses), and the old **6.2 bits is the determinant-only 18-row margin at the superseded 162-width** — it is
not a V2 number. These are parameter checks, **not security estimates**.

What "all margins at target" would require, and why F2 is obstructed rather than open: because `κ_c < λ_c`, the
leading factor is `q^{κ_c/λ_c} < q = 2^32`. The Gaussian factor `√(λ_c·d/(2πe))` is ≈2^3.65 at `λ_c = 21`
and at most ≈**2^4.95** when `λ_c` is the whole ring degree (`√(128·128/(2πe)) ≈ 30.97`); the earlier draft's
≈2^7.2 was the wrong maximum (round-2 S4). Against any target norm of 2^18 or more the margin therefore
cannot exceed `32 + 4.95 − 18 = 18.95` ≈ **19 bits, not 21**, and a **121–124-bit** margin would require a target
norm below ≈2^-84 (≈2^-87 for 124 bits), which is not a norm any short-opening construction supplies. No
`(κ_c, λ_c)` in the fixed point can reach it, so a parameter search does not resolve F2. The decision is one of:
(a) accept the ≈15-bit heuristic gap
as a **claim-level limit** — a "no short solution" parameter predicate, not a security level — and make the
restated CB-1 the priced assumption; (b) change the note-commitment construction (different binding rows,
opening norm or modulus), which re-opens C-2, C-17 and A11; (c) take route (ii), the ULP/fully-splitting-modulus
route of owner decision D15; or (d) admit a lower target for this specific commitment as an explicit owner
decision recorded in [`DECISIONS.md`](DECISIONS.md). Any of them is a decision, not an estimate.

**What the mandatory shape does to the claim level (round-2 A6-1).** The mandatory range-all-four variant adds
60 range rows and `60·512 = 30,720 B` (formula arithmetic, not measured), and it fixes the A6 α-slot set that
option (a) would inherit: `120 β + 7 ordinary η + 4 zero-sum × 19 = 203` roots, honest total ≈`2^-119.46` — the
corrected count, **not** the retired 137/197 ([ALPHA-SLOTS-V2.md](ALPHA-SLOTS-V2.md); round-2 correction). A
`2^-120` line would need `≤ 87` roots, which the bit-plane range set does not reach, and no F2 `(κ_c, λ_c)` choice
repairs that: the F2 ceiling and the A6 budget are independent obstructions, and D17
([DECISIONS.md](DECISIONS.md) D17; `docs/BLOCKED.md` §5) must accept or re-route both before any claim decision. The
30,720 B is the same increment the mint document records as mandatory
([MINT](CONFIDENTIAL-V2-MINT.md) §3.4).

## 4. The run: environment, command, script and committed artifact

**Environment.** The committed shipped run was produced in WSL2 Ubuntu with micromamba at `/opt/mamba`, env
`est` (conda-forge SageMath 10.10 plus fpylll), and the estimator checkout at `/opt/lattice-estimator` pinned
to commit `67e4e7d`. This environment was verified present on 2026-12-04 (directories and `import sage, fpylll`
succeed), but **this plan did not exercise it for V2**. Rebuild instructions are in [`ESTIMATOR.md`](ESTIMATOR.md)
§"What a working machine needs" if it is ever lost.

**Command** (the [`ESTIMATOR.md`](ESTIMATOR.md) reproduction template, with the V2 script):

```bash
wsl -d Ubuntu -e bash -c "cd /mnt/c/Radix && MAMBA_ROOT_PREFIX=/opt/mamba \
  PYTHONPATH=/mnt/c/Radix:/opt/lattice-estimator \
  /opt/bin/micromamba run -n est python experiments/estimate_sis_v2.py"
```

**Script to write** (not part of this document's commit): `experiments/estimate_sis_v2.py`, derived from
`experiments/estimate_sis_real.py`. It must:

1. build each instance from **code constants**, not typed numbers — `SMILE.modulus`, `SMILE.ring_degree`,
   the widths from `v2_statement.transaction_layout()` (`z_width` 162/91: C-1 for 2-in/2-out, single descent
   for 1-in/1-out) and the `β′` formula — and assert
   `n`, `m` and `log2(length_bound)` against the table in §2 so a parameter change cannot silently leave a
   figure standing (the D14 failure mode);
2. call `SIS.Parameters(n=…, m=…, q=…, length_bound=…, norm=2)` and
   `SIS.estimate(params, red_cost_model=RC.ADPS16, deny_list=(), quiet=True)` once with `RC.ADPS16` and once
   with `RC.MATZOV`, reporting the minimum-log2-ROP attack of each and **failing loudly** on any exception
   (the shipped script records `ERROR:` rows rather than dropping them — keep that);
3. record the **estimator's** commit from `/opt/lattice-estimator`, never this repository's, because the
   number depends on the estimator version.

Both cost models are mandatory: a single unlabelled model is how this project ended up with two different
published `B0` figures for one instance.

**Committed output artifact:** a new `docs/vectors/estimator-sis-v2.json`. The shipped
`docs/vectors/estimator-sis.json` must **not** be overwritten — it pins the shipped rows and
`scripts/check_docs_truth.py` derives its stale-token checks from it. The new file carries, per row: `label`,
the instance (`n`, `m`, `q`, `length_bound`), the target's **formula and provenance** (e.g.
`8·d·β′(162)`; or `placeholder: A11 opening norm not derived`), `estimator_commit`, the script path, both
models' `{attack, log2_rop}`, and a header stating "generic attacks only; not a soundness proof". The script
itself, this plan's table, and the JSON are committed together so the label and the number cannot drift apart.

**Recording after the run** (each is a separate edit, with the label): [`ESTIMATOR.md`](ESTIMATOR.md) gains the
V2 section and command; [`CONFIDENTIAL-V2-ASSUMPTIONS.md`](CONFIDENTIAL-V2-ASSUMPTIONS.md) §4 row A1 gains the
new evidence path; `PLAN.md` C-32 cites the JSON. Numbers may be quoted only with their label and caveats.

## 5. Label pinning and the D14 precedent

The rule already exists in the tree and is not negotiable: "Old figures may not be quoted for new instances
(D14 precedent); C-2 not re-run" ([assumptions](CONFIDENTIAL-V2-ASSUMPTIONS.md) §2 A1). D14 is the record of
what happens without it: the estimator was pricing a superseded matrix because the scripts omitted
`class_rows`; the corrected run replaced the optimistic 2^154.8 with 2^153.9, and documents had been quoting
the old number with total confidence ([`DECISIONS.md`](DECISIONS.md) D14). The same failure is available here
in two forms: a V2 run against the retired 1280×6656 geometry, or a `B_c` run against a target norm nobody
derived.

So every number in the artifact must be pinned by: **instance label + exact `n×m` + target formula and its
provenance + estimator commit + script path + both cost models + JSON path + date.** A number quoted without
these is a rumour. The pre-run pin list is the table in §2; the post-run pin list is the JSON itself. This
document's numbers are *targets to reproduce*, not results: if the run disagrees with a formula here, the run
wins and this document is corrected.

## 6. What gets re-run, what stays, what is neither

**Re-run (no V2 number exists):** `B0-V2-C1` (1280×20736, target `8·d·β′(162) = 1,231,552,512 = 2^30.20`),
`B0-V2-1x1` (1280×11648, target `8·d·β′(91)`), `B_c` (2304×2688) and `[B_c;b_c]` (2432×2688). The last two are priced
against a **placeholder** until A11 supplies the extracted opening norm; a run against the placeholder is
still useful as a sensitivity check but must be labelled "placeholder target, not a bound".

**Stays (re-cite with provenance; do not re-run):** `A` = 2^158.0 classical / 2^182.2 MATZOV at 512×1664,
`2β′(13) = 193,024` — generic-attack estimate only, ±15-bit band (2^143–2^173); `B0` = 2^153.9 / 2^179.5 at
1280×3968, `8·d·β′(31) = 235,667,456` — generic-attack estimate only, ±15-bit band (2^139–2^169). Also
unchanged: the `8·d·β` and `β′(W) = 464·W·16` conventions, the 24-row/48-row statement, the C-1 widths 68/162 for
2-in/2-out (34/91 for 1-in/1-out), the 204-component layout (208 with the four carries), **165,632 B** proof /
**414,080 B** wire output-only (167,680 / 419,200 B with carries), the 12,582,912 B ring
statement, `MAX_PROOF_BYTES = 262,144` (review G5), and the 2.5× envelope convention — all pinned in the
[figure ledger](CONFIDENTIAL-V2-FIGURE-LEDGER.md) and reproducible from `v2_statement.transaction_layout()`.
The mandatory range-all-four shape ([DECISIONS](DECISIONS.md) D18) adds 60 range components, `+30,720 B`, so the
**mandated** 2-in/2-out shape is **196,352 B proof / 490,880 B wire** (formula arithmetic); the ledger's 165,632 B
is the output-only layout, and quoting it without that distinction is incomplete.

**Neither (formula or heuristic arithmetic, no estimator output):** the 8.5/7.5-bit det margins, the
12.13/11.13 and 13.66/12.66-bit Gaussian-heuristic margins, the F2 ≈14.8-bit peak and ≈10.7-bit det variant,
and the ≈1.0 s verification estimate. These need their own provenance lines, not an estimator run; none is a
security level.

## 7. What a human/estimator must run or decide

1. Write and run `experiments/estimate_sis_v2.py` in the `est` environment; commit
   `docs/vectors/estimator-sis-v2.json` with the labels above. This is the only step that measures anything.
2. **Before** quoting the note-coin rows: restate CB-1 in projected short-kernel form (C-26) and either derive
   the A11 opening norm (C-27) or keep the placeholder label. Without those, a `B_c` number is priced against
   a target nobody has justified.
3. Decide the F2 ceiling: accept the ≈15-bit heuristic gap as a claim-level limit, or change the construction /
   route. Record it in `docs/DECISIONS.md`; the estimator cannot make this decision.
4. Re-run or extend the C-17 structural check for the new instances: the estimator prices a generic lattice and
   does not model the module structure or the `Z/256` isometry; C-17 found at most 8 bits of reduction on the
   shipped instance, and the same caveat applies here.
5. The project's knowledge-error floor (≈2^-120.6) and the `c*`-unit marginal are not modelled by the
   estimator at all; no run here upgrades any soundness claim (see [`SOUNDNESS-PROOFS.md`](SOUNDNESS-PROOFS.md) §7).

**None of the V2 pricing in this document is measured.** The four V2 instances are unpriced; the F2 ceiling and
the corrected margins are formula/heuristic arithmetic; and no V2 security level exists today. Until the JSON
is committed and the labels above are pinned in the documents that quote them, every number here is a target
to reproduce — not evidence.

## 8. C-35 estimator run is done (2026-12-04)

`docs/vectors/estimator-sis-v2.json` (produced by `experiments/estimate_sis_v2.py` in the WSL `est` environment,
estimator `67e4e7d`) prices `B0-V2-C1` at **2^122.06 classical / 2^149.06 MATZOV** and `B0-V2-1x1` at
2^131.98 / 2^158.54 (generic attacks only, ±15-bit band). `B_c` and `[B_c;b_c]` return no finite Euclidean-SIS
cost against the placeholder `2β′(68)` target and remain unpriced until the A11 norm exists (C-27). The record
with commands and limitations is [`docs/CONFIDENTIAL-V2-ESTIMATOR-RUN.md`](CONFIDENTIAL-V2-ESTIMATOR-RUN.md).
**The C-1 mask estimate is 5.9 bits below 2^128**; that is a claim-level fact, not a break, and no 128-bit claim
is made.