---
title: Reproducing Everything
tags: [lesson, module-6]
---

# 35 - Reproducing Everything

## What you will be able to do

- Reproduce every headline figure in this course with an exact command and know what output to expect.
- Run the fast test gate, the vector checkers, the genesis checks and the docs gate; explain when the
  slow and Rust-dependent layers skip rather than pass.
- Recompute the estimator on a machine with WSL and Sage, and say why its two figures are a band and
  a generic-attack estimate.
- Distinguish "I ran it", "I read how to run it", and "I cannot run it here" — in writing.

## Before you start

Read [[34 - The Testing Pyramid]] first; this lesson assumes you know what each layer is for and only
adds the commands. [[Reproducing Everything]] is the older operational reference; where the two
disagree on a number, this lesson and the code win. You need Python 3.12 (3.11 also works for the
package), Node for the vector scripts, and optionally Rust. For the estimator you need WSL with a
micromamba/Sage environment; there is no native-Windows route.

## Why this matters

"Trust me, it reproduces" is a claim, not evidence. Cryptography rewards the person who runs the
command: every number in this course names the file or command behind it, and the project's own rule
is that a figure you cannot reproduce is a bug in the lesson. This is also the module where you learn
to report honestly what you did **not** run — the difference between a reproducible project and a
reproduced one is another person, on another machine, saying what they saw.

## The idea in one paragraph

Start small and cheap: one module, one script, one hash. Then widen: the fast gate, the three vector
checkers, the genesis tools, the docs gate. Only then pay for the slow layers — real proofs, the Rust
differential, the estimator. At every step record four things: the command, the exact output, the
time, and whether you ran it or only read it. A reproduction log with one honest "not run" is worth
more than a page of copied numbers.

## Environment and caveats before the first command

- **Windows PowerShell.** Commands below are PowerShell. Paths use `.\` for local executables; the
  repository root is `C:\Radix`. Backslashes in `pwsh` need care inside quoted strings; prefer one
  command per line.
- **Python** is 3.12.10 on the machine these commands were checked on; `pyproject.toml` allows 3.11
  and newer. `pytest` is a declared test dependency; `pyproject.toml` sets
  `addopts = "-ra -n auto"`, so a bare `pytest` uses xdist. For slow modules that spawn subprocesses,
  add `-n 0`; for the end-to-end modules the default is fine.
- **Node** is v24.21.0 here. The vector scripts need only Node's standard library.
- **Rust** is optional: the slow proof tests skip, visibly, when the prover/verifier binaries are
  absent or older than their sources (`rust_backend.available()` / `stale()`).
- **WSL** is required for the estimator; SageMath does not run natively on Windows. The recorded
  environment is WSL Ubuntu with micromamba at `/opt/mamba`, env `est`, estimator checkout at
  `/opt/lattice-estimator` (commit `67e4e7d`).
- **What will not reproduce identically:** proof bytes (the Python and Rust provers use different
  random streams), timings (machine-specific), and chain state (persisted in the app data directory).
  Proofs are checked mathematically, not compared byte for byte; encodings and transcripts *are*
  compared byte for byte.

## 1. The test suite

```powershell
python -m pytest -q                       # everything, 2,622 collected
python -m pytest -q -m "not slow"         # the fast gate, 2,477 selected
python -m pytest -q -m "slow"             # the real-proof suite, 145 selected
```

Collection is exactly **2,622**; the split is **2,477 fast / 145 slow** (verified with
`--collect-only`). The fast gate is the one that should be run before believing anything else. On the
teaching machine it took **675.6 s (11 min 15 s)** and reported
`1 failed, 2451 passed, 25 skipped`. The single failure is
`tests/test_packaging.py::test_unit_file_is_lf_and_has_no_bom`: this clone has
`core.autocrlf = true`, so `deploy/radix-node.sysusers` is checked out with CRLF while the test
requires LF. The file is clean in git and the test passes on the Ubuntu CI job; it is a Windows
checkout artifact, not a code regression, and diagnosing it is part of the exercise. The 25 skips are
named platform and coverage skips — read them with `-ra`; the fast gate is not proof-path green on
its own. The slow suite is the scheduled CI job: the workflow's own comment says "about ninety
minutes", with a 150-minute timeout. If you can only run one thing, run the fast gate; if you are
checking the money story, add the targeted modules below.

On a Windows checkout, prefer `git config core.autocrlf input` (or run the suite in WSL) if you want
the line-ending test to reflect the repository rather than the checkout.

Targeted modules, with what each establishes and what it costs:

```powershell
python -m pytest -q tests/test_value_binding_is_fixed.py            # 3 passed, seconds, no proof
python -m pytest -q tests/test_soundness_class_component_boundary.py # 7 passed, seconds
python -m pytest -q tests/test_testnet_inflation_regression.py      # 8 passed, real proofs, 72.6 s here
python -m pytest -q tests/test_tag_is_withdrawn.py                  # 10 passed, 16.9 s (runs archived forgery)
python -m pytest -q -o addopts="" tests/test_c15_mechanised_spec.py tests/test_c15_wire_vectors.py tests/test_c15_consensus_math.py  # 20 passed, 3.9 s
```

The 8 passes in the inflation module are **both backends**: `[python]` and `[rust]` parametrisations,
on a machine where the Rust binaries were built and current. If Rust were absent you would see skips,
not passes — always read `-ra` output.

## 2. The three vector scripts

```powershell
node tools/spec/hash_vectors.mjs
node tools/spec/wire_vectors.mjs
node tools/spec/consensus_math.mjs
```

Expected output (observed):

```
hash vectors agree: 38/38 checks across block_hash, canonical, genesis, merkle, note, txid
wire vectors agree: 48/48 checks across aead, aead_frame, aead_rejection, ed25519, handshake_frame, header, header_rejection, hkdf, inventory, inventory_rejection, transcript, x25519
  skipped: ML-KEM-768 decapsulation: Node has no ML-KEM API; the hybrid secret is taken from the vector and only the HKDF step that consumes it is re-derived.
consensus arithmetic agrees: 46/46 checks across difficulty, emission, guard, median, reward, rounding, work
```

Exit codes matter: 0 means every vector agreed, 1 means a disagreement, 2 means the checker could not
run meaningfully. That third code exists because the first version reported "0/0 checks" on an empty
file and passed. Each script has a negative regression test: tamper one expected hash (or zero the
genesis hash, or put an integer above 2^53 in a header field) and the script must fail or refuse —
`tests/test_c15_mechanised_spec.py` covers this, and its 8 tests are included in the 20 above.

## 3. The genesis hash

```powershell
python scripts/genesis.py check
python scripts/verify_genesis.py
python scripts/genesis.py history
```

Observed: `genesis check: PASS`, then the hash
`1101e0d5fe6b6e825d1b0982a049bbfec94acbd6ebedaaffb49d5771fbaefa98`, network testnet, protocol
version 3, genesis version v1, 130-byte header, 5 superseded hashes re-derived, and
`third-party status not-performed`. `verify_genesis.py` exits 0 with `verify_genesis: PASS` after a
run of `[PASS]` lines, written with the standard library only. `history` prints the five superseded
hashes and `history check: PASS`.

What the three prove: `check` — the node code and the published record agree; `verify_genesis.py` —
the record is reproducible from the specification without importing the chain code; `history` — the
superseded hashes are real derivations, not placeholders. None proves a third party has reproduced it.

## 4. The estimator (WSL, slow)

The recorded command, from `docs/ESTIMATOR.md`:

```bash
wsl -d Ubuntu -e bash -c "cd /mnt/c/Radix && MAMBA_ROOT_PREFIX=/opt/mamba \
  PYTHONPATH=/mnt/c/Radix:/opt/lattice-estimator \
  /opt/bin/micromamba run -n est python experiments/estimate_sis_real.py"
```

**Caveat before you run it:** `main()` rewrites `docs/vectors/estimator-sis.json`. Run it on a clean
tree and confirm the diff is empty (that byte-identity is itself the evidence: the 2026-12-03 review
reproduced the artifact to the bit). On the teaching machine I ran a read-only variant instead —
importing `experiments.estimate_sis_real` and calling its `run(instance)` for both instances without
calling `main()` — so nothing was written. It took a few minutes. Expected and observed:

| relation | n | m | log2(bound) | ADPS16 classical | MATZOV quantum |
|---|---|---|---|---|---|
| A (extraction) | 512 | 1664 | 17.56 | **2^158.0** (157.97) | **2^182.2** (182.25) |
| B0 (commitment binding) | 1280 | 3968 | 27.81 | **2^153.9** (153.88) | **2^179.5** (179.46) |

Estimator commit `67e4e7d`; raw output committed at `docs/vectors/estimator-sis.json`. Two things to
say every time you quote these: they price **generic attacks only**, and each has a **±15-bit band**
(A: 2^143–2^173; B0: 2^139–2^169). The estimator does not model the module rotation group (C-17), so
the headline 2^153.9 is not a security level.

## 5. Rust and the real-proof differential

Build (this is what CI does; both binaries are needed, because building only one let the prover and
verifier drift apart):

```powershell
cd proof_rust
cargo build --release --bin prove_request --bin verify_request
cd ..
python -m pytest -q tests/test_differential_rust.py -n 0
```

The module has **10 tests**, is marked `slow`, and skips visibly if the binaries are missing or older
than their sources. Expect several minutes if you rebuild first: it builds one real tagged proof
through the Rust seam, then drives the *same* statement and message through both verifiers and
requires identical verdicts on honest and tampered inputs, in both proof directions. On the teaching
machine `cargo` was not on `PATH`, so the build could not be run here; the prebuilt binaries from
2026-12-03 were present and current (`rust_backend.available()` was `True`, `stale()` was `None`), and
the module ran against them: **10 passed in 99.5 s**. The Rust unit suite is labelled **69 tests** in
CI.

If you have no Rust: the inflation module shows `s`/`[rust]` skips, the differential module skips, and
that is the designed behaviour — a skip is not a pass.

## 6. The docs gate

```powershell
python scripts/check_docs_truth.py
```

Expected success line (observed after the 2026-12-04 audit record was brought into line):

```
docs are consistent with the code: proof 23296, tagged 23808, protocol 3, envelope 6, B0 2^153.9
```

Exit code 0. It is fast (about a second, plus the import). When it fails it names the file, line, stale
token and replacement. A useful exercise: make a copy of a document, write `2^154.8` into it, and watch
the gate refuse it.

## Worked example: where 23,296 comes from

The gate does not remember the proof size; it derives it. Follow one number end to end:

1. `python scripts/check_docs_truth.py` prints `proof 23296`. The script calls
   `spend.encoded_proof_bytes(parameters)`.
2. The proof's committed messages are sized by $\kappa+\lambda+(k+k'+1)+2m+1$ and the response by
   $z'$ over 13 columns and $z$ over the width. At the shipped tagged configuration (depth 2,
   $k=4$, $k'=1$, one class row) the masking width is `W = 31`.
3. The tagged proof is **23,808 bytes**: 23,296 + a 512-byte published tag, one $A'\cdot s$ value of
   $128$ coefficients at 4 bytes each. `RS.tagged_size_bytes(DEPTH, tag_rows=1, class_rows=1)`
   returns 23,808.
4. The estimator gate separately derives B0's dimension: $m=3968$ and $W=31$, which is why
   `check_docs_truth.py` prints `B0 2^153.9`, not a remembered figure.
5. The 2-in/2-out wire size is the measured **111,070 bytes**; it is asserted as a constant in the
   gate and re-measured by the site/encoder tests, because it is an end-to-end measurement rather than
   a pure function of the proof size.

The habit: every number in a lesson should trace to a function or a committed artifact. If it does not,
mark it as measured/recorded rather than derived.

## Exercises

1. Run `python -m pytest --collect-only -q`, then with `-m "not slow"` and `-m "slow"`. Report
   2,622 / 2,477 / 145 and the commands' exit codes. What does collection prove that a run does not?
2. Run the three Node scripts. Copy the exact first line of each output and its exit code. Why does the
   wire script print a "skipped" line, and is that a failure?
3. Run the three genesis commands. Which one would catch a node that derived a different genesis from
   a wrong seed, and which one would catch a README that quoted an old hash?
4. Recompute the estimator table with the read-only method (or the documented command on a clean
   tree). Record the four ADPS16/MATZOV values and the estimator commit. Why is the artifact's
   estimator commit part of the evidence?
5. Check `python -c "from radix_testnet import rust_backend; print(rust_backend.available(), rust_backend.stale())"`.
   If it prints `False`, run the inflation module and report the skip reason. If `True`, run it and
   report the pass count and time.
6. Compute the tag size from the proof sizes: 23,808 − 23,296. Then verify it from the code with
   `ring_signature.tagged_size_bytes`. What does the 512 bytes consist of?
7. A claim in the course says Rust proves in ~227.8 ms and verifies in ~60.4 ms. Which commands would
   reproduce it (`proof_rust/src/bin/bench_proof.rs`), and what would you have to record to make the
   number useful to someone else?

## Answers

1. Collection imports every test module, applies marker selection and reports 2,622 total (2,477 fast,
   145 slow). It proves the suite is collectable and the marker split is what you think; it does not
   prove any test passes. Exit code 0 means collection succeeded.
2. `hash vectors agree: 38/38 ...`; `wire vectors agree: 48/48 ...` plus the ML-KEM-768 skip line;
   `consensus arithmetic agrees: 46/46 ...`. Exit code 0 for all three. The skip is not a failure: Node
   provides no ML-KEM decapsulation API, so the vector's hybrid secret is taken as given and only the
   HKDF that consumes it is re-derived. It is stated so the coverage claim is exact.
3. `scripts/genesis.py preflight` / the node's `RADIX_EXPECTED_GENESIS_HASH` guard catch a node with a
   wrong seed at startup; `scripts/genesis.py check` catches a document or record that disagrees with
   the checkout; `verify_genesis.py` catches a record that does not follow from its own published
   inputs. A README quoting an old hash is caught by `check` (it names the published hash
   SUPERSEDED) and by the docs gate's superseded-genesis rule.
4. A: 157.97 classical / 182.25 MATZOV; B0: 153.88 / 179.46; estimator commit `67e4e7d`. The commit
   matters because the estimator's cost models change between releases: a number without the tool
   version is a rumour about a computation.
5. `available()` is `True` and `stale()` is `None` when the binaries are current; a `stale` reason means
   the sources are newer, and `False` means no binary. With no Rust you should see a named skip such
   as "the Rust backend is not built"; record it as a skip, never as a pass.
6. 512 bytes: one module element of $A'\cdot s$ is a polynomial of 128 coefficients; the proof stores
   each coefficient as 4 bytes, so $128\cdot4 = 512$. The tagged proof is the untagged proof plus that
   one published value.
7. `cd proof_rust; cargo run --release --bin bench_proof` (or `cargo test` for the cross-language
   checks). To make the number useful, record machine/CPU, Rust and commit versions, whether release
   mode was used, the number of attempts included or excluded, and the spread over repeats — a single
   timing is not a measurement.

## Where this lives in the code

- `pyproject.toml` — the `slow` marker and `addopts`.
- `.github/workflows/ci.yml`, `.github/workflows/docs.yml` — what runs where, and the slow schedule.
- `tools/spec/hash_vectors.mjs`, `tools/spec/wire_vectors.mjs`, `tools/spec/consensus_math.mjs`.
- `scripts/check_docs_truth.py`, `scripts/genesis.py`, `scripts/verify_genesis.py`.
- `experiments/estimate_sis_real.py`, `docs/ESTIMATOR.md`, `docs/vectors/estimator-sis.json`.
- `experiments/formal_arith/verify_arithmetic.py` — 25 arithmetic checks in about 6 s (a cheap extra
  layer: `formal_seconds` and `VERDICT: all 25 selected checks passed` observed here).
- `proof_rust/src/bin/bench_proof.rs`, `proof_rust/src/bin/prove_request.rs`,
  `proof_rust/src/bin/verify_request.rs`, `radix_testnet/rust_backend.py`.
- `tests/test_differential_rust.py`, `tests/test_testnet_inflation_regression.py`,
  `tests/test_tag_is_withdrawn.py`, `tests/test_c15_mechanised_spec.py`.

## Checkpoint

1. What are the three collection counts, and which one belongs in a push gate?
2. What do the three vector scripts prove, and what does the wire script explicitly not prove?
3. Which genesis command is independent of the node code, and what does that independence buy?
4. Why is the estimator's commit part of its evidence, and why is 2^153.9 a band not a level?
5. What is the honest sentence to write when a slow or Rust-dependent layer skips?
