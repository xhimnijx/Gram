# `pruned-storage-model/` — archived Candidate-A planning model (not wired, not shipped)

**Status: ARCHIVED, planning-only, NOT part of the launch tree or the release build.**

This directory holds `radix_core/pruned_storage_model.py` and its tests, removed from
the launch tree under **PLAN.md Z-7** ("`pruned_storage_model.py` — not wired to
anything"). The module is a conditional arithmetic model of what a **Candidate-A**
pruned node would have stored over a 15-year horizon: depth-64 Merkle path openings,
an RDXL proof/statement envelope, nullifier and commitment uniqueness state, and a
1 TB decimal pruned-node target.

## Why it is archived

- **Its subject is archived.** Candidate A (the global depth-64 Merkle tree plus a
  Plonky3/STARK transaction relation) was parked under PLAN.md Z-1 and lives at
  `archive/candidate-a/`. The model's caps are derived from Candidate-A artefacts: the
  test that pins the RDXL envelope constants reads
  `archive/candidate-a/proof_harness/src/depth64_path_opening.rs`.
- **Nothing imported it.** `radix_core.pruned_storage_model` had no importer anywhere in
  `radix_core/` or `radix_testnet/`; only its own test imported it. Candidate B's actual
  pruning policy is a consensus-backed storage-mode design documented in
  `docs/S-5-PRUNING.md` and implemented in `radix_testnet/chain.py` and
  `radix_testnet/store.py` — it does not use this model.
- **It looked like a bound and was not one.** The module itself says it is a planning
  model, not a protocol guarantee, and that every cap it uses is an explicit assumption
  the protocol does not enforce. A file in `radix_core/` that nothing calls is exactly
  the kind of artefact a reader mistakes for a live storage bound. It is kept rather
  than deleted because the arithmetic and its caveats are a useful record; it is kept
  outside the package so it cannot be imported or shipped by accident.

## What was kept, and from where

| Archived path | Original path |
|---|---|
| `pruned_storage_model.py` | `radix_core/pruned_storage_model.py` (deleted from the launch tree) |
| `tests/test_pruned_storage_model.py` | `tests/test_pruned_storage_model.py` |
| `conftest.py` | new; makes the archive importable for its own tests, as in `archive/tag-withdrawn/` |

`pruned_storage_model.py` is the original module **byte-for-byte**. The archived test
differs from the original in its import path (`pruned_storage_model` instead of
`radix_core.pruned_storage_model`), in the repo-root calculation, which gained one level
because the file moved from `tests/` to `archive/pruned-storage-model/tests/`, and in a
header docstring recording the move. No assertion was changed or removed.

## Why it is unreachable now

- `radix_core/pruned_storage_model.py` **does not exist**, so
  `import radix_core.pruned_storage_model` raises `ModuleNotFoundError`.
- No module in `radix_core/` or `radix_testnet/` imports it. `tests/test_pruned_storage_model_is_archived.py`
  asserts it, checks the import scan against synthetic violations, and probes a fresh interpreter.
- It sits outside `radix_core/`, the only included package tree, and packaging excludes
  `archive*`, so no wheel, sdist or release binary can contain it. The guard test checks
  the package-discovery settings and the release entry graph.
- It is not in `testpaths`, so the normal suite does not collect it.

## Running the archived evidence

From the repository root, with the project installed (`python -m pip install -e .`):

```powershell
python -m pytest -q -o addopts="" archive/pruned-storage-model/tests
```

Expected: 25 passed. `tests/test_pruned_storage_model_is_archived.py` runs the same
command in CI so the archived tests cannot silently rot.

## Historical references left in place

`archive/candidate-a/Radix-Protocol-Draft.md` still describes the model as living at
`radix_core/pruned_storage_model.py`. That is a dated record of the Candidate-A design
and was left untouched, as the archive convention says; the path it names is now this
directory.

## What the model says, in one paragraph

The model priced a Candidate-A pruned node under explicit, non-enforced assumptions and
returned two independent totals: a pruned total (recent payload window, all headers,
indexes, full-horizon nullifier and commitment state, a fixed tree frontier, anchor
history, checkpoint records) and an informational full-archive total. With the default
assumptions the pruned total is strictly below 10^12 decimal bytes; the archive total
has no cap. The module's own report text disclaims every input as illustrative, and
that caveat is preserved verbatim.
