# `classical-lsag/` — archived classical ring-signature track

**Status: ARCHIVED, reference-only. NOT post-quantum. NOT part of the product.**

This directory used to be `radix_core/candidate_b/{group,lsag,protocol}.py`, the
classical half of Candidate B. It is a real, working linkable ring signature
(LSAG) over a 256-bit safe-prime Schnorr group, with a CryptoNote-era protocol
prototype on top: notes, anchored rings, linkable tags, spends, and atomic block
application.

It was removed from the launch tree by **PLAN.md C-16** and archived rather than
deleted because it is the reference model the project measured itself against
before the lattice backend landed. Keeping it visible is the point: a project
that hides its dead ends cannot be trusted about its live ones.

## Read this before reading the code

- **It is not post-quantum.** The group is discrete-log based; a Shor-capable
  adversary breaks the signature. The post-quantum track is
  `radix_core/candidate_b/lattice/` (SMILE-class one-out-of-many proof) and is
  what `radix_testnet` runs.
- **It is not covered by the audit.** `AUDIT-PACKET-LATTICE.md` scopes only
  `radix_core/candidate_b/lattice/` and says so explicitly.
- **It is not installed, not importable as a release module, and not built into
  the release binary.** It lives outside `radix_core/`, so
  `[tool.setuptools.packages.find]` (`include = ["radix_core*"]`, plus an explicit
  `exclude` of `archive*`) cannot package it, and the PyInstaller release build
  starts at `packaging/launcher.py` → `radix_testnet.app`, which imports none of
  it. `tests/test_classical_track_is_archived.py` asserts all of this.
- **It is not code the product used.** Nothing in `radix_core/candidate_b/lattice/`
  or `radix_testnet/` imported it; only its own tests and one example did. That is
  why moving it changes no product behaviour.

## What was kept, and from where

| Archived path | Original path |
|---|---|
| `classical_lsag/group.py` | `radix_core/candidate_b/group.py` |
| `classical_lsag/lsag.py` | `radix_core/candidate_b/lsag.py` |
| `classical_lsag/protocol.py` | `radix_core/candidate_b/protocol.py` |
| `tests/test_lsag.py` | `tests/test_candidate_b_lsag.py` |
| `tests/test_protocol.py` | `tests/test_candidate_b_protocol.py` |
| `demo.py` | `examples/candidate_b_demo.py` |

The three modules are byte-for-byte the archived originals except for being a
package (`classical_lsag/`) so their existing relative imports still work; the
tests and the demo differ only in their import paths and header comments. Their
historic module names, test names and measured output are unchanged.

## Running the archived code

The archive is not on any import path; the `conftest.py` here adds its own
directory for pytest, and `demo.py` can be run directly because Python puts the
script's directory on `sys.path`.

```powershell
# from the repository root, with the project installed (`python -m pip install -e .`)
python -m pytest -q -o addopts="" archive/classical-lsag/tests
python archive/classical-lsag/demo.py
```

CI runs the archived tests in `.github/workflows/ci.yml` (the `python` job) so
the archive cannot silently rot. They are **not** part of `testpaths`, the fast
suite, or any release artefact.

## What this track measured, for the record

On the 2026-11-08 prototype: a 5-member ring signature was 224 bytes, signing
took ~3 ms, validation ~5 ms over 64 level membership paths, and the launch gate
refused the backend for mainnet (`radix_core/launch.py`,
`CANDIDATE_B_PROTOTYPE_SECURITY`, `post_quantum_assumptions=()`). Those numbers
are from a *classical* signature and say nothing about the lattice track's cost.

Historical prose describing this prototype — `CANDIDATE-B.md`,
`ARCHITECTURE-DECISION.md` — predates this move and refers to the original
`radix_core/candidate_b/` paths. It was left untouched deliberately: it is a
dated status record, and rewriting it would blur what was true when.
