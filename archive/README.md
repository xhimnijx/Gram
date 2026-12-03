# Archive

Material from the tracks that are **not** the active design. Nothing here is
deleted, because the measurements it contains are what justified the current
direction, and a project that hides its dead ends cannot be trusted about its live
ones.

> **Naming note.** These are historical records: the project was later renamed from
> **Radix** to **Gram**, and the documents below deliberately keep the old name and
> the old `Radix-…` filenames rather than rewriting history. See
> [`../docs/NAMING.md`](../docs/NAMING.md).

## `candidate-a/`

The original design: a global depth-64 Merkle tree over notes plus a transparent
STARK (Plonky3, BabyBear, FRI) proving a custom transaction relation, with
ML-KEM-768 and AES-256-GCM for the notes.

It was parked after measurement, not after argument. `candidate-a/MEASUREMENTS.md`
and `candidate-a/LEAN-RELATION.md` record the numbers: a path-only proof peaks at
2.49 GiB / 17.9 s at the *test* blowup, and the composed transaction at 8.61 GiB /
60 s; at production blowup the floor is 4.9 GiB and the lean variant 8.5 GiB,
against a 4 GiB desktop budget and a 1 GiB phone budget. The relation is simply too
large to prove on the hardware the project promised.

What still lives in the main tree from that era, because Candidate B needs it:

- the canonical codecs, hashes, providers, wallet keystore and Merkle machinery in
  `radix_core/`;
- the mainnet launch gate in `radix_core/launch.py`, which is closed and stays
  closed;
- the audit and security records at the repository root.

Contents: the Candidate-A specification and review documents, the protocol draft,
the gate records, the measurement logs, the standalone reference scripts, and the
Rust `proof_harness/` that produced the numbers. The harness still builds and its
non-ignored tests still run in CI — archived code that nobody checks is archived
code that lies.

## `candidate-c/`

`AKITA-ASSESSMENT.md`: the 2026 lattice polynomial commitment scheme (Akita),
evaluated as a way to remove the FRI blowup. It cannot be dropped into Candidate A
(a univariate FRI PCS versus a multilinear one), so using it would mean Candidate
C: the Candidate-A relation as a Rust guest under the Jolt zkVM, with Akita as the
PCS.

It was archived as the designated fallback. `ROADMAP.md` states the three
conditions that would re-open it.

## `pruned-storage-model/`

The Candidate-A **planning** model that used to be
`radix_core/pruned_storage_model.py`, with its tests. It computes a conditional
pruned-node storage total over a 15-year horizon from explicit, non-enforced caps:
depth-64 path openings, an RDXL proof/statement envelope, full-horizon nullifier and
commitment uniqueness state, and a 1 TB decimal target. It is not a protocol
guarantee, it was imported by nothing in `radix_core/` or `radix_testnet/`, and its
subject (Candidate A) is archived. Removed from the launch tree under PLAN.md Z-7
and kept as labelled reference material; the live pruning design is
`docs/S-5-PRUNING.md`.

## `classical-lsag/`

The classical (discrete-log) half of Candidate B: an LSAG ring signature over a
256-bit Schnorr group, plus the CryptoNote-era protocol prototype that ran on it
(notes, anchored rings, linkable tags, spends, atomic blocks). **It is not
post-quantum** -- Shor's algorithm breaks the group -- and it was removed from the
launch tree under PLAN.md C-16.

It is archived rather than deleted because it is the reference model the lattice
backend replaced: the same note/ring/tag/spend shapes, the launch gate's
`CANDIDATE_B_PROTOTYPE_SECURITY` refusal, and the only recorded measurements of
the classical prototype. It is not installed, not importable as a `radix_core`
module, and not in the release build; `classical-lsag/README.md` states that, and
`tests/test_classical_track_is_archived.py` proves it. Its own 30 tests still run
in CI, against the archived package.

## Reading order, if you are new

1. `../PLAIN-ENGLISH.md` — what the project actually has.
2. `../ROADMAP.md` — where it is going.
3. `candidate-a/MEASUREMENTS.md` and `candidate-a/LEAN-RELATION.md` — why the first
   design was abandoned.
4. `candidate-c/AKITA-ASSESSMENT.md` — why the fallback exists.
5. `classical-lsag/` — the classical ring-signature prototype the post-quantum
   track replaced. Reference only; it carries no quantum resistance.

## A note on the references inside these documents

They cite each other, and files at the repository root, by bare name - which is
where they lived when they were written. Resolve those names against the
repository root as it was, not against this folder.
