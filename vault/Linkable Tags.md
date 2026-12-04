---
title: Linkable Tags
tags: [protocol, double-spend, reviews]
---

> [!warning] Geometry updated 2026-12-04.
> This note was written for the pre-P0-1b shape (`k' = 4`, tagged width `W = 33`) and a pre-compression proof
> encoding. The shipped shape is `k' = 1`, class row 1, tagged width `W = 31`, untagged proof **21,760 B**,
> tagged proof **23,296 B** + a 512-byte tag = **23,808 B** total. Old measurements below are labelled where they
> are genuinely measurements of the old shape; the shipped figures are in
> [[The Parameters and Where Every Number Comes From]] and `docs/PROOF-BUDGET.md`.

# Linkable tags

A ring signature hides *which* key it opens. That creates a problem: a node cannot
tell a second spend of the same coin from a spend of a different coin. The **tag** is
the fix.

## The idea

The tag is a deterministic function of the **secret**:

$$T = A' \cdot s$$

- The same coin always produces the same `T`, so a second spend is detectable.
- `T` is a lattice point, so it looks random and reveals nothing about which key it
  came from (it is not linked to the public key without `s`).
- The node stores spent tags and refuses a repeat.

## The first attempt was broken, and that matters

The first implementation proved the tag with a **separate** sigma protocol. An
independent reviewer showed it could be forged: the tag proof bound only a *derived*
row `u_der`, not the individual components, so a cheater could supply an unrelated
witness. `experiments/tag_forgery_repro.py` reproduces the forgery, and
`tag.py` carries a `KNOWN BROKEN` banner with a strict `xfail` test guarding it.

> [!danger] Do not use `tag.py`
> It is kept only as a record. The sound construction replaced it.

## The sound construction: a same-witness extension

Instead of a second proof, extend the proved matrix:

$$A_{\text{ext}} = \begin{bmatrix} A \\ A' \end{bmatrix}, \qquad T = A' s$$

and extend every ring member with the **same** `T`:

$$\text{ring} = \{(pk_1, T), (pk_2, T), \ldots, (pk_{1024}, T)\}$$

Now the *existing* proof over `A_ext` forces `A_ext·s* = c*·(pk_ι, T)`, so the same
witness produces both the public key and the tag. There is no second proof to forge
and no free response.

This is implemented as `ring_signature.sign_tagged` / `verify_tagged`, and it is what
the testnet uses.

## Why `k′ = 4` rows

The tag matrix `A'` has `k′` rows. Two things depend on `k′`:

- **collision resistance between distinct notes.** `k′` is the number of tag rows. The shipped scheme uses
  **`k′ = 1`** (C2 priced it) and gains tag collision resistance from the **same-witness** reduction and the
  field/unit structure, not from a large tag-width kernel; the earlier `k′ = 4` design added rows for a
  different reason and cost 4 extra polynomials. The security argument for the shipped shape is §5/§7 of
  `docs/SOUNDNESS-PROOFS.md`, including the corrected both-forged case.
- **cost**: one tag row plus one class row; the tagged proof is 23,296 B + a 512-byte tag (**23,808 B** total),
  against 21,760 B untagged.

Measured (shipped): untagged 21,760 B; tagged **23,296 B** proof + 512 B tag = **23,808 B** total. The old
`k′ = 4` shape measured 36,608 B + 2,048 B tag and is kept in git history, not as a current figure.

## What the tag does *not* do

It links **one key**. The shipped wallet has four **accounts**, each a separate keypair, and one-time
addressing gives each payment its own key (receive, scan, claim, spend all work end to end; see
[[One-Time Addressing]] and [[The Wallet and Its Accounts]]). The linkable tag remains what makes the
one-spend-per-key rule enforceable.

## Verification

- `test_candidate_b_tagged_ring.py`: 6 tests — verifies, tag equals `A's`, two spends
  of one note carry the same tag while proofs differ, tampered tag rejected, untagged
  API refuses tagged parameters, size matches.
- `test_testnet_rust_backend.py`: the Rust prover produces a tagged proof the **Python**
  `verify_tagged` accepts.

## Next

[[The Wire Format]] — how a proof becomes bytes on the wire.
