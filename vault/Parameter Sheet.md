---
title: Parameter Sheet
tags: [reference]
---

> [!warning] Geometry updated 2026-12-04.
> This note was written for the pre-P0-1b shape (`k' = 4`, tagged width `W = 33`) and a pre-compression proof
> encoding. The shipped shape is `k' = 1`, class row 1, tagged width `W = 31`, untagged proof **21,760 B**,
> tagged proof **23,296 B** + a 512-byte tag = **23,808 B** total. Old measurements below are labelled where they
> are genuinely measurements of the old shape; the shipped figures are in
> [[The Parameters and Where Every Number Comes From]] and `docs/PROOF-BUDGET.md`.

# Parameter sheet

A one-page reference. Nothing here is derived at runtime; all values are fixed in
`params.py` / `statement.rs`.

## Manifest

```
q               4,294,966,337       prime, q ≡ 1 (mod 64), q ≢ 1 (mod 128)
d               128                 ring degree
l               32                  subring dimension (slots per polynomial)
k               4                   matrix rows
ell             13                  matrix columns
kappa           10                  B_0 rows / commitment head
lambda          10                  extra mask components
mu              5                   secret coefficient bound
k'              1                   tag rows (this project; was 4, C2 priced k'=1)
m               2                   recursion depth, ring = 32^2 = 1024
```

## Derived

```
W (untagged)    29     = kappa + lambda + k   + 2m + 1
W (tagged)      31     = kappa + lambda + (k+k'+class) + 2m + 1
commitments     19     = kappa + k   + 2m + 1        (21 tagged)
proof bytes     21,760 untagged; 23,296 tagged + 512 tag = 23,808 total
```

## Masking (measured, not chosen)

```
coefficient var 627
T_z             1649     99th percentile, W = 31  (the old W=33 figure was 1701)
T_z'            1081     99th percentile, ell = 13
s = 1.567 T     2583 (2^11.3) for z,  1673 (2^10.7) for z'  (2666 was the old W=33 width)
M               1.225    = sqrt(3/2)
attempts        2M^2 ≈ 3 per rejection point; measured 9.75 total
beta            230,144 (2^17.81) = s sqrt(2Wd); the old W=33 figure was 244,992
beta'           2^16.6   = s' sqrt(2 ell d)
```

## Security-relevant

```
challenge-diff   ~2^-123  (field regime; was ~2^-24.4 split)
unit check       ~2^-123
M-SIS target A   2 beta'  = 2^17.6
M-SIS target B0  8 d beta = 2^27.9
reachable (A)    2^21.2   at delta = 1.0042
reachable (B0)   2^31.7
margin           ~3.6 / ~3.8 bits   <- root-Hermite heuristic, NOT a security level
```

## Performance (measured)

```
prove           496 ms     Rust, release, depth 2
verify          110 ms     Rust
python prove    1-2 min
python verify   20-38 s
ring mul        20.1 us
```

## Status flags

```
MODULUS_FROM_PAPER   False      this q is this project's choice
mainnet gate         closed     launch.py requires a signed audit manifest
estimator run        none       no security level may be claimed
```

See [[The Parameters and Where Every Number Comes From]] for provenance and
[[Status and Honest Limitations]] for what the gaps mean.
