# `tag-withdrawn/` — archived, withdrawn tag construction. KNOWN UNSOUND.

**Status: ARCHIVED, evidence-only, NOT to be used, NOT part of the product.**

This directory holds the separate tag proof that used to be
`radix_core/candidate_b/lattice/tag.py`. It was removed from the launch tree under
**PLAN.md C-12** and archived rather than deleted because it is a *demonstrated*
soundness break, and the demonstration is the most valuable thing in the file.

> [!DANGER]
> Do not use this code. `verify_tag` accepts a tag that no secret produced: the
> construction binds one derived row, not the individual committed values, so a
> forger needs no witness at all. It is not merely labelled broken; it is broken.

The withdrawn construction was replaced by the same-witness tag in
`radix_core/candidate_b/lattice/ring_signature.py` (`sign_tagged` /
`verify_tagged`), which proves `T = A' s` *inside* the set-membership relation.
That is the only tag construction in the live tree, and it is what
`radix_testnet.tagged.TaggedSpend` uses.

## Why it fails, exactly

The construction (its own docstring is below in `tag_withdrawn.py`) commits to the
mask and derives one row:

    commitment   t_m = B_0^m r_m,          u_j = <b_j, r_m> + y'_j   (j = 1..ell)
    tag          T   = <A', s>
    response     z'  = y' + c' s
    message      m   = <A', z'> - c' T
    derived row  u_der = <A', u> - m = <b', r_m> + c' (T - <A', s>)

Honest soundness argument: the prover opens `(t_m; u_der)` to zero under the
derived key `(B_0^m; b')`. That forces `c' (T - <A', s>) = 0`; `c'` is a unit, so
`T = <A', s>`.

**The break: the proof binds only the derived row `u_der`, never the individual
`u_j`.** The verifier takes `u` as a free vector and forms `u_der =
<A', u> - message` itself. It never checks that `u_j` is the committed masking of
`y'_j`, and it never checks `<b_j, r_m>` against anything. So a forger:

1. picks **any tag `T*` it likes** and any short `r_m`;
2. sets `t = B_0^m r_m` (the commitment it will open);
3. forms `message = <A', z'> - c' T*` from the honest transcript's *public* `c'`
   and `z'` (the forger is the spender, so it has these);
4. chooses `u` so that `<A', u> = <b', r_m> + message` -- e.g.
   `u = (target / A'_0, 0, ..., 0)`; the verifier bounds `u` not at all;
5. proves the BDLOP opening of `(t; <b', r_m>)` to zero, which it can, because it
   chose `r_m`.

The forged tag differs from the honest one and **no secret enters step 1-5 at
all**. Two spends of one note can therefore carry two unrelated tags, and the
spent-tag double-spend check never fires. This is the same free-response failure
as the crude construction it replaced, one level down: it binds one derived row
instead of the `ell` committed values, and a sound tag needs a linear-consistency
argument over the committed values, not a single derived row.

The defect was found by review on 2026-11-08 and recorded in `REVIEW-FINDINGS.md`
and `ARCHITECTURE-DECISION.md` §8.2. It is reproduced by a runnable test in this
archive:

**`tests/test_tag_withdrawn.py::test_the_withdrawn_tag_is_forgeable`**

which asserts that the archived verifier **accepts** the forged tag, after
asserting that the forged tag differs from the honest one and that no secret was
used to build it. That is the evidence. It is an assertion of the defect, not a
regression test: it passes exactly while the archived construction is unsound.

## The important lesson: the strict `xfail` was failing for the wrong reason

The directory this replaced, `tests/test_candidate_b_tag.py`, ended with:

```python
@pytest.mark.xfail(
    strict=True,
    reason="known unsound: tag.py binds only the derived row u_der, not the individual u_j",
)
def test_a_forged_tag_does_not_verify():
    ...
```

The intent was right: when the tag is redesigned the test starts passing, the
strict xfail fails, and the marker cannot be forgotten. What actually happened is
the failure mode worth remembering.

The prototype modulus was later changed to `4_294_966_337`, which is `1 mod 64`
but not `1 mod 128`: there is **no 256th root of unity**, so `ntt.forward` raises
`TransformError` and ring multiplication goes through the 32-way quartic CRT
instead. The xfail test's `_inverse` helper still called `ntt.forward`. It
therefore raised `TransformError` **before the forgery was ever attempted**, and a
strict `xfail` records any failure as the expected failure. For as long as that
test was in the suite, it "proved" a known-unsound construction while testing
nothing but a stale API call.

This was verified, not inferred, with `python -m pytest
tests/test_candidate_b_tag.py --runxfail -k forged`, which produced:

```
radix_core.candidate_b.lattice.ntt.TransformError: q-1 is not divisible by 2d: no transform exists
```

A test that fails for the wrong reason is **worse than no test**, because it
produces a green suite that asserts something nobody checked. It is the same
failure mode as a tick that never applied -- the artefact changed and the
verification did not look at it. The project record said "we have a demonstrated
forgery" and for a period the demonstration was vacuous.

The fix is in this archive: the test was not deleted, it was rebuilt with the CRT
inverse that the current ring actually uses, and inverted from "the forgery must
fail" into "the forgery succeeds". Either way the arithmetic is now exercised.
The honest-validation tests from the original file are kept unchanged, so the
archived construction is also known to still run.

(The same file also contained `assert T.invertible(...) or True`, an assertion
that can never fail. It is preserved verbatim as part of the record, and it is a
reminder of the same class of problem.)

## What was kept, and from where

| Archived path | Original path |
|---|---|
| `tag_withdrawn.py` | `radix_core/candidate_b/lattice/tag.py` (deleted from the launch tree) |
| `tests/test_tag_withdrawn.py` | `tests/test_candidate_b_tag.py` |
| `conftest.py` | new; makes the archive importable for its own tests, as in `archive/classical-lsag/` |

`tag_withdrawn.py` is the original module byte-for-byte **except** for its four
import statements, rewritten to import `bdlop`, `ntt`, `ring`, `sigma`, `SMILE`,
`Poly` and `subring` absolutely from the still-shipped
`radix_core.candidate_b.lattice`, because the archive is not a package and the
original used relative imports. The proof logic, constants and docstrings are
unchanged. The archived test file differs from the original in its import path
(and the evidence test is rebuilt as described above); the historical test names
are retained.

## Why it is unreachable now

- `radix_core/candidate_b/lattice/tag.py` **does not exist**. `import
  radix_core.candidate_b.lattice.tag` raises `ModuleNotFoundError`.
- The one runtime import of it, in
  `radix_core/candidate_b/lattice/setmembership.py`, was removed with the dead
  `tagmod.prove_tag` block that followed the "WITHDRAWN" refusal. No shipped
  module imports it (a guard test parses `radix_core/` and `radix_testnet/` and
  checks; it also self-tests that the scan catches synthetic violations).
- It sits outside `radix_core/`, the only included package tree, and packaging
  excludes `archive*`, so no wheel, sdist or release binary can contain it.
- `tests/test_tag_is_withdrawn.py` asserts all of the above, including in a fresh
  interpreter, and runs the archived forgery test so the evidence cannot silently
  rot. The archive is not part of `testpaths`, so it is never collected by the
  normal suite.

## Running the archived evidence

From the repository root, with the project installed (`python -m pip install -e .`):

```powershell
python -m pytest -q -o addopts="" archive/tag-withdrawn/tests
```

Expected: 8 passed. The last test is the forgery demonstration; the first seven
are the archived intended-behaviour tests.

## Historical references left in place

Dated documents that describe this construction were not rewritten:
`REVIEW-FINDINGS.md`, `ARCHITECTURE-DECISION.md` §8.2, `AUDIT-PACKET-LATTICE.md`,
`PLAN.md` C-12 / Z-4, and the notes in `vault/`. They are records of what was true
when they were written, and rewriting them would blur that. `PLAN.md` is updated
by the plan owner, not by this archive.

`experiments/tag_forgery_repro.py` is the original reproduction attempt. It was
**already stale** before this move (it calls `ntt.forward` on the current
modulus, which raises) and now also imports the deleted module, so it no longer
runs. The working, maintained reproduction is this archive's test; the stale
experiment was left untouched rather than silently half-fixed.
