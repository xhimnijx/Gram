# Contributing

Thanks for looking. This project has an unusual shape: **the code is further along than the review is.** That changes
what is most useful for you to do.

## If you have one hour and know cryptography

**Look at [`docs/SOUNDNESS-PROOFS.md`](docs/SOUNDNESS-PROOFS.md).** The shipped construction is a zero row
with a constant class component per ring member; `docs/VALUE-BINDING.md` is the superseded record of the
retired public shift. If you are scoping a formal audit, start from [`AUDIT-BRIEF.md`](AUDIT-BRIEF.md).

Everything in this project is a transcription of a published scheme (SMILE, ePrint 2021/564) except one thing: the
value binding. It stops a spend from claiming more value than the note it spends actually holds, and it does it with
a construction invented here. The whole anti-inflation property rests on it, and **nobody has reviewed it.**

If it is wrong, the privacy still works and the money can be forged. That is the risk, stated plainly.

Other things a reviewer could do, in order of value:

1. **Price the parameters.** Run a lattice estimator against `q = 4,294,966,337`, `d = 128`, `ℓ = 13`, `k = 4`,
   `κ = 10`, `λ = 10`, `μ = 5`, `β = 2^17.9`, `β' = 2^16.6`. No security level can be claimed until somebody does.
   Details in [`docs/ESTIMATOR.md`](docs/ESTIMATOR.md).
2. **Find a fifth defect.** Two previous reviewers found four real ones; the list is in
   [`REVIEW-FINDINGS.md`](REVIEW-FINDINGS.md), retractions included.
3. **Read the answer to the brief** in [`REVIEW-REQUEST.md`](REVIEW-REQUEST.md).

You do not need to be a maintainer, and you do not need to write code. An issue that says "this argument in section 4
does not hold, here is why" is the most valuable contribution this repository can receive.

## If you are writing code

```powershell
python -m pip install -e ".[test]"
python -m pytest -q -m "not slow"     # ~2,300 tests, about 8 minutes
```

For the Rust side:

```powershell
cd proof_rust
cargo test                            # ~90 tests, including the cross-language identity checks
```

What must stay green before a change is accepted:

- the full Python suite (the push gate runs `-m "not slow"`);
- `cargo test` in `proof_rust/`;
- **both directions of the cross-language check** — a Rust proof verified by Python, and a Python proof verified by
  Rust. If you touch anything on the proof path, this is the test that matters.

### How this codebase expects changes to be justified

This repository has a rule that came from being wrong a lot: **a claim is not true because tests pass.** Six separate
defects were found here by measuring against an independent reference, not by a failing test. So:

- **Every new protocol function needs a test with a value taken from the other implementation**, not only a property
  test.
- **If you fix a bug, write the test that fails without the fix**, and check that it actually fails. A regression test
  that passes when you revert the fix is not a regression test.
- **Do not weaken a test to make a change pass.** If a test contradicts your change, the test is making a claim —
  decide who is right and say so in the commit.
- **Do not mark a test xfail to hide a failure.** Record the failure instead.

### What will be rejected

- Any new security claim without a measurement, an estimator run or an audit behind it.
- Any change that hides a known defect: a weakened test, a deleted failing case, a quietly reworded limitation.
- Anything that presents this as a currency, an investment, or a thing with value.
- New dependencies without a reason. The project runs offline apart from PyPI by design.

## Style

Short version: **comments say why, not what.** A comment that restates the code is noise; one that explains a
non-obvious constraint is worth reading. Commit messages say what changed, what it costs, and what was wrong before.

## Reporting a security issue

See [`SECURITY.md`](SECURITY.md). Please do not open a public issue for a vulnerability.

## Licence

By contributing you agree your contribution is licensed under the MIT licence in [`LICENSE`](LICENSE).

## Keeping the documentation true

A number in a document names the command that produced it, or it is a rumour. This project has shipped
**eight** claims that were true when written and wrong when read -- proof sizes, a protocol version, an
estimator figure, an anonymity claim, a test that had been deleted, a file that no longer existed. Every one
was found by a reader, not by the build.

That is now a check:

```bash
python scripts/check_docs_truth.py
```

It derives the values documents quote -- proof size, tagged size, protocol and envelope versions, masking
width, the estimator's B0 figures, the genesis hash -- from the code, and refuses a document that states a
superseded one. CI runs it via `tests/test_docs_truth.py`.

**The site counts as documentation.** `site/index.html` is checked for the same figures, and every absolute
GitHub link on it is resolved against the checkout, because a document rename breaks the live front page
without touching the site.

**If a document describes the past**, say so in its first lines: `Dated record`, `SUPERSEDED`, or a note that
the figures are the ones in force on that date. A number that was true on a date is a record, not a lie; the
checker exempts documents that declare it. What it will not accept is a current-sounding document quoting a
number the code no longer produces.

**If you change a consensus or wire constant**, the checker will tell you which documents disagree. Update them
in the same commit, or add the dated-record marker where the figure is history. That is the whole rule.

## The working loop (and why it is shaped this way)

Work accumulates into **one branch per batch**, and the branch is pushed once, when the batch is ready:

1. Branch from `main`, do the work, run the local suite **in the background** while continuing to edit.
2. Push once per batch and open a single pull request. CI runs while the next batch is prepared, not instead of
   it.
3. Merge when green, delete the branch, fetch `main`, and start the next batch from `main` — not from the merged
   branch, which is how a repository accumulates nine dead branches and a merge conflict in every direction.
4. Documentation-only batches run `.github/workflows/docs.yml` (about a minute) rather than the full matrix.
   That split is safe because `main` has no required status checks; if checks are ever made required, the split
   has to be revisited so it cannot leave a merge waiting on a job that the path filter skipped.

A gate that takes a quarter of an hour per push is a gate that gets bypassed. That is the reason for all of the
above.
