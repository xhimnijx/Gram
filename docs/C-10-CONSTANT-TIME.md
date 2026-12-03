# C-10 — Constant-time and side-channel review: signer, verifier, Rust port

**Status: review written; the critical defect it did not find was found later and fixed; C-10 stays half
done.** This note's own analysis holds -- the verifier is not a side-channel concern and the Python signer
cannot be constant-time -- but a later adversarial review (`docs/REVIEWS-2026-12-03.md` section 1) found a
**critical** defect this note missed: the Rust prover's mask seed travelled on the child's command line, and a
captured seed plus a published proof recovers the spend secret. That is fixed (the seed is gone from the process
boundary and the mask stream is keyed by the proving transcript). The items still open are named at the end
rather than implied: the Windows temp-file ACL and hard-kill leftovers (both solved by piping the request on
stdin), ~~keystore scrypt parameters below current guidance~~ (**fixed 2026-12-03:** profile 2, `N = 2^17`, with a migration path), and ~~zeroisation outside the systemd unit~~ (**fixed 2026-12-03:** the Rust child wipes the request, the secret and the mask-stream key, and the process drops its core limit and dumpable flag). Two of the
review's M-items are also closed: **M2** (the Windows temp-file ACL on the request) and **M3** (a hard
kill leaving the secret on disk) both disappear because the request now travels on the child's stdin --
it is never a file.

Scope: `radix_core/candidate_b/lattice/` (the reference signer and verifier) and `proof_rust/` (the port).
Threat model: an attacker who can measure the timing or memory access pattern of a signing operation —
co-resident process, shared host, or a phone with a compromised app on it. Not modelled: power analysis,
EM, fault injection; those need hardware and would make this a different document.

---

## 1. The verifier is not a side-channel concern, and that is a real result

`verify(keys, statement, proof, message)` takes only public data: the statement, the proof bytes, and the
message. There is no secret in it, so secret-dependent timing is not a leak — it is only a denial-of-service
question, which `L-1` and the audit's `A3-H2` already cover by bounding work before verification.

Anyone reading this review should take one thing from it: **do not spend effort making the verifier
constant-time.** It would be pure cost.

## 2. The Python signer cannot be constant-time, and this is not fixable

Three independent reasons, each sufficient on its own:

1. **Arbitrary-precision integers.** `ring.py` reduces with `value % q` over Python `int`s. CPython's
   `%` on big integers branches on the operand values, and its length-dependent loops mean the time
   depends on the value, not just the size. A secret-dependent value is therefore a secret-dependent
   timing.
2. **The interpreter itself.** Bytecode dispatch, reference counting, the cyclic GC, and hash
   randomisation all add value- and allocation-dependent variance far larger than any algorithmic
   signal this code could remove.
3. **`float` in the rejection test.** `_reject` computes `math.exp(...)` and compares against
   `rng.random()`. Floating-point timing varies with the magnitude of the operand on some platforms, and
   `math.log`/`math.exp` are library calls whose timing is not guaranteed.

**Conclusion: the Python signer is a specification and a test oracle. It must not sign anything that
matters.** That is already the project's position in `SECURITY-NOTES.md`, and this review is the
justification rather than a restatement of it.

## 3. The algorithmic finding: rejection sampling leaks the attempt count

This one is real, it is in the Rust signer too, and it is the only *secret-dependent branch* the review
found.

`prove()` loops up to `MAX_ATTEMPTS = 64`, rebuilding a fresh mask each time:

```python
for _attempt in range(MAX_ATTEMPTS):
    result = _prove_once(...)
    if result is not None:
        return result
```

`_prove_once` returns `None` when `_reject` (SMILE's bimodal Rej1) fires, and Rej1's exponent depends on
`inner = <z, c*s>` and `norm_sq = ||c*s||^2` — both functions of the **secret**. So the number of
iterations is a random variable whose distribution depends on the key.

This is the same structure as Dilithium, where the effect has been analysed and is generally treated as
acceptable because each attempt uses **fresh randomness**, so the accept/reject decision is dominated by
the mask rather than the secret. The expected count is about 3 (the docstring says 2M² ≈ 3). The leak is
therefore small — but "small" is an analysis, not a proof, and neither this project nor the SMILE paper
was shown to have that analysis.

**What fixes it, and what each costs:**

| Approach | Effect | Cost |
|---|---|---|
| Bound the loop and pad to a fixed number of attempts | removes the timing signal | wastes ~1.5× the proving time; needs a fallback when all attempts fail |
| Batch and shuffle | averages the count across many signatures | only helps if the attacker cannot isolate one signature |
| Accept and document (SMILE and Dilithium both effectively do this) | none | the leak is small and unmeasured here |

**Recommendation: bound and pad.** It is a contained change to the retry loop in both implementations and
it converts an unanalysed leak into a fixed cost. It is not done here because it changes the proving time
guarantee and sits in a file another agent is currently editing; it should be its own commit with its own
timing measurement.

## 4. The Rust port: two problems, one already known

`proof_rust/src/prover.rs`:

- **The RNG was an LCG when this note was written, and is not now.** It became `xoshiro256++` with a fresh 64-bit seed per proof, and after C-10 finding C1 the seeded constructor is gone entirely: the mask stream is derived inside the child from the proving transcript (`Rng::from_transcript`). The original observation, kept because it is what the review saw: `value.wrapping_mul(6364136223846793005).wrapping_add(...)`. Its output is
  predictable from a few samples, and it is the source of every mask. `A3-C1` recorded this; the Python
  side was fixed by `C-6` and the Rust side was not, because this machine has no `cargo`. **Until the Rust
  prover derives masks from a CSPRNG and binds them to the message, it is not safe to sign with,**
  independent of every timing consideration in this document.
- **`_is_unit` / `_reject` structure is mirrored**, so §3 applies identically.

The Rust **verifier** has the same non-concern as §2.

## 5. What this review did not do

- No measurement. Every claim above about *which* operations are variable-time is from reading the code
  and from known properties of CPython, not from timing it. A real review would run dudect or a similar
  statistical test against the Rust binary. There is no toolchain here to build it.
- No power/EM/fault analysis, no cache-timing modelling.
- No review of the Android app or the transport, both of which have their own timing surfaces.
- The Rust source review is by reading only; it has not been compiled or exercised since these changes.

## 6. The outstanding clause

C-10 asks for "a written review **and fixes for secret-dependent branches**". The review is above. The
only secret-dependent branch found is the rejection-sampling loop, and the fix is a bounded-and-padded
retry that changes the proving-time contract — so it is scheduled rather than done, and C-10 is recorded
as half done rather than ticked.

The more serious item is not a branch at all: **when this note was written the Rust prover seeded an LCG**, which made the
question of timing leaks moot until it is fixed.

---

## Update 2026-12-03: the RNG findings are closed, and one of them was worse than this note said

An adversarial review (`docs/REVIEWS-2026-12-03.md` section 1) re-checked this note's findings against the code:

* The LCG was already replaced by `xoshiro256++` with a fresh seed per proof when this note was last read, so
  the "still an LCG" wording above was stale in the dangerous direction -- it described a defect that no
  longer existed and drew attention away from one that did.
* The real defect was worse: the seed travelled on the prover child's **command line**, and a captured seed
  plus a published proof recovers the spend secret. It was reproduced end to end. **Fixed**: the seed is gone
  from the process boundary and the mask stream is now keyed by the whole proving request.
* The rejection-sampling timing channel is **quantitatively negligible** for keys the protocol generates
  (`delta p1 < 1e-14` between account keys), and the expected attempts are **~6.0**, not the ~3 this note's
  earlier reading implied.
