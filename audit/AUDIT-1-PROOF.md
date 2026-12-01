# AUDIT-1 — The proof system (SMILE transcription, tag, range, balance)

Independent cryptographic audit of the zero-knowledge proof system of the post-quantum
private-payment prototype in `C:\Radix`. I did not write this code and have treated no
claim as given: every finding below is either reproduced by running the code or labelled
UNVERIFIED.

**Audited revision.** The repository was being modified by other processes while this
audit ran (files under `radix_core/` and `radix_testnet/` changed between 22:05 and
22:20 UTC; `radix_core/candidate_b/{protocol,lsag,group}.py` were removed during the
audit, and `csprng.py` gained a `shuffle` method for `Chain.ring_for` immediately before
this report was written — `derive_nonce`, `_frame` and `CipherRng` are unchanged in
substance). All line numbers and reproductions below refer to these exact file hashes:

| file | bytes | sha256 (first 16) |
|---|---|---|
| `radix_core/candidate_b/lattice/setmembership.py` | 47703 | `a07abfae1c16f44e` |
| `radix_core/candidate_b/lattice/ring_signature.py` | 10587 | `d936b8124540fd20` |
| `radix_core/candidate_b/lattice/tag.py` | 9917 | `13d4ed89eb3a065d` |
| `radix_core/candidate_b/lattice/digits.py` | 7339 | `f8755482cd32e766` |
| `radix_core/candidate_b/lattice/carry.py` | 5117 | `9693b5efb0ae7490` |
| `radix_core/candidate_b/lattice/balance.py` | 7972 | `b6f906014c215954` |
| `radix_core/candidate_b/lattice/csprng.py` | 7512 | `fc798837ca267083` |
| `radix_core/candidate_b/lattice/params.py` | 6717 | `f0c966dc0589b085` |
| `radix_core/candidate_b/lattice/gaussian.py` | 3665 | `93d1dea3f387534a` |
| `radix_testnet/params.py` | 10305 | `75a9ddb6deb20b93` |
| `radix_testnet/tagged.py` | 5147 | `53c0d77e4ab85675` |
| `docs/PAPER.md` | 13044 | `149a140b84ec6f75` |

Python 3.12.10, `python -m pytest -q -m "not slow"` → `711 passed, 1 xfailed,
2 failed` in 606 s. Both failures are testnet node/network timeouts
(`test_testnet_integrity.py::test_an_immature_reward_still_matures_after_a_restart`,
`test_testnet_node.py::test_a_submitted_transaction_can_be_mined_and_appears_in_history`),
not proof-system tests. Note that **every test that produces a real SMILE proof is marked
`slow`** (setmembership, ring signature, tagged ring, range proof, relations), so the fast
suite exercises no end-to-end proof at all.

I held the code to the claims in `docs/PAPER.md` §§1–6 and its explicit "not claimed" list.
I did not attack the paper's declared limitations (the range/carry domain mismatch, the
unwired wallet, the withdrawn tag proof, the absence of an estimator run) as such; where a
declared limitation is *also* an implementation defect it is reported as the defect.

---

## Summary of findings

| # | Severity | Finding | Status |
|---|---|---|---|
| F1 | **HIGH** | Range and carry commitments are never absorbed into the Fiat–Shamir transcript; the range/binaryness constraint and every `LinearRelation` (carry/balance) are therefore vacuous against a prover that chooses them after the challenge | **Verified** (two real proofs) |
| F2 | **HIGH** | The deterministic prover nonce is derived from `(secret, message, domain)` only — the ring/statement is not bound. Same message over two different rings reuses the whole mask, and the witness key is extracted from two verifier-accepted proofs | **Verified** (2 accepted proofs + extraction). Frequency on unmodified honest signing UNVERIFIED |
| F3 | MEDIUM | `balance.build` cannot produce a witness for *any* balanced spend (always raises `SubringError`), and its carry-plane packing uses two's-complement shifts on a coefficient-domain signed carry, encoding `-1` as slot value `3` | **Verified** |
| F4 | LOW | Documented parameters do not match the code: PAPER §4 states `k'=1` but its `s=2665.5`, `beta=244,992` are the `W=33`/`k'=4` values; the code at `k'=1` uses `s=2541.4`/`beta=222,720` (tagged) and `2498.7`/`215,296` (untagged). Several docstrings repeat the stale values | **Verified** (arithmetic) |
| F5 | LOW | `S.verify` / `verify_tagged` raise `OverflowError` instead of returning `False` when an untrusted public input (a tag polynomial) carries non-canonical coefficients; the tag wire decoder does not canonicalise. All current call sites catch broadly, so no crash was demonstrated | **Verified** (raise reproduced) |
| F6 | LOW | The `slow` test suite cannot pass: it references `RS.tagged_size_bytes` (missing), asserts two identical deterministic signatures differ, and asserts the pre-compression proof size. The tagged path used for every testnet spend therefore has no passing end-to-end test | **Verified** (static + helper check) |
| F7 | INFO | The 16-bit response encoding and the verifier's `12*sigma` bound are two different caps: at `W >= 35` the verifier accepts coefficients the encoder cannot represent; `Proof.encode`/`encode_bounded`/`decode_bounded` also silently ignore the `parameters` argument | **Verified** (computation) |

**No CRITICAL finding was demonstrated.** F1 becomes CRITICAL the moment the range/balance
layer is wired into the wallet (it is not wired today: amounts travel in the clear and no
node code calls `relations=`/`range_bits=`); F2 is a key-recovery path that needs the same
message to be signed twice under different rings.

---

## F1 — Range and carry commitments are not bound to the Fiat–Shamir challenge

**Severity:** HIGH (latent CRITICAL: forging amounts/balance once the range layer is wired)
**File:line:** `radix_core/candidate_b/lattice/setmembership.py:673`, `:681-684`,
`:685-692`, `:694` (prover) and `:1088-1104`, `:1107-1109` (verifier)

### What is wrong

The prover absorbs the head of the commitment vector into the transcript at line 673 and
then **appends the range commitments (681–684) and the carry commitments (685–692) without
absorbing them**, before drawing `c'` at line 694. The only commit-then-challenge
absorptions after that point are the level commitments (`t-level`, line 734) and `t-psi` /
`omega` (lines 881–882). There is no `tx.absorb` for `keys.range_rows` or
`keys.carry_rows` anywhere in `prove` or `verify`.

So the challenge `c` is a hash of a transcript that does **not contain** the range/carry
commitments, while the verifier's equation uses them:

* `verify:1097-1104` computes `f_range[j] = <range_row_j, z> - c * t_range_j` and puts
  `sum_j beta_j (f^2 + c f)` into the checked equation (`:1139-1153`, `:1176`);
* `verify:1088-1094` computes `f_carry` and the `LinearRelation` residual,
  `relations_sum` (`:1112-1137`).

A dishonest prover therefore fixes everything the challenge does cover (head commitments,
`w`, `h`, `omega`, `psi`, `z`), obtains `c`, and only then chooses `t_range` / `t_carry`.
For a range row this is easy: for each CRT slot the map `x -> x^2 + c x` has two
preimages, `f` and `-f-c`, so choosing the other preimage leaves `f^2 + c f` *identical*
as a polynomial while changing the committed message `m = t - B r` by a nonzero amount.
For a carry row there is no range check at all, so the committed message can be set to
whatever satisfies the relation.

The comment at `:675-680` explains why the range commitments were moved *after* the head
("adding to that prefix would put the prover and verifier on different transcripts"), but
the fix stopped at moving them and never absorbed them at their new position.

### Why it matters

`docs/PAPER.md` §5.2 and `tests/test_candidate_b_range_proof.py` claim the range constraint
is inside the proof and that "a non-binary bit is refused by the proof — the soundness
property" (`test_a_non_binary_bit_is_refused_by_the_proof`). That property is false against
an adaptive prover: the verifier accepts proofs whose committed range message is not
binary, and `LinearRelation` — the primitive the carry/balance layer is built on
(`tests/test_candidate_b_relations.py`, `balance.py`) — constrains nothing. The tests only
exercise an *honest* prover that commits the violating message before the challenge; they
do not model a prover that responds to `c`.

Once amounts are proved rather than sent in the clear (the paper's stated next step), this
is a direct value-inflation / double-spend-class break.

### Reproduction (verified, run against the hashes above)

Two real proofs. `S._reject` is patched to accept every attempt only so that the
prover's commitment randomness `r` is deterministic and can be reconstructed; rejection
sampling is a privacy requirement that the verifier never checks, and the attack itself
does not depend on it (a malicious prover knows its own `r`). Helper `quartic_inv` is in
Appendix A.

```python
import random
from radix_core.candidate_b.lattice import digits, ring, setmembership as S, subring
from radix_core.candidate_b.lattice.params import SMILE

DEPTH, ROWS, RANGE = 2, 4, 1
rng = random.Random(4242)
keys = S.setup(rng, DEPTH, None, ROWS, range_count=RANGE)
matrix = tuple(tuple(ring.sample_uniform(rng) for _ in range(SMILE.matrix_cols)) for _ in range(ROWS))
secret = ring.sample_vector(rng, SMILE.matrix_cols, small=True, parameters=SMILE)
public = tuple(ring.dot(row, secret, SMILE) for row in matrix)
ring_keys = [tuple(ring.sample_uniform(rng) for _ in range(ROWS)) for _ in range(1024)]
ring_keys[5] = public
statement = S.Statement(matrix=matrix, keys=tuple(ring_keys), depth=DEPTH)
bits = digits.pack_bits(digits.bits_of(12345, 16), SMILE)          # 32 bits, 1 polynomial

orig_reject, orig_verify = S._reject, S.verify
S._reject = lambda *a, **k: False                                  # force attempt 1
proof = S.prove(keys, statement, secret, 5, b"range-equivocation", random.Random(99),
                None, None, bits)
S._reject = orig_reject

assert orig_verify(keys, statement, proof, b"range-equivocation") is True     # honest OK

# Same stream => the same r, so the committed message can be read: m = t - B*r.
r = ring.sample_vector(random.Random(99), S.masking_width(DEPTH, None, ROWS),
                       small=True, parameters=SMILE)
row = keys.range_rows[0]
range_start = SMILE.challenge_dim + DEPTH + ROWS + 1
t, c = proof.commitment[range_start], proof.challenge
m = ring.sub(t, ring.dot(row, r, SMILE))                # == bits[0]
f = ring.sub(ring.dot(row, proof.response, SMILE), ring.mul(c, t, SMILE))

# Choose the other preimage of x^2 + c x per slot: f' = -f - c, i.e. t' = t - Delta.
roots, fslots, cslots, deltas = subring.roots(SMILE.modulus, SMILE.ring_degree), \
    subring.slots(f), subring.slots(c), []
for i in range(32):
    inv = quartic_inv(cslots[i], roots[i])
    two_f_plus_c = tuple((2 * fslots[i][k] + cslots[i][k]) % SMILE.modulus for k in range(4))
    deltas.append(tuple(-x % SMILE.modulus
                        for x in subring.quartic_multiply(two_f_plus_c, inv, roots[i], SMILE.modulus)))
Delta = subring.glue_crt(tuple(deltas))
new_t = ring.sub(t, Delta, SMILE)
proof2 = S.Proof(commitment=tuple(new_t if i == range_start else p
                                 for i, p in enumerate(proof.commitment)),
                 h=proof.h, omega=proof.omega, challenge=proof.challenge,
                 challenge_prime=proof.challenge_prime, response_prime=proof.response_prime,
                 response=proof.response, tag_proof=None)

assert proof2.challenge == proof.challenge                    # the challenge did not move
assert orig_verify(keys, statement, proof2, b"range-equivocation") is True
m_prime = ring.sub(new_t, ring.dot(row, r, SMILE))            # same r, different message
try:
    digits.unpack_bits((m_prime,), SMILE)
    raise AssertionError("unexpectedly still binary")
except digits.DigitError:
    pass                                                      # 32/32 slots are not bits
```

Observed output:

```
honest proof verifies           : True
challenge changed by tamper?    : False
length/other bytes changed?     : only commitment[17]
tampered proof verifies         : True
honest committed message == bits: True
tampered opening (same r) non-bit slots: 32 of 32
example non-bit slot: (1403747640, 4292758117, 1419332188, 1751660723)
```

The fund-relevant half (`LinearRelation`) is reproduced the same way with
`carry_count=1`, a carry message of `1` and a relation `1 * m_carry - 0 = 0`:

```
honest proof (carry message 1, relation requires 0) verifies: False
challenge changed by the tamper                             : False
tampered proof (same pre-challenge data) verifies            : True
bytes changed: only commitment[18] (the carry row)
```

The second proof was obtained from the first by replacing the carry commitment with
`t - m_orig` (which commits `0`, satisfying the relation); every pre-challenge value
(head, `h`, `omega`, `z`, both challenges) is byte-identical.

### Suggested fix

Absorb the range and carry commitments at their stable positions, in both prover and
verifier, before the challenge that is supposed to bind them. Minimal change: right after
appending them in `prove` (with `head = sm.challenge_dim + depth + rows + 1`), do

```python
tx.absorb(b"t-range", b"".join(ring.encode(p) for p in commitment[head:head + range_count]))
tx.absorb(b"t-carry", b"".join(ring.encode(p) for p in commitment[head + range_count:]))
```

and mirror exactly that in `verify` (before drawing any challenge that depends on them —
in practice immediately after the `_head` absorb/at the same transcript point, which means
also drawing `c'` after those absorptions). Add a regression test with an *adaptive*
prover: run `prove`, then replace `t_range` by the other quadratic preimage and assert the
verifier rejects. A test that only submits a bad bit before the challenge cannot see this
bug.

---

## F2 — Deterministic nonce does not bind the statement: mask reuse across rings

**Severity:** HIGH (witness recovery; the demonstrated proof pair verifies)
**File:line:** `radix_core/candidate_b/lattice/ring_signature.py:117-126` (`_nonce_stream`),
`:161` (`sign`), `:257` (`sign_tagged`); `radix_core/candidate_b/lattice/csprng.py:144-183`
(`derive_nonce`); `setmembership.py:526-553` (`ring_digest` is used by the *challenge*, not
by the nonce)

### What is wrong

`sign` and `sign_tagged` no longer use the caller RNG; they derive it from
`(canonical secret bytes, message, domain)`:

```python
material = b"".join(ring.encode(poly, sm) for poly in secret)
return csprng.derive_nonce(material, message, domain)
```

The statement is not part of the derivation. The challenge `c'` **is** statement-dependent
(`ring_digest` over `A`, ordered ring keys, depth, modulus and degree is absorbed into the
transcript at `setmembership.py:563-567`), so two signatures of the same message under two
different rings draw **identical masks** `y, y'` and identical commitment randomness `r`,
but have different `c'`. Two responses then give

```
z1' - z2' = (c1' - c2') * s        =>   s = (z1' - z2') * (c1' - c2')^-1
z1  - z2  = (c1  - c2 ) * r        (and the commitment randomness leaks too)
```

This is the classic deterministic-nonce failure RFC 6979 exists to prevent, one level up:
the nonce must be a function of the *whole statement being signed*, not just the message
bytes. The comment at `ring_signature.py:140-144` claims "a nonce can never be reused across
two messages" — true, and irrelevant: the reuse here is across two *statements* for the
same message, which is normal ring-signature practice because the ring is chosen at signing
time. In this codebase `Wallet.build_spend` selects the ring randomly
(`chain.ring_for(source.public, csprng.fresh())`), so the same transaction message built
twice (retry, duplicate click, crash+resubmit) produces two different rings.

### Why it matters

Anyone who obtains two signatures of the same message over different rings recovers the
witness `s` and hence the note key (`A s = pk`; for a tagged spend, also the linkable tag
preimage). Funds are lost silently, with no on-chain anomaly.

### Reproduction (verified)

The two signatures below are produced by the audited API (`RS.sign`), and **both are
accepted by the real verifier**. `S._reject` is patched to accept every attempt only to
force both signings onto attempt 1 so the demonstration is deterministic; a malicious
prover may of course ignore rejection sampling (it is not verifier-checked), and an honest
signer produces the same state whenever both signings accept on the same rejection attempt.
How often that happens under unmodified rejection sampling is UNVERIFIED (see below).

```python
import random
from radix_core.candidate_b.lattice import ring, ring_signature as RS, setmembership as S, subring
from radix_core.candidate_b.lattice.params import SMILE

rng = random.Random(5150)
parameters = RS.setup(rng, 2)
secret, public = RS.keygen(parameters, rng)
rk = lambda: tuple(ring.sample_uniform(rng) for _ in range(SMILE.matrix_rows))
ring1, ring2 = [rk() for _ in range(1024)], [rk() for _ in range(1024)]
ring1[37], ring2[200] = public, public
ring1, ring2 = tuple(ring1), tuple(ring2)
message = b"same message, two rings"

orig = (S._reject, S._gaussian)
S._reject = lambda *a, **k: False
masks = []
def rec(rng_, width, p):
    out = orig[1](rng_, width, p); masks.append(out); return out
S._gaussian = rec
first  = RS.sign(parameters, secret, public, ring1, message, random.Random(1))
second = RS.sign(parameters, secret, public, ring2, message, random.Random(2))
S._reject, S._gaussian = orig

assert RS.verify(parameters, ring1, message, first) is True
assert RS.verify(parameters, ring2, message, second) is True
assert masks[0] == masks[2] and masks[1] == masks[3]            # same y, y'
assert first.challenge_prime != second.challenge_prime          # different c'

cdiff = ring.sub(first.challenge_prime, second.challenge_prime, SMILE)
extracted = tuple(ring.mul(ring.sub(a, b, SMILE), ring_inv(cdiff), SMILE)
                  for a, b in zip(first.response_prime, second.response_prime))
assert extracted == secret
assert tuple(ring.dot(row, extracted, SMILE) for row in parameters.matrix) == public
# and z = y + c*r leaks the commitment randomness the same way
```

Observed output:

```
both signatures verify (real verifier): True True
mask streams identical across the two rings: True
c' differs (ring digest is absorbed)   : True
c  differs                            : True
witness recovered from z' differences == secret: True
A * recovered witness == public key             : True
commitment randomness recovered from z differences == r: True
```

**UNVERIFIED:** the frequency with which the *unmodified* honest signer lands both signings
on the same rejection attempt. `_reject` sometimes returns before consuming `rng.random()`
(inner product `< 0`), so the two streams can desynchronise on rejected attempts. Under the
paper's own measurement (9.75 rejected attempts per proof, §6) the chance that both signings
accept on attempt 1 is roughly `(1/(1+9.75))^2 ≈ 0.9%`, rising to a few per cent when later
attempts are counted before desynchronisation. I did not run the honest end-to-end pair
search (expected tens of minutes of CPU) — the *mechanism* is verified, the rate is not.

### Suggested fix

Bind the full statement into the nonce derivation: extend `csprng.derive_nonce` with an
additional length-prefixed `statement` field (not reusing the existing `counter`), and pass
`ring_digest(statement, params)` (plus the parameter manifest for good measure), then
document and test it. Add a test that two signatures of the same message over two different
rings have *different* masks (compare `z1' - (c1' * s)` or instrument the sampler), and that
the determinism test only asserts equality for the *same* ring. Until then, do not describe
the scheme as reusing no nonces.

Related smaller mismatch: `csprng.derive_nonce`'s docstring (`csprng.py:163-166`) says the
`counter` argument "is the attempt index" and is required, but no caller ever passes it
(`ring_signature.py:161,257`); retries rely on the `CipherRng` object advancing, so the
documented design and the code disagree (INFO-level).

---

## F3 — `balance.build` cannot return a witness, and its carry planes mix domains

**Severity:** MEDIUM (completeness; no current caller, so no funds at risk today)
**File:line:** `radix_core/candidate_b/lattice/balance.py:151-158` (planes and return),
`:128-142` (carry values/bound); coefficient-domain carry: `carry.py:38-50`

### What is wrong

Two independent defects in the balance witness builder:

1. **It always raises on a balanced spend.** `divide_by_x_minus_base` returns the carry as
   a full 128-coefficient polynomial (`balance.py:58-80`), `carry_values` therefore has 128
   entries, and line 158 calls
   `subring.from_constants(tuple(carry_values), parameters)`. `from_constants` requires
   exactly 32 entries (one CRT-slot constant per slot), so it raises
   `SubringError("constant vector must have one entry per slot")` for **every** input that
   gets that far — including the trivial `build([1], [1], 0)`:

   ```
   [5] [5]     -> RAISED SubringError : constant vector must have one entry per slot
   [1] [1]     -> RAISED SubringError : constant vector must have one entry per slot
   [3, 1] [4]  -> RAISED SubringError : constant vector must have one entry per slot
   ```

   The module and its test file claim the opposite ("computing the carry and refusing an
   unbalanced spend are sound in the coefficient domain, and both are tested",
   `balance.py:186-187`); only the refusal path is tested
   (`tests/test_candidate_b_balance.py:36-49`), so the success path has never run.

2. **The carry bit planes are wrong even if (1) is fixed.** Lines 151–152 build the planes
   with `value & 1` and `(value >> 1) & 1`. Those are the binary/two's-complement
   decomposition of a machine integer, not a decomposition of a signed polynomial
   coefficient: for `value = -1` they yield `(1, 1)`, i.e. slot value `3`, not `-1`
   (verified directly). A carry can legitimately be negative for a balanced spend, e.g.
   `build([3, 1], [4], 0)` gives carry `Q = [-1, 0, ...]` (`D = [4, -1, 0, ...]` divides by
   `X - 4` over `Z`). Moreover `_pack` splits 128 coefficient values into four 32-slot
   polynomials, while the carry is a single coefficient-domain polynomial — the same
   "slot-constant vs coefficient domain" bridge the module docstring says it has not
   crossed.

### Why it matters

The balance layer is the stated next step of the amount path. If it is wired using
`balance.build` as written it fails closed (raises), so no forgery, but it also means the
only code that computes a balance witness is dead; if someone "fixes" the arity by
slicing to 32 entries, the plane encoding silently proves a carry that is not the carry
(-1 becomes 3), which is the exact class of domain-mixing error the paper lists as its
soundness boundary.

### Suggested fix

Decide the domain first (the docstring at `balance.py:165-187` already says the two
packings do not compose): either commit the coefficient-domain carry as one ordinary
message (`(carry_poly,)`, no `from_constants`) and give the relation its `(X-4)` weight, or
keep slot-constant messages and prove the carry slot-wise. Add a success-path test, e.g.
`build([1], [1], 0)` returns a witness and `carry.holds` accepts it over `Z`; add a test
with a negative carry coefficient.

---

## F4 — Documented parameters do not match the code (documentation defect)

**Severity:** LOW
**File:line:** `docs/PAPER.md:86-94` (parameter table); stale repetitions at
`radix_core/candidate_b/lattice/setmembership.py:447-454`, `gaussian.py:99-101`,
`radix_testnet/tagged.py:7`; the code is `params.py:42-49` and
`setmembership.py:129-133,152-155`

### What is wrong

PAPER §4's table states `k' = 1` **and** `s, s' = 2665.5, 1673.0` and
`beta, beta' = 244,992, 96,512`. The code derives the mask width from the statement shape,
`s = 464*sqrt(W)` with `W = kappa + lambda + rows + 2m + 1`, and at `m = 2`:

| shape | `rows` | `W` | `s = 464*sqrt(W)` | `beta = s*sqrt(2 W d)` |
|---|---|---|---|---|
| untagged (`k = 4`) | 4 | 29 | 2498.7 | 215,296 |
| tagged at the shipped `k' = 1` | 5 | 30 | 2541.4 | 222,720 |
| the paper's `244,992` | 8 (`k' = 4`) | 33 | 2665.5 | 244,992 |

So the documented `s`/`beta` are the `k' = 4` (W = 33) values, while the same table says
`k' = 1`; the shipped tagged path (`radix_testnet/params.py:26 TAG_ROWS = 1`, consistent
with PAPER) uses `s = 2541.4`, `beta = 222,720` — about 10 % below the documented bound.
`beta' = 96,512` is consistent with the code (`ell = 13`). The paper's own §5.2 tagged size
(23,040 B) is consistent with `k' = 1` — I recomputed it from the encoder layout — so the
table is internally inconsistent, not merely stale.

Other stale repetitions of the same numbers: `setmembership.py:447-454` says
`sigma = 2665.5` ⇒ `12*sigma = 31,986` (actual at W=30: `30,497`); `gaussian.py:99-101`
documents the truncation point as "8 sigma" while the tables are 12 sigma (measured ratio
12.0001 at widths 13/17/29/30/33); `radix_testnet/tagged.py:7` says `k' = 4` while
`radix_testnet/params.py:26` uses `1`.

### Why it matters

A reviewer sizing the system against the paper would use a response bound (`beta`) the
verifier does not enforce, and a Gaussian width the prover does not sample. The direction
is conservative for the l2 check (the real bound is tighter), so this is a documentation
defect, not a security break — but the paper's "values are filled in from the repository"
claim is false for this row, and the k' figure in `tagged.py` is the kind of disagreement
that gets a reviewer to the wrong conclusion about the tag instance.

### Reproduction

```python
import math
from radix_core.candidate_b.lattice import setmembership as S
for W in (29, 30, 33):
    print(W, S.mask_std(W), S.mask_std(W) * math.sqrt(2 * W * 128), 12 * S.mask_std(W))
# 29 2498.716... 215296.0... 29984...
# 30 2541.432... 222720.0... 30497...
# 33 2665.477... 244992.0... 31986...
```

### Suggested fix

Regenerate the §4 table from the code (and state `W` per statement shape), or pin a single
`s` parameter and make `mask_std` return it. Update the three stale docstrings. The fix is
documentation only; no source change is required for the current parameters.

---

## F5 — `verify`/`verify_tagged` raise instead of returning `False` on non-canonical statement inputs

**Severity:** LOW (API contract / robustness; no crash demonstrated on any current call path)
**File:line:** `radix_core/candidate_b/lattice/setmembership.py:1198` (except list),
`radix_core/candidate_b/lattice/ring.py:179-185` (`encode`),
`radix_core/candidate_b/lattice/ring_signature.py:263-285` (`verify_tagged`),
`radix_testnet/chain.py:1181-1182` (tag decode), `radix_testnet/tagged.py:56-59`

### What is wrong

`S.verify` promises a verdict but its handler is
`except (TypeError, ValueError, KeyError, IndexError)`. A public tag polynomial is
untrusted input (`chain.spend_from_wire` decodes tags as
`tuple(int(value) for value in poly)` with no canonical-range check), and `ring_digest`
encodes it with `int(a).to_bytes(4, "little")`, which raises `OverflowError` for a
coefficient `>= 2**32` or `< 0` — an exception class not in the handler. Reproduced with a
correctly shaped dummy proof and a tag coefficient of `2**32 + 1`:

```
RAISED OverflowError : int too big to convert
```

(the same tag also makes `TaggedSpend.tag_bytes` → `ring.encode` raise before verification).
`verify_tagged` only catches `(TypeError, ValueError)` around statement construction, so it
propagates too. All current server call sites (`node.py` peer/HTTP handlers) catch
`Exception` broadly, so this surfaces as a failed request, not a node crash — I did not
demonstrate a crash.

### Why it matters

A verifier whose contract is "False means invalid" should not raise on invalid data; a
caller that trusts the contract (as `chain._check_spend` does: `if not
bool(self.verify(...)): raise ChainError`) gets an exception where it expected a verdict.
The untrusted-tag canonicalisation is simply missing — the right fix is validation, not
widening the handler silently.

### Suggested fix

Validate tags in `verify_tagged` (and keys generally) against the canonical encoding:
each tag polynomial is `d` coefficients in `[0, q)`, count `k'`, same per key component.
Then `OverflowError` cannot occur. Optionally also add `OverflowError` to `verify`'s
handler, but that alone hides the missing check.

---

## F6 — The `slow` suite cannot pass; the tagged path (used for every testnet spend) has no passing end-to-end test

**Severity:** LOW (test/claims hygiene; the affected tests are not in the paper's fast-suite command)
**File:line:** `tests/test_candidate_b_tagged_ring.py:52,82`;
`tests/test_candidate_b_ring_signature.py:45`; `ring_signature.py:187-199`;
`radix_testnet/tagged.py:7`; `radix_testnet/params.py:26`

### What is wrong

Three independent staleness defects in the tests that cover the actual production signing
path (`sign_tagged`/`verify_tagged`, the path `radix_testnet` uses for every spend):

1. `tests/test_candidate_b_tagged_ring.py:82` calls `RS.tagged_size_bytes(DEPTH, TAG_ROWS,
   rows=...)`; `ring_signature.py` has no `tagged_size_bytes` (checked:
   `hasattr(RS, "tagged_size_bytes") is False`) → `AttributeError`.
2. `tests/test_candidate_b_tagged_ring.py:52` asserts `second != _proof` for two signings
   with the same key/message/ring; `sign_tagged` is deterministic since the nonce change
   (`ring_signature.py:218-260`), and the fast test
   `test_candidate_b_nonce_domains.py::test_the_prover_is_deterministic_per_message`
   asserts the opposite for the untagged path. Both cannot pass.
3. `tests/test_candidate_b_ring_signature.py:45` asserts
   `signature.size_bytes == RS.size_bytes(DEPTH)`; `RS.size_bytes(2)` returns the
   pre-compression estimate `32,512` (`ring_signature.py:187-199`) while the encoded proof
   is `21,760` (PAPER §5.2, and `test_the_wired_prover_keeps_the_proof_size` asserts
   `21,760`). The helper is stale, so the test cannot pass.

Because every proof test is `pytest.mark.slow`, none of this shows up in the paper's
reproducibility command (`python -m pytest -q -m "not slow"`), and the tagged construction
has no test that can currently pass end to end. I did not run the slow suite (each proof is
minutes; the failures above are static or single-call checks).

### Suggested fix

Restore `tagged_size_bytes` (or change the test to the real encoder count and compute the
tag block explicitly), fix the determinism assertion to compare same-ring signatures and
assert different *rings* produce different masks (see F2), and regenerate `size_bytes` from
`Proof.encode` (`len(Proof.encode())` for a shape) instead of the old element-count formula.
Run `pytest -m slow` in CI before citing the slow tests.

---

## F7 — 16-bit response encoding and the verifier's `12*sigma` bound are two different caps; encoders ignore `parameters`

**Severity:** INFO (no current parameter reaches it)
**File:line:** `radix_core/candidate_b/lattice/setmembership.py:340,355-371,374-410`;
verifier bound `setmembership.py:947-957`; `Proof.encode` at `setmembership.py:447-465`

### What is wrong

The verifier accepts any response coefficient with `|z| <= int(12*sigma(W))`
(`response_bound_infinity`), while `encode_bounded`/`decode_bounded` write a **signed
16-bit** coefficient. These agree only while `12*sigma(W) < 2**15`, i.e.
`W <= 34` (`12*464*sqrt(34) = 32,465`; at `W = 35` it is `32,939 > 32,767`). A parameter
set with `W >= 35` (e.g. more tag rows, or a larger depth/row count) would accept proofs
whose coefficients cannot be encoded or decoded. Separately, `Proof.encode` calls
`ring.encode(poly)` and `encode_bounded(self.response_prime)` **without** the parameters
argument (both accept `parameters` but default to `SMILE`), so a proof over any other
manifest (e.g. `SMILE_SPLIT`, or a parameterised modulus) is centred against the wrong
modulus; `Proof.encode`/`decode_bounded` are not interchangeable across parameters.

### Why it matters

Latent: the shipped shapes are `W = 29/30` (and 33 with `k' = 4` in the stale tests), so
nothing is affected today. It is recorded because it is the "boundary handled differently in
two places" class: the encoder's implicit cap is `2^15`, the verifier's explicit cap is
`12*sigma`, and nothing asserts they agree.

### Reproduction

```python
import math
for W in (34, 35):
    print(W, 12 * 464 * math.sqrt(W))    # 32465.7 ... then 32938.6 > 32767
```

### Suggested fix

Either make the response cap explicit in code (`BOUND_MULTIPLIER * mask_std(W) < 2**15`
asserted in `encode_bounded`, and the verifier's infinity check use the same expression), or
use 3-byte/multi-word encoding for large `W`. Thread `parameters` through
`Proof.encode`/`encode_bounded`/`decode_bounded` and through `Proof.size_bytes`.

---

## Areas checked and found sound

These were checked specifically because the brief asks about them; I found no defect.

* **Withdrawn tag construction is genuinely unreachable.** Every reference to
  `tagmod.TagKeys`/`TagProof` in non-test code is inside `setmembership.prove` (raises
  `SetMembershipError` for any non-`None` `tag_keys`, `:628-633`), `Proof.encode`
  (serialises a tag proof if present) and `S.verify` (raises when `tag_keys` is passed,
  returns `False` whenever `proof.tag_proof is not None`, `:1190-1197`). The only other
  references are `tests/` and `experiments/tag_forgery_repro.py`. The known-broken
  `tag.py` cannot be reached from the production verifier; the supported tag
  (`ring_signature.sign_tagged`) proves `T = A' s` inside the extended `[A; A']` relation,
  so `T` is bound to the same witness that opens the ring member.
* **Every other proof value is bound before the challenge that consumes it.** Head
  commitments and `w` are in `_head` before `c'`; `z'` is absorbed before the `gamma`
  draws; each level commitment is absorbed after the same `gamma` the prover used; `h`,
  `omega`, `t-psi` are absorbed before `c`; both challenges are re-derived and compared
  (`:980`, `:1109`). Only the range/carry rows are missing (F1).
* **Unit checks.** `verify` requires `c` and `c'` to be units before the line-13 division
  (`:962`), with the correct regime-dependent test (`setmembership.py:187-204`). I verified
  the field regime independently: `q = 4,294,966,337` is prime, `v2(q-1) = 6` so
  `ord_256(q) = 4`, `X^128+1` has 32 distinct quartic factors, each irreducible (no linear
  factor; the quadratic-factorisation criterion fails because `-r` is not a square), so a
  nonzero quartic residue is a unit. The split modulus `4,294,962,689` is also prime. The
  `ntt.try_transform is None` branch is the one taken at the prototype modulus.
* **Response bounds.** The l2 (`:951,:957`) and infinity (`:947,:953-955`) checks are
  present on both `z` and `z'`, and the Gaussian tables match `mask_std` exactly at
  widths 13, 17, 29, 30, 33 (measured ratio of truncation point to sigma = 12.0001).
  `_reject` implements the paper's Rej1 formula correctly (I re-derived the exponent).
* **Zero-prefix check.** `verify` rejects `h[0:4] != 0` (`:1186-1188`), matching the
  prover's coefficient-prefix construction of `g` (`:650-654`), not a slot prefix.
* **Ring digest.** `ring_digest` binds modulus, degree, depth, the ordered matrix rows and
  the ordered ring keys, and is absorbed before `w`/`t`; a proof does not transfer to a
  different ring or a different `A` (tests exist and the construction is coherent).
* **`digits`/`carry` primitives.** `pack_bits`/`unpack_bits` use the CRT lift
  (`subring.from_constants`) and check slot constancy and binarity through the slot basis,
  not coefficient blocks; `carry.addition_carry` rejects unbalanced inputs and
  `carry.holds` checks the identity coefficient by coefficient; `evaluate`/`digit_poly`
  agree. The `(X - 4)` carry identity and `carry.bound` are correct for the coefficient
  domain.
* **`csprng`.** SHAKE256 counter mode with a rekey per block; `_frame` length-prefixes
  every field (`("ab","c")` vs `("a","bc")` cannot collide); `randrange` uses rejection
  sampling so it is unbiased; streams differ across message/secret/domain/counter. The
  construction is sound; the *usage* of it is F2.
* **`spend.py` value semantics.** The untagged `Spend` binds `anchor, input_values,
  outputs, fee` into the signed message and `verify_spend` checks integer balance before
  the signatures; there is no hidden amount, so there is nothing range-related to attack in
  the current wallet path. The missing nullifier is disclosed in the module docstring and
  `TagSet` refuses untagged spends (design limitation, not reported as a bug).

---

## What I could not check

* **The SMILE soundness/extraction argument itself.** I did not verify that the Fig. 9
  equation forces `A s = pk` for a single accepting transcript, nor the Fig. 8 recursion
  algebra, nor the `e_1` term placement at order `c^2` (module docstring deviation 2).
  These need the paper's proof (`studies/2021-564.pdf`) and a specialist's re-derivation.
  I found no concrete forgery by reading the verifier, but "no attack found" is not
  "sound".
* **HVZK / rejection-sampling distribution.** I did not prove the Rej1 acceptance yields
  the required response distribution, nor check the 12-sigma truncation bounds beyond the
  arithmetic; `docs/PAPER.md` §5.1's `2^-101.8` aggregated figure was not independently
  derived.
* **The estimator and hardness claims.** PAPER claim 5 (2^158.0 / 2^154.8 M-SIS under
  ADPS16/MATZOV) was not run or verified; module-lattice structure, the tag's own M-SIS
  instances, and the `k' = 1` trade were not independently assessed.
* **Cross-language verification.** PAPER claim 1 (each implementation accepts the other's
  proofs) and the Rust suite were not run (`cargo test`,
  `experiments/verify_rust_proof.py`). All reproductions here are Python-reference only.
  The Python sizes I could recompute (21,760 B untagged; 23,040 B tagged + tag at `k' = 1`)
  match the paper's §5.2 table.
* **The honest F2 leak rate and deployment preconditions.** I verified the mask-reuse
  mechanism and extraction on accepted proofs with rejection bypassed, but did not measure
  how often the unmodified honest signer emits a colliding pair, nor whether a deployed
  wallet actually rebuilds the same message with a different ring (the code makes it
  possible: randomized ring choice plus deterministic message).
* **Network-level impact of F5.** I confirmed the exception at the `verify_tagged` API but
  did not trace every node code path (all current handlers catch `Exception`, and no crash
  was demonstrated); `radix_testnet` is also outside the proof system proper.
* **Side channels, fault attacks, RNG seeding in production, and the `stealth`/`aggregation`
  modules** (touched by the concurrent edits but not part of this task's brief beyond their
  use of `setmembership`).

---

## Appendix A — reproduction helper

`quartic_inv(a, r)` and `ring_inv(poly)` used above (quartic field inversion by Fermat
`a^(q^4-2)`, then CRT glue):

```python
from radix_core.candidate_b.lattice import subring
from radix_core.candidate_b.lattice.params import SMILE
Q = SMILE.modulus

def quartic_inv(res, root):
    def mul(a, b):
        return subring.quartic_multiply(a, b, root, Q)
    e, acc, base = Q**4 - 2, (1, 0, 0, 0), tuple(res)
    while e:
        if e & 1:
            acc = mul(acc, base)
        base = mul(base, base)
        e >>= 1
    return acc

def ring_inv(poly):
    roots = subring.roots(Q, SMILE.ring_degree)
    return subring.glue_crt(tuple(quartic_inv(res, roots[i])
                                  for i, res in enumerate(subring.slots(poly))))
```

Run with `cd C:\Radix` and `PYTHONPATH=.` (scripts above were executed with Python 3.12.10
against the hashes listed at the top). `ring_inv` is only needed for F2;
`quartic_inv`/`glue_crt` only for F1.
