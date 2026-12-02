# `stealth-leaking-meta-address/` — archived, leaking stealth meta-address. KNOWN LEAKING.

**Status: ARCHIVED, evidence-only, NOT to be used, NOT part of the product.**

This directory holds the module that used to be
`radix_core/candidate_b/lattice/stealth.py`, together with the test file that used to be
`tests/test_candidate_b_stealth.py`. It was withdrawn because its "meta-address" is a
**secret-key record**: `meta_address(spend_key)` returns
`{"spend": tuple(spend_key), "tag": tag_of(spend_key)}`, so the value under the key named
`"spend"` is the **secret spend key `k`** — the same coefficients, not `A·k`. Its companion
`sender_derive` then treats that published value as a secret and computes `A·k`.

> [!DANGER]
> Do not use this code. Anyone who receives the dict this module calls a meta-address can
> derive the recipient's one-time signing secret `p = k + XOF(S)` and spend the note. It
> is not merely labelled leaking; it is demonstrated leaking by the tests in this
> directory. The interface is worse than no module at all, because seven green tests made
> it look finished.

## Why it must not be used

A published address may contain public data only: `K = A·k`, `T_K = A'·k`, and a viewing
public key. This interface publishes `k` itself. A "meta-address" that hands every payer
the spend key is not an address; it is a key disclosure. Any payer — honest or hostile —
that holds it and the shared secret `S` (which the payer produces by encapsulating to the
recipient, so it always holds `S`) can form the one-time secret and spend. There is no
check, key derivation, or protocol step that prevents this; the capability is in the
published bytes.

The same defect at the API level: `sender_derive` exists to let a sender compute the note
key *without* a spend secret, and it is written as if `meta["spend"]` were public data,
while the value stored there is the secret. Soundness of the surrounding lattice algebra
does not rescue an interface that publishes the witness.

## Exactly what it leaks

1. `meta_address(spend_key)["spend"]` is `tuple(spend_key)` — the secret spend key `k`,
   coefficient for coefficient. (The `"tag"` entry `T_K = A'·k` is public data and is fine
   by itself; the leak is the `"spend"` entry.)
2. A payer holding the dict and the KEM shared secret `S` computes the short shift
   `XOF(S)` and, with one vector addition, forms:

       p = k + XOF(S)

   which is exactly what `recipient_derive` returns for the recipient. The payer needs
   nothing the sender does not already hold: `sender_derive(meta, S)` is handed the dict
   and the shared secret it encapsulated.
3. With `p` the payer computes the note key `P = A·p` and the tag `T = A'·p` — the values
   the real sender derives. That is the spend capability for that note.

Demonstrated live against the withdrawn module on 2026-12-02 (the run that produced this
archive):

```
meta-address dict keys: ['spend', 'tag']
meta['spend'] == secret spend key, coefficient for coefficient: True
meta['spend'][0][:8]  = [4294966335, 4, 3, 4294966334, 0, 4, 2, 5]
secret k [0][:8]      = [4294966335, 4, 3, 4294966334, 0, 4, 2, 5]
meta['tag'][0][:8]    = [3822880651, 1006950771, 2432547583, 1704053800, 590143522,
                         2359417777, 1091587136, 4294782054]
payer-computed p equals the recipient's stealth secret: True
public_of(p_payer) equals the sender's note key: True
tag_of(p_payer) equals the sender's stealth tag: True
```

(The withdrawn `SHIFT_ETA = 2` means the shift is short; the addition is in
`R_q = Z_q[X]/(X^256 + 1)`, modulus `4_294_966_337`, coefficients printed centred.)

The same two facts are asserted by
`tests/test_stealth_leaking.py::test_the_meta_address_contains_the_secret_spend_keys_coefficients`
and
`tests/test_stealth_leaking.py::test_the_sender_recovers_the_spend_key_and_the_stealth_secret`.
They are the archived evidence, not regression tests: they pass exactly while the archived
interface leaks.

## What replaced it

`radix_testnet/stealth.py`. Its `MetaAddress` publishes public data only: the spend
**public** key `K = A·k`, the tag image `T_K = A'·k`, and an ML-KEM-768 viewing public
key. `make_payment` encapsulates to the viewing key to obtain a real KEM shared secret,
derives the shift from it, and adds the shift's public image to the published keys; it
never holds `k`, and there is no sender-facing function in that module that accepts a
spend secret.

The test that proves the replacement publishes nothing secret is
`tests/test_testnet_stealth.py::test_the_meta_address_round_trips_and_is_public_data_only`.
It parses the published meta-address, decodes the payload, and asserts that the encoded
secret spend key does not appear in it:

```python
secret_bytes = b"".join(ring.encode(poly, SMILE) for poly in account.secret)
assert secret_bytes not in blob
assert secret_bytes not in account.receiving_address().encode("ascii")
```

`tests/test_testnet_stealth.py::test_the_sender_cannot_form_the_one_time_secret` is its
companion on the sender side. Both live in `tests/`, which is the only `testpaths` entry
in `pyproject.toml`, so the replacement's proof runs in the main suite and cannot rot
unnoticed.

## The misleading test: `test_the_sender_never_holds_the_stealth_secret` proved nothing

The original seventh test was named `test_the_sender_never_holds_the_stealth_secret`. It
asserted only that the dict returned by `sender_derive` had no key literally named
`"secret"`: `assert "secret" not in sender`. It never checked that the sender cannot
*compute* the secret, and with `k` sitting in `meta["spend"]` the sender trivially can.
**It proved nothing: it checked a key NAME rather than a capability.** That is the point
of this archive. A green test shaped like a security property, asserting a spelling
instead of an attack, is worse than no test: it certifies the leak. The test is therefore
not kept here as a passing test. It is archived as a demonstration of the defect it
failed to catch.

## Why the whole file could not be deleted, and what was removed instead

`radix_testnet/stealth.py` — the sound replacement itself — imports this module for the
ring algebra only:

```python
from radix_core.candidate_b.lattice import stealth as LATTICE
```

and uses `LATTICE.short_shift`, `LATTICE.public_of`, `LATTICE.tag_of`,
`LATTICE.recipient_derive` and `LATTICE.StealthError`. That is a genuine runtime
dependency, not a dead import; deleting the file would take the shipped package and the
wallet down. Following the retire task's rule, the dependency is **reported rather than
broken**.

What was removed from the shipped module is the **leak**: `meta_address` and
`sender_derive` no longer exist in `radix_core/candidate_b/lattice/stealth.py`. What
remains is the algebra those sound helpers need, with a docstring pointing at this
archive. The leak is therefore unreachable from the shipped package while the import that
the replacement needs still works. `tests/test_stealth_meta_address_is_withdrawn.py`
asserts that:

- `radix_core.candidate_b.lattice.stealth` defines and exports no `meta_address` or
  `sender_derive`, including in a fresh interpreter that imports the shipped package;
- no shipped module imports the archived `stealth_leaking` module or the withdrawn names;
- the archived demonstration still runs, so this evidence cannot go stale;
- the replacement test that proves public-data-only still exists and names the property.

If the `radix_testnet` dependency is ever removed (for example by moving these five
helpers into `radix_testnet/stealth.py`), the file can then be deleted outright and this
guards should be tightened to assert `find_spec` is `None`, as
`tests/test_tag_is_withdrawn.py` does. That follow-up was outside this change's write
scope (`radix_testnet/` is not editable here).

## What was kept, and from where

| Archived path | Original path |
|---|---|
| `stealth_leaking.py` | `radix_core/candidate_b/lattice/stealth.py` (removed from the shipped module; algebra retained there) |
| `tests/test_stealth_leaking.py` | `tests/test_candidate_b_stealth.py` |
| `conftest.py` | new; makes the archive importable for its own tests, as in `archive/tag-withdrawn/` |

`stealth_leaking.py` is the original module **byte-for-byte** (SHA-256
`5F43D93CCD5AC73969AB6BB180A19580BDA00E6232E9DD17578BE35678DA49FF`); its imports were
already absolute, so nothing had to be rewritten. The archived test file differs from the
original in its import path (`import stealth_leaking as stealth`), in its docstring, and in
that the vacuous `test_the_sender_never_holds_the_stealth_secret` is replaced by the two
positive demonstrations; the six historical tests are kept.

## Running the archived evidence

From the repository root, with the project installed:

```powershell
python -m pytest -q -o addopts="" archive/stealth-leaking-meta-address/tests
```

Expected: **8 passed** — six historical intended-behaviour tests, then the two leak
demonstrations. The archive is outside `testpaths`, so the main suite never collects it;
the guard test executes it anyway, so the evidence cannot silently stop running.

## Historical references left in place

`docs/AUDIT-REMEDIATION.md` (the residual listed under C-8) and `PLAN.md` C-8 record the
defect and its replacement; they are dated records and were not rewritten here. The
`docs/` residual still says this module "should be archived like `tag.py` was" — this
archive is that action, recorded here rather than by editing the dated document.
