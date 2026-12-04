# Genesis ceremony rehearsal: three simulated parties, the repo's real genesis rules

**AI role-play experiment — not a real multi-party ceremony, no security guarantee.**

**Status:** rehearsal only, written 2026-12-04 under the owner-authorised AI-only experiment
([`docs/EXPERIMENT-AI-ONLY.md`](../EXPERIMENT-AI-ONLY.md), D20). The real ceremony (PLAN E-3) is still blocked on
three independent parties and a place to meet ([`docs/BLOCKED.md`](../BLOCKED.md)); the launch-parameters decision
(D22) is unwritten. This page and
[`genesis_ceremony.py`](../../experiments/ai_only/genesis_ceremony.py) are the deterministic part of a ceremony that
can exist before those people do. Nothing here activates a network, changes a consensus rule, or touches the node.

## What the repository's genesis construction actually is

The rehearsal is only meaningful if it uses the rules the repository ships. The current construction
([`docs/CONSENSUS-SPEC.md`](../CONSENSUS-SPEC.md) section 4) is:

```
seed              RADIX_GENESIS_SEED or b"radix-testnet-genesis-v1"
burned_key(i)     SHAKE256(b"radix/genesis/key/" || ascii("v1") || 0x00 || seed || u32le(i))
                  -> 2048 bytes, k=4 polynomials of d=128 coefficients reduced modulo q=4294966337
allocation        [(burned_key(0), 4000 atoms)]                    # burned: no secret exists
anchor            SHA256(b"radix/genesis/v1" || canonical_allocation)
commitment        SHA256(b"radix/genesis/v1" || ascii(version) || 0x00 || canonical_allocation)
header            130-byte versioned header: u16le protocol version, height 0, previous 32 zero bytes,
                  anchor, nonce 0, GENESIS_TIME=1700000000, GENESIS_TARGET=2^50, empty coinbase,
                  empty-set transaction root, empty state root
genesis hash      SHA256(header)
```

At launch, `RADIX_GENESIS_SEED` must be a secret the operator holds instead of the public testnet phrase
([`docs/GENESIS.md`](../GENESIS.md)); the *allocation* and the hash are published, because that is what a third party
can reproduce.

The script re-implements this derivation *from the specification* using only the standard library, then
**conformity-checks itself against the repo's own record**: the published seed, genesis version, lattice parameters and
header constants from [`docs/GENESIS-HASH.md`](../GENESIS-HASH.md) go through the same functions as the rehearsal, and
must reproduce the published current testnet genesis
`1101e0d5fe6b6e825d1b0982a049bbfec94acbd6ebedaaffb49d5771fbaefa98` (anchor `dcea17a2…`, commitment `b52a646f…`).
They do: the rehearsal uses the real rules, not a resemblance of them.

## The ceremony design, as rehearsed

**Roles.** Parties A, B and C each hold one high-entropy contribution secret; the chair/verifier, played by the
script, records commitments, checks reveals, combines contributions and derives the candidate; a reproducer/observer
re-runs the script or verifies the candidate from its published allocation. In a real ceremony the parties are people
on separate machines, and the chair is a process everyone can run, not a person to trust.

**Commit phase.** Party `P` computes `contribution_P = SHA256(contribution-domain || P || 0x00 || secret_P)` and
publishes `commitment_P = SHA256(commit-domain || P || 0x00 || contribution_P)` before any reveal. The commitment binds
the later reveal: after seeing every other party's commitment, a party cannot change its contribution without the
opening failing. The simulated secrets live in the script so the rehearsal is reproducible; a real ceremony must use
fresh secrets never committed to a repository.

**Reveal and combine.** Each party reveals its contribution; the chair re-opens every commitment and refuses on a
mismatch. The launch seed is

```
SHA256(b"radix/genesis/ceremony/combine/v1" || for P in canonical order: P || u32le(len(contribution_P)) || contribution_P)
```

Contributions are sorted by party id, so **reveal order cannot change the result**; the seed depends on the set of
contributions, not on who spoke first, and the script checks all six permutations. Two parties revealing identical
bytes is refused (exit 4): that is one party playing two roles or a replay, and in both cases "three independent
contributions" is false.

**Transcript.** The publishable transcript records the commitments, verified reveal fingerprints, a seed fingerprint
and a transcript digest. It does **not** record raw contributions or the seed. That models the repository's launch
rule — publish the allocation, keep the seed private — and makes the limit visible: a public transcript binds the
ceremony but lets a stranger re-derive only the published allocation. The candidate is an exception only because its
rehearsal secrets are public.

**Verification.** The run proves, as RESULT lines: three parties present and committed; every reveal opens its
commitment; changing any one contribution changes the candidate (all three are used); the same inputs give identical
bytes in one process and in a separate interpreter; all six reveal orders agree; the candidate re-derives from its
published allocation with no seed; the documented testnet genesis reproduces; the candidate is a different identity.

**Failure modes, fail-closed.** A partial ceremony must never produce a candidate: a seed some parties did not
contribute to is a different chain. The script refuses, and the pure functions raise the same codes:

| injected failure | result | exit code |
|---|---|---|
| one party never commits (`--absent-party`) | refused: no candidate | 3 |
| one party commits then aborts (`--abort-party`) | refused: no candidate | 3 |
| two parties reveal the same contribution (`--duplicate-contribution`) | refused | 4 |
| a reveal does not open its commitment (`--tamper-party`) | refused | 5 |
| record unreadable, or bad arguments | tool error | 2 |
| a rehearsal check (reproducibility/conformity) fails | FAIL, not a silent pass | 1 |

## Current testnet genesis vs the launch-parameter candidate

The run prints two explicitly separated identities. They are **not interchangeable**:

| | current testnet genesis | launch-parameter rehearsal candidate |
|---|---|---|
| genesis hash | `1101e0d5fe6b6e825d1b0982a049bbfec94acbd6ebedaaffb49d5771fbaefa98` | `e9e0674114d9735cde80dcfe0ff841e368de3d1f1670fdddf6226dabb8ff2224` |
| network magic | `radix-testnet-v1` (documented) | `radix-launch-rehearsal-v1` (placeholder, not in the header) |
| seed source | published testnet phrase | three public rehearsal contributions |
| protocol version / time / target / value | 3 / 1700000000 / 2^50 / 4000 atoms | same (the ceremony supplies the seed, nothing else) |
| status | published identity; conformity-checked | dry run; NOT published, NOT a launch |

The candidate reuses every documented constant, so the *only* varied input is the seed. If D22 changes the protocol
version or genesis time, pass `--protocol-version`/`--genesis-time`; the pins and tests must then be updated
deliberately — it is a network-identity change.

## Exact commands and results (measured on the machine that ran this)

```powershell
python experiments/ai_only/genesis_ceremony.py                    # exit 0, full report
python experiments/ai_only/genesis_ceremony.py --json             # machine-readable report, 25 checks
python -m pytest -q tests/test_ai_only_genesis_rehearsal.py -o addopts=""
```

Measured: the full run (including the separate-interpreter replay and the four refusal replays) took **3.2–4.7 s**
across runs; with `--no-cross-process` it took **1.2 s**. The test file: **17 passed** (5.5–6.7 s across runs), exit 0.
Selected output from the happy path:

```text
RESULT candidate.genesis_hash=e9e0674114d9735cde80dcfe0ff841e368de3d1f1670fdddf6226dabb8ff2224
RESULT current_testnet.genesis_hash=1101e0d5fe6b6e825d1b0982a049bbfec94acbd6ebedaaffb49d5771fbaefa98
RESULT seed.fingerprint=2061820153ffe2d608c0ae6860e6ad76cba7ffc1db9d71adc20a34ea7e19f77b
RESULT transcript.digest=086f2a46b865da53dc1d50a7ca08ba5f2a3e9ec3dd0555393a4ffdf8b85cfb7d
RESULT burn_key.sha256=83e34ce28d02df3aa45d7908d086a3b12ff13d3b6d67564c16fdc50809a1e2cf
RESULT reproducibility.same_inputs=PASS
RESULT reproducibility.order_invariance=PASS
RESULT reproducibility.from_published_allocation=PASS
RESULT reproducibility.cross_process=PASS
RESULT conformity.current_testnet=PASS
RESULT conformity.candidate_is_distinct=PASS
RESULT overall=PASS
```

The refusal paths were also run as real processes: `--absent-party C` → exit 3 (`party-absent`),
`--abort-party B` → exit 3 (`party-aborted`), `--duplicate-contribution` → exit 4 (`duplicate-contribution`),
`--tamper-party A` → exit 5 (`commitment-mismatch`). The happy-path run additionally spawns a child interpreter and
checks the same fingerprint and those four exit codes, so one command demonstrates the refusals instead of asserting
them.

## What this establishes — and what it cannot

**Establishes.** The ceremony's arithmetic and transcript discipline are deterministic and testable; the same
functions reproduce the repo's published testnet genesis; contributions cannot be reordered, omitted or duplicated
without a refusal or a different hash; the candidate is checkable from its published allocation alone; refusals are
fail-closed with stable exit codes; the script imports only the standard library and touches no consensus code.

**Does not establish.** The "three parties" are three constant byte strings in one interpreter. There is no
independence, no air gap, no witness, no independent implementation, no signed announcement, and no third-party
reproduction. The rehearsal contributions are published in the script, so the rehearsal seed is public by construction
and proves nothing about secrecy. It does not prove the seed was generated this way in reality, that the allocation is
intended or audited, or that a candidate hash is safe to announce. A hash reproducible on the machine that produced it
has not been reproduced by anyone else — the same distinction [`docs/GENESIS-HASH.md`](../GENESIS-HASH.md) makes for
the testnet value.

## Rehearsal versus a real air-gapped ceremony

| dimension | this rehearsal | a real E-3 ceremony |
|---|---|---|
| parties | three deterministic secrets, one process, one author | three independent humans/organisations, separate machines, independent entropy |
| transport | function arguments | air-gapped exchange of media, witnessed and sealed |
| abort policy | refuse and produce nothing | written policy: who may abort, how a selective abort is attributed, how many retries are allowed |
| independence evidence | none possible | statements, signatures and publicly reported machine/commit/date |
| seed secrecy | published rehearsal constants | secrets held offline; allocation and hash published, seed never |
| verification | this script, plus the repo's existing checks | an implementation written independently from the spec by someone else |
| publication | this repository | announcement outside the repository, owner-signed, so a value cannot be changed retroactively |

One gap deserves its own line: commit-reveal prevents a party from *choosing* the seed after seeing others' commits,
but the last revealer can still compute the outcome and abort — a veto, not a bias. The rehearsal models the veto
(exit 3); what a real abort policy should do belongs to E-3's ceremony design.

## The launch-parameters decision that remains (D22)

This rehearsal does not decide D22. Under D20, D22 is recorded only after the genesis rehearsal and the release/ops
report, and none of these points is settled here:

1. **Network name and magic** — `radix-launch-rehearsal-v1` is a placeholder; the header does not commit to it, so it
   does not move the hash.
2. **Seed provenance shape.** The repo's rule is "launch must set a secret seed, publish the allocation". A fully
   public seed ceremony (RANDAO-style) would make the allocation publicly reproducible but conflicts with that rule; a
   sealed ceremony (contributions revealed only to notaries, public transcript carrying commitments and fingerprints)
   keeps the rule but makes seed provenance a trust claim. The rehearsal is compatible with the sealed shape and can
   rehearse either — choosing one is D22's job.
3. **The genesis inputs** — protocol version at launch (currently 3), genesis time and target, genesis version,
   allocation value, and whether the burn remains. Any change re-derives the candidate; the test pins fail loudly if
   the documented rules move.
4. **Activation gate** — the published expected hash (`RADIX_EXPECTED_GENESIS_HASH`), who announces it, through what
   channel, and when an operator may start.
5. **Ceremony participation** — who the three independent parties are, how their independence is evidenced, and what
   makes the ceremony reproducible by a fourth party.

Until D22 exists, the launch-parameter candidate on this page is a rehearsal number and nothing more.

## Bottom line

The repository can rehearse the *deterministic* half of a genesis ceremony today: real rules, real hashes, real
refusals, reproducible across processes and orders. It cannot manufacture the people, the independence or the air gap
that make a ceremony meaningful. That gap is what E-3 records as blocked.

**AI role-play experiment — not a real multi-party ceremony, no security guarantee.**
