# Status — 2026-12-04

**One line:** the money is no longer forgeable, the value binding is a class-row statement rather than a
public shift, and several adversarial reviews say what that does **not** buy. The live plan state and the
exact blockers are in [`PLAN.md`](PLAN.md) and [`docs/BLOCKED.md`](docs/BLOCKED.md).

> Research prototype. No audit, no security claim, no value, not a currency.

## 2026-12-04 (later): the Confidential V2 design review came back

An independent cryptographer reviewed the V2 design (`AUDIT-BRIEF-V2.md`). **The verdict is not a claim:**
the design is not dead, but nothing in it supports a coin-binding, value-binding, confidentiality or
anonymity claim as written. Decisive findings, all reproducible: off-slot amounts are accepted by the real
prover (A3); the pad can be chosen to reveal the index (D1); the `c*`-scaled extraction cannot close inside
the CB-1 margin (A2/A11); A6 is not written and its draft kills a `2^-120` claim (C1/C2). Write-ups:
[the review](docs/AUDITS/2026-12-04-confidential-v2-design-review.md), [A11 analysis](docs/CONFIDENTIAL-V2-A11-ANALYSIS.md),
[A9 composition](docs/CONFIDENTIAL-V2-A9-COMPOSITION.md), [A6 draft](docs/ALPHA-SLOTS-V2.md).

**What changed in response:** canonical amount relations are now implemented in the toy statement (with
negatives); the empty-coinbase mint identity and figures are fixed; D16 is retracted in DECISIONS; CB-1 is
restated as an M-SIS-style problem; ZK/design/assumption figures are the adopted ones; pad freshness is a
normative wallet rule with tests; and the fork plan withdraws a mechanism it could not enforce. PLAN
C-25..C-33 track what remains. **No V2 claim is made and the shipped protocol is unchanged.**

**Round 2 (same day): the remediation was reviewed too.** A second independent review attacked the fixes and
recommended **pausing the route-(i) claim track**: A11's exactness gap is structural, the canonical-output equation
E7 was wrong (fixed), the A6 budget is ≈2^-119.5 under the mandatory range-all-four shape (no 2^-120), and the
tree had not converged on one statement (C-1 is now adopted, DECISIONS D18). Record:
[round 2](docs/AUDITS/2026-12-04-confidential-v2-design-review-round2.md).

**D17 is decided (owner-delegated, 2026-12-04): option (b).** Route (i) continues as an **explicitly unclaimed**
prototype. No claim track; the prerequisites are the round-2 mechanical fixes, the scaled-down CB-1 experiment,
and the C-2 estimator pricing, followed by a new independent review before any revised claim level. Route (ii)
is the costed fallback if the evidence says route (i) cannot claim. **The prerequisites are now done**
(scaled CB-1 experiment + C-2 pricing): the CB-1 experiment neither falsifies nor supports CB-1 at V2, and the
C-1 mask's generic-SIS estimate is **2^122.06** classical — 5.9 bits below 2^128 — so **route (i) cannot claim
128 bits**; it continues only as an unclaimed prototype. **Route (ii) is now costed and not chosen (D19):** it cannot support a 128-bit claim on today's evidence
(ceiling ≈2^-121.66 under unpriced assumptions, 2^-113.66 at [25]'s own parameters; the fully-splitting modulus
destroys SMILE's extraction theorem; the 1,024 ring is off the `l=128` ladder; 16–30 months plus a budget
renegotiation). **The V2 claim track is stopped.** Route (i) remains an explicitly unclaimed prototype; the
bounded no-code feasibility package is described but not authorised. See `docs/DECISIONS.md` D17/D19 and
`docs/ROUTE-II-COSTING.md`.

## AI-only experiment (2026-12-04, owner-authorised, D20)

The owner asked the AI to take every role and drive the project toward a mainnet-candidate launch on the
assumption that its own analyses are correct — the capability experiment this project exists for. Contract:
[`docs/EXPERIMENT-AI-ONLY.md`](docs/EXPERIMENT-AI-ONLY.md). All deliverables (auditor, cryptographer/claim-level,
legal, genesis rehearsal, release/ops) are labelled AI role-play: **no third-party audit, no security guarantee,
no value**. Claim upgrades require recorded D21; launch parameters require D22. Nothing here changes the
published limitations.

**AI-only experiment package (2026-12-04):** all five role reports, the genesis rehearsal (17 tests) and the
[launch-readiness review](docs/experiment/LAUNCH-READINESS-REVIEW.md) are in. **D21** records the published
claim level: **≥121-bit soundness for P0-1b under A1–A7 with the F1 floor (121–124 band, not 128); public
amounts; anonymity n_V; no confidentiality claim; unaudited, C-3 required.** **D22** defines "launch" for the
experiment as a monitored, value-free research network; the rehearsal genesis is not adopted and the mainnet
gate stays closed. **No value launch is approved.**

## What changed since 2026-11-09

The previous status said the netowrk was "a network that has more than one node" short. That is no longer the shape
of the gap.

| Item | Then (2026-11-09) | Now |
|---|---|---|
| **Value binding** | amounts carried in the clear, no binding | **Fixed 2026-12-03, unreviewed.** P0-1's first construction was broken by an independent review and reproduced here (999,999,999 atoms from a 1-atom note, supply still `consistent: true`). It is replaced by P0-1b: the proved matrix is `[A; A'; 0]`, each ring member carries a value class on the zero row, and a member the ledger does not record at the declared value has **no witness at all**. The forgery no longer builds or verifies in either implementation; the honest path works end to end. **Caveat, not hidden:** the extraction argument is unreviewed, and the effective anonymity set is `n_V`, not 1,024 (`docs/ANONYMITY.md`). |
| **Difficulty** | LWMA, assumed sound | **A time-warp defect was found in the SPEC** (not the code) and fixed as a hard fork (D13). Legal timestamps could drive the target to `MAX_TARGET` in 14 blocks; a 10% miner held it there at ~112x the honest block rate. Now refused by two guards that were BOTH necessary. |
| **Sync** | a chain older than ~1.67 days could not join | **Fixed**: 300 blocks in 3.10 s, peak frame 1.16 MiB (was 4.35 GiB for a 300-block sync). |
| **Node lifetime** | ~97 days before resource exhaustion | **Fixed**: save is flat at 11 ms across a 20x size range; disk writes 244 MB/day instead of 17.76 TiB/day. |
| **Network** | one node, localhost | P2P with a hybrid X25519 + ML-KEM-768 handshake and **AES-256-GCM frames**; gossip; headers-first sync; **bootstrap with a measured eclipse defence**; peer scoring and banning with an RSS-bounded memory limit. |
| **Prover speed** | 496 ms prove, 110 ms verify | **227.8 ms prove, 60.4 ms verify** — the set matrix moved to the slot domain, byte-identical, 2.86x on the stage that was 54.8% of a proof. |
| **Wallets** | hardcoded seed | OS keystore (DPAPI), **signing outside the node process**, watch keys, replace-by-fee, multi-input. |
| **Merchants** | none | Webhooks with **reorg compensation** — a confirmed payment that is later reorged out produces a compensating event naming the confirmation it undoes. |
| **Monitoring** | a text log | metrics, alerts, dashboards — see `docs/O-4-MONITORING.md`. |
| **Milestone** | — | **M0 "Safe to demo" is MET**: no known path to mint coins without a valid proof on a peer-connected node. |

## The security position, stated precisely

**What is claimed:** a spend cannot invent value. The proved matrix has a **zero row**, and every ring member
carries a constant class component on it: `0` if the anchor ledger records that key at the declared value, `1`
otherwise. SMILE's extraction gives the relaxed relation `A_ext · s* = c* · E_ι`; on the zero row
this is `0 = c* · b_ι`, and a constant `b_ι = 1` forces `c* = 0`, which the extractor excludes.
The soundness argument is written in [`docs/SOUNDNESS-PROOFS.md`](docs/SOUNDNESS-PROOFS.md).

**What that claim rests on, and this is the honest part:**

1. **It is a construction invented for this project**, not a transcription of a published scheme. Everything else
   in the system is a careful port of SMILE (ePrint 2021/564). This one piece is original, and **nobody outside
   the project has reviewed it.** It is written up in `docs/SOUNDNESS-PROOFS.md` (assumptions, lemmas, and the
   eight things it does not prove); `docs/VALUE-BINDING.md` is the superseded record of the retired shift.
2. **The estimator has been run** (commit `67e4e7d`, reproduced to the bit on 2026-12-03): relation A is
   **2^158.0** classical, and the binding relation B0 -- the weakest, and the one that matters -- is **2^153.9**
   classical / 2^179.5 MATZOV, with a +/-15-bit band. It bounds **generic** lattice attacks only: at
   `ord_256(q) = 4` the ring is partially split and the estimator does not model that structure (C-17). Evidence:
   `docs/ESTIMATOR.md` and `docs/vectors/estimator-sis.json`.
3. **Amounts are public** (D9, with its 2026-12-04 correction note). The paper's coefficient-domain encoding is
   inexpressible in this relation class, and the in-system prototype is conditional and over the operative wire
   budget; that is a scope-and-cost decision, not a proof that no construction exists. Hiding *who received*
   does work, within the `n_V` effective anonymity set.

## What is implemented and tested

- **2,600+ collected checks** (about 2,470 on the push gate), plus a nightly real-crypto suite.
- **~90 Rust tests**, including a byte-identical differential oracle for the set matrix.
- **Two implementations that verify each other's proofs**, in both directions. That cross-check has caught defects
  neither implementation's own tests found.
- **A mutation audit** (`docs/P0-REGRESSION-AUDIT.md`) that reverts each security fix and checks its regression test
  actually fails. It found **three claimed evidence lines that were not load-bearing**; all three are now covered.

## What is honestly not done

- **Not audited.** Two informal reviews found four real defects. That is not an audit, and the audit is the single
  outstanding item that no amount of work here substitutes for.
- **The value binding is unreviewed** (above). This is the most important line in this document.
- **A phone has never run the prover.** The memory floor is measured at 28.5 MiB, which fits with a 36x margin, and
  the CPU multiplier is sourced — but every phone figure is a projection.
- **No 24-hour soak, let alone four weeks.** The harness exists and refuses to report PASS below 86,400 s; the
  longest run so far is 45 minutes (3.12%), verdict `INCOMPLETE_SHORTENED`.
- **No public testnet, no stagenet, no second machine.** Every network test runs as loopback listeners in one
  process, and the docs say so each time.
- **The launch gate is closed**, and a mainnet node now refuses to start while it is.

## The launch gate

`radix_core/launch.py` refuses to open. `RADIX_NETWORK=mainnet` makes the node check it at startup and **refuse to
start**, naming every reason. The import is lazy, so a testnet node never loads the module.

Opening it requires Ed25519 attestations from independent reviewers over an exact parameter hash. There is no flag or
environment variable that bypasses it.

## What the last two days actually changed

Four things were found by MEASURING rather than by a failing test, and each changed a claim:

1. **A consensus vulnerability in the difficulty rule.** Legal timestamps could drive the target to `MAX_TARGET` in
   14 blocks, letting a 10% miner hold it there at ~112x the honest rate. The CODE was a faithful implementation of
   the SPEC; the spec was wrong. Fixed as a hard fork (D13) with two guards that were **both** necessary -- sanitise
   only still collapses, clamp only still collapses.
2. **A denial of service in the frame decoder.** One peer message could make the node build an object graph **25x**
   its wire size -- a 16 MiB message peaked at 400 MiB. Now bounded at a stated 64 MiB, proved by sampling a child
   process's RSS rather than by reading code.
3. **A 100x mislabel in the wallet UI and a decision record that described a different monetary policy from the one
   it ratified.** The wallet showed raw atoms labelled "units"; D8 said the cap was in units, the reward was 1.0
   unit and the tail was perpetual, when the code says atoms, a decaying 2,000-atom reward and an emission that
   ENDS. Both corrected rather than quietly kept.
4. **Four real security defects** in secret handling (a 0755 data directory, the Rust prover child inheriting the
   passphrase through its environment, the prove request written 0644, and a world-readable passphrase file that only
   warned). All four fixed with pinned tests.

And one class of defect recurred five times: **a claim that was copied rather than derived.** The chain-growth
table, the proof-size formula, a decision record's numbers, a release smoke test that cannot pass, and an estimator
document that contradicted itself. The standing rule that came out of it: a number in a document must name the
command that produced it, or it is a rumour.

## What is still open, and why

The live list with the exact unblocking condition is [`docs/BLOCKED.md`](docs/BLOCKED.md) section by section. The short
version:

- **External people:** C-3/C-4 (audits), C-5 (external review of the soundness proofs), T-9/T-10/W-11 (security audit and
  pen tests), C-14 (the transport is implemented but not audited), C-2 (the estimator is committed and needs an audit to
  cite it).
- **Reopened because their own done-when was unmet:** **C-13** (needs a declared target device or an owner-signed budget
  renegotiation), **C-17** (the full automorphism group was not computed; the 8-bit bound rests on an unproven premise),
  **C-1** (the value-binding construction was delivered by P0-1b, but the confidential-amount research question was
  resolved negatively, not delivered — the owner must restate which done-when the tick means).
- **Owner decisions:** C-10 (accept the measured rejection-sampling timing channel, or pay ~3-4x proving time for
  constant work), W-2 (one-time addressing for mining rewards needs a hard fork), A-4 (client-side signing as a light
  wallet).
- **Hardware and wall clock:** F-1/F-6/W-9 (a phone), F-7/T-5/T-7 (soaks and a public testnet), N-5/F-4/G-5 (real
  multi-machine networks).
- **Deliberately unsatisfiable:** P0-7's 10^9 conservation clause (an accounting identity cannot catch a balanced lie,
  which is why value binding exists), so M1 stays open while it depends on it; that needs an owner decision.

## Pointers

| Document | What |
|---|---|
| `PLAN.md` | Every task, what is done, what is blocked on what |
| `docs/SOUNDNESS-PROOFS.md` | **The one document a reviewer should read** |
| `docs/VALUE-BINDING.md` | The superseded record of the retired public-shift construction (kept for history) |
| `docs/DECISIONS.md` | Every architecture decision, with reasoning |
| `docs/P0-REGRESSION-AUDIT.md` | Which security tests actually fail without their fix |
| `PLAN.md` | 97 of 154 tracked items closed (plus 6 milestones, 1 met); each open item's blocker is stated in `docs/BLOCKED.md` |
| `../docs/README.md` | The documentation index |
