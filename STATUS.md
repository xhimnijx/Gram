# Status — 2026-12-03

**One line:** the money is no longer forgeable, and three adversarial reviews say what that does **not** buy. The broken value-binding construction was replaced by a class-row statement that admits no witness for a key the ledger does not record at the declared value; the forgery that minted 999,999,999 atoms from a 1-atom note can no longer be built or verified, and the honest path still works end to end. The same day's reviews found a **critical** defect elsewhere -- the Rust prover's mask seed was passed on the command line and a captured seed recovers the spend secret (fixed), the Rust/Python differential suite had been dead for the whole P0-1b change (fixed), and the estimator was pricing a superseded matrix (re-run: 2^153.9, not 2^154.8). What the reviews also made impossible to keep saying: **the effective anonymity set is not 1,024** -- it is the number of ring members whose note holds the declared value, which is public (`docs/ANONYMITY.md`). See `docs/REVIEWS-2026-12-03.md`.

> Research prototype. No audit, no security claim, no value, not a currency.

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

**What is claimed:** a spend cannot invent value. A verifier derives a key from the public shift and the declared
amount, and checks the signature against it. The soundness argument is **inhomogeneous module-SIS over
`R_q = Z_q[X]/(X^128+1)`**.

**What that claim rests on, and this is the honest part:**

1. **It is a construction invented for this project**, not a transcription of a published scheme. Everything else in
   the system is a careful port of SMILE (ePrint 2021/564). This one piece is original, and **nobody has reviewed
   it.** It is written up in `docs/VALUE-BINDING.md`, and it is the single highest-risk thing here.
2. **The estimator has been run** (commit `67e4e7d`, reproduced to the bit on 2026-12-03): relation A is
   **2^158.0** classical, and the binding relation B0 -- the weakest, and the one that matters -- is **2^153.9**
   classical / 2^179.5 MATZOV, with a +/-15-bit band. It bounds **generic** lattice attacks only: at
   `ord_256(q) = 4` the ring is partially split and the estimator does not model that structure (C-17). Evidence:
   `docs/ESTIMATOR.md` and `docs/vectors/estimator-sis.json`.
3. **Amounts are public** (D9). Hiding the value of a transaction was investigated and does not work at these
   parameters, because `R_q` decomposes into 32 independent slots and every provable relation is a product of
   per-slot constraint sets. Hiding *who paid whom* does work.

## What is implemented and tested

- **2,300+ automated tests** on the push gate, plus a nightly real-crypto suite.
- **~90 Rust tests**, including a byte-identical differential oracle for the set matrix.
- **Two implementations that verify each other's proofs**, in both directions. That cross-check has caught defects
  neither implementation's own tests found.
- **A mutation audit** (`docs/P0-REGRESSION-AUDIT.md`) that reverts each security fix and checks its regression test
  actually fails. It found **three claimed evidence lines that were not load-bearing**; all three are now covered.

## What is honestly not done

- **Not audited.** Two informal reviews found four real defects. That is not an audit, and the audit is the single
  outstanding item that no amount of work here substitutes for.
- **The value binding is unreviewed** (above). This is the most important line in this document.
- **A phone has never run the prover.** The memory floor is measured at 24.3 MiB, which fits with a 42x margin, and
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

- **C-3, T-9, W-11, T-10** -- independent audits and pen tests. Need firms and budget.
- **C-5, G-2** -- written soundness proofs reviewed by an external cryptographer. The value binding is a
  construction invented for this project and nobody has reviewed it. This is the largest remaining risk.
- **F-1, F-6, W-9** -- a phone has never run the prover. Memory fits with a 42x margin and the CPU multiplier is
  sourced, but every phone figure is a projection.
- **F-7, T-5, T-7** -- 24-hour and multi-week soaks, and a public testnet. Wall clock, not work.
- **N-5, F-4, G-5** -- 50-node and 100-node networks. Every network test here is loopback in one process.
- **E-3, E-4, E-5, E-6, E-7, X-1, X-5** -- ceremony, legal, governance, exchanges, named owners, comms. People.
- **O-5, O-6** -- rehearsals "by someone who did not write it", an on-call rota and a bug bounty.
- **P0-7 and M1** -- P0-7's 10^9 conservation clause is **deliberately unsatisfiable** (an accounting identity
  cannot catch a balanced lie, which is why value binding exists), so M1 can never close while it depends on it.
  That needs an owner decision, not code.

## Pointers

| Document | What |
|---|---|
| `PLAN.md` | Every task, what is done, what is blocked on what |
| `docs/VALUE-BINDING.md` | **The one document a reviewer should read** |
| `docs/DECISIONS.md` | Every architecture decision, with reasoning |
| `docs/P0-REGRESSION-AUDIT.md` | Which security tests actually fail without their fix |
| `PLAN.md` | 93 of 160 items closed; the rest are blocked on people, hardware or wall clock |
| `../docs/README.md` | The documentation index |
