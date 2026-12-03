# Status — 2026-12-03

**One line:** value can no longer be forged — a spend must be backed by a real note of exactly the value it claims,
and a forgery is refused by the real verifier in both implementations. The chain now syncs, the node survives a long
run, and a legal-timestamp attack that could have let a 10% miner inflate the block rate has been found and fixed
before launch. What is still missing is not code; it is **review**.

> Research prototype. No audit, no security claim, no value, not a currency.

## What changed since 2026-11-09

The previous status said the netowrk was "a network that has more than one node" short. That is no longer the shape
of the gap.

| Item | Then (2026-11-09) | Now |
|---|---|---|
| **Value binding** | amounts carried in the clear, no binding | **A spend is bound to a real note of its declared value** (P0-1). The forgery is refused by the real verifier in BOTH implementations, and the regression test is proved load-bearing by mutation. |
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
2. **No estimator run has been done**, so no security level may be claimed. `docs/ESTIMATOR.md` records what blocks
   it: at `ord_256(q) = 4` the published module-LWE estimator does not apply directly.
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

## Pointers

| Document | What |
|---|---|
| `PLAN.md` | Every task, what is done, what is blocked on what |
| `docs/VALUE-BINDING.md` | **The one document a reviewer should read** |
| `docs/DECISIONS.md` | Every architecture decision, with reasoning |
| `docs/P0-REGRESSION-AUDIT.md` | Which security tests actually fail without their fix |
| `PLAN.md` | 85 of 160 items closed; the rest are blocked on people, hardware or wall clock |
| `../docs/README.md` | The documentation index |
