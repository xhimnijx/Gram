# Hard forks and emergency response

**Item:** X-7. **Status:** published. **Date:** 2026-12-03. **Published before genesis:** yes —
there is no launched network, and PLAN X-2's independent reproduction of the published genesis hash
has not happened.

This document says what this project does when the consensus rules must change, who is allowed to
decide that, and what the emergency path is. It is not a governance framework, because there is no
governance body; it is the procedure one owner and one maintainer follow, written down before it is
needed rather than during an incident.

Every claim in the process sections is marked **EXERCISED** or **NOT EXERCISED**. The worked example
is D13 — a real consensus vulnerability found, fixed, and shipped as a hard fork with a new genesis
identity — and it is the evidence that the process works. The places D13 did **not** exercise
are listed with it, because a process that has only ever run on one machine has not tested the
people part.

> **Research prototype. No value, no security claim, not a currency.** A fork of a prototype is a
> change to software, not a rescue of a network — there is no network yet.

---

## 1. Hard fork vs soft change

The distinction is not about how severe the bug is. It is about **compatibility**: what an old node
does with a new block.

| | Soft change | Hard fork |
|---|---|---|
| **Validation** | Old and new builds accept the same blocks and transactions. Nothing a block hash commits to changes. | A new block is invalid to an old build, or an old block is invalid to the new build. |
| **Hash inputs** | Unchanged (protocol version, genesis version/seed/allocation, header layout, envelope format). | At least one changes, or a rule change makes accepted blocks invalid. |
| **Examples** | display/units (E-8), RPC additive fields, logging, relay policy, docs, a storage feature that validates identically in both modes (D12 pruning: archival and pruned nodes give the same verdict) | `PROTOCOL_VERSION` change (D13), envelope version change, `STATE_VERSION` change that refuses the old file, a genesis input change, a new validation rule |
| **Upgrade** | node-by-node; mixed versions interoperate | every node must upgrade together; mixed versions are split |
| **Needs the process below?** | no, but the release still follows [`RELEASING.md`](RELEASING.md) | yes |

**The authoritative test is [`ABORT-PLAN.md`](ABORT-PLAN.md) §2.3**, and this document does not
redefine it:

> **Does the fix change any input that a block hash commits to** — the protocol version (header field
> 0), the genesis version, the genesis seed/allocation, the header layout — **or does it change a
> consensus rule such that already-accepted blocks are invalid?**
>
> * **No → STOP-AND-FIX.** Same genesis; fix the node, restore a verified snapshot.
> * **Yes → NEW GENESIS / hard fork.** The network identity is no longer the published one. This is
>   a supersession, not a rollback, and it is never done under time pressure.

Two things this chain's design makes unavoidable, and they are why the test is written the way it is:

1. **The block protocol version is the first field of the header** (`Block.header()`,
   `radix_testnet/chain.py`). Changing it changes every block hash, including block zero. There is
   no way to change it "just for new blocks" — genesis is built with the current version.
2. **A rule change is a hard fork by construction here**, because there is no mechanism for
   activating a new rule on nodes that do not know it (§3). "Soft fork" in the Bitcoin sense — old
   nodes accept new blocks — is not a design tool this chain has. A tightening that old nodes do not
   enforce is still a split: they accept what the new nodes reject.

A **soft change** therefore covers exactly what cannot change the accepted set: display formatting,
additive RPC fields, logging, docs, and storage/pruning features proven to validate identically. When
in doubt, classify it as a hard fork and use this process; the cost of an unnecessary process is
time, and the cost of the other mistake is a split.

## 2. Who decides

**There is one person.** [`INCIDENT-RESPONSE.md`](INCIDENT-RESPONSE.md) says it plainly: there is no
on-call rota because there is one person, and the role assignments are one name repeated. That is the
honest shape of the decision authority, and this document does not invent a committee.

| Decision | Who | Basis |
|---|---|---|
| Halt mining, stop any node, rotate the RPC token, rotate a node key, publish a status update | **Incident lead, standing authority** — no mid-incident approval needed | [`INCIDENT-RESPONSE.md`](INCIDENT-RESPONSE.md), "Roles" |
| Declare a consensus defect / classify the incident | Incident lead (normally the owner) | [`ABORT-PLAN.md`](ABORT-PLAN.md) §4 |
| **Publish a new genesis (a new network identity)** | **Owner, in writing, deliberately** — never during the first 30 minutes | [`ABORT-PLAN.md`](ABORT-PLAN.md) §4; [`GENESIS-HASH.md`](GENESIS-HASH.md) "What to do when the genesis changes" |
| **Declare a chain invalid for other operators** | **Owner, in writing** | same |
| Promise compensation for value, or tell an exchange anything about balances | Owner, in writing; and no value-bearing network exists to compensate | same |
| Change a consensus rule (even one that is not a genesis change) | Owner, in a decision record (`docs/DECISIONS.md`) plus the normative spec change | D13 is the precedent |

**The limit that matters:** the standing authority in `INCIDENT-RESPONSE.md` is **HALT and CONTAIN
only**. Re-genesis and declaring other operators' chains invalid are *not* covered by it. Those are
owner decisions with a written record — the same class as the L-8 burn and D13 — and the incident
lead may be the same person, but the decision is recorded before it is acted on. If the owner is
unavailable, nobody else can make them; that is a standing gap, recorded in
[`ABORT-PLAN.md`](ABORT-PLAN.md) §4 so it is not discovered during the incident.

The decision record appended to the incident log (there is no incident tooling; a file beside the
data directory plus a commit is the durable form) records:

```text
time (UTC) | class (1a/1b/2/3/4) | evidence commands and their results | decision
(STOP-AND-FIX / NEW GENESIS) | who decided | what was published or announced | recovery
commands and measured results | verification results (identity + integrity + status tip)
```

## 3. The activation mechanism this chain actually has

There is **no on-chain signalling and no miner vote**. What exists is a set of compile-time gates,
each refused by name, plus one height-gated feature table. That list is the whole mechanism:

| Mechanism | Where | What it does | Exercised on a running network? |
|---|---|---|---|
| Block protocol version gate, **both directions** | `chain.PROTOCOL_VERSION` / `MIN_PROTOCOL_VERSION`, `check_version` | a block older or newer than this build is refused; a retired version is refused **by name with the reason** (`RETIRED_PROTOCOL_VERSIONS`) | **No network**; the logic is tested (`tests/test_testnet_versioning.py`) and D13 shipped it |
| Height-gated feature table | `chain.ACTIVATIONS` + `is_active(feature, height)` | a rule is inactive before a height and active from it. The only entry is `stealth-output` at height 1, i.e. live from the first block that can carry a transaction | **No network**; a chain run across an activation height is tested |
| Transaction envelope version | `chain.ENVELOPE_VERSION` | one accepted value; retired values refused by name | **No network**; tested |
| Persisted state schema | `store.STATE_VERSION` (10) | an older chain file is migrated only where the chain stays reproducible; since D13 a pre-10 chain is refused **by name**, and a newer file is refused | **No network**; tested (`tests/test_store_migrations.py`) |
| Genesis identity | `GENESIS_VERSION`, `GENESIS_SEED`, allocation, `docs/GENESIS-HASH.md`, `RADIX_EXPECTED_GENESIS_HASH` startup check, p2p genesis comparison | a node on a different block zero refuses to start (when the expectation is set) and refuses that peer (always) | **No network**; a local two-node refusal measured 0.01 s (ABORT-PLAN) |
| Weak-subjectivity finality | `chain.FINALITY_DEPTH = 100` | a chain conflicting at/below the finality depth is refused by a node policy | **No network**; tested |
| Code rollback path | `deploy/upgrade-node.sh`, `deploy/upgrade_checks.py` | restore the previous build and data, verified | **REHEARSED** on Linux/Docker only; see §5 |

**What does not exist, stated precisely:**

* **No activation-height mechanism for a *new* rule on a *running* network.** `ACTIVATIONS` is a
  height gate in code; adding an entry is a compile-time change every node must take, so it cannot
  activate a rule on a node that predates it. There is no scheduled future activation, no flag day
  mechanism, and no past activation to learn from.
* **No on-chain signalling** — no version bits, no coinbase signalling, no miner-majority vote, no
  activation transaction, no MTP-based activation.
* **No formal governance body** (E-6 is open), no foundation, no stewardship process, no vote of any
  kind.
* **No launched network.** There is a published genesis hash and a published superseded history, but
  no network other operators run on it.
* **No fork coordinator/tooling** beyond the scripts named here (§4, §6).
* **No announcement channel** (X-5 open), so operator communication in a fork cannot currently be
  performed, only described.
* **No undo journal.** Fork choice is most cumulative work and a deep reorg is a rebuild from
  genesis, not a rollback; there is no manual reorg command.

## 4. Required steps for a fork

Order matters; the first three are what keep a rule change from becoming an incident. The column
"exercised by D13" is the evidence for the process, not a claim that every step has been performed
on a live network.

| # | Step | What "done" means | Exercised by D13? |
|---|---|---|---|
| 1 | **Classify** with the §2.3 test | written classification: soft change vs hard fork, and why | **EXERCISED** — D13 changed header field 0, so every hash including genesis changed |
| 2 | **Decision record + normative spec** | owner-signed entry in [`DECISIONS.md`](DECISIONS.md) and the change stated normatively in [`CONSENSUS-SPEC.md`](CONSENSUS-SPEC.md) so a third party can implement it | **PARTIAL** — D13 is written and the spec is normative (§3, §5, §10, §11, §12, §15 note W); **the owner's signature on D13 is still outstanding** |
| 3 | **Version bump(s)** | the affected axes in [`RELEASING.md`](RELEASING.md) §2.2 bump; the old version is **retired by name**, not merely out of range | **EXERCISED twice** — `PROTOCOL_VERSION` **1 → 2 → 3**, `MIN_PROTOCOL_VERSION` 3, `RETIRED_PROTOCOL_VERSIONS = {1: reason, 2: reason}`, `STATE_VERSION` 9 → 10 |
| 4 | **Implementation + tests** | both guards/rule change implemented; a positive control (honest blocks still accepted) and negative controls for every refusal; the test fails when the fix is reverted | **EXERCISED** — both guards required (either alone reopens an attack), measured and pinned; the pre-D13 rule is kept in the reference as a labelled non-rule |
| 5 | **Regenerate the consensus vectors** | `experiments/consensus_vectors.py` regenerated, `docs/vectors/consensus-v1.json` committed, `python experiments/consensus_vectors.py --check` green, `tests/test_consensus_vectors.py` green; a new section pins the changed rule | **EXERCISED** — vectors regenerated with protocol version 2 and a `difficulty_guards` section |
| 6 | **Update the differential reference** | the independent reference implements the new rule; the differential harness is re-run; `docs/DIFFERENTIAL.md` still generates from the tests | **EXERCISED** — reference updated; the pre-D13 rule kept as `spec_next_target_pre_d13`; 9,201 histories, 0 disagreements |
| 7 | **Genesis publication, if the hash changes** | new hash derived (`scripts/genesis.py`), published as a **superseded-history entry plus a new current** in [`GENESIS-HASH.md`](GENESIS-HASH.md), `genesis.py check`, `genesis.py history`, `verify_genesis.py` and the publication tests green; old hash kept, never edited | **EXERCISED (tooling)** — `6945c9d5…` → `f48109e4…` recorded with the reason and date 2026-12-02; old hash kept in the history; `verify_genesis.py` re-derives it. **NOT EXERCISED:** third-party reproduction (X-2) |
| 8 | **Operator communication and reseat** | every operator is told the new `RADIX_EXPECTED_GENESIS_HASH`, reseats on a **new data directory**, and old chains are labelled as the superseded identity | **NOT EXERCISED** — there are no operators, no channel, and no status page (X-5) |
| 9 | **Rollback plan** | written before shipping; says what can be rolled back at which stage (§5); a hard fork that has run on a network generally cannot be rolled back | **EXERCISED as a decision, not as a rollback** — pre-D13 state is refused by name and pre-D13 block hashes are not reproducible; reverting the code would re-open the attack |
| 10 | **Release** | version axes stated in the release notes; the release follows [`RELEASING.md`](RELEASING.md); migrations are not promised | **PARTIAL** — the change is in the tree and every refusal is tested; whether a tagged release carried it is release history, not a claim of this document |

**Never**, under any step: edit the published genesis hash to match a node; hand-edit ledger state;
keep mining "to get past it"; delete the old hash from the publication; separate the two D13 guards
"for simplicity" (the measurement is that either alone reopens an attack); apply a consensus fix
after a chain has value without a value-reconciliation procedure (that procedure does not exist —
`ABORT-PLAN.md` §7).

## 5. The emergency path, with the measured timings

The emergency path is the abort plan's. Its rehearsal is local and single-node
([`ABORT-PLAN.md`](ABORT-PLAN.md)), and every timing below starts **when the operator begins**;
detection time is not measured or bounded, because there is no monitoring (O-4).

### 5.1 First: contain, then decide

1. **Establish what is true** — which nodes, what height, and run the checks **in each node's own
   environment**: `genesis.py preflight` answers "is this the published network?", `chain_tool.py
   check` answers "is this ledger internally consistent?". They are not the same question, and the
   rehearsal proved each passes the other's defect.
2. **Stop the bleeding** under standing authority: halt mining, rotate the RPC token (a file edit, no
   restart needed), stop any node whose wallet is in question. This is **HALT/CONTAIN**, not a rule
   change.
3. **Preserve evidence before fixing** — copy the data directory; a `chain_tool.py backup` of a wrong
   chain is evidence, not a recovery artefact.
4. **Classify** (§2.3) only after the evidence is in.
5. **Decide, in writing**, whether it is STOP-AND-FIX (same genesis) or NEW GENESIS (new identity).
   A re-genesis is an owner decision; it is never made while "the first 30 minutes" are still
   running.

### 5.2 Measured recovery times (local rehearsal, canonical run)

| Scenario | Detect → verified serving | What the number covers |
|---|---:|---|
| Class 1a, fresh wrong genesis | **3.97 s** | 1.49 s to the startup refusal, then reseat on a new directory and both checks |
| Class 1a′, a wrong-genesis chain already persisted | **4.28 s** (4.78 s with evidence capture) | the integrity check **passes** this chain; only the identity check sees it |
| Wrong-chain file replaces a good ledger; rollback from a verified snapshot | **5.44 s** | `--force` required because the tips differ; the refusal is part of the gate |
| Early-ledger corruption, same-tip rollback | **3.49 s** | no `--force`; the identity check **passes** the damaged ledger |
| Early-ledger corruption, restore from a copied snapshot | **5.21 s** | the same class, the other recovery path: restore the snapshot, verify, restart. Measured separately because the two paths fail differently |
| Two nodes on different block zero (p2p refusal) | **0.01 s** to the refusal | software only; the people part is unrehearsed |
| New-genesis tooling: a changed input is detected and explained; a seeded genesis is reproduced from its allocation | **2.71 s** + **0.22 s** + **0.19 s** | decision, publication edit, announcement and operator reseat are **NOT** in these numbers |

There is also the code-rollback path, which is a different thing and is rehearsed further:
[`REPRODUCIBILITY.md`](REPRODUCIBILITY.md) / [`PACKAGING.md`](PACKAGING.md) §7 measure an upgrade
at **5.19 s**, an automatic rollback of a deliberately broken release at **40.5 s**, and a manual
rollback at **3.54 s** on Linux/Docker. That is **rollback of a release**, not rollback of a fork:
it works when the release did not move a protocol/state/genesis axis; when it did, the old bytes are
not the old chain.

### 5.3 What "rollback" means at each stage

| Stage | Rollback is… | Evidence |
|---|---|---|
| A bad node build, same chain identity | code rollback with the rehearsed script; state preserved and verified | 3.54 s manual / 40.5 s automatic, Linux + Docker (O-9); Windows/macOS unrehearsed |
| A consensus fix that changes no hash input and invalidates no accepted block | STOP-AND-FIX: patch, restore/rewind from a verified snapshot | early-ledger rollback 3.51 s (local) |
| A hard fork already applied locally, no network | reseat a new data directory; old data is evidence | 3.97–5.63 s local |
| A hard fork on a launched, value-bearing network | **no in-protocol rollback exists.** Value reconciliation, compensation and a second auditor do not exist | NOT EXERCISED; needs T-8, E-4/E-5 and people |

## 6. Worked example: D13

The vulnerability and the fix are recorded in [`LWMA-REVIEW.md`](LWMA-REVIEW.md) D1/§10 and
[`DECISIONS.md`](DECISIONS.md) D13. This section walks the same history through the process above,
so the process is anchored in something that actually happened rather than in a diagram.

### 6.1 The finding

An independent review of the difficulty rule measured that **timestamps which break no rule**
collapse the target: every sixth block at `real_now + FUTURE_DRIFT`, the other five at
`median_time_past + 1`. Both timestamp rules pass, yet the target reached `MAX_TARGET` in **14
blocks**. A solo miner reached the simulation's 20,000-block cap in 10 hours; in a mixed chain a
**10% miner** held the target at `MAX_TARGET` — a mean of **16,207×** the equilibrium target and
roughly **112×** the honest block rate over two hours. The root cause was precise: the rule weighted
**raw** timestamp differences and floored a negative interval at 1 s *after* subtracting, so each
legal forward jump was charged in full, every time.

### 6.2 The process, step by step

| Step | What D13 did |
|---|---|
| **Classify** | Hard fork. The fix changes the difficulty *rule*, and it also bumps the block protocol version — header field 0 — so **every block hash on every chain, genesis included, changed**. It cannot be a stop-and-fix: a version-1 block and a version-2 block are not the same chain. |
| **Decision record + spec** | Written as D13 with the measurement, the two guards and an explicit list of what is *not* changed (base, clamps, slow start, integer arithmetic). The normative text is in `CONSENSUS-SPEC.md` §3, §5, §10, §11, §12, §15 note W. **The owner's signature is still required** for it to be a ratified protocol commitment; D13 says so in its own header, and this document repeats it rather than presenting a proposal as a decision. |
| **Version bump** | `PROTOCOL_VERSION` 1 → 2, `MIN_PROTOCOL_VERSION` 2, `RETIRED_PROTOCOL_VERSIONS` names **1** with the reason. `STATE_VERSION` 9 → 10; there is **no migration** — a v9 `chain.json` is refused at load by name. (D13 was the first worked example; P0-1b repeated it the next day — see §6.1.) |
| **Implementation + tests** | Two guards, both required: **monotone sanitisation** (`t_i := max(t_i, t_{i-1}+1)`) and a **per-solve clamp** to `[1, 6·T] = [1, 720] s`. Measured, either guard alone leaves an attack alive; together, the 1-in-6 attack peaks at **1.61×** genesis and never reaches `MAX_TARGET`, the alternating attack at **2.06×**, and the 10% mixed attacker holds the target at **0.68×** (the target hardens; the chain slows) instead of 16,207×. The single 86,400 s lie moves the target **1.110×** (was 2.000×). On honest histories where the guards cannot bind, the target trace is **bit-identical** to the old rule — the safety argument for a consensus fix. |
| **Vectors** | Regenerated: protocol version 2, changed genesis/header/hash vectors, and a new `difficulty_guards` section pinning the guards, the single-lie bound and the review's attack sequence (`docs/vectors/consensus-v1.json`, `tests/test_consensus_vectors.py`). |
| **Differential reference** | `experiments/lwma_reference.py` updated to the fixed rule; `experiments/lwma_differential.py` reports **9,201 histories, 0 disagreements**, atom for atom. The pre-D13 rule is kept as `spec_next_target_pre_d13`, labelled as a rule no node runs, so the before/after evidence is reproducible rather than a claim. |
| **Genesis publication** | The genesis hash moved `6945c9d5bb28ca1fbb1cb13b598af1fb8c5342c93c8908d3ccce9e62c669b957` → **`f48109e469acea1af41804f7a233e2ffe7d3102317287222d6c9721a20d817eb`**, not because genesis rules changed but because the version field is in the header. It is published in [`GENESIS-HASH.md`](GENESIS-HASH.md) with the old hash kept as a **superseded** entry dated 2026-12-02 and the reason; the history is re-derivable with `scripts/genesis.py history`, and `scripts/verify_genesis.py` re-derives the record from the published inputs with the standard library only (23/23 checks). The published value was **not** edited to match a node; the node was reseated to the published value. |
| **Operator communication** | **Not exercised.** There are no independent operators and no channel (X-5). What exists is the mechanism the communication would carry: `RADIX_EXPECTED_GENESIS_HASH` refuses a wrong start; two local nodes on different block zeros refuse each other in **0.01 s**; `genesis.py preflight` answers the identity question. |
| **Rollback** | There is none for the meaning of "roll back the chain": pre-D13 `chain.json` is refused by name and pre-D13 block hashes are not reproducible under version 2. The code could be reverted, and that would re-open the time-warp — which is why the decision is a fork and not a rollback. The superseded **publication** is kept, so an old chain can be identified even though this build will not run it. |
| **Release** | The change invalidates every prior block hash, transaction envelope, state file and checkpoint; the release notes obligation is to say so. [`RELEASING.md`](RELEASING.md) §2.2 is the version-axis table an operator reads. |

### 6.3 What D13 proves about this policy, and what it does not

**Proves (EXERCISED):** a consensus defect can be found by measurement, fixed with two guards, given
a new protocol version, a retired old version refused by name, a new state schema, regenerated
vectors, an updated differential reference, a new published genesis with the old one kept, and a
refusal path that names the reason. Every one of those steps is in the tree with a test behind it.

**Does not prove (NOT EXERCISED):** that the owner will sign the decision (D13 is still awaiting
signature); that operators can be told and will reseat; that value can be reconciled; that a
multi-operator network would converge on the new identity; that a fork can be rolled back; that a
second person would agree with the classification. Those need E-3, T-8, O-4, X-5 and, eventually, a
second maintainer — not another local drill.

**And D13 did not fix everything:** the review's finding **D2** — the tip-base rule is unstable under
ordinary mining noise (105× spread in the measured tail after D13; 595.6× before) — is deliberately
left **open** as a pre-launch parameter decision, because it is a behavioural change on every honest
history, not a security fix. D13 says so, and this policy does not recycle a security fork as cover
for a parameter change. Any later change to `SOLVE_CLAMP`, the sanitisation step or
`PROTOCOL_VERSION` is a consensus change and takes the same procedure, with the "either guard alone
reopens an attack" measurement re-run.

## 7. What does not exist, in one list

Read this before assuming any of the machinery above is an institution:

* **No launched network**, and PLAN X-2's third-party reproduction of the genesis hash has not
  happened.
* **No on-chain signalling** of any kind — no version bits, no coinbase signalling, no vote.
* **No network-level activation mechanism.** `ACTIVATIONS` is a compile-time height gate whose only
  entry has been live since the first transaction; it has never activated a change on a running
  chain, and it cannot activate a rule on nodes that predate it.
* **No formal governance body**, foundation or stewardship process (E-6 open), and no bug bounty.
* **No operator communication channel or status page** (X-5 open); the announcement step in §4 is a
  requirement with no current means.
* **No value-reconciliation, compensation or claims process**; `ABORT-PLAN.md` §7 marks rolling back
  a chain with value as UNREHEARSED.
* **No undo journal and no manual reorg command**; a deep reorg is a rebuild from genesis, bounded
  by the weak-subjectivity finality policy.
* **No second reviewer and no on-call rota**; the decision authority is one person, written down
  rather than simulated.
* **No release gate that forces a fork's announcement**; §4 is a procedure, not automation.

## 8. What would make this document false

This policy must be revised — before it is relied on — if any of these becomes true:

1. a public network launches (T-7/T-8): the operator-communication and value-reconciliation gaps
   become blocking, not documented;
2. D6 is signed and `1.0.0` is released: §2's pre-1.0 latitude ends;
3. a real activation mechanism is added (version bits, MTP activation, validator signalling): §3 is
   rewritten and a soft-fork path becomes possible;
4. a governance body exists (E-6): §2's "one person" stops being true;
5. a second implementation or a third party reproduces the genesis (X-2/C-15): the publication
   process gains the independent check it currently lacks;
6. any of the constants quoted here changes (`PROTOCOL_VERSION`, `STATE_VERSION`, `ACTIVATIONS`,
   the genesis hash): [`../tests/test_fork_policy.py`](../tests/test_fork_policy.py) fails until this
   document is updated, which is the intended tripwire.

The tests are deliberately literal: they compare this document's constants, hashes, refusal names
and quoted measured timings with `radix_testnet/chain.py`, `radix_testnet/store.py`,
`radix_testnet/params.py`, `docs/GENESIS-HASH.md` and `docs/ABORT-PLAN.md`. A fork that does not
update this document is a red suite, the same way [`CONSENSUS-SPEC.md`](CONSENSUS-SPEC.md) and
[`UNITS.md`](UNITS.md) are kept true.

## 6.1 Second worked example (2026-12-03): P0-1b, the value-class filter

The same procedure, exercised again within a day, which is the point of a procedure: it was followed
under time pressure by an agent that had just been shown its previous construction was broken.

| Step | What happened |
|---|---|
| **Trigger** | An independent review (`docs/VALUE-BINDING-REVIEW.md`) demonstrated that P0-1's value shift did not bind value: a planted key let any spend declare any amount. Reproduced independently before it was believed. |
| **Classify** | **Hard fork.** The fix changes the probed matrix from `[A; A']` to `[A; A'; 0]`, so every spend proof is 23,296 bytes instead of 22,528. The protocol version is header field 0, so **every block hash changed, genesis included**. |
| **Version bump** | `PROTOCOL_VERSION` 2 → 3, `MIN_PROTOCOL_VERSION` 3, `RETIRED_PROTOCOL_VERSIONS` names **2** with the reason. `ENVELOPE_VERSION` 5 → 6, envelope 5 retired by name. `STATE_VERSION` stays 10: no persisted field changed, only the proof format. |
| **Vectors** | Regenerated (`experiments/consensus_vectors.py`, 147 vectors); `docs/vectors/consensus-v1.json` committed. |
| **Genesis publication** | `f48109e469acea1af41804f7a233e2ffe7d3102317287222d6c9721a20d817eb` → **`1101e0d5fe6b6e825d1b0982a049bbfec94acbd6ebedaaffb49d5771fbaefa98`**, because the version field is in the header. Both hashes are in [`GENESIS-HASH.md`](GENESIS-HASH.md) with the superseded one kept and dated; `scripts/genesis.py check` and `history` re-derive all five superseded hashes from this tree. |
| **What did not change** | The genesis allocation, the genesis version, the header layout, the signed message, the outputs, the state root and the wallet note data. `STATE_VERSION` did not move because no persisted field did. |
| **Rollback** | None. A version-2 block and a version-3 block are not the same chain, and a version-5 envelope's signature cannot be repaired into a version-6 one. Rebuild the chain. |
