# Abort and rollback plan: wrong genesis or wrong early blocks

**Item:** X-4. **Date:** 2026-12-02.

**Status: the plan is written and rehearsed as far as one machine can rehearse it. X-4 is not
done.** Its done-when is *"the plan is rehearsed on stagenet"*, and **there is no stagenet** (T-8).
What this document does have, and this is the honest boundary: a decision procedure for each kind
of "the genesis or the early blocks are wrong", a **timed local rehearsal** of every step that can
run on one machine, and an explicit list of the steps that **cannot** be rehearsed here with what
each would need ([section 7](#7-what-was-not-rehearsed-and-what-each-would-need)).

| artefact | what it is |
|---|---|
| this document | the plan, the decision points, the rehearsal record, the boundary |
| [`scripts/abort_drill.py`](../scripts/abort_drill.py) | the executable rehearsal: one command, ~40 s, temp directories only, exits non-zero if a step does not behave as this plan says |
| [`experiments/x4-results/abort-drill.json`](../experiments/x4-results/abort-drill.json) | the machine-readable result of the run quoted here (`2026-12-02T23:56:35Z`) |
| [`experiments/x4-results/abort-drill-rep2.json`](../experiments/x4-results/abort-drill-rep2.json) | a second full run, for repeatability |
| [`INCIDENT-RESPONSE.md`](INCIDENT-RESPONSE.md) | severity classes, standing authority, the first 30 minutes |
| [`GENESIS-HASH.md`](GENESIS-HASH.md) | the published network identity and the only allowed way to change it |
| [`RUNBOOKS.md`](RUNBOOKS.md) section 8 | how to stop a node; the process method is tested, systemd is not |

**Every step in this document is labelled one of two ways.** **REHEARSED** means this machine ran
it, and the measured seconds are in the table that names the scenario. **UNREHEARSED** means it
needs people, machines, value or channels that do not exist here, and the label says what it would
need. The two are never blended into "we have a procedure".

The rehearsal itself is one local node on the **testnet genesis constants**, on **Windows 11 / Python
3.12.10**, with a chain of height 0 or 2. It is not a network. Every timing starts when the operator
issues the command; the time spent **noticing** the problem is not measured and is not bounded
(there is no monitoring — O-4).

---

## 1. What "wrong" actually means

"Genesis or early blocks are wrong" is four different failures. They have different owners and
different answers, and treating them as one is how an operator destroys evidence or, worse, publishes
a replacement network identity to fix a local typo.

| # | Class | What it is | What is actually wrong | Typical detection |
|---|---|---|---|---|
| **1** | **Wrong genesis hash from a bug** | The block-zero hash a process computes is not the published one, or the published one is not what it claims | 1a: the node's seed/version/allocation/config is wrong; **or** 1b: the published record/hash is wrong (a code bug in the derivation, or inputs that are not the announced ones) | `RADIX_EXPECTED_GENESIS_HASH` startup refusal; `genesis.py preflight`; `genesis.py check`; `verify_genesis.py`; a third-party reproduction failing |
| **2** | **Genesis differs between operators** | Two operators on the same announced network compute different block zero | One of them is class 1a; or the announcement itself is class 1b | p2p handshake refusal (`"that peer is on a different chain"`); comparing `/api/status` tips at height 0; `node.log` `genesis.identity` lines |
| **3** | **Consensus defect in the first N blocks** | Blocks this build accepted are invalid by the rules (inflation, invalid spend accepted, a rule with no second implementation) | The rules or the implementation, not the network identity | `chain_tool.py check` / node load refuses a replayed ledger; another implementation or version rejects a block; T-4/C-15 differential disagreement; audit |
| **4** | **Chain fork at block 1** | Two different blocks at height 1, or two branches from the same block zero | 4a: a normal fork under one rule set; 4b: two rule sets/versions, so each side rejects the other's blocks; 4c: a buggy node accepted invalid blocks (that is class 3) | two tips at the same height; `sync_from` refusing a conflicting chain; `block.rejected` / `p2p.refused` in `node.log` |

The **rehearsal covered classes 1a, 2 and the corruption half of 3, plus the tooling half of the
new-genesis branch of 1b.** Class 4, a real consensus defect, a real multi-operator disagreement,
and any recovery where value is at stake are **UNREHEARSED**; [section 7](#7-what-was-not-rehearsed-and-what-each-would-need)
says what each needs.

## 2. Two questions before any action

The first 30 minutes go wrong when an operator answers the wrong question quickly. Two questions
must be answered in this order, and **they are not the same check**:

### 2.1 Is the chain on the published network? (identity)

Run in the environment the node will actually see:

```powershell
python scripts/genesis.py preflight --data-dir <data-dir>      # block zero vs the published record
```

and, when starting a node, always with the expectation set:

```powershell
$env:RADIX_EXPECTED_GENESIS_HASH = "f48109e469acea1af41804f7a233e2ffe7d3102317287222d6c9721a20d817eb"
```

A mismatch is a **refusal**: `genesis hash <found> does not match RADIX_EXPECTED_GENESIS_HASH=
<expected> … Refusing to start.` The check runs after block zero exists and **before chain state is
persisted**, so a refused start leaves no `chain.json` — but see the wallet caveat in
[section 6](#6-what-the-rehearsal-changed-in-this-plan).

**The expectation is the guard, not the process command line.** An operator who starts a node without
`RADIX_EXPECTED_GENESIS_HASH` has no local identity check at all: a node on a wrong genesis served
normally at height 0 in the rehearsal (`wrong-persisted.start-wrong`, 2.7 s). Since the guard is
environment/unit configuration, **the deployment must set it**; that is an X-3 (pre-launch health) and
T-8 (stagenet config) requirement, not an operator habit.

### 2.2 Is the chain internally consistent? (integrity)

```powershell
python scripts/chain_tool.py check <data-dir>                  # ledger vs its own committed roots
```

This is the **other** question. The rehearsal proved both directions of the separation, and they are
the most important lines in this document:

* `chain_tool.py check` **PASSED** a chain whose genesis was the wrong one (`044bbf67…`; measured
  0.50 s). A wrong network identity is not an inconsistency, so the integrity tool cannot see it.
* `genesis.py preflight` **PASSED** a ledger whose early block content had been altered, because the
  genesis was right (0.43 s). The identity tool cannot see ledger damage.

So **run both, and name which question each answers.** `chain_tool.py backup` is the same class of
tool: it passed on the wrong-genesis chain (0.50 s) and wrote a snapshot of it. That snapshot is
**evidence**, not a recovery artefact.

### 2.3 Which decision is it: STOP-AND-FIX or NEW GENESIS?

One test, applied after the evidence is in:

> **Does the fix change any input that a block hash commits to** — the protocol version (header field
> 0), the genesis version, the genesis seed/allocation, the header layout — **or does it change a
> consensus rule such that already-accepted blocks are invalid?**
>
> * **No → STOP-AND-FIX on the same genesis.** The network identity is correct; fix the node, restore
>   a verified snapshot or reseat at height 0, keep the published hash, announce an incident.
> * **Yes → NEW GENESIS.** The network identity is no longer the published one. This is not a
>   rollback; it is a **supersession**, done only through the procedure in
>   [`GENESIS-HASH.md`](GENESIS-HASH.md) ("What to do when the genesis changes"), with the owner's
>   written decision. It is **not covered by the standing authority** in
>   [`INCIDENT-RESPONSE.md`](INCIDENT-RESPONSE.md), and it is never done under time pressure.

The precedent is D13 ([`DECISIONS.md`](DECISIONS.md) D13): a consensus fix bumped `PROTOCOL_VERSION`
1 → 2, which is header field 0, so **every block hash changed, genesis included**. Pre-D13 chains are
refused **by name**; they were not migrated and not "rolled back". That is what a rule change costs,
and it is why the test asks about hash inputs rather than severity.

**The tempting wrong action this forbids:** editing `docs/GENESIS-HASH.md` to match a node that
derives a different genesis. A node that disagrees with the publication is fixed. The publication only
changes by adding a superseded entry for a *new* identity that the owner decided to create.

## 3. The four classes: who decides, what is decided, what is done

### Class 1 — the genesis hash is wrong (from a bug)

**1a. The node is wrong, the publication is right.** A wrong `RADIX_GENESIS_SEED`, a different
`GENESIS_VERSION`, a pre-D13 checkout, or a stale environment in a service unit.

| | |
|---|---|
| **Who decides** | The operator of the affected node (any operator may act locally). The incident lead if more than one node is affected — a shared deployment config is an incident, not a local fix. |
| **Decision** | **STOP-AND-FIX.** Reseat the node on the published constants. No publication change. |
| **Never** | "Unset the expectation so it starts." The guard's message says the same thing: unset it only if you intend to run that other chain. |

**Actions, in order** (REHEARSED — `wrong-genesis-fresh`, measured):

| # | Action | Command | Measured |
|---|---|---|---|
| 1 | Halt. Stop the node if it is running. | stop the process (RUNBOOKS 8.1); systemd UNREHEARSED | 0.00 s process method |
| 2 | Catch a fresh node before it persists: start with the expectation set | `node ...` with `RADIX_EXPECTED_GENESIS_HASH` | **1.49 s to refusal**, exit 1, both hashes in the message |
| 3 | If the node was already started without the guard: persistence happened | — | `chain.json` exists → class 1 + a wrong chain on disk; go to 1a′ |
| 4 | Prove which side is wrong, with the bad environment present | `python scripts/genesis.py check` | **0.19 s**, exit 2, names `RADIX_GENESIS_SEED` as the override |
| 5 | Same environment preflight on the chainless dir | `genesis.py preflight --data-dir <dir>` | **0.49 s**, exit 1, both hashes |
| 6 | **Reseat: a NEW data directory**, copied evidence aside, correct environment | `node --data-dir <new>` with the published expectation | **2.17 s to serving**, height 0, tip = published |
| 7 | Verify | `genesis.py preflight` + `chain_tool.py check` on the new directory | 0.44 s + 0.48 s |
| | **Detect → verified restart** | refusal + reseat + both checks | **4.59 s** |

**1a′. The node already persisted a wrong-genesis chain.** This is the case that makes the checks
look contradictory: the data directory is internally fine and on the wrong network. REHEARSED —
`wrong-genesis-persisted`:

| # | Action | Command | Measured |
|---|---|---|---|
| 1 | The wrong node served normally with no expectation | `node ...` without the guard | 2.69 s to serving, height 0, tip = the wrong genesis |
| 2 | Integrity check on the wrong chain | `chain_tool.py check` | **0.50 s, PASS** — it cannot see identity |
| 3 | Identity preflight | `genesis.py preflight` | **0.58 s, exit 1**, both hashes |
| 4 | The node's own refusal with the guard | start with the published expectation | **1.82 s, exit 1**, both hashes |
| 5 | **Preserve before discarding**: verified snapshot + whole-directory copy | `chain_tool.py backup`, then a directory copy | 0.50 s + 0.03 s |
| 6 | **Reseat: a NEW data directory**, evidence not copied back | start with published expectation | 2.17 s to serving |
| 7 | Verify identity + integrity + status | preflight + check | 0.47 s + 0.60 s |
| | **Detect → verified restart** | | **5.63 s** (6.16 s including evidence capture) |

**1b. The publication is wrong** — the record does not follow from its published inputs, or the
inputs are not the intended ones, or an independent party cannot reproduce it (E-3/X-2's open
clause). This is the one genesis case that becomes **NEW GENESIS**, and it is decided by the launch
owner, recorded in `DECISIONS.md` and in the record's `history`, and announced through a channel that
is not this repository. Section 5 is the procedure. Nothing in it is rehearsed end to end here.

### Class 2 — the genesis differs between operators

Two nodes, same announced network, different block zero. This is class 1a (or 1b) showing up in
public, and the decision is **which block zero is canonical, decided by reproduction, not by
seniority**:

1. The canonical identity is the **published genesis hash reproduced from the published inputs**
   (`scripts/genesis.py check` + `scripts/verify_genesis.py` + the record's derivation) — not
   "the node that started first", not "the node with more blocks".
2. A node that cannot reproduce the published value is the wrong side and reseats (STOP-AND-FIX).
3. If the published value itself cannot be reproduced, or it reproduces but is not the intended
   allocation/version, it is class 1b → NEW GENESIS by owner decision.

| | |
|---|---|
| **Who decides** | The **launch owner** as incident lead — this is a network-identity decision, not a local one. |
| **Decision** | Which side is canonical, by reproduction. Then minority reseats. Re-genesis only if the publication is the wrong side. |
| **Detection, software half** | REHEARSED (`operator-genesis-mismatch`): two local nodes with different block zero, real p2p path: `sync_from` raised `PeerError("that peer is on a different chain: its genesis does not match ours")` in **0.01 s**, and the local chain was unchanged. |
| **Detection, people half** | **UNREHEARSED.** Two independent operators on independent machines, noticing and agreeing, is not simulated by two nodes one author built on one laptop. |

**Actions:** halt both operated nodes; record each node's genesis hash and its derivation inputs (seed
fingerprint — never the launch seed itself — version, allocation); run the publication checks **in
each node's own environment**; reseat the wrong side on a new data directory; re-check both tips at
height 0. Announce which identity is canonical **only after** reproduction (and see section 7: there
is no status page and no announcement channel today).

### Class 3 — a consensus defect in the first N blocks

Blocks this build accepted are invalid by the rules — an inflation path, a spend that should not
verify, a difficulty rule that reads bad input. **This is the class where the wrong response can
destroy value**, and the class where this plan is weakest.

| | |
|---|---|
| **Who decides** | The incident lead (halt, stop, isolate). The **owner** decides the rule-change question and any value handling. |
| **Decision** | Apply the section 2.3 test. Fix preserves hash inputs and accepted blocks stay valid → **STOP-AND-FIX**: patch, restore/rewind from the last verified snapshot, same genesis. Fix changes rules/hash inputs or invalidates accepted blocks → **NEW GENESIS** (D13 precedent), plus a value-reconciliation procedure that does not exist yet. |
| **Detection** | `chain_tool.py check` / node startup refusing a replayed ledger (REHEARSED for **corruption**, not for a defect); another implementation or version rejecting a block (T-4/C-15); monitoring (O-4) absent. |
| **Never** | Keep mining "to get past it"; hand-edit state; edit the published genesis to match a patched node. |

**Corruption half, REHEARSED** (`early-ledger-damage`): a parseable early-ledger alteration (one
output's value) was detected by `chain_tool.py check` (**0.45 s**, `FAIL the tip's committed state
root does not match the ledger it produces`), refused by node startup (**0.50 s**, state-root
mismatch), rolled back from the same-tip verified snapshot (**0.49 s**, **no `--force` needed** —
see section 6), re-checked (**0.44 s**) and served again (**1.63 s**); detect→verified restart
**3.51 s**. This is a **stored-state corruption**, not a consensus defect: the rules were not wrong,
the file was. The rehearsal's label must not be stretched further than that.

**A real defect is UNREHEARSED** and needs a deliberately defective build, a second implementation
to disagree with it (T-4/C-15), and an adversarial stagenet. See section 7.

### Class 4 — a chain fork at block 1

Two blocks at height 1, or two branches from one block zero. First decide **what kind** of fork it
is; that is the whole decision:

| Fork kind | What it means | Response |
|---|---|---|
| **4a. A valid fork under one rule set** | Both blocks valid, different miners | **Do not touch it.** Fork choice is most cumulative work; at height 1 a fork is normal. `sync_from`/rebuild adopt the heavier branch. There is no manual reorg command and there must not be one: a competing block is refused by `Chain.append`, and reaching into a chain to "pick" would need an undo journal that does not exist. |
| **4b. Two rule sets / versions** | Each side rejects the other's blocks; two chains of the same announced name | Halt what you operate. Decide the canonical build/version (owner), fix the minority (STOP-AND-FIX) **or** adopt the rule change as a NEW GENESIS if it changes hash inputs (D13: it did). Do not let the network run split "for a while". |
| **4c. A buggy node accepted invalid blocks** | The fork is a symptom | This is class 3. Halt that node; the invalid branch is not a rollback candidate. |

| | |
|---|---|
| **Who decides** | Fork choice is **not a human decision** under 4a; only "halt / don't halt" is. Under 4b the launch owner decides which rules are canonical; under 4c the incident lead declares class 3. |
| **Rehearsed?** | **No — UNREHEARSED for this plan.** Fork choice, deep reorg refusal and partition behaviour have their own tests (T-6 chaos, fork-choice tests, [`FINALITY.md`](FINALITY.md)), but no X-4 drill has run an early fork end to end, and nothing here rehearsed the operator response to one. |

## 4. Authority, records, and the parts a single person cannot decide

There is **one person**, as [`INCIDENT-RESPONSE.md`](INCIDENT-RESPONSE.md) says plainly; inventing a
rota is worse than admitting it.

* **Standing authority (agreed in advance, no mid-incident approval):** halt mining, stop any node,
  rotate the RPC token, rotate a node key, publish a status update. **All of these are local
  containment.**
* **Not standing authority:** publishing a **new genesis** (a new network identity), declaring a
  chain invalid **for other operators**, promising compensation for value, or telling an exchange
  anything about balances. A re-genesis is an **owner decision with a written record** — the same
  class of decision as the L-8 burn and D13 in [`DECISIONS.md`](DECISIONS.md) — made deliberately,
  not while the first 30 minutes are still running.
* **Decision record** (append to the incident log; no incident tooling exists, so the file is
  anything durable and shared — today, a file beside the data directory plus a commit):

  ```text
  time (UTC) | class (1a/1b/2/3/4) | evidence commands and their results | decision
  (STOP-AND-FIX / NEW GENESIS) | who decided | what was published or announced | recovery commands
  and measured results | verification results (identity + integrity + status tip)
  ```

* **If the incident lead is unavailable:** nobody else can make these decisions. That is a standing
  gap, not a procedure. It is recorded here so it cannot be discovered during the incident.

## 5. The NEW-GENESIS branch: what changes, and the tooling that catches it

A new genesis is never an edit to a published hash; it is a new version plus a superseded entry
([`GENESIS-HASH.md`](GENESIS-HASH.md)). The procedure:

1. Decide the intended inputs (protocol version / genesis version / seed / allocation) and record the
   decision (owner, `DECISIONS.md`).
2. Derive the new hash: `python scripts/genesis.py generate --seed …` for an operator-seeded
   allocation, or `--protocol-version …` / `--allocation …` for a rule or allocation change. Keep the
   launch seed secret; **publish the allocation**, because that is what a third party can reproduce.
3. Publish it as a superseded-history entry plus a new `current` in `docs/GENESIS-HASH.md`; run
   `genesis.py check`, `genesis.py history`, `verify_genesis.py`, and the publication tests.
4. Announce the new identity through a channel that is not this repository, and require every
   operator to set the new `RADIX_EXPECTED_GENESIS_HASH` and reseat on a new data directory. Old
   chains stay readable and are labelled as the superseded identity; they are not "fixed".
5. Reconcile anything of value against balances recorded before the halt — **this is the
   UNREHEARSED part and it needs E-4/E-5, T-8 and people.**

**REHEARSED (tooling half only, `regenesis-tooling`):** a change to the block-zero inputs is caught
by the publication check *before an operator is told anything*: `genesis.py check --protocol-version 3`
against the current record exited 1 in **2.71 s**, printing that the published hash is **SUPERSEDED**,
naming the reason (`the protocol version changed 2 -> 3; it is the first field of the block header …
so every block hash changes`) and the action (add the superseded history entry, update `current`,
re-run). A secret-seeded genesis was derived in **0.22 s** without printing the seed, and then
reproduced **from the allocation alone in 0.19 s** (`generate --allocation …`), which is the property
that makes a launch genesis both private-seeded and publicly checkable. What is **not** rehearsed:
the decision, the publication edit, the announcement, the third-party reproduction, and every
operator reseating.

## 6. What the rehearsal changed in this plan

A drill that changes nothing was a demonstration, not a drill. The rehearsal
([`scripts/abort_drill.py`](../scripts/abort_drill.py), result files above) changed six things, and
one of them is a factual correction to a claim made elsewhere:

1. **Integrity is not identity, and the plan now runs both checks in order.** `chain_tool.py check`
   and `backup` both **PASS** a wrong-genesis chain (0.50 s / 0.50 s measured); `genesis.py preflight`
   **PASSES** a damaged ledger with a correct genesis (0.43 s). The triage step now names the question
   each tool answers, and the recovery steps require both verdicts before a node is declared healthy.
   A `backup` of a wrong chain is evidence; restoring it without the identity check would recreate the
   incident.

2. **A refused first start is not an empty directory, so recovery reseats a whole new directory.**
   The chain is not persisted before the refusal (no `chain.json`), but by then the node has already
   written `node.key`, `wallet.keystore`, `wallet-nonces.sqlite3` and `node.log`. Worse, with a wrong
   `RADIX_GENESIS_SEED` the **wallet phrase is derived from the wrong seed**; a retry in the same
   directory would silently reuse that keystore. The plan's recovery action is therefore: preserve
   the directory, then start a **new** data directory (and have any operator with a real wallet
   phrase restore it explicitly). This is a deliberately conservative rule, bought for 0.03 s of
   evidence copying.
   **Correction handed to X-2:** [`GENESIS-HASH.md`](GENESIS-HASH.md) says the startup refusal
   "leaves the data directory untouched". That is true of **chain state** (no `chain.json` is
   written) and not true of the directory. Suggested wording: *"refusing leaves the chain state
   untouched; it may already have written the p2p key and wallet keystore"*. It is not corrected in
   that document here because X-2 owns it.

3. **Checks are only meaningful in the node's own environment.** `genesis.py preflight` on a chainless
   directory derives the genesis from the *current* environment: in the bad node's environment it
   refused (0.49 s, both hashes); from a clean shell it **PASSED** (0.45 s) because it derived the
   published one. The plan now says to run every check with the exact `Environment=` of the unit / the
   shell that starts the node, and to record that environment in the incident log.

4. **`genesis.py check` refuses to guess when a seed override is set.** With the bad
   `RADIX_GENESIS_SEED` present it exited 2 in 0.19 s (`RADIX_GENESIS_SEED is set in this
   environment …`). The plan sequences "unset/replace the environment, then run the publication
   check" so the operator does not read a tool configuration message as a hash mismatch.

5. **`--force` maps to a fact, not to caution.** `chain_tool.py restore` refused when the live tip
   differed from the snapshot (`REFUSING to overwrite a different ledger without --force … current
   tip … snapshot tip … Confirm that the existing chain is disposable`), and the same-tip
   ledger-only rollback **succeeded without `--force`** (0.49 s). The plan now says: use `--force`
   **only** when replacing a *different* ledger, after the preservation step; a same-tip restore is a
   rewind, not a discard.

6. **The identity guard is opt-in per process, so the plan cannot rely on operators remembering it.**
   A node started without `RADIX_EXPECTED_GENESIS_HASH` served on the wrong genesis. The guard has to
   be in the deployment configuration (X-3/T-8), and detection when nobody is watching remains
   absent (O-4). The measured timings all start *once the operator begins*; the unmeasured part is
   the one that matters at 03:00.

**What the drill itself got wrong first (recorded because it is the same lesson as O-6's):** the
script failed on its first run because it opened a SQLite connection to the damaged fixture without
closing it, and the later `restore` subprocess then hit `WinError 32` on the WAL file — the tool was
fine, the drill was not. It is fixed with an explicit `close()`. A rehearsal that cannot fail is not
evidence.

## 7. What was NOT rehearsed, and what each would need

These are the parts this plan does **not** claim. The same list is machine-readable in the result
JSON's `unrehearsed` array.

| # | Not rehearsed | Why not here | What it would need |
|---|---|---|---|
| 1 | **A real multi-operator genesis disagreement** | two nodes, one author, one machine shows the refusal software, not a disagreement between people | at least two independent operators deriving separately (E-3), a multi-machine stagenet (T-8), and a decision channel (O-7 / X-5) |
| 2 | **A public announcement / status page during an abort** | no audience, no status page, no channel (X-5 open) | a staffed status page and a rehearsal of the actual text with a non-author audience |
| 3 | **An exchange or market-maker notification** | no exchange, listing or market maker (E-7 open) | one venue operationally ready, a named contact, and their deposit/withdrawal halt flow rehearsed |
| 4 | **Rolling back a chain with real value on it** | the local chain has no value: the genesis allocation is burned and no wallet was credited | a value-bearing stagenet with mainnet parameters (T-8), mainnet-shaped keys, a compensation/rewrite policy (E-4/E-5), and a second person auditing before/after balances |
| 5 | **The stagenet rehearsal that X-4's done-when names** | there is no stagenet (T-8); a single local node is not one, and calling this one would be false | T-8's stagenet with mainnet parameters, several independent operators, monitoring (O-4), and the full launch runbook |
| 6 | **A real consensus defect in the first N blocks** | the early-ledger scenario corrupted a file; it did not put a defect in the consensus code or produce a block valid to this build and invalid to the rules | a deliberately defective build (the T-1 mutation method), a second implementation to disagree (T-4/C-15), an adversarial stagenet node, and time for the defect to appear in a real block |
| 7 | **Stopping/resuming with systemd** | the drill terminated a Windows process | the Ubuntu host or a systemd container, with the unit and journal |
| 8 | **Detection time when nobody is watching** | every number here starts when the operator issues the command; there is no monitoring (O-4) | O-4 alerting (a genesis-expectation check in the health path) and a rehearsal of the alert reaching a human |
| 9 | **A rollback deeper than the finality window, or moving history onto a new genesis** | no reorg command exists beyond adopting a heavier peer chain; the drill chains are 0-2 blocks | a replay/compensation procedure, the finality policy exercised at depth ([`FINALITY.md`](FINALITY.md)), and a stagenet long enough to have finalised blocks |

**Consequence for PLAN.md:** X-4 stays open, and G-7 ("rollback and abort drills are rehearsed")
stays unticked. Nothing in this document should be read as closing either. The honest summary is:
**the technical abort and rollback are fast and measured; the orchestration around them does not
exist.**

## 8. Re-running the drill, and keeping this honest

```powershell
python scripts/abort_drill.py                 # ~40 s, writes experiments/x4-results/abort-drill.json
python scripts/abort_drill.py --keep          # also keeps the temporary data directories
```

* Every data directory is under `%TEMP%`/`/tmp`; the script refuses to touch a path outside its
  temporary root before every destructive action, and scrubs `RADIX_*` deployment variables from
  every child. It never reads or writes a real data directory.
* It launches real node subprocesses and real operator commands, so it is **not** part of a fast
  unit-test gate; run it when the genesis, the store format, the startup guard or the chain-tool
  commands change, and when a release candidate is prepared for the (future) stagenet.
* Each expected behaviour is an assertion: an unexpected exit code, a missing refusal, a changed
  message that no longer names both hashes, or a node that serves when it should refuse makes the
  drill exit 1 and keep its temporary directory. Exit 2 means the drill itself could not run.
* Two full runs are recorded. This table quotes the canonical one (`abort-drill.json`, generated
  `2026-12-02T23:56:35Z`); the repeat (`abort-drill-rep2.json`, the same scenario set, run
  immediately before) had the same outcomes for every step, and its per-step times differed from the
  canonical run by at most **1.3 s** — largest on the 1.6-2.2 s node starts and the 2.7-4.0 s
  publication-tool invocations, which dominate everything else. A range of about a second per step is
  the honest precision of these numbers.
* If a future change makes a step behave differently, **fix this document before fixing the number**:
  the number is evidence, the step is the plan.

### Measured numbers at a glance (canonical run, 2026-12-02T23:56:35Z)

All rows REHEARSED on the local chain; "once the operator knows" applies. Full per-step tables are
above; the values below are the totals that answer "how long does recovery take".

| Scenario | Detect → verified serving | Notes |
|---|---|---|
| Class 1a, fresh wrong genesis (refusal + reseat + verify) | **4.59 s** | includes 1.49 s to the refusal |
| Class 1a′, persisted wrong chain (preflight + evidence + node refusal + reseat + verify) | **5.63 s** (**6.16 s** with evidence capture) | `chain_tool check` PASSES this chain — only the identity check sees it |
| Wrong-chain file replaces a good ledger; rollback from a verified snapshot (preflight + node refusal + restore refusal + `--force` restore + verify + restart) | **5.44 s** | tips differ, so `--force` is required; the refusal and the disposable confirmation are part of the gate |
| Early-ledger corruption, same-tip rollback (check + node refusal + restore + verify + restart) | **3.51 s** | no `--force` because the tip matched; `preflight` PASSES the damaged ledger — both checks are required |
| Class 2 software half (two nodes, different block zero, p2p) | **0.01 s to the refusal** | the people half is UNREHEARSED |
| New-genesis tooling (changed input detected and explained; seeded genesis reproduced from allocation) | **2.71 s** + **0.22 s** + **0.19 s** | decision, publication edit, announcement, reseat: UNREHEARSED |

The completion criterion for this item is not in this table. It is: a **stagenet** run with
independent operators, monitoring and value — which requires T-8, E-3, O-4, X-5 and X-7 to exist
first. Until then this is the plan rehearsed as far as one machine can rehearse it, and it says so.

## Re-measured 2026-12-03 (after P0-1b)

The drill was re-run against the new genesis (`1101e0d5fe6b6e825d1b0982a049bbfec94acbd6ebedaaffb49d5771fbaefa98`), so every total moved.
These are the numbers the rehearsal recorded, not projections:

| scenario | measured total |
|---|---|
| `wrong-genesis-fresh` | `detect_to_verified_restart_seconds` **3.97 s** |
| `wrong-genesis-persisted` | `detect_to_verified_restart_including_evidence_seconds` **4.78 s**, `detect_to_verified_restart_seconds` **4.28 s** |
| `rollback-restore` | `detect_to_verified_restart_seconds` **5.21 s** |
| `early-ledger-damage` | `detect_to_verified_restart_seconds` **3.49 s** |

The step-level seconds quoted above are from the same run. A change to the drill's scenarios must update
this table, the step table and the JSON together — a document that quotes a total its evidence does not
contain is worse than one that quotes none.
