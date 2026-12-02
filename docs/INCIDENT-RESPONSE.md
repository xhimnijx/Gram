# Incident response

**Item:** O-6. **Date:** 2026-12-02.

This document exists because "we will handle it when it happens" is what every project says before it
happens. It defines what counts as an incident, who does what, how a disclosure is handled, and — the part
that makes it more than prose — it records a **drill that was actually run and timed**.

The honest scope note first: **there is no on-call rota because there is one person.** Sections that
assume a team are marked, and the role assignments below are one name repeated. Writing that down is
better than a rota table with a single fake row.

## Severity

| Class | Meaning | Response target |
|---|---|---|
| **SEV-1** | Funds at risk, consensus split, or a key leak | Immediately, all else stops |
| **SEV-2** | Network degraded, wrong balances, proof acceptance wrong | Within a day |
| **SEV-3** | One node misbehaving, docs wrong, non-security bug | Within a week |
| **SEV-4** | Cosmetic | No target |

A SEV-1 is any of: a way to create coins without a valid spend; two nodes disagreeing about a valid block;
a phrase, passphrase or node key confirmed exposed; or a report that the launch gate is open.

## Roles

One person holds all of them. The mapping matters anyway, because during an incident the question "am I
allowed to do this" is the one that costs time:

- **Incident lead** — decides, and is the only person who talks publicly.
- **Comms** — status page and the disclosure text.
- **Engineering** — the fix.

**Standing authority, agreed in advance so no approval is needed mid-incident:** the lead may halt mining,
stop any node, rotate the RPC token, rotate a node key, and publish a status update without review.

## First 30 minutes, in order

1. **Establish what is true.** Which nodes are affected, at what height, and does `scripts/chain_tool.py
   check` pass on each. Do not act on reports; act on the check.
2. **Stop the bleeding before diagnosing.** If funds are at risk: halt mining, rotate the RPC token (`edit
   the token file` — rotation needs no restart, which is why that property was built), and stop any node
   whose wallet is in question.
3. **Preserve evidence before fixing.** Copy the data directory aside. A fixed node with no logs is a
   resolved incident nobody can learn from.
4. **Declare a severity** and say it publicly if SEV-1 or SEV-2. A wrong initial severity, corrected, is
   fine; silence is not.
5. **Only then** diagnose.

## What to say, and what never to say

Publish: what is known, what is not known, what is being done, when the next update is. Never: "funds are
safe" before that is established, a cause you have not confirmed, or a timeline you have not measured.

The phrase to use when it applies: **"we do not know yet."** It costs nothing and prevents the only truly
unrecoverable mistake in incident comms, which is being confidently wrong.

## Disclosure

- **Private channel:** GitHub private vulnerability reporting, `SECURITY.md`.
- **Sloppy-but-real reports are still reports.** Reply and thank them even if the report is wrong.
- **Credit** the reporter by default; ask before naming them.
- **Do not** ask a reporter to keep a SEV-1 quiet while funds are at risk. The users matter more than the
  embarrassment.

## Bug bounty

**None exists, and that is a decision rather than an oversight.** A bounty on unaudited prototype software
attracts researchers to a system whose main findings — that amounts are public and that the proof system
has had no independent audit (C-3) — are already published. The inflation defect (P0-1) that used to head
that list is now refused by the real verifier in both backends, but C-1's amount-confidentiality half is
still open. A bounty becomes meaningful after C-3 and after C-1 closes. Until then the disclosure policy
above is the whole commitment, and claiming otherwise would be worse than having none.

## Drill — run 2026-12-02, timed

The point of a drill is to find the steps that are wrong. This one did, and the first version of this
section was written from memory with timings I had not measured. Those are replaced by the measured ones.

**Scenario:** a node's `chain.json` is tampered with in a way that parses and changes the ledger, and the
operator must notice, refuse to run on it, and recover from a snapshot. Chain: 3 blocks, so the timings are
for a small chain and would grow with history.

| Step | Command | Measured |
|---|---|---|
| Snapshot a healthy node | `chain_tool.py backup <dir> <snap>` | **0.49 s** |
| Corrupt the ledger state (parseable) | tamper `minted` in `chain.json` | <0.01 s |
| **Detect** | `chain_tool.py check <dir>` | **0.43 s**, exit 1 |
| **Refuse to run** | start the node | **0.58 s**, exit 1 |
| **Recover** | `chain_tool.py restore <dir> <snap> --force` | **0.54 s** |
| Verify | `chain_tool.py check <dir>` | **0.50 s**, PASS |

**Total: 2.05 s across four operator commands**, once the operator knows there is a problem.

### What the drill found wrong

1. **The first drill was written with invented timings.** I wrote "4 s" and "105 blocks" before running
   anything. Running it took fifteen minutes and produced different numbers. The lesson is not that the
   numbers were slightly off; it is that a plan document is exactly where an unmeasured claim looks most
   authoritative.
2. **A weak corruption is invisible, and rightly so.** Dropping an *empty* block from `chain.json` leaves
   `chain_tool check` reporting PASS, because an empty block does not change the ledger and the state root
   is unchanged. Detection is of **ledger divergence**, not of file edits -- an operator should not conclude
   from a PASS that nobody touched the file.
3. **`restore` refuses without `--force`**, with a message saying to confirm the existing chain is
   disposable. That is correct and it cost a step in the drill; the plan now says it.
4. **Nothing tells the operator to look.** The "detect" row is manual, and there is no monitoring (O-4).
   On a node nobody is watching, steps 3-6 never start. That is the real gap this drill surfaced, and it
   belongs to O-4 rather than O-6.
5. **Building a chain outside a node is harder than it should be.** `Chain.mine()` on a fresh chain crashed
   in `median_time_past()` and then `anchor`, both on an empty block list; genesis must be created with
   `Chain.genesis(allocations)` first. `median_time_past` now returns 0 instead of raising on an empty
   chain, but the deeper point stands: the drill script needed three attempts to construct a valid chain,
   and an operator in an incident has less patience than a test.

### Marked UNTESTED

- A real kill-9 during `atomic_write` (simulated at the boundary instead).
- Any procedure requiring systemd, a second machine, or a real network — there is none here.
- Notification of users, because there are none, and a drill cannot rehearse an audience it does not have.
- Timing on a realistic chain. All numbers are for 3 blocks; a 105-block ledger was never measured.

## The uncomfortable summary

The technical recovery is fast and tested. The **detection** is not automated, and the **people** parts —
rota, bounty, a second responder — do not exist. This document is honest about being one person's plan
rather than an organisation's, because a fake rota is worse than a missing one.
