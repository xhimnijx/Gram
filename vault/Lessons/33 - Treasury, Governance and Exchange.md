---
title: Treasury, Governance and Exchange
tags: [lesson, module-5]
---

# 33 - Treasury, Governance and Exchange

## What you will be able to do

- Trace the emission schedule, its cap, and where the 10% treasury slice goes — and explain why it is not money anyone can spend.
- Read the launch gate: what keeps it closed, what it takes to open, and what opening actually permits.
- Explain release discipline, including why the historical prebuilt release was withdrawn and why there are no downloads now.
- Describe how decisions are made: no on-chain governance, a dated decision record, and "the owner" as the project's convention.
- State the legal and compliance caveats without inventing facts the project has not established.
- List what an exchange can rely on — public amounts, finality-as-policy, opt-in webhooks — and what it must not.

## Before you start

Read [[28 - The Chain]] for emission, the treasury and finality, and [[31 - Amounts Public, Recipients Private]] for what a financial integrator must not claim. The authoritative documents are `docs/TREASURY.md`, `docs/DECISIONS.md` (D8, D10, D11, D13), `docs/RELEASING.md`, `docs/FORK-POLICY.md` and `docs/EXCHANGE-INTEGRATION.md`. The reference note [[Status and Honest Limitations]] is the one-page version of why none of this is a launch.

## Why this matters

The previous six lessons built the machine. This one is about the institutions around it: who may launch it, how it changes, what it promises a business, and what it explicitly does not promise. In most cryptocurrency projects this layer is where vagueness implies more than exists. Here the rule is the opposite: the treasury is described as a burn, the launch gate as a review record, and governance as "the owner writes a dated decision". That bluntness is the content of this lesson.

## The idea in one paragraph

Every block mints a reward that starts at 2,000 atoms, decays linearly to 60, then stops forever at block 1,000,104; the total is capped at 570,100,000 atoms, 10% is booked to a "treasury" that no rule can spend, and miners get the other 90% plus fees. Mainnet is deliberately locked: the node refuses to run mainnet unless a launch gate containing independent reviewer keys and a finalised genesis is opened, and it is not. Releases are tagged prototype snapshots with their protocol axes written down; the one earlier prebuilt release was withdrawn after a hard fork changed every block hash. There is no on-chain governance, no miner vote and no foundation; decisions are dated in `docs/DECISIONS.md`, and legal review has not happened. An exchange can rely on public amounts, a 100-block finality policy and polling; not on hidden amounts, proof-of-work finality or address scanning.

## Emission and the treasury burn

Emission is a **linear decay with a hard end** (Lesson 28 states the formula):

| Quantity | Value |
|---|---:|
| initial reward | 2,000 atoms (20 units) per block |
| decay | linear over 525,600 blocks |
| tail reward | 60 atoms (0.6 unit) from block 525,600 |
| tail end | block 1,000,104 — then **zero** |
| supply cap | 570,100,000 atoms = 5,701,000 units |
| split | 90% miner / 10% treasury of the **emission**; fees 100% to the miner |

The schedule sums to the cap exactly, so supply is bounded (the balance argument of Lesson 24 needs a bound below $q/2$). It completes in about **3.8 years** at 120 s per block (1,000,104 × 120 s ≈ 1,389 days), after which miners are paid fees only. That is a real design position: a fixed-supply chain whose long-run security budget is the fee market, not a perpetual reward. Any statement that miners are paid "forever" is false.

**The treasury is a burn, not a fund.** Every block books 10% of its emission into a `treasury` entry keyed by height. That is the whole mechanism: no rule can spend it, no key holds it, no script guards it, and there is no owner; it is not a note and never becomes one; it appears in `supply.minted` and the conservation identity only so it can be watched; and `/api/status` reports it under a `burned` object with `spendable: false` and blunt wording. The practical effect: **10% of every unit ever emitted is permanently out of circulation** — 57,010,000 atoms = 570,100 units over the schedule. The wording matters because a field called "treasury" invites the assumption that a fund exists with someone holding its keys; the only honest way to prevent that inference is to contradict it in the payload as well as the docs.

**Why not threshold control?** That would create a pot with an owner: real cryptographic work, a governance question about who holds the keys, and a target on whoever does. The owner's answer was to keep the figure and not the fund, changing no consensus rule. The consequence is that `E-1`'s "every parameter is consensus-enforced" clause stays open by decision: accrual is enforced, expenditure is not, because there is no expenditure to enforce. If the treasury ever becomes spendable, that is a new decision with a new owner and threat model.

## The launch gate

Mainnet is not a flag anyone can set. `radix_core/launch.py` defines a launch gate whose shipped tuple of trusted reviewer keys is **empty**, so it is closed:

```
MAINNET_SWITCH = LaunchGate(parameters = MAINNET_PARAMETERS,
                            trusted_reviewer_keys = ())
```

`describe_refusals()` reports exactly why, and a node asked to run mainnet calls `check_launch_gate`, imports this module lazily, and **refuses to start**, naming every open reason. Opening it is a reviewed edit, not an environment variable:

1. put the independent reviewers' Ed25519 public keys in the gate (at least `MINIMUM_MAINNET_REVIEWERS = 2`);
2. finalise the genesis (the mainnet record currently carries `PENDING_GENESIS`);
3. set an allowed recipient-discovery value (the shipped mainnet record declares `UNRESOLVED_DISCOVERY`, because the one-time-addressing construction has no independent audit);
4. supply the reviewers' signed audit manifest over the exact `parameters_hash()`.

The gate checks a declared parameter record: mode, block protocol version, block limits, finality depth, supply cap, proof profile (1,024-key tagged), security claims (zero-knowledge established, transparent setup, post-quantum assumptions), prover peak ≤ 1 GiB, proof ≤ 65,536 bytes, and the required review scopes (`soundness`, `zero-knowledge`, `qrom`, `consensus`, `recipient-privacy`, `device-fit`). The values are **copies** of the live constants; a test fails if they drift, but a copy is not enforcement. The module's documentation says so: opening the gate permits a mainnet node to start, changes no consensus constant and does not itself audit anything.

So the gate is exactly what it says: a mechanical record that a human-reviewed parameter block was signed by the required independent reviewers. It is deliberately locked until a human signs off. It is not a safety certificate.

## Release discipline

A release is a **prototype snapshot**: "this commit built, its declared gates passed, and these byte-identical artefacts were produced from it". Not a network upgrade, not a support promise. The public name is Gram; package and artefact names stay `radix`-prefixed by decision.

The version is several independent axes, and a release note must say which moved: release 0.1.0 (pre-1.0; 1.0.0 reserved for after the launch bar), block protocol **3**, transaction envelope **6**, p2p wire **5**, RPC **1**, persisted state schema **10**, genesis **v1**, wallet derivation **v1**.

A change to a block-hash input is a **hard fork**: it changes every block hash including genesis, invalidates every transaction, and refuses an old `chain.json` by name rather than migrating it. D13 (the difficulty time-warp fix) is the precedent — it changed header field 0, so every chain's hashes changed, with a schema bump and no migration. **The one earlier prebuilt release was withdrawn after that kind of hard fork**: its binaries were built before it and are refused by a current node. That is why there are no prebuilt downloads now, and why the release smoke test checks that a fresh node's height-0 tip equals the published genesis hash — a binary on the wrong chain fails the build instead of being published.

What the pipeline does and does not do: CI runs the fast suite on three Python versions, the Rust tests, the value-binding forgery in both backends, the docs link check, the "launch gate is closed" check, SBOM/dependency gates and a two-build reproducibility check. The release workflow runs preflight, builds per platform, smoke-tests each artefact, publishes `SHA256SUMS` and a manifest, and can sign. It does **not** run the full test suite (that is required of the commit's CI), does not run the slow real-proof suite on a tag, and does not await the two-runner reproducibility comparison before publishing. Windows Authenticode, macOS notarisation and a release Android keystore do not exist here; the desktop binaries are unsigned and deliberately not attached to a release, and the Android APK is debug-signed and not reproducible.

## Governance reality

There is **no on-chain governance** — no token vote, no miner signalling, no fork-choice bit, no proposal mechanism. What exists is a set of compile-time gates: a protocol-version check in both directions (older or newer blocks are refused; retired versions 1 and 2 are refused by name with the reason), a single height-gated feature table (`ACTIVATIONS`, whose only entry is `stealth-output` at height 1), and a launch gate that is a reviewed file edit with independent signatures.

Changes are decisions recorded in `docs/DECISIONS.md`: D1–D14, each dated, each stating the alternative and the reason. The record's rule is that a decision is left as written and a later change is a dated correction rather than a quiet edit — D9's cost basis is corrected in place, and D14 records a value-binding construction broken and fixed the same day. The convention is "**the owner**": the project has an owner directing the work, not a board, foundation or committee, and the record deliberately does not name people. D6 (the launch bar) stays open precisely because it requires *named* owners to sign eight gate items and "naming people is not something this record can do". Several items are explicitly "proposal, signature still the owner's", which is the record telling you what is ratified.

The honest summary: **a single-owner research project with a written decision log and mechanical safety gates, not a governance system.** Finality is node policy (weak subjectivity), not a vote; signed checkpoints exist in code, but deploying a signer set is a governance decision that has not been taken.

## Legal and compliance caveats

The project has deliberately not invented these:

- **No entity, no jurisdiction, no foundation, no fundraising plan, no launch location.**
- **No legal review.** Entity, jurisdiction, securities, tax, AML/KYC, terms and privacy-policy analysis with counsel sign-off is open (`docs/BLOCKED.md`).
- **No value.** The chain carries no value, is not deployed; the repository's description is "research prototype; no value; no security claim; not a currency", under MIT with no warranty.
- **No audit.** An independent cryptographer reviewed Scopes A and B on 2026-12-04 and could not break the value-binding argument, but that is not an audit, and Scopes C (transport) and D (structural) were not audited.
- **Claim rules.** Public material must not say "quantum-proof", "untraceable", "fully anonymous", "guaranteed secure", "final after N blocks", "investment", "risk-free" or "legally available everywhere". A hosted wallet, exchange or mining pool may exist as an optional service, each subject to its own local law and risk.
- **What a user or business must do:** its own legal, tax and compliance analysis. Nothing in the repository or vault is legal advice.

## Exchange integration basics

An exchange can integrate from `/rpc/v1` and `docs/EXCHANGE-INTEGRATION.md` alone. The honest list of what it may rely on:

1. **Public amounts.** Every input value, output value and fee is on chain — a privacy failure and a reconciliation aid: the ledger is auditable, but counterparties can see flows.
2. **Finality as policy.** `FINALITY_DEPTH = 100`; `finalized_height = max(0, height − 100)`. At 120 s per block that is about **3.3 hours**. A node refuses a peer chain differing at or below that height, with an explicit error. It is **not** proof-of-work finality: a node offline longer than the window that syncs from an untrusted peer inherits that peer's history.
3. **Opt-in webhooks / indexer.** The A-7 merchant webhooks are implemented but **off by default**; when enabled with `webhooks.json` the node indexes payments to watched addresses and POSTs signed `payment.confirmed`, `payment.finalized` and `payment.reorged` events. Delivery is at-least-once, not exactly-once, and the outbox is bounded — so **polling remains the authoritative reconciliation**, and webhooks are a latency improvement. There is also **no address-index RPC**: `GET /rpc/v1/accounts` is the node's own wallet view.

The deposit flow that follows:

- run a **dedicated node**; expose only `/rpc/v1` through TLS; keep the token as the wallet (there is no read-only token);
- publish a **meta-address** (5,011 characters) per customer where possible — the wallet derives four accounts, so four customers per node, and one node per customer for real attribution;
- detect deposits by polling `accounts[i].balance` and `notes`, not by scanning `history` (no direction, no counterparty, and `value` is the sum of all outputs including the sender's change);
- journal `(txid, height, block hash, confirmations, amount)`; treat 1–5 confirmations as provisional, 6–99 as confirmed-but-hold, and **≥100 (at or below `finalized_height`) as final by policy**;
- poll the tip hash for reorgs: reverse credits shallower than 100; on a "conflicts below finality" refusal, **stop and escalate** rather than re-point the node;
- sweep with `POST /rpc/v1/send`: at most **two inputs per transaction**, one proof per input, deterministic coin selection, every amount public. A reorged-out deposit usually cannot be re-mined because its anchor moved — require a new transaction.

What an exchange must **not** claim: amount privacy; sender anonymity for an unusual amount ($n_V$ may be 1); proof-of-work finality; audited or custody-ready status; per-address scanning from one stock node; a read-only token; high throughput. At the measured size a 1 MB block carries 9 two-input transactions, about **0.075 tx/s, 6,480 tx/day** — a settlement layer, not a point-of-sale currency.

## Worked example

**(a) Emission and the burn.** The schedule sums to 570,100,000 atoms; the treasury's 10% is **57,010,000 atoms = 570,100 units**, spendable by nobody; miners receive 513,090,000 atoms plus all fees.

**(b) Duration and finality.** $1{,}000{,}104 \times 120 = 120{,}012{,}480$ s ≈ 1,389 days ≈ 3.8 years. Finality is $100 \times 120 = 12{,}000$ s ≈ 3.33 hours, so a deposit at confirmation 1 waits about $(100-1)\times 120$ s ≈ 3.3 hours for the policy-final boundary.

**(c) The launch gate.** To open it: ≥2 independent reviewer keys; finalised genesis; an allowed recipient-discovery value; a signed manifest covering six scopes at the exact parameter hash. The shipped mainnet record fails at least three immediately: no trusted key, `PENDING_GENESIS`, `UNRESOLVED_DISCOVERY`.

## Exercises

1. State the emission at height 300,000, its 10% treasury slice, and the miner's emission-only reward.
2. Why is the treasury a burn rather than a fund? Give three pieces of evidence from the code or API.
3. What does opening the launch gate permit, and what does it not prove? Name the four edits/supplies it requires.
4. Explain the D13 precedent for release discipline: what changed, what was invalidated, and what happened to the earlier prebuilt binaries.
5. An exchange sees a deposit at height H. At what height does it become final by node policy, and what should it do if its node reports a conflict at or below that height?
6. Run `python -m pytest -q -o addopts="" tests/test_launch_gate.py tests/test_fork_policy.py tests/test_release_policy.py` from `C:\Radix`. Report the result and one property the launch-gate tests enforce.

## Answers

1. $1{,}940 \times 300{,}000 = 582{,}000{,}000$; $/525{,}600 = 1{,}107.3\ldots$, floor 1,107; emission $= 2{,}000 - 1{,}107 = 893$ atoms; treasury 89; miner 804 plus fees.
2. No rule can spend it (no spending path; E-1's expenditure clause is open by decision); it is not a note and no key holds it (it exists only as a ledger entry keyed by height and in `supply.minted`); and the RPC reports it under `burned` with `spendable: false`. The 10% is permanently out of circulation.
3. Opening permits a **mainnet node to start**; it proves independent reviewers signed the declared parameter block over six scopes at the exact parameter hash. It does not prove the design is safe, change a consensus constant or constitute an audit. It requires: trusted reviewer keys (≥2), a finalised genesis, an allowed recipient-discovery value, and a signed audit manifest.
4. D13 changed the difficulty rule's timestamp input and retired block protocol version 1 (the current version is 3 after the later value-binding fork); each version bump changes every block hash including genesis and makes pre-fork state and blocks invalid (refused by name, no migration). The earlier prebuilt release predated a hard fork, so its binaries are refused by a current node; the smoke test now asserts the height-0 tip equals the published genesis hash to catch exactly that.
5. Final at `finalized_height = H + 99` (confirmations ≥ 100), about 3.3 hours later. On the "conflicts with ours at height N, below the finality depth of 100 blocks" report: stop deposits and withdrawals, alert an operator, do not point the node elsewhere — the node is saying its local history is being contradicted, a human-arbitration event.
6. The suites should pass. One enforced property: `MAINNET_SWITCH` is closed (the "launch gate is closed" check), or that `open_launch_gate` refuses with a specific reason for every unmet condition (no trusted key, pending genesis, non-production proof profile, unresolved recipient discovery, etc.).

## Where this lives in the code

- `radix_core/launch.py` — `LaunchParameters`, `LaunchGate`, `MAINNET_SWITCH`, `DEFAULT_GATE`, `open_launch_gate`, `REQUIRED_MAINNET_SCOPES`, `MINIMUM_MAINNET_REVIEWERS`, `PENDING_GENESIS`, `UNRESOLVED_DISCOVERY`.
- `radix_testnet/node.py` — `check_launch_gate`, `requested_network`, the `burned` object and `finality` block in the status payload.
- `radix_testnet/chain.py` — `emission`, `split_reward`, `block_reward`, `TREASURY_BPS`, `SUPPLY_CAP_ATOMS`, `FINALITY_DEPTH`, `finalized_height`, `assert_conservation`.
- Docs: `docs/TREASURY.md`, `docs/DECISIONS.md` (D6, D8, D10, D11, D13), `docs/RELEASING.md`, `docs/FORK-POLICY.md`, `docs/EXCHANGE-INTEGRATION.md`, `docs/WEBHOOKS.md`, `docs/FINALITY.md`, `docs/BLOCKED.md` §6.
- Tests: `tests/test_launch_gate.py`, `tests/test_release_policy.py`, `tests/test_fork_policy.py`, `tests/test_testnet_burned_treasury.py`, `tests/test_testnet_finality.py`, `tests/test_testnet_webhooks.py`, `tests/test_testnet_supply_cap.py`.

## Checkpoint

1. Where does the 10% treasury go, and why can no one spend it?
2. What does the launch gate check, what does opening it permit, and why is it a review record rather than a safety certificate?
3. What is a hard fork's release consequence, and what happened to the one historical prebuilt release?
4. What kind of governance does this project have, and what does "the owner" mean in the decision record?
5. List three claims an exchange may rely on and three it must not make.
