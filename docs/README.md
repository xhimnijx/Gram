# Documentation index

Ninety-one documents, which is too many to browse. This page puts them in the order a person actually needs them.

Start with the **[README](../README.md)**, then come back here.

---

## 1. Understand the project

Read in this order. Each one assumes only the previous.

| Document | What it gives you |
|---|---|
| [`../PLAIN-ENGLISH.md`](../PLAIN-ENGLISH.md) | The whole thing with no jargon at all |
| [`../STATUS.md`](../STATUS.md) | Dated and honest: what works, what broke, what the numbers are |
| [`../vault/`](../vault/) | The full explanation, from A-Level maths upwards |
| [`PAPER.md`](PAPER.md) | An implementation-study draft, with the claims and their limits |
| [`DECISIONS.md`](DECISIONS.md) | Every architecture decision, frozen, with the reasoning |
| [`NAMING.md`](NAMING.md) | Why the project is Gram while the packages are still `radix_*` |

## 2. The security argument — and its holes

**This is where a reviewer should start.** Everything else is a transcription of a published scheme except the value
binding, which is original to this project and was independently reviewed at Scope A/B on 2026-12-04 (findings
recorded in `AUDITS/2026-12-04-independent-cryptographer.md`); it is not certified by an audit.

| Document | What it covers |
|---|---|
| [`../AUDIT-BRIEF.md`](../AUDIT-BRIEF.md) | **Start here for an audit.** Scope, assumptions, open items, reproduction commands, and what a useful report looks like |
| [`../AUDIT-BRIEF-V2.md`](../AUDIT-BRIEF-V2.md) | **The V2 design review brief** (D15): what an independent cryptographer should attack in the confidential-amounts construction, its stated assumptions, and how to reproduce the toys |
| [`SOUNDNESS-PROOFS.md`](SOUNDNESS-PROOFS.md) | **The novel construction.** How a spend is bound to a real note: assumptions, lemmas, and the eight things it does not prove |
| [`VALUE-BINDING.md`](VALUE-BINDING.md) | The **superseded** design note of the retired public-shift construction (kept as history) |
| [`VALUE-BINDING-REVIEW.md`](VALUE-BINDING-REVIEW.md) | **THE REVIEW THAT BROKE IT.** An independent review showing P0-1 does not bind value; the pin is now `tests/test_value_binding_is_fixed.py`, asserting the forgery is refused |
| [`SITE-VISUALISATIONS.md`](SITE-VISUALISATIONS.md) | **Direction: the site as a live view of the network** -- real-time visualisations, the truth/privacy rules they must obey, and a phased path |
| [`REVIEWS-2026-12-03.md`](REVIEWS-2026-12-03.md) | **Three adversarial reviews**: what they found, what was fixed, what a human should look at next |
| [`AUDITS/2026-12-04-independent-cryptographer.md`](AUDITS/2026-12-04-independent-cryptographer.md) | **The 2026-12-04 independent review** of value binding and the SMILE/transcript path (Scope A/B): findings F1-F8, answers to the audit brief's seven questions, and what was not audited |
| [`AUDITS/2026-12-04-confidential-v2-design-review.md`](AUDITS/2026-12-04-confidential-v2-design-review.md) | **The independent review of the Confidential V2 design** (2026-12-04): findings A1-G8, the decisive off-slot/pad/extraction reproductions, and the eight changes required before any V2 claim |
| [`AUDITS/2026-12-04-confidential-v2-design-review-round2.md`](AUDITS/2026-12-04-confidential-v2-design-review-round2.md) | **The round-2 independent review of the remediation**: page-one fatal lines (A11 structural, E7 wrong equation, A6 203 roots), the Q1–Q7 answers, and the recommendation to pause the claim track |
| [`CONFIDENTIAL-V2-CB1-EXPERIMENT.md`](CONFIDENTIAL-V2-CB1-EXPERIMENT.md) | The scaled CB-1 experiment (C-34): what was searched, the results and the honest limitation that it neither falsifies nor supports CB-1 at V2 |
| [`CONFIDENTIAL-V2-ESTIMATOR-RUN.md`](CONFIDENTIAL-V2-ESTIMATOR-RUN.md) | The C-35 C-2 estimator run: B0-V2 estimates (2^122.06 classical for C-1), unpriced rows, commands and limitations |
| [`ROUTE-II-COSTING.md`](ROUTE-II-COSTING.md) | **Route-(ii) costing and D19**: the ULP/fully-splitting-modulus verdict, the component summaries, and why the V2 claim track is stopped |
| [`EXPERIMENT-AI-ONLY.md`](EXPERIMENT-AI-ONLY.md) | **The owner-authorised AI-only experiment**: take every role, drive toward a mainnet-candidate launch under the D20 rules, and label every artifact as AI role-play |
| [`experiment/LAUNCH-READINESS-REVIEW.md`](experiment/LAUNCH-READINESS-REVIEW.md) | **The AI-only launch-readiness capstone**: five roles, P0 conditions, and the verdict — not a value launch |
| [`experiment/AI-AUDITOR-REPORT.md`](experiment/AI-AUDITOR-REPORT.md) | AI auditor report: reproduced attacks, findings A-1..A-7, sign-off conditions (not an independent audit) |
| [`experiment/CLAIM-LEVEL-DECISION.md`](experiment/CLAIM-LEVEL-DECISION.md) | The D21 claim level: ≥121-bit soundness under A1–A7, exact publishable wording, prohibited words |
| [`experiment/AI-CRYPTOGRAPHER-REPORT.md`](experiment/AI-CRYPTOGRAPHER-REPORT.md) | AI cryptographer report: re-derived lemmas, assumptions, residual risks, recommendation |
| [`experiment/AI-LEGAL-REPORT.md`](experiment/AI-LEGAL-REPORT.md) | AI legal/compliance report: entity options, no-sale posture, terms/privacy drafts, human-lawyer gaps |
| [`experiment/GENESIS-CEREMONY-REHEARSAL.md`](experiment/GENESIS-CEREMONY-REHEARSAL.md) | Deterministic 3-party genesis rehearsal: transcript, hashes, failure modes, gap to a real ceremony |
| [`experiment/AI-RELEASE-OPS-REPORT.md`](experiment/AI-RELEASE-OPS-REPORT.md) | AI release/ops/comms report: what is ready, launch blockers, go/no-go table |
| [`experiment/LAUNCH-CHECKLIST.md`](experiment/LAUNCH-CHECKLIST.md) | Ordered launch checklist (P0/P1/P2) with commands and file references |
| [`ROUTE-II-ULP.md`](ROUTE-II-ULP.md) | The ULP proof-system component: primitives, what the current relation cannot express, toy evidence, size order |
| [`ROUTE-II-MODULUS.md`](ROUTE-II-MODULUS.md) | The fully-splitting modulus: candidate primes, extraction marginals, boost limits, C-2/C-17 re-runs |
| [`ROUTE-II-IMPLEMENTATION.md`](ROUTE-II-IMPLEMENTATION.md) | Engineering/fork/audit cost: 13 workstreams, 16–30 months, budget supersession |
| [`ROUTE-II-CLAIM-FEASIBILITY.md`](ROUTE-II-CLAIM-FEASIBILITY.md) | Claim-level arithmetic and go/no-go criteria: no 128-bit claim on either route |
| [`CONFIDENTIAL-V2.md`](CONFIDENTIAL-V2.md) | **Owner decision D15: private amounts + unfiltered ring anonymity** -- the programme brief, contract and workstream tracking |
| [`CONFIDENTIAL-V2-DESIGN.md`](CONFIDENTIAL-V2-DESIGN.md) | The V2 construction design (slot-0 route), with the 24-row layout reconciliation note |
| [`CONFIDENTIAL-V2-ASSUMPTIONS.md`](CONFIDENTIAL-V2-ASSUMPTIONS.md) | The V2 assumptions/evidence ledger: 6 inherited + 6 new assumptions and the minimum evidence set |
| [`CONFIDENTIAL-V2-A11-ANALYSIS.md`](CONFIDENTIAL-V2-A11-ANALYSIS.md) | The decisive A11 analysis: why `c*`-scaled extraction cannot close, and the four repair routes |
| [`CONFIDENTIAL-V2-A9-COMPOSITION.md`](CONFIDENTIAL-V2-A9-COMPOSITION.md) | The composition specification (one `c'`, shared `c*`, two descents) and its cost/attack model |
| [`ALPHA-SLOTS-V2.md`](ALPHA-SLOTS-V2.md) | The draft A6 α-slot argument for V2; its own arithmetic rejects a 2^-120 claim |
| [`ALPHA-SLOTS-V2-U1.md`](ALPHA-SLOTS-V2-U1.md) | The U1 non-degeneracy draft: what is proved at toy scale, the 147/209-root account, and the open F6 composition question |
| [`CONFIDENTIAL-V2-PAD-RULE.md`](CONFIDENTIAL-V2-PAD-RULE.md) | Normative pad freshness rule, the index-revealing failure, and the pool-share effective set |
| [`CONFIDENTIAL-V2-FORK-PLAN.md`](CONFIDENTIAL-V2-FORK-PLAN.md) | Activation records, per-network magic, block-hash-bound rewards, state-root completeness |
| [`CONFIDENTIAL-V2-PRICING.md`](CONFIDENTIAL-V2-PRICING.md) | What must be priced, which estimator run produces it, and the F2 ceiling |
| [`CONFIDENTIAL-V2-FIGURE-LEDGER.md`](CONFIDENTIAL-V2-FIGURE-LEDGER.md) | Current vs retired V2 figures, so no document quotes the retired set |
| [`ANONYMITY.md`](ANONYMITY.md) | What 1,024 means and what it does not: the effective anonymity set, measured and bounded |
| [`DESKTOP.md`](DESKTOP.md) | The three desktop applications -- wallet, node and miner -- as three separate programs |
| [`ZK-CONSTRAINTS.md`](ZK-CONSTRAINTS.md) | **Why confidential amounts are blocked here**: the obstruction, the five constraints, and what a researcher must show to overturn it |
| [`SOUNDNESS-PROOFS.md`](SOUNDNESS-PROOFS.md) | **The written soundness argument** (C-5): the assumption-to-theorem chain for spend authority, the tag and the range layer, with every gap listed |
| [`C15-THIRD-IMPLEMENTATION.md`](C15-THIRD-IMPLEMENTATION.md) | The independent JavaScript implementation of the consensus hashing layer, and what it does and does not cover |

> **These documents are checked against the code.** `python scripts/check_docs_truth.py` derives the proof, wire, version, estimator and genesis figures and fails on a document that states a superseded one -- or on one that quotes a figure without declaring itself a dated record. CI runs it; see [`CONTRIBUTING.md`](../CONTRIBUTING.md).
| [`C-1-VALUE-BINDING.md`](C-1-VALUE-BINDING.md) | Why hiding amounts does not work at these parameters (D9) |
| [`ESTIMATOR.md`](ESTIMATOR.md) | The missing security estimate, and what blocks it |
| [`E-2-SECURITY-BUDGET.md`](E-2-SECURITY-BUDGET.md) | What a 51% attack costs, by coin price -- and the `block_work` scale error that would have made it absurd |
| [`../REVIEW-FINDINGS.md`](../REVIEW-FINDINGS.md) | What two independent reviewers found — four real defects, retractions included |
| [`../REVIEW-REQUEST.md`](../REVIEW-REQUEST.md) | The brief for the next review |
| [`P0-REGRESSION-AUDIT.md`](P0-REGRESSION-AUDIT.md) | Mutation audit: does each security fix's test actually fail without the fix? |
| [`AUDIT-REMEDIATION.md`](AUDIT-REMEDIATION.md) | Findings and how each was closed |
| [`KDF-REVIEW.md`](KDF-REVIEW.md) | Key derivation, reviewed |
| [`C-10-CONSTANT-TIME.md`](C-10-CONSTANT-TIME.md) | What is and is not constant-time |
| [`C-17-STRUCTURAL.md`](C-17-STRUCTURAL.md) | Structural security review |
| [`FORMAL-ARITHMETIC.md`](FORMAL-ARITHMETIC.md) | Arithmetic checked formally, not by example |

## 3. How consensus works

| Document | What it covers |
|---|---|
| [`CONSENSUS-SPEC.md`](CONSENSUS-SPEC.md) | The normative specification — a third party could implement from this |
| [`CONSENSUS.md`](CONSENSUS.md) | The same rules explained, with the sizing maths |
| [`LWMA-REVIEW.md`](LWMA-REVIEW.md) | The difficulty review that found the time-warp defect, and its fix (D13) |
| [`CONSENSUS-TESTS.md`](CONSENSUS-TESTS.md) | Which tests could mask a consensus defect, and which cannot |
| [`FINALITY.md`](FINALITY.md) | Finality depth and weak subjectivity |
| [`HEADER-COMMITMENTS.md`](HEADER-COMMITMENTS.md) | Transaction and state roots, and why the header needed them |
| [`GENESIS-HASH.md`](GENESIS-HASH.md) | The published genesis hash, its inputs, and every superseded one |
| [`GENESIS.md`](GENESIS.md) | How genesis is derived |
| [`TREASURY.md`](TREASURY.md) | Emission, the treasury, and the burn (D10) |
| [`FEES-AND-REPLACEMENT.md`](FEES-AND-REPLACEMENT.md) | Fees and replace-by-fee |
| [`COIN-SELECTION.md`](COIN-SELECTION.md) | How the wallet picks notes |

## 4. Primitives and proofs

| Document | What it covers |
|---|---|
| [`ALPHA-SLOTS.md`](ALPHA-SLOTS.md) | The range-constraint change specification |
| [`COMPRESSION.md`](COMPRESSION.md) | What is left of the 4 KB target and why it stops there |
| [`CONFIDENTIAL-TRANSACTIONS.md`](CONFIDENTIAL-TRANSACTIONS.md) | Hiding amounts, in detail |
| [`PROOF-BUDGET.md`](PROOF-BUDGET.md) | Proof and verification cost, per phase |
| [`BATCH-VERIFICATION.md`](BATCH-VERIFICATION.md) | Verifying many inputs at once |
| [`F1-PROVER-DEVICE-FIT.md`](F1-PROVER-DEVICE-FIT.md) | Does a phone fit? Measured profile and memory floor |
| [`F7-SOAK.md`](F7-SOAK.md) | The sustained-load soak, and why it says INCOMPLETE |

## 5. The network

| Document | What it covers |
|---|---|
| [`WIRE-PROTOCOL.md`](WIRE-PROTOCOL.md) | Message formats |
| [`WIRE-V5.md`](WIRE-V5.md) | A dated record: wire v5 is retired (current: protocol 3, envelope 6) |
| [`TRANSPORT-ENCRYPTION.md`](TRANSPORT-ENCRYPTION.md) | The hybrid X25519 + ML-KEM handshake and AES-GCM frames |
| [`GOSSIP.md`](GOSSIP.md) | Inventory gossip and relay |
| [`N-6-DISCOVERY.md`](N-6-DISCOVERY.md) | Bootstrap, peer store, and a **measured** eclipse defence |
| [`N-7-PEER-SCORING.md`](N-7-PEER-SCORING.md) | Scoring, bans — and every rule deliberately not shipped because it could be aimed at honest peers |
| [`N-8-DOS-HARDENING.md`](N-8-DOS-HARDENING.md) | Per-peer budgets and abuse thresholds |
| [`N-10-SYNC.md`](N-10-SYNC.md) | Headers-first sync |
| [`N-11-MEMORY.md`](N-11-MEMORY.md) | The memory bound, proved by RSS in a child process |
| [`LATENCY.md`](LATENCY.md) | Propagation measurements |
| [`G-5-NETWORK-SCALE.md`](G-5-NETWORK-SCALE.md) | Fork, partition, reorg and restart with 100 loopback listeners in one process (not real hosts), and what it cost |
| [`S-7-SIGNED-CHECKPOINTS.md`](S-7-SIGNED-CHECKPOINTS.md) | Signed checkpoints |

## 6. Storage and scale

| Document | What it covers |
|---|---|
| [`S-1-DATABASE.md`](S-1-DATABASE.md) | The SQLite store and its migrations |
| [`S-3-INDEXING.md`](S-3-INDEXING.md) | Index design and the quadratic that was found |
| [`S-5-PRUNING.md`](S-5-PRUNING.md) | Pruning policy (D12) |
| [`S-8-CAPACITY.md`](S-8-CAPACITY.md) | Capacity and growth |
| [`HARDWARE.md`](HARDWARE.md) | What hardware a node needs |
| [`DIFFERENTIAL.md`](DIFFERENTIAL.md) | The two-implementation differential harness |

## 7. Wallets and users

| Document | What it covers |
|---|---|
| [`CLI.md`](CLI.md) | Every command |
| [`RPC.md`](RPC.md) | The HTTP API contract — and the generated OpenAPI schema and generated Python client (section 13) |
| [`API-REFERENCE.md`](API-REFERENCE.md) | Endpoint reference |
| [`rpc/v1.openapi.json`](rpc/v1.openapi.json) | **The machine-readable contract.** Generated from `RPC_V1_ROUTES`; the Python SDK is generated from it, and drift in either direction fails a test |
| [`QUICKSTART.md`](QUICKSTART.md) | The shortest path to a running node |
| [`W-4-OS-KEYSTORE-AND-SIGNER.md`](W-4-OS-KEYSTORE-AND-SIGNER.md) | OS keystore, and signing outside the node process |
| [`W-5-VIEW-KEYS.md`](W-5-VIEW-KEYS.md) | Watch keys and viewing capability |
| [`WEBHOOKS.md`](WEBHOOKS.md) | Merchant webhooks, including reorg compensation |
| [`FAUCET.md`](FAUCET.md) | The testnet faucet |
| [`EXCHANGE-INTEGRATION.md`](EXCHANGE-INTEGRATION.md) | What an exchange must do |
| [`EXPLORER.md`](EXPLORER.md) | The block explorer |
| [`UNITS.md`](UNITS.md) | The unit and decimals standard: what an atom is, how an amount is rendered and parsed, and which surfaces agree (E-8) |

| [`BLOCKED.md`](BLOCKED.md) | **Every open item and exactly what would unblock it** -- the request list rather than a silence |

## 8. Operations

| Document | What it covers |
|---|---|
| [`RUNBOOKS.md`](RUNBOOKS.md) | Start, stop, upgrade, rollback, restore, halt |
| [`INCIDENT-RESPONSE.md`](INCIDENT-RESPONSE.md) | Severity classes, authority, the first 30 minutes |
| [`ABORT-PLAN.md`](ABORT-PLAN.md) | What to do if genesis or the early chain is wrong — rehearsed |
| [`../DEPLOY.md`](../DEPLOY.md) | Deploying a node on a second machine |
| [`DEPLOY-DRIFT.md`](DEPLOY-DRIFT.md) | Where the documentation had drifted from the code, and the fix |
| [`REPRODUCIBILITY.md`](REPRODUCIBILITY.md) | Reproducible builds |
| [`RELEASING.md`](RELEASING.md) | Release cadence, versioning scheme, support window and what must be green (O-10) |
| [`FORK-POLICY.md`](FORK-POLICY.md) | Hard forks, emergency response, and the D13 worked example (X-7) |

---

## Conventions used in these documents

- **Measured** means a number produced by running something on a stated machine, with the command recorded.
  **Projected** means extrapolated, and every projection says what it assumes.
- **REHEARSED** means a procedure was performed and timed. **UNREHEARSED** means it was written and not performed,
  and says what it would need.
- A document that describes a rejected design is not wrong. A document that describes a rejected design as if it
  were the running system is, and get corrected.
