# The AI-only experiment — taking every role

**Status: owner-authorised experiment, 2026-12-04. Nothing here is a third-party audit, legal advice, a security
guarantee, or a real multi-party ceremony.** This page is the contract for the experiment: the owner asked the AI to
take every role — owner, cryptographer, auditor, lawyer, release engineer, ops, comms — and to act on the assumption
that the project's own analyses are correct, so the question "what can one AI build by itself?" has an honest answer
instead of a queue of external people.

## The two rules that do not change

1. **Every artifact produced under this experiment is labelled.** "AI role-play experiment — no human/independent
   review, no third-party audit, no security guarantee." Simulated roles are never presented as real people, and no
   page may claim an audit, legal review or external sign-off that did not happen.
2. **No value, no sale, no false safety.** No token sale, no custody, no exchange, no financial return; the site's
   "not a currency, do not move money" warning stays. A claim may be *published* only after being recorded as an
   explicit owner decision in `docs/DECISIONS.md` (D20, D21, …). Everything else remains a research prototype.

## What "assume the analyses are correct" means

For **internal decisions only**, the AI may proceed as if the project's written analyses and self-reviews are correct:
the P0-1b class-row binding, the SOUNDNESS-PROOFS lemmas, the estimator figures (with their stated ±15-bit band), the
F1 knowledge-error floor, and the negative findings of the 2026-12-04 review as fixed. It may *not* rewrite history:
the documents' limitations remain published, and the gap to a real audit (C-3/C-4), a real genesis ceremony (E-3), real
legal advice (E-5) and real ops staffing (X-5) is still stated wherever it matters. The experiment tests what the AI
can build alone; it does not pretend the missing people were there.

## Roles and deliverables (all under `docs/experiment/` + `experiments/ai_only/`)

| Role | Deliverable | What it decides / produces |
|---|---|---|
| **Auditor** | `AI-AUDITOR-REPORT.md`, `audit_attacks.py` | internal adversarial audit of the shipped construction; reproduced attacks/negatives; findings with severity; sign-off conditions (explicitly not an independent audit) |
| **Cryptographer** | `CLAIM-LEVEL-DECISION.md`, `AI-CRYPTOGRAPHER-REPORT.md` | the published claim level after F1 (recommended: ≥121-bit soundness, no 128-bit claim, public amounts, anonymity = n_V), exact publishable wording, residual risks |
| **Lawyer / compliance** | `AI-LEGAL-REPORT.md` | entity/jurisdiction options, no-sale/security posture, terms/privacy drafts, AML/sanctions posture, the legal blockers a human must close |
| **Genesis** | `GENESIS-CEREMONY-REHEARSAL.md`, `genesis_ceremony.py`, test | deterministic 3-party ceremony rehearsal against the repo's real genesis rules; reproducibility; failure modes; the gap to a real air-gapped ceremony |
| **Release / ops / comms** | `AI-RELEASE-OPS-REPORT.md`, `LAUNCH-CHECKLIST.md` | release build/signing, activation gate, monitoring, runbooks, rollback, comms, seed/bootstrap, go/no-go table |

## The owner decisions this experiment records

- **D20 — the AI-only experiment itself.** The owner authorises the AI to take every role, assumes the project's own
  analyses correct for internal decisions, and requires the labelling/no-sale rules above. No security claim is
  upgraded by D20.
- **D21 — the published claim level.** To be recorded only after the cryptographer-role report: the exact claim the
  project may publish (expected: ≥121-bit soundness under A1–A7 with the F1 floor stated; **127/128-bit claims and
  confidentiality claims are withdrawn**; amounts public; effective anonymity set n_V). Until D21 exists, nothing new
  is claimed.
- **D22 — the genesis/launch parameters and activation gate.** To be recorded only after the genesis rehearsal and the
  release/ops report: network magic, genesis hash for launch candidates, activation record format, and what "launch"
  means under the experiment (a monitored research network with no value, not a currency launch).

## Success criteria

The experiment succeeds when: all five role reports exist and are merged; every claim in them traces to a command/file;
the genesis rehearsal is reproducible and tested; the launch checklist is executable in order; D20–D22 are recorded;
the docs gates and tests are green; and the package states clearly what still requires real people (audit, ceremony,
legal, ops). It fails if any role report invents an external fact, claims a real audit/legal review, or upgrades a
claim without a recorded owner decision.

## What this experiment cannot do

It cannot produce a genuine independent audit, a real multi-party air-gapped ceremony, qualified legal advice, or
staffed operations. It cannot make the network value-bearing or fit to move money. It cannot erase the unproven SMILE
extraction assumption, the F1 floor, or the evidence that confidential amounts (V2) are not claimable on either route.
Those facts stay in the record, and the launch-candidate package says so on its first page.

---

**How to read the package:** start with `AI-AUDITOR-REPORT.md` (what could go wrong), then `CLAIM-LEVEL-DECISION.md`
(what may be said), then `AI-LEGAL-REPORT.md` (what may be operated), then `GENESIS-CEREMONY-REHEARSAL.md` (what may be
started), then `AI-RELEASE-OPS-REPORT.md` + `LAUNCH-CHECKLIST.md` (how to start it safely enough for a research
network). Every page carries the experiment label; none is a substitute for the human work it names.
