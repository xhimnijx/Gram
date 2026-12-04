# Launch-readiness review — AI-only experiment (2026-12-04)

**AI role-play experiment — no human/independent review, no third-party audit, no security guarantee.** This is the
capstone of the owner-authorised AI-only experiment (D20): five role workstreams plus the lead's synthesis, deciding
what the project may do next when the AI takes every seat.

## Verdict

**Not approved to launch a currency or anything that carries value.** **Approved, under the experiment's rules, to
prepare a monitored, value-free research network as a mainnet-candidate rehearsal** — and only after the P0 conditions
below are met. The single honest sentence: *the evidence supports a carefully labelled research network with an
unaudited, conditional ≥121-bit claim, not a launch of money.*

## What each role concluded

| Role | Conclusion | Evidence |
|---|---|---|
| **Auditor** | No accepted value-forgery or double-spend trace reproduced. Two HIGH launch-blocking findings: F1 floor proves 121–124 bits (not 128; `SECURITY_BITS=128` framing unsupported until D21 records the band) and the Rust binary is stale, so there is no runtime two-implementation parity. Residuals: spec/vector public-shift prose (F3), raw-Rust class-row boundary, `c*`-unit term is an estimate, A6/A7 unwired, mainnet gate values are attestation targets. Sign-off: conditions, explicitly not an independent audit. | `AI-AUDITOR-REPORT.md`, `experiments/ai_only/audit_attacks.py` (9/9 PASS), real-proof inflation suite 4 passed |
| **Cryptographer** | Claim level: **at least 121-bit soundness for the shipped P0-1b value binding under A1–A7, bounded by the F1 floor (≈2^-120.6; 121–124 band, not 128)**; amounts public; effective sender anonymity set n_V; **no confidentiality claim**. 128-bit claims, "audited", 1,024 anonymity and absolute-security wording are prohibited. AI-recorded under D20; C-3 still required before any external claim. | `CLAIM-LEVEL-DECISION.md`, `AI-CRYPTOGRAPHER-REPORT.md`; soundness/tag suites 67 passed (+4 skipped Rust), formal arithmetic 25/25 |
| **Lawyer** | No entity for a no-sale research launch: individual research project + disclaimers + contributor policy. Security/AML risk low-but-non-zero on current facts and flips immediately on any sale, market, custody or return marketing. Top legal blockers: missing terms/privacy policy on a live site; faucet/nginx logs personal data; name overlap risk ("Gram"/"radix_*" vs UK "RADIX" marks); "no token" wording must become "no token sale/offering/market"; unaudited code plus any security claim is the main misrepresentation exposure. Real lawyer needed for E-5. | `AI-LEGAL-REPORT.md` |
| **Genesis** | A deterministic 3-party commit-reveal rehearsal reproduces the repo's genesis rules: launch-candidate rehearsal hash `e9e0674114d9735cde80dcfe0ff841e368de3d1f1670fdddf6226dabb8ff2224`, published testnet genesis conformity PASS (`1101e0d5…`), seed/transcript digests pinned, reproducibility and six reveal orders identical, refusals fail closed (exit 3/4/5). Gap: one process, no independent people/air gap/witnesses; rehearsal secrets public; last-revealer veto modelled but unsolved. D22 records parameters; a real ceremony (E-3) remains open. | `GENESIS-CEREMONY-REHEARSAL.md`, `experiments/ai_only/genesis_ceremony.py`, 17 tests |
| **Release/ops/comms** | Build reproducible on one machine (3/3 byte-identical), versioning/SBOM/pip-audit clean, activation and metrics machinery present, abort drill re-run exit 0. Not ready: no deployed launch infrastructure (monitoring never deployed, no paging, no seed/DNS/DoS/multi-region), site is one laptop behind a Cloudflare Tunnel (single point of failure), no stagenet 90-day rehearsal, 50-node propagation 26.3–26.8 s vs 6 s target, ops unstaffed (X-5), audit attestations absent (gate closed). | `AI-RELEASE-OPS-REPORT.md`, `LAUNCH-CHECKLIST.md` |

## P0 conditions before a monitored research network may be started

1. **D21 recorded** with the exact publishable wording; every page/site/README claim corrected; 128-bit and
   confidentiality wording removed; "not audited" present everywhere it matters.
2. **Rust rebuilt from F5-fixed sources and the differential green**; the second implementation must agree at runtime.
3. **Residues fixed:** F3 public-shift prose removed from spec/vectors; A6/A7 status stated; raw-Rust boundary
   documented; mainnet-gate values not presented as evidence (gate stays closed with empty reviewer keys).
4. **Legal minimum:** terms, privacy policy, provider identity, no-sale wording, name clearance (E-5 human lawyer
   still required for final documents).
5. **Ops minimum:** at least two seed nodes, deployed monitoring/alerts/paging/external probe, status page, staffed
   rota, rollback drill, a stagenet/soak window — none of which the AI can staff.
6. **Real ceremony or an explicitly temporary public-seed research launch:** the rehearsal is not an air-gapped
   ceremony; if the experiment proceeds anyway, label it "temporary research genesis, not a launch", publish the seed
   provenance, and keep the mainnet switch closed.
7. **Value-free rule enforced:** no sale, no market, no custody, no return marketing; the site warning stays; any change
   requires a human legal/owner decision outside this experiment.

## What the experiment demonstrated — and what it did not

**Demonstrated:** one AI can, in a day, produce a converging multi-role package — adversarial audit with reproduced
attacks, a defensible 121-bit claim decision, legal analysis with dated current-law citations and a no-sale posture, a
deterministic genesis rehearsal, and a release/ops readiness plan — and can honestly say what is missing.

**Not demonstrated / impossible alone:** a genuine independent audit (C-3/C-4), a real air-gapped multi-party
ceremony (E-3), qualified legal advice (E-5), staffed operations (X-5), signed platform certificates, third-party
reproduction, 90-day testnet soak, or any security guarantee. The AI cannot make the network fit for money, and the
package says so on every page.

## Recommendation to the owner

1. **Do not launch value.** Keep the "research prototype, no value" line.
2. **Record D21** as the published claim level, with the exact wording and prohibited-words list.
3. **Treat the launch-candidate as a monitored research network**: close P0 items, keep the mainnet switch closed,
   publish the honest limitations, and use the exercise to gather real testnet evidence (T-8/stagenet).
4. **Book the human work**: audit (C-3/C-4), lawyer (E-5), ceremony (E-3), ops (X-5) — the experiment's own reports
   name them and nothing in this package substitutes for them.

**Final label: this is a launch-readiness *experiment*, not a launch approval. The maximum defensible statement is the
D21 claim, and the maximum defensible action is a labelled, value-free research network.**
