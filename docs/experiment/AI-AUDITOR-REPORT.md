# AI auditor report — mainnet-candidate launch review (P0-1b)

**Dated record (2026-12-04).** This report records the tree as it stood on that date. Where a figure was later
corrected, the text says so; a superseded figure quoted here is history, not a current claim.

> **AI role-play experiment — not an audit by a human, not a third-party audit, no security guarantee.**
> This document was produced by an AI instance taking the *auditor* role under owner-authorised decision
> **D20** (`docs/EXPERIMENT-AI-ONLY.md`). There is no human audit, no independent firm, no third-party
> sign-off and no real-person signature anywhere in this record. It cannot substitute for PLAN items
> **C-3** (external cryptographer review) or **C-4** (third-party audit), and it upgrades no claim. The
> system remains a research prototype: **no value, no sale, no custody, not a currency, not fit to move
> money.**

**Tree audited.** `C:\Radix`, branch `work/ai-only-launch`, HEAD `59fa4de` ("experiment: owner authorises
the AI-only all-roles launch experiment (D20)"), based on `610d791` on `main`. The diff between the two
commits touches only documents (`PLAN.md`, `README.md`, `STATUS.md`, `docs/BLOCKED.md`, `docs/DECISIONS.md`,
`docs/EXPERIMENT-AI-ONLY.md`, `docs/README.md`), so the commands below reproduce the same code as `610d791`.
The other experimental role files in the working tree are not part of this audit.

## 1. What this report is, and what it is not

It is an **internal adversarial audit of the shipped P0-1b construction** by the same model family that
wrote the code, against the 2026-12-04 independent review's findings F1–F8 and their fixes. It reproduces
the shipped attacks and negatives with the repository's own tools, records what ran and what could not run,
files findings with severity, and states an **AI sign-off with conditions** — explicitly a role-play
artefact, not a professional opinion.

It is **not** a security proof, a certification, a statement that the system is safe to launch, a substitute
for an independent cryptographer, or a claim that any external review occurred. The honest summary is: *on
this tree, with these commands, no accepted trace spends a value the opened note does not hold, and no
second spend of one tag is accepted — but that is evidence, not proof, and the load-bearing step (SMILE
extraction, assumption A3) was not re-derived.*

## 2. Scope

**In scope — the shipped P0-1b construction as wired into consensus:**

1. **Class-row value binding:** `M = [A; A′; 0]`; per-member class components on the zero row (0 when the
   anchor ledger records the declared value, 1 otherwise); the relaxed extracted relation `M·s* = c*·E_ι`;
   the constant requirement on `b_ι`; the chain's re-derivation of the statement from its own anchor
   snapshot (`TaggedSpend.value_bound`, `Chain._check_spend`).
2. **The SMILE ring signature and transcript as implemented in Python and inspected in Rust:** `A_ext`
   assembly, tag rows, challenge derivation and unit checks, response norms, ring digest, the tagged proof
   and its 23,808-byte encoding.
3. **The tag double-spend rule:** `T = A′·s`, the same-witness argument, `Chain.spent_tags`, refusal of a
   recorded tag and of one tag twice in one transaction.
4. **The range/carry/balance layers** — slot amounts, α/β bit checks, the relation primitive and its
   2026-12-03 independent-challenge repair, beta/carry transcript absorption — as *implemented but unwired*.
5. **The 2026-12-04 findings F1–F8 and their fixes**, re-checked where executable.

**Out of scope (not reviewed, not claimed):** the **SMILE extraction theorem itself (A3)** — no extractor
is implemented and nothing re-derives ePrint 2021/564; a **full implementation review** — chain, p2p, wallet,
RPC, apps, store, fork choice and network were not audited, only the spend-verification path and tag
registry; **confidential V2** — no implementation exists, its own review found its binding chain does not
close (A11), and nothing here endorses it; **zero knowledge/simulation (A5, Z1), C-17 structural
cryptanalysis, transport, and genesis.**

## 3. Method and reproduced evidence

A finding counts only when a named command reproduces it; what could not run is stated. Commands ran from
`C:\Radix` on 2026-12-04, Windows 11, Python 3.12.10, pytest 9.1.1, numpy 2.1.3, Node v24.21.0. **`cargo`
is not installed on this machine** (finding A-2).

| Command | Actual outcome |
|---|---|
| `python experiments/ai_only/audit_attacks.py` | **9/9 PASS**, 2.2 s, exit 0 (checks in §3.1) |
| `python -m pytest -q tests/test_audit_2026_12_04_fixes.py -o addopts=""` | **4 passed** in 0.99 s (F5a boundary, F5b seam, F7 type check, Rust predicate text) |
| `python -m pytest -q tests/test_value_binding_is_fixed.py -o addopts=""` | **3 passed** in 12.60 s (prover refuses the lie; builder refuses by name; components ledger-only) |
| `python -m pytest -q tests/test_testnet_inflation_regression.py -o addopts="" -m slow` | **4 passed, 4 skipped** in 69.92 s (real Python proofs; Rust leg skipped — stale binary) |
| `python -m pytest -q tests/test_candidate_b_relation_soundness.py -o addopts=""` | **3 passed** in 236.58 s (summed-residual defect asserted positively, then the repair) |
| `python -m pytest -q tests/test_soundness_class_component_boundary.py tests/test_audit_regressions.py -o addopts=""` | **14 passed** in 1.93 s |
| `python -m pytest -q tests/test_testnet_value_binding.py tests/test_differential_rust.py -o addopts=""` | **22 passed, 10 skipped** in 2.46 s (all skips: "the Rust backend is STALE, not built") |
| `python -m pytest -q tests/test_candidate_b_tagged_ring.py -o addopts=""` | **6 passed** in 215.01 s (real tagged proofs, transcript/binding) |
| `python -m pytest -q tests/test_candidate_b_slot_amounts.py -o addopts="" -m slow` | **4 passed** in 172.76 s (range/balance with real proofs) |
| `python -m pytest -q tests/test_launch_gate.py -o addopts=""` | **27 passed** in 1.15 s (gate closed by default; two-reviewer rule) |
| `python scripts/check_docs_truth.py` | `docs are consistent with the code: proof 23296, tagged 23808, protocol 3, envelope 6, B0 2^153.9` (2^153.9 is a generic-attack estimate only, ±15-bit band; not a security level) |
| `node tools/spec/{hash_vectors,wire_vectors,consensus_math}.mjs` | **38/38, 48/48, 46/46** independent-implementation checks |
| `python -c "from radix_testnet import rust_backend as R; print(R.available(), R.stale())"` | `False`; `prove_request.exe` is 24 minutes older than `verifier.rs` |
| `cargo --version` | **not found** — the Rust differential cannot be rebuilt here |

### 3.1 What the audit script checks (`experiments/ai_only/audit_attacks.py`)

It imports the real shipped model (no reimplementation) and prints one `RESULT PASS/FAIL` line per check:
(1) class components derive from the ledger only and a forged class list is discarded by `value_bound`;
(2) class rows are identically zero, so a member stamped 1 has no witness in the image of `M`, and
`0 = c*·b_ι` with `b_ι = 1` (a unit) forces `c* = 0`, which extraction excludes; (3) non-canonical class
components (`X`, the trap `(1,1,…,1)`, `2`, wrong length, `None`) are refused by the verifier API;
(4) the attacker's lying statement and the chain-derived statement have different ring digests; (5) the tag
is witness-deterministic and the real `Chain._check_spend` refuses a recorded tag and a duplicated tag;
(6) F1's floor recomputes to `2^-120.60`, per-challenge `2^-124.47`; (7) Python's inclusive ℓ∞ boundary
matches the Rust source predicate, with runtime parity explicitly not executed; (8) F7 duck-typed outputs
are refused; (9) the F5b statement seam honours `statement_rings()` and `value_bound` clears
`proof_rings`.

**What the script cannot model:** the strongest attack — a genuinely forged proof over the attacker's lying
statement, refused by the chain's derived statement — needs the prover, and one depth-2 Python proof costs
~1–2 minutes, beyond the script's <1-minute budget. That attack is covered by command 4 (two real proofs).
Nothing here breaks the tag reduction; that is a reduction, not a runnable attack at these parameters.

## 4. Findings

**A-1 — Proven soundness is 121–124 bits, not 128 (F1). HIGH; launch-blocking for the claim.**
F1 is quoted in `docs/SOUNDNESS-PROOFS.md` §7, yet `SECURITY_BITS = 128`
(`radix_core/candidate_b/lattice/params.py`) and "128-bit" framing remain. Reproduction: script check 6 —
`32·p^{d/ℓ} = 2^-120.600`, per-challenge `2^-124.469`. No 128/127-bit claim is supported, and the
Fiat–Shamir loss accounting that would turn the floor into a concrete level has not been done.
**Blocking until D21 records the 121–124-bit band and 128-bit framing is removed wherever it could be
published.** The fix is a claim fix, not a code fix; the floor is inherent to SMILE at these parameters.

**A-2 — The Rust implementation is stale relative to its own security fixes (F5). HIGH; launch-blocking.**
The prebuilt binaries in `proof_rust/target/release/` predate `verifier.rs`, which carries the F5a fix, so
`rust_backend.available()` is `False` and every runtime Rust differential skips (commands 7, 13, 14: 10
skips, all "STALE"). F5a/F5b are fixed in source and pinned by tests; F7 is fixed; but **there is no runtime
evidence on this tree that the two implementations agree on a real proof**, and a release carrying the stale
binary would ship a verification predicate older than the repair. `proof_rust/target/` is gitignored, so
this is a build/deployment gap, not a committed artefact. **Blocking until `cargo build --release` is run
from F5-fixed sources and the Rust differential leg is green in CI.** The residual F5c (range/carry
transcript and per-relation challenges are Python-only) is unreachable while that layer is unwired; F5d
(the raw Rust verifier has no class-row concept) is covered only by the wrapper.

**A-3 — The retired public-shift rule is still described as current value binding (F3 residual). MEDIUM;
accept-with-mitigation.**
`docs/CONSENSUS-SPEC.md` §15 (non-normative notes) still narrates the retired shift as the binding — "the
first two keep the value shift from wrapping modulo q … at V = 0 … the shift is the identity, which would
let any key open" (§15-R, lines ≈1007–1013) — and §15-S describes adjusted-statement malleability. More
seriously, `docs/vectors/consensus-v1.json` still contains a `value_binding` block with `shift` and four
`adjusted` cases, and `tests/test_consensus_vectors.py` pins them under "value binding (P0-1)" with "The
public shift `g` is derived, not typed in". The normative §8.2 is correct, and no node path calls the
retired functions, so there is no consensus effect — but an implementer could build the broken rule and
fork. Reproduction: the file reads in §3; `tests/test_consensus_vectors.py` lines ≈183–210.
**Accept-with-mitigation for a no-value research network; label or remove the residue before the
spec/vectors are given to implementers or attached to a mainnet record.**

**A-4 — The raw Rust verifier cannot enforce the class-row constant (F5d). LOW; accept-with-mitigation.**
The class-row argument needs `b_ι` to be a constant 0 or 1; a non-constant component could be a zero divisor
hiding the stamp. The Python verifier (`ring_signature._members`) and the Rust wrapper both refuse
non-constants (commands 2, 6; script check 3), but the raw Rust binary has no class-row concept (reproduced
by the 2026-12-04 review; not re-executable here — stale binary). The node never exposes the raw binary and
the chain re-derives the statement. **Accept-with-mitigation provided the raw binary is never exposed to
untrusted input and the rebuilt wrapper keeps the check.**

**A-5 — L3's tag-uniqueness error term is an estimate, not a proof. LOW; accept-with-mitigation.**
Tag uniqueness needs `c*` to be a unit in every slot. The project has only the uniform-slot heuristic
`32/q^4 ≈ 2^-123`, which the review showed is optimistic against the paper's floor; the exact
challenge-space marginal is not derived (`docs/SOUNDNESS-PROOFS.md` §8 item 9). **Not reproducible without
that derivation** — a stated limitation, not a repairable test. **Accept-with-mitigation only inside the
121–124-bit band.** No second accepted spend of one key with a different tag was found; it needs `c* = 0`,
a non-unit `c*`, or an M-SIS solution.

**A-6 — The range/carry/balance layers have no written α-slot argument and are not bound by consensus
(A6/A7). LOW–MEDIUM; accept-with-mitigation *only while unwired*.**
A6 is **unwritten** (`docs/ALPHA-SLOTS.md`). A7's no-wrap conditions (`K = 30`, amounts `< 2^30`, sums
`< q/2`) are caller invariants, not consensus facts: consensus enforces `MAX_ATOM = q//2` per value and no
per-transaction sum bound, so shipped bounds are looser than the layer's argument. The layer is tested
(command 9: 4 passed; command 5: defect positively asserted, repair passes) but **not called by the chain**.
**Accept-with-mitigation while the layer stays unwired and the activation record keeps it blocked; it
becomes blocking if wired before A6 is written, A7 is enforced and F5c parity exists.**

**A-7 — The mainnet gate's security profile is a reviewer-attestation target, not evidence. LOW;
accept-with-mitigation.**
`radix_core.launch.MAINNET_SECURITY` declares `zero_knowledge_established=True` and "2^154.8 classical",
but the tree's own documents state ZK is **not proven** (`SOUNDNESS-PROOFS.md` §8.7,
`ZK-CONSTRAINTS.md` §1; A5 covers only the rejection-sampling lemma), and 2^154.8 is the M-SIS price, not
A-1's floor. The module says these are "targets the reviewers must attest to"; the gate ships closed, needs
two reviewers and the scopes `{soundness, zero-knowledge, qrom, consensus, recipient-privacy, device-fit}`
(command 10). **Accept-with-mitigation: D21 must not import these values, the gate must stay closed, and
experimental material must print the A-1 band instead.**

**Positive confirmations.** No accepted trace was found that spends a value the opened note does not hold,
or funds two spends from one value: command 4 (real proofs refused by the derived statement),
commands 2/3/6, script checks 1, 2 and 5. F5a, F5b and F7 are fixed and pinned; independent-implementation
suites and the docs gate are green (commands 11–12); the tag registry rule fires before signature work,
which is the correct precedence (script check 5).

## 5. AI sign-off (role-play) and conditions

**I, an AI instance acting as the auditor in the D20 AI-only experiment, do not sign this system off as
audited, secure, or fit to move value.** What I state is narrower: on the tree pinned above, running the
§3 commands, I reproduced the shipped attacks and negatives and could not break S1 (value binding) or S2
(one spend per key) *conditional on assumptions A1–A7 of `docs/SOUNDNESS-PROOFS.md` §2*, and every finding
I could test is recorded. This is a role-play artefact; no human audited this work and no third party signed
it.

**Conditions that must be true before any launch-candidate record may cite this system as reviewed (any
unmet condition is a stop):**

1. **Claim level recorded (A-1).** Owner decision **D21** in `docs/DECISIONS.md` fixes the published claim at
   **≥121-bit soundness in the 121–124-bit band**, with the F1 floor stated, **no 128-bit claim, no
   confidentiality claim**, public amounts, and anonymity stated as `n_V`; every surface is checked against
   that wording.
2. **Known limitations published.** A3 unproven and external; A6 unwritten; A7 a caller invariant; the
   `c*`-unit marginal undetermined; F2's corrected tag reduction; V2 unclaimed; C-17 open.
3. **Two-implementation parity re-established (A-2).** Build Rust from F5-fixed sources; Rust differential
   green in CI on the release commit; rebuilt binary SHA-256 recorded; F5a–F5d re-checked at runtime.
4. **Specification and vector currency fixed (A-3).** Retired shift labelled or removed from
   `docs/CONSENSUS-SPEC.md` §15 and the `value_binding` vector block; docs gates green on the release
   commit.
5. **The mainnet gate stays closed (A-7).** `MAINNET_SWITCH.is_open` remains `False`, its trusted-reviewer
   tuple empty, and no artefact claims its attestation scopes are satisfied. Those two reviewer
   attestations are human acts this experiment cannot produce.
6. **Monitoring live before activation.** Genesis/identity guard, two independent seeds, proof-rejection
   rate, supply-invariant and no-block alerts, halt and rollback rehearsed, status page hosted
   independently, and the `P0` checklist rows actually executed — without claiming the real-people rows
   were done.
7. **No value, no sale, no custody, experiment label on every page.** Nothing may describe the result as an
   audit, certification, security guarantee or real third-party review.

**This sign-off cannot substitute for C-3/C-4.** It is an internal, same-model, non-human review; it creates
no external reviewer, accountable firm or legal opinion. The mainnet gate's two-signature requirement is
precisely the control this report cannot satisfy.

## 6. What a real auditor should still do (C-3/C-4 scope)

1. **Re-derive or refute A3 for the extended 24-row relation:** SMILE knowledge soundness for
   `M = [A; A′; 0]`, the added unit checks, the ring digest inside the `c′` hash, and Fiat–Shamir
   *knowledge* soundness for arbitrary statements (F4: the paper proves unforgeability for honest keys, not
   this). A mechanised extractor or a written M-extension proof is the single most valuable deliverable.
2. **Do the Fiat–Shamir loss accounting** that turns the 2^-120.6 floor into a concrete level, and derive
   the exact `c*`-unit marginal that L3/S2 depends on (F2, open item 9).
3. **Independently review the Rust verifier** against Python — transcript order/labels, canonical decoding,
   ℓ∞/ℓ2 bounds, unit checks, class-row assembly, domain separation — and re-run the differential on valid
   and deliberately broken proofs after a fresh build.
4. **Audit the range/carry/balance layer as if it would be wired:** write A6, enforce A7 or explain why not,
   and establish the per-relation-challenge repair and transcript absorption in both implementations.
5. **Audit the ZK/anonymity claim**, including A5's rejection-sampling lemma and the abort-distribution
   timing channel, because the product claim is signer anonymity.
6. **Audit chain integration around the spend path:** anchor-state snapshot semantics, tag registry under
   reorg/persistence/checkpoints, replay refusal, statement derivation, and the
   `_apply(verify_transactions=False)` local-trust path (F6).
7. **Audit operations and genesis:** a real multi-party ceremony, the repo-derivable mining-wallet exposure
   (A3-H3), key custody, monitoring, and the gate's human attestations.
8. If V2 is ever proposed for launch, audit it from scratch — different statement, own assumptions
   (CB-1/A8, A9, A10, A11), and a review that found its binding chain does not close.

## 7. The strongest argument against launching

The construction's central security claim rests on an **unproven external assumption** (SMILE extraction,
A3) and its own proof-system floor is `2^-120.6`, below the target once advertised. No in-repository testing
can turn "the same model could not break its own construction with its own tests" into a proven property,
and this tree cannot even show two implementations agreeing on a real proof because the Rust binary is stale
relative to its fixes. That combination supports **a monitored, no-value research network with a
121–124-bit conditional, unaudited claim**, not a "mainnet-candidate" launch in the audited sense. The
strongest single sentence: *the one step that prevents a value forgery has never been checked by anyone who
did not write the code, and the repository's own numbers say its proven soundness is below the level the
launch language implies.*

## 8. What this review did not check (and why that matters)

The full suite was not run (targeted suites were chosen for the audited layers; the only full-suite claim is
the repository's own). The Rust differential was not runnable (no toolchain, stale binary). No extractor,
mechanised proof or network run was performed; no ZK, C-17, transport, wallet or genesis review was
attempted; the SMILE paper was not re-read in full. Nothing here is an opinion on practical exploit cost,
and no finding was validated by an independent party. The report is a starting map for the reviewer in §6,
not a substitute for them.

---

*AI role-play experiment — not an audit by a human, not a third-party audit, no security guarantee, no
value. Findings were recorded and reproduced before being reported; where a reproduction was impossible in
this environment, that is stated rather than smoothed over.*
