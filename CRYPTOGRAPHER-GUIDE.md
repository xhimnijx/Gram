# Cryptographer's guide: reviewing the value-binding claim

**A handoff package for an independent cryptographer or audit firm.** It says what to run, what to
check, what the project already knows is unproven, how the author expects the construction to be
attacked, and how to report a finding. It is the companion to [`AUDIT-BRIEF.md`](AUDIT-BRIEF.md)
(the one document to send with the repository) and to
[`docs/SOUNDNESS-PROOFS.md`](docs/SOUNDNESS-PROOFS.md) (the written argument itself).

> **Research prototype — no value, not audited, amounts public.** This is not an audit, not a
> security guarantee, and not fit to move money. There is no coin to buy, no network to join and no
> sale of anything. **AI role-play experiment:** the 2026-12-04 claim level was recorded by an AI
> instance taking the cryptographer role under owner-delegated decision D20/D21; no human or
> independent reviewer has signed it, and no third-party audit exists. A real review (PLAN C-3) is
> the thing this document asks for.

---

## 1. What this is, and what it is not

**What it is.** Gram is a post-quantum private-payment research prototype. On the spend path it is
a ring signature transcribed from SMILE (ePrint 2021/564) over `R_q = Z[q]/(X^128 + 1)` with
`q = 4,294,966,337`, plus **one original construction** — the paper's "class row" value-binding
filter, P0-1b. A spend proves "one of 1,024 keys signed" without revealing which. The proved matrix
is `M = [A; A'; 0]`: the key rows, the tag row, and one identically zero row on which every ring
member carries a constant class component (`0` if the anchor ledger records that key at the
declared value, `1` otherwise). The S1/S2 claims this is meant to support are stated in
[`docs/SOUNDNESS-PROOFS.md`](docs/SOUNDNESS-PROOFS.md) §0.

**What it is not.**

- **Not audited, and not audit-ready.** One independent cryptographic review of the written
  argument was recorded on 2026-12-04 (`docs/AUDITS/2026-12-04-independent-cryptographer.md`),
  Scope A/B only. It could not break S1/S2 and filed findings F1–F8; it is **not** a certification
  audit, and Scope C (transport) and Scope D (structural cryptanalysis) were not reviewed. The
  class row is original to this project and has never been reviewed by anyone external — that is
  the highest-risk thing in the tree, and the reason to read this guide.
- **Not confidential.** Amounts are public (decision D9); this is not confidential-transaction
  software. The effective sender anonymity set is **n_V** — the ring members whose note holds the
  declared value — which is public, bounded by `S/V`, and often **1**; it is not 1,024. See
  [`docs/ANONYMITY.md`](docs/ANONYMITY.md).
- **Not claiming 128 bits.** The published claim is **at least 121-bit soundness under assumptions
  A1–A7, bounded by the F1 knowledge-error floor (≈2^-120.6; the project's 121–124-bit band, not
  128)**; the estimator's 2^158.0 / 2^153.9 figures are **generic-attack prices with a ±15-bit
  band, not a security level**. No confidentiality claim is made. Exact wording: D21 in
  [`docs/DECISIONS.md`](docs/DECISIONS.md) and
  [`docs/experiment/CLAIM-LEVEL-DECISION.md`](docs/experiment/CLAIM-LEVEL-DECISION.md) §3.1.
- **Not a live network.** One process on localhost is the shipped shape; a mainnet node refuses to
  start while the launch gate is closed (`MAINNET_SWITCH`, decision D22).

**What the project asks of you.** Test the published claim; do not certify it. A review that reads
`docs/SOUNDNESS-PROOFS.md` and the class-row code and reports what it cannot verify is already
valuable (AUDIT-BRIEF.md §9). "No finding" is useful only when it says what was not checked.

---

## 2. Run it

**Prerequisites and install.** Python 3.11+ (the deployment path targets 3.12+ on Linux). **No Rust
toolchain is needed**: the Rust prover/verifier is an optional speed path and tests that need it skip
cleanly. From the repository root:

```powershell
git clone https://github.com/xhimnijx/Gram.git
cd Gram
python -m venv .venv
python -m pip install -e ".[test]"
```

The pins are exact (`cryptography==50.0.2`, `segno==1.6.6`; tests `pytest==9.1.1`,
`pytest-xdist==3.8.0`); the wheel build, focused suites and slow/skipped tests are in §7.

**One command that runs the real system.** The product surface is `gram`, installed with the
package:

```powershell
gram doctor          # environment, install, data dir, ports and prover backend
gram node            # starts a local node and wallet at http://127.0.0.1:8642
gram miner           # mines the node's mempool; on an empty mempool it bootstraps coinbase-only blocks
gram wallet          # accounts, balances and addresses
gram status          # chain height, tip, mempool, backend, parameters
```

Expected behaviour, on a fresh data directory: a testnet banner
(`TESTNET — research prototype, no value, not audited, amounts public`), a **new random wallet**
created and locked with a passphrase (the repository genesis phrase is refused; print your phrase
once with `--print-phrase` if you want the recovery route), height `0` with an empty wallet (the
genesis allocation is burned), and `gram doctor` reporting the available prover backend and the
first-coins path. To get coins, leave `gram node` running and run `gram miner` in another terminal:
on testnet/devnet an empty mempool mines a consensus-valid coinbase-only block; the reward matures
after 100 blocks (hours at the 120 s target), and `--no-empty` refuses coinbase-only mining. None of
that is a proof; the cryptographic paths are below. All install paths (wheel, pipx, desktop,
systemd, Docker) are in [`INSTALL.md`](INSTALL.md).

**One command that runs the real proof.** The product's slow first-run smoke test uses **no stubs**:
a fresh persisted data directory, the shipped burned genesis, 101 real proof-of-work blocks to
coinbase maturity, a real wallet, one real tagged SMILE proof over 1,024 members, real verification
and admission, a real block and wallet scan, then a second spend refused by the tag, a tampered
proof refused by the real verifier, and a conserved ledger:

```powershell
python -m pytest -q -m slow tests/test_first_run_smoke.py
```

The test's docstring records the measured first run on the development machine (Python 3.12.10,
reference prover, Windows, 2026-12-04), and load dominates the split: **on a loaded box** 63–66 s
for the 101 proof-of-work blocks, 133–172 s for the tagged proof, 30–34 s for verify+admission,
24–32 s for the spend's block — **5 min 10 s to 5 min 39 s end to end**; **on a quiet box the whole
test ran in 2 min 10 s (130 s)**. The Rust backend is the fast path, and the test uses the default
backend so the cryptography is always real. It was independently re-run green while this guide was
prepared: **1 passed in 229 s (3:49)** on a partially loaded review machine.
[`tests/test_testnet_end_to_end.py`](tests/test_testnet_end_to_end.py) is the pre-existing
equivalent (~5 minutes) and ends by checking the second spend is refused by its tag; it passed
7 tests in 410 s on this review machine under load.

**Fast adversarial checks (seconds, no prover).** The project's internal AI-auditor role wrote a
self-contained set of negative checks importing the real shipped model: class components derive
from the ledger only, the zero row has no witness for a stamped-1 member, non-constant components
are refused, the tag registry refuses a recorded and a duplicate tag, and the F1 floor recomputes:

```powershell
python experiments/ai_only/audit_attacks.py
```

Recorded output ([`docs/experiment/AI-AUDITOR-REPORT.md`](docs/experiment/AI-AUDITOR-REPORT.md) §3):
**9/9 PASS in 2.2 s**. This is a *role-play artefact*, not an independent review; its value is that
every check is a command you can re-run and re-derive.

**`--json` output.** `gram --json <command>` prints one JSON object on stdout (human warnings stay
on stderr), for scripting the doctor/status checks. Exit codes: `0` success, `1` runtime failure,
`2` usage error. The legacy CLI (`python -m radix_testnet.cli --json status`) also supports `--json`.

**Runtime expectations, stated honestly.** These are the project's recorded measurements on the
owner's machine, not promises: Rust **227.8 ms to prove / 60.4 ms to verify** ([`STATUS.md`](STATUS.md));
the Python reference prover takes roughly **2–3 minutes** to prove (the first-run smoke measured
133–172 s for one tagged proof under load, and 2 min 10 s end to end on a quiet box; `gram doctor`
states the same), so a first real send is minutes-scale. Recorded suite times: **12.6 s**
(`test_value_binding_is_fixed.py`), **69.9 s** (`test_testnet_inflation_regression.py`, 4 passed +
4 Rust-halves skipped), **306 s** for the nine-file soundness/tag suite (67 passed, 4 skipped) in
[`docs/experiment/AI-AUDITOR-REPORT.md`](docs/experiment/AI-AUDITOR-REPORT.md) §3 and
[`docs/experiment/CLAIM-LEVEL-DECISION.md`](docs/experiment/CLAIM-LEVEL-DECISION.md) §6. Re-measure
on your machine; do not quote these as a performance claim.

---

## 3. What to verify

The review targets, in the order the project ranks them (AUDIT-BRIEF.md §5). Each names the written
step and the code that implements it.

### S1 — spend authority and class-row value binding

**The claim.** If a tagged spend is accepted, the extractor's member is one the anchor ledger
records at the declared value: the value is part of what the proof opens, not a number the verifier
re-reads. The written argument is [`docs/SOUNDNESS-PROOFS.md`](docs/SOUNDNESS-PROOFS.md) — L1
(relaxed extraction, §3), L2 (class row, §4), the theorem (§7), the gap list (§8) — and the
normative rule is [`docs/CONSENSUS-SPEC.md`](docs/CONSENSUS-SPEC.md) §8.2.

**The code.**

- `radix_core/candidate_b/lattice/value_binding.py` — `holds`, `class_component`,
  `class_components`, `class_rings` (the ledger-derived filter);
- `radix_core/candidate_b/lattice/ring_signature.py` — `_members` (refuses a non-constant class
  component; load-bearing for L2), `verify_tagged`, extended matrix assembly;
- `radix_core/candidate_b/lattice/setmembership.py` — `verify` (norms, unit checks, transcript,
  polynomial identity, relation checks);
- `radix_testnet/tagged.py` — `value_bound` (the chain re-derives the statement; it trusts no
  caller-supplied class list or `proof_rings`);
- `radix_testnet/chain.py` — `note_values`, `_check_spend`, the anchor snapshot in `_apply`.

**What to check.** That the zero row is identically zero in every reachable configuration; that
`_members` rejects non-constant components on every path (including the Rust wrapper); that the
chain derives `b_j` from the anchor state *before* the block's first transaction and refuses
transaction-supplied class data; that the relaxation gives `0 = c*·b_ι` with L2's preconditions. A
break is an accepted spend whose opened member the ledger does not record at the declared value.

### S2 — tag uniqueness and the double-spend rule

**The claim.** The tag is a function of the same secret, so one key can be spent once; the chain
refuses a tag it has already recorded. SOUNDNESS-PROOFS §5 (L3, corrected after review finding F2)
gives key-determination *where `c*` is a unit*; ledger state gives spend-once.

**The code.** `radix_core/candidate_b/lattice/tag.py`; `radix_testnet/chain.py`'s `spent_tags` set
and its `_check_spend`/`_apply` checks (a recorded tag refused, one tag twice in one transaction
refused); `radix_testnet/tagged.py` for the tagged statement.

**What to check.** That the same extracted `s*` satisfies the `A'` block; that a second accepted
spend with a different tag needs `c* = 0`, a non-unit `c*` (the `32/q^4 ≈ 2^-123` heuristic is
**not** a derived marginal — §8 item 9), or an M-SIS solution; that the registry is checked against
parent state (reorg/persistence included), not just the local mempool; that F2's under-pricing
(both-forged ≈2.1–2.4 bits, still far above 128) is stated. A break is **two accepted spends of one
key with different tags**, or a tag decoupled from the opened key.

### Ring membership and the transcript

The signature is over an ordered member sequence absorbed as a ring digest; wire references are only
a stable naming scheme (CONSENSUS-SPEC §8). The verifier must check the proof against exactly the
sequence the chain resolved, and the transcript must absorb the statement digest, the message, the
commitment head and (when present) the range/carry commitments **before** `c'` is drawn. Code:
`transcript.py`, `setmembership.py`, `proof_rust/`. Weakness to test: the raw Rust verifier has no
class-row concept and accepts arbitrary class components; the Python wrappers reject them (F5d), so
do not expose the raw binary to untrusted input.

### Range/carry/balance layers (implemented, not wired)

S3 in SOUNDNESS-PROOFS §6 (L4): per-slot amount messages, binary expansion, the slot-0 balance
relation and the independent-challenge repair. It is **not called by consensus**, A6 is unwritten,
A7 is a caller invariant, and it has **no coin binding**. Do not score it as part of the shipped
claim; it is what any future S3 claim would rest on.

### The negative cases and the claim level

- A tampered proof must be refused by the real verifier; a replayed spend must be refused by the
  tag. `tests/test_first_run_smoke.py` asserts both end to end; `tests/test_proof_decoder_static_audit.py`
  covers malformed encodings, and the inflation regression asserts the value-forgery path.
- The claim level: at least 121-bit soundness under A1–A7 with the F1 floor (121–124 band, not 128);
  public amounts; anonymity `n_V`; no confidentiality claim; unaudited. Published wording: D21 /
  CLAIM-LEVEL-DECISION §3.1. A review should test this claim, not certify it.

---

## 4. What is unproven, assumed, or known

Read SOUNDNESS-PROOFS §8 first; it is the project's own list. The honest summary:

1. **A3 — SMILE knowledge soundness is external.** No extractor is implemented or mechanised here;
   everything is conditional on ePrint 2021/564's Theorem B.1. The `M = [A; A'; 0]` extension is
   row-wise, not a printed theorem; the unit checks and Fiat–Shamir *knowledge* soundness for
   arbitrary statements are project additions outside the paper's results (review F4).
2. **F1 — the proof system's own floor is 121–124 bits, not 128.** `32·p^{d/ℓ} ≈ 2^-120.6` with
   `p ≈ 2^-31.4`, `d/ℓ = 4`; the per-challenge term is ≈2^-124 … 2^-123. `SECURITY_BITS = 128` in
   `radix_core/candidate_b/lattice/params.py` is the paper's parameter target, not a soundness
   statement. No Fiat–Shamir loss accounting turns the floor into a concrete level; that absence is
   part of the finding.
3. **F2 / L3 — the tag term is partly heuristic.** The exact `c*`-unit marginal is not derived; the
   `32/q^4 ≈ 2^-123` uniform-slot heuristic is optimistic against the paper's floor. The both-forged
   case is under-priced by ~2.1–2.4 bits (still >128).
4. **A6 and A7 are not closed.** The α-slot accounting is **unwritten**
   ([`docs/ALPHA-SLOTS.md`](docs/ALPHA-SLOTS.md)); A7 is a caller invariant of the unwired slot
   layer, not consensus (`MAX_ATOM = q//2` is enforced per value; there is no per-transaction sum
   bound). Both bear only on L4/S3, not on the shipped S1/S2 claim.
5. **C-17 — the structural question is open.** The estimator prices a **generic** attack on an
   unstructured lattice; this is a module lattice over a partially-split ring. The rotation isometry
   is worth at most 8 bits under the most favourable accounting (2^145.9 for B0), inside the ±15-bit
   band, and the full automorphism computation is infeasible at the real dimension — only scaled
   analogues are computed. The "8 bits" is conditional.
6. **The class-row construction is novel and unreviewed.** Everything else is a careful SMILE
   transcription; the zero-row filter is this project's own. That is what this review is for.
7. **Zero knowledge is not proven.** A5 is the rejection-sampling lemma (prover-side only;
   soundness never uses it); the ZK simulation argument is believed but unwritten
   ([`docs/ZK-CONSTRAINTS.md`](docs/ZK-CONSTRAINTS.md) §1). Signature-level hiding is not an
   anonymity guarantee; n_V is public information-theoretically.
8. **No private amounts.** V2/D15 is a paper design, not the shipped protocol; its independent
   reviews found the binding chain does not close (A11) and route (ii) cannot support a 128-bit
   claim. D17 keeps route (i) as an explicitly **unclaimed** prototype; D19 stops the V2 claim
   track. Do not extend the shipped lemmas to V2 by analogy.
9. **Rust/Python parity is a build-time claim.** The wrappers enforce class-component constancy; the
   raw Rust binary cannot. Latent divergences F5(a–d) are unreachable on the shipped path but are
   one wiring change from mattering; the independent-relation-challenge mode is Python-only. Rebuild
   from source before testing parity: `cd proof_rust; cargo build --release --bin prove_request`.
10. **The review's other findings.** F3's public-shift residue remains in non-normative
    CONSENSUS-SPEC §15 and the committed `value_binding` vector block; F6
    (`_apply(verify_transactions=False)` skips more than signatures — local-trust only); F7
    (duck-typed outputs) fixed. The review's own "what it did not check" list belongs in the gap
    list.
11. **Anonymity and side channels.** Network-level and timing privacy are not addressed; there is a
    measured, owner-accepted rejection-sampling timing channel (C-10), with a constant-work
    mitigation priced but not adopted.

---

## 5. How to attack it

The project's own first experiments (SOUNDNESS-PROOFS §9, AUDIT-BRIEF §7). For each, the question
and the two outcomes are stated.

1. **Forge a value (S1).** The retired construction was broken this way: an attacker minted
   999,999,999 atoms from a 1-atom note with a genuine proof the real verifier and chain accepted
   ([`docs/VALUE-BINDING-REVIEW.md`](docs/VALUE-BINDING-REVIEW.md)). The regression is inverted now:
   `python -m pytest -q tests/test_value_binding_is_fixed.py` (~13 s, 3 passed) and
   `python -m pytest -q -m slow tests/test_testnet_inflation_regression.py` (~70 s, 4 passed).
   *Success:* a spend whose declared input value exceeds the opened note's value, accepted by the
   chain. *Expected:* the prover/build refuses the lie by name, or the verifier refuses it because
   the chain-derived statement stamps the opened member `1`.
2. **A second accepted spend of one key (S2).** Build two spends that open the same key/account.
   *Success:* two accepted spends with different tags. *Expected:* the second is refused by the tag
   ("double spend: this tag has already been used"); `tests/test_first_run_smoke.py` asserts it end
   to end, and `tests/test_testnet_end_to_end.py` covers the same refusal.
3. **Tamper with a proof.** Flip one field in an encoded proof. *Expected:* the real verifier
   returns `False`; the smoke test tampers one coefficient of the response commitment and asserts
   the refusal, and the codec tests cover malformed/truncated encodings
   (`tests/test_proof_decoder_static_audit.py`).
4. **Exploit the class-component constancy boundary (L2).** `b_ι` must be a **constant** 0 or 1. Try
   a non-constant component (`X`, the trap vector `(1,1,…,1)`, `2`, a wrong length) and try to reach
   the verifier through every caller. *A break* is any path where a non-constant component verifies,
   or where a caller-supplied class list bypasses `value_bound`. Tests:
   `tests/test_soundness_class_component_boundary.py`, `tests/test_audit_regressions.py`.
5. **Attack the relaxation.** Look for a reachable challenge difference `c*` that is a zero divisor
   while the class row still hides the stamp — the L2/L3 boundary and the one to break. The
   reduction is not runnable at these parameters; the exact challenge-space marginal is missing
   (§8 item 9), so a derivation or counterexample distribution is itself a finding.
6. **Transcript collision / Fiat–Shamir mismatch.** Try a prover/verifier accumulation difference
   (range/carry absorption is Python-only, F5c), a transcript collision, or a challenge drawn before
   a committed value. Tests: `tests/test_candidate_b_transcript.py`,
   `tests/test_candidate_b_range_transcript.py`.
7. **Malformed proof decoding.** Feed truncated, oversized, non-canonical and re-encoded proofs to
   the decoder; aim for a decoded proof that verifies differently from the bytes checked, or an
   allocation blow-up. Files: `radix_testnet/codec.py`, `radix_core/candidate_b/lattice/digits.py`;
   test: `tests/test_proof_decoder_static_audit.py`.
8. **Attack A7 through consensus.** Find a consensus-reachable amount or sum that reaches `q/2` (a
   fee, a treasury mint, an emission edge). Consensus enforces `MAX_ATOM` per value but no
   per-transaction sum bound; the layer is unwired, so success is a future-S3 finding, not a
   shipped-claim break.
9. **Re-price the instances.** Re-run the estimator (commands and environment in
   [`docs/ESTIMATOR.md`](docs/ESTIMATOR.md); artifact `docs/vectors/estimator-sis.json`) and the
   C-17 scripts (`experiments/c17_galois.py`, `experiments/c17_lattice_automorphisms.py` — both
   print `OK`). A structural saving beyond 8 bits, or a disagreement outside the ±15-bit band, is a
   claim-level finding; so is a re-derivation, refutation or mechanisation of A3, which no extractor
   here implements.

---

## 6. How to report

The project's convention (CONTRIBUTING.md, AUDIT-BRIEF.md §8, SOUNDNESS-PROOFS §9) is that **a
finding is recorded and reproduced before it is believed**, and then fixed or the corresponding
PLAN item is reopened with a stated reason.

**What a useful finding contains.**

- **Claim or code**: the exact statement or `file:line`, and the document step it contradicts (L1,
  L2, L3, the theorem, CONSENSUS-SPEC §8.2, …).
- **Severity**: does it break S1/S2 (spend value or double spend), the ZK claim, the transport, or
  only the accounting? The review record's own scale is a good model.
- **Reproduction**: the command or the exact input that shows it, on a pinned commit. An
  unreproduced suspicion is reported as "unverified" and labelled as such.
- **Fix or scope**: what would repair it, or why it is out of scope.
- **What you did not check**: the project asks reviewers for this explicitly and values it
  (AUDIT-BRIEF.md §9).

**Where.** A GitHub issue; a pull request adding `docs/AUDITS/<name>-<date>.md`; or the reply to
whatever address the brief was sent from. Findings that survive reproduction are filed as a
`docs/REVIEWS-*` record plus a regression test, as the three reviews of 2026-12-03 were.

**The rules.** Record and reproduce before reporting; do not edit tracked files while reviewing;
scratch work outside the tree; if you find nothing, say what you did not cover. A review is not an
audit: a review finding does not upgrade the published claim, which changes only by a new recorded
owner decision (D21) and, for any external claim, after a real independent review (C-3).

---

## 7. Environment and reproducibility

**Pin the tree.** `git rev-parse HEAD` and record it with the report. The claim is tied to a pinned
commit; a drifting tree reopens the claim decision. **Install (pinned):**
`python -m pip install -e ".[test]"`; the exact closures are `packaging/requirements/{runtime,
test,build}.lock`, and the SBOM, wheel build and signed-release procedure are in
[`docs/REPRODUCIBILITY.md`](docs/REPRODUCIBILITY.md).

**Build the wheel** (deterministic; writes a manifest and `SHA256SUMS`):

```powershell
python packaging/build.py --only wheel
# dist/radix_core-0.1.0-py3-none-any.whl, dist/build-manifest.json, dist/SHA256SUMS
```

**Run the focused suites.** Fast structural tests (no prover):

```powershell
python -m pytest -q tests/test_soundness_class_component_boundary.py tests/test_audit_regressions.py tests/test_candidate_b_transcript.py
```

The value/tag/soundness suite recorded as 67 passed + 4 skipped in 306 s:

```powershell
python -m pytest -q tests/test_value_binding_is_fixed.py tests/test_testnet_inflation_regression.py ^
  tests/test_candidate_b_relation_soundness.py tests/test_candidate_b_slot_amounts.py ^
  tests/test_candidate_b_formal_arithmetic.py tests/test_candidate_b_tagged_ring.py ^
  tests/test_soundness_class_component_boundary.py tests/test_candidate_b_tagged_spend.py
```

**Slow and skipped tests.** Anything marked `slow` runs a real proof-of-work/proof path
(`tests/test_first_run_smoke.py` is the first-run one; ~20 s per SMILE proof is the
`pyproject.toml` marker's own estimate) and is excluded by `-m "not slow"`. Tests needing the Rust
binary skip when `proof_rust` has not been built; build it from source before claiming
two-implementation parity: `cd proof_rust; cargo build --release --bin prove_request`. Independent
node-side implementations of consensus-critical layers (from the repo root):

```powershell
node tools/spec/hash_vectors.mjs        # 38/38 hashing layer + note codec
node tools/spec/wire_vectors.mjs        # 48/48 wire codec
node tools/spec/consensus_math.mjs      # 46/46 consensus arithmetic
```

**Repository gates.** Cheap, and they catch documentation drift:

```powershell
python scripts/check_docs_truth.py      # figures quoted in docs vs the code
python scripts/check_markdown_links.py  # every relative markdown link resolves
```

**The full suite** is run in CI (`python -m pytest -q -n auto`); the project reports 2,600+ collected
checks including slow tests, ~6 minutes with xdist and ~22 minutes serial on the owner's machine —
measure it yourself. The estimator environment (Sage/fpylll under WSL) is in
[`docs/ESTIMATOR.md`](docs/ESTIMATOR.md); the recorded test timings came from Windows 11, Python
3.12.10, with `cargo` absent (Rust differential legs skipped). Record what your environment could not
run.

**What to send back.** The pinned commit, the commands you ran, their output, the findings with
reproductions, and what you could not check. That is the report the project is asking for.

---

*Research prototype — no value, not audited, amounts public. AI role-play experiment label applies to
the 2026-12-04 claim decision (D20/D21), not to your review; a real independent review (C-3) remains
open.*
