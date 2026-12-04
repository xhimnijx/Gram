# Audit brief: Gram — a post-quantum private payment prototype

**What this is.** A self-contained brief for an independent cryptographer or audit firm considering a review of the
`Gram` repository (a research prototype: no audit has ever been done, it carries no value, and it is not fit for moving
money). It says what to audit, what the project already knows is unproven, where the evidence is, how to reproduce it,
and what a useful report would look like.

**What this is not.** It is not a security claim, a certification, or a substitute for reading the code. The project's
own position is that the value-binding construction is original, unreviewed, and the single highest-risk thing in the
tree. That is the reason to send this brief.

**Repository:** `https://github.com/xhimnijx/Gram` (MIT licence). The state audited should be pinned by commit; CI is
green on `main` at the time of sending. A print-ready copy of this brief is [`AUDIT-BRIEF.pdf`](AUDIT-BRIEF.pdf),
generated from this file by `scripts/make_audit_brief_pdf.py`.

---

## 1. What you are being asked to audit

The project's C-section defines three reviews; any subset is useful, and they are listed in the order the project wants
them.

| # | Scope | The question | Written argument |
|---|---|---|---|
| **A** | **Value binding (highest value)** | Can a spend declare value it does not hold, or can a second accepted spend of one key evade the tag? | [`docs/SOUNDNESS-PROOFS.md`](docs/SOUNDNESS-PROOFS.md) |
| **B** | SMILE implementation and transcript | Does the implemented ring signature/verifier match SMILE (ePrint 2021/564) under its stated assumptions, including the Fiat–Shamir transcript? | [`docs/SOUNDNESS-PROOFS.md`](docs/SOUNDNESS-PROOFS.md) §2–§5, [`docs/CONSENSUS-SPEC.md`](docs/CONSENSUS-SPEC.md) §8 |
| **C** | Transport and network protocol (optional) | Is the hybrid X25519 + ML-KEM-768 handshake, AES-256-GCM framing and gossip protocol sound against the stated threat model? | [`docs/WIRE-PROTOCOL.md`](docs/WIRE-PROTOCOL.md), [`docs/TRANSPORT-ENCRYPTION.md`](docs/TRANSPORT-ENCRYPTION.md) |
| **D** | Structural analysis of the module lattice (optional) | Does the module rotation group do more than the 8-bit enumeration saving the project assumes? | [`docs/C-17-STRUCTURAL.md`](docs/C-17-STRUCTURAL.md) |

A review of **A alone** is the single most valuable thing that could happen to this project. It is also the smallest:
the written argument is 20–30 pages of assumptions, lemmas and code citations, with an explicit list of what is not
proven (§8), and the central construction is about a page (below).

## 2. The system in five minutes

- **Scheme:** a ring signature transcribed from SMILE (ePrint 2021/564) over
  `R_q = Z_q[X]/(X^128+1)`, `q = 4,294,966,337`. `q` is chosen so `ord_256(q) = 4`; `R_q` splits into 32 quartic
  slots and extraction differs from the split-ring case by `q^-4` per slot instead of `q^-1`.
- **Ring size:** 1,024 = 32² (`depth = 2`). A spend proves "one of these 1,024 keys signed" without saying which.
- **Tags:** a value `T = A'·s` published with each spend; the chain refuses a second distinct tag paid from the same
  registry, so a note cannot be spent twice.
- **One original construction — the class row (P0-1b):** the proved matrix is `M = [A; A'; 0]`, and each ring member is
  `pk_j ‖ T ‖ b_j` where `b_j` is a **constant** class component derived from the anchor ledger: `0` if the ledger
  records that key at the declared input value, `1` otherwise. The zero row makes a member stamped `1` unopenable; the
  relaxed SMILE extraction on that row reads `0 = c*·b_ι`, and a constant `b_ι = 1` forces `c* = 0`, which the extractor
  excludes. This is the construction this brief most wants attacked.
- **Amounts are public** by decision D9 (see §4): the chain binds values but does not hide them. Recipients are
  unlinkable (one-time addresses + view keys); the effective sender anonymity set is `n_V`, the ring members whose note
  holds the declared value — not 1,024 in general.
- **Chain:** longest-chain PoW, LWMA difficulty, 120 s target, `GENESIS_TARGET = 2^50`, genesis
  `1101e0d5fe6b6e825d1b0982a049bbfec94acbd6ebedaaffb49d5771fbaefa98`; protocol version 3, envelope version 6.
- **Measured:** proof 23,296 B (23,808 with tag), 2-in/2-out spend 111,070 B on the wire, ~228 ms to prove and ~60 ms to
  verify in Rust; 2,620 collected tests.

## 3. The proof this review is about (A)

`docs/SOUNDNESS-PROOFS.md` states: **S1** (if a spend is accepted, the extracted member's class component is `0`, i.e.
the ledger records it at the declared value) and **S2** (the tag is a function of that same opened key, so the
distinct-tag rule refuses a second spend), from:

| Assumption | Status |
|---|---|
| **A1** M-SIS binding at two instances: `A` (512×1664, **2^158.0** classical) and the BDLOP commitment B0 (1280×3968, **2^153.9** classical / 2^179.5 MATZOV) | estimator run, committed artifact; **generic-attack estimates only**, ±15-bit band |
| **A3** SMILE knowledge soundness / extraction | **external and unproven here — the largest single gap** |
| **A4** Fiat–Shamir in the random-oracle model | standard, SHAKE256 |
| **A5** rejection sampling gives honest-verifier ZK | ZK only; no verifier sampling |

Lemmas: **L1** extraction/relaxed relation `A_ext·s* = c*·E_ι`; **L2** the class filter is exact given A3; **L3**
tag uniqueness, whose error term depends on the probability that `c*` vanishes in some slot — currently only the
uniform-slot heuristic `32/q^4 ≈ 2^-123`; and the statement theorems built on them. Section 8 lists what is **not**
proven; §9 lists how the author expects it to be attacked. Read §8 first: the review is most useful when it confirms,
refutes or extends that list.

## 4. What the project already knows is limited (so you need not spend time discovering it)

- **No audit, ever.** Every review so far was an adversarial instance of the same model that wrote the code. That is
  evidence, not certification.
- **Amounts are public** (D9, with its 2026-12-04 correction). The paper's coefficient-domain confidential-amount
  encoding is inexpressible in this relation class, and the in-system prototype is conditional and over the operative
  120 KB wire budget; the decision is a scope-and-cost decision, not a proof of impossibility.
- **Sender anonymity is `n_V`**, not the ring size; network-level and timing privacy are not addressed. There is a
  measured, owner-accepted timing channel (rejection-sampling attempt count) whose constant-work mitigation is priced
  but not adopted.
- **The Rust verifier does not enforce the class-component constant** (it accepts arbitrary class components); the chain
  stays safe because the Python boundary rejects non-constants and `tagged.py` re-derives the bits from the ledger. This
  is an explicit open item (§8 item 10).
- **The relation-challenge repair is Python-only**; the Rust path keeps the old summed semantics until both agree, and
  nothing is wired in the opt-in mode.
- **The extraction argument is not mechanised**; §6 says nothing in the repository runs an extractor.
- **C-17's automorphism premise** is supported by a scaled-analogue computation (nine instances across two ring sizes,
  dimensions 16-32) in which the computed automorphism group matched the rotation group; the real 1664-dimensional
  instance is infeasible and the dimension-48 analogue does not finish. The 8-bit bound is conditional.
- **Desktop/mobile apps are unsigned prototypes; the site is not yet published.** This is a research prototype, not a
  product, and it carries no value.

## 5. Where the risk actually is (the author's ranking)

1. **A3 itself** — extraction assumed from the paper. If it does not give the exact relaxed relation claimed, L1 changes.
2. **L2's relaxation argument** — the `c*`-unit event and the class-row argument across the 32 slots; the zero-divisor
   case is the one to break.
3. **α-slot accounting** (`docs/ALPHA-SLOTS.md`) — turns a sum-of-residuals check into per-slot soundness; unaudited.
4. **The Rust verification surface** — parity with Python, transcript handling, and the class-component gap above.
5. **Protocol/consensus** — statements derived from ledger state, anchor/tag rules, replay/ordering, difficulty.
6. **Implementation breadth** — 2,620 tests and a Python/Rust differential harness, but no external fuzzing review.

## 6. Evidence map and how to reproduce it

Everything claimed in the documents is supposed to name a command. The core reproduction paths:

```powershell
# fast test suite (no Rust build, no real proofs)
python -m pytest -q -n auto

# the soundness-relevant tests
python -m pytest -q tests/test_soundness_class_component_boundary.py tests/test_candidate_b_relation_soundness.py ^
  tests/test_value_binding_is_fixed.py tests/test_testnet_inflation_regression.py

# 2,620 collected checks; Rust real-prover tests skip until `proof_rust` is built
cd proof_rust; cargo build --release; cd ..
```

Independent second implementations of consensus-critical layers (run from the repo root):

```powershell
node tools/spec/hash_vectors.mjs        # 38/38: hashing layer + note codec
node tools/spec/wire_vectors.mjs        # 48/48: wire codec
node tools/spec/consensus_math.mjs      # 46/46: consensus arithmetic
```

Committed artifacts: `docs/vectors/` (canonicalisation, consensus, wire), `docs/vectors/estimator-sis.json` (the
estimator run, reproducible byte-identically), `experiments/c17-isometry-analogue/results.json` (the scaled
automorphism computation), `docs/DIFFERENTIAL.md` (the Python/Rust matrix, generated).

## 7. Specific questions that would settle the most

1. Does SMILE's extraction (A3) actually yield `A_ext·s* = c*·E_ι` with the preconditions L1 states, and is the M-SIS
   branch covered by A1 at the stated instances?
2. Is the class filter in L2 exact for **every** reachable `c*` — including a challenge difference that is a zero
   divisor in some slots — or can a nonzero class component hide in a vanishing slot?
3. Is `T = A'·s` a function of the opened key (S2), or only of the same witness relation? Is the tag argument
   honestly parameterised by the same secret?
4. Is the L3 `c*`-unit marginal actually below `2^-128` for SMILE's challenge space, or is `32/q^4` too optimistic?
5. Does the α-slot accounting hold per slot, and does the verifier's coefficient-domain check (`h[0:4] = 0`, global norms)
   interact with the product-of-per-slot representation the argument uses?
6. Does the module rotation group do more than the 8-bit enumeration saving (C-17), and is the scaled-analogue equality
   evidence a fair proxy for the real lattice?
7. Does the Rust verifier enforce everything the Python verifier does on the shipped path, including the class row?

## 8. What a useful report would look like

The project's convention (see `CONTRIBUTING.md`, `docs/C-SECTION-REVIEW-2026-12-03.md`) is that a finding is recorded,
**reproduced with a command**, and then fixed or the corresponding PLAN item reopened with a stated reason. A report is
most useful in that shape:

- **Finding**: the claim or code, with file:line and the document step it contradicts.
- **Severity**: does it break S1/S2 (spend value or double-spend), the ZK claim, the transport, or only the accounting?
- **Reproduction**: the command or the exact input that shows it.
- **Fix or scope**: what would repair it, or why it is out of scope.
- **What you did not check**: the project asks its own reviewers for this and values it.

Report as a GitHub issue, a pull request adding `docs/AUDITS/<firm>-<date>.md`, or by email reply to the brief.

## 9. Logistics

- **Provided:** the repository (MIT), the docs above, committed vector artifacts, the estimator environment notes
  (`docs/ESTIMATOR.md`; WSL `micromamba` env, Sage/Python) and the reproduction commands. No hardware, no testnet, no
  secrets, no incentives.
- **Not provided:** a live public network, a phone, signed releases. Those are stated as missing everywhere.
- **Suggested shape:** 3–5 days for **A**; 1–2 weeks for A + B; **C** is largely independent and can be scoped
  separately. A review of A that only reads `docs/SOUNDNESS-PROOFS.md` and the class-row code and reports what it
  cannot verify is already valuable.
- **Honesty constraint:** if the review finds nothing, the report should still say what it did not cover. The project's
  worst outcome is a false sense of security from a narrow review.

**Contact:** the repository owner (open an issue, or reply to the message this brief was attached to). The brief was
prepared from the tree at the commit this file was added to; the documents it links are the current ones, and the
project's docs-truth gate (`python scripts/check_docs_truth.py`) fails if the numbers quoted here drift from the code.
