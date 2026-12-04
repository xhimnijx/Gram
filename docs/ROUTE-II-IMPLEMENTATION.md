# Route (ii) — implementation, fork and audit cost

> **Status: cost record, not a plan, commitment or claim.** Nothing here is implemented or claimed.
> Route (ii) is [D15](DECISIONS.md)'s named fallback and [D17](DECISIONS.md)'s next delegated step:
> cost it, or record the no-claim outcome ([`BLOCKED.md`](BLOCKED.md) §5). D15's bar stands: no protocol
> change activates and no confidentiality/anonymity/value-binding/soundness claim is made before the
> argument is written and independently reviewed.
>
> **Labels.** `EST` = estimate (ordinal, duration), not a commitment. `FA` = formula arithmetic, not a
> measurement. [25] sizes are the authors' figures. No price.
>
> **Route (ii).** Fully-splitting modulus (`q ≡ 1 mod 2d`) + Esgin–Nguyen–Seiler ULP ([15], ePrint
> 2020/518) + Lyubashevsky–Nguyen–Seiler integer relations ([25], ePrint 2020/1183,
> `studies/2020-1183.pdf`) + the SMILE paper's Figure-12 coin binding (`studies/2021-564.pdf`); named in
> [`ZK-CONSTRAINTS.md`](ZK-CONSTRAINTS.md) §3.4 and [`C-1-VALUE-BINDING.md`](C-1-VALUE-BINDING.md)
> §2.4. The repo holds [25] and the SMILE paper but **not [15]** — procurement item zero.

## 1. What must be built

**1.1 ULP in Python.** Prove public `Z_q`-linear relations `v₁ = M·v₂` over committed coordinates
with `M` not necessarily diagonal (the coefficient↔slot transform is Vandermonde). Existing relations
only multiply by a public ring element (diagonal in the slot basis), so this is a new proof-system
component, not a parameter ([`C-1-VALUE-BINDING.md`](C-1-VALUE-BINDING.md) §2.4); extraction uses the
weak opening plus Galois automorphisms.

**1.2 [25] coefficient-domain integer relations.** Coefficient-domain digit membership `{0,1,2,3}`
(the slot-constant range layer does not compose: C-1 §2); relaxed range proof for carries;
binary-carry addition `a + b + f·(X−2) = c` (Fig. 4); the many-integer case. `relaxed.py` exists and
is measured (honest carry peak 417 vs 576; 40× and `q/3` injections caught 50/50; 0/50 honest
rejected — [`CONFIDENTIAL-TRANSACTIONS.md`](CONFIDENTIAL-TRANSACTIONS.md) §5), but the linear proof
making its norm check sound is unimplemented — the ULP dependency. Amounts need 30 bits (15 base-4
digits, not the paper's 32), so the 32/128-bit figures are conservative.

**1.3 Figure-12 coin-binding layer.** Protocol, not a relation: wider auxiliary commitment `B'₀`;
recommitments `t'_{k+i} = ⟨b'_{k+i}, r'⟩ + ǎ_i`; amortised masked opening; **quadratic `c·β_i`
challenges**; garbage commitment `t'₂ = ⟨b'₂,r'⟩ + ⟨b'₁,y⟩`; the combined verifier equation
([`CONFIDENTIAL-TRANSACTIONS.md`](CONFIDENTIAL-TRANSACTIONS.md) §4–5; Fig. 12 authoritative).
Expected to retire route (i)'s pad/anchor invention and CB-1/A11 as load-bearing assumptions — the
route's point — but established by the written extraction, not assumed
([`CONFIDENTIAL-V2-A11-ANALYSIS.md`](CONFIDENTIAL-V2-A11-ANALYSIS.md) §4(d)).

**1.4 Fully-splitting parameters.** No parameter set exists. Search prime `q ≈ 2^30–2^32`,
`q ≡ 1 mod 256` (`q ≡ 1 mod 2d`, `d = 128`), so `X^128+1` splits into **128 linear slots**, not 32
quartic. Three rebuilds: the extraction marginal (a difference vanishes in a slot with probability
`q^-1 ≈ 2^-32`, not `q^-4`; recovery is [15]/[25]'s Galois amplification, whose orbits, trials and
union bound are new); C-2 pricing (`A`, `B0`, auxiliary/coin commitments re-instanced; D14 forbids
old figures); α-slot accounting. The ≈2^-120.6 knowledge-error floor
([`SOUNDNESS-PROOFS.md`](SOUNDNESS-PROOFS.md) §7) does not transfer untested. The fully split ring is
**more structured** — an `F_q`-algebra `F_q^128` with all slot permutations as automorphisms — and
C-17's verdict (Aut order 2^181.66, `Aut(Λ⊥(A)) ∩ H = ⟨T⟩ ≅ Z/256`) is for the 32-quartic ring and
**does not transfer**.

**1.5 Rust port.** All of 1.1–1.4 in `proof_rust/src`: ULP/integer-relation modules, rewritten
`statement.rs`, `prover.rs`/`verifier.rs`, `codec.rs`; byte-identical absorb order and statement
derivation; fixtures both directions.

**1.6 Vectors and fixtures.** New `docs/vectors/`: genesis per network, header, envelope, fixed-seed
proof bytes, statement digest, refusal cases (non-canonical digits, bad carries, unbalanced,
coin-binding failures) with mutation proofs. The generator is not the specification
([`CONFIDENTIAL-V2-FORK-PLAN.md`](CONFIDENTIAL-V2-FORK-PLAN.md) §5).

**1.7 Wire and protocol bump.** Block protocol **3** / envelope **6** / state **10** → V2's
**4 / 7 / 11**, old versions refused by name; new proof and envelope schemas; `MAX_PROOF_BYTES` rises
from **64 KiB**; `MAX_BLOCK_BYTES`/`MAX_TRANSACTIONS` re-derived; the guarded test pins must be edited.

**1.8 Consensus rules.** One proof per transaction; exact integer balance over committed digit
messages including the carry proof; digit-membership range replacing V2's `MAX_ATOM_V2 = 2^30` slot-0
no-wrap inequality; coin binding and "output coin = proof's commitment bytes"; input/output caps
re-derived; public fee; mint/treasury/burn and one-note-per-key unchanged.

**1.9 Wallet and serializer.** Note `(P, C, hint)`, `C` a BDLOP coin whose message is the
digit-encoded amount (`t₀ = B₀r`, `t₁ = ⟨b₁,r⟩ + ǎ`), not a slot-0 scalar. The wallet builds canonical
digits and change, derives `r` from the hint (ML-KEM/KDF unchanged), verifies `C`, never reads a
scalar; note-id preimage, coin serializer, state root and SDK models change again.

**1.10 Fork and activation machinery.** Hard fork, no migration: new genesis/per-network magic,
parent-hash-bound reward coins, all-notes/eligibility/supply state root
([`CONFIDENTIAL-V2-FORK-PLAN.md`](CONFIDENTIAL-V2-FORK-PLAN.md) §0, §2–§4), activation record plus
preflight of §1 (status `blocked` until reviewed; a release gate, **not** a consensus rule). D18
adopted the route-(i) statement and records that route (ii) would retire it, so route (ii) needs its
own design-record decision.

## 2. Effort and dependency table (EST)

Ranges assume one senior crypto implementer, a second for parallel work, part-time Rust/protocol
support. Ordinals are the plan's (C-1/C-3 = XL; C-19/C-21/C-22 = L). The nearest comparable — SMILE
prototype through one design review — is XL by this scale and unfinished; read ranges as ±50%.

| # | Workstream | Size | Duration (EST) | Prereq. | Owner |
|---|---|---|---|---|---|
| W0 | Obtain [15]; pin papers; statement spec (no code) | S | 2–4 wks | go-ahead | crypto implementer |
| W1 | ULP Python + written extraction/soundness note | XL | 12–24 wks | W0, draft `q` | crypto + cryptographer |
| W2 | [25] digit/range/addition relations | L | 8–14 wks | W1 primitive | crypto implementer |
| W3 | Fig. 12 coin layer + combined verifier equation | L | 6–12 wks | W1, W2 | protocol + crypto |
| W4 | Parameters: search, C-2, C-17-style structural analysis, α-slot | L | 6–12 wks | W0 | cryptographer + estimator operator |
| W5 | Python statement prove/verify, negative/mutation suite | L | 8–14 wks | W1–W4 | crypto implementer |
| W6 | Rust port, differential, third-implementation gap | XL | 12–24 wks | W5 freeze | Rust implementer |
| W7 | Vectors, wire/protocol/state bump, serializers | M | 4–8 wks | W5 freeze | protocol |
| W8 | Consensus/fork machinery, activation, preflight, rollback | M | 3–6 wks | W7 | protocol + ops |
| W9 | Wallet/SDK note format and digit semantics | M | 4–8 wks | W7 | protocol + SDK |
| W10 | Assurance: extractor toy, mutation, fuzz, α-slot, red-team | L | 6–12 wks | W1, W5 | crypto + auditor |
| W11 | Audit #1 (C-3) + remediation + audit #2 (C-4) | XL | 12–24 wks elapsed | W1–W10 | audit |
| W12 | Ops: caps, throughput, runbooks, deploy | S/M | 2–4 wks | W7, W8 | ops |

**Critical path.** W4 → W1 → W2 → W3 → W5 → W6 → W7/W8 → W11: sequential 68–132 weeks; with
two-to-three person parallelism **≈16–30 months elapsed** (central ≈18–24); a fatal W1/W4/W11 finding
ends the programme.

**Where existing items become blockers.** **C-2** and **C-17** block W4 and every later claim: the new
`q` and instances are unpriced until the estimator re-runs (generic attacks only, ±15-bit band; D14:
old figures may not be quoted for new instances). C-17 is the cheapest kill: if the fully split ring's
automorphism structure is exploitable, W1–W11 never start. **C-15** blocks the W11 audit and any
claim, not the port: Python and Rust share one author/model and both receive a Python-built statement,
so a shared misunderstanding passes both. **C-3** is the hard gate on activation and any claim; its
scope must add ULP/extraction, [25] transcription, Fig. 12, parameter/structural analysis, Python/Rust
parity and the fork machinery (the 2026-12-04 review did not cover it; FORK-PLAN §7 item 7). **C-4**
(remediate, audit #2) blocks launch; C-3 + C-4 are the largest single block. C-5/C-19 are inherited;
the route-(i) A6/CB-1/A11 items are **not** (§5.3).

## 3. Proof size and performance budget

**3.1 Size arithmetic (FA).** [25] at its own parameters (`d = 128`, fully split,
`q ≈ 2^30–2^32`, ≈128-bit) publishes **11.8 KB** for a 32-bit range proof (Fig. 6), **11.0 KB** for a
32-bit addition (Fig. 4), **24.8 KB** for a 128-bit addition
([`C-1-VALUE-BINDING.md`](C-1-VALUE-BINDING.md) §5). One proof per transaction, four ranges plus the
balance additions:

| Object | Bytes | Arithmetic |
|---|---:|---|
| 4 × 32-bit range | 47,200 | 4 × 11.8 KB |
| 1 × 32-bit addition (central) | 11,000 | 11.0 KB |
| **central proof** | **58,200** | 47.2 + 11.0 |
| 1 × 128-bit addition (worst variant) | 24,800 | 24.8 KB |
| **top of band** | **72,000** | 47.2 + 24.8 |
| wire at ×2.5 | **145,500–180,000** | measured envelope/proof ratio, lower end |

So the proof band is **≈58–72 KB** (C-1's "~50–70 KB") and the wire band **≈146–180 KB**: **1.21–1.50×**
D7's **≤120 KB** row, 17.5–21.7× the **withdrawn** 8.3 KB target (not the decision basis), 1.31–1.62×
the shipped ≈111 KB envelope, and **2.2–2.7×** the paper's 26.49 KB CT proof, whose construction is not
reusable; the declared B2 gate (≤100 KB **proof**) passes on proof size only. If `q > 2^32`, a ring
element grows from 512 B to 640 B per 8 bits: ≈73–90 KB proof and ≈182–225 KB wire at `q < 2^40`.

**3.2 Budget tiers and the renegotiation needed.** D7 fixed ≤120 KB wire and 0.07–0.15 tx/s; the shipped
envelope measures ≈111,070 B and D11 withdrew the binary column. Route (ii) needs a **written
supersession**: a wire row of **≥180–240 KB** per 2-in/2-out; `MAX_PROOF_BYTES` from 64 KiB to at least
2^17 (131,072 B) — V2's 262,144 B covers the band 3.6×; and `MAX_BLOCK_BYTES` raised (V2 proposes
4,000,000 B): at 1 MB a 146–180 KB envelope admits **5–6 transactions/block, 0.042–0.05 tx/s** (below
D7's row), at 4 MB **22–27 tx/block, 0.18–0.23 tx/s**. D15 withdrew size/phone constraints as *policy*,
but D7/D11 remain the written budget and must be superseded by the owner.

**3.3 Verification basis and must-measure.** The only defensible basis is the measured cost model:
**19.5 µs per in-situ ring multiplication** and **≈370 MB/s** SHAKE256, reproducing the shipped
verifier within 1–3% ([`PROOF-BUDGET.md`](PROOF-BUDGET.md) §2.4). The V2 24-row estimate —
2 × 1,024 × 24 = 49,152 multiplications plus ≈24 MiB digest → **≈1.03 s desktop** per spend — is
formula arithmetic ([`CONFIDENTIAL-V2-DESIGN.md`](CONFIDENTIAL-V2-DESIGN.md) §6). Route (ii) keeps the
1,024-member unfiltered ring, so that set-matrix stage is a **floor**, and adds the ULP's public linear
check and [25]'s range/addition verifier work, whose counts are **not derivable until a statement is
pinned**. Honest today: **≥1.0 s desktop per spend, ULP overhead unpriced**. Before any budget or
claim: measure real proof/wire bytes, verifier multiplications and ring digest per stage, prover
iterations and wall clock, both languages.

## 4. Testing and assurance

**Differential Python/Rust.** Both directions on committed fixtures, with the statement derived from
vectors in each implementation, not handed over — C-15's recorded limitation. Absorb order must be
byte-identical (historical drift: a range/carry absorb mismatch,
[`PROOF-BUDGET.md`](PROOF-BUDGET.md) §5.1).

**Negative and mutation suite.** One negative per relation/rule: off-domain digit (4, −1),
non-canonical coefficient, wrong carry, inflated coefficient (40× and `q/3`, matching `relaxed.py`),
unbalanced spend including the `q`-congruent `q−1` case, wrap, bad recommitment, wrong
auxiliary/garbage commitment, rebound output, mismatched coin bytes, double-spend. Mutation testing
reverts each rule and asserts the specific test fails; every fixture carries its reason and a positive
control.

**Extractor tests (none exist today).** No extractor exists in either language, and the SMILE
extraction argument was never checked by the first audit. Minimum: a toy extractor under `experiments/`
at reduced parameters that returns a witness for an accepting toy proof, rejects fault-injected proofs
(tampered response/commitment/challenge), and demonstrates Galois amplification on a small fully split
toy ring — research evidence, not CI.

**α-slot accounting.** A6 must be written for the new constraint set and ring; the current count cannot
be cited. Route-(i) evidence: relaxed range/carry gives ≈83–85 roots but stays bounded by the ≈2^-120.6
floor (round-2 A6-1); a route-(ii) claim may return to 2^-120 but not above the floor.

**Fuzz corpus.** The existing decoder corpus (2,962 cases; success ⇒ byte-identical re-encode, failure ⇒
the decoder's own error class) is the pattern; add malformed digit commitments, non-canonical
coefficients, wrong lengths, count-before-allocation.

**Audit scope (C-3) and gates.**

| Gate | Minimum evidence | Refusal |
|---|---|---|
| G0 research | statement spec; parameter search; C-2 estimate; C-17-style verdict; ULP extraction note | any missing, or a structural/estimator result kills the route |
| G1 Python | real proofs at target parameters; positive/negative suites; toy extractor; sizes vs [25] | no negatives, or sizes outside the renegotiated budget |
| G2 statement freeze | one pinned statement/layout; α-slot and knowledge-error written; caps with provenance; C-2/C-17 committed | two statements coexist |
| G3 Rust parity | both directions, byte-identical transcript, fuzz in CI, differential green | any cross-language disagreement |
| G4 fork candidate | vectors, activation record (`blocked`), preflight, rollback rehearsal, cap tests | a build that starts while blocked |
| G5 audit | C-3 signed; no open critical/high after C-4; retest letters | any unfixable critical/high |
| G6 activation/claim | owner decision + D15 review bar | any claim before G5 |

## 5. Fork and migration

**5.1 Consensus changes.** New relation class (proof schema, verifier, transcript); protocol 4 /
envelope 7 / state 11 by number, old versions refused by name; new genesis and per-network magic; note
records `(P, C, hint)` in an all-notes state root with spent tags, eligibility and public supply terms;
digit-domain range and exact integer balance replacing the slot-0 congruence; one proof per
transaction, output coin derived from proof bytes; coin `C = (t₀, t₁)` to a digit message (paper coin
3.78 KB; V2 commitment 9,728 B — pin it); note-id preimage, serializers, caps. Ring size 1,024,
tag/unlinkability, mint/treasury identities and one-note-per-key carry over.

**5.2 Hard fork, no migration.** Old notes are not spendable on the new chain; old blocks are refused
by version; a route-(ii) node uses a separate data directory and refuses a V1 genesis via
`RADIX_EXPECTED_GENESIS_HASH`. The activation record (FORK-PLAN §1) carries versions, network
identities, genesis hashes, review/decision digests, status and signature; the preflight refuses to
start unless it is `runnable`, `passed` and signed. The record **cannot** encode a consensus rule or
manufacture the review it cites. **Rollback:** before activation, delete the unpublished
genesis/activation record and revert the build; V1's chain/data are untouched because identities are
disjoint. After activation on a value-bearing network there is **no rollback** (FORK-POLICY §5.3), and
a second re-genesis under the same name is forbidden.

**5.3 The unaudited route-(i) prototype.** Keep it, unclaimed, per D17; do not delete or build on it. It
remains (a) a test oracle for negatives that must also fail on route (ii) (unbalanced, `q−1`, off-slot),
(b) a measured cost comparison (85,248 B proof / ≈213 KB wire, 1.78× D7's row), (c) a source of
reusable components — `relaxed.py` is directly on route (ii)'s path, and the independent-challenge
mode, encoder, Gaussian/rejection and negative harness are shared. What does **not** carry over:
`slot_amounts.py`'s `e`-weighted relations, slot-0 wallet semantics, the D18 statement pins, the A6
count and the CB-1/A11/pad line. The 2026-12-04 reviews are route-(i) reviews, not audits of route
(ii).

## 6. Decision points and failure modes

| Failure | Caught at | Why it is fatal |
|---|---|---|
| **Structural exploit** — fully split ring's automorphism/slot structure exploitable (HAWK sense); C-17-style analysis fails | W4/G0 | no parameter choice repairs it; cheapest kill |
| **Parameter infeasibility** — no `q ≡ 1 mod 256` near 2^32 meets M-SIS/M-LWE margins and the extraction floor | W4/G0, rechecked G2 | a claim needs a security band; none exists |
| **Extraction gap** — ULP extraction with Galois amplification cannot be written, a counterexample appears, or W1's time-box expires | W1/G1 | an equation, not a proof of knowledge — route (i)'s A11 fate |
| **Size blow-up** — real proof beyond the renegotiated row, throughput below the accepted row, or `q > 2^32` pushing components to 640 B+ | G1–G3 | the budget is written (D7/D11) until superseded |
| **Audit finding** — C-3 critical/high in the relation class or extraction, or C-4 cannot remediate | W11/G5 | no activation, no claim; stop or redesign |

**Recommended sequencing (minimum viable evidence at each step).**

1. **Spec and feasibility (W0/W4, no proof code, ~1–2 months EST).** Obtain [15]; pin [25] and Fig. 12;
   write the statement spec; search fully split `q`; run the C-17-style check and C-2 estimate on the
   new instances; write a short ULP extraction note. **Evidence: readable soundness note, committed
   estimator JSON, structural verdict, size estimate.**
2. **Written soundness.** One argument covering ULP extraction, [25] integer relations and Fig. 12 coin
   binding, with an assumption ledger and the new α-slot/knowledge-error accounting (W1–W3).
   **Evidence: an internally adversarially reviewed document; external review at C-3.**
3. **Parameters and budget.** Freeze a candidate set; settle D7/D11 supersession, caps and claim level
   with the owner. **Evidence: a signed budget change, not a table.**
4. **Python prototype (W5).** Real proofs, sizes, negative/mutation suites, toy extractor. **Evidence:
   measured proof/wire bytes at target parameters, matching or explaining [25].**
5. **Rust and fixtures (W6/W7).** Byte parity, fuzz corpus, both-direction differential. **Evidence:
   green differential in CI and a committed vector set.**
6. **Fork (W8/W9/W12).** Envelope, genesis, state, wallet, caps, activation record, preflight, rollback
   rehearsal. **Evidence: a `blocked` activation record, fork vectors, a replay test.**
7. **Audit (W11).** C-3, then C-4; only then the owner's activation/claim decision. **Evidence: a signed
   report with no open critical/high and a retest letter.**

**Owner decisions needed before step 1:** budget supersession (wire row, block size, `MAX_PROOF_BYTES`);
required claim level (is a sub-2^-120 floor acceptable); amount width (30 vs 64 bits) and input/output
shape; protocol/envelope/state numbering; the C-3 auditor.

## 7. What this document does not claim

It claims route (ii) is neither sound, cheaper than route (i), nor schedulable; no parameter set
exists; it upgrades no V2 claim, commits to no duration/price. Its only positive claims are arithmetic:
[25]'s sizes sum to the band, the envelope/block arithmetic follows from the stated constants, and the
verification basis is the measured cost model in §3.3.
