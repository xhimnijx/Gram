---
title: Attack Labs
tags: [lesson, module-6]
---

# 36 - Attack Labs

> [!warning] Staged attacks only
> Every lab here is a historical record or a paper exercise against a research prototype. Two of the
> six attacks broke constructions that are **no longer in the consensus path**. Do not run any of this
> against a system you do not own. Nothing in Gram is audited or carries value.

## What you will be able to do

- Explain, for six attack classes, what the attacker controls, what the attack costs, and which
  single design change stops it.
- Read a historical break and say honestly whether the layer that should stop it was wired.
- Write the class-row equation that defeats the old public-shift forgery, from memory.
- Recognise the difference between "the verifier checks something" and "the verifier checks the
  right thing".
- Compute the two parameter failures of Lab 6 by hand: the split-modulus challenge difference and
  the masking-width collapse.

## Before you start

Finish [[23 - The Shift That Failed]] and [[24 - The Class Row]] first; the first two labs are that
story from the attacker's side. You need [[17 - The Statement, the Tag and the Class Row]] for Lab 4,
[[21 - Tags, Units and Zero Divisors]] for Lab 3, and [[10 - Norms and Gaussian Secrets]] plus
[[14 - Challenge Spaces]] for Lab 6. Keep [[What Reviewers Found]] and [[26 - The Fourth Review]]
nearby: nearly every lab quotes a reviewer's reproduction.

## Why this matters

A security argument you cannot attack is a security argument you have not tested. The useful question
about a prototype is never "does it pass its tests?" but "what would I do if I were the adversary, and
what exactly refuses me?" This lesson stages the six answers this project has evidence for — four
historical breaks, two parameter failures — and shows where the refusal comes from: a proof equation,
a ledger re-derivation, a constant, or nothing at all.

## The idea in one paragraph

Every break in this lesson has the same shape: something the attacker controls is fed to a verifier
that believes it. The fix is never "check harder"; it is to remove the choice, derive the value the
verifier needs from state nobody can forge, or put the attacker's object inside an equation it cannot
satisfy. Four times the project got this wrong and recorded it; twice it got it right at the parameter
level. Knowing which is which is the skill.

## Lab 1 — The class-row inflation attack

**Setup.** Take a chain whose genesis pays 4,000 atoms and a spend format that declares
`input_values` and checks `sum(input_values) == sum(outputs) + fee`. That balance rule is exact
arithmetic over numbers the *spender* writes down.

**The attack.** Declare an input of 1,000,000,000 atoms against the 4,000-atom note, pay
999,999,999 atoms to yourself, set a fee of 1, and produce a genuine ring signature proving only that
one of 1,024 ring keys is yours. The declared number balances; nothing connects it to the note. That
is exactly what happened on 2026-11-10: the real verifier accepted, `Chain.submit` admitted, a block
was mined, and `total_supply()` still reported `consistent: true`.

**What stops it now.** P0-1b, the class row. The proved matrix is $M=[A;A';0]$; each ring member
carries one component $b_j$ on the zero row, and the chain computes $b_j=0$ only when its anchor
ledger records a note of the declared value $V$ under that key, else $b_j=1$. The spender cannot
choose the components, because the chain re-derives them from the ledger. The prover refuses with
`does not hold the value this spend declares`; the verifier refuses a proof built over the
attacker's own lying statement. Pinned by `tests/test_value_binding_is_fixed.py` (fast) and
`tests/test_testnet_inflation_regression.py` (real proofs, both backends).

**Honest limit.** The conservation identity could never catch this attack — the lie is internally
balanced. P0-7 is still open for exactly that reason.

**Exercise.** See exercises 1 and 2.

## Lab 2 — The historical public-shift forgery

**Setup.** The retired P0-1 construction adjusted every ring member: $K_j=P_j$ if the ledger recorded
a note of value $V$ under $P_j$, otherwise $K_j=P_j-g\cdot V$, with $g$ a public shift vector. The
proof was checked against the adjusted ring.

**The attack, on paper.** Pick any short secret $s$ from the ordinary key-generation distribution,
compute $K=A\cdot s$, and plant the key $P=K+g\cdot V$ in the ring pool by paying it any amount other
than $V$ — a single atom is enough. Now spend with `input_values=(V,)`, an output of $V-1$, fee 1,
and a ring containing $P$. The builder derives the adjusted ring, finds $P\mapsto K=A\cdot s$, and the
prover's own check `A*s == statement key` passes — the statement key *is* $A\cdot s$. The recorded run
minted 999,999,999 atoms from a 4,000-atom genesis and the ledger reported consistent. No lattice
computation was involved; the cost was one honest proof (36.4 s in CPython).

**Nothing stopped it in that construction.** The verifier's own derivation $K=P-gV$ handed the
attacker a statement they already knew how to prove. The fix was to stop rewriting keys and stamp the
*statement* instead (Lab 1). The old design note `docs/VALUE-BINDING.md` and the review
`docs/VALUE-BINDING-REVIEW.md` are kept as dated records; `value_binding.py` still contains the shift
functions, marked retired, and no consensus path calls them.

**Exercise.** See exercise 4.

## Lab 3 — The retired tag forgery

**Setup.** The original linkable tag was proved by a **separate** sigma protocol. Its verifier
computed one derived row $u_{\mathrm{der}}=\langle A',u\rangle-\text{message}$ and never checked the
individual committed values $u_j$. The archived code is `archive/tag-withdrawn/tag_withdrawn.py`,
marked known unsound; `experiments/tag_forgery_repro.py` is the original reproduction.

**The attack.** The forger chooses any tag, any short $r_m$, sets $t=B_0^m r_m$, and chooses $u$ so
that $\langle A',u\rangle=\langle b',r_m\rangle+\text{message}$. Then
$u_{\mathrm{der}}=\langle b',r_m\rangle$, and the forger can prove the opening honestly because it
chose $r_m$. No secret is used. The recorded output was: `honest verifies: True`,
`u_der == <b', r_m>: True`, `forged tagged proof verifies: True`,
`forged tag differs from the real one: True`, `forger used the secret: False`.

**Nothing stopped the old tag.** It was withdrawn. The shipped construction is the *same-witness*
extension: $T=A'\cdot s$ is appended to the matrix row block and to every member, and one Fig. 7–9
proof proves both blocks with one witness. `tests/test_tag_is_withdrawn.py` runs the archived forgery
as evidence (10 tests pass), asserts the module is out of the launch tree, and asserts the archived
test is executed rather than `xfail`ed. The lesson recorded there: a strict `xfail` that never runs
the attack can be green for the wrong reason.

**Exercise.** See exercise 5.

## Lab 4 — The non-constant class component

**Setup.** Lab 1's argument needs $b_\iota$ to be a **constant** polynomial: $0$ or $1$. The
2026-12-04 review (F5d) built a genuine proof over a decoy whose class component was the polynomial
$X$, and the **raw Rust verifier accepted it** while the Python verifier refused. The raw Rust
verifier has no class-row concept at all: a statement member is just the concatenated polynomials.

**The attack.** Supply a non-constant component $b_\iota$. The extracted relation gives
$0=c^*\cdot b_\iota$ on the zero row. If $c^*$ is a zero divisor — zero in at least one of the 32
slots — the product can vanish in that slot without $b_\iota$ vanishing there, so the "stamp" is not
forced to be 0 and a member that does not hold the value might slip through the extraction argument.

**What stops it.** The chain's ledger re-derivation. `tagged.value_bound` recomputes every component
from the anchor snapshot as a constant 0/1, so a consensus verifier never sees a non-constant one.
The Python boundary (`ring_signature._members`) and the Rust wrapper
(`rust_backend._class_components_are_constants`) both fail closed; `tests/test_soundness_class_component_boundary.py`
pins the boundary. The raw Rust binary still cannot enforce the rule — that latent divergence is F5,
unreachable through the chain because the chain derives the statement itself.

**Exercise.** See exercise 6.

## Lab 5 — Statement substitution

**Setup.** A `TaggedSpend` carries the wire ring references (`rings`), and in-memory derived fields
`proof_rings` and `class_bits`. The wire does not carry the derived fields at all: a node resolves
12-byte key references to an ordered key list and derives the rest. The normative rule is explicit:
a verifier MUST derive the components itself and MUST NOT accept a statement, component list or
`proof_rings` from the transaction.

**The attack.** Submit a spend whose derived fields claim the raw ring and all-zero components —
i.e. "the ledger records my value under my key". If a verifier trusted them, the proof would verify
against the attacker's chosen statement, and Lab 1's fix would be bypassed.

**What stops it.** `tagged.value_bound(spend, note_values)` discards `spend.class_bits`, recomputes
them from `spend.rings` and the ledger, and clears `proof_rings`. The chain calls it before verifying.
`tests/test_testnet_value_binding.py::test_the_chain_derives_the_statement_from_the_ledger_not_from_the_spend`
injects `proof_rings=rings` and asserts the verifier received the ledger-derived rings and
`proof_rings is None`; `test_the_wire_references_raw_rings_and_never_carries_the_statement` checks the
wire. The Python verifier's local fallback (when `proof_rings` is set) is for offline builds only;
the module docstring says the chain must never rely on it.

**Exercise.** See exercise 3.

## Lab 6 — Weak parameters

**6a. The split-modulus challenge difference.** Extraction divides by $c^*$, a difference of two
challenge draws. At a *split* modulus, $R_q\cong\mathbb{Z}_q^{128}$, so $c^*$ is invertible only if
all 128 integer coordinates are nonzero. Each coordinate is essentially uniform mod $q$, so one
coordinate vanishes with point mass $p\approx2^{-31.4}$; a union bound over 128 coordinates gives
$\approx2^{-24.4}$ — grindable. The fix is the modulus: $q=4{,}294{,}966{,}337$ has
$q\equiv1\pmod{64}$ and $q\not\equiv1\pmod{128}$, so $\mathrm{ord}_{256}(q)=4$ and $X^{128}+1$
factors into **32 irreducible quartics**. Each slot is then the field $F_{q^4}$, a nonzero residue is
a unit, and the same accounting gives $32/q^4\approx2^{-123}$ (uniform-slot heuristic; the exact
marginal is open item 9 in `docs/SOUNDNESS-PROOFS.md` §8).

**6b. The masking-width collapse.** The old prover used a uniform $2^{20}$ mask and the verifier
bounded the response by $\ell_\infty$: `MAX_RESPONSE_NORM = 2^20 + 8192`. But the verifier's bound is
what bounds the witness the extractor obtains, so the relation actually proved was
$\exists s: A s = pk,\ \|s\|_\infty\le2^{20}$ — not $\|s\|\le\mu=5$. Substituting that into the M-SIS
assumptions put the key instance at roughly $2^{50}$ Core-SVP; the zero-knowledge statistical distance
was about $2^{-10.2}$. The fix: Gaussian masks with `Rej1` at calibrated widths, and true **$\ell_2$**
response bounds. The shipped width is 31 (tagged, 6 proved rows), the $z'$ width is 13, the untagged
width is 29; $s\approx2{,}583.44$, $s'\approx1{,}672.98$; the $\ell_2$ squared bounds are
$\beta^2=52{,}966{,}260{,}736$ ($\beta=230{,}144$) and $\beta'^2=9{,}314{,}566{,}144$
($\beta'=96{,}512$). The $12\sigma$ infinity checks remain (31,001 for $z$, 20,075 for $z'$) because
the compact encoding needs them, but they are not the security bound: M-SIS is priced by Euclidean
norm, and $\ell_2$ is the quantity the estimator targets ($2\beta'$ and $8d\beta$).

**Exercise.** See exercise 7.

## Worked example

Take Lab 6's numbers one step at a time.

1. $\mathrm{ord}_{256}(q)$: $4{,}294{,}966{,}337 \bmod 256 = 65$; $65^2=4225\equiv129\pmod{256}$;
   $129^2=16641\equiv1\pmod{256}$. So $q^4\equiv1$ but $q^2\not\equiv1$: the order is exactly 4. A
   degree-128 polynomial splits into $128/4=32$ irreducible quartics — field slots.
2. Challenge-difference error: $32\cdot q^{-4}$ has
   $\log_2\approx\log_2 32-4\log_2 q\approx5-4\cdot32=-123$, so about $2^{-123}$ under the
   uniform-slot heuristic.
3. Widths: $\sigma=464\sqrt{31}\approx2{,}583.44$, so $12\sigma\approx31{,}001.3$, truncated to
   31,001. For $z'$: $464\sqrt{13}\approx1{,}672.98$, $12\sigma\approx20{,}075.7$, truncated to
   20,075.
4. $\beta^2=(464\sqrt{31})^2\cdot2\cdot31\cdot128=52{,}966{,}260{,}736$, so $\beta=230{,}144$.
5. Lab 1's per-transaction ceiling: $V<q/2=2{,}147{,}483{,}168$, so the largest declared input is
   $2{,}147{,}483{,}167$ atoms.

## Exercises

1. For Lab 1, write the two ledger lines — the balance check and the conservation identity — and show
   why both pass for a balanced lie. Why could no ledger-wide identity catch it?
2. Compute the largest value a single input can declare, and explain why $V=q/2$ itself is excluded.
3. Run `python -m pytest -q tests/test_value_binding_is_fixed.py` and count the tests. Which one is the
   prover-side pre-flight refusal, and which property does each of the other two pin?
4. For Lab 2, write out $P=A\cdot s+g\cdot V$ and the verifier's derivation $K=P-g\cdot V$. Identify
   the sentence in the old design note that fails, and say why restricting the ring to pool keys does
   not help.
5. Run `python -m pytest -q tests/test_tag_is_withdrawn.py`. What does the archived forgery print, and
   why is an `xfail`ed test that never runs the attack worse than no test?
6. For Lab 4, let $b_\iota=X$ and suppose $c^*$ vanishes in slot 3 only. Show that
   $0=c^*\cdot b_\iota$ can hold while $b_\iota\neq0$ in the ring. Why does making $b_\iota$ a constant
   remove this?
7. Compute $q\bmod256$, $q^2\bmod256$, $q^4\bmod256$; then compute $12\sigma$ for $z$ and $z'$ and
   $\beta'^2$ from $\sigma'=464\sqrt{13}$. State the units of each number.

## Answers

1. Balance: $1{,}000{,}000{,}000 = 999{,}999{,}999 + 1$. Conservation: `created_atoms` grows by
   $V-\text{fee}$ and `spent_atoms` grows by $V$, so the identity
   $\text{notes\_ever}+\text{treasury}+\text{burned}-\text{spent}=\text{genesis}+\text{minted}$
   balances exactly. The identity checks whether the *declared* arithmetic is internally consistent,
   not whether the declared $V$ was ever minted; only binding $V$ to a note can do that.
2. $q=4{,}294{,}966{,}337$, so $q/2=2{,}147{,}483{,}168.5$; the chain uses
   `MAX_ATOM = q // 2 = 2,147,483,168` and requires $0<V<\text{MAX\_ATOM}$, so the largest declared
   input is 2,147,483,167. $V=\text{MAX\_ATOM}$ is excluded so that sums of inputs stay below $q$ and
   a modular congruence cannot masquerade as an integer equality.
3. Three tests: the class-row test (no witness exists for a member the ledger does not record at that
   value), the builder-refusal test (fails by name before any proof work), and the ledger-only test
   (the component is a pure function of the anchor ledger).
4. $P=A s+gV$, so the verifier's adjusted member for $P$ is $P-gV=A s$: the statement key is exactly
   the key whose witness the attacker holds. The failing sentence is "The owner of $P_j$ knows a
   short $p$ with $A p=P_j$, so $x=s-p$ is a short solution" — the attacker never needs $p$, and can
   put their own key in the ring. Restricting rings to pool keys does not help because anyone may pay
   any key into the pool; the pool is open.
5. It runs `archive/tag-withdrawn/tests/test_tag_withdrawn.py` and expects `1 passed`; the archived
   forgery prints that the forged tagged proof verifies and that no secret was used. An `xfail` that
   never executes the attack is green whether or not the attack still works, so it stops nobody from
   shipping the defect; the archive test *executes* the forgery and asserts it, so the evidence can
   never silently rot.
6. In a field slot, a nonzero element is a unit. If $c^*$ is zero in slot 3 then $c^*b_\iota$ is zero
   in slot 3 for *any* $b_\iota$, so the equation cannot force $b_\iota$ to be zero there; in the
   other 31 slots it does. With a constant $b_\iota\in\{0,1\}$, either it is 0 everywhere or 1 is a
   unit in every slot, and the latter forces $c^*=0$, which the extractor excludes.
7. $q\bmod256=65$, $q^2\bmod256=129$, $q^4\bmod256=1$, so $\mathrm{ord}_{256}(q)=4$. $12\sigma$ is a
   coefficient value in $[0,q)$: 31,001 (for $z$) and 20,075 (for $z'$). $\beta'^2$ is a squared
   $\ell_2$ norm over all coefficients of $z'$: $9{,}314{,}566{,}144$.

## Where this lives in the code

- `radix_core/candidate_b/lattice/value_binding.py` — the retired shift (marked) and the shipped class-row functions `class_component`, `class_components`, `class_rings`.
- `radix_testnet/tagged.py` — `value_bound` (discards the spend's derived fields), `build_tagged_spend` (the by-name refusal), `statement_rings`.
- `radix_testnet/chain.py` — `Chain._check_spend`, where the ledger-derived statement is built.
- `radix_testnet/rust_backend.py` — `_class_components_are_constants` (fails closed).
- `radix_core/candidate_b/lattice/setmembership.py` — `_is_unit`, `_response_bound`, `response_bound_infinity`, `_l2_squared`.
- `tests/test_value_binding_is_fixed.py`, `tests/test_testnet_inflation_regression.py`, `tests/test_soundness_class_component_boundary.py`, `tests/test_testnet_value_binding.py`, `tests/test_differential_rust.py::test_the_rust_boundary_refuses_a_non_constant_class_component`.
- `tests/test_tag_is_withdrawn.py`, `archive/tag-withdrawn/`, `experiments/tag_forgery_repro.py`.
- `docs/VALUE-BINDING-REVIEW.md`, `docs/REVIEW-FINDINGS.md`, `docs/SOUNDNESS-PROOFS.md`, `docs/AUDITS/2026-12-04-independent-cryptographer.md`.

## Checkpoint

1. Which of the six labs was a *parameter* mistake rather than a protocol mistake, and what was the
   mistake in each case?
2. In Lab 2, why was the attacker's own key allowed to be in the ring at all?
3. What exactly does `tagged.value_bound` discard, and why is discarding it a security requirement?
4. Why must the class component be a constant rather than an arbitrary polynomial?
5. State one sentence from the project's history that a reader could check to show an assurance layer
   was *not* wired at the time.
