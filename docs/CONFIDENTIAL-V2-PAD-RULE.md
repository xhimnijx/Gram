# CONFIDENTIAL-V2-PAD-RULE — fresh, independent pads for coin anonymity

**Status: normative wallet rule for the Confidential V2 programme (D15); design only, not adopted or activated, not
reviewed, not a claim.** It records finding D1 of the independent review
([`docs/AUDITS/2026-12-04-confidential-v2-design-review.md`](AUDITS/2026-12-04-confidential-v2-design-review.md) §2.D) and
the round-2 corrections P1-P3 of
[`docs/AUDITS/2026-12-04-confidential-v2-design-review-round2.md`](AUDITS/2026-12-04-confidential-v2-design-review-round2.md).
It constrains `docs/CONFIDENTIAL-V2-COIN-BINDING.md` §3 and serves `docs/ANONYMITY-V2.md` §2.1, whose anonymity criteria
are **conditional** on a wallet obeying it. The one consensus-enforceable sub-rule in §3 has a **toy executable
predicate** in [`experiments/confidential_v2/statement.py`](../experiments/confidential_v2/statement.py)
(`zero_component_members`, `check_no_zero_member_component`, tests in
[`test_statement.py`](../experiments/confidential_v2/test_statement.py)); nothing here is enforced by any node, wallet
or consensus path, and this document adds no proof and no measurement.

**Round-2 correction: "the verifier cannot enforce it" was too strong.** The canonical leak — `rho_tilde_in = rho_iota`
with the honest amount message — makes the true member's verifier-derived component identically zero, and a verifier
*can* refuse a statement containing such a component: one vector comparison per member per input, no witness, no lattice
work, index-blind (§3). That consensus check is **recommended but not adopted or activated**; it exists in this tree only
as the toy predicate named above, never in a node or consensus path. It catches only the detectable class: zero,
constant, affine-with-public-Δ and reused pads pass it (the toy tests demonstrate that blindness), and
freshness/independence/the sampling distribution are never checkable by a verifier that does not know `rho_iota` or
`v_iota` (§3, §5). Anonymity therefore remains conditional on wallet behaviour *as well as* on the check: the check is one
consensus-enforceable sub-rule, the rest is a wallet rule in defence in depth. Nothing here is enforced by consensus or
the verifier today, and the toy is not a verifier.

## 1. The pad, the amount-row randomness, and the rule

A note's ledger coin is `C_iota = (t_0,iota, u_iota)` with `t_0,iota = B_c·rho_iota` and
`u_iota = <b_c,rho_iota> + v_iota·e` (`docs/CONFIDENTIAL-V2-DESIGN.md` §2; `rho_iota` = `ρ_ι`). The proof adds, per
coin, a secret pad block `rho_tilde_c` (`ρ̃_c`) inside the proof commitment opening and publishes only

```
T_0,c = B_c · rho_tilde_c                 (commitment to zero)
t'_c  = <b_c, rho_tilde_c> + A_c          (commitment to the amount A_c)
```

with witnessed difference `rho_w := rho_iota - rho_tilde_in` (`rho_w` is `ρ_w`). The verifier derives, per ring member
`j`, the component `(t_0,j - T_0,in, u_j - t'_in)` and checks the relation of COIN-BINDING §3.3 against it.

**The pad has two jobs.** It is the only member-shifting public value — it moves the verifier-derived component away
from the member's ledger coin — and it is also **the hiding randomness of the amount row**: `t'_c` is a hiding
commitment to `A_c` exactly because `rho_tilde_c` is secret and independent. A low-entropy, replayed or derived pad is
therefore not only an index leak; it is also an amount leak, because `t'_c` differences become amount differences.
All four pads of a 2-in/2-out spend live in one BDLOP commitment opening `r_comm`: 78 base opening coordinates
(the adopted C-1 two-descent `W_0 = κ + λ + 2(k + 2m + 1)`, `docs/CONFIDENTIAL-V2-A9-COMPOSITION.md` §2-§3) plus the
four 21-coordinate pad blocks (84), so `r_comm` is **162 components** in the adopted layout (91 for 1-in/1-out:
49 + 42), and `z` is the response that masks it (`docs/CONFIDENTIAL-V2-ZK.md` §2.1). The D0 single-descent width
(`W_0 = 73`, `z = 157`) is retired; the round-2 review's "157" is that retired figure. `rho_w = rho_iota -
rho_tilde_in` keeps the pad itself out of the proved witness (`z'`, 68 components).

**Input pads.** For every **input** coin the wallet/prover MUST choose `rho_tilde_in` by a fresh draw from the declared
short pad distribution. Each input gets its own draw — two inputs are two independent draws, never one pad shared across
coins — and the draw MUST be:

1. **fresh per coin and per proof** — a new CSPRNG draw for every input coin in every proof, never replayed across
   coins, inputs, transactions or proofs (the earlier "a new draw for every proof" wording was too weak: it permitted one
   pad to be shared by both inputs; review P3);
2. **independent** — statistically independent of the note opening `rho_iota`, the note value `v_iota`, the key secret
   `s`, the KDF output/note salt and the transaction contents;
3. **sampled as specified** — from the short distribution the parameter set fixes (the "short as selected" requirement
   of `docs/CONFIDENTIAL-V2-COIN-BINDING.md` §4.3: a uniform *opening* would break the response bound and M-LWE hiding);
   **not zero, not a constant**, and from the same declared family for both input pads;
4. **never `rho_iota` and never a deterministic function of it** — not `rho_iota`, not `KDF(rho_iota, ...)`, not
   `rho_iota + delta` for any public or reproducible `delta`, not a hash-to-opening or any other computable map of the
   note opening.

**Output pads are not fresh draws.** For output coins the byte rule of COIN-BINDING §3.5 requires
`rho_tilde_out = rho_out`, the recipient's KDF opening, so the recipient's scan succeeds and the output is spendable.
`rho_out` is therefore a per-note secret fixed when the note is created (by the recipient's KDF, or the published
coinbase seed), **not a fresh draw by this proof**, and not the input note's opening. The two distributions must be
reconciled, not conflated: the input pads are fresh samples of the declared short pad distribution, the output pads are
samples of the declared KDF-output distribution, and both MUST lie in the same declared short bound the response mask
(`z`, `σ = 464·√162`) assumes; `rho_out` MUST be one per note (guaranteed by one-note-per-key) and MUST NOT be reused as
any other coin's pad or across proofs. It does not license an input pad derived from an input note's opening.

**One `r_comm`, no reuse (review P3).** `r_comm` is a per-proof fresh opening. Reusing a pad block across two amount
rows makes `t'_1 − t'_2 = A_1 − A_2` publicly computable, publishing the difference of the two amounts; reusing
`r_comm` or any block of it across proofs links every committed message and every amount difference. The builder MUST
draw a fresh `r_comm` for every proof, MUST place exactly one pad block per coin, and MUST NOT reuse any pad block or
commitment block — including an output opening — across coins, inputs or proofs.

## 2. Why `rho_w = 0` / `rho_tilde = rho_iota` is prohibited

With `rho_tilde_in = rho_iota` (equivalently `rho_w = 0`, the shortest response, always in bounds) and the honest
amount message `A_in = v_iota·e`, the public components satisfy

```
T_0,in = B_c·rho_iota = t_0,iota        and        t'_in = <b_c,rho_iota> + v_iota·e = u_iota
```

so the true member's verifier-derived component `(t_0,iota - T_0,in, u_iota - t'_in)` is **identically zero** while,
except with negligible probability, every other member's is not. Any observer recomputes this from the wire and the
anchor: the index is published, the effective set is 1, entropy is 0 bits. The choice is natural — the shortest
response, needing no randomness — which is why review D1 rates the gap HIGH. §3 gives the consensus check that refuses
this statement class, and the toy statement object implements it as a predicate; it is **not adopted or activated**, so
the leak remains live for any chain that activates the design without it.

Two consequences make the prohibition a rule, not a preference. `rho_w = 0` is not the only leaking choice: any
deterministic function of `rho_iota` landing on the same public components, or one an adversary who learns the opening
can reproduce, singles the member out or breaks the independence the symmetry argument of COIN-BINDING §5 assumes. And
because the pad is also the amount-row hiding randomness, a pad with no entropy does not merely fail to shift the
member — it publishes the amount. If the pad is a function of the member, the per-member components stop being ledger
data shifted by a member-independent mask, and `t'` stops hiding `A`.

## 3. What the verifier can enforce, and what remains a wallet rule

**The canonical leak is verifier-detectable (review P1).** For an input with public ring coins `(t_0,j, u_j)` and
published anchor components `T_0,in`, `t'_in`, the verifier derives `d_j = (t_0,j − T_0,in, u_j − t'_in)`. With the
canonical pad and an honest amount message, `d_iota` is the zero vector. A consensus rule can therefore **reject a
statement in which some input has a member `j` with `d_j ≡ 0`**: one vector comparison per member per input (19 ring
comparisons per member: 18 head coordinates plus the message coordinate), the same order of work as deriving the member
statement, no witness and no lattice computation. Recommended wording: *"reject a spend if any member's verifier-derived
coin component is identically zero."*

**What "index-blind" means here.** The rule is evaluated on the public per-member components for every member position.
It never reads the prover's claimed index (there is none on the wire; the toy predicate does not read
`proof.inputs[i].index`), never needs the witness or an extraction, and rejects on the component being zero wherever it
sits — a zero component on a decoy position is refused exactly as one on the true member. It does **not** mean the check
hides *where* the zero is: that position is public arithmetic, and for the canonical leak it is the signer, which is the
leak. Nothing about acceptance depends on which member carries it.

**The executable predicate.** [`experiments/confidential_v2/statement.py`](../experiments/confidential_v2/statement.py)
implements the recommendation at toy scale: `zero_component_members(proof)` returns the `(input, member)` positions whose
`d_j` is identically zero, and `check_no_zero_member_component(proof)` refuses the statement with its own stable code
`zero-member-component`. It is in the toy `CHECK_ORDER`; it needs only the statement rings and the published anchors, so
it runs before the witness-dependent relation checks. Four tests in
[`test_statement.py`](../experiments/confidential_v2/test_statement.py) cover the recommendation: (a) the honest
statement is accepted; (b) the `rho_tilde = rho_iota` statement is refused with the new code while every other predicate
passes; (c) a fresh random pad is accepted and singles out no member; (d) the check is index-blind — a zero component
forced onto a decoy position is refused with the same code, and the predicate's answer is unchanged when the prover's
claimed index is spoofed or the ring is rotated. This is a toy predicate, not a verifier and not an adopted consensus
rule.

Operationally the public cue is the **head**: a pad equal to a member's note opening, or to that opening plus a short
kernel vector of `B_c`, makes `T_0,in` equal to that member's ledger coin head. Anyone can compare `T_0,in` against the
public ring without any proof work, so the natural form of the check is "reject if `t_0,j = T_0,in` for some ring member
`j`"; it has the same cost and also covers the head-only case that the full-vector test misses (a kernel-shift pad leaves
the message component nonzero). An honest fresh pad makes this equality hold with negligible probability. The check
remains a **recommendation for consensus**: not adopted, not activated, and implemented in no node.

**What remains genuinely unenforceable.** The verifier does not know `rho_iota` or `v_iota`, sees only `T_0` and `t'`,
never the pad, and no relation binds the pad to its sampling distribution. Against an unknown note opening and value,
the check therefore cannot establish **freshness, independence or distribution**, and the following pass it:

* an **affine pad** `rho_tilde = rho_iota + delta` with a public `delta`: the components are nonzero, but any observer
  computes `T_0 − B_c·delta = t_0,iota` and reads the index off the ring;
* a **zero pad**: `T_0 = 0` and `t'_in = A_in` publishes the amount message (the amount, not the index), and the
  zero-component test does not fire because the member vector is a hiding commitment, not zero;
* a **constant pad**: deterministic, no entropy, and equal pads across coins publish amount differences; nonzero
  components pass the check;
* a **pad reused from another proof or coin**: nonzero components, check passes, amount differences/commitments link;
* a **pad that is a deterministic function of `rho_iota`** other than equality, or an opening shifted by an unknown
  delta: nonzero components, and the verifier has no way to test independence;
* a **non-fresh or wrongly distributed output pad**: the byte rule fixes the output pad to the recipient's `rho_out`
  (KDF output or coinbase seed), not a fresh draw, and the verifier cannot check that the pad lies in the declared
  KDF-output distribution, is one per note, or was not reused across proofs (§1, COIN-BINDING §3.5).

The toy tests demonstrate this blindness explicitly for the zero, constant, affine-with-public-Δ and reused input pads:
all four are accepted by the toy verifier because none makes a member's component zero. **Anonymity is therefore
conditional on wallet behaviour even with the consensus check in force.** The check removes one detectable class (and
the head-equality subclass); it does not make the pad rule a protocol property. Decoy selection has the same shape
(`docs/ANONYMITY-V2.md` §2.4-§2.5).

## 4. Where it must be implemented

1. **Wallet note-opening selection.** When assembling a spend, the wallet draws one fresh pad block per input coin from
   an independent CSPRNG before building the proof witness, and keeps no state that would let a draw be repeated or
   shared between the inputs. It MUST NOT derive the pad from the note opening, salt, shared secret, amount, message or
   any deterministic counter an observer or counterparty can reproduce.
2. **Proof-witness builder (`r_comm` assembly).** The builder that assembles `r_comm` and `rho_w` is the last mechanical
   hold. It MUST reject an absent pad, a zero pad, a constant pad, a pad equal to `rho_iota`, a pad equal to another
   coin's or a previous proof's pad, and a pad that is a public affine shift of `rho_iota`; it MUST sample the input pads
   itself rather than accept a caller-supplied block; it MUST set the output pads to the recipients' `rho_out` openings;
   and it MUST draw a fresh `r_comm` per proof with one pad block per coin (§1). Both distributions — fresh input pads
   and KDF-derived output openings — MUST be documented with their bounds and shown to satisfy the same short `r_comm`
   norm assumption.
3. **Verifier/consensus (recommended, not adopted).** Reject a statement whose input has an identically-zero member
   component, operationally `t_0,j = T_0,in` for some ring member, or in full `(t_0,j − T_0,in, u_j − t'_in) ≡ 0` (§3).
   This is a consensus change and is adopted nowhere; the toy statement object implements the predicate
   (`zero_component_members` / `check_no_zero_member_component`, code `zero-member-component`) so the rule can be
   exercised without lattice work, but that is a toy executable check, not a consensus implementation.
4. **Frozen vectors and toys.** A frozen vector embedding an input pad must satisfy the rule; a vector whose pad equals
   the note opening — or is zero, constant, affine or reused — is a **leak fixture**, not a reference vector. The
   existing toy `experiments/confidential_v2/coin_binding.py` still runs the all-zero pad under an "honest" label
   (§4(i), review P2); that label is wrong under this rule and the toy must reclassify it as a leak/refusal fixture (the
   arithmetic is unaffected, the label and the checks around it need the fix). `anonymity_simulation.py`'s
   `pad_rule_builder_flags` is the replacement model check (§5), and `statement.py`'s predicate refuses the canonical
   class at statement level; neither validates a pad's freshness or distribution.

## 5. How a test catches it (with the required negative controls)

The failures are arithmetic, so negative tests catch them without a lattice computation, but the tests MUST cover all
four evasions — a test that exercises only `rho_tilde = rho_iota` passes a pad rule that zero, constant, affine and
reused pads still violate (review P2).

* **Toy ring.** Per-member openings `rho_j`, public components `t_0,j = B_c·rho_j` and `u_j = <b_c,rho_j> + v_j·e` over a
  small field.
* **Toy statement predicate (review P1).** `zero_component_members` and `check_no_zero_member_component` in
  `experiments/confidential_v2/statement.py`, exercised by four tests in `test_statement.py`: (a) the honest statement
  is accepted, (b) `rho_tilde = rho_iota` is refused with the code `zero-member-component` while every other predicate
  passes, (c) a fresh random pad is accepted and singles out no member, (d) index-blindness — a zero component on a
  decoy position is refused identically, the answer is unchanged when the prover's claimed index is spoofed, and it
  follows the component when the ring is rotated. It is exact structural arithmetic, not a hiding or distribution test.
* **Verifier-visible detector model** (`pad_rule_leak_view`): set `rho_tilde = rho_iota`, compute
  `T_0 = B_c·rho_tilde` and `t' = <b_c,rho_tilde> + v_iota`; the detector MUST return exactly `(iota,)`, `rho_w` MUST be
  all-zero, and the modelled effective set MUST be **1 (0 bits)** — this is the clause review P2 found untested. A fresh
  short pad MUST give an empty detector result, a non-zero `rho_w`, and the un-narrowed ring size (no effective-set
  loss from the detector).
* **Negative controls for the builder-side rule** (`pad_rule_builder_flags`): a zero pad, a constant pad, a pad equal to
  `rho_iota`, a pad equal to `rho_iota + public_delta`, and a pad reused from a previous proof MUST each be flagged; a
  fresh pad MUST NOT be. The verifier-visible detector alone MUST be shown blind to the zero, constant, affine and
  reused cases (it returns `()` for each) — that blindness is exactly why the wallet/builder rule remains necessary and
  why the check of §3 is not sufficient. The toy statement tests demonstrate that blindness independently: all four
  pads are accepted by the toy verifier because none makes a member's component zero.
* The executable evidence is the `statement.py` predicate and the `pad_rule_leak_view` / `pad_rule_builder_flags` model
  in `experiments/confidential_v2/anonymity_simulation.py`, exercised by `tests/test_ring_policy_v2.py`. The model is a
  model over a toy field, not a lattice or statistical test: it shows the failure modes and that the intended
  construction avoids them, not that any wallet obeyed the rule, and the toy statement predicate is not a verifier.

## 6. Residual leakage if a wallet breaks it

The index of a canonical leak is revealed to everyone who can read the ledger, permanently: statement history is
public, so a leak in an accepted spend cannot be withdrawn. Effective set 1 = 0 bits; the broken spend is linkable to
its change, timing and graph, and an adversary gains a certain anchor for de-anonymising that wallet's other spends. The
rule is per spend in the narrow sense that one bad draw does not force another spend's pad to be bad, but "other wallets
are unaffected" (the earlier wording) is too strong: the leaked index is a public fact about a ring shared with other
wallets' transactions, it is visible to anyone reconstructing pool overlap, and it is never averaged away. An honest pad
does **not** by itself deliver the ring (§7).

## 7. Pool share: the effective set is `1 + (1-f)·(min(R,P) - 1)` (review D3, corrected in round 2)

A uniform ring over the eligible set `E` of size `P`, with ring limit `R = 1,024`, has `min(R,P)` members. **The signer
is always in the ring** — it is not a decoy — so an adversary that can exclude a fraction `f` of the pool (its own keys,
and any key it can otherwise rule out) sees

```
E_eff(f) = 1 + (1 - f) · (min(R, P) - 1)
```

plausible members. The earlier `(1 − f)·min(R, P)` was wrong: it counted the signer as excludable and gave 0 at `f = 1`
(review P5). Boundaries: `f = 0` gives `min(R,P)`; `f = 1` gives **1** (only the signer remains — every decoy excluded);
`P = 1` gives 1; `P = 0` gives 0 (no spend). The function decreases in `f`, is non-decreasing in `P`, and has entropy
`log2(E_eff)`. **Attribution is not exclusion:** a member the adversary can attribute to another user can still be the
signer, so attribution must not be counted in `f`; `f` is the share the attacker can rule out. The helpers in
`radix_testnet/ring_policy_v2.py` publish the `f = 0` value; a report must state the adversary share it assumes, or the
worst observed share. `experiments/confidential_v2/anonymity_simulation.py` sweeps `f` and `P`; its output is
**arithmetic over a model, not a measurement** of any chain.

## 8. Fee wording (review D6)

The earlier phrasing "reveals shape and the presence of change, not amounts" understates the public data. The fee is
public, and every transaction certifies one exact linear equation over the hidden values (balance:
`e·(A_in,1 + A_in,2 − A_out,1 − A_out,2 − fee) = 0`). Corrected wording: **the fee is public and each transaction
certifies one exact linear balance equation among hidden amounts, so public data reveals the fee value and one exact
relation over hidden values — not the hidden values themselves.** The pad rule removes the index channel; it does not
touch the fee channel, change/timing patterns or ring overlap.

## 9. What this rule does not establish

It is a wallet convention plus a **recommended, unadopted** consensus check — not a protocol property — and it is not
measured or proved. The check is implemented only as the toy predicate
`zero_component_members` / `check_no_zero_member_component` in `experiments/confidential_v2/statement.py`, never in a
node, wallet or consensus path; it catches the canonical class and is blind to the evasions of §3. Fresh pads leave the
anonymity conclusion conditional on hiding commitments, on coin binding not naming the input coin, on the ring-selector
trust actor and tag→key unlinkability (`docs/ANONYMITY-V2.md` §2.1 conditions 5-6), and on the caveats of
`docs/ANONYMITY-V2.md` §2-§3. No anonymity claim is made here.
