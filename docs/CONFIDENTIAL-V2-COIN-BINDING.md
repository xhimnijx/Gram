# Confidential V2 — the coin-binding layer, under one-of-ring

> **Independent design review (2026-12-04): status unproven.** A fresh external review of this design found the
> issues recorded in [`docs/AUDITS/2026-12-04-confidential-v2-design-review.md`](AUDITS/2026-12-04-confidential-v2-design-review.md);
> the decisive ones are that the amount messages are not forced to be slot-0 only, that the pad can be chosen to
> reveal the index, and that the `c*`-scaled extraction cannot close inside the stated CB-1 margin. No coin-binding,
> value-binding, confidentiality or anonymity claim is supported by this document as it stands. Findings are
> tracked as PLAN C-25..C-33.


> **Layout (2026-12-04).** The construction below is a **24-row per-input relation** (4 `A` + 1 `A'` + 18 `B_c` +
> 1 `b_c`, witness 34 components; 48 rows / witness 68 for the 2-in/2-out composition) and is implemented as the toy
> reference in `experiments/confidential_v2/statement.py` (30 tests). It supersedes the design's earlier first-pass
> sketch in `docs/CONFIDENTIAL-V2-DESIGN.md` §3 (retired; see `docs/CONFIDENTIAL-V2-FIGURE-LEDGER.md`); the design's
> §6 size estimate now carries the adopted figures and the G4 carry caveat.

**Status: design specification and adversarial analysis, workstream B of `docs/CONFIDENTIAL-V2.md`. Nothing here is
implemented, activated, reviewed or claimed.** It closes finding O3 and attack 11 of `docs/CONFIDENTIAL-V2-RISK.md`
for the note format of `docs/CONFIDENTIAL-V2-DESIGN.md`. It is not a soundness proof: every assumption is named, the
load-bearing one is unproven, and §7 lists what a reviewer must still see. No measurement appears here; figures marked
*estimate* are formula arithmetic from constants quoted in the tree.

---

## 1. The problem, precisely

A spend must establish three things at once, without saying which ring member it is.

**O-A — spend authority.** The spender knows the secret `s` of one ring member `E_ι`: `A·s = P_ι`, and the same `s`
produces the published tag `A'·s = T` (`radix_core/candidate_b/lattice/ring_signature.py`). Unchanged.

**O-B — value attachment.** The note the spender consumes has ledger commitment `C_ι = (t_{0,ι}, u_ι)` with

```
(1)   t_{0,ι} = B_c·rho_iota,      u_iota = <b_c, rho_iota> + v_iota · e,      v_iota in [0, 2^30)
```

where `e` is the CRT idempotent of slot 0 (`radix_core/candidate_b/lattice/slot_amounts.py`). The amount message
`A_iota = v_iota · e` that the transaction's range and balance relations consume must be exactly this note's value:

```
(2)   A_iota = v_iota · e,   and the ledger coin C_iota opens to it.
```

**O-C — one-of-ring.** The proof's public data and the verifier's derivation must be a function of the anchor ledger,
the ordered ring, and the proof bytes only; they must not name, dereference or filter on the input note or its
commitment. Otherwise the attacker-visible plausible set is not the ring. This is hard requirement 2.1.1 of
`docs/ANONYMITY-V2.md`.

**Why the class row cannot survive.** The shipped P0-1b rule (`docs/CONSENSUS-SPEC.md` §8.2) puts the declared value
`V` on the wire and derives one class bit per member from `has_note_value(P_j, V)`. The plausible set is then
`n_V = |{j : ledger records a note of V under P_j}|`, at worst 1 for a unique amount (`docs/ANONYMITY-V2.md` §1.2).
A per-member component cannot depend on a hidden value, because the verifier must recompute it from public data. The
row has to be replaced by a statement that is *ledger- and proof-derived only*.

**Why "reference the input commitment" fails.** The natural replacement — spend carries `C_in`, proof shows `C_in`
opens to the declared amount — is reviewed in §2 as the rejected alternative. It is algebraically simple and even
sound; it fails O-C because the named commitment is one of 1,024 public coins and the ledger records which key owns
it. Naming it identifies the member (`docs/CONFIDENTIAL-V2-RISK.md` attack 11). The construction below keeps the
input's coin *inside the statement as per-member data* and adds a fresh, committed one-time pad to it.

---

## 2. The rejected alternative, with its equations

**Alt-B: named-input binding.** The wire carries `C_in = (t_in, u_in)`; the proof uses the member components
`t_{0,j} - t_in` and `u_j - u_in`, and `A_in` is the amount message of the range/balance layer. The algebra works —
`A_in` cancels exactly as in (7)-(8) below — and two independent reasons reject it.

1. **Anonymity is 1.** `C_in` is a public ledger object; its note record names its key (`docs/CONFIDENTIAL-V2-DESIGN.md`
   §2), and the ring is public. The observer intersects: index found, effective set `{iota}`, 0 bits of entropy,
   whatever the ring size. `docs/ANONYMITY-V2.md` §5 lists this as a falsifier of the whole programme.
2. **D14 recurrence.** The statement is built from attacker-supplied data, not derived from the anchor: the prover
   chooses `C_in` and the verifier checks a spend-chosen object rather than deriving the member's coin from the anchor
   (`docs/CONFIDENTIAL-V2-RISK.md` O1, attack 10).

A weaker variant — commit to `C_in` with a fresh hiding commitment and prove equality — fails the same way: the
equality proof ties one hidden commitment to a specific ledger coin, so the verifier must treat one member
differently. The retired `radix_testnet/amounts.py` commitment is rejected independently (risk O3): with uniform,
unbounded `rho` every commitment re-opens to every value.

**The construction below is Alt-B's algebra with the named coin replaced by a fresh committed pad.** That is the
invention: the pad is public, committed, and tied to nothing member-specific, so the statement is symmetric.

---

## 3. The primary construction

### 3.1 Note, keys, ledger

Unchanged from the design: a note is `(P, C, hint)` with `P = A·s` (`A` is 4 x 13 over `R_q`) and
`C = (t_0, u) = (B_c·rho, <b_c, rho> + v·e)` with `B_c` 18 x 21 and `b_c` 1 x 21 (`docs/CONFIDENTIAL-V2-MINT.md` §1.2
derives the coinbase coin the same way). `rho` is a **short** opening, derived deterministically from the recipient's
KDF (or the published coinbase seed), with a declared norm bound; a uniform opening cannot be a spend witness and
would void the binding (risk O3). The ledger stores one note per key; that rule is consensus and is load-bearing here
(§4.4).

### 3.2 The one-time pad: anchor rows

The proof commitment is the usual BDLOP object (`radix_core/candidate_b/lattice/setmembership.py`). We add, for every
coin in the transaction, a group of `kappa_c + 1 = 19` commitment rows: **18 head-anchor rows**, whose row vectors are
the rows of `B_c` and whose **messages are zero**, and **1 amount row**, whose row vector is `b_c` and whose message
is the amount message `A_c = v_c·e`. The opening `r_comm` of the proof commitment is sampled short; reserve, inside
it, one block `rho_tilde_c` of 21 coordinates per coin (four blocks for 2-in/2-out). The public components are then

```
(3)   T_0,c       := B_c · rho_tilde_c                          (18 components, zero messages)
(4)   t_prime_c   := <b_c, rho_tilde_c> + A_c                    (1 component, the amount message)
```

`T_0,c` is a fresh hiding commitment to zero and `t_prime_c` a fresh hiding commitment to the amount; both are public
only as commitment components, and `rho_tilde_c` is never sent.

### 3.3 The proved relation (one input relation)

The witness is `w = (s, rho_w)` with `rho_w := rho_iota - rho_tilde_in` for the input's coin (34 components; for two
inputs, 68). The proved matrix `M` is 24 rows by 34 columns, in four blocks:

```
rows  block     M row entries          member component (public, ledger x proof)
 4    A         [A | 0]                P_j
 1    A'        [A' | 0]               T                     (same for every member)
18    B_c       [0 | B_c]              t_{0,j} - T_0,in      (18 polynomials per member)
 1    b_c       [0 | b_c]              u_j - t_prime_in
```

and the proved statements are

```
(5)   A · s = P_iota                                          ring membership (unchanged)
(6)   A' · s = T                                              linkable tag (unchanged)
(7)   B_c · rho_w = t_{0,iota} - T_0,in                       coin head, 18 rows
(8)   <b_c, rho_w> = u_iota - t_prime_in                        coin message, 1 row
```

Honest prover: `rho_w = rho_iota - rho_tilde_in` makes (7) hold because
`B_c·rho_w = t_{0,iota} - B_c·rho_tilde_in = t_{0,iota} - T_0,in`; (8) holds because
`<b_c,rho_w> = u_iota - v_iota·e - (<b_c,rho_tilde_in>) = u_iota - t_prime_in` once the amount row's message is
`A_in = v_iota·e`. **No relation contains both a c*-scaled witness term and an unscaled public commitment component.**
That homogeneity is the fix for the sketch: its row `<b_c, r_comm> - <b_c, rho> = t'_a - u_j` mixes the commitment
randomness (extracted exactly), the witness (relaxed by `c*`) and a c*-scaled member constant, so it is not even
type-correct under extraction.

### 3.4 The amount layer and the anchor zero-sum relations

The amount messages `A_c` are the messages of the four amount rows, so they are BDLOP messages in the existing sense
and the existing machinery applies unchanged:

```
(9)   e · (A_in,1 + A_in,2 - A_out,1 - A_out,2 - fee) = 0             balance, one LinearRelation
(10)  e · (A_c - sum_i 2^i b_{c,i}) = 0,  b_{c,i}(b_{c,i}-1)=0       range, 30 binary rows per amount
```

The 18 head-anchor messages per coin must be forced to zero, otherwise `T_0,c` is not tied to the commitment opening
and §3.6 fails. One relation per coin group does it, with transcript-drawn weights:

```
(11)  sum_{r=1..18} omega_c^r · m_{c,r} = 0        omega_c drawn after the commitments, before psi
```

If any `m_{c,r}` is non-zero the relation is a non-zero polynomial of degree at most 17 in `omega_c`, so it fails
except with probability bounded by the usual per-slot `q^-4` argument times 17 (an argument to the same depth as
`docs/C-1-VALUE-BINDING.md` §4.4, not audited). The plain alternative — one weight-1 relation per row (72 relations) —
needs no new error term but grows the challenge count. Both are new verifier rules; the challenge-weighted one is an
invention of this layer.

### 3.5 Outputs: the byte rule is the binding

Outputs need no coin rows in the matrix and no witness block. The verifier derives each output coin from the proof
bytes exactly as `docs/CONFIDENTIAL-V2-DESIGN.md` §3.1 proposes: `C_out,c := (T_0,c, t_prime_c)`. The ledger stores
those bytes. The amount row's message `A_out,c` is the amount the range relation (10) and balance (9) consume, and the
commitment equation `t_prime_c = <b_c, rho_tilde_c> + A_out,c` is exactly the extraction relation, so the output
coin's message is the range-proven amount by construction. The recipient's KDF opening `rho_out` (the sender sets its
block `rho_tilde_out` to it, or the output is a burn the recipient cannot spend) satisfies `B_c·rho_out = T_0,out` and
`<b_c,rho_out> + v = u_out`; the scan check is that computation. The verifier MUST NOT accept an output coin from the
wire: deriving it from the proof commitment is what makes the output token a proof object (D14).

### 3.6 Extraction, and why the ledger coin opens

Conditional on A3 (`docs/SOUNDNESS-PROOFS.md` §2) and on the extraction extension A11 in §7, an accepting proof of
relation (5)-(8) yields `w* = (s*, rho_w*)` with

```
(12)  M · w* = c* · E_iota         E_iota = (P_iota, T, t_{0,iota}-T_0,in, u_iota-t_prime_in)
```

and the BDLOP commitment yields, exactly, an opening `r_comm*` and the messages `A*` with `T_0,in = B_c·rho_tilde*`
and `t_prime_in = <b_c, rho_tilde*> + A_in*`. (Exactness of the commitment equation is not relaxed: it is the
commitment, not the matrix relation.) If the verifier's unit checks pass and `c*` is a unit, set
`rho_w_tilde := rho_w*/c*` and `H := rho_w* + c*·rho_tilde*`. Then (7)-(8) divided by `c*` give

```
(13)  B_c · (H/c*) = t_{0,iota},     <b_c, H/c*> = u_iota - A_in*
```

so the ledger coin's head is opened by `rho_coin := H/c*` and its message part is explained by **the same amount
message the balance used**. That is O-B, *given* the extractor's norm bound. If `rho_iota` is the note's true short
opening and `A_in* ≠ v_iota·e`, then

```
(14)  h := rho_w* + c*·(rho_tilde* - rho_iota)   satisfies   B_c·h = 0,   <b_c,h> = c*·(v_iota - A_in*)·e ≠ 0
```

with `h` short given the extraction bounds of §7 item 2, i.e. a short vector in the kernel of the coin key with a
non-zero functional value — the bad event of assumption CB-1 (§7). Conversely, if CB-1 holds, the amount *must* be
the note's committed value.

### 3.7 Sizes and counts (ESTIMATE — formula arithmetic, not measured)

For one relation: matrix 24 rows, witness 34, masking width `W_0 = kappa + lambda + rows + 2m + 1 = 49`. For
2-in/2-out, assuming each relation's masked image is committed separately (A9, not specified here): matrix rows 48,
witness 68, `W_0 = 73`, four pad blocks add 84, so `W' = 157`; commitment components
`10 head + 48 matrix + 5 descent/aux + 4 second-ring descent + 76 anchor + 60 range + 1 psi = 204`
(`208` with the four carry components, review G4); relations
2 range + 1 balance + 4 anchor zero-sum + 2 canonical input (E8/E9; 7 before them) = 9, plus 60 beta
checks. Proof size estimate:
`204·512 + (68+162)·256 + 2·512 + 2·128 = 165,632` bytes (~161.8 KiB) under the adopted C-1 composition
(two descents, `W_0` 78, `z` 162; DECISIONS D18), or 167,680 B / 419,200 B wire with the four carry
components (round-2 review G4/S1; the retired D0 163,328 B figure is not current).
Per-input ring statement data is 12.0 MiB (`1024 · 24 · 512` bytes), so the two-input digest is ~24 MiB and
verification is ~1.0 s at the 19.5 us per set-matrix multiplication and 370 MB/s SHAKE256 quoted by
`docs/CONFIDENTIAL-V2-DESIGN.md` §6 (formula arithmetic; not measured). The design's retired first-pass estimate
(27 rows, `R_in`/`R_out` rows) is **not** reproduced: those rows do not survive §3.3, and its figures are catalogued
in `docs/CONFIDENTIAL-V2-FIGURE-LEDGER.md`.

**Reused unchanged:** the ring/matrix objects `A`, `A'`; SMILE Fig. 7/8/9 prover and verifier; the BDLOP commitment;
the set-matrix recursion and ring digest; the same-witness tag `T = A'·s`; the alpha/beta binary checks; the
`LinearRelation` primitive and its independent-challenge mode; the slot-0 range/balance relations; the transcript and
rejection sampler. **Changed parameters:** `ell` 13 -> 34 (one relation) / 68 (transaction), `W` 31 -> 91
(1-in/1-out, pads included) / 157 (2-in/2-out), new commitment rows; the M-SIS instances `A` and `B0` change and are
not re-priced here. **Invented:** the pad/anchor rows
(3)-(4), the shifted witness block and equations (7)-(8), the zero-sum relation (11), the CB-1 assumption, and the
claim that the pad makes the statement symmetric. **Inherited as assumption:** A9's two-relation composition and A3.
**Dropped:** the design's `R_in`/`R_out` rows and its `r_comm`-in-the-witness layout.

---

## 4. The hard cases

### 4.1 Relaxed extraction and `c*`

(12) is the L1 shape (`docs/SOUNDNESS-PROOFS.md` §3). (13) divides by `c*`; `c*` must be a unit in every slot, or the
implication is slot-wise vacuous. The verifier already requires its own challenges `c`, `c'` to be units
(`setmembership.verify`); `c*` is the first-challenge difference and is not public, so the event is the extractor's,
with the heuristic `32/q^4 ≈ 2^-123` and the paper's knowledge-error floor `≈ 2^-120.6` (`docs/SOUNDNESS-PROOFS.md`
§7). The coin rows add no new challenge; they inherit the same event. Its new use is (14): the target is
`c*·Delta·e`, so a `c*` vanishing in slot 0 would make the target zero and admit an amount difference there — the same
zero-divisor event, now load-bearing for value, not only for tag uniqueness.

### 4.2 CB-1, the load-bearing assumption

**CB-1 (informal).** It is hard, given public `B_c, b_c, c*` and the value range `[0, 2^30)`, to produce short
polynomials `h` with

```
(15)   B_c·h = 0        and        <b_c, h> = c* · Delta · e        for some 0 ≠ Delta,  |Delta| < 2^30.
```

**Restated after the 2026-12-04 review (finding A1).** The decisive instance is the `c*`-free one, and the target
class is broad: a short `h` with `B_c·h = 0` and `(⟨b_c,h⟩)_0 ≠ 0` (the prover path), and a short `h` with
`B_c·h = 0` and `⟨b_c,h⟩ = c*·Δ·e` (the extraction path). This **is** an M-SIS-style short-kernel-target
problem on the 18-row `B_c` — the earlier sentence 'This is not an M-SIS reduction' was wrong, and the
19-row-kernel wording was vacuous (a kernel vector has `⟨b_c,h⟩ = 0` by definition). The kernel of `B_c`
has `21 − 18 = 3` free `R_q` coordinates (dimension 384), not 2/256; the 2/256 figure belongs to the 19-row
map. `Δ` is unrestricted by the statement (`|Δ| < 2^30` is circular against A10), so the canonicalisation
of amounts (PLAN C-25) is a prerequisite for the narrow target. It is the same
load-bearing gap as A8 of `docs/CONFIDENTIAL-V2-DESIGN.md` §5.2, in short-witness form. For the 68-component witness,
`2 beta' = 2·464·68·16 ≈ 2^19.95` (formula arithmetic); the design's heuristic puts `lambda_1(ker B_c) ≈
q^{18/21} ≈ 2^27.4`, a ~7.5-bit arithmetic margin. **That is a parameter-arithmetic check, not a security estimate**;
the margin must be recomputed. This is the single place where the construction could be false.

### 4.3 Commitment binding and the M-SIS instances

The note coin's binding is `[B_c; b_c]` (19 x 21 over `R_q`, i.e. 2432 x 2688 integers), which is **not** an instance
in the estimator; the design's §4 heuristic is the only number that exists. The key matrix `A` is **unchanged**
(4 x 13 over `R_q`, 512 x 1664 integers); the proved relation's key block is `A` followed by zero coin columns
(34 columns per relation, 68 per transaction), which is not a binding instance. `B0` changes with the masking width
(10 x 91 or 10 x 157 ring, i.e. 1280 x 11648 or 1280 x 20096 integers). The current figures are generic-attack
estimates only, in the project's ±15-bit band, not soundness proofs
(`docs/SOUNDNESS-PROOFS.md` §2); the new `B0` and `[B_c; b_c]` are formula arithmetic, not priced, the shipped
`2^158.0` figure applies to `A` only, `2^153.9` may not be quoted for the new `B0`, and C-2 must be re-run (risk A1,
D14 precedent). The opening must stay short: a uniform `r_comm` would make the response bound fail
and M-LWE hiding unavailable (`docs/CONFIDENTIAL-V2-ZK.md` §2.5).

### 4.4 More than one note per key

The member vector carries exactly one coin per member. If a key can hold several notes, the statement is ambiguous:
which `(t_0,u)` is "the" coin, and the tag (per key, unchanged) would spend the key rather than one note, silently
destroying the others (risk attack 7). One-note-per-key is therefore a **consensus requirement of the coin-binding
layer**, not a wallet convention: an output or coinbase paying a key that has **ever** had a note is refused at
apply time — including notes created earlier in the same transaction or block, with the coinbase reward note
written last (`docs/CONFIDENTIAL-V2-MINT.md` MINT-3; round-2 review M1 corrected the earlier "already at the
anchor" wording, which read pre-block). Given it, the tag identifies the key and the key identifies the coin. The
C-8 hints are orthogonal: a hinted note is still one note under one key, and the hint contains no value or coin
opening in clear.

### 4.5 Cross-input mixing and the two relations

The two input relations share `w` and the proof commitment. Each relation's member vector carries only its own ring's
coins, and each relation's `B_c`/`b_c` rows act only on its own `rho_w` block; the shared zero-pad blocks enforce this.
The one-hot index vectors must be **shared across every row block of a relation** — key, tag and coin rows must select
the same index — or a prover could open its own key while claiming another member's coin (theft). That is a
statement-construction rule and a test (§6), not an assumption. The message frame binds anchor, both ring references,
output keys/hints and fee; output coins are derived from the commitment, so the whole transaction tuple is bound. The
composition of two relations sharing a witness is A9 and is not specified here.

### 4.6 No-wrap and MAX_ATOM

The balance equation is a slot-0 congruence; the shape rule `n_in ≤ 3, n_out ≤ 2` and `MAX_ATOM_V2 = 2^30` make it an
integer equality (`docs/CONFIDENTIAL-V2-MINT.md` §4.2; the design's "four amounts at 3·2^30 < q" is not a rule). CB-1
uses the range to bound the target: `Delta = v - A*` with both values in `[0,2^30)`, so `Delta ≠ 0` as an integer
implies `Delta·e ≠ 0` as a ring element, and a unit `c*` keeps the target nonzero. If amounts could be at `q-1` or
sums could wrap, CB-1's target set would include zero and the argument would lose its meaning — range and shape are
part of the coin-binding argument, not a separate layer.

### 4.7 Output consistency, and what the pad does not fix

The byte rule plus the amount-row message makes the ledger output coin's message the range-proven amount. If a sender
sets `rho_tilde_out ≠ rho_out` (the recipient's KDF opening), the recipient's scan fails (burn) or, if
`B_c(rho_tilde_out - rho_out) = 0` with a non-zero functional, the recipient sees a different value than balance used;
the pair of accepted proofs would exhibit the CB-1 vector of (14). This is conditional on the extracted
commitment-opening blocks being short (§7 item 2). A sender can always burn its own value, never *mint*.

---

## 5. Anonymity preservation

**The statement is symmetric.** Every per-member component is ledger data (`P_j`, `t_{0,j}`, `u_j`) shifted by a
public proof value (`-T_0,in`, `-t_prime_in`) that is a fresh hiding commitment, statistically independent of the
member. The verifier's derivation reads the anchor state, the ordered ring and the proof bytes; no input field names
a note, a commitment or a coin, and permuting the ring permutes the member rows and nothing else. The plausible set is
the ring, subject to the pool/eligibility policies of `docs/ANONYMITY-V2.md`; the `n_V` filter is gone because the
amount is a committed message and no per-member component is a function of it.

**What it reveals beyond the existing ring signature.** The new public values are (i) one fresh commitment
`t_prime_in,i` to each input amount, hiding under M-LWE with fresh opening; (ii) the output coins, which are public
ledger data anyway; (iii) a longer ring statement (24 polynomials per member instead of 5 today). The input's ledger
coin was already public; the proof adds no new function of it. Value confidentiality is the note commitment's hiding
plus the ZK of the proof (`docs/CONFIDENTIAL-V2-ZK.md`), which remains unproven; the layer adds witness coordinates
whose distributions a simulator must cover (`rho_w` and the pad blocks).

**What the anonymity analysis must re-measure.** The effective set must be `min(1,024, |E(anchor)|)` with no
value-derived component — not merely no class row. Re-run the synthetic-pool simulation with this statement shape;
demonstrate value-blind selection under the new member vector; test that equal-value notes have different coin
commitments and input-amount anchors; test that permuting the anchor's notes across members leaves the derived
statement and verdict unchanged up to the permutation; and treat the published input-amount commitment as a new hiding
surface (a reused pad would reintroduce the filter from outside the proof system).

---

## 6. What would falsify this construction

1. **A CB-1 counterexample**: a short `h` with `B_c h = 0` and `<b_c,h> = c*·Delta·e`, `Delta ≠ 0`; equivalently an
   accepted spend whose extracted `A*` differs from the opened note's value. This is the decisive one.
2. **An extraction counterexample**: the A11 extension fails (the block witness or the pad blocks do not extract, or
   the relaxation is not a single `c*` across the rows), so (12) is unavailable.
3. **A non-negligible `c*`-non-unit event** in slot 0, or a challenge marginal different from the `32/q^4` heuristic.
4. **A zero-sum-relation break**: a non-zero head-anchor message vector passing (11) with non-negligible probability,
   or a position/label error between the Python and Rust verifiers.
5. **A shared-index break**: any implementation where a relation's key rows and coin rows read different one-hot
   vectors, letting an adversary claim a coin it cannot open (theft).
6. **A member-component leak**: any verifier input, digest or wire field that depends on the input coin's identity
   beyond the ring array (the effective set collapses; test with a permutation and a "named coin" mutation).
7. **Output rebound**: an accepted transaction whose stored output coin is not derived from the proof commitment bytes,
   or whose range-proven amount message is not the coin's message.
8. **A note-per-key violation** (two notes under one key): the statement is ambiguous and one note becomes a silent
   burn.
9. **Parameter failure**: F2 of the design (no pad/witness width meeting both hiding and response margins), or C-2
   re-pricing below target for `A`, `B0`, `[B_c; b_c]`.
10. **An anonymity failure in workstream A's measurement** even though the statement is symmetric (pool, ages,
    adversarial share): soundness does not imply anonymity.
11. **A shape/no-wrap rule absent**, so that `Delta·e` can be zero for a non-zero amount (field wrap, `q-1` output).

---

## 7. What remains unproven

1. **CB-1 (§4.2).** The load-bearing assumption. **An M-SIS-style short-kernel-target problem on the 18-row
   `B_c` (restated after the 2026-12-04 review, finding A1); the earlier 'not an M-SIS reduction' claim was
   wrong and the 19-row-kernel wording was vacuous.** If it fails,
   the construction is dead and no weaker claim about hidden amounts survives.
2. **A11, extraction of the extended statement.** A3 is inherited; the extension to a block-structured witness, the
   anchor rows, the amount rows and the two relations is an argument, not a printed theorem. In particular the
   **norm bound on the extracted commitment-opening blocks** (`rho_tilde*`) is not derived here; the short-`h` step
   (14) needs it, and without it the reduction does not go through. This is the sharpest technical gap.
3. **The `c*`-unit distribution** for the new rows (open item 9 of `docs/SOUNDNESS-PROOFS.md` §8, now used for value).
4. **A6 / alpha-slot accounting** for 60 beta checks (120 under the D18-mandated range-all-four shape) and 9
   relation challenges (7 before E8/E9; the zero-sum relation in particular), and for the extended witness width;
   the U1 draft (`docs/ALPHA-SLOTS-V2-U1.md`) books 147/209 roots and leaves F6 open, so no 2^-120 claim.
5. **Parameters and estimates**: note-coin `(kappa_c, lambda_c)`, pad block widths, witness norm bounds, the `A`/`B0`
   M-SIS re-prices, the hiding instance for the input-amount anchor.
6. **A9, the two-relation composition**, and its interaction with the shared `r_comm` and the pad blocks.
7. **ZK / simulation** of the new coordinates (see `docs/CONFIDENTIAL-V2-ZK.md`); this layer replaces the sketch's
   dereferencing coin rows with committed pads, but a simulator and its leakage argument still do not exist.
8. **Output consistency across the creation/spend proof pair** (§4.7), conditional on item 2.
9. **Consensus plumbing**: output-coin derivation, one-note-per-key, transcript absorption of the anchor rows before
   `c'`, shape/no-wrap rules, and Python/Rust parity for the new absorb points and the zero-sum relation.
10. **Anonymity measurement** of §5, including the new hiding surface.

---

## 8. Reproduction

`experiments/confidential_v2/coin_binding.py` is a standard-library toy model: scalars over a small prime field, an
8-member ring, the equations of §3.3-§3.6 with a simulated relaxed extraction, substituted-member/substituted-value
negatives, a zero-divisor demonstration, a named-coin anonymity-leak detector, and the counts of §3.7. It is **not** a
proof, a lattice computation, a parameter estimate or a security test; it shows only that the algebra and the counting
are self-consistent and that the alternative names a member. Run `python experiments/confidential_v2/coin_binding.py`.
