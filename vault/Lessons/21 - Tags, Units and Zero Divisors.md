---
title: Tags, Units and Zero Divisors
tags: [lesson, module-3]
---

# 21 - Tags, Units and Zero Divisors

## What you will be able to do

- Derive $T = A' \cdot s$ and explain why the same secret produces the same tag.
- State the tag-uniqueness claim (S2: one spend per key) precisely, and explain why "same tag on a second
  spend" is what the ledger can detect.
- Follow the **corrected** tag reduction: the honest-tag case gives $y = s^* - c^* s \in \ker A$ with norm
  $\approx 2^{17.72}$; the both-forged case gives $x = c_2 s_1 - c_1 s_2 \in \ker A$ with worst-case norm
  $\approx 2^{24.56}$.
- Say why the shipped argument's "M-SIS on the tag rows" was the wrong matrix, and why the corrected argument
  still clears the 128-bit target.
- Explain units and zero divisors in $R_q$, and why a zero-divisor $c^*$ conditions the tag argument (S2) but
  does **not** harm the class-row argument (S1).
- State the distinct-tag rule and why it is load-bearing rather than tidy.

## Before you start

- [[20 - The Extraction Theorem]] — the relaxed relation $A' \cdot s^* = c^* \cdot T$ is the starting point of
  everything here. Do not skip it.
- [[17 - The Statement, the Tag and the Class Row]] — the six-row matrix $M = [A; A'; 0]$ and the class row.
- [[14 - Challenge Spaces]] — ternary challenges and the unit/zero-divisor distinction.
- [[06 - Finite Fields and Units]] and [[08 - Splitting the Ring into 32 Slots]] — $R_q \cong \prod_{i=1}^{32}
  F_{q^4}$, units and zero divisors slot by slot.
- Reference notes: [[Linkable Tags]], [[Challenge Spaces and Ternary Secrets]],
  [[The NTT and the Quartic Decomposition]], [[What Reviewers Found]].
- The corrected argument in this lesson comes from the 2026-12-04 review, finding F2:
  `docs/AUDITS/2026-12-04-independent-cryptographer.md`; readable summary
  [[26 - The Fourth Review|the fourth review]].

## Why this matters

The tag is what makes a ring signature usable as money. Without it, a second spend of the same note is
invisible; with it, the chain refuses the repeat. But "the tag is deterministic" is a design intention, not a
security argument. The argument has to show that an attacker who can produce *two accepted spends of the same
key* with different tags must have solved a hard lattice problem. This lesson is that argument, in the version
the audit corrected. It also contains the module's one genuinely subtle event — a challenge difference that is
nonzero but not invertible — and separates cleanly what it breaks (tag uniqueness) from what it does not break
(value binding). If you only remember one sentence, make it this: **S1 does not need $c^*$ invertible; S2
does.**

## The idea in one paragraph

The tag is a second, shorter "key-like" value computed from the same secret: one polynomial, $T = A' \cdot s$.
The proof for a tagged spend runs over the stacked matrix $[A; A'; 0]$, so the one secret that opens the
public key also determines the tag. A double spend means opening the same key twice and publishing a different
tag; subtracting the two extracted relations gives a short vector in the kernel of the key matrix $A$, which is
a hard lattice problem. The only way around that is a challenge difference that vanishes in some slots — a zero
divisor — and that event is small (roughly $2^{-123}$ under the project's heuristic, with a higher floor around
$2^{-120.6}$ from the paper's own analysis). A zero divisor does not affect the value-class filter at all,
because that argument only needs the challenge difference to be nonzero and the class component to be a unit
$1$.

## The tag and the same-witness extension

### One polynomial, one secret

The tag row $A'$ is a public $1 \times 13$ matrix over $R_q$. For the secret $s \in R_q^{13}$ used to open a
public key, the tag is

$$
T = A' \cdot s \in R_q .
$$

At the shipped $k' = 1$ this is one ring element: 128 coefficients, 512 bytes on the wire. The tag is sent
beside the proof in the transaction; it is not hidden. Its job is to be *comparable*: the ledger stores tag
bytes and compares them exactly.

### Why the same secret gives the same tag

$A'$ is public and fixed, and multiplication is deterministic, so the same $s$ always gives the same $T$. There
is no randomness in the tag computation. Two spends of the same note therefore publish identical 512-byte tags
no matter which ring, which message, or which transaction they are in; the spent-tag registry
(`Chain.spent_tags`) sees the second one and refuses it. The check is exact set membership on bytes, and nothing
about the proof has to be re-verified to catch the repeat.

The other half of "the same note" is that two spends of the same note open the same key. The tag alone would be
worthless if an attacker could pair an honest key-opening with a freshly chosen tag, or a real tag with a
different key. That is why the tag is proved with the **same witness**: the statement is over
$M = [A; A'; 0]$, and the extractor yields one $s^*$ and one $c^*$ satisfying both blocks simultaneously,

$$
A \cdot s^* = c^* \cdot pk_\iota, \qquad A' \cdot s^* = c^* \cdot T_\iota .
$$

A separate tag proof would give two witnesses and two challenge differences, and there would be no algebraic
link between them — which is exactly the shape of the first, withdrawn construction and its forgery
(`archive/tag-withdrawn/`, `experiments/tag_forgery_repro.py`; [[Linkable Tags]] records the story).

### The tag is not an identity

The tag is a lattice point, not a name. It does not reveal the secret or the public key by inspection, and the
proof around it is designed to hide which member was opened (the zero-knowledge claim, A2 — believed and
unproven here; `docs/SOUNDNESS-PROOFS.md` §8 item 7). What the tag *does* is link two spends of the same note to
each other. That is the intended and honest meaning of "linkable": the chain learns "these two spends are the
same coin" and nothing about who owns it. The effective anonymity set is still $n_V$ (lesson 16), and a
linkable tag narrows nothing further for a first spend.

## The tag argument, corrected

### What has to be proved

**S2 (one spend per key).** For an accepted tagged spend, the tag is determined by the opened key: if the same
key is opened twice, the two tags are equal (except with the small zero-divisor probability below), so the
ledger's registry refuses the second spend.

The proof works by contradiction. Suppose two accepted spends both open $\iota$ with different tags. Each
accepted spend has an extracted witness $s^*$ and challenge difference $c^*$ satisfying the relaxed relation.
Two cases: one spend uses the honest secret's tag, or neither does. The audit's corrected reduction handles
each with a vector in the kernel of $A$.

### Case 1: against an honest tag

Let the honest owner's secret be $s$, with $pk_\iota = A \cdot s$ and honest tag $T = A' \cdot s$. Suppose a
second accepted spend opens the same key with a different tag $T' \neq T$. Write its extracted relation as
$A \cdot s^* = c^* \cdot pk_\iota$ and $A' \cdot s^* = c^* \cdot T'$.

Define

$$
y = s^* - c^* \, s .
$$

Then

$$
A \cdot y = A \cdot s^* - c^* \, A \cdot s = c^* \, pk_\iota - c^* \, pk_\iota = 0,
$$

so $y$ lies in the kernel of $A$. Its norm is bounded by the extractor's bound on $s^*$ plus the size of
$c^* s$:

$$
\lVert y \rVert \le \lVert s^* \rVert + \lVert c^* s \rVert \le 2\beta' + 128\,\mu\sqrt{\ell d}
\approx 193{,}024 + 26{,}107 \approx 219{,}131 \approx 2^{17.72}.
$$

The second term is where the ring multiplication enters: $c^*$ has coefficients at most $2$, $s$ has
coefficients at most $\mu = 5$, and a product in $R_q$ sums $d = 128$ coefficients, over $\ell = 13$
components.

If $y \neq 0$, then $y$ is a short nonzero vector in $\ker A$ — an M-SIS solution for the key matrix $A$, at the
priced target $2\beta' = 2^{17.56}$, and $2^{17.72}$ is within about $0.16$ bits of it. The committed $A$
instance was priced at $\approx 2^{158.0}$ classical, so it covers this essentially. If $y = 0$, then
$s^* = c^* s$ and the tag row gives

$$
c^* \, T' = A' \cdot s^* = c^* \cdot A' \cdot s = c^* \, T ,
$$

so $c^* (T' - T) = 0$. If $c^*$ is a unit, $T' = T$: the tags are equal. If $c^*$ is a zero divisor, the
equality can fail in the slots where $c^*$ vanishes — the event discussed below.

Note what the wrong matrix would have done: the equation $A' \cdot (s^* - c^* s) = c^* (T' - T)$ is
**inhomogeneous**, not an M-SIS instance in that form, and $A'$ is only $1 \times 13$. The security comes from
$\ker A$, the key rows, not from SIS on the tag row.

### Case 2: both spends forged

Now suppose neither spend uses the honest tag. Take the two extracted relations for the same key $\iota$:

$$
A \cdot s_1 = c_1 \cdot pk_\iota, \qquad A \cdot s_2 = c_2 \cdot pk_\iota .
$$

Multiply the first by $c_2$, the second by $c_1$, and subtract:

$$
A \cdot (c_2 s_1 - c_1 s_2) = c_2 c_1 pk_\iota - c_1 c_2 pk_\iota = 0 .
$$

So

$$
x = c_2 s_1 - c_1 s_2 \in \ker A .
$$

The norm: each $c_i$ is a ternary-difference polynomial with coefficients at most $2$; each $s_i$ is bounded by
$2\beta'$; the worst case — bounding the two witnesses by the theorem's $2\beta'$ and accounting for the
128-term sums of a ring product — is

$$
\lVert x \rVert \le 128 \left( \lVert s_1 \rVert + \lVert s_2 \rVert \right) \approx 2^{24.56},
$$

with typical values around $2^{22}$–$2^{23}$. That is a *larger* target than the one the $A$ instance was priced
at, so the cost is lower: extrapolating the estimator's own sensitivity (about $0.3$ bits of cost per bit of
target), the up-to-about-$2.4$-bit weaker target corresponds to roughly $2^{155.6}$ instead of $2^{158.0}$.
Still far above $128$ bits — but the claim "A1 rules it out" was **not correct as written**, because the priced
instance was not the one this attack lands on. That is the whole content of finding F2: the conclusion survives,
the accounting had to be redone.

If $x = 0$, then $c_2 s_1 = c_1 s_2$, and multiplying the tag relations by the other challenge gives
$c_1 c_2 T_1 = c_1 c_2 T_2$; if $c_1$ and $c_2$ are units, $T_1 = T_2$. So again a different tag forces either
$x \neq 0$ (M-SIS) or a non-unit challenge difference.

### Why the shipped wording was wrong

`docs/SOUNDNESS-PROOFS.md` §5 as the audit found it said the second spend implies "a solution to M-SIS on the
tag rows". The corrected version above is different in three ways:

1. the reduction is against $\ker A$ (the key rows), not the tag row;
2. the honest-tag case is not an M-SIS instance in the form written — it becomes one only after the $y \in \ker
   A$ step;
3. the both-forged case was not priced against the right instance; it is up to about $2.4$ bits cheaper than the
   quoted $A$ price.

The audit's F2 records this as a documentation-and-accounting correction, not an implementation bug: it says the
reduction still clears 128 bits. **The reference document was corrected in the 2026-12-04 follow-up**; this lesson teaches the corrected version,
so if you read the shipped §5 today, read it against this section.

## The zero-divisor event

The corrected argument leaves exactly one hole: $c^*$ a **zero divisor** — nonzero as a polynomial, but zero in
at least one of the 32 slots. Then a tag difference can survive in the vanishing slots, and the conclusion "the
tag is determined by the key" holds only slot by slot where $c^*$ is invertible.

### Units and zero divisors in $R_q$

Because $X^{128}+1$ factors into 32 irreducible quartics over $F_q$,

$$
R_q \;\cong\; \prod_{i=1}^{32} F_{q^4} .
$$

An element is a **unit** iff all 32 slot residues are nonzero. A **zero divisor** is an element that is nonzero
but has at least one zero slot. In the field regime, a nonzero residue is automatically invertible *within its
slot*; the only way to fail is the residue being exactly zero. (This is why the modulus decision matters: at the
old split modulus, $R_q \cong \mathbb{Z}_q^{128}$ and a unit needed all 128 scalar coordinates nonzero, giving a
$\approx 2^{-24.4}$ failure probability. At the shipped modulus it is 32 slots of $q^4$ elements; see
[[The NTT and the Quartic Decomposition]] and [[Challenge Spaces and Ternary Secrets]].)

### The toy that shows the difference

In $R_5 = \mathbb{F}_5[X]/(X^2+1)$, take $c^* = X - 2$ and $b = X + 2$:

$$
(X-2)(X+2) = X^2 - 4 \equiv X^2 + 1 = 0 .
$$

Both factors are nonzero; the product is zero. Evaluated at the two slots, $X = 2$ and $X = -2 \equiv 3$,
$c^*$ is $(0,1)$ and $b$ is $(4,0)$ — each supplies the zero the other lacks. With the constant $b = 1$, the
same $c^*$ gives $c^* \cdot 1 = c^* \ne 0$: a unit cannot be killed by a zero divisor.

### How large is the event?

$c^* = c' - \tilde c'$ is a difference of two ternary challenge polynomials, so its coefficients lie in
$\{-2, -1, 0, 1, 2\}$ and $\lVert c^* \rVert_\infty \le 2$. Under the project's uniform-slot heuristic, the
probability that some slot residue is zero is at most

$$
32 \cdot q^{-4} \approx 2^{-123},
$$

the same band the project already uses for unit checks. That is an estimate, not a theorem: the exact marginal
of the paper's challenge distribution has not been derived (`docs/SOUNDNESS-PROOFS.md` §8, open item 9), and the
2026-12-04 review added that the paper's own $p \approx 2^{-31.4}$ gives a knowledge-error floor
$32p^{4} \approx 2^{-120.6}$ — the proof system's honest floor is roughly 121–124 bits, not 128 (finding F1).
The event is negligible for any practical purpose; it is stated rather than waved away.

## What a zero-divisor $c^*$ does and does not break

This is the cleanest way to remember the difference between the two claims.

**S1 — spend authority — does not care.** The class-row argument is $0 = c^* \cdot b_\iota$ with $b_\iota$ the
constant $0$ or $1$. If $b_\iota = 1$, then $c^* \cdot 1 = c^* = 0$, contradicting $c^* \ne 0$ — and a zero
divisor is still $\ne 0$. A constant is either zero in every slot or nonzero in every slot, so there is no slot
in which a zero divisor can hide: the equation forces $b_\iota = 0$ for every nonzero $c^*$, unit or not.
That is why the audit's answer to "is the class filter exact for every reachable $c^*$?" was a flat yes
(question 2 of the audit's answers).

**S2 — tag uniqueness — does care.** The tag conclusion needs $c^*$ invertible in every slot. Where $c^*$ is
zero, $c^* (T' - T) = 0$ imposes nothing on $T' - T$. So the honest statement is: the tag is key-determined
*conditioned on $c^*$ being a unit*, and the complement has probability roughly $2^{-123}$ under the
heuristic (with the $2^{-120.6}$ floor above). This conditionality is not a crack in the design; it is the reason
the project says "S1 does not need $c^*$ invertible; S2 does" and prices the non-unit event separately in its
theorem (`docs/SOUNDNESS-PROOFS.md` §7).

**The registry is the other half.** Even with a perfect tag proof, the chain must remember tags and refuse
repeats: that is `Chain.spent_tags`, consensus state, checked forever. The proof gives "same key $\Rightarrow$
same tag"; the ledger gives "one tag, one spend". Neither half alone is one-spend-per-key.

## The distinct-tag rule

The tag argument is about one key across *two spends*. A transaction can carry several inputs, and there is a
second, local version of the same problem: two inputs in **one** transaction could try to spend the same key
twice. Both inputs would publish the same tag. The spent-tag set is a set, so applying the transaction would
record the tag once and the key's value would be claimed twice — and the balance identity would still hold,
because the same lie moves both sides of the equation.

Consensus therefore refuses it explicitly. The rule in `docs/CONSENSUS-SPEC.md` §8.2 is: **tags within one
transaction must be distinct**, and `Chain._check_spend` enforces it:

```
if len(set(tags)) != len(tags):
    raise ChainError("the spend uses the same tag twice, spending one key twice")
```

This is why the tag being per-key is not merely a privacy convenience: distinct tags in one transaction mean
distinct keys, hence distinct notes, so the sum of declared input values is backed by distinct unspent notes
rather than by arithmetic over numbers the spender chose. The consensus spec calls this rule load-bearing, and
it is right.

## Worked example

**Step 1 — the tag is a function of the secret.** Work modulo 17 with the toy tag row $A' = (2,3)$ and secret
$s = (4,5)$ (a two-column toy; the real $A'$ has 13 columns of polynomials). Then

$$
T = 2 \cdot 4 + 3 \cdot 5 = 8 + 15 = 23 \equiv 6 \pmod{17}.
$$

Signing again with the same $s$ gives 6 again. A different secret $s' = (4,6)$ gives
$T' = 8 + 18 = 26 \equiv 9$: a different tag. This is the linkability property in its smallest form.

**Step 2 — a second tag needs a kernel vector.** Keep $A' = (2,3)$ and let the key matrix be the toy
$A = (1,1)$, with honest $s = (1,2)$: then $pk = 1 + 2 = 3$ and $T = 2 + 6 = 8$. Let the extracted witness for
a second spend be $s^* = c^* s + y$ with $c^* = 2$ and $y = (1,-1)$. Then

$$
A \cdot s^* = 1 \cdot 3 + 1 \cdot 3 = 6 = 2 \cdot 3 = c^* pk,
$$

and $y = (1,-1)$ is indeed in $\ker A$, since $1 - 1 = 0$. The tag row gives

$$
A' \cdot s^* = 2 \cdot 3 + 3 \cdot 3 = 15,
$$

so the second spend would need $c^* T' = 15$, i.e. $2 T' \equiv 15 \pmod{17}$, or
$T' \equiv 15 \cdot 9 = 135 \equiv 16$. Since $16 \neq 8$, the two spends publish different tags for the same
key — a double spend with distinct tags. In this toy it is trivial to find the kernel vector because
$A = (1,1)$ over $F_{17}$ has a huge, easily searched kernel. At the real parameters the same step requires a
short vector in the kernel of the $4 \times 13$ polynomial matrix $A$ at target $\approx 2^{17.72}$, which is
the M-SIS instance priced at $\approx 2^{158.0}$.

**Step 3 — the real bounds.** With $\beta' = 96{,}512$:

$$
2\beta' = 193{,}024 \approx 2^{17.56}, \qquad
128 \cdot 5 \cdot \sqrt{13 \cdot 128} = 640\sqrt{1{,}664} \approx 26{,}107 \approx 2^{14.67},
$$

so the honest-tag kernel vector is at most $\approx 219{,}131 \approx 2^{17.72}$ — within about $0.16$ bits of
the priced target, covered by the $A$ instance essentially. The both-forged vector is at most
$\approx 2^{24.56}$ (typical $2^{22}$–$2^{23}$), which is up to about $2.4$ bits cheaper than the priced
instance: $\approx 2^{155.6}$, still far above 128.

**Step 4 — the zero-divisor size.** $32 \cdot q^{-4}$ with $q = 4{,}294{,}966{,}337$:

$$
32 \cdot q^{-4} \approx 2^{-123},
$$

and the paper's floor is $32 p^{4} \approx 2^{-120.6}$ with $p \approx 2^{-31.4}$. The excluded $c^* = 0$ event
is $\left(\tfrac{3}{8}\right)^{128} \approx 2^{-181}$.

## Exercises

1. With $A' = (2,3)$ over $\mathbb{Z}_{17}$, compute the tag for $s = (1,4)$ and for $s = (2,4)$. Are they
   different?
2. Explain in one paragraph why the tag must be proved with the same witness as the key. What goes wrong with a
   separate proof?
3. In the toy of Step 2, find a different $y \in \ker A$ (any nonzero pair $(a,-a)$) and compute the tag $T'$
   the second spend would need. Confirm that it differs from the honest tag.
4. Show that $X - 2$ is a zero divisor in $R_5 = \mathbb{F}_5[X]/(X^2+1)$ by finding a nonzero partner.
5. Compute the honest-tag norm bound's two pieces: $2\beta'$ and $128 \cdot 5 \cdot \sqrt{13 \cdot 128}$.
   Which dominates, and by how many bits is the total above the priced $2^{17.56}$?
6. Run from the repository root:
   `python -c "from radix_testnet import params as P; from radix_core.candidate_b.lattice.params import SMILE; print(P.TAG_ROWS, P.CLASS_ROWS, SMILE.ring_degree * 4)"`
   What are the three numbers, and which one is the tag's size in bytes?
7. Why does a zero-divisor $c^*$ not break the class-row (S1) argument? Answer with the equation
   $0 = c^* b_\iota$, not with "the probability is small".
8. The distinct-tag rule refuses two equal tags inside one transaction. Describe the attack it prevents, and say
   why the balance equation would *not* catch that attack.

## Answers

1. $s = (1,4)$: $T = 2 + 12 = 14$. $s = (2,4)$: $T = 4 + 12 = 16$. They are different — different secrets
   generally give different tags. (The *same* secret always gives the same tag.)
2. A separate proof gives a second witness and a second challenge difference with no algebraic link to the key
   proof, so a forger can pair an honest key opening with a tag from an unrelated witness. The same-witness
   extension puts both statements in one matrix and one relation, so one $s^*$ and one $c^*$ satisfy both; there
   is no free response to forge. This is exactly the defect of the withdrawn construction.
3. Take $y = (2,-2)$; then $s^* = (2,4) + (2,-2) = (4,2)$, and $A' s^* = 2 \cdot 4 + 3 \cdot 2 = 14$, so
   $T' \equiv 14 \cdot 9 = 126 \equiv 7 \pmod{17}$, while the honest $T = 8$. Any nonzero $(a,-a)$ gives a
   different $s^*$ and hence some other $T'$; the point is that $T' \ne T$ requires $y \ne 0$, which is the hard
   case at the real parameters.
4. $(X-2)(X+2) = X^2 - 4 \equiv X^2 + 1 = 0$ in $R_5$, with both factors nonzero.
5. $2\beta' = 193{,}024 \approx 2^{17.56}$; $128 \cdot 5 \cdot \sqrt{1{,}664} \approx 26{,}107 \approx
   2^{14.67}$. The first piece dominates; the total $\approx 219{,}131 \approx 2^{17.72}$ is about $0.16$ bits
   above the priced target.
6. `1 1 512`: one tag row, one class row, and 512 bytes per ring element — the tag is one ring element at the
   shipped $k' = 1$.
7. If $b_\iota = 1$, the zero row gives $0 = c^* \cdot 1 = c^*$, contradicting $c^* \ne 0$. A zero divisor is
   still nonzero, so it cannot satisfy $c^* \cdot 1 = 0$. The conclusion $b_\iota = 0$ therefore holds for
   every nonzero $c^*$; only a *constant* $1$ being a unit matters. Tag uniqueness is different: there the
   conclusion is $c^*(T'-T) = 0$, and a zero divisor can make that true with $T' \ne T$.
8. Two inputs with the same key publish the same tag; the spent-tag set records it once, while both inputs
   contribute their declared value to the sum. The balance equation
   $\sum \text{inputs} = \sum \text{outputs} + \text{fee}$ is satisfied by construction because the same
   declared value appears on the input side twice and the outputs were chosen to match — nothing in the
   arithmetic knows the two inputs are one note. Only the tag check ties inputs to distinct keys, so it is the
   rule that makes the sum meaningful.

## Where this lives in the code

- `radix_core/candidate_b/lattice/ring_signature.py` — `tag_of` ($T = A' s$); `_members` (every member carries
  the same tag plus its class component); `sign_tagged`, `verify_tagged`; `Parameters.extended` ($M = [A; A';
  0]$).
- `radix_core/candidate_b/lattice/setmembership.py` — the challenge order that the forking argument depends on
  ($c'$ first, $c$ last) and `_is_unit`, whose field-regime rule is "all 32 slot residues nonzero".
- `radix_testnet/params.py` — `TAG_ROWS = 1`, `CLASS_ROWS = 1`; the comment explains why the shipped tag width
  is one row rather than four.
- `radix_testnet/tagged.py` — `TaggedSpend.tag_bytes`, `build_tagged_spend`, `verify_tagged_spend`.
- `radix_testnet/chain.py` — `spent_tags` and the duplicate-tag check in `_check_spend`; `payload_tags`.
- `docs/SOUNDNESS-PROOFS.md` §5 — lemma L3 (corrected 2026-12-04 per the audit); §2 A1/A3; §7 the theorem's error
  terms; §8 item 9 (the $c^*$-unit distribution is an open audit item).
- `docs/CONSENSUS-SPEC.md` §8.2 — the distinct-tag rule and the value-class statement.
- `docs/AUDITS/2026-12-04-independent-cryptographer.md` — finding F2 (the corrected tag reduction) and F1 (the
  knowledge-error floor).
- `experiments/tag_forgery_repro.py`, `archive/tag-withdrawn/`, `tests/test_tag_is_withdrawn.py` — the withdrawn
  separate tag proof and the evidence that it was forgeable.
- `tests/test_candidate_b_tagged_ring.py`, `tests/test_candidate_b_tagged_spend.py` — tag behaviour, same-tag
  detection, tampered tag rejection.

## Checkpoint

1. Write the tag formula, say why it is deterministic, and say why it must share a witness with the key. What
   did the withdrawn construction get wrong?
2. State the corrected tag reduction in two cases, with the matrices involved.
3. Why was "M-SIS on the tag rows" the wrong statement, and what is the right one?
4. What is a zero divisor in $R_q$, what event makes $c^*$ one, and why does it leave S1 intact but condition
   S2?
5. What is the distinct-tag rule, and why would the balance equation alone not catch its attack?
