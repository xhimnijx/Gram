---
title: Prover and Verifier, Step by Step
tags: [lesson, module-3]
---

# 18 - Prover and Verifier, Step by Step

## What you will be able to do

- Walk through the SMILE protocol as printed in Figures 7, 8 and 9 of ePrint 2021/564, round by round.
- Say what is committed, what is masked, and why $z'$ and $z$ are the only vectors of polynomials sent (the
  other transmitted polynomials, $h$ and $\omega$, are single ring elements).
- Explain the polynomial-in-$c$ view: the constant, linear and quadratic coefficients of the verification
  equation, and extract the quadratic coefficient with $F(0)$, $F(1)$ and the second divided difference.
- List every check the verifier performs — shapes, $\ell_2$ bounds, $\ell_\infty$ bounds, unit checks, the
  challenge derivation, the $\omega$ equation and the $h$-prefix check — and say what each one buys.
- Explain the paper's $e_1$-order anomaly in Figure 9 line 12, why the honest prover forces the $e_1$ term to
  order $c^2$, and why the code and the Rust port use $c^2$.
- Recognise the sizes and bounds at the shipped parameters: $12\sigma = 31{,}001$ and $20{,}075$, $\beta =
  230{,}144$, $\beta' = 96{,}512$, a proof of $23{,}296$ bytes.

## Before you start

- [[12 - Commitments]] — the BDLOP commitment and the masked opening identity; this lesson uses it constantly.
- [[13 - Zero-Knowledge and Rejection Sampling]] — why the prover sometimes aborts and starts again.
- [[14 - Challenge Spaces]] — ternary challenges, units, and why $P(0) = 1/2$.
- [[17 - The Statement, the Tag and the Class Row]] — the six-row matrix $M = [A; A'; 0]$ and the ring members.
- [[11 - Hashing and Transcripts]] — the challenges are hashes of a transcript, not messages from a verifier.
- Reference notes: [[The Set Membership Proof]], [[Commitments and Zero Knowledge]],
  [[Fiat-Shamir and the Transcript]], [[What Reviewers Found]] (item Q2 is the $e_1$ erratum).

## Why this matters

This is the heart of the module: the actual protocol. Everything before it set up the problem and the
statement; everything after it explains why the protocol is sound ([[20 - The Extraction Theorem]]), how the
tag is argued ([[21 - Tags, Units and Zero Divisors]]) and how the same proof handles 1,024 keys
([[19 - The Recursion]]). If you can follow the verifier's checks in order and say what each one rules out, you
can read the Python and Rust implementations side by side, and you can see why the two implementations agreeing
on actual proofs is such strong evidence that the transcription is right.

## The idea in one paragraph

The prover commits to the bits of the index — not as one 1,024-entry vector, but as two one-hot vectors of
length 32 — and to a masked version of the key relation. The verifier sends a small ternary challenge $c'$; the
prover masks its secret with a wide Gaussian and sends $z' = y' + c' \, s$, which hides $s$ statistically. Both
sides then run a two-level folding of the key relation down to a single committed value, and the prover sends
the polynomial $h$ that hides the whole path. The verifier sends a second challenge $c$; the prover masks the
commitment randomness and sends $z = y + c \, r$. Now every committed value can be replaced by its masked
version, and the verifier is able to compute a single polynomial expression in $c$ that must be zero. Hidden
inside that expression, at the coefficient of $c^2$, is the actual statement: the index vector is binary, the
keys fold correctly, and the tag and class rows are satisfied. The prover never reveals which key or which
secret.

## The cast

The protocol uses one commitment scheme for everything. Let $d = 128$, $\ell = 13$, $\kappa = 10$,
$\lambda = 10$, $m = 2$ and let the proved matrix have $6$ rows in the shipped configuration. Then

$$
W = \kappa + \lambda + \text{rows} + 2m + 1 = 10 + 10 + 6 + 4 + 1 = 31
$$

is the width of the randomness vector $r$, the mask $y$, the response $z$, and each of the commitment's public
rows. The prover samples

- $r \leftarrow \chi^{31}$: the short commitment randomness;
- $y \leftarrow D_\sigma^{31}$: a discrete Gaussian mask for the commitment randomness;
- $y' \leftarrow D_{\sigma'}^{13}$: a discrete Gaussian mask for the secret.

Here the Gaussian width for $z$ is $\sigma = 464\sqrt{W} \approx 2{,}583.44$ and the width for $z'$ is
$\sigma' = 464\sqrt{13} \approx 1{,}672.98$ (the code's `mask_std`). The SMILE paper writes $s$ and $s'$ for
these widths — the same letter as the secret vector — so this course writes $\sigma$ for a width and keeps $s$
for the secret.

The commitment schedule, in the paper's numbering, is

$$
\begin{aligned}
t_0 &= B_0 \cdot r, \\
t_i &= \langle b_i, r \rangle + v_i && (i = 1, \dots, m), \\
t_{m+i} &= \langle b_{m+i}, r \rangle + w'_i && (i = 1, \dots, \text{rows}), \\
t_{\text{rows}+2m} &= \langle b_{\text{rows}+2m}, r \rangle + g, \\
t_{\text{rows}+2m+1} &= \langle b_{\text{rows}+2m+1}, r \rangle + \psi .
\end{aligned}
$$

Here $B_0$ is a $\kappa \times W$ matrix and each $b_j$ is a public row of width $W$. The committed messages
are:

- $v_1, v_2$: the two one-hot factors of the index (each 32 entries of $0/1$, so each is a ring element whose
  slots are binary — lesson 19 explains the tensor structure);
- $w' = M \cdot y'$: the masked key relation, one component per proved row (six in the shipped statement);
- $g$: a random polynomial whose **first $d/\ell = 4$ coefficients are zero**;
- $\psi$: the "garbage" polynomial that soaks up the parts of the verification equation the prover must choose
  in advance.

The prover also sends $\vec w = B_0 \cdot y$, which is a commitment to the *mask*, not to a message. The
verifier will recompute it later from $z$ and $t_0$; sending it first is what makes the transcript bind the
mask before the challenge exists.

## Round 1: commitments and the first challenge $c'$

The prover sends
$\vec t = (t_0, t_1, \dots, t_{\text{rows}+2m})$ and $\vec w$. The verifier answers with a ternary challenge
$c' \in \mathcal{C} = \{-1,0,1\}^{128}$ (drawn from the transcript in the non-interactive scheme; see
[[Fiat-Shamir and the Transcript]]).

The prover computes

$$
z' = y' + c' \, s \in R_q^{13},
$$

applies rejection sampling, and sends $z'$ if accepted. This is the masked opening of the secret: the mask $y'$
is wide enough that the distribution of $z'$ does not depend on $s$, so the verifier learns nothing about the
secret from $z'$ itself. The committed value $w'$ becomes checkable as

$$
M \cdot z' = M \cdot y' + c' \, M \cdot s = w' + c' \, pk_\iota ,
$$

or $w' = M \cdot z' - c' \, pk_\iota$: the verifier can compute the masked key relation from public data once
it knows which member is the real one. It does not know that, so the folding below carries the ambiguous
version.

## The middle: folding the ring relation

The prover computes

$$
x_1 = \vec w - M \cdot z' \in R_q^{6},
$$

a masked version of $-c' \, pk_\iota$ whose index is still hidden. From $c'$ and the public keys it builds the
**set matrix** $P$ whose $j$-th column is $\mathrm{NTT}(-c' \cdot pk_j)$ (equation (31) of the paper), so that
the statement "the key I opened is one of the ring" becomes the tensor relation

$$
P \cdot (v_1 \otimes v_2) = x_1 .
$$

The prover cannot send $v_1 \otimes v_2$ — that would reveal the index. Instead, lessons 19 and the recursion
of Figure 8 fold this 1,024-column relation down one tensor factor at a time, using challenges
$\gamma_1, \dots, \gamma_m$; at each level the prover commits to the intermediate value $x_{j+1}$ exactly like
the other messages. At the end it forms the polynomials $y_1, \dots, y_m$ and sends

$$
h = g + y_1 + \dots + y_m .
$$

The point of $h$ is that its first $d/\ell = 4$ coefficients are zero **if and only if** the folding is
consistent, and that the verifier can check those coefficients without seeing $y_1, \dots, y_m$. The check is
the $h$-prefix check, and it is the one that caught the Rust port's $g$-prefix bug
([[How the Port Was Verified]]).

## Round 2: the $\alpha$ challenges and the final challenge $c$

The verifier now draws $\alpha_0, \dots, \alpha_m \in R_q$ (uniform polynomials). These are used to combine
the binaryness constraints and the folding constraints into one equation. The prover computes two polynomials,
$\psi$ and $\omega$ — defined in equations (28) and (29) of the paper — commits to
$t_{\text{rows}+2m+1} = \langle b, r \rangle + \psi$, and sends $t_{\text{rows}+2m+1}$ and $\omega$.

Then the verifier draws the final challenge $c \in \mathcal{C}$, and the prover sends

$$
z = y + c \, r \in R_q^{31},
$$

again after rejection sampling. This is the masked opening of the commitment randomness: $r$ itself is never
revealed, but every row of the commitment can now be checked against its message through $z$.

## The verifier's equation, and the polynomial in $c$

The verifier never sees $y$, $r$, $v_i$ or $g$. It sees commitments, $h$, $\omega$, $z$, $z'$ and the two
challenges, and it computes the quantities $f_j$ from public data:

$$
f_j = \langle b_j, z \rangle - c \, t_j .
$$

Because $z = y + c r$ and $t_j = \langle b_j, r \rangle + m_j$ for the committed message $m_j$,

$$
f_j = \langle b_j, y \rangle - c \, m_j ,
$$

so $f_j$ is a masked version of the committed message: the randomness $r$ has cancelled out. Every $f_j$ is
computable by the verifier.

Now form the expressions from Figure 9. At the shipped depth $m = 2$ there are just two, $F_1$ and
$F_m = F_2$; longer depths add the middle term of Figure 9 line 11. In this lesson's notation (with
$\text{rows}$ in the place of the paper's $k$):

$$
\begin{aligned}
F_1 &= f_1 \, f_{\text{rows}+m+1} + c \sum_{i=1}^{\text{rows}} \gamma_{1,i} \, f_{m+i},\\
F_m &= c \left( \gamma_{m,1} \, f_{\text{rows}+2m-1} - \sum_{i=1}^{m} x_{m+1,i} \, f_i - e_1 \sum_{i=1}^{m} \gamma_{m,i} \right) \quad\text{(as printed)}.
\end{aligned}
$$

Expanding each $F_j$ as a function of the single variable $c$ gives a **quadratic polynomial**:

$$
F_j(c) = \omega_j + \psi_j \, c + y_j \, c^2 ,
$$

where $\omega_j$ depends only on the masks, $\psi_j$ only on the masks and the committed messages, and $y_j$ is
exactly the polynomial the prover formed in the folding. The combination checked in Figure 9 line 13 is

$$
f(c) = \alpha_0\left( \sum_j F_j(c) - c \, f_{\text{rows}+2m} - c^2 h \right) + \sum_i \alpha_i (f_i(c)^2 + c f_i(c)) + f_{\text{rows}+2m+1}(c) ,
$$

and the verifier checks $f(c) = \omega$ at the actual challenge $c$. Read one $F_j$ as a function of $c$ and the
three coefficients mean:

- $F_j(0) = \omega_j$: a product of masked commitment values — the constant part, fixed by $\omega$, which was
  committed before $c$ existed;
- $F_j(1) - F_j(0) = \psi_j$: the linear part — absorbed by $\psi$, which the prover chose before $c$;
- the coefficient of $c^2$, which the second divided difference isolates: $y_j$, and for the whole equation
  $\alpha_0(y_1 + \dots + y_m + g - h) + \sum_i \alpha_i v_i(v_i - 1)$. It must vanish for an honest prover
  because $h = g + \sum y_i$ and every $v_i$ is binary.

### The second divided difference

For a quadratic $F(c) = A c^2 + B c + C$, the coefficient of $c^2$ can be recovered from three evaluations:

$$
\frac{F(2) - 2F(1) + F(0)}{2} = A .
$$

That is the **second divided difference**, implemented in this project as
`quadratic.quadratic_coefficient` and checked by a property test that it returns $k$ for $F(c) = c^2 k$. The
verifier never gets to see $F(0)$ and $F(1)$ directly in the real protocol; the point of the identity is that it
shows what the protocol is doing: it forces the $c^2$ coefficient, and the $c^0$ and $c^1$ terms are fixed by
committed data before the challenge exists. A cheating prover would have to make the $c^2$ coefficient vanish
too, and that is exactly the algebraic statement that the witness relation holds.

Why one evaluation at a random $c$ is enough to force the coefficient: if the $c^2$ coefficient is not zero in
some slot, then the polynomial $f$ (degree 2 there) has at most two roots in that slot, so a random challenge
lands on a root only with the small probability the paper calls $2p^{d/\ell}$ (plus $q^{-d/\ell}$ for the case
the coefficient is zero but the relation still fails). That is the first soundness term; the 2026-12-04 review
found that at these parameters the resulting proof-system floor is about $2^{-120.6}$, so the "128-bit" framing
needs the caveat recorded in [[26 - The Fourth Review|the fourth review]]. This lesson is about the mechanism;
[[25 - The Soundness Proof Tour]] and [[20 - The Extraction Theorem]] are about the accounting.

## Every verifier check

In order, with what each one buys. The list follows `setmembership.verify` and `verifier.rs::verify_inner`.

| # | Check | What it prevents |
|---|---|---|
| 1 | shapes: commitment count $\kappa + \text{rows} + 2m + 1$, response lengths $13$ and $31$ | malformed or truncated proofs |
| 2 | $\ell_2$ bound on $z$: $\lVert z \rVert_2^2 \le \beta^2 = 52{,}966{,}260{,}736$ ($\beta = 230{,}144$) | a response large enough to leak the secret or to break the extraction bound |
| 3 | $\ell_2$ bound on $z'$: $\lVert z' \rVert_2^2 \le \beta'^2 = 9{,}314{,}566{,}144$ ($\beta' = 96{,}512$) | same, for the secret response |
| 4 | $\ell_\infty$ check on $z$: every centred coefficient $\le 12\sigma = 31{,}001$ | a coefficient too big for the compact 16-bit encoding; an extension of the paper |
| 5 | $\ell_\infty$ check on $z'$: $\le 20{,}075$ | same, for $z'$ |
| 6 | unit checks: both $c$ and $c'$ are units in $R_q$ | a slot where a challenge is a zero divisor, which would make the line-13 division vacuous |
| 7 | recompute $w = B_0 z - c\,t_0$ and re-derive the head of the transcript | a proof that does not match its own commitment |
| 8 | draw $c'$ and compare; absorb $z'$ | a prover that chose $c'$ after seeing the responses, or a mismatched transcript |
| 9 | line 04: subtract $M z'$ from the committed $w'$ rows | ties $z'$ to the committed key relation |
| 10 | line 05: compute all $f_j = \langle b_j,z \rangle - c\,t_j$ | the bridge between commitments and the public equation |
| 11 | lines 06–09: build $P$, fold with the $\gamma$ challenges, absorb the level commitments | the recursion; see lesson 19 |
| 12 | line 12: $F_m$ with $e_1$ at order $c^2$ | see the next section |
| 13 | absorb $h$, draw $\alpha$, absorb $t_\psi$ and $\omega$, draw $c$, compare | binds every message before the final challenge |
| 14 | line 13: $f(c) = \omega$ | the quadratic coefficient must vanish; this is the statement |
| 15 | lines 14–15: $h_0 = \dots = h_3 = 0$ | the folding target had the right form; $g$ had the right zero prefix |

Two details deserve naming. First, the unit checks are a **project addition**; the paper's Figure 9 does not
have them, and the 2026-12-04 audit records them (with the extra $\ell_\infty$ checks) as extensions outside
the paper's theorems. They are necessary: the line-13 argument divides by $c^2$ and the extraction argument
needs challenge differences invertible in every slot. Second, the $\ell_\infty$ checks disagree by exactly one
boundary value between Python and Rust — Python accepts a coefficient of exactly $12\sigma$ and Rust rejects it
(audit finding F5(a); crafted proofs only). The audit records it as a latent, unreachable divergence rather than
a consensus break.

## The $e_1$-order anomaly

The symbol $e_1$ is the polynomial that is $1$ in slot $0$ and $0$ in the other 31 slots — the idempotent of
the first slot. It is what encodes "the one-hot vector has exactly one 1": pairing $\sum_i \gamma_{m,i}$ with
$e_1$ and with the vector of ones tests the inner product $\langle \mathbf{1}, v_i \rangle = 1$.

In Figure 9, line 12, the paper prints the $e_1$ term at order $c$ (inside the outer factor $c$). But the
polynomial $y_m$ is *defined* by equation (24) with the same term inside it:

$$
y_m = \left( \sum_{i=1}^{m} v_i \circ x_{m+1,i} \right) - x_m \circ \gamma_{m,1} - e_1 \circ \sum_{i=1}^{m} \gamma_{m,i} .
$$

Since $F_m = \psi_m c + y_m c^2$, equation (24) puts the $e_1$ term at order $c^2$. The two cannot both be
right: the paper **double-counts** the term, once at order $c$ in line 12 and once at order $c^2$ through
equation (24).

Here is why order $c^2$ is forced, from the honest prover's check. The verifier's line-13 background is
$f(c) = \alpha_0(\sum_j F_j - c f_{\text{rows}+2m} - c^2 h) + \dots$. Its $c^2$ coefficient is

$$
\alpha_0\left( y_1 + \dots + y_m + g - h \right) + \sum_i \alpha_i \, v_i (v_i - 1) .
$$

For the honest prover $h = g + y_1 + \dots + y_m$, so this is $\sum_i \alpha_i v_i(v_i-1)$, which vanishes
because every $v_i$ is binary. Those $y_j$'s contain the $e_1$ term. If the verifier computed the $e_1$ term at
order $c$ instead, the $c^2$ coefficient would be missing the contribution that $h$ carries, leaving
$\alpha_0 \, e_1 \sum_i \gamma_{m,i} \ne 0$: the honest prover's equation would fail. And the fix cannot be
"drop it from $h$", because then the constraint $\langle \mathbf{1}, v_i \rangle = 1$ would not be checked at
all. Only the $c^2$ coefficient is a constraint: the $c^0$ part is fixed by $\omega$ (committed before $c$),
and the $c^1$ part can be absorbed into $\psi$. So the $e_1$ term must live at order $c^2$.

The implementation follows equation (24) and Figure 7's definition of $y_m$, and both the Python and the Rust
verifier put the term at order $c^2$ (`setmembership.py` line 12 comment; `verifier.rs` `total-12` stage). Both
independent reviewers agreed the code is right and the paper double-counts. The vault note
[[What Reviewers Found]] records it as item Q2.

## Worked example

**Step 1 — the second divided difference.** Take the toy quadratic $F(c) = 3c^2 + 5c + 7$. Then

$$
F(0) = 7,\qquad F(1) = 3 + 5 + 7 = 15,\qquad F(2) = 12 + 10 + 7 = 29,
$$

and

$$
\frac{F(2) - 2F(1) + F(0)}{2} = \frac{29 - 30 + 7}{2} = \frac{6}{2} = 3,
$$

which is exactly the coefficient of $c^2$. In the protocol the constant term is the $\omega$-like part, the
linear term the $\psi$-like part, and this third number is the $y$-like part the verifier forces to vanish
(with the binaryness contribution).

**Step 2 — the masking widths and bounds.** The mask width is $\sigma = 464\sqrt{W}$ (the constant
`MASK_STD_FACTOR = 464.0` in `setmembership.py`). For $z$ with $W = 31$:

$$
\sigma = 464\sqrt{31} \approx 2{,}583.44, \qquad 12\sigma \approx 31{,}001.3 \ \Rightarrow\ \text{bound } 31{,}001 .
$$

For $z'$ with $13$ components:

$$
\sigma' = 464\sqrt{13} \approx 1{,}672.98, \qquad 12\sigma' \approx 20{,}075.7 \ \Rightarrow\ \text{bound } 20{,}075 .
$$

The $\ell_2$ bounds are $\beta^2 = \sigma^2 \cdot 2Wd$ and $\beta'^2 = \sigma'^2 \cdot 2\ell d$:

$$
\beta^2 = (464^2 \cdot 31) \cdot 2 \cdot 31 \cdot 128 = 52{,}966{,}260{,}736, \qquad \beta = 230{,}144,
$$

$$
\beta'^2 = (464^2 \cdot 13) \cdot 2 \cdot 13 \cdot 128 = 9{,}314{,}566{,}144, \qquad \beta' = 96{,}512 .
$$

**Step 3 — the proof, byte by byte.** The commitment has
$\kappa + \text{rows} + 2m + 1 = 10 + 6 + 4 + 1 = 21$ polynomials in total: $19$ in the head
($\kappa + m + \text{rows} + 1 = 10 + 2 + 6 + 1 = 19$), then the one level commitment, then the $\psi$
commitment. Then

$$
\underbrace{21 \cdot 512}_{\text{commitments}} + \underbrace{2 \cdot 512}_{h,\,\omega}
+ \underbrace{13 \cdot 256}_{z'} + \underbrace{31 \cdot 256}_{z} + \underbrace{2 \cdot 128}_{c,\,c'}
= 10{,}752 + 1{,}024 + 3{,}328 + 7{,}936 + 256 = 23{,}296 \text{ bytes}.
$$

That is the proof over the six-row tagged statement, $23{,}296$ bytes; adding the published $512$-byte tag gives
$23{,}808$ bytes.

## Exercises

1. For $F(c) = 2c^2 - c + 5$, compute $F(0)$, $F(1)$, $F(2)$ and the second divided difference. What does the
   answer tell you?
2. Compute $12\sigma$ for the untagged response width $W = 29$ and compare it with the shipped $31{,}001$. Which
   width has the larger infinity bound, and why?
3. Which check rejects each of these: (a) a proof whose $h$ has $h_0 = 1$; (b) a $z$ with one coefficient equal
   to $40{,}000$; (c) a proof whose $c$ is a zero divisor; (d) a proof replayed with a different transaction
   message?
4. In one or two sentences: why can the verifier compute $f_j = \langle b_j, z \rangle - c\,t_j$ without knowing
   $r$ or the committed message?
5. Explain the $e_1$ anomaly: what does Figure 9 line 12 print, what does equation (24) require, and which one
   makes the honest prover's check pass? Use the $c^2$-coefficient expression in your answer.
6. Run from the repository root:
   `python -c "from radix_core.candidate_b.lattice.setmembership import masking_width, response_bound_infinity, _response_bound; from radix_core.candidate_b.lattice.params import SMILE; print(masking_width(2, row_count=6), response_bound_infinity(31), response_bound_infinity(13), round(_response_bound(31, SMILE)), round(_response_bound(13, SMILE)))"`
   Check the five numbers against this lesson.
7. The verifier checks the $\ell_2$ norm *and* the $\ell_\infty$ norm. Why is the $\ell_\infty$ check there at
   all, when the $\ell_2$ check is the one the paper states?

## Answers

1. $F(0) = 5$, $F(1) = 2 - 1 + 5 = 6$, $F(2) = 8 - 2 + 5 = 11$; $(11 - 12 + 5)/2 = 2$, the coefficient of
   $c^2$. The identity recovers the quadratic coefficient from three evaluations.
2. $\sigma = 464\sqrt{29} \approx 2{,}498.72$, so $12\sigma \approx 29{,}984.6$, bound $29{,}984$. The tagged
   width $W = 31$ has the larger bound ($31{,}001$), because the bound grows with the square root of the
   width — the response is longer, so the same per-coefficient tail allows a larger absolute value.
3. (a) the $h$-prefix check (lines 14–15); (b) the $\ell_\infty$ check on $z$ (the bound is $31{,}001$);
   (c) the unit checks; (d) the challenge derivation, because the message is absorbed into the head before $c'$
   and therefore changes both challenges.
4. Because $z = y + c r$ and $t_j = \langle b_j, r \rangle + m_j$, so $\langle b_j, z \rangle - c t_j =
   \langle b_j, y \rangle - c m_j$. The $r$ terms cancel algebraically; only the mask and the message remain,
   and both are already fixed by the commitment.
5. Line 12 prints the $e_1 \sum \gamma$ term at order $c$ (inside the outer $c$), while equation (24) puts it
   inside $y_m$, hence at order $c^2$ in $F_m = \psi_m c + y_m c^2$. The honest prover's $c^2$ coefficient is
   $\alpha_0(y_1 + \dots + y_m + g - h) + \sum_i \alpha_i v_i(v_i-1)$; with $h = g + \sum y_i$ it is
   $\sum_i \alpha_i v_i(v_i-1) = 0$. If the verifier took line 12 literally, the $c^2$ coefficient would miss
   the $e_1$ contribution carried by $h$, leaving $\alpha_0 e_1 \sum \gamma \ne 0$ and failing the honest
   proof. So order $c^2$ is the only placement that both passes honestly and checks the constraint; the paper
   double-counts.
6. `31 31001 20075 52966260736 9314566144`: $W = 31$; the infinity bound for $z$; the infinity bound for
   $z'$; $\beta^2$; $\beta'^2$. All match Steps 2.
7. The compact proof encoding stores each response coefficient in 16 bits. A coefficient above $12\sigma$ would
   not fit, so the $\ell_\infty$ check is what makes the encoding sound. The paper's Figure 9 states the
   $\ell_2$ bound; the project adds the $\ell_\infty$ checks, and the 2026-12-04 audit records them as
   extensions outside the paper's theorems (finding F4).

## Where this lives in the code

- `radix_core/candidate_b/lattice/setmembership.py` — the whole protocol. `masking_width` ($W$),
  `response_bound_infinity` ($12\sigma$), `_response_bound` ($\beta^2$), `_is_unit`, `_reject` (Rej1),
  `_head`, `ring_digest`, `_prove_once`, `verify` (checks 1–15 in order), `Proof.encode` (the byte layout).
- `proof_rust/src/verifier.rs` — the port: `verify_inner` mirrors `verify`; `verify_traced` names every stage
  (`bounds`, `units`, `head`, `c-prime`, `z-prime`, `values`, `f`, `descent`, `gamma-m`, `final_x`,
  `total-10` … `total-12`, `inner`, `h`, `alphas`, `betas`, `c`, `omega`, `prefix`), which is how the last two
  port bugs were localised.
- `radix_core/candidate_b/lattice/quadratic.py` — `quadratic_coefficient` (the second divided difference) and
  `expected_quadratic_coefficient` ($y_1$ at $k = m = 1$).
- `radix_core/candidate_b/lattice/transcript.py` — the absorb/squeeze transcript behind every challenge.
- `tests/test_candidate_b_setmembership.py`, `tests/test_candidate_b_quadratic.py`,
  `tests/test_candidate_b_unit_checks.py`, `tests/test_candidate_b_recursion.py`.
- `docs/SOUNDNESS-PROOFS.md` §1 — the verifier list as V1–V7; `docs/CONSENSUS-SPEC.md` §8 — the signed message.
- [[What Reviewers Found]] items Q2 (the $e_1$ erratum) and Q5′ (norms); [[How the Port Was Verified]] for the
  stage-trace method.

## Checkpoint

1. What are the two masked responses, what does each one open, and why can the verifier compute $f_j$ without
   knowing $r$?
2. What are the constant, linear and quadratic coefficients of the verification polynomial, and which one is
   the actual statement?
3. Why is the second divided difference the right way to think about the $c^2$ coefficient?
4. Which checks are extensions of the paper, and what does each extension buy?
5. What exactly is the $e_1$ anomaly, and what is the honest-prover argument that settles it?
