---
title: "Quick Start: the whole system in 30 minutes"
tags: [lesson, course-map, quickstart]
---

# Quick start: the whole system in 30 minutes

If the 39-lesson course feels like too much — it is a semester of material, not a sitting — read only this page.
It gives you the mental model, five five-minute stops that between them touch the whole system, and a map of where to
go next when one of them makes you curious.

You do not need to understand everything in one pass. Nobody does. Read one stop, close the laptop, and come back.

## The mental model in five sentences

1. **Money is a note.** A note is a public key plus a value; the ledger records which keys are allowed to spend which
   values. Spending is "here is a note I can open, and here is what I am creating with it".
2. **The ring signature hides the note.** A spend proves "one of these 1,024 keys is mine" without saying which
   (SMILE, ePrint 2021/564). Every spend also publishes a **tag** `T = A'·s`, the same for every spend of that key, so
   the network can refuse a second one. That is how double spends are caught without revealing the spender.
3. **The class row binds the value.** The proveable claim "this note holds the value I declare" is a **zero row** in
   the proved matrix: every ring member carries a constant `0` or `1`, derived from the ledger, and only `0` is
   openable. This one row is the project's original construction; the rest is a careful transcription of the paper.
4. **What is public:** the amounts (decision D9), the tags, and the ledger. What is private: *which* key signed
   (within the effective set `n_V`), and *who received* (one-time addresses + view keys). Network/timing privacy is not
   addressed.
5. **What is proven:** S1/S2 are argued conditional on SMILE's extraction assumption (A3), with the lattice prices at
   `2^158.0` / `2^153.9` for generic attacks and a proof-system floor near `2^-120.6` — so the honest wording is
   "about 121–124 bits proven by the paper's analysis, conditionally". One independent Scope A/B review exists; it is
   **not** an audit, and the transport/structural layers are unaudited.

If you remember one equation:

$$A_{\text{ext}}\cdot s^* = c^*\cdot E_\iota \qquad\text{and on the zero row: } 0 = c^*\cdot b_\iota.$$

`c*` is a difference of two distinct challenge draws; `b_iota` must be a **constant** `0` or `1`. A constant `1` would
force `c* = 0`, which the extractor excludes — so the opened member's class component is `0`: the ledger records its
value. That is the whole value-binding argument in two lines.

## Five stops, five minutes each

Do them in order; each one is a single note or a section of one.

1. **The problem.** Read [[The Problem]] (the existing reference note, about 5 minutes). It explains why a private
   payment system is hard and what properties are being chased.
2. **The proof, in outline.** Open [[18 - Prover and Verifier, Step by Step]] and read only the first two sections and
   the "shape of the argument" part. Do not follow the checks yet; just see the shape: commit, challenge, respond,
   verify.
3. **The original bit.** Open [[24 - The Class Row]] and read the first half. This is the part that is *this project*,
   not the paper. Stop when the argument feels like enough.
4. **What is actually proven.** Open [[25 - The Soundness Proof Tour]] and read the opening summary and the list of
   what is **not** proven. Skim the lemmas; they are there for later.
5. **What the review changed.** Read the bottom line of [[26 - The Fourth Review]] and [[Status and Honest
   Limitations]]. This is the honesty check: what survived, what did not, what is still open.

After that you can say: *what the system does, what the one original construction is, what it assumes, what the review
found, and what is not claimed.* That is genuinely enough to read everything else in this vault with a map in your
head.

## When one stop makes you curious

- The maths under the ring: [[01 - Numbers and Clocks]] → [[06 - Finite Fields and Units]] → [[07 - The Ring R_q]].
- The proof in detail: [[The Set Membership Proof]] (reference) → [[18 - Prover and Verifier, Step by Step]] →
  [[20 - The Extraction Theorem]].
- The value binding in detail: [[22 - What Value Binding Means]] → [[23 - The Shift That Failed]] →
  [[24 - The Class Row]] → [[25 - The Soundness Proof Tour]].
- The money system: [[27 - Notes, Transactions and Spends]] → [[28 - The Chain]] → [[30 - Wallet, Keys and
  Addresses]].
- Confidence and evidence: [[34 - The Testing Pyramid]] → [[35 - Reproducing Everything]] → [[37 - Reading the
  Soundness Proof]].

The full course map, with learning paths for "just the maths", "just the security argument", "just run it" and
"just judge the coin", is [[00 - Course Map]]. If you want the blunt comparison with Bitcoin/Monero/Zcash, go
straight to [[39 - The Coin Itself - Stats, Wins and Losses]].

## If your brain hurts

That is the material, not you. The course is a semester; the system is six years of decisions compressed into a few
thousand lines of code and a lot of arithmetic. A good way to survive it:

- Read one stop, then stop.
- Do **one** exercise by hand — arithmetic teaches more than reading another explanation.
- When a sentence stops making sense, note the sentence and skip it; the later lesson usually explains it.
- Come back the next day. The notes will still be here, and nothing in this project is a race.

And the honest reminder for a tired brain: **this is a research prototype.** No value, no audit certification, no
network to join. Learning it is the point; it is not asking you to trust it with anything.
