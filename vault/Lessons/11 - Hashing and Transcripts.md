---
title: Hashing and Transcripts
tags: [lesson, module-2]
---

# 11 - Hashing and Transcripts

## What you will be able to do

- Explain what a cryptographic hash guarantees, and why this project uses **SHAKE-256** for the proof transcript but
  **SHA-256** for block and transaction hashes.
- Write down the project's domain tags and say what goes wrong without them.
- Encode a ring element, a ternary challenge and a bounded response canonically, and explain why the *order* of absorbed
  bytes is consensus-critical.
- Derive a Fiat–Shamir challenge from a statement and a first message, by hand and with a command.
- Explain the random-oracle assumption and why a transcript mismatch makes every proof *fail* rather than raise an
  error.

## Before you start

- [[05 - Functions, Algorithms and Failure]] — hashing as a random function, and randomised algorithms that abort.
- [[01 - Numbers and Clocks]] — residues modulo $q$ and their centred representatives; every encoding below starts with
  that convention.
- [[Fiat-Shamir and the Transcript]] — the vault reference note. Skim it now and re-read it after the worked example.
- [[Challenge Spaces and Ternary Secrets]] — what the challenge $c$ actually is. You only need the shape
  $\{-1,0,1\}^{128}$ today; Lesson 14 does it properly.

## Why this matters

Gram is a research prototype of a private payment system: no audit certification, no value, not deployed. Its spend
proof is a conversation compressed into bytes: the prover sends commitments, the verifier sends a challenge, the prover
responds, and the verifier checks an equation. Making that non-interactive replaces the verifier's coin with a **hash of
everything said so far** — and that substitution is where the security argument becomes conditional on an assumption
about hashing.

If the prover and the verifier hash different bytes, in a different order, or under different meanings, the challenge
comes out different: honest proofs fail, money cannot be spent, and the symptom looks like a maths bug. Worse, if a
value the prover can still choose is *left out* of the hash, the challenge does not bind it and a proof can verify while
claiming something false. This project has had both faults — a soundness hole where the range commitments were excluded
from the challenge (`docs/AUDIT-REMEDIATION.md` F1) and a cross-language divergence where Python and Rust absorbed
different commitments (`docs/PROOF-BUDGET.md` §5.1). Byte order here is not housekeeping; it is the protocol.

## The idea in one paragraph

A hash turns any data into a short fingerprint that nobody can steer and no two different inputs should share. A
transcript is an ordered log: absorb a labelled field, then another, and the hash of the whole log becomes a number the
prover cannot predict until the log stops growing. Turn that number into the challenge and the prover must commit to
everything *before* learning what it has to answer. The catch is that both sides must build exactly the same log: same
domain tag, same fields, same order, same byte encoding. Change any of it and it is a different conversation. Get it
right and the proof is compact and public; get it wrong and either honest proofs fail or forgeries pass.

## What a hash gives you

A cryptographic hash maps any byte string to a short fingerprint and is expected to be **one-way** (infeasible to
invert), **collision-resistant** (infeasible to find two inputs with one output) and **unpredictable** (one input bit
changes the output completely). For example

```
SHA-256("")          = e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
SHAKE-256("", 32 B)  = 46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f
```

Two different families appear in this system:

| Function | Type | Output | Used here for |
|---|---|---|---|
| **SHA-256** | Merkle–Damgård hash | fixed 32 bytes | block hashes, transaction ids, address checksums, the p2p handshake transcript (`radix_testnet/chain.py`, `radix_testnet/p2p.py`) |
| **SHAKE-256** | Keccak sponge, extendable-output | any requested length | the proof transcript, nonce derivation, Gaussian tables, the CSPRNG stream (`radix_core/candidate_b/lattice/transcript.py`, `csprng.py`, `gaussian.py`) |

SHAKE-256 is a **sponge**: it absorbs input and then squeezes output, so one primitive can produce 32 bytes for one
challenge and 128 bytes for a ternary challenge. That is why the proof uses it.

## Domain separation

Every transcript starts with a **domain tag**: a byte string saying which protocol this log belongs to.
`Transcript.__init__` absorbs the tag before anything else. The project's tags include:

| Tag | Meaning |
|---|---|
| `b"radix/b/setmembership/v1"`, `b"radix/ring/v1"`, `b"radix/b/lattice/transcript/v1"` | the spend-proof transcript, the ring digest, the generic transcript framing |
| `b"radix/domain/ring-signature"`, `b"radix/domain/tagged-signature"`, `b"radix/nonce/v1"` | nonce derivation domains |
| `b"radix/ring-key/v1"`, `b"radix/txid/v1"` | ring-key hashes, transaction ids (`radix_testnet/chain.py`) |
| `b"radix/p2p/transcript/v5\0"` | the p2p handshake (`docs/WIRE-PROTOCOL.md` §5.2) |

Why bother? Because the *same* data can be meaningful in two places. Without a tag, a proof made for one protocol could
be replayed in another, and two nonce derivations could produce the **same mask**. The project records exactly that
class of bug: the prover's mask was not bound to the ring, so signing one message over two rings derived the same
masks, and two accepted proofs gave $(c_1' - c_2')\cdot s$, which hands over the secret
(`ring_signature._nonce_stream` docstring; audit finding F2). The tags are versioned (`/v1`, `/v5`) so that changing a
format is a visible, total break rather than a silent one.

## Canonical encoding of field values

A hash eats bytes, not mathematics. "The value $x$" is not a byte string until we choose an encoding, and a good
encoding is **canonical**: exactly one byte string per value, with a fixed width per field and a fixed order of
components. The project uses three:

- **Ring elements** (`ring.encode`): $d = 128$ coefficients, each written as **4-byte little-endian** in $[0,q)$.
  Encoding the polynomial $1 - 2X + 0X^2 + \cdots$ gives

  ```
  01 00 00 00 | 3f fc ff ff | 00 00 00 00 | ...
  ```

  Notice that $-2$ is stored as $q - 2 = 4{,}294{,}966{,}335 = \texttt{0xFFFFFC3F}$, not as a two's-complement
  $-2$. The residue is the canonical object; signedness is a decoding convention, not a second encoding.
- **Ternary challenges**: one byte per coefficient with a $+1$ offset, so $-1 \mapsto \texttt{0x00}$,
  $0 \mapsto \texttt{0x01}$, $+1 \mapsto \texttt{0x02}$. `decode_proof` refuses any other byte rather than letting a
  malformed challenge through (`radix_testnet/codec.py`).
- **Bounded responses**: two bytes per coefficient, little-endian signed, because the verifier rejects any coefficient
  above $12\sigma$ (31,001 for $z$; 20,075 for $z'$), which fits in 16 bits.

The transcript adds **framing**, so that boundaries cannot move:

```
frame(label, payload) = [1-byte len(label)] || label || [4-byte LE len(payload)] || payload
```

Without the lengths, `("ab", "c")` and `("a", "bc")` would hash identically. The domain goes in as
`frame(b"domain", domain)`, and `Transcript.challenge` re-hashes *everything absorbed so far plus a squeeze-request
frame*, then absorbs the request and the returned bytes — so a second squeeze differs from the first.

Two comparisons make the point that the encoding is part of the protocol: the **p2p handshake** also hashes a tagged,
length-prefixed transcript, but with SHA-256 and big-endian `u16be` prefixes (`docs/WIRE-PROTOCOL.md` §5.3); the
**signed spend message** uses big-endian `u16`/`u64` fields (`docs/CONSENSUS-SPEC.md` §8). Mixing the framings would
produce a different hash with no error message.

## Fiat–Shamir: from three moves to one hash

An *interactive* sigma protocol has three moves:

$$\text{prover}: R \quad\longrightarrow\quad \text{verifier}: c \quad\longrightarrow\quad \text{prover}: z$$

The verifier checks an equation linking $R$, $c$, $z$ and the statement. If the prover can answer two *different*
challenges $c_1 \neq c_2$ for the same $R$, the two answers can be combined to extract the witness — that is **special
soundness** (Lesson 13).

**Fiat–Shamir** removes the verifier's coin: replace $c$ by

$$c = H(\text{domain},\ \text{statement},\ \text{first message},\ \text{everything else owed before } c),$$

and let the verifier recompute the hash from the proof. The prover cannot choose $c$, because that would require
finding an input with a chosen hash output.

The order is load-bearing. The SMILE proof absorbs, in this order:

| # | Absorbed or drawn | Label / value |
|---|---|---|
| 1 | absorb | `PROOF_TAG` domain, the signed message, the ring digest (parameters, $A$, ordered keys) |
| 2 | absorb | $w = B_0 y$, then the commitment head: $t_0,\ldots$ (κ + depth + rows + 1 polynomials) |
| 3 | absorb | optional range and carry commitments |
| 4 | **draw** | $c'$ — the first ternary challenge |
| 5 | absorb | $z'$ (masked secret response) |
| 6 | per level: **draw** $\gamma$, absorb the level commitment | the recursion |
| 7 | **draw** | $\gamma_m$ |
| 8 | absorb | $h$ |
| 9 | **draw** | $\alpha$'s, then range $\beta$'s, then relation challenges |
| 10 | absorb | $t_\psi$, then $\omega$ |
| 11 | **draw** | $c$ — the final ternary challenge |

The verifier performs the same sequence from the proof's own values and checks that the challenges it derives equal the
ones in the proof. Note two things: $w$ is not transmitted (the prover absorbs $B_0 y$; the verifier recomputes
$w = B_0 z - c\,t_0 = B_0 y$ at the same transcript position), and anything the prover could still choose after seeing
$c'$ must be absorbed *before* $c'$ — exactly what finding F1 violated.

### The random-oracle assumption

Fiat–Shamir is proven sound in the **random-oracle model**: an idealised world where $H$ is a public random function
that nobody can predict, and where a simulator or extractor may "program" it — choose its outputs for inputs not yet
queried. No real hash is a random oracle, and no theorem says SHAKE-256 is one. The project therefore records this as
assumption **A4** in `docs/SOUNDNESS-PROOFS.md` §2, used by the challenge derivation and the extraction's challenge
differences. It is an assumption, not a proof, and it conditions every security claim that follows.

## What this project learned the hard way

The port was checked **layer by layer**, and the transcript layer was pinned byte-for-byte *before* the verifier body
existed — SHAKE-256 vectors, two chained squeezes, a ternary challenge. The reason is in [[How the Port Was Verified]]:
a wrong label, a wrong absorb order, or an off-by-one in the ternary threshold makes **every** proof fail while looking
like a maths error somewhere else. The strongest end-to-end evidence is cross-implementation acceptance: a matching
challenge means the verifier rebuilt the prover's byte stream exactly.

Three recorded incidents make the failure modes concrete:

- **The prover and verifier absorbed different polynomials.** When range commitments were inserted into the commitment
  vector, the index-to-position mapping shifted. `setmembership._paper_to_slot` records the symptom: "the verifier
  absorbed one polynomial while the prover had absorbed another, and the only symptom was that the challenge came out
  wrong."
- **A commitment was not covered by the challenge at all (F1).** `_head` absorbed a *snapshot* taken before the
  range/carry commitments were appended, so $c'$ did not depend on them. A commitment replaced *after* seeing $c'$ still
  verified, with a non-binary message in all 32 slots. Fixed by absorbing both groups before $c'$ on the prover **and**
  the verifier; `tests/test_candidate_b_range_transcript.py` is written as the attack.
- **The two implementations diverged on the range layer.** Python absorbed `t-range`/`t-carry` before $c'$; Rust did not.
  The measured result was "Python accepts, Rust rejects", and the committed fixture went the other way
  (`docs/PROOF-BUDGET.md` §5.1; 2026-12-04 finding F5(c)). A challenge derived from a different absorb order produces
  proofs the other side rejects; whichever implementation is stale is the one whose proofs fail.

## Worked example

**A made-up sigma protocol.** Public: $p = 23$, $g = 5$, $h = g^x \bmod 23$ with secret $x = 4$, so $h = 4$. The prover
picks $r = 7$ and sends $R = g^r = 17 \pmod{23}$. The verifier's challenge is derived with the project's
`Transcript` class, using a made-up domain `b"radix/b/toy-sigma/v1"` and two absorbs: the statement bytes
$(p,g,h) = (23,5,4)$ and $R = 17$.

```
python -c "from radix_core.candidate_b.lattice.transcript import Transcript; t=Transcript(b'radix/b/toy-sigma/v1'); t.absorb(b'statement', bytes([23,5,4])); t.absorb(b'R', bytes([17])); print(t.challenge(b'c', 8).hex())"
```

The digest is `9cd93bcf52e72305`; read its first four bytes `9c d9 3b cf` as a little-endian integer,
$0x\texttt{cf3bd99c}$, and reduce modulo 11: that gives $c = 8$. (Any fixed convention for turning digest bytes into a
small challenge number is fine, as long as prover and verifier use the same one; the real proof uses 128 bytes, one
per coefficient, with fixed thresholds.) The prover sends

$$z = r + c\,x = 7 + 8 \cdot 4 = 39,$$

and the verifier checks $g^z = R \cdot h^c$:

$$5^{39} \equiv 15 \pmod{23}, \qquad 17 \cdot 4^{8} \equiv 17 \cdot 2 \equiv 15 \pmod{23}.$$

It accepts. Now change only the transcript and watch the proof die:

| What changed | Digest (8 bytes) | $c$ (first 4 bytes LE, mod 11) |
|---|---|---|
| correct: statement then $R$ | `9cd93bcf52e72305` | 8 |
| $R$ absorbed before the statement | `4f42de268fb8f768` | 1 |
| statement omitted | `1e596aa344bcb1df` | 9 |
| $R$ encoded as 4 bytes instead of 1 | `cfe29dfec910d43b` | 4 |
| same body, domain `.../v2` | `fcc7a21869ab2d5c` | 7 |

With the swapped order the verifier derives $c = 1$, and the honest $z = 39$ fails: $5^{39} \equiv 15$ but
$R \cdot h^{1} = 17 \cdot 4 \equiv 22 \pmod{23}$. The response that would have passed is $z = 7 + 1 \cdot 4 = 11$. One
reordered field, and an honest proof is rejected with no error message — which is why the port pins the transcript by
known-answer tests instead of debugging a failed proof. On the real proof the same discipline applies at a larger scale:
one absorb of the tagged commitment head is 19 polynomials × 512 bytes = 9,728 bytes before the first challenge.

## Exercises

1. **By hand.** Write the exact frame bytes for `frame(b"R", b"\x11")` under the project's framing rule
   `[len(label)][label][4-byte LE len(payload)][payload]`. Then say what would change if the payload length field were
   left out.
2. **Command.** Compute `hashlib.sha256(b"").hexdigest()` and `hashlib.shake_256(b"").hexdigest(32)`. Which of the two
   is an extendable-output function, and which output length is fixed by the algorithm?
3. **Command and by hand.** Reproduce the digest `9cd93bcf52e72305` with the project's `Transcript` class, then swap
   the two absorbs. Use the new challenge to compute the honest response, and show why the old response fails.
4. **By hand.** Encode the polynomial with coefficients $(1, q-2, 0, \ldots, 0)$ and write the first 12 bytes. Why is
   storing $q-2$ different from storing the two's-complement representation of $-2$ in 32 bits?
5. **By hand.** The prover's nonce stream is derived from the secret, the message, a `domain`, and the statement digest
   (`csprng.derive_nonce`). Explain what could go wrong if the ring-signature and tagged-signature paths used the same
   domain for the same secret and message.
6. **Explain.** Finding F1: the challenge $c'$ did not cover the range and carry commitments. What could a prover do
   with that freedom, and why did the fix have to be applied on both the prover and the verifier?
7. **Harder.** The verifier recomputes $w = B_0 z - c\,t_0$ and absorbs it before deriving $c'$, even though $z$ and $c$
   are only available from the proof. Explain why this is not circular.

## Answers

1. `01 52 01 00 00 00 11`: label length 1, the byte `0x52` = `"R"`, payload length 1 as four little-endian bytes,
   payload `0x11`. Without the length, `("a", "bc")` and `("ab", "c")` would produce the same bytes and challenge.
2. `e3b0c442...b855` and `46b9dd2b...762f`. SHAKE-256 is the extendable-output function: the requested length is an
   argument and any length can be squeezed; SHA-256's output is always 256 bits.
3. The two commands give `9cd93bcf52e72305` and, with the absorbs swapped, `4f42de268fb8f768`. Reading the first four
   bytes of each as a little-endian integer and reducing modulo 11 gives $c = 8$ and $c = 1$. The honest response for
   $c = 1$ is $z = 7 + 1 \cdot 4 = 11$, and it verifies: $5^{11} \equiv 22$ and $17 \cdot 4^{1} \equiv 22 \pmod{23}$.
   The response for $c = 8$, $z = 39$, fails: $5^{39} \equiv 15 \neq 22$.
4. `01 00 00 00 3f fc ff ff ...`. $q-2 = 4{,}294{,}966{,}335 = \texttt{0xFFFFFC3F}$; little-endian bytes are
   `3f fc ff ff`. The 32-bit two's-complement representation of $-2$ is `fe ff ff ff` = $4{,}294{,}967{,}294$, which is
   **not** $q-2$; decoding it as a residue mod $q$ would give a different coefficient. Canonical means the byte string
   is determined by the residue alone.
5. The same secret and message would derive the same mask stream in both paths. Two proofs would share masks, and with
   different challenges their responses differ by $(c_1-c_2)\cdot s$, which can be solved for $s$. The distinct domains
   `b"radix/domain/ring-signature"` and `b"radix/domain/tagged-signature"` keep the streams apart; the statement digest
   inside the derivation adds the ring binding.
6. The prover could choose the range/carry commitments **after** seeing $c'$. The reviewer replaced one post-challenge
   and every challenge stayed the same; the tampered proof verified, and the committed bit polynomial was free to be
   non-binary in every slot, making the binaryness constraint vacuous. The fix must be on both sides: the prover must
   absorb and the verifier must recompute — a one-sided fix silently produces a wrong challenge. The regression test
   performs the substitution and requires refusal (`tests/test_candidate_b_range_transcript.py`).
7. $z = y + c\,r$ and $t_0 = B_0 r$, so $B_0 z - c\,t_0 = B_0 y + c\,B_0 r - c\,B_0 r = B_0 y$. The verifier's
   recomputation is algebraically the same value the prover absorbed before $c'$; the later availability of $z$ and $c$
   as bytes does not matter because the value is fixed by $y$.

## Where this lives in the code

- `radix_core/candidate_b/lattice/transcript.py` — `Transcript`, `Transcript.absorb`, `Transcript.challenge`, `_frame`,
  `_squeeze`; the length-prefixed framing and the stateful squeeze.
- `radix_core/candidate_b/lattice/setmembership.py` — `PROOF_TAG`, `ring_digest`, `_head`, `_draw`, `_draw_ternary`,
  `_paper_to_slot` (whose docstring records the transcript divergence), and the absorb order in `_prove_once`/`verify`.
- `radix_core/candidate_b/lattice/ring.py` — `encode`, `decode`: canonical 4-byte little-endian coefficients.
- `radix_core/candidate_b/lattice/ring_signature.py` — `_nonce_stream`: the domain tags and statement binding for masks.
- `radix_core/candidate_b/lattice/csprng.py` — `derive_nonce`, `_frame`, `NONCE_PREFIX`: domain-separated, framed nonce
  derivation.
- `radix_testnet/codec.py` — `decode_proof`: strict proof decoding, ternary challenge bytes, bounds checked before
  allocation.
- `proof_rust/src/transcript.rs` and `proof_rust/src/sha3.rs` — the Rust transcript and SHAKE-256, pinned to Python by
  known-answer tests.
- `tests/test_candidate_b_transcript.py`, `tests/test_candidate_b_range_transcript.py`,
  `tests/test_candidate_b_nonce_domains.py`, `tests/test_candidate_b_nonce_statement_binding.py`.
- `docs/WIRE-PROTOCOL.md` §5.3 — the SHA-256 p2p transcript, for contrast; `docs/CONSENSUS-SPEC.md` §8 — the signed
  spend message; `docs/PROOF-BUDGET.md` §5.1 — the measured Python/Rust range-transcript divergence.

## Checkpoint

1. Why does the proof transcript use SHAKE-256 rather than SHA-256, when the chain uses SHA-256?
2. What are the two things a domain tag prevents, one for challenges and one for nonces?
3. A proof's encoding of a polynomial changes from 4 bytes per coefficient to 1, without changing the value. Is the
   proof still valid for the same statement? Why or why not?
4. In SMILE, which challenge is drawn first, and which commitments must be absorbed before it?
5. State the random-oracle assumption in one sentence, and say why a transcript mismatch makes every proof fail
   instead of producing an exception.
