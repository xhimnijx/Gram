# What we actually have, in plain English

No jargon. This is what exists today, what it does, and what it honestly cannot do yet. If a sentence here disagrees
with the code, the code wins. The dated record is [`STATUS.md`](STATUS.md); the technical gate is
[`docs/AUDIT-PACKET-LATTICE.md`](docs/AUDIT-PACKET-LATTICE.md).

## The one-sentence version

We have a working **quantum-safe** way to prove *"one of these 1,024 coins is mine"* without saying which, and a
**value-binding rule** that stops a spender declaring an amount the ledger never recorded. It runs, it is written
twice in two languages that check each other's proofs, and the numbers are measured — but **nobody qualified has
audited the one construction that was invented here**, and that is the project's largest risk.

## First, the four numbers people ask for

| What | Number | Where it comes from |
|---|---|---|
| Proof size | **23,296 bytes** (23,808 tagged) | `chain.py`/`spend.py`, pinned by the differential tests |
| A 2-in/2-out spend on the wire | **111,070 bytes** | the wire encoder's measured envelope |
| Prove / verify in Rust | **228 ms / 60 ms** | `experiments/`, `docs/PROOF-BUDGET.md` |
| Security estimate | ring relation **2^158.0**, binding relation **2^153.9** classical | the lattice estimator (commit `67e4e7d`), **generic attacks only, ±15-bit band**, `docs/ESTIMATOR.md` |

Those security numbers are **estimates against generic lattice attacks**, not a proof against a structural attack — the
project has a study of that risk (`docs/C-17-STRUCTURAL.md`), and it is **reopened** because the automorphism group it
assumed was never fully computed.

## What changed since this page was first written

It used to say the proof had been reviewed and the parameters were unpriced. Both are now wrong in a good way:

- **The parameters are priced** by the reference lattice estimator on the matrix the tree actually proves (above).
- **The first value-binding construction was broken by an independent review**, reproduced end-to-end (999,999,999
  atoms minted from a 1-atom note), and replaced by a different construction — a **zero row** in the proved matrix with
  one constant class component per ring member. The replacement is written up in
  [`docs/SOUNDNESS-PROOFS.md`](docs/SOUNDNESS-PROOFS.md), with its assumptions and what is *not* proven.
- **It got fast**: the Rust implementation is the real prover and verifier now, not a model, and each implementation
  verifies the other's proofs.
- **A wallet exists**: a desktop app (Windows/macOS/Linux) and a CLI, both local; the Android app is a thin client that
  holds no keys. Mobile key storage is **not** delivered.

## What exists today, piece by piece

Think of a coin as a locked box with a public padlock. The owner knows the key.

| Piece | Plain English | State |
|---|---|---|
| **The lock** (public key) | A padlock derived from a secret key, using lattice maths | works, tested |
| **The ring signature** | "One of these 1,024 padlocks is mine and I can prove it, without saying which" | **works**; 23,296-byte proof, ~228 ms in Rust |
| **The tag** | A serial number that is *the same* every time you spend the same coin, so the network can refuse a second spend | works; the forged-tag path was found, retired and tested |
| **The value binding** | "This coin I am spending is one the ledger records at exactly this value" | works via the zero-row class filter; **unreviewed**; proof in `docs/SOUNDNESS-PROOFS.md` |
| **The spend** | "Here is a signature, here are the coins I am creating, and the values balance" | works; checks balance and refuses a reused tag |
| **Addresses and one-time payments** | A published meta-address; each payment gets a fresh key and a sealed hint | works end to end (receive, scan, claim, spend) |
| **The network** | Nodes relay, sync, discover and authenticate; frames are AES-256-GCM over a hybrid X25519 + ML-KEM-768 handshake | works; still tested on loopback listeners, not real hosts |
| **The mainnet switch** | A deliberately locked door that refuses to open until a human signs off | works, and it is **closed** |

The suite collects **2,620 checks**; the fast ones run in seconds, and the real-proof ones take minutes.

## What we do NOT have

Being blunt, because this is the part that decides whether the project is real:

- **No audit.** Nobody qualified has reviewed the one construction invented here (the zero-row value binding) or the
  transport. Everything is self-tested, not externally reviewed.
- **Amounts are public.** A confidential-amount layer was researched; the decision (**D9**) is to keep amounts public,
  because the paper's encoding cannot be expressed in this relation class and the in-system prototype is conditional
  and over the operative size budget. "Confidential" is a claim this project does not make.
- **Anonymity is limited, not Monero's.** The effective anonymity set is `n_V`, the number of ring members whose note
  holds the declared value — not 1,024 in general. Hiding *who received* works; hiding *who spent* does not beyond
  `n_V`.
- **No real multi-machine network test.** Every network result is loopback listeners in one process. A 50-node real
  network is unmeasured.
- **No phone has run the prover.** The memory floor is 28.5 MiB (fits with a 36x margin against a 1 GiB cap) and the CPU
  multiplier is sourced, but every phone number is a projection. There is no mobile key storage.
- **No independent deployments, no public testnet with incentives, no bug bounty, no 24-hour soak.**

## What "post-quantum" does and does not mean here

It means: every primitive in the design is chosen so that *known* quantum attacks do not apply. Lattice problems are
believed hard for quantum computers, and the signature is built directly on them rather than on elliptic curves, and the
network handshake combines X25519 with ML-KEM-768.

It does **not** mean "proven safe forever". It means "no known shortcut, and the assumptions are written down". Nobody
can honestly promise more than that, for any system.

## How private is it, honestly

- A ring signature hides **which** of 1,024 keys signed — but only among the members whose note holds the declared
  value, so the effective set is `n_V`. That is weaker than Monero's ring of 16 real decoys in one specific sense:
  Monero's decoys are chosen to look alike, ours are filtered by value.
- A **tag** is the same for two spends of the same coin, so double spending is detectable. It is a random-looking
  value, not an identity.
- A **one-time payment address** means the recipient's published address is not reused on chain, and the encrypted
  hint lets only the holder find the payment. This is the property this chain actually delivers.
- The verifier learns the **amount**.
- Timing and network-level privacy are not addressed.

## If you showed this to a cryptographer today

They would find: a faithfully transcribed published scheme (SMILE, ePrint 2021/564), **one original construction** — the
zero-row value binding — with a written argument and an explicit list of what is unproven, two implementations that
check each other, independent implementations of the hashing, wire and consensus-arithmetic layers, a test suite of
2,620 checks, several documented adversarial reviews, and **no audit**.

That is a good starting position for a review. It is not a product. The review request is
[`cryptographer.md`](cryptographer.md); the proof document is
[`docs/SOUNDNESS-PROOFS.md`](docs/SOUNDNESS-PROOFS.md).
