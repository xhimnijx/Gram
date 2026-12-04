# What is still open, and exactly what would unblock it

**97 of 155 tracked items are closed** (plus 6 milestones, 1 of which is met). This file records why each of the
remaining ones is open, so that "not done" is a stated condition rather than a silence.

Read it as a request list rather than an apology. Almost every entry has a named input that would turn it into
engineering: a machine, a phone, a signature, a person.

---

## 1. Needs an independent party — no amount of my work substitutes

**The largest remaining risk in the project.** Everything else here is a transcription of published SMILE except one
construction, and nobody outside this session has examined it.

| Item | Blocker |
|---|---|
| **C-5** (send [`AUDIT-BRIEF.md`](../AUDIT-BRIEF.md) with the repository) | The value-binding argument, SMILE transcription and tag argument were **independently reviewed 2026-12-04** (Scope A/B; `docs/AUDITS/2026-12-04-independent-cryptographer.md`, findings F1-F8). Remaining for the literal done-when: the **range/carry/balance layer's proofs** (L4/S3) were outside that review and are still unwired, so the owner must either get them reviewed or re-scope the item. The review is not an audit certification: C-3/C-14 remain open, and F1 (below) is a claim-level decision. |
| **C-14** | **Reopened 2026-12-03**: specified, implemented, tested and vectorised (15 transport tests pass), but the done-when's *audited* conjunct has not happened and the item's own note says so. Needs T-9/T-10 or a formal amendment of the done-when. |
| **C-3** (send [`AUDIT-BRIEF.md`](../AUDIT-BRIEF.md) with the repository) | Independent audit #1 of the protocol and proof system. Needs an audit firm and a budget. |
| **C-4** | Remediate audit findings and run audit #2. Follows C-3. |
| **T-9** | Independent security audit of node, network, storage and wallet. A second firm. |
| **T-10, W-11** | Pen tests of the RPC/API, desktop and Android apps, and the wallet. |
| **C-10** | The review is written and M1-M8 are fixed. The only open clause is the **padding decision** -- constant-work proving against a measured-negligible timing channel; priced in section 5 below. |
| **C-15** | **A third implementation exists for the consensus hashing layer** (`tools/spec/hash_vectors.mjs`, independent JavaScript; 15/15 vectors agree, with a negative test). It deliberately does not cover the lattice proof or the wire codec -- those still rest on the Python/Rust differential suite, which is the part C-15 was worried about. The remaining clause is that proof/wire layer, and the audit. |
| **C-2** | The estimator has **run** and reproduces to the bit (`2^153.9` on the binding relation, +/-15-bit band, generic attacks only; `docs/vectors/estimator-sis.json`), and the scope caveat is in the paper. The remaining clause is *"referenced by the audit"* — and there is no audit yet (C-3), so nothing can reference it. |
| **G-2, G-3** | Gates on C-5 and on two closed audits. |

**What would unblock them:** one cryptographer for the value binding and the soundness proofs; budget and
engagement for two audit firms and two pen tests.

---

## 2. Needs a second machine or a real network

Every network test in this project runs as **loopback listeners in one process**, and the documents say so each time.
That substitution has a hard limit, and F-4 already measured a MISS that may be an artefact of it.

| Item | Blocker |
|---|---|
| **F-4** | Block propagation and mempool throughput **on a 50-node testnet**. Measured 26.27 s against a 6 s target at loopback; whether that is real or loopback-artefact is unknown without real hosts. |
| **N-5** | The same: "a 50-node network propagates a block under the target". |
| **N-9** | NAT traversal, inbound/outbound policy, optional Tor. Needs a NAT. |
| **T-5** | A four-week soak **on a real network**. |
| **T-7** | Public testnet with incentives and a bug bounty — 90 consecutive days. |
| **T-8** | Stagenet with mainnet parameters and a full rehearsal. |
| **O-7, O-8, X-3** | Seed nodes, DDoS protection, multi-region failover. Infrastructure and a domain. |
| **G-4** | The 90-day public testnet gate. |

**What would unblock them:** a **$5-10/month VPS** would convert F-4, N-5, T-8 and the seed-node items from
"untestable" to "testable today". T-5 and T-7 additionally need weeks of calendar.

---

## 3. Needs hardware I do not have

| Item | Blocker |
|---|---|
| **C-13** | **Reopened 2026-12-03**: the done-when needs a *declared target device* and none exists; every phone number is an inference from a desktop measurement. Its F-1 evidence suite was repaired the same day (green, with the multiplication counter xfailed pending the concrete fix in the F-1 entry) and, if the device is never named, an **owner-signed** budget renegotiation (D11 is unsigned). |
| **F-1** | A **phone**. Every figure is currently a projection: 24.3 MiB peak proof memory (fits with a 42× margin) and a sourced 2× CPU multiplier giving 0.75 s proofs. One run on real hardware converts it to a measurement. |
| **W-10** | Offline signing, QR workflows, address validation. QR exists for the **receive** page only, and the signer is driven over loopback HTTP — so an air-gapped sign/verify round trip is **not** possible yet. It needs a file/QR payload path through the signer. |
| **F-6, W-9, A-4 (mobile)** | A mobile toolchain and a device: a native Rust library with JNI/Swift binding, and a wallet holding keys on-device. |
| **O-2** | **Windows and macOS rehearsals.** Linux and Docker were rehearsed with timings; there is no macOS host and no Windows service installer here. |

---

## 4. Needs wall clock and nothing else

| Item | Blocker |
|---|---|
| **F-7** | A **24-hour soak**. The harness exists and refuses to report PASS below 86,400 s; the longest run is 45 minutes (3.12%), verdict `INCOMPLETE_SHORTENED`. |
| **T-5** | Four weeks. Same harness, longer. |

**What would unblock them:** an uninterrupted machine and the instruction to start. No other input. I can start the
24-hour one on request; it would finish the following morning.

---

## 5. Needs a decision from the owner — costs nothing but a signature

| Item | Decision needed |
|---|---|
| **D6, X-1** | The go/no-go checklist needs **named owners** against each subsystem. I can draft the criteria; I cannot name people. |
| **P0-7** | Its `10⁹` conservation clause is **deliberately unsatisfiable** — an accounting identity cannot catch a balanced lie, which is exactly why value binding (P0-1) exists. It permanently blocks **M1** until the clause is amended or M1's dependency is changed to P0-1. |
| **F-2** | The primary budget is **MET** (111,070 B against 120 KB). **D11 needs your signature** — and its written trigger has now fired: the Rust optimisation re-priced verification to 132-198 ms projected on a phone, inside the interim ≤400 ms row and at the edge of the original ≤200 ms. |
| **D16 (supply schedule and cap)** | The shipped emission schedule sums to **570,102,000 atoms** over
heights 0..1,000,103, but `SUPPLY_CAP_ATOMS` is **570,100,000**, so the cap rule would halt the chain at
height 1,000,070 (34 tail blocks before `TAIL_END_BLOCKS`). The old "schedule fits" test summed only the
decay phase. **Decision needed:** raise the cap to 570,102,000 (activate at height 1,000,070 in the next
hard fork) or change the terminal emission; either is a consensus change and needs the owner's signature. |
| **W-7** | Threshold/multisig for the treasury. "2-of-3 with the third key offline" is enough for me to build from. |
| **E-4, E-6** | Allocation/vesting and governance. Allocation is a corporate decision; the governance *process* is drafted in `docs/FORK-POLICY.md` and needs one executed change through it to be proved. |
| **X-6, X-8** | A named owner per subsystem for the first 30 days, and a scheduled post-launch retro. |

---

### A-4 client-side signing and mobile need a decision (recorded 2026-12-03)

**What is delivered:** three client SDKs -- Python (stdlib only), JS/TS (zero-dependency ESM) and Rust (ureq + rustls,
`forbid(unsafe_code)`) -- each tested against a live node, with a test that keeps `docs/API-REFERENCE.md` equal to the
node's route table. As of 2026-12-03 all three are exercised in CI (an `sdk` job with both toolchains; before it, the
Rust SDK's tests skipped on every run because the python job has no `cargo`).

**What A-4's wording asks for and the architecture forbids:** *"each SDK builds a transaction, signs it and submits
it"*. A spend is a SMILE tagged ring signature over the lattice parameters plus the wallet secret, and in this design
the secret stays inside the node, or inside the `signer` service (W-4) that a node delegates to. An SDK that signs is
a **light wallet**: the keystore lives on the client and the SDK proves locally. That is a legitimate product and a
different threat model (client compromise, key storage, no view-key separation), so it is an owner decision rather
than an SDK feature to slip in.

**Mobile:** not delivered. The Android app is a thin RPC client; on-device keys are PLAN W-9, and the native library
they need is F-6.

### W-2 mining rewards need a fork decision (recorded 2026-12-03)

**What is blocked:** the last clause of W-2 -- one-time addressing for **mining rewards**. Payments are fixed (C-8: a
meta-address payment derives a fresh key, and two notes are spent with distinct tags).

**Why it cannot be done wallet-side:** the reward note is built from `block.coinbase`, which is exactly one encoded
key, and the tag is per-key. Two rewards paid to one key therefore share a tag, and only one of them can ever be
spent -- a solo miner's other rewards are permanently unspendable. Making them one-time needs either a fresh key per
block *plus* a way for the wallet to recognize its own rewards, or a hint carried with the reward.

**The two options, both hard forks:**

| option | change | cost |
|---|---|---|
| **Fresh reward key per block** | none to the wire format: the miner writes a derived key into the coinbase it already writes | recognition: the wallet must derive `A*shift` per height (~135 ms in Python) to test ownership, so a restore over a long chain is O(blocks) matrix products; no privacy gain, since rewards are public |
| **Stealth hint on the reward** | the coinbase field (or the reward output) must carry a hint -- a wire-format change | a new envelope/protocol version and genesis, the usual hard-fork machinery, but the privacy story then matches payments |

**What unblocks it:** an owner decision to spend a hard fork on it. This is why it is here and not in a branch.

### C-10 padding decision: accept the measured timing channel, or pay for constant work (recorded 2026-12-04)

**What is left on C-10.** Everything technical is done: M1-M8 are fixed (transcript-bound masks, stdin proof requests,
the keystore KDF profile, secret handling, zeroisation and core-dump protection), and the written review
(`docs/C-10-CONSTANT-TIME.md`) is in. The one **secret-dependent branch** is the rejection-sampling loop: the number of
attempts depends on `<z, c*s>` and `||c*s||`, and the attempt count is therefore a timing signal.

**Why it is now a decision rather than a defect.** The channel was analysed and measured: over **64 distinct requests**
the attempt count has mean **5.77**, median 4.5, p95 14, max 23 (`experiments/f1-results/prover-profile.json`), and
the review's conclusion is that for honest keys the leak is negligible -- an observer learns roughly how many attempts
a proof took, not the mask or the witness, and the mask stream is keyed by the whole request (C1) with a fresh stream
per request.

**The fix, priced.** Constant work means running a fixed K attempts' worth of proving and discarding the extra proofs,
so the cost is roughly `K / 5.77` times the current median:

| K | what it hides | cost vs today |
|---|---|---|
| 8 | most of the mass, but not the p95 tail | ~1.4x |
| 16 | everything below the 95th percentile; the top few percent still leak | ~2.8x |
| 24 | every attempt count observed in the 64-request sample (max 23), not the theoretical tail | ~4.2x |
| 64 | the prover's hard cap: no attempt-count leak remains | ~11x |

At K = 24 one proof goes from about **0.21 s** to about **0.9 s** on the measured run, and the whole-spend cost
(1.58 s median) rises with it. Nothing else on C-10 would change.

**The question for the owner:** accept the measured channel, or pay ~3-4x proving time for constant-work proving? The
project's position so far has been that a measured-negligible channel does not justify a 4x cost before the audit
prices the threat model -- but this trades security margin for everyday usability, so it is the owner's call.

### C-1's done-when needs restating before it can be ticked (recorded 2026-12-04)

**What is blocked.** C-1 is reopened because its own evidence says the done-when is unmet while the plan's later
paragraph says P0-1b met it. Both are partly right: P0-1b delivered *a written construction, a soundness argument and
working proofs in both languages* -- for **public-amount value binding**. The research question C-1 actually asked was
the **range proof / confidential amounts**, and D9 resolved that negatively rather than delivering it. The item's
done-when does not distinguish the two, so the tick was reading one half and the report the other.

**What was corrected around it:** the affordability argument used the 8.3 KB target D7 had withdrawn before D9 was
recorded (operative row: 120 KB; the prototype is 1.78x, and the paper's own confidential transaction is inside the
budget); "unreachable" was stronger than the evidence; the universal product-set lemma was stated as a theorem. All
fixed in `docs/C-1-VALUE-BINDING.md` §4.4b and D9's correction note.

**The decision needed:** restate C-1's done-when explicitly -- e.g. "value-binding binding construction delivered
(P0-1b); confidential amounts resolved negatively by D9" -- or keep it open as a research item. Either is fine; the
current state where the plan and the report disagree is not.

### F1: the security-claim decision (recorded 2026-12-04)

**What is blocked.** The 2026-12-04 independent review found that SMILE's own knowledge-error floor at these parameters
is `32·p^{d/ell} ≈ 2^-120.6` (per-challenge term ≈2^-124), so the *proven* soundness of the proof system is on the
order of **121-124 bits, not 128**. The theorem in `docs/SOUNDNESS-PROOFS.md` §7 now states the term rather than
omitting it; the claim has not been re-worded and the parameters have not changed.

**The decision needed:** either (a) restate the security level as "≈121-124 bits proven by the paper's analysis, with
the generic lattice prices at 2^158.0/2^153.9 (±15-bit band)" -- a documentation and positioning change -- or (b)
change parameters to restore a 128-bit proven floor, which is a hard fork that reopens C-2 (estimator), C-17
(structural) and every pinned vector. The project convention is that the owner signs this, not that the claim is
quietly widened.

**Interim wording:** documents must not say "128-bit secure"; they may say "a 121-124-bit proven floor, with the
generic lattice prices far above it, and the parameters otherwise unchanged".

## 6. Needs legal, corporate and commercial work

| Item | Blocker |
|---|---|
| **E-5** | Legal: entity, jurisdiction, securities/tax/AML/KYC, terms, privacy policy. Counsel. |
| **E-3** | Genesis ceremony: multi-party, verifiable, air-gapped. Needs **three independent parties** and a place to meet. |
| **E-7, E-9** | Exchange listings and market makers; website, whitepaper and disclosure policy. |
| **X-5** | Comms, status page, support channels and an incident rota, **staffed for launch week**. Needs staff. |
| **G-8** | Legal and distribution sign-off. |

---

## 7. Needs other people to act before I can

| Item | What is missing |
|---|---|
| **X-2** | "Reproduced by third parties." The hash is published, independently re-derivable (`scripts/verify_genesis.py`, no project imports) and locally enforced. **Nobody outside this machine has run it**, and the record says so rather than claiming otherwise. |
| **G-6** | The genesis ceremony reproduced by three independent parties. Follows E-3 and X-2. |
| **A-8** | "Tested by an external developer." The API reference and quickstarts are written and every SDK's tests execute the documented session; nobody external has followed them. |
| **O-5** | Each runbook rehearsed **by someone who did not write it**. That clause cannot be self-certified. |
| **O-6** | An on-call rota and a bug bounty. Both recorded as **decisions rather than omissions**: there is one person, and a bounty on unaudited software whose principal finding is already published would attract research to nothing. |
| **G-7** | Requires O-4 (done), O-5, O-6 and X-4 together. |

---

## 8. Genuine remaining engineering, blocked on something specific

| Item | Blocker |
|---|---|
| **W-2** | One-time addressing covers **payments** (C-8: an account accumulates notes and spends several with distinct tags). Outstanding: **mining rewards** are still paid to a literal key. Fixing it needs a fresh reward key per block derived from the seed, which is a chain + wallet change and should follow review rather than precede it. |
| **T-4** | 29 consensus rules have no second implementation — 17 behavioural against the spec text and 12 Python-only stateful rules. Closing it means a Rust *chain*, not a Rust verifier, which is a second node. |
| **G-1** | "Every P0 item is closed with a regression test that fails without the fix." **Verified for all 8 closed P0 items by mutation** (and it found three claimed evidence lines that were not load-bearing, now fixed). Cannot close while **P0-7** is open, which is a plan defect above. |
| **X-4** | Written and rehearsed as far as one machine allows, with six findings that corrected the plan. Its done-when is a **stagenet** rehearsal (T-8). |
| **N-5** | Also needs the second machine above. |

---


### C-10 findings still open (recorded 2026-12-03)

The critical one -- the prover's mask seed on the child's command line, which recovers the spend secret -- is
**fixed**, along with the recovery phrase on argv, the retained passphrase, the secret-bearing default `repr`s
and the environment-chosen prover binary. What is left is smaller, specific, and each has a named fix:

| finding | what it is | the fix | why it is not done yet |
|---|---|---|---|
| **M2** | On Windows the prover's request file held the spend secret in the clear, protected only by whatever DACL `%TEMP%` inherited; `TEMP`/`TMP` could redirect it | pipe the request on the child's **stdin** | **Fixed 2026-12-03.** The request is piped; the child takes one argument (the proof path). Pinned by `tests/test_c10_prover_seed_argv.py` |
| **M3** | A hard kill during proving left `radix-prove-*/request.bin` with the secret; the sweep was lazy and age-gated | same stdin fix | **Fixed 2026-12-03**, with M2: there is no request file to leave behind, and the sweeper is retained for the (now secret-free) work directories |
| **M4** | Keystore scrypt was `N = 2^15` (32 MiB), about 4x below current guidance | a second KDF profile with a migration path | **Fixed 2026-12-03.** Profile 2 is scrypt `N = 2^17` (128 MiB, ~305 ms measured); new envelopes are written with it, profile-1 files still open, and `migrate_wallet_file_v1` / `migrate_secret_file_v1` rewrite them atomically. Pinned by `tests/test_c10_m4_kdf_profiles.py`. |
| **M7** | No zeroisation and no core-dump/swap protection outside the packaged systemd unit | wipe the child's copies; drop the core limit and the dumpable flag | **Fixed 2026-12-03.** `proof_rust/src/zero.rs` wipes the request, the parsed secret and the mask stream's key (the key is dropped with the `Rng`); `radix_testnet/hardening.py` sets `RLIMIT_CORE` to 0 and `PR_SET_DUMPABLE` to 0 before a secret is held, and is called by `serve()` and the signer. **Stated limits:** Python cannot lock its own heap, and WER dumps on Windows cannot be disabled portably -- both are in the report the module returns rather than hidden. Pinned by `tests/test_c10_m7_process_hardening.py` and `cargo test`. |
| **L-series** | Three documents described the Rust prover's RNG as an LCG and said it was "not safe to sign with". **Partially fixed 2026-12-03:** `C-10-CONSTANT-TIME` and `AUDIT-REMEDIATION` now describe the xoshiro-seeded history and the C1 fix. | the remaining comment/docstring references (`W-4`, the `rust_backend` docstring) | the **dangerous** kind of stale: it directs attention away from the defect that was actually there (C1) |

**Two measurement corrections from the same review**, recorded because the documents overstate the leak: the
rejection-sampling timing channel is **quantitatively negligible** for keys the protocol generates (`delta p1 <
1e-14` between account keys; ~8x10^6 signatures to distinguish any interesting bit), and the expected attempts
per proof are **~6.0**, not the ~3 the C-10 note says (two independent Rej1 gates per attempt; measured 6.01 over
480 real proofs).

## The short version

Four things would turn most of this list into work:

1. **A cryptographer, two days** — C-5, C-3, G-2, and the largest risk in the project.
2. **A second machine** — F-4, N-5, T-8, O-7, O-8, X-3, and it is the one input that is nearly free.
3. **A phone** — F-1, F-6, W-9, and the mobile SDK.
4. **Six signatures** — D6/X-1, P0-7, D11 (trigger fired), W-7, E-4, E-6.

Everything else on this page is a consequence of those four.


**2026-12-03, evidence suite repaired and re-measured:** the F-1 guard suite is green (10 passed, no xfail). The
counter now sits on `quartic_multiply` -- the primitive both the coefficient path and the slot-domain set matrix
execute -- so the set-matrix stage is observed again, at exactly the structural 32 × 6 rows × 1,024 keys =
196,608 quartic products per build. The profiler was re-run with the documented command; the pre-repair run is
preserved at `prover-profile-pre-counter-repair.json` and the repaired one is `prover-profile.json`. The repair
corrected a claim: the set matrix is **40.1%** and the descent **40.4%** of quartic products, so the old "62% of
ring multiplications" was an artefact of counting `mul_crt`. **F-1 still needs a phone**: no device, no mobile
binding (F-6), no aarch64 build, no thermal measurement.

**2026-12-03, closed-item audit:** the guard suite is **red** at HEAD -- `tests/test_f1_prover_device.py` gives 4 failed, 6 passed, with stale proof_rust source pins and a missing '1.58 s' expectation. Quarantine is not a licence for its guards to rot: the F-1 runs must be repaired before this evidence is used again.

## F-1 profile evidence is quarantined (recorded 2026-12-03)

**What is blocked:** the committed F-1 evidence (`experiments/f1-results/prover-profile.json`,
`spend-builds.json`) and the three tests that assert it.

**Why, precisely, as re-established on 2026-12-03:**

1. The harness could not run at all: it invoked the prover with the pre-C1 interface (request path plus the mask
   seed), so against the current binary every run failed or timed out. It now speaks the current protocol --
   request on stdin, no seed -- and produces a **23,296-byte** proof, the shipped size. That part is fixed.
2. **The attempt distribution reused one request -- fixed 2026-12-03.** Since C-10 C1 the mask stream is derived
   from the whole request, so the prover is **deterministic per request**; the measurement reused ONE captured
   request for every run (sixteen runs of one request reported exactly **3 attempts each**, so mean, median and p95
   were the same number by construction). The profiler now builds a **distinct spend per sample** and refuses to run
   if two requests come out identical. Measured on 16 distinct requests: **mean 4.25, median 3, max 16, p95 16**
   (n=16, so p95 is the max; the tail is real -- one proof needed 16 attempts). That is the distribution the project
   previously quoted from a different harness (~6 expected), and it is now reproducible from this tool.
3. The set-matrix multiplication counter reads **zero** after the slot-domain rework, because the counted
   primitive is no longer called.

So the numbers are self-consistent and still not evidence, for a reason that can now be attacked directly.

**What was done:** the module is marked `slow`, so it runs in the nightly job rather than the push gate,
and this entry exists so nobody mistakes a stale re-measurement for evidence. The pins that were simply
out of date (rows 5 -> 6, request bytes) were updated; the ones that describe a measurement that is not
happening were not.

**What unblocks it:**

* ~~make the attempt-distribution sample distinct requests~~ -- **done 2026-12-03**: a fresh spend per sample, and
  a guard that refuses identical requests. The measured distribution is in item 2 above;
* count what the slot-domain path actually executes instead of the retired `mul_crt` call, so the "83% of a
  proof is one operation" claim can be re-derived or withdrawn;
* then re-measure and update the pins and `docs/F1-PROVER-DEVICE-FIT.md` together. The phone-bound arithmetic
  depends on these numbers and must not be re-derived from the current ones.
\n