# Gram

**A private payment system built to survive quantum computers. Research prototype — no value, not audited, not a
currency.**

> [!WARNING]
> Nothing here should be used to store or send real money. It has not been professionally audited, and a launch
> locks itself closed until it has been. There is no coin to buy and no network to join.

---

## What this is, in plain words

Most private cryptocurrencies (Monero, for example) hide who sent what. They rely on **elliptic-curve cryptography**,
and a large enough quantum computer would break that — not in a decade of guessing, but quickly.

Gram is the same idea built on **lattice cryptography** instead, which has no known fast quantum attack. When you
spend, your transaction proves *"I own one of 1,024 keys"* without revealing **which** one in the signature itself.

> [!IMPORTANT]
> **The anti-inflation fix is in, and it has not been reviewed by a cryptographer.**
>
> Yesterday this page said the value binding was broken: an attacker could plant a key and declare any value,
> with a genuine proof the real verifier and chain accepted. It was reproduced — 999,999,999 atoms minted from a
> 1-atom note. It is **fixed**: the proved matrix now has an identically-zero row, every ring member carries a
> value class on it, and a key the ledger does not record at the declared value has no witness at all. The
> forgery no longer builds or verifies, and the honest path still works end to end.
>
> What is *not* yet true, stated as plainly: a cryptographer has not reviewed the fix, and the **effective
> anonymity set is much smaller than 1,024** ([why](docs/ANONYMITY.md)). The break itself is kept as the record
> of what happened ([the review](docs/VALUE-BINDING-REVIEW.md), [the corrected status](STATUS.md)).

## Confidential amounts and the anonymity gap: designed, reviewed, not proven

Owner decision **D15** (2026-12-04) set the direction: hide amounts, and stop the `1,024 -> n_V` collapse by
building rings over keys only with value-blind decoys. That programme is a **paper design**; an independent
cryptographer reviewed it on 2026-12-04 and the result is on the table, not buried:

- The decisive problem is **A11**: the value-binding step divides an extracted coin opening by the challenge
  difference `c*`, whose size exceeds the entire stated CB-1 margin, so the reduction does not close at these
  parameters. [The analysis](docs/CONFIDENTIAL-V2-A11-ANALYSIS.md) names four repair routes; choosing one is
  an owner decision, not a patch.
- The pad choice `rho_tilde = rho_iota` would reveal the index; freshness is now a normative **wallet rule**
  (the canonical zero-component leak also has a cheap, index-blind verifier check — toy-tested, recommended but
  not yet a consensus rule; [pad rule](docs/CONFIDENTIAL-V2-PAD-RULE.md)).
- The A6 alpha-slot argument was not actually written; the draft's own arithmetic does **not** support a
  `2^-120` claim ([ALPHA-SLOTS-V2](docs/ALPHA-SLOTS-V2.md)).
- The mint/fork rules are fixed where the review proved them wrong; the composition is now specified
  ([A9](docs/CONFIDENTIAL-V2-A9-COMPOSITION.md)).

**AI-only experiment (2026-12-04):** owner-authorised and explicitly labelled — the AI takes every role and
builds the mainnet-candidate package itself ([contract](docs/EXPERIMENT-AI-ONLY.md)). It is **not** a
third-party audit, legal advice, a real ceremony or a security guarantee; no token is sold and no value is
created. Claim upgrades require decisions D21/D22.

**Published claim level under the experiment (D21, 2026-12-04):** *at least 121-bit soundness for the shipped
P0-1b value binding under assumptions A1–A7, bounded by the F1 knowledge-error floor (≈2^-120.6; the 121–124-bit
band, **not 128**). The estimator's 2^158.0 / 2^153.9 figures are generic-attack prices with a ±15-bit band, not a
security level. Amounts are public; the effective sender anonymity set is n_V, not 1,024; no confidentiality
claim is made. This is unaudited.* AI role-play experiment — no human/independent review, no third-party audit,
no security guarantee. Claims above this level are prohibited until a real independent review (C-3).

A **second independent review** then attacked the remediation itself and recommended **pausing the claim
track**: E7 was the wrong canonical-output equation, the A6 budget is ≈2^-119.5 (no 2^-120), the tree had not
converged on one statement, and the A11 exactness gap is structural. Those mechanical findings are being
fixed; the route decision **D17** is now signed as option (b) — route (i) continues as an explicitly unclaimed
prototype, with the scaled-down CB-1 experiment and C-2 pricing as the prerequisites for any future claim
decision (`docs/DECISIONS.md` D17). The prerequisites are now done: the scaled CB-1 experiment neither
falsifies nor supports CB-1 at V2, and the C-1 mask's generic-SIS estimate is 2^122.06 classical (5.9 bits below
2^128), so route (i) cannot claim 128 bits and continues only as an unclaimed prototype; route (ii) is being
costed next. **That costing is done (D19): route (ii) is costed and not chosen** — it cannot support a
128-bit claim on today's evidence, so the V2 claim track is stopped; route (i) remains an explicitly unclaimed
prototype and no confidentiality/anonymity claim is made. Record:
[round 2](docs/AUDITS/2026-12-04-confidential-v2-design-review-round2.md).

**No confidentiality or anonymity claim is made.** The shipped software still has public amounts and the
small effective anonymity set described below. The full record is
[the reviews](docs/AUDITS/2026-12-04-confidential-v2-design-review.md); the programme is
[CONFIDENTIAL-V2](docs/CONFIDENTIAL-V2.md).

Your recipient's address is a fresh one every time, so two payments to the same person cannot be linked. A repeat
spend is detectable from its tag without revealing who spent it.

The hard part is not the privacy. The hard part is making that proof small and fast enough to run on a laptop.

## What works today

| | |
|---|---|
| **Private spends** | Partly — ring size is 1,024 and recipients are unlinkable, but **the effective anonymity set is the number of ring members whose note holds the declared value**, which is public. For an amount only one key holds, that is 1. See [Anonymity](docs/ANONYMITY.md) |
| **Cannot be forged** | **Yes, given the scheme's own extraction theorem** — the proved matrix has a zero row and every ring member carries a value class on it, so a key the ledger does not record at the declared value has no witness. The forgery that this row documented yesterday no longer builds or verifies. **The construction has not been reviewed by a cryptographer.** See [`docs/VALUE-BINDING.md`](docs/VALUE-BINDING.md) and [`docs/REVIEWS-2026-12-03.md`](docs/REVIEWS-2026-12-03.md) |
| **Quantum-safe** | Yes — module-SIS/module-LWE lattices; no elliptic curves anywhere in the proof |
| **Speed** | **228 ms to prove, 60 ms to verify** (Rust, measured); ~2 s total for a 2-input spend |
| **Runs on** | Windows, macOS, Linux desktop app with a wallet UI, or a command line |
| **Tested** | 2,600+ collected checks, plus independent implementations of the hashing, wire and consensus-arithmetic layers |

Two implementations exist — one in Python (readable, slow, the reference) and one in Rust (fast). **Each verifies the
other's proofs.** That cross-check has caught real bugs that neither implementation's own tests found.

## Install and run

You need **Python 3.11+**. **Rust is optional**: the reference prover is pure Python and is used when the Rust
backend is not built; the Rust backend is the fast path. From a clean checkout:

```powershell
git clone https://github.com/xhimnijx/Gram.git
cd Gram
python -m venv .venv
python -m pip install -e ".[test]"
gram doctor
gram node
```

`gram doctor` checks the Python version, install integrity, data-directory writability, the HTTP/P2P ports and which
prover backend is available before anything starts. `gram node` starts a local node with a **new random wallet** and
serves it at **<http://127.0.0.1:8642/>**; `gram wallet` lists accounts, balances and addresses, `gram status` reports
chain state. The genesis allocation is burned, so the first coins come from mining: with the node running,
`gram miner` mines consensus-valid coinbase-only blocks on testnet/devnet when the mempool is empty, and the reward
matures after 100 blocks (hours at the 120 s target; `--no-empty` refuses coinbase-only mining). Back up the wallet —
the encrypted keystore plus passphrase, or the phrase printed once with `--print-phrase` on the first start. The
first send takes about two to three minutes with the reference prover; the Rust backend brings proving to about 0.23 s and
verification to about 0.06 s — build instructions are in [`TESTNET.md`](TESTNET.md).

That is the local path. Prefer a window? The three desktop applications — `gram-wallet`, `gram-node` and
`gram-miner` — are the same engine each with its own window and data directory; build or install them as described in
[`INSTALL.md`](INSTALL.md) §3.4 and [`docs/DESKTOP.md`](docs/DESKTOP.md). Everything else is documented: the wheel,
`pipx`, the hardened systemd service and Docker, with checksums, upgrade and uninstall, are in
[`INSTALL.md`](INSTALL.md); running a node for others is [`OPERATORS.md`](OPERATORS.md); the package for a reviewing
cryptographer is [`CRYPTOGRAPHER-GUIDE.md`](CRYPTOGRAPHER-GUIDE.md). **There are no prebuilt downloads at the moment**
— the one earlier release was withdrawn after a consensus hard fork that changed the protocol version and every block
hash, so those binaries are refused by a current node.

## What it does not do yet

Being precise about this is most of the point of the project, so it is not buried at the bottom of a document:

- **Not audited.** Two informal reviews found four real defects. That is not an audit. A professional review is the
  single outstanding item.
- **Amounts are public.** Hiding the *value* of a transaction does not work at these parameters — it was
  investigated and the reason is in [`docs/DECISIONS.md`](docs/DECISIONS.md) D9. Hiding who paid whom does work.
- **No security level may be claimed — but the estimator HAS been run.** The binding relation prices at
  **2^153.9** under the classical ADPS16 cost model (2^179.5 under MATZOV), reproduced to the bit and committed in
  [`docs/vectors/estimator-sis.json`](docs/vectors/estimator-sis.json); see [`docs/ESTIMATOR.md`](docs/ESTIMATOR.md).
  What that does **not** give is a security level: the estimator prices a **generic** attack on an unstructured
  lattice, and this scheme is a *module* lattice over a deliberately partially-split ring, which carries more
  structure than the estimator models. The number is a band, not a claim, and closing that gap is C-17.
- **The value-binding construction is new and unreviewed.** Everything else here is a careful transcription of a
  published scheme. That one piece is original to this project and needs a cryptographer.
- **The launch is gated.** `RADIX_NETWORK=mainnet` makes the node refuse to start unless the launch gate is open,
  and it is not. That is deliberate.

## Where to read more

Start with these, in this order:

1. [`PLAIN-ENGLISH.md`](PLAIN-ENGLISH.md) — the same story with even less jargon
2. [`STATUS.md`](STATUS.md) — dated, honest: what works, what broke, what the numbers are
3. [`vault/`](vault/) — the full explanation, from A-Level maths upwards
4. [`PLAN.md`](PLAN.md) — every task, what is done and what is blocked on what

Everything else is linked from [`docs/README.md`](docs/README.md).

## Naming

The project is **Gram**; the repository is [`xhimnijx/Gram`](https://github.com/xhimnijx/Gram). Some internal
names were deliberately not renamed: the Python packages are still `radix_core` and `radix_testnet`, environment
variables are still `RADIX_*`, and the wire format still carries `radix` domain-separation tags and the
`radix-testnet-v1` network magic. Those names are load-bearing — they appear inside hashes and on the wire, so
renaming them would invalidate every proof, signature and address checksum — which is why the public identity
changed and the package layout and wire format did not. See [`docs/NAMING.md`](docs/NAMING.md) for what changed,
what stayed, and the complete inventory of remaining `radix` identifiers.

## Contributing

**A review is worth more than code.** The most useful single thing anyone could do is look hard at the
class-row value binding in [`docs/SOUNDNESS-PROOFS.md`](docs/SOUNDNESS-PROOFS.md). For an audit firm or an
independent cryptographer, [`AUDIT-BRIEF.md`](AUDIT-BRIEF.md) is the one document to send with the repository, and
[`CRYPTOGRAPHER-GUIDE.md`](CRYPTOGRAPHER-GUIDE.md) is the companion package: what to run, what to verify, what is
unproven, how to attack it and how to report. See also [`CONTRIBUTING.md`](CONTRIBUTING.md).

## Licence

MIT. No warranty, not fit for any purpose, do not use it to move money.
