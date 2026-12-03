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

> [!CAUTION]
> **The anti-inflation part is currently broken.** The mechanism that was meant to bind a spend to the value of the
> note it spends does not work: an attacker can plant a key they control and declare any value. The privacy properties
> are unaffected; the money is not. This is documented, reproduced by a test, and *not* hidden — see
> [`docs/VALUE-BINDING-REVIEW.md`](docs/VALUE-BINDING-REVIEW.md). Your recipient's address
is a fresh one every time, so two payments to the same person cannot be linked. A repeat spend is detectable without
learning who you are.

The hard part is not the privacy. The hard part is making that proof small and fast enough to run on a laptop.

## What works today

| | |
|---|---|
| **Private spends** | Partly — ring size is 1,024 and recipients are unlinkable, but **the effective anonymity set is the number of ring members whose note holds the declared value**, which is public. For an amount only one key holds, that is 1. See [Anonymity](docs/ANONYMITY.md) |
| **Cannot be forged** | **NO — this is broken.** A spend can declare any value against a key the attacker plants in the ring pool, with a genuine proof the real verifier and chain accept. See [`docs/VALUE-BINDING-REVIEW.md`](docs/VALUE-BINDING-REVIEW.md) and [`tests/test_known_broken_value_binding.py`](tests/test_known_broken_value_binding.py) |
| **Quantum-safe** | Yes — module-SIS/module-LWE lattices; no elliptic curves anywhere in the proof |
| **Speed** | **228 ms to prove, 60 ms to verify** (Rust, measured); ~2 s total for a 2-input spend |
| **Runs on** | Windows, macOS, Linux desktop app with a wallet UI, or a command line |
| **Tested** | 2,300+ automated tests, plus two independent implementations that cross-check each other |

Two implementations exist — one in Python (readable, slow, the reference) and one in Rust (fast). **Each verifies the
other's proofs.** That cross-check has caught real bugs that neither implementation's own tests found.

## Try it

**There are no prebuilt downloads at the moment.** The one earlier release was withdrawn: it was built before a
consensus hard fork that changed the protocol version and every block hash, so those binaries are refused by a current
node. Build from source instead — it is one command:

```powershell
git clone https://github.com/xhimnijx/Gram.git
cd Gram
python -m pip install -e .
python -m radix_testnet
```

That starts a single node on your machine and opens the wallet. You need Python 3.12+. The first send takes a minute
or two with the reference backend; the Rust backend brings it to about two seconds, and the build instructions are in
[`TESTNET.md`](TESTNET.md).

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

**A review is worth more than code.** The most useful single thing anyone could do is look hard at
`docs/VALUE-BINDING.md`. See [`CONTRIBUTING.md`](CONTRIBUTING.md).

## Licence

MIT. No warranty, not fit for any purpose, do not use it to move money.
