# W-5: view keys, watch-only wallets, scan cost, and what "light client" can honestly mean

**Status:** implemented and measured. **Date:** 2026-12-02.
**Code:** `radix_testnet/stealth.py` (`WatchKey`, `received_tag`, `decapsulation_key`,
`open_hint_with_key`), `radix_testnet/wallet.py` (`WatchOnlyWallet`, `WatchNote`,
`WatchOnlyAccount`, `Wallet.export_watch_key`, `Wallet.export_watch_only`).
**Tests:** `tests/test_testnet_watch_only.py` (15), measurement harness
`tests/bench_watch_only_scan.py`.

PLAN W-5 says: *"a watch-only wallet follows the chain without holding spend keys."* That is
true, and the sections below say exactly how far each claim goes: what a watch-only wallet is,
what it can and cannot compute, how the boundary is enforced rather than promised, what a scan
costs at realistic chain sizes, and why a light client is **not** reachable by this address
scheme. The scan measurements come from this machine and are reproducible with the committed
harness; they are not estimates.

---

## 1. What exists now, in one paragraph

`Wallet.export_watch_key(index)` returns a `stealth.WatchKey`: the account's **meta-address**
(spend public key `K`, tag image `T_K`, ML-KEM viewing public key) plus the **64-byte ML-KEM
viewing secret**, and nothing else. `Wallet.export_watch_only(indices)` returns a
`WatchOnlyWallet` over one or more of those. The watch-only wallet scans a chain exactly as the
full wallet does — same detection, same spent/unspent counts, same balance, compared field for
field in the tests — and every spending entry point on it raises `WatchOnlyError`. It is a
separate type, not a `Wallet` with a flag, and the export is one-way: there is no
`Wallet.from_watch_only`, and the exported object has no field that can hold the spend secret,
the one-time secret, or the seed.

## 2. How a watch-only wallet is created, and why not "from a view key alone"

The choice was between creating one from a viewing secret alone and exporting one from the full
wallet. **Export is the only honest option**, and the reason is in the scan itself.

Detection in this design is:

```
sender:    S, ct = Encaps(view_public)       P = K + A·XOF(S)       hint = seal(ct, S)
recipient: S = Decaps(view_secret, ct)       ours  iff  P == K + A·XOF(S)
```

The viewing secret opens the hint. But deciding that the opened hint belongs to a real note needs
`K`, the published spend public key, and reporting whether the note has been spent needs the
published tag image `T_K` (section 3). A viewing secret alone gives neither. Worse, "detection"
without the ownership check is **not detection**: anyone who knows the published viewing *public*
key (it is in every meta-address) can encapsulate to it and seal a hint onto an output they
create. A wallet that trusted a mere hint authentication would show a balance a hostile payer can
inflate — for free, apart from a transaction fee.

So the exported capability is the pair, `(meta-address, viewing secret)`. That is also what a
Monero "view key" means in practice: `(a, B)`, not `a` alone. The class is named `WatchKey`
rather than `ViewKey` for that reason.

Creation paths:

* `wallet.export_watch_key(index)` — one account, returns `stealth.WatchKey`;
* `wallet.export_watch_only(indices=(...))` — a `WatchOnlyWallet` over the chosen accounts
  (default: all of them), preserving the account indices so reports line up with the full
  wallet;
* `WatchKey.encode(parameters)` — a single text string (`gramw1…`, 5,099 characters at the default
  parameters) so a view key can be handed to another device or an accountant;
* `ST.WatchKey.parse(text)` / `WatchOnlyWallet.from_watch_keys(keys, parameters)` — the import
  side. A `WatchKey` whose viewing secret does not open its meta-address's viewing public key is
  refused at construction (`~0.24 ms` check), because a mismatched pair scans forever and finds
  nothing: the wrong-phrase failure W-6 exists to prevent, in a different disguise.

The account set is fixed at export time. That is a consequence, not a limitation to be worked
around later: deriving account 7 needs the seed, and holding the view key is exactly not holding
the seed.

The text format is **new and versioned separately** from the meta-address (`gramw1…`, its own
prefix, version byte and checksum domain). Bumping it invalidates watch-key texts of that format
and nothing else. **No persisted wallet format changed**: `wallet.keystore`, `wallet.mnemonic`,
`chain.json`, and the meta-address format are byte-identical to before W-5, so nothing already on
disk is invalidated.

## 3. The capability boundary: what is enforced, and how

The property is "a watch-only wallet cannot produce a signature, and its existence does not let
anyone else produce one". Three independent things enforce it, and the tests exercise all three.

### 3.1 Nothing spend-capable is in the object

A `WatchKey` holds a meta-address and a viewing secret. There is **no field** for `k`, for the
seed, or for the one-time secret `p = k + XOF(S)`, and the classes are `frozen`/`slots`
dataclasses, so no attribute can be attached later and no existing field can be replaced:

```python
watch.spend_secret = ...          # AttributeError  (WatchOnlyWallet is slots)
account.secret = ...              # AttributeError  (WatchOnlyAccount is slots)
watch.accounts[0].watch.meta = ...  # FrozenInstanceError (WatchKey is frozen+slots)
```

The full wallet's scan cache (`Wallet._detected`) stores the one-time secret `p` per received
note, because the full wallet will spend. The watch-only cache (`WatchOnlyWallet._seen`) stores
only `(account, tag)`; there is a separate class for it precisely so the spend secret cannot
arrive through the cache.

### 3.2 The type is not a `Wallet`, and cannot become one

`WatchOnlyWallet` does **not** subclass `Wallet`. Subclassing would inherit `build_spend`,
`build_replacement`, `_build_tagged_spend_for` and the prover seam, and "every inherited method
that spends raises" is a weaker promise than "the object cannot get the secret". There is no
constructor that accepts a `Wallet`, an `Account`, or an `OwnedNote`; `from_watch_keys` refuses
anything that is not a `stealth.WatchKey`, and `WatchOnlyWallet.__post_init__` refuses anything
that is not a `WatchOnlyAccount`.

The signing entry points exist on the watch-only type **only to refuse**, with a named error:

```python
watch.build_spend(...)        # WatchOnlyError: "this is a watch-only wallet, so it cannot build
                              # a spend: it holds the viewing capability ... and no spend key"
watch.build_replacement(...)  # WatchOnlyError
watch.cancel_spend(...)       # WatchOnlyError
```

They exist so a caller that treats a wallet uniformly gets a clear refusal instead of an
`AttributeError`; they cannot be satisfied by any argument, because the value the prover needs is
not in the object.

### 3.3 The algebra does not give it a witness

The strongest thing a watch key can compute about a note is the shift `delta = XOF(S)`, if it
opens the hint. That is not the note's secret:

```
note key      P = K + A·delta = A·(k + delta)          needs k
shift image   A·delta                                  computable by the watch key
P = A·delta?  no -- the difference is A·k = K, which is published
```

A ring signature made with `delta` as its witness verifies against the public key `A·delta`,
which is not a member of the ring (the ring contains `P`). So the only witness that opens the
note is `p = k + delta`, and `k` is absent.
`test_the_shift_a_watch_key_can_form_is_not_the_note_secret` asserts exactly this, with the real
`claim`/`spend_secret`/`tag` functions.

### 3.4 The test that matters: audit the data, not the names

The failure mode W-5 was told to avoid is the one that shipped once already: the old
`radix_core/candidate_b/lattice/stealth.meta_address` published the **secret spend key** under a
dict key named `"spend"`, and its test passed because it looked for a key literally named
`"secret"`. Checking `hasattr(watch, "sign")` is the same trap.

`test_the_exported_object_graph_contains_no_spend_secret` therefore walks **everything**
reachable from the watch-only wallet (dataclass fields, dict entries, list/tuple elements,
`__dict__` attributes) and fails on:

* any polynomial tuple equal to a spend secret `k` or a detected one-time secret `p` — whatever
  field holds it;
* any bytes value containing the seed, the phrase, or the encoding of a spend secret or one-time
  secret;
* any polynomial tuple that is **not** one of the known public values (an account's `K`, its tag
  image `T_K`, or a note's public key) — the "renamed field" catch;
* any `Wallet`, `Account` or `OwnedNote` instance at all.

The walker deliberately treats opaque ML-KEM key objects and the public parameters as leaves: the
first is the view key (the same kind of object the account already holds) and the second is shared
public protocol data (`A`, `A'`). Everything else is inspected by value.

## 4. What a watch-only wallet can and cannot do

| capability | watch-only wallet | why |
|---|---|---|
| find incoming one-time payments | **yes** | hint opens with the view key; ownership check with the published `K` |
| report spent / unspent counts and balance | **yes**, exact | a received note's tag is `T_K + A'·XOF(S)`, public arithmetic (`stealth.received_tag`); compared against `chain.spent_tags` |
| report a pre-C-8 plain note paid to its address | **yes** | that note's tag is `A'·k` = the published tag image `T_K` |
| follow new blocks | **yes** | same incremental scan as the full wallet; the cache makes already-seen outputs free |
| produce a signature / build, replace or cancel a spend | **no** | needs `p = k + XOF(S)`; `k` is absent and the type has no path to it |
| derive accounts it was not exported | **no** | that needs the seed |
| hide the wallet's incoming history from the holder | **no** | a view key is a scanning capability: `PRIVACY-MODEL.md` G3, the same leakage Monero accepts |

Two limitations worth stating rather than discovering later:

1. **Amounts are public** (C-1 open). A watch-only wallet sees values exactly as everyone sees
   them; this feature does not change amount privacy.
2. **Pending spends.** Both the full wallet and the watch-only wallet read `chain.spent_tags`, so
   while a spend is in the mempool the note still looks unspent; after it is mined the tag is spent
   and the balance drops. That is the same behaviour as the full wallet, and it is what makes
   replacement possible (PLAN W-8).

## 5. Scan cost: measured, and linear

Harness: `python tests/bench_watch_only_scan.py 5000 20000`. Each timing is the best of three
runs; CPython 3.12.10, depth 2, ring 1024, matrix rows 4, tag rows 1, 4 accounts, on the machine
that also runs this repository's test suite. The absolute numbers will move on other hardware;
the ratios and the linearity are the point.

### 5.1 The cheap filter, and one measured fix

Per hinted output, per account, before any lattice arithmetic:

| path | per call |
|---|---|
| `open_hint` (derive the ML-KEM key from its 64-byte seed on **every** call) | 0.242 ms |
| `open_hint_with_key` (key derived once per account, reused) | **0.070 ms** |
| saved per hinted output per account | 0.171 ms |

The seed-to-key derivation alone is **0.155 ms**, against 0.059 ms to decapsulate and 0.007 ms to
open the sealed hint. It was 71% of the filter cost. `Account.view_key()` now derives it once and
`Wallet._scan` / `WatchOnlyWallet._scan` call `open_hint_with_key`; the one-shot
`stealth.open_hint(view_secret, hint)` remains for callers that hold only a seed and is still the
form the stealth tests pin.

This is a measurement-driven change, not a guess: it was 71% of the filter's measured time, and
the scan now pays it once per account instead of once per (hinted output, account).

### 5.2 The two costs that are not the filter

| what | measured |
|---|---|
| a note that really is ours: one ownership check `A·delta` (52 ring multiplications) + one tag `T_K + A'·delta` (13) | ~0.17 s isolated (135 ms + 33 ms); 0.23 s/note in the 8-note end-to-end fixture on a loaded machine |
| a note with no hint (legacy plain output) | a tuple comparison |
| a malformed or foreign hint | decapsulation + failed AEAD open only; never lattice arithmetic |

These are cached per output id (`_seen`), so they are paid once per note, not once per scan. The
tag path is the same two operations the full wallet pays; the difference is only that the watch
key computes the tag from `T_K + A'·delta` instead of from `A'·p`.

### 5.3 Cold scan of a ledger, and linearity

Ledger: hinted outputs that are **not** ours — the realistic majority of any chain — so every one
is decapsulated once per account and none claim. 4 accounts.

| hinted outputs | cold scan | µs/output | decapsulations | warm rescan | warm µs/output |
|---|---|---|---|---|---|
| 5,000 | 1.87 s | 374 | 20,000 | 2 ms | 0.4 |
| 20,000 | 7.26 s | 363 | 80,000 | 8 ms | 0.4 |

**Linear**: 363 µs/output at 20,000 against 374 µs/output at 5,000 (ratio 0.97). The cost is
`hinted outputs × accounts × 0.070 ms` plus overhead; it does not drift with chain length, so the
extrapolation below is arithmetic rather than hope.

### 5.4 What the scan cache actually saves, and what it costs

Saves, exactly: a rescan of an unchanged ledger pays **0 decapsulations and 0 claim checks** and
walks the output map at 0.4 µs/output. Following 100 new hinted outputs after a 20,000-output
ledger is already cached costs 59 ms (400 decapsulations, 0 claims) — the cache makes every old
output free and the new ones cost the filter they always cost.

Costs, exactly: one cache entry per hinted output **ever seen**, retained for the process
lifetime, including the negative entries (a hinted output that is not ours). Measured shallow
size: **94 bytes/entry**.

| chain | cache entries | retained |
|---|---|---|
| 1 month at the high end of D7 | 780,000 | ~74 MB |
| 1 year at the low end | 4,380,000 | ~414 MB |
| 1 year at the high end | 9,490,000 | ~897 MB |

That is the honest finding: the cache is what makes *following* cheap, and it is unbounded in the
process's lifetime. The obvious next step is a scan cursor anchored at a finalised height, which
would remove the negative entries and the per-scan walk; the cache would then hold only the
wallet's own notes. It is not implemented here because a cursor is only safe if it is invalidated
correctly on reorg and when a new account is added, and that is a correctness conversation of its
own (the current cache is safe across reorgs for a reason worth keeping: an output id is
`SHA256(Output.encode())`, so the same id always means the same output bytes).

### 5.5 Extrapolation to a chain at the documented throughput

Inputs (`docs/DECISIONS.md` D7, `docs/S-8-CAPACITY.md`): 6,000–13,000 transactions/day, 2 outputs
per transaction (the documented 2-in/2-out shape; both are hinted). That is 12,000–26,000 hinted
outputs/day, **4.4M–9.5M per year**. Cold scan is a **fresh sync from an empty cache** with 4
accounts; warm rescan is following an already-scanned ledger.

| chain | cold scan, this build | cold scan, before the W-5 key cache | warm rescan |
|---|---|---|---|
| 1 month (high end): 780,000 outputs | 4.7 min | 13.6 min | 0.01 min |
| 1 year (low end): 4,380,000 outputs | 26.5 min | 76.5 min | 0.03 min |
| 1 year (high end): 9,490,000 outputs | 57.5 min | 165.8 min | 0.06 min |

So: **the scan is linear and slow for the one operation that is unavoidable — the first pass over
the ledger.** The W-5 key cache cuts it by ~2.9x. A one-account wallet divides these by four. A
phone is 3–5x slower again (`PERFORMANCE.md`'s factor), i.e. a year-chain first scan is hours.
Following the chain after that is cheap: a 120 s block with 2 transactions is ~2 ms of filter, and
even a nine-million-output ledger walk is ~4 s of dict iteration per block (~3% of the block
interval) with the cache.

**This is why "just optimise the scan" is the wrong first move.** The per-output cost is already
one KEM decapsulation; the only way to remove it is a different address scheme or a different
data-availability model — which is the light-client question.

## 6. Light-client mode: not honestly reachable for detection

The question is whether the chain can be followed **without the full ledger**. Separating the two
things a "light client" might mean:

### 6.1 Headers/finality: feasible, and irrelevant to W-5

The chain is proof-of-work with most-work fork choice plus signed checkpoints (`checkpoint.py`,
S-7), and a header is a few hundred bytes. A client could follow headers, check work and
checkpoint signatures, and know the chain's *tip and finality* without any ledger. But it would
learn nothing about its own payments: headers commit to a transaction root, not to outputs, and
this node serves no note data to a party that has not downloaded the ledger (`/api/blocks` returns
height/hash/nonce/tx-count/timestamp; the explorer's `NEVER_SERVED` policy explicitly excludes
note keys, hints and amounts). Header-only mode is a finality feature, not a wallet feature, and
it would not satisfy W-5's done-when. It is **not built**, and calling it "light-client mode"
would be a name with nothing behind it.

### 6.2 Note detection: the three honest options, and why none is built

Detection requires testing the viewing secret against **every output's hint**. There is no
shortcut in the current scheme:

1. **Download the output set.** That is the ledger — outputs are never pruned because ring decoys
   need old keys. A full pass costs the numbers in §5.5, and a light client that downloads all
   outputs has downloaded the thing it was trying to avoid. Today this is exactly what a
   watch-only wallet does, and honestly: it *follows* a node's chain; it does not lighten it.
2. **A server-side view.** Hand the view key to a scanning service and it returns "your outputs".
   This is the only *cheap* answer, and it is a privacy break of the kind the model already names:
   a view key identifies and links every payment the wallet has ever received or will receive
   (`PRIVACY-MODEL.md` G3). The service sees the wallet's whole history, and the user's `gramw1…`
   capability lives on someone else's disk. It would make the watch-only wallet's boundary
   irrelevant — the view key *is* the scanning capability — so it is not the watch-only feature
   this document describes.
3. **A different address scheme.** To test a candidate set smaller than "all outputs", the
   recipient must be able to derive a **public filter** that a server or a compact index can be
   queried by without revealing the view key: a view tag / fuzzy message detection, or a
   notification protocol (payment codes, PIR). Monero's one-byte view tag is a bandwidth filter,
   not a light client — the wallet still downloads all outputs — and a real light client needs a
   queryable index with a privacy argument. That is an address-scheme change plus a new serving
   path, with its own leakage analysis; it is not a wallet change, and it is not built.

**Conclusion, stated rather than dressed up:** light-client mode for note detection is **not
reachable** without either (a) downloading all outputs (what this feature does, on top of a node's
ledger), or (b) a server-side view that discloses the view key to a third party, or (c) a
different address scheme with a public filter. What W-5 delivers is a watch-only wallet that
follows the chain a node already holds **without the spend secret** — not a light client, and this
document will not call it one.

## 7. What was not done (and what it would need)

| item | why not | what it needs |
|---|---|---|
| CLI commands | `cli.py` is outside this task's write scope (another agent holds it) | `wallet --export-watch-key [--account N]` printing the `gramw1…` text; `wallet watch` (or `--watch-only <key-or-file>`) unlocking a watch-only view with `status`/`balance`/`notes`; the same teardown for the keystore-bound passphrase path |
| node integration | `node.py` is outside this task's write scope | a node option to run a watch-only view alongside (or instead of) its spend-capable wallet, or a loopback RPC that reports the watch-only wallet's own view; note the explorer/A-2 policy deliberately refuses to serve notes and hints over RPC, so this is the node's own view, not a public endpoint |
| persistence of a watch-only wallet | the keystore's opaque-secret envelope is bounded at 1 KiB; a 4-account watch package is ~20 KiB of text, and storing the view secret in plaintext would repeat the W-3 mistake | raise the envelope's opaque-secret bound (or add a new KDF-profile payload type) and seal the same JSON a `WatchKey.encode` round trip produces; nothing on disk is invalidated in the meantime because nothing was written |
| a scan cursor | safety on reorg and on account addition is a separate correctness question (see §5.4) | a cursor anchored at a finalised height, invalidated by tip-hash change, with the memory numbers above re-measured |
| per-account view keys | each account has its own view key, so the filter is `accounts` decapsulations per hinted output. One wallet-wide view key would cut it to 1 | an address-scheme change: the meta-address would carry a wallet-wide viewing key. Not done; the cost is measured rather than hidden (divide §5.5 by the number of accounts) |
| encrypted watch-key text | the `gramw1…` string *is* the capability | an operator-facing way to store it under the keystore (same item as persistence) |
| a real light client | §6 | a public filter in the address scheme, or PIR/notification, plus a serving path |

Reported, not worked around: none of the above required a change to `node.py`/`cli.py` to make the
W-5 done-when true, and none of them is described as finished here.

## 8. Evidence index

| claim | evidence |
|---|---|
| a watch-only wallet follows the chain without the spend secret | `tests/test_testnet_watch_only.py::test_the_watch_only_report_is_identical_to_the_full_wallets`, `…::test_the_watch_only_wallet_finds_incoming_one_time_payments`, `…::test_the_watch_only_wallet_reports_spent_notes_exactly` |
| it cannot sign, and no renamed field changes that | `…::test_the_watch_only_wallet_refuses_every_spending_entry_point`, `…::test_the_watch_key_is_closed_so_a_secret_cannot_be_attached_later`, `…::test_the_exported_object_graph_contains_no_spend_secret`, `…::test_the_shift_a_watch_key_can_form_is_not_the_note_secret` |
| the export is a capability, not a copy | `…::test_a_watch_key_for_the_wrong_view_secret_is_refused` (pairing), `…::test_a_wrong_watch_key_sees_nothing_and_pays_no_lattice_arithmetic`, `…::test_the_watch_only_account_set_is_fixed_and_indices_are_preserved` |
| the text format | `…::test_the_watch_key_text_round_trips_and_carries_no_spend_key`; the type and checksums are `stealth.WatchKey.encode`/`parse` |
| measured scan cost and cache | `tests/bench_watch_only_scan.py`, printed tables in §5 |
| the filter fix is measured, not guessed | §5.1 and `stealth.decapsulation_key`'s docstring |
