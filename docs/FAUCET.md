# The testnet faucet (PLAN A-6)

> **TESTNET ONLY - NO VALUE - NO SECURITY CLAIM.** Everything below is for a valueless research
> testnet. The faucet is a chain-funding primitive: if you enable it on anything that matters you
> have published a way to spend that chain's coins.

## 1. Why it exists

The shipped genesis is **burned** (`docs/GENESIS.md`): it pays keys derived by hash-to-key, for
which no secret exists, and `Node.mine` refuses an empty mempool. A fresh node therefore has zero
spendable coins and no API path to a first one. Before this faucet, every quickstart needed a
special harness that re-wrote genesis — which is a test fixture, not a product.

The faucet closes that gap: a developer asks a funded faucet for coins to their address and gets a
**real, confirmed on-chain payment**. The node's own wallet is *not* a faucet (the `status.faucet`
field is a historical name; see `docs/GENESIS.md`); the faucet is an opt-in service that spends
from a separate funded wallet.

## 2. Where the coins come from — and why this funding model

Three funding models were considered; this implementation is **(a) a pre-funded wallet whose phrase
the operator supplies**, and the shipped burned genesis is untouched.

| Model | Verdict |
|---|---|
| **(a) pre-funded source wallet** (chosen) | The operator funds a wallet with testnet coins and gives the faucet its phrase. The shipped genesis stays burned; the faucet can only spend what it was funded with. |
| (b) mining in the background to accumulate | **Rejected on evidence.** A coinbase reward cannot be spent for `COINBASE_MATURITY = 100` blocks. A tag belongs to a key (`docs/COIN-SELECTION.md` §3), so many rewards paid to one key are one claimable note, not a balance. And an empty-mempool miner mining quickly drives the LWMA target to `MIN_TARGET` in ~20 blocks, so "just mine until there are coins" yields one small note after hundreds of blocks and cannot fund a faucet. |
| (c) a genesis allocation for the faucet on devnet | **Rejected as weakening the design.** `docs/GENESIS.md` says the burn must be unconditional in anything shipped; this build also has no devnet network identity to gate a shipped spendable genesis on (address prefixes and the signed-message network magic are compile-time testnet). A flag that turns a genesis allocation into spendable coins is one configuration line away from being pointed at a network that matters. |

So: the faucet holds a **separate wallet** (recommended), or explicitly the node's own wallet for a
dedicated faucet node, and it can only ever spend the coins in it. It never mints.

**How to fund it for real.** On a live testnet, pay the faucet wallet from a wallet that already
holds coins (the operator's mined/funded wallet): send a payment to the faucet's **meta-address**,
which `GET /api/faucet` publishes as `source.full_address`. Use a meta-address payment (not a
plain address) so the deposit is a one-time-addressed note; the first spend of a static key is
one-shot, while one-time notes remain spendable through change. Mining directly to the faucet key
is not a funding strategy for the reason in the table above.

A fresh, isolated chain has no coins anywhere, and the faucet cannot conjure them from the burned
genesis. For a disposable local chain the existing development launcher
(`sdk/python/examples/dev_node.py`) still creates a funded chain; the faucet is for a network that
already has coins. That is the honest boundary of funding model (a).

## 3. Enabling it

The faucet is **opt-in by file and refused by network**. Put `faucet.json` in the node's data
directory:

```json
{
  "enabled": true,
  "source_phrase_file": "faucet-phrase.txt",
  "payout_atoms": 1000,
  "fee_atoms": 1,
  "budget_atoms": 100000,
  "budget_window_seconds": 86400,
  "per_ip_requests": 3,
  "per_ip_window_seconds": 3600,
  "per_address_cooldown_seconds": 86400,
  "auto_mine": true
}
```

| Key | Default | Meaning |
|---|---|---|
| `enabled` | — (required) | `true` turns the faucet on; `false` is a deliberate “off” that still validates the file. |
| `source_phrase_file` | — | A mnemonic phrase file for the funded faucet wallet (relative to the data directory or absolute). **A secret**; `chmod 600`. |
| `use_node_wallet` | `false` | Use the node's own wallet as the source instead. Only sensible on a **dedicated faucet node**; exactly one of this and `source_phrase_file` must be set. |
| `payout_atoms` | `1000` | The fixed payout. Not caller-selectable. |
| `fee_atoms` | `1` | The fee the payout pays. |
| `budget_atoms` | `100000` | The cap on what the whole faucet can pay per `budget_window_seconds`. |
| `budget_window_seconds` | `86400` | Budget window (one day). The counter is **persisted**, so a restart does not refill it. |
| `per_ip_requests` | `3` | Requests allowed from one IP per `per_ip_window_seconds` (in memory; a restart forgets it). |
| `per_ip_window_seconds` | `3600` | The per-IP window. |
| `per_address_cooldown_seconds` | `86400` | How long one address must wait between payouts (`0` disables). A speed bump, **not** an identity check. |
| `auto_mine` | `true` | After submitting a payout, mine a block on this node so the payment confirms immediately. Set `false` if a separate miner will include it. |

Unknown keys, wrong types and half-written policies **refuse to start** — a typo in a limit must
not silently dissolve it. A malformed `faucet.json`, an unreadable source phrase, or a corrupt
`faucet-state.json` is a startup `StateError` that names the file.

### The network gate

The service refuses to run unless `radix_core.candidate_b.lattice.spend.NETWORK_MAGIC` names
**testnet or devnet** — the only network identity this build actually has. The check runs at
startup (the node refuses to start) and again on **every request** (a `403 not_testnet`), so a
faucet cannot keep serving after the build changes network. It is never reachable by accident on a
network that matters.

### The source phrase file

* It is a plain mnemonic phrase file (the same words `wallet --restore` takes; the wallet-file form
  that records a derivation version is also accepted).
* On POSIX the node refuses a file readable by group or other users; on Windows, ACLs are the
  operator's job, exactly as for the RPC token.
* Prefer a **dedicated faucet wallet** (`source_phrase_file`) over the node's own wallet. A public
  faucet can then be drained without touching anything else the node holds.

### Recommended deployment

1. Create a dedicated faucet wallet (for example in a throwaway data directory), note its phrase,
   and save it as `faucet-phrase.txt` (`chmod 600`) in the faucet node's data directory.
2. Fund it by sending testnet coins to `source.full_address` (see §2).
3. Write `faucet.json` with a budget you are willing to lose, and start the node:

   ```powershell
   python -m radix_testnet.cli node --data-dir .radix-faucet --host 0.0.0.0 --port 8642
   ```

   The startup output prints `TESTNET FAUCET ENABLED at /api/faucet …` and the log records
   `faucet.enabled` (level `warn`) and `faucet.listening` with `public: true` when the bind is not
   loopback.
4. Publish `http://<host>:<port>/api/faucet` to developers. A TLS-terminating proxy may forward it,
   but it must rewrite `Host` to the node's bound address (the `/api` surface has a DNS-rebinding
   Host rule; `/rpc/v1` is the token-authenticated surface and is unaffected).
5. Fund/watch `GET /api/faucet` — it publishes the source balance and the remaining budget.

Do **not** enable the faucet on a node whose wallet holds anything you care about, and do not
expose `/api/send`: a faucet is a narrow, budgeted payout route; `/api/send` is not (`PLAN A-2`).

## 4. Using it

### CLI

```powershell
# what does this faucet pay, and what is left?
python -m radix_testnet.cli --url http://127.0.0.1:8642 faucet

# request the fixed payout to a full gramm1... meta-address
python -m radix_testnet.cli --url http://127.0.0.1:8642 faucet --to gramm1...
```

The CLI prints `paid 1000 atoms (fee 1) to gramm1...`, the txid, and either
`confirmed   block N (1 confirmation(s))` (with `auto_mine`) or `pending`.

### HTTP

`GET /api/faucet` — policy, source, budget, and the honest limits. No authentication: the route is
deliberately reachable from another machine, which is why it is a fixed payout rather than a spend
route.

`POST /api/faucet` — body is exactly one field:

```json
{"address": "gramm1..."}
```

```json
{
  "address": "gramm1...",
  "amount": 1000,
  "fee": 1,
  "id": "1f3c0b2a4d5e6f70",
  "txid": "1f3c…",
  "height": 12,
  "confirmed": true,
  "confirmations": 1,
  "testnet_only": true,
  "warning": "TESTNET FAUCET - NO VALUE. The payment is public on chain; mine a block (`mine`) if it is not confirmed yet.",
  "limits": {"per_ip_remaining": 2, "budget_remaining_atoms": 99000}
}
```

`confirmed` is true only when `auto_mine` mined the block and the payout is in it; otherwise
`height` is `null` and the payment is pending. A successful request is a **real transaction**
(signed by the source wallet, verified on admission) and costs one proof — about 0.5–2 s with the
Rust prover, 1–2 minutes with the Python oracle — plus, with `auto_mine`, one block. Requests are
**serialised**: a second request waits behind the first one's proof and block, because two spends
from the same source note at the same time would race the chain's pending-tag rule.

### Error codes

| HTTP | `code` | Meaning | Retry? |
|---|---|---|---|
| 400 | `invalid_address` | missing/invalid address, or the short display id was used | no — fix the address |
| 400 | *(none — legacy `{"error": "..."}`)* | a body field other than `address` was sent | no |
| 403 | `not_testnet` | this build does not sign for testnet/devnet, so the service refuses | no |
| 404 | *(none — legacy `{"error": "..."}`)* | no `faucet.json` with `enabled: true` on this node | no |
| 429 | `rate_limited` | per-IP window exhausted | after `Retry-After` |
| 429 | `address_cooldown` | this address was paid recently | after `Retry-After`; a fresh address is not blocked |
| 503 | `budget_exhausted` | the window budget is spent | after `Retry-After` (window reset) |
| 503 | `empty` | the source wallet has no spendable note | operator must fund it |
| 503 | `pending` | a previous payout is still pending (`auto_mine: false`) | after it is mined |

`Retry-After` is present on the 429/503 cases where a wait is meaningful. A `429`/`503` refusal
still consumed a per-IP request slot: every request counts, including one that then fails address
validation.

## 5. What actually limits it — and what does not

The faucet is a valueless testnet service. It is **not** abuse-proof, and pretending otherwise
would be the defect. The limits are, in order of realness:

1. **The windows budget, persisted.** `budget_atoms` per `budget_window_seconds` is the actual cap
   on damage: a drain can spend at most that much per window. The counter lives in
   `faucet-state.json`, so restarting the node does not refill it. Deleting that file (or raising
   the budget) is an explicit operator act.
2. **The source wallet's balance.** The hard stop: when the faucet is empty, payouts fail with
   `503 empty`. Refilling it is a payment to its meta-address.
3. **Per-IP request windows (in memory).** Stops one client from looping; resets on restart. A
   caller with many IPs (or one behind a proxy pool) is not meaningfully limited.
4. **Per-address cooldown (in memory, default one day).** Stops accidental double-clicks and one
   address being farmed, and it is trivially bypassed: **an address is a free generated key**. It
   is not an identity check and must not be described as one.

What it does **not** stop, stated plainly:

* a caller with many IPs and many generated addresses can spend the **entire window budget**;
* there is no identity, captcha, proof-of-work or account system — one person can take everything
  the budget allows;
* a restart forgets the per-IP and per-address tables (the budget window and the total are
  persisted);
* the chain is public: every payout amount and recipient address is visible (amounts are public
  on this revision — `DECISIONS.md` D9), so "who drained it" is answerable after the fact but
  "prevent it" is not;
* an operator who refills it while it is public will have it drained again.

If you need more than that, the honest options are external to this module: put the faucet behind
an authenticating gateway (e.g. only registered developers get a token), add a captcha at the
proxy, or raise the budget only when you are watching it. None of those is implemented here, and
none of them makes the chain valuable.

## 6. Files and code

| Path | What it is |
|---|---|
| `<data_dir>/faucet.json` | the policy (absent/`enabled: false` = no faucet) |
| `<data_dir>/faucet-state.json` | persisted budget counters (`STATE_VERSION = 1`; corrupt/unknown versions refuse to start) |
| `radix_testnet/faucet.py` | `FaucetConfig`, `Faucet`, the network gate, the source loader |
| `radix_testnet/node.py` | `Node.testnet_faucet`, `Node.send_from`, `/api/faucet`, `RPC_ENDPOINTS` entry |
| `radix_testnet/cli.py` | the `faucet` command |
| `tests/test_testnet_faucet.py` | the policy, the limits, the network refusal, and the end-to-end first session |

The payout uses the **same** `Node.send_from` as `/api/send`, so it is a real tagged ring signature
and a real block, not a credit. The route is deliberately not in `SIGNING_ROUTES` (the A-2
loopback-only set): a public faucet cannot be loopback-only, so its safety comes from the funded
separate source, the fixed payout and the budget instead of from the bind rule. That substitution
is named in `node.py` beside `SIGNING_ROUTES` and is not a loophole in A-2 — `/api/send` and
`/api/replace` keep their loopback rule unchanged.

## 7. Operational checklist

* `faucet-phrase.txt` is 0600, not in a backup you would not trust with a wallet, and it is a
  **dedicated** faucet wallet.
* `faucet.json` has an explicit budget you are willing to lose; `GET /api/faucet` reports the
  remaining budget and the source balance.
* Watch `node.log` for `faucet.paid`, `faucet.refused`, `faucet.mine_failed`. `faucet.refused`
  records the code and the client IP, not a credential.
* Keep `auto_mine: true` unless you operate a separate miner: without it payouts stay pending and a
  second request is refused as `pending` until a block includes the first.
* Plan for the cost of a block per payout when sizing the budget; on a mature chain the target may
  make that expensive, and this prototype's block application of a transaction-carrying block takes
  seconds-to-tens-of-seconds (the Python decoder), so requests are not instant.
* This is testnet-only software. Do not run it on a network that matters.

## 8. What it does not do

* It does not mine, mint or create coins; it can only spend the source wallet's balance.
* It does not provide per-person limits (there is no identity).
* It does not support caller-chosen amounts or multiple recipients in one request.
* It does not persist the per-IP/per-address history; only the budget counters are persisted.
* It does not authenticate requests (by design — otherwise it is not a public faucet), and the
  node it runs on should expose nothing else.
* It is not a production funding mechanism and is not an exchange deposit primitive; see
  [`EXCHANGE-INTEGRATION.md`](EXCHANGE-INTEGRATION.md).
