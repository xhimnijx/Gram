# Exchange integration guide and deposit-confirmation policy

**Item:** A-6 of `PLAN.md`. **Status:** this document is the integration contract for an exchange;
the faucet it also required is implemented and documented in [`FAUCET.md`](FAUCET.md).

> **TESTNET - NO VALUE - NO SECURITY CLAIM.** This is a research prototype. Nothing here is an
> audited financial system, the chain carries no value, and no claim in this document has been
> reviewed by a security auditor. Do not use it to custody customer funds.

An exchange can integrate from this document alone. It is deliberately blunt about the parts a
generic "exchange integration" guide would smooth over: **amounts are public**, **a deposit
address is 5,010 characters**, **the wallet has four accounts**, **finality is weak subjectivity
after 100 blocks (~3.3 hours)**, and **webhooks are opt-in and off by default** (A-7; when a node
enables them, [`WEBHOOKS.md`](WEBHOOKS.md) is the contract -- polling remains the authoritative
reconciliation). Those are properties of the prototype, not omissions, and an integration that
assumes otherwise is wrong on every one of them.

The reference for every RPC route and field is [`API-REFERENCE.md`](API-REFERENCE.md); the frozen
`/rpc/v1` contract is [`RPC.md`](RPC.md); the consensus and finality rules are
[`CONSENSUS.md`](CONSENSUS.md) and [`FINALITY.md`](FINALITY.md).

---

## 0. Integration checklist (the short version)

1. Run a **dedicated node** for the exchange. Give it its own data directory and its own bearer
   token; do not share it with anything else, because the token is the wallet.
2. Expose only `/rpc/v1/*` — through a TLS proxy, or with the node's own TLS. Never expose `/api`
   to a network (the one exception is a deliberately public faucet, which is testnet-only).
3. Generate the deposit accounts with **`GET /rpc/v1/accounts`**. Publish `address` (the 5,010-character
   `gramm1...` meta-address), never `short`.
4. Detect a deposit by **polling `/rpc/v1/accounts`** and watching the account's `balance` and
   `notes` count; there is no per-address scan. This poll is also your reconciliation path if the
   node's optional webhooks (A-7, [`WEBHOOKS.md`](WEBHOOKS.md)) are enabled: push can be missed,
   polling cannot be.
5. Treat a deposit as **provisional until `FINALITY_DEPTH = 100` confirmations**
   (`status.finality.finalized_height`), not as final at one block. Credit low amounts with a
   withdrawal hold; release large amounts at finality. Section 5 gives the policy.
6. Keep the **credit journal** (txid, height, address/account, amount, confirmations) and be ready
   to reverse a credited deposit if a shallower-than-100 reorg replaces its block. Section 6.
7. **Sweep** by calling `POST /rpc/v1/send` from the node's wallet to the cold wallet — at most
   two inputs per transaction, one proof per input, and every amount is public. Section 7.
8. Expect **rate limits** (120 req/min per token, 240/min per IP) and poll no faster than needed.
9. Do not promise customers amount privacy: **every input value, output value and fee is public**
   (DECISIONS.md D9). The privacy property that does exist is sender anonymity in a 1,024-key
   ring and unlinkable recipients.
10. Test against a testnet faucet first — [`FAUCET.md`](FAUCET.md) — never against a network with
    value.

---

## 1. What this chain is, in the terms an exchange cares about

| Property | Value | Source |
|---|---|---|
| block interval (target) | 120 s | `chain.TARGET_INTERVAL` |
| block reward | 2,000 atoms at height 0 decaying linearly to 60 by block 525,600, then flat to block 1,000,104; 90% miner / 10% burned treasury | `DECISIONS.md` D8/D10 |
| unit | 1 unit = **100 atoms** (two decimals) | `units.py`, D4 |
| throughput | ~0.07–0.15 tx/s (6,000–13,000 tx/day) | `PROOF-BUDGET.md`, D7 |
| transaction size | 2-in/2-out ≈ 112 KB on the wire (hex-in-JSON) | D7, `COIN-SELECTION.md` |
| signature | post-quantum SMILE ring signature, ring of 1,024 keys | D1/D2 |
| amounts | **public** | D9, `privacy.confidential == false` |
| recipient linkage | unlinkable (one-time addresses); sender hidden in a 1,024 ring | D2/D5 |
| fee | flat minimum **1 atom**, no fee market, no priority | `FEES-AND-REPLACEMENT.md` |
| finality | weak subjectivity: `FINALITY_DEPTH = 100` blocks (~3.3 h) | `FINALITY.md` |
| reorg before finality | possible in principle; the node's fork choice is most cumulative work | `CONSENSUS.md` |
| reorg at/below finality | refused by the node as an explicit error, not resolved | `FINALITY.md` |
| coinbase maturity | 100 blocks (only relevant if you mine) | `chain.COINBASE_MATURITY` |
| accounts per wallet | 4 in the shipped node | `wallet.ACCOUNTS` |
| deposit address length | **5,011 characters** (`gramm1...` meta-address) | `address.py`, `API-REFERENCE.md` |

Two consequences matter more than the rest of this table:

* **Amounts are public.** Anyone can read every input value, output value and fee on chain. D9
  decided that amounts stay public because the paper's coefficient-domain encoding is inexpressible in
  this relation class and the in-system prototype is conditional and over the operative wire budget -- a
  scope-and-cost decision, not a proof that no construction exists. A client must not present deposits as
  private, and an exchange must not build a business assumption (e.g. "counterparties cannot see our flows")
  on hidden amounts.
* **Finality is a node policy, not a proof.** A chain conflicting at or below
  `height - 100` is refused by a node that stayed in contact. A node that has been offline longer
  than the window and resynchronises from an untrusted peer inherits that peer's history. There is
  no signed-checkpoint deployment and no proof-of-work finality (see section 6).

---

## 2. Talking to a node

### 2.1 The surface to use

Use **`/rpc/v1`**, the authenticated contract. It is documented and frozen in
[`RPC.md`](RPC.md) and [`API-REFERENCE.md`](API-REFERENCE.md).

* Authentication is one **bearer token** in the `Authorization` header. The token is re-read from
  its file on every request, so rotation is a file edit; a token over cleartext to a non-loopback
  host is refused by the shipped CLI and is your responsibility in a custom client.
* **One token is one principal and it is the wallet.** Any token holder can `POST /rpc/v1/send`,
  spend every note the node's wallet can see, `POST /rpc/v1/mine`, and rewrite the address book.
  There is **no read-only token and no per-route scope**. Run one node per trust domain and do not
  give the token to a dashboard, a frontend, or a monitoring agent.
* The node's own TLS (`rpc.json` → `tls`) or a TLS-terminating proxy in front of a loopback-bound
  node are both supported. A proxy sees every client as its own IP, which collapses the per-IP
  rate limit into one shared budget; the per-token budget is the one to plan against.
* Rate limits: **40 burst / 240 per minute per IP**, **20 burst / 120 per minute per token**;
  a refusal is `429` with `Retry-After`, never a silent drop.
* `GET /rpc/v1` (no token) is the descriptor: it says whether authentication is configured and
  lists every route. Use it as a preflight, not as a health check.

### 2.2 The routes an exchange needs

| Need | Route | Notes |
|---|---|---|
| is the node alive, how far behind | `GET /rpc/v1/status` | `height`, `tip`, `finality.finalized_height`, `mempool`, `fees`, `privacy` |
| deposit addresses, balances, note counts | `GET /rpc/v1/accounts` | the wallet's 4 accounts; `address`/`short`/`balance`/`notes`/`spent` |
| confirmations, mined/pending state | `GET /rpc/v1/history` | `status`, `height`, `txid`, `confirmations`; no direction, no counterparty |
| 0-conf sightings | `GET /rpc/v1/mempool` | never credit from this |
| mined blocks (heights, hashes) | `GET /rpc/v1/blocks` | for reconciliation/reorg detection by tip hash; per-block transaction contents are not served |
| send / sweep / withdraw | `POST /rpc/v1/send` | the **node** signs from its wallet; slow (0.5–2 s Rust, 1–2 min Python) |
| correct a stuck payment | `POST /rpc/v1/replace` | higher fee, same tags; `cancel` for a refund to the wallet |
| submit an externally built transaction | `POST /rpc/v1/tx` | if you build/sign offline (not supported by the shipped SDKs yet) |
| mine (only if this node is a miner) | `POST /rpc/v1/mine` | refuses an empty mempool; other testnet miners normally mine for you |

There is **no address-index RPC**. `GET /rpc/v1/accounts` is the node's *own wallet's* view, and
it is the only view the node exposes. There is no "give me all outputs for address X" route. The
A-7 indexer ([`WEBHOOKS.md`](WEBHOOKS.md)) is a push feed over the same view plus explicitly
configured W-5 watch keys; it is not a queryable address index, so an integration that needs to
look up arbitrary history still needs its own indexer.

---

## 3. Deposit addresses

### 3.1 The format, and the 5,011 characters

A deposit address is a **meta-address**: the four-character network token `gramm` (testnet),
the separator `1`, a one-character version, a long canonical base64url payload carrying the
spend key, tag image and viewing key, and a 12-character checksum. The whole string is exactly
**5,011 characters**, one line, no spaces.

* The `gramm` token names **testnet**; devnet/stagenet/mainnet have their own tokens (`grmdm`,
  `grmsm`, `grmnm`) and are refused by name, not silently accepted. A mainnet address pasted into
  a testnet node is a decode error that names both networks. Verify the network before you
  publish an address.
* The checksum is 72 bits of SHA-256 over the prefix, version and payload. A single mistyped
  character changes it, and non-canonical base64 encodings are refused. **Verify every address
  before publishing it** (the SDKs export `verify_address`); do not trust a copy/paste from a
  screen, a chat message or a QR printer.
* `short` — the 16-hex display id next to the address — is **not an address**. Sending to it is
  refused, and publishing it means every deposit bounces inside your own tooling.
* A payer derives a fresh one-time key from the meta-address, so many payments can be sent to one
  published address and they are not linkable to each other on chain. The address itself is
  stable and is what you publish per customer (see 3.2).

### 3.2 One address per customer — the honest limitation

The shipped node's wallet derives **four accounts**, and `GET /rpc/v1/accounts` exposes one
meta-address per account. There is no RPC that derives a new account on demand, and the node
stores the wallet as an encrypted keystore rather than exposing key material. So the practical
options, in decreasing order of safety:

1. **One node + one wallet per customer deposit address.** Correct and simple to attribute:
   a deposit is "the balance of that node's account 0". It is also expensive: every node syncs
   and validates the whole chain. Viable for a pilot, not for a production exchange.
2. **Four customers per node account set, rotated.** Cheap and explicit, but attribution must be
   per account, and the node cannot serve more accounts without a new wallet/derivation feature.
3. **A single published address for many customers** and attribution by amount/time. This is a
   business risk, not a cryptographic one — amounts are public, so a determined observer can see
   the deposits; and a coincidence in amount/time is not an identity.

Per-address scanning, view keys, watch-only wallets and a gap-limit-derived address space are
PLAN W-5 and are **not implemented**. Do not promise per-customer deposit addresses from one
node until W-5 lands; state the current limit to your integration team.

**Back up the wallet or lose the deposits.** The node writes an encrypted keystore
(`wallet.keystore`) and refuses to start if a chain exists without its wallet. The keystore plus
the passphrase are the only way to restore; neither alone is enough, and a lost passphrase is a
lost wallet. Back both up, separately, before the first deposit. Treat a restored keystore as the
same wallet: on the same chain, it scans the same notes.

---

## 4. Deposit detection

### 4.1 Push notification is opt-in, and polling is still the reconciliation

A node can enable the A-7 merchant webhooks by placing a `webhooks.json` in its data directory;
this build ships with none, so **a stock node has no push notification**. When enabled, the node
indexes payments to its watched addresses (its own wallet accounts, or W-5 watch keys for addresses
it does not own) and POSTs signed `payment.confirmed` / `payment.finalized` / `payment.reorged`
events. [`WEBHOOKS.md`](WEBHOOKS.md) is the complete contract: schema, delivery guarantees (it is
at-least-once, not exactly-once, and the outbox is bounded), HMAC verification, and the exact
meaning of `final`. The confirmation policy in section 5 applies to both integration styles.

Even with webhooks enabled, keep the polling loop below. Webhooks are a latency and ergonomics
improvement; the chain remains the record, and a bounded outbox or a consumer outage can lose
events. A sensible interval is every 10–30 seconds per node; the chain produces a block every 120
seconds at target, and the token budget is 120 requests/minute, so there is room for a few polls
per block.

### 4.2 The authoritative signal is the account balance and note count

`GET /rpc/v1/history` is **not** a deposit feed:

* it has **no direction and no counterparty**;
* its `value` field is the **sum of all outputs in the transaction**, which for a spend includes
  the sender's change — it is not "the amount paid to you";
* it is the same list for every account, because the node has one wallet view.

The deposit flow is therefore a **balance watch**, exactly as `docs/QUICKSTART.md` section 6
describes:

1. Assign account index *i* to the customer and publish `accounts[i].address`.
2. Poll `GET /rpc/v1/accounts`; when `balance` rises (and `notes` grows), the node's wallet has
   scanned a new output paying that account. Each deposit to a meta-address creates a **fresh
   one-time note**, so `notes` going up by one is a deposit-shaped event.
3. Correlate with `GET /rpc/v1/history`: find the confirmed transaction that was mined in the
   block where the balance changed. The entry gives `txid`, `height`, `confirmations`, `fee`,
   `outputs`. It does not tell you which output is yours — read the values from your own ledger
   reconciliation (the amount is public on chain, but the route does not expose per-output
   linkage).
4. Record the credit in your journal with `(account, txid, height, amount, first_seen)`.
5. Watch the tip hash from `GET /rpc/v1/status` (`tip`, `height`). A tip that moves to a different
   hash at the same or lower height is a reorg; section 6.

A deposit only appears when the transaction is **in a block**. A mempool sighting
(`GET /rpc/v1/mempool`) is a hint for customer support, never a credit. The node refuses an empty
mempool for `mine`, so a plain testnet node does not confirm your deposits by itself — the
network's miners do (and a testnet faucet auto-mines its own payout; see `FAUCET.md`).

### 4.3 What a "deposit" costs the depositor

The chain has a **flat minimum fee of 1 atom and no fee market**; a higher fee buys no priority,
and there is no automatic fee estimation to build. A deposit transaction without a fee is not
admitted. The depositor pays the fee; the deposit amount is what the output says. If your
customer-facing deposit instructions mention a fee, point at
`status.fees.minimum_fee_atoms` rather than inventing a number.

---

## 5. The confirmation policy

### 5.1 The numbers, and where they come from

```
FINALITY_DEPTH = 100                      # radix_testnet/chain.py
finalized_height = max(0, height - 100)   # chain.finalized_height()
confirmations(tx) = status.height - tx.height + 1   # history entry field
```

At the 120-second target interval, 100 blocks is **about 3.3 hours**. `GET /rpc/v1/status` returns
the policy as data, so a client can branch on it instead of hard-coding:

```json
"finality": {
  "depth": 100,
  "finalized_height": 42,
  "finalized_hash": "…",
  "policy": "weak subjectivity: a chain conflicting at or below the finalized height is refused. There is no proof-of-work finality; this is a node policy"
}
```

**This is weak subjectivity, not finality.** It bounds the damage of an attack and makes a deep
reorg an explicit refusal, but no amount of depth makes a block irreversible against an adversary
with more cumulative work. The security budget is small and unverified (D3): an attacker with a
laptop has "no security" at launch hash rates. That is why the policy below is a risk table, not a
promise that a deposit is irreversible.

### 5.2 The recommended policy

| Confirmations | State | Exchange action |
|---|---|---|
| 0 (mempool) | seen | nothing; customer support may show "pending" |
| 1–5 | provisional | credit **small** amounts with a withdrawal hold; never release |
| 6–99 | confirmed, not final | allow trading, keep withdrawals held (or released per your risk limits) |
| ≥ 100 (`height <= status.finality.finalized_height`) | final **by node policy** | release withdrawals and sweep |
| any conflicting chain at/below finalized height | policy violation | **stop deposits and withdrawals**, alert an operator (section 6.2) |

Why not credit at 1 confirmation: a reorg shallower than 100 blocks can replace the block that
carries the deposit. A deposit that disappears was not paid. Why not wait for cryptographic
finality: there is none. 100 blocks is the node's own refusal boundary, which is the strongest
statement this prototype can honestly make.

Set your waiting time with the formula, not a block count: a deposit mined at height *H* reaches
finality when `status.height >= H + 99` (`confirmations >= 100`), i.e. roughly `(100 - confirmations)
× 120 s` from now. Re-read `status.finality.finalized_height` each poll rather than assuming the
node mines at exactly 120 s.

---

## 6. Reorgs: what they mean for a credited deposit

### 6.1 What a reorg is on this chain

Fork choice is **most cumulative work**. A competing branch with more work wins; a node adopts it
by rebuilding its ledger from genesis/checkpoint and validating every transaction
(`Node.sync_from`). Blocks that were mined on the losing branch are replaced. If a deposit was in
a replaced block:

* it is **no longer confirmed** — the block is gone, so the credit must be reversed;
* its output may be re-mined on the new chain **only if the transaction is still valid there**.
  A spend is anchored to a specific tip (`anchor` field, checked on admission), so a transaction
  built against the old branch in general **cannot be re-mined** on the new one. The payer must
  re-send against the new tip. Treat a deposit that vanishes as "the payment must be re-made".
* a replacement transaction spending the same tag (`/rpc/v1/replace`) can appear instead — at most
  one payload spending the same tag can ever be mined, so a replaced payment is a different
  transaction id with a different (higher) fee.

### 6.2 The policy, in order

1. **Journal before crediting.** Record `(txid, height, block_hash, confirmations, amount)`.
   Without `block_hash` you cannot tell a reorg from a new block.
2. **Poll the tip hash** (`status.tip`, `status.height`). A reorg shows as:
   * the same height with a different `tip`, or
   * a lower height or a different block at a height where you already saw a block.
3. **On a reorg shallower than the credit's height + 1:** remove the affected credits from
   "confirmed", mark them "reorged", and rescan `/rpc/v1/accounts` after the node settles. Do not
   re-credit from the old transaction id; require a new transaction.
4. **At or below `finalized_height`:** the node itself refuses such a chain with
   `that chain conflicts with ours at height N, which is below the finality depth of 100 blocks;
   refusing to reorg past it`. If your node reports this, it is an **operator incident**: stop
   deposits/withdrawals, do not point the node at a different peer to "fix" it, and follow the
   incident procedure. The node is telling you its local history is being contradicted, which is
   exactly the case a human must arbitrate.
5. **Never auto-credit across a reorg.** A reorg is a data event; credits are money. Fail closed
   and let an operator reconcile. If your node has enabled the A-7 webhooks, the compensating
   `payment.reorged` event ([`WEBHOOKS.md`](WEBHOOKS.md) §1) is the same signal delivered to you;
   act on it exactly as this section says -- reverse the credit, require a new confirmation.
6. **Prolonged downtime weakens the policy.** A node offline longer than 100 blocks that
   synchronises from an untrusted peer inherits that peer's history. Keep the node online and
   synced; snapshot `status` before any long maintenance window (RUNBOOKS has the backup/restore
   procedure). The checkpoint mechanism exists in code but its deployment and any signed trust
   anchor are not wired (PLAN S-7), so it is not a substitute.

### 6.3 What the exchange must not assume

* That a block hash is permanent.
* That `confirmations` counts a chain the whole network agrees on.
* That a reorg deeper than 100 blocks is impossible. The node will refuse it, not prevent it.
* That a deposit transaction can be re-broadcast after a reorg. It usually cannot, because its
  anchor moved.

---

## 7. Hot wallet and sweeping

### 7.1 The node's wallet *is* the hot wallet

Every deposit pays an account of the node's wallet, and `POST /rpc/v1/send` spends from that same
wallet. There is no separate "sweep key", no multi-signature, and no hardware signing: **the bearer
token is the wallet** for practical purposes. Keep only working float in it, and keep the token on
machines that may spend (RPC.md §3 has the honest limits of a shared token).

PLAN W-4 (2026-12-02) adds two custody options that do **not** change this design: the wallet
passphrase can be kept in the Windows OS keystore (`wallet --keychain-store`), and a separate
`signer` process can produce the proofs for a `sign` client (`docs/W-4-OS-KEYSTORE-AND-SIGNER.md`).
The node's `/rpc/v1/send` still signs from the node's own wallet (the node-integrated `--signer`
mode delegates the proof but the node still unlocks the wallet), so the bearer token remains the
practical spending credential and this hot-wallet guidance is unchanged.

### 7.2 The constraints a sweep runs into

* **At most two inputs per transaction** (`chain.max_inputs = 2`, derived from the 65,536-byte
  per-transaction proof budget at 23,296 bytes per encoded proof). A wallet with *n* notes needs
  about `ceil(n / 2)` spends to consolidate, plus the outgoing payment. See
  [`COIN-SELECTION.md`](COIN-SELECTION.md) §5.
* **One proof per input**, 0.5–2 s with the Rust prover and 1–2 minutes per input with the Python
  oracle. A sweep of many deposits is a batch job, not an API call.
* **Each spend is final for its tag.** A key spends once; one-time-addressed deposits each have a
  fresh key and are individually spendable, but a legacy static-address note is spendable once and
  its change has to cycle through the wallet's four accounts. Use meta-address recipients and
  self-payments (they produce one-time notes), not plain addresses.
* **Amounts are public.** A sweep is visible, including its fee and its destination output value
  (the destination address is a fresh one-time key only if you pay a meta-address; paying a plain
  address is linkable by design).
* **Coin selection is deterministic**: exact match, else the smallest single covering note, else
  the cheapest two-note pair, oldest first. It is not a strategy you can tune; a sweep is just
  spends in whatever order selection produces.

### 7.3 The sweep procedure

1. Wait until the deposits being swept are at **finality** (section 5).
2. Compute the float to keep (fees and a reserve) and the amount to sweep.
3. If the outgoing amount needs more than two inputs, **consolidate**: `POST /rpc/v1/send` a
   self-payment to one of your own meta-addresses for the value of the notes you want to merge
   (`docs/COIN-SELECTION.md` §5 has the worked example). Repeat until the amount fits one spend.
4. `POST /rpc/v1/send` to the cold wallet's **meta-address** (a fresh, verified 5,010-character
   address). The node builds and signs; you get `{"id", "txid", "fee", "amount"}`.
5. If the transaction sits pending and you want to correct the fee or destination, use
   `POST /rpc/v1/replace` while it is still anchored to the tip; the old payload is evicted and only
   one of the two can be mined.
6. Wait for finality on the sweep before considering the cold wallet funded; confirm with the cold
   wallet's own node/balance, not with the hot node's history.
7. Reconcile: the hot node's `/rpc/v1/accounts` balance drops by the swept amount plus fee. All
   amounts are public, so the cold wallet's balance is checkable from the same chain.

### 7.4 What does not exist

* No hardware wallet, no offline/air-gapped signing (W-10), no multisig (W-7). W-4 delivered an
  OS-keystore passphrase option and a separate signing **process**, but not hardware custody; and
  the hot wallet's signing key is still in the node's keystore on the same machine as the RPC
  listener, because `/rpc/v1/send` signs from the node's wallet. The separated `sign` flow keeps
  the funded wallet out of the node process **for the spend it signs**, but a sustained separated
  deployment also needs the signer to see the node's current chain, which is not built yet
  (`docs/W-4-OS-KEYSTORE-AND-SIGNER.md` §1.3, §7).
* No automatic sweep, no scheduled transfers, no batching of multiple recipients in one
  transaction. Every transfer is one `send` per destination.
* No coinbase rewards worth sweeping unless you mine; coins only enter through mining rewards and
  payments, and a reward is spendable only after 100 blocks.

---

## 8. Withdrawals

* Withdrawals are `POST /rpc/v1/send` from the node's wallet to the customer's meta-address. The
  node signs; the exchange does not hold a signing key outside the node.
* Pay the customer's **meta-address** so the payment is unlinkable and the recipient can spend it
  (a plain address also works and is linkable; prefer the meta-address the customer's wallet
  publishes).
* The fee floor is 1 atom and there is no priority: inclusion in the next block is by the miner,
  not by your fee. A transaction can be corrected/cancelled with `/rpc/v1/replace` while pending;
  once mined it is final for that tag.
* Withdrawal limits are an exchange policy, not a chain feature: there is no per-account balance
  on chain and no transfer restrictions, and the amounts are public.
* Wait for the same confirmation policy in reverse: once the withdrawal reaches finality the
  customer's deposit is as final as this chain can make it.

---

## 9. The testnet faucet (for integration testing only)

A testnet deployment can run the faucet described in [`FAUCET.md`](FAUCET.md): `POST /api/faucet`
with a meta-address pays one fixed amount from a pre-funded wallet. It is **testnet-only** (the
service refuses to run on any other network magic), rate-limited per IP and per budget window, and
honest that a caller with many IPs and addresses can spend the whole window budget. Use it to fund
test accounts, never as a production funding path, and do not treat its payout as an exchange
deposit primitive.

If your integration node is a stock node on a fresh chain, it has **zero coins** and cannot mine an
empty mempool; a faucet is the only API path to a first coin, and it requires a funded faucet
operator (`FAUCET.md` §2 explains why the genesis cannot provide one).

---

## 10. Errors, rate limits and retry policy

| Symptom | Meaning | Action |
|---|---|---|
| `401 unauthenticated` / `invalid_token` | no token / token not this node's | fix the token file; do not retry blindly |
| `503 auth_not_configured` | node has no token configured | operator must put `rpc.json` in place |
| `429 rate_limited` (+ `Retry-After`) | IP or token budget exhausted | sleep `Retry-After`, then retry; do not shard one token across many pollers |
| `400 rejected` from `send` | node refused (no note, stale anchor, bad address, `nothing to mine`) | treat as a business error; a stale-anchor send must be rebuilt |
| `400 invalid_cursor` | paging cursor went stale (list moved) | restart that listing from page one |
| `503` on `/api/faucet` `budget_exhausted` | faucet budget spent | wait for the window (see `docs/FAUCET.md`) |
| timeout | polling too aggressively or a slow Python prover | back off; use the Rust prover for sending |

Transient network errors are not a reason to resubmit a send: a timeout after a successful `send`
can mean the transaction is in the mempool. Re-read `/rpc/v1/mempool` / `/rpc/v1/history` by
`txid` before building a replacement.

---

## 11. Operational checklist

* The node is online, loopback-bound, and behind TLS; only `/rpc/v1/*` is exposed.
* The token file is 0600 (the node refuses to start otherwise on POSIX), backed up separately, and
  rotated by editing the file (no restart needed).
* The chain and the keystore are backed up **together** and the passphrase separately; a restore
  rehearsal is a test, not a hope (`scripts/chain_tool.py` and RUNBOOKS).
* Monitor: `height` vs the tip other nodes report, `status.finality.finalized_height`, mempool
  depth, `node.log` for `rpc.unauthorized`, `rpc.rate_limited` and `rpc.rejected`; disk growth is
  **20–45 GB/year** at the D7 transaction size (`S-8-CAPACITY.md`).
* Alert on reorg signatures: a tip hash change at an already-seen height, or a height decrease.
* Keep a runbook for the "conflicts below finality" refusal; the correct action is stop and
  escalate, not re-point the node.
* This is testnet software. No audit has been performed (C-3), value confidentiality is absent
  (D9), amounts are public, and the security budget is a model, not a measurement (D3).

---

## 12. What is explicitly not implemented

| Missing | Consequence | Planned |
|---|---|---|
| per-address chain scan / view keys / watch-only | attribution is limited to the node wallet's accounts (plus explicitly configured W-5 watch keys in the A-7 push feed) | W-5 |
| webhooks / indexer | **implemented but off by default** (A-7): enable with `webhooks.json`; polling is still required for reconciliation | A-7 (done, opt-in) |
| unlimited derived deposit addresses from one node | 4 accounts in the shipped wallet | W-5, W-2 |
| amount confidentiality | every value is public | D9: scope-and-cost decision, not a proof of impossibility (see C-1) |
| proof-of-work finality / signed checkpoints deployed | weak subjectivity only | no (S-7 mechanism exists, deployment does not) |
| offline signing / hardware wallet / multisig | hot key lives on the node host; an OS-keystore passphrase and a separate signing **process** exist since W-4, hardware and air-gapped signing do not | W-4 (partial), W-7, W-10 |
| fee market / priority | a higher fee buys no inclusion | none (by design) |
| fiat on/off-ramp, KYC, custody | out of scope for the chain | — |

---

## 13. Reference

* [`API-REFERENCE.md`](API-REFERENCE.md) — every route, parameter and field.
* [`RPC.md`](RPC.md) — the frozen `/rpc/v1` contract, auth model, TLS, pagination, rate limits.
* [`FINALITY.md`](FINALITY.md) — weak subjectivity and the 100-block window.
* [`CONSENSUS.md`](CONSENSUS.md) — fork choice, work, difficulty.
* [`COIN-SELECTION.md`](COIN-SELECTION.md) — the two-input bound and the consolidation workflow.
* [`FEES-AND-REPLACEMENT.md`](FEES-AND-REPLACEMENT.md) — the flat fee and replacement rules.
* [`FAUCET.md`](FAUCET.md) — the testnet faucet, its funding and its limits.
* [`WEBHOOKS.md`](WEBHOOKS.md) — the opt-in A-7 merchant indexer and webhook contract.
* [`QUICKSTART.md`](QUICKSTART.md) — the first session, including the faucet step.
* [`DECISIONS.md`](DECISIONS.md) — D2/D9 (amounts public), D3 (security budget), D7 (size budget).
