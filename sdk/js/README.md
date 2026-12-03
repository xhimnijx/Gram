# `radix-sdk` (JavaScript/TypeScript): the Gram testnet RPC client

A dependency-free ES module client for the authenticated, versioned HTTP contract
at `/rpc/v1` (`docs/API-REFERENCE.md`). Node 18+ (global `fetch`, `node:crypto`).
No build step: use `src/index.js` directly; `src/index.d.ts` is the TypeScript
declaration.

> **TESTNET - NO VALUE - NO SECURITY CLAIM.** The token is a shared bearer
> credential, not multi-user identity.

## What this client can and cannot do

**It never signs a transaction.** A spend is a SMILE tagged ring signature over
1024 ring members; producing it needs the lattice parameters and the wallet's
secret key, and both live on the node by design. `send()` is therefore an RPC that
*asks the node to build, sign and submit the spend* and returns the node's id. No
secret is held here, and no amount of client code can change that -- if an SDK
README claims a JS client signs a SMILE ring signature, it is false.

| Operation | Method | Who does the work |
|---|---|---|
| read state | `descriptor`, `status`, `blocks`, `mempool`, `history` | node owns the chain |
| get a deposit address | `receiveAddress(client)` + `verifyAddress` | node owns the wallet; SDK verifies the text locally |
| send a payment | `send`, `sendAndConfirm` | **node** builds and signs; SDK submits the request |
| wait for confirmation | `waitForConfirmation` | node mines/receives blocks, SDK polls `history` |
| watch a deposit | `waitForDeposit` | node scans the chain; SDK watches account balances |
| replace / cancel | `replaceWithTx`, `replaceSigned`, `cancel` | node re-signs or verifies |
| submit a pre-built spend | `submitTransaction` | node verifies, does not sign |

Install (no dependencies, no build):

```bash
npm install ./sdk/js
# or just import the file:  import { RadixClient } from './sdk/js/src/index.js';
```

## A first session

Start a funded development node (the shipped node starts with a burned genesis,
so a fresh node has no coins -- see [`docs/QUICKSTART.md`](../../docs/QUICKSTART.md)):

```bash
python sdk/python/examples/dev_node.py --data-dir .radix-demo   # prints token + URL
```

```js
import {
  RadixClient, receiveAddress, sendAndConfirm, waitForDeposit, verifyAddress,
} from './sdk/js/src/index.js';

const client = RadixClient.fromTokenFile('.radix-demo/rpc-token', 'http://127.0.0.1:8642');

console.log((await client.descriptor()).contract.version); // 1
console.log((await client.status()).faucet.balance);       // 4000 atoms

const receiving = await receiveAddress(client, 0);         // verifies the meta-address
verifyAddress(receiving.address);                          // throws on a typo/short paste

const payee = await receiveAddress(client, 1);             // pay account 1
const payment = await sendAndConfirm(client, payee.address, 10, 1, {
  timeoutMs: 60_000,
  autoMine: true,   // a local node does not mine by itself; a real node does
});
console.log(payment.txid, payment.confirmed.height);

const deposit = await waitForDeposit(client, 1, { sinceBalance: 0, minimumAtoms: 10, timeoutMs: 30_000 });
console.log(deposit.received);
```

A runnable version is [`examples/quickstart.mjs`](examples/quickstart.mjs).

## API surface

`RadixClient`: `descriptor`, `status`, `blocks`, `mempool`, `history`, `accounts`,
`addressbook`, `saveContact`, `settings`, `updateSettings`, `send`, `mine`,
`submitTransaction`, `replaceWithTx`, `replaceSigned`, `cancel`, `iterBlocks`,
`iterMempool`, `iterHistory`, plus `request()` as a raw escape hatch for new
routes/shapes. Constructors: `new RadixClient(url, token, options)`,
`RadixClient.fromTokenFile(path, url)`, `RadixClient.fromEnv(url)`.

Flows: `receiveAddress`, `findHistoryEntry`, `waitForConfirmation`,
`sendAndConfirm`, `waitForDeposit`, `verifyAddress`/`verifyRecipient`.

Every refusal is a subclass of `RadixError` with `status`, `code`, `requestId`,
`retryAfter`, `headers` and `payload` (`AuthenticationError`,
`OperationRejectedError`, `StaleCursorError`, `RateLimitedError`, `ServerError`,
`TransportError`, ...). A 429 is retried up to `maxRetries` (default 2) honoring
`Retry-After`; the request was refused before it ran, so retrying is safe. GETs are
also retried on a transport error; a POST is not, because the node might have
executed it.

## Addresses

Published receive addresses are `gramm1...` **meta-addresses** (5011 characters):
a payer derives a fresh one-time key, so payments are not linkable on-chain.
`gram1...` **payment addresses** (2749 characters) are the older, linkable form.
`verifyAddress()` checks the closed network prefix set, exact length, version
digit, canonical unpadded base64url payload and the 72-bit SHA-256 checksum for
both. It does **not** decode the lattice keys (the SDK does not depend on the proof
implementation); the node does that before it spends anything. `account.short` is a
display id, not an address.

## Security

* Token only in the `Authorization: Bearer` header; never in a URL (the node
  answers `400 token_in_url`), and never logged by this client.
* The client refuses to send a token over cleartext HTTP to a non-loopback host
  (`InsecureTransportError`). Loopback `http://` is allowed; set
  `allowInsecureCleartext: true` only on a network you control.
* TLS is verified by `fetch` normally. A private CA needs `options.fetch` or an
  `https://` endpoint the runtime trusts.
* Token rotation: pass a function as `token`, it is called per request.

## Tests

```bash
# offline unit tests (address checksum/canonical base64url, transport guards)
node --test sdk/js/test/address.test.mjs

# the live suite skips loudly without the driver environment below; run it through
# the Python harness, which starts a real funded in-process node and sets
# RADIX_RPC_SDK_URL / RADIX_RPC_SDK_TOKEN:
python -m pytest -q -o addopts="" tests/test_sdk_js.py
```

Without the environment variables the live suite skips with a message naming the
driver, rather than silently passing.

## Limitations

* No signing, no wallet, no local address derivation (node operations).
* History has no direction/counterparty; deposit detection watches account
  balances, not incoming-address scans.
* Amounts are public (`status().privacy.confidential === false`); the ring hides
  the sender, not the amount.
* No faucet / first coin: the shipped genesis is burned and `mine` refuses an empty
  mempool. Use `examples/dev_node.py` or the Python SDK's example launcher.
* Polling only: the contract has no subscriptions or streaming.
* Node 18+ only (uses global `fetch`); browsers are not a target because `/rpc/v1`
  sends no CORS headers by design.
