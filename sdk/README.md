# Client SDKs for the Radix testnet RPC

Three clients for the same authenticated contract: `GET/POST /rpc/v1`
([`docs/API-REFERENCE.md`](../docs/API-REFERENCE.md), the frozen contract is
[`docs/RPC.md`](../docs/RPC.md)).

| | Python (reference) | JS/TS | Rust |
|---|---|---|---|
| directory | [`python/`](python/) | [`js/`](js/) | [`rust/`](rust/) |
| dependencies | none (stdlib) | none (Node 18+ `fetch`) | `ureq`, `serde`, `serde_json`, `sha2`, `base64` |
| TLS | yes (`ssl`) | yes (`fetch`) | yes (`ureq` + rustls) |
| tokens | `RadixClient.from_token_file` / env | `RadixClient.fromTokenFile` / env | `RadixClient::from_token_file` / env |
| pagination | `Page`, `iter_*` | `page()`, `iterBlocks()` | `Page`, `iter_blocks()` |
| deposit / withdraw flows | `wait_for_deposit`, `send_and_confirm` | `waitForDeposit`, `sendAndConfirm` | `wait_for_deposit`, `send_and_confirm` |
| address verification | `verify_address` | `verifyAddress` | `verify_address` |
| test | pytest against a real in-process node | `node --test` against a real in-process node | `cargo test` (offline units) + live test against a real node |

Each SDK has the same operation set: descriptor, status, blocks, mempool, history,
accounts, address book, settings, send, mine, submit raw transaction, replace,
pagination, typed errors, rate-limit handling, address verification, and the
deposit/withdraw wait helpers.

## The one constraint that shapes every SDK: signing is on the node

A spend is a SMILE tagged ring signature over 1024 ring members. Constructing it
needs the lattice parameters and the wallet's secret key, and the secret never
leaves the node -- that is the wallet model, not a temporary gap (offline signing
is a separate future item, W-10). So **no SDK signs a transaction**. What each SDK
does is:

1. speak the authenticated HTTP contract (token in `Authorization: Bearer`);
2. verify an address locally before asking the node to pay it;
3. ask the node to build/sign/submit (`POST /rpc/v1/send`) and return the node's id;
4. poll history/status until the result is confirmed;
5. paginate, handle 429/`Retry-After`, and map the documented error envelopes to
   typed errors.

A method named `send` in any of these SDKs is an RPC that says "sign and submit
this from your wallet", not a local signature. Each README says so in its own words;
`python/README.md` section "What this SDK can and cannot do" is the canonical table.

## What is deliberately not here

* **A mobile SDK.** `PLAN.md` A-4 lists mobile, and the repository has a native
  Android **wallet app** (`android/`), but that app is a UI client of the
  unauthenticated loopback `/api` surface, not a client of `/rpc/v1`, and it is not
  a reusable SDK. A mobile SDK would need token storage (Android Keystore /
  iOS Keychain), TLS pinning and a HTTP client; writing one "for symmetry" without
  a mobile app that consumes it would be untested surface. It is called out as not
  delivered rather than papered over.
* **Signing in any language**, per above.
* **A local wallet.** None of these clients hold keys, derive addresses, or scan
  for notes. Those are node operations; the SDKs read their results.
* **Amount confidentiality.** The chain currently publishes amounts. The SDK
  reports `status().privacy` so a client cannot accidentally claim otherwise.
