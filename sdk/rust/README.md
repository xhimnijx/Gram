# `radix-sdk` (Rust): the Gram testnet RPC client

A small Rust client for the authenticated, versioned HTTP contract at `/rpc/v1`
(`docs/API-REFERENCE.md`). Dependencies: `ureq` (blocking HTTP + rustls TLS),
`serde`/`serde_json`, `sha2`, `base64`. Cargo builds it offline after the first
`cargo fetch`; `cargo test` runs its unit tests without a network.

> **TESTNET - NO VALUE - NO SECURITY CLAIM.** The bearer token is a shared
> credential with full wallet authority, not multi-user identity.

## What signs, and where

**This crate never signs a transaction.** A spend is a SMILE tagged ring signature
over 1024 ring members; producing it needs the lattice parameters and the wallet's
secret key, and both live on the node by design. `send()` is an RPC that asks the
node to **build, sign and submit** the spend and returns the node's short id. No
secret is held in Rust here, and no client-side crate can change that.

| You want to... | Call | Who does the work |
|---|---|---|
| read chain state | `descriptor`, `status`, `blocks`, `mempool`, `history` | node owns the chain |
| get a deposit address | `flows::receive_address` + `verify_address` | node owns the wallet; crate verifies the text |
| send a payment | `send`, `flows::send_and_confirm` | **node** signs; crate submits the request |
| wait for confirmation | `flows::wait_for_confirmation` | node mines, crate polls `history` |
| watch a deposit | `flows::wait_for_deposit` | node scans, crate watches balances |
| replace / cancel | `replace_with_tx`, `replace_signed`, `cancel` | node re-signs / verifies |
| submit a pre-built spend | `submit_transaction` | node verifies, does not sign |
| verify an address | `verify_address` | local format + 72-bit checksum only |

## Usage

```rust
use radix_sdk::flows::{
    receive_address, send_and_confirm, wait_for_deposit, DepositOptions, WaitOptions,
};
use radix_sdk::RadixClient;
use std::path::Path;
use std::time::Duration;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let client = RadixClient::from_token_file(
        Path::new(".radix-demo/rpc-token"),
        "http://127.0.0.1:8642",
    )?;

    println!("{}", client.descriptor()?.contract.version);   // 1
    println!("{}", client.status()?.faucet.balance);         // 4000 atoms

    let receiving = receive_address(&client, 0)?;            // verifies the meta-address
    println!("{}", receiving.address);                       // gramm1... (5011 chars)

    // The payee is account 1 here so the deposit watch below has something to see.
    let payee = receive_address(&client, 1)?;
    let payment = send_and_confirm(
        &client,
        &payee.address,
        10,
        1,
        &WaitOptions {
            auto_mine: true,           // a plain local node has no miner
            timeout: Duration::from_secs(120),
            ..WaitOptions::default()
        },
    )?;
    println!("confirmed in block {:?}", payment.confirmed.height);
    let deposit = wait_for_deposit(
        &client,
        1,
        &DepositOptions {
            minimum_atoms: 10,
            since_balance: Some(0),
            ..DepositOptions::default()
        },
    )?;
    println!("deposit received: {}", deposit.received());
    Ok(())
}
```

A runnable example: `cargo run --example quickstart -- http://127.0.0.1:8642
.radix-demo/rpc-token`. A runnable form is also
[`examples/quickstart.rs`](examples/quickstart.rs).

## API

* `RadixClient` — `new(url)`, `with_token`, `with_token_provider` (rotation),
  `from_token_file`, `from_env`, `with_timeout`, `with_max_retries`,
  `with_insecure_cleartext`.
* Reads: `descriptor`, `status`, `blocks`, `mempool`, `history`, `accounts`,
  `addressbook`, `settings`; `all_blocks`, `all_mempool`, `all_history` follow
  every cursor. `request()` is a raw escape hatch for new routes/shapes.
* Writes: `send` (node signs), `mine`, `submit_transaction`, `replace_with_tx`,
  `replace_signed`, `cancel`, `save_contact`, `update_settings`.
* Flows: `receive_address`, `find_history_entry`, `wait_for_confirmation`,
  `send_and_confirm`, `wait_for_deposit`; options in `WaitOptions` /
  `DepositOptions`, results in `Payment` / `Deposit`.

`RadixError` carries `kind` (`ErrorKind`), `status`, `code`, `message`,
`request_id` and `retry_after`. A 429 is retried up to `max_retries` honoring
`Retry-After`; GETs are retried on transport errors; a POST is not retried after a
lost reply (the node may have executed it). The response type `ApiResponse`
exposes headers and the `RateLimit-Info` budget of the last reply via `request()`.

## Addresses

`verify_address()` accepts both formats the node accepts:

* `gramm1...` **meta-address**, 5011 characters — the one to publish. A payer
  derives a fresh one-time key, so payments to it are not linkable on-chain.
* `gram1...` **payment address**, 2749 characters — the pre-C-8 form, linkable by
  design.

It checks the closed network set, exact length, version digit, canonical unpadded
base64url payload and the 72-bit SHA-256 checksum. It does **not** decode the
lattice keys (this crate does not depend on the proof implementation); the node
performs that validation before spending. `Account::short` is a display id, not an
address.

## Security

* The token is sent only in `Authorization: Bearer`; never in a URL, never logged.
* Cleartext HTTP with a token is refused for non-loopback hosts
  (`ErrorKind::InsecureTransport`) unless `.with_insecure_cleartext(true)` is set
  explicitly. Loopback `http://` is allowed. HTTPS is verified by rustls.
* Token rotation: `.with_token_provider(...)` is called once per request.
* One token authorises the whole node, including spending; there is no read-only
  token (the node's honest limitation, repeated here so a client author knows it).

## Tests

```bash
cd sdk/rust
cargo test                     # offline: unit tests only; the live tests are ignored
cargo clippy --all-targets
```

The live suite is driven by the Python harness so the node is a *real* node with a
funded wallet and a real prover:

```bash
python -m pytest -q -o addopts="" tests/test_sdk_rust.py
```

That test starts the node in-process, sets `RADIX_RPC_SDK_URL` /
`RADIX_RPC_SDK_TOKEN_FILE`, and runs
`cargo test --test live -- --ignored --nocapture`. Running
`cargo test -- --ignored` without those variables fails with a message naming the
driver -- it does not silently pass.

## Limitations

* No signing, no wallet, no local address derivation (node operations).
* History has no direction/counterparty; deposits are detected by watching account
  balances, not by scanning addresses.
* Amounts are public (`status.privacy.confidential == false`); the ring hides the
  sender, not the amount.
* No faucet / first coin: the shipped genesis is burned and `mine` refuses an empty
  mempool. Use `sdk/python/examples/dev_node.py` for a disposable funded node.
* Polling only (the contract has no streaming). `all_*` collect pages into memory;
  use the page methods for a chain too large to hold.
