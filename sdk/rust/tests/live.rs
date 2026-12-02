//! Live test for the Rust SDK, run by `tests/test_sdk_rust.py`.
//!
//! It is `#[ignore]`d on purpose so `cargo test` stays offline and deterministic.
//! The Python test harness starts a real node in-process (funded wallet, bearer
//! token, Rust prover), sets `RADIX_RPC_SDK_URL` and `RADIX_RPC_SDK_TOKEN_FILE`,
//! and runs:
//!
//! ```text
//! cargo test --test live -- --ignored --nocapture
//! ```
//!
//! There are no mocks here: every request reaches the real HTTP server, and the
//! spend that confirms is a real tagged ring signature produced by the node.

use std::path::PathBuf;
use std::time::Duration;

use radix_sdk::flows::{
    receive_address, send_and_confirm, wait_for_confirmation, wait_for_deposit, DepositOptions,
    WaitOptions,
};
use radix_sdk::{verify_address, ErrorKind, RadixClient};

fn client() -> RadixClient {
    let url = std::env::var("RADIX_RPC_SDK_URL").expect(
        "RADIX_RPC_SDK_URL is not set; run this through tests/test_sdk_rust.py, which starts a \
         real node in-process. `cargo test -- --ignored` without a node is not a test.",
    );
    let token_file = std::env::var("RADIX_RPC_SDK_TOKEN_FILE")
        .expect("RADIX_RPC_SDK_TOKEN_FILE is not set; run this through tests/test_sdk_rust.py");
    RadixClient::from_token_file(&PathBuf::from(token_file), &url).expect("client construction")
}

#[test]
#[ignore = "needs a live node; tests/test_sdk_rust.py supplies one"]
fn descriptor_is_the_real_contract_and_needs_no_token() {
    let url = std::env::var("RADIX_RPC_SDK_URL").expect("RADIX_RPC_SDK_URL");
    let anonymous = RadixClient::new(&url).expect("anonymous client");
    let descriptor = anonymous
        .descriptor()
        .expect("the descriptor is the one unauthenticated route");
    assert_eq!(descriptor.contract.name, "radix-rpc");
    assert_eq!(descriptor.contract.version, 1);
    assert_eq!(descriptor.auth.scheme, "bearer");
    assert!(descriptor.auth.configured);
    assert!(
        descriptor
            .route("/rpc/v1/send")
            .map(|route| route.auth && route.spends_from_wallet)
            .unwrap_or(false),
        "the descriptor must mark /rpc/v1/send as authenticated and wallet-spending"
    );
    assert!(descriptor.routes.len() >= 12);
}

#[test]
#[ignore = "needs a live node; tests/test_sdk_rust.py supplies one"]
fn status_is_typed_and_reports_the_versioned_surface() {
    let status = client().status().expect("status");
    assert!(
        status.height > 0,
        "the harness appends blocks before this test"
    );
    assert_eq!(status.api.version, "v1");
    assert_eq!(status.api.contract, 1);
    assert!(status.api.auth.configured);
    assert!(status.rpc.send.enabled);
    assert!(status.faucet.balance > 0, "the harness funds the wallet");
}

#[test]
#[ignore = "needs a live node; tests/test_sdk_rust.py supplies one"]
fn accounts_publish_a_verifiable_meta_address() {
    let accounts = client().accounts().expect("accounts");
    assert!(accounts.len() >= 2);
    let verified = verify_address(&accounts[0].address).expect("the published address verifies");
    assert_eq!(verified.kind, radix_sdk::AddressKind::Meta);
    assert_eq!(verified.payload_bytes, 3744);
    assert_eq!(accounts[0].address.len(), 5010);
    // The `short` field is a display id, not an address, and must be refused.
    assert!(verify_address(&accounts[0].short).is_err());
    // A single-character mutation must fail the 72-bit checksum.
    let mut tampered = accounts[0].address.clone();
    tampered.replace_range(100..101, if &tampered[100..101] == "A" { "B" } else { "A" });
    assert!(verify_address(&tampered).is_err());
}

#[test]
#[ignore = "needs a live node; tests/test_sdk_rust.py supplies one"]
fn a_wrong_token_is_a_typed_authentication_error() {
    let url = std::env::var("RADIX_RPC_SDK_URL").expect("RADIX_RPC_SDK_URL");
    let wrong = RadixClient::new(&url)
        .expect("client")
        .with_token("x".repeat(43));
    let error = wrong.status().expect_err("a wrong token must be refused");
    assert_eq!(error.kind, ErrorKind::Authentication);
    assert_eq!(error.status, Some(401));
    assert_eq!(error.code.as_deref(), Some("invalid_token"));
    assert!(
        error.request_id.is_some(),
        "the node must send X-Request-Id"
    );
}

#[test]
#[ignore = "needs a live node; tests/test_sdk_rust.py supplies one"]
fn pagination_follows_cursors_without_gaps() {
    let client = client();
    let blocks = client.all_blocks(2).expect("all blocks in pages of 2");
    assert!(blocks.len() >= 3, "the harness appends empty blocks first");
    let heights: Vec<u64> = blocks.iter().map(|block| block.height).collect();
    let mut sorted = heights.clone();
    sorted.sort_unstable_by(|a, b| b.cmp(a));
    assert_eq!(heights, sorted, "blocks are newest first");
    let mut unique = heights.clone();
    unique.sort_unstable();
    unique.dedup();
    assert_eq!(unique.len(), heights.len(), "no block may appear twice");
    let page = client.blocks(Some(2), None).expect("first page");
    assert_eq!(page.limit, 2);
    assert_eq!(page.max_limit, 200);
    assert!(page.has_more == page.next_cursor.is_some());
}

#[test]
#[ignore = "needs a live node; tests/test_sdk_rust.py supplies one"]
fn a_bad_recipient_is_refused_before_any_send() {
    let client = client();
    let error = client.send("rtx1nope", 1, 1).expect_err("a bad recipient");
    assert_eq!(error.kind, ErrorKind::Address);
    assert!(
        error.status.is_none(),
        "refused locally, before any request"
    );
}

#[test]
#[ignore = "needs a live node; tests/test_sdk_rust.py supplies one"]
fn send_confirms_and_the_deposit_is_observed() {
    let client = client();
    let payee = receive_address(&client, 1).expect("account 1");
    let payment = send_and_confirm(
        &client,
        &payee.address,
        10,
        1,
        &WaitOptions {
            timeout: Duration::from_secs(120),
            interval: Duration::from_millis(250),
            auto_mine: true,
            mine_interval: Duration::from_millis(100),
            ..WaitOptions::default()
        },
    )
    .expect("send and confirm");
    assert_eq!(payment.sent.amount, 10);
    assert!(payment.confirmed.confirmed());
    assert!(payment.confirmed.height.unwrap_or_default() >= 1);
    assert!(payment.confirmed.confirmations >= 1);
    assert_eq!(payment.txid().len(), 64);
    assert!(payment.txid().chars().all(|c| c.is_ascii_hexdigit()));

    let deposit = wait_for_deposit(
        &client,
        1,
        &DepositOptions {
            minimum_atoms: 10,
            since_balance: Some(0),
            timeout: Duration::from_secs(20),
            interval: Duration::from_millis(250),
        },
    )
    .expect("the deposit to account 1");
    assert!(deposit.balance >= 10);
    assert_eq!(deposit.address().kind, radix_sdk::AddressKind::Meta);
}

#[test]
#[ignore = "needs a live node; tests/test_sdk_rust.py supplies one"]
fn a_mined_transaction_can_be_found_by_its_short_id() {
    let client = client();
    // Be self-sufficient: `cargo test` orders tests by name, so do not assume the
    // send test above has already mined something. Mine one if the node has none.
    let confirmed = client
        .all_history(200)
        .expect("history")
        .into_iter()
        .find(|entry| entry.confirmed());
    let entry = match confirmed {
        Some(entry) => entry,
        None => {
            let payee = receive_address(&client, 2).expect("account 2");
            send_and_confirm(
                &client,
                &payee.address,
                3,
                1,
                &WaitOptions {
                    timeout: Duration::from_secs(120),
                    interval: Duration::from_millis(250),
                    auto_mine: true,
                    mine_interval: Duration::from_millis(100),
                    ..WaitOptions::default()
                },
            )
            .expect("mine a payment to look up")
            .confirmed
        }
    };
    assert_eq!(entry.txid.len(), 64);
    assert!(entry.confirmations >= 1);
    let found = wait_for_confirmation(
        &client,
        &entry.id,
        &WaitOptions {
            timeout: Duration::from_secs(5),
            ..WaitOptions::default()
        },
    )
    .expect("an already-confirmed transaction resolves immediately");
    assert_eq!(found.txid, entry.txid);
}

/// Small helper trait so the test can assert on a deposit's verified address kind
/// without duplicating the field access; `Deposit::address` is not stored.
trait DepositAddress {
    fn address(&self) -> radix_sdk::ValidatedAddress;
}

impl DepositAddress for radix_sdk::flows::Deposit {
    fn address(&self) -> radix_sdk::ValidatedAddress {
        verify_address(&self.account.address).expect("the deposit address verifies")
    }
}
