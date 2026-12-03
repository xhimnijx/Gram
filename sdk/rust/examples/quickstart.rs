//! The executable form of `docs/QUICKSTART.md`, in Rust.
//!
//! ```text
//! cargo run --example quickstart -- http://127.0.0.1:8642 .radix-demo/rpc-token
//! ```
//!
//! Start the funded development node with:
//!
//! ```text
//! python sdk/python/examples/dev_node.py --data-dir .radix-demo
//! ```

use std::env;
use std::path::Path;
use std::process::ExitCode;

use radix_sdk::flows::{
    receive_address, send_and_confirm, wait_for_deposit, DepositOptions, WaitOptions,
};
use radix_sdk::{verify_address, RadixClient, RadixError};

fn main() -> ExitCode {
    let arguments: Vec<String> = env::args().collect();
    let base_url = arguments
        .get(1)
        .map(String::as_str)
        .unwrap_or("http://127.0.0.1:8642");
    let token_file = match arguments.get(2) {
        Some(path) => path,
        None => {
            eprintln!("usage: cargo run --example quickstart -- <url> <token-file>");
            return ExitCode::from(2);
        }
    };
    match run(base_url, token_file) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("refused: {error}");
            if let Some(request_id) = &error.request_id {
                eprintln!("X-Request-Id: {request_id} (see the node's node.log)");
            }
            ExitCode::from(1)
        }
    }
}

fn run(base_url: &str, token_file: &str) -> Result<(), RadixError> {
    let client = RadixClient::from_token_file(Path::new(token_file), base_url)?;

    let descriptor = client.descriptor()?;
    println!(
        "1. node speaks {} v{}",
        descriptor.contract.name, descriptor.contract.version
    );
    println!(
        "   token configured on the node: {}",
        descriptor.auth.configured
    );

    let status = client.status()?;
    println!(
        "2. height {}, mempool {}, backend {}",
        status.height, status.mempool, status.backend
    );
    println!(
        "   wallet balance {} atoms over {} notes",
        status.faucet.balance, status.faucet.notes
    );
    if status.faucet.balance == 0 {
        eprintln!("   no spendable balance: start the node with examples/dev_node.py");
        return Ok(());
    }

    let receiving = receive_address(&client, 0)?;
    let verified = verify_address(&receiving.address)?;
    let short = format!(
        "{}...{}",
        &receiving.address[..32],
        &receiving.address[receiving.address.len() - 12..]
    );
    println!(
        "3. receive address verified locally: {:?}, {} chars: {short}",
        verified.kind,
        receiving.address.len()
    );

    let payee = receive_address(&client, 1)?;
    println!(
        "4. sending 10 atoms to account 1: {}...",
        &payee.address[..32]
    );
    let options = WaitOptions {
        timeout: std::time::Duration::from_secs(120),
        interval: std::time::Duration::from_millis(250),
        auto_mine: true, // a plain local node has no miner; a real node does
        ..WaitOptions::default()
    };
    let payment = send_and_confirm(&client, &payee.address, 10, 1, &options)?;
    println!(
        "   confirmed in block {}: {}",
        payment.confirmed.height.unwrap_or_default(),
        payment.txid()
    );
    println!("   confirmations: {}", payment.confirmed.confirmations);

    let deposit = wait_for_deposit(
        &client,
        1,
        &DepositOptions {
            minimum_atoms: 10,
            since_balance: Some(0),
            timeout: std::time::Duration::from_secs(30),
            interval: std::time::Duration::from_millis(250),
        },
    )?;
    println!(
        "5. deposit seen on account 1: balance {} atoms (+{})",
        deposit.balance,
        deposit.received()
    );
    println!("done: deposit, payment and confirmation all went through /rpc/v1");
    println!("NOTE: no secret left this process; the node signed the transaction.");
    Ok(())
}
