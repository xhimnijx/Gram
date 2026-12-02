//! Client-side flows: deposit, withdraw, confirm.
//!
//! These are built from the same public routes a developer could call by hand;
//! they add no privileged path.
//!
//! A deposit flow is "verify an address and watch balances", not "derive an
//! address": deriving a wallet address needs the wallet seed and lattice key
//! generation, which only the node has. So this crate:
//!
//! 1. reads the receive address the node publishes (`accounts()` -> `address`, a
//!    `rtxm1...` meta-address),
//! 2. verifies it locally (structure + 72-bit checksum) so a copy error is caught
//!    before it is shown or sent,
//! 3. watches the account's balance until a payment lands.
//!
//! `auto_mine` is off by default: mining is the node operator's action, and a
//! client library silently producing blocks would be a surprising side effect. It
//! exists because a local development node does not mine by itself.

use std::thread;
use std::time::{Duration, Instant};

use crate::address::verify_address;
use crate::client::{RadixClient, PAGE_MAX};
use crate::error::{ErrorKind, RadixError};
use crate::models::{Account, HistoryEntry, SentTransaction};

/// How long to wait, how often to poll, and whether to mine while waiting.
#[derive(Debug, Clone)]
pub struct WaitOptions {
    /// Blocks on top of the transaction; 1 means "in a block".
    pub min_confirmations: u64,
    /// Give up after this long.
    pub timeout: Duration,
    /// Time between history polls.
    pub interval: Duration,
    /// Call `POST /rpc/v1/mine` while the transaction is pending.
    pub auto_mine: bool,
    /// Minimum time between `mine` attempts when auto-mining.
    pub mine_interval: Duration,
}

impl Default for WaitOptions {
    fn default() -> Self {
        Self {
            min_confirmations: 1,
            timeout: Duration::from_secs(180),
            interval: Duration::from_secs(1),
            auto_mine: false,
            mine_interval: Duration::from_secs(1),
        }
    }
}

/// How to watch an account for a deposit.
#[derive(Debug, Clone)]
pub struct DepositOptions {
    /// How much the balance must grow before the watch returns.
    pub minimum_atoms: u64,
    /// Baseline to compare against. `None` means "the balance at the first poll",
    /// so a deposit that arrived before the watch is not counted again. `Some(0)`
    /// means "wait until the balance is at least `minimum_atoms`".
    pub since_balance: Option<u64>,
    /// Give up after this long.
    pub timeout: Duration,
    /// Time between account polls.
    pub interval: Duration,
}

impl Default for DepositOptions {
    fn default() -> Self {
        Self {
            minimum_atoms: 1,
            since_balance: None,
            timeout: Duration::from_secs(300),
            interval: Duration::from_secs(2),
        }
    }
}

/// A balance increase observed on a wallet account.
#[derive(Debug, Clone)]
pub struct Deposit {
    /// The account as the node last reported it.
    pub account: Account,
    /// The balance the increase is measured against.
    pub initial_balance: u64,
    /// The balance at the poll that returned.
    pub balance: u64,
}

impl Deposit {
    /// Atoms received since the watch started.
    pub fn received(&self) -> u64 {
        self.balance.saturating_sub(self.initial_balance)
    }
}

/// A sent transaction and the confirmed history entry for it.
#[derive(Debug, Clone)]
pub struct Payment {
    /// What the node replied to `send` (short id, amount, fee).
    pub sent: SentTransaction,
    /// The confirmed history entry (full txid, height, confirmations).
    pub confirmed: HistoryEntry,
}

impl Payment {
    /// The full transaction id.
    pub fn txid(&self) -> &str {
        &self.confirmed.txid
    }
}

/// The account to publish, with its meta-address verified locally.
pub fn receive_address(client: &RadixClient, account_index: usize) -> Result<Account, RadixError> {
    let accounts = client.accounts()?;
    let account = accounts.get(account_index).ok_or_else(|| {
        RadixError::local(
            ErrorKind::InvalidArgument,
            format!(
                "there is no account {account_index}; this node's wallet has {}",
                accounts.len()
            ),
        )
    })?;
    verify_address(&account.address)?;
    Ok(account.clone())
}

/// The newest history entry matching a short id, full id, or unique prefix.
pub fn find_history_entry(
    client: &RadixClient,
    reference: &str,
    page_size: u64,
) -> Result<Option<HistoryEntry>, RadixError> {
    if reference.trim().is_empty() {
        return Err(RadixError::local(
            ErrorKind::InvalidArgument,
            "a transaction reference must be a short id, full id or prefix",
        ));
    }
    let wanted = reference.trim().to_ascii_lowercase();
    let page = client.history(Some(page_size.clamp(1, PAGE_MAX)), None)?;
    Ok(page.items.into_iter().find(|entry| {
        entry.id.to_ascii_lowercase() == wanted
            || entry.txid.to_ascii_lowercase().starts_with(&wanted)
    }))
}

/// Poll until `transaction` is confirmed to `min_confirmations` depth.
pub fn wait_for_confirmation(
    client: &RadixClient,
    transaction: &str,
    options: &WaitOptions,
) -> Result<HistoryEntry, RadixError> {
    let deadline = Instant::now() + options.timeout;
    let mut last_entry: Option<HistoryEntry> = None;
    let mut last_mine: Option<Instant> = None;
    loop {
        if let Some(entry) = find_history_entry(client, transaction, PAGE_MAX)? {
            if entry.confirmed() && entry.confirmations >= options.min_confirmations {
                return Ok(entry);
            }
            last_entry = Some(entry);
        }
        if options.auto_mine && last_mine.is_none_or(|when| when.elapsed() >= options.mine_interval)
        {
            last_mine = Some(Instant::now());
            match client.mine() {
                Ok(_) => {}
                Err(error)
                    if error.kind == ErrorKind::Rejected
                        && error.message.contains("nothing to mine") => {}
                Err(error) => return Err(error),
            }
        }
        let now = Instant::now();
        if now >= deadline {
            let state = match &last_entry {
                None => "not seen".to_string(),
                Some(entry) => format!(
                    "{} with {} confirmation(s)",
                    entry.status, entry.confirmations
                ),
            };
            return Err(RadixError::local(
                ErrorKind::ConfirmationTimeout,
                format!(
                    "transaction {transaction} was not confirmed to {} confirmation(s) within {}s; \
                     the node's last view: {state}",
                    options.min_confirmations,
                    options.timeout.as_secs()
                ),
            ));
        }
        thread::sleep(
            options
                .interval
                .min(deadline.saturating_duration_since(now)),
        );
    }
}

/// The withdrawal flow: verify, ask the node to sign/submit, wait for a block.
///
/// This is the whole spend path this SDK legitimately offers. The signing happens
/// on the node (see the crate docs for why); `send` is an RPC, not a local
/// signature.
pub fn send_and_confirm(
    client: &RadixClient,
    to: &str,
    amount: u64,
    fee: u64,
    options: &WaitOptions,
) -> Result<Payment, RadixError> {
    verify_address(to)?;
    let sent = client.send(to, amount, fee)?;
    let confirmed = wait_for_confirmation(client, &sent.id, options)?;
    Ok(Payment { sent, confirmed })
}

/// Watch an account until its balance grows by `minimum_atoms`.
///
/// This is a balance watch, not an address scan: the chain does not expose which
/// address an output belongs to, and the node's wallet is what knows which
/// one-time notes are its own. `accounts()` is the node's scanned view, so it is
/// the right primitive.
pub fn wait_for_deposit(
    client: &RadixClient,
    account_index: usize,
    options: &DepositOptions,
) -> Result<Deposit, RadixError> {
    let deadline = Instant::now() + options.timeout;
    let mut baseline = options.since_balance;
    loop {
        let accounts = client.accounts()?;
        let account = accounts.get(account_index).ok_or_else(|| {
            RadixError::local(
                ErrorKind::InvalidArgument,
                format!(
                    "there is no account {account_index}; this node's wallet has {}",
                    accounts.len()
                ),
            )
        })?;
        if baseline.is_none() {
            baseline = Some(account.balance);
        }
        let baseline_value = baseline.unwrap_or(0);
        if account.balance.saturating_sub(baseline_value) >= options.minimum_atoms {
            verify_address(&account.address)?;
            return Ok(Deposit {
                initial_balance: baseline_value,
                balance: account.balance,
                account: account.clone(),
            });
        }
        let now = Instant::now();
        if now >= deadline {
            return Err(RadixError::local(
                ErrorKind::DepositTimeout,
                format!(
                    "account {account_index} did not receive {} atom(s) within {}s; its balance is \
                     {} atom(s) over {} note(s)",
                    options.minimum_atoms,
                    options.timeout.as_secs(),
                    account.balance,
                    account.notes
                ),
            ));
        }
        thread::sleep(
            options
                .interval
                .min(deadline.saturating_duration_since(now)),
        );
    }
}
