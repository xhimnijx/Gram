//! Rust client for the Radix testnet `/rpc/v1` contract.
//!
//! The crate speaks the authenticated, versioned HTTP contract
//! (`docs/API-REFERENCE.md`): it queries state, verifies deposit addresses,
//! paginates, handles the documented error envelopes and rate limits, and asks the
//! node to build/sign/submit a spend.
//!
//! **It does not sign transactions.** A spend is a SMILE tagged ring signature over
//! 1024 ring members; producing it needs the lattice parameters and the wallet's
//! secret key, and both live on the node by design. `send` is an RPC that asks the
//! node to sign and submit; no secret is ever held by this crate. See `README.md`.
//!
//! ```no_run
//! use radix_sdk::flows::{receive_address, send_and_confirm, WaitOptions};
//! use radix_sdk::RadixClient;
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let client = RadixClient::from_token_file(".radix-demo/rpc-token".as_ref(), "http://127.0.0.1:8642")?;
//! let deposit_account = receive_address(&client, 0)?;
//! let payment = send_and_confirm(
//!     &client,
//!     &deposit_account.address,
//!     10,
//!     1,
//!     &WaitOptions { auto_mine: true, ..WaitOptions::default() },
//! )?;
//! println!("confirmed in block {}", payment.confirmed.height.unwrap_or_default());
//! # Ok(())
//! # }
//! ```

#![deny(missing_docs)]
#![forbid(unsafe_code)]

pub mod address;
pub mod client;
pub mod error;
pub mod flows;
pub mod models;

pub use address::{
    address_kind, is_meta_address, verify_address, verify_address_on, AddressKind, ValidatedAddress,
};
pub use client::{
    ApiResponse, RadixClient, RateLimitInfo, ATOMS_PER_UNIT, CURSOR_MAX_BYTES, DEFAULT_TIMEOUT,
    MAX_RETRIES, PAGE_DEFAULT, PAGE_MAX,
};
pub use error::{ErrorKind, RadixError};
pub use flows::{
    find_history_entry, receive_address, send_and_confirm, wait_for_confirmation, wait_for_deposit,
    Deposit, DepositOptions, Payment, WaitOptions,
};
pub use models::{
    Account, ApiInfo, AuthInfo, AuthState, Block, Contact, ContractInfo, Descriptor, FaucetStatus,
    HistoryEntry, MempoolEntry, MinedBlock, Page, PageLimits, ReplacementResult, RouteSpec,
    RpcInfo, SentTransaction, Status, SubmittedTransaction, TlsState, TransactionPolicy,
};

/// The crate version.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
