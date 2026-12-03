//! Typed views of the `/rpc/v1` payloads.
//!
//! The node's JSON is the contract; these structs are a thin typed view over it,
//! not a second schema. Serde ignores fields this crate does not model, which is
//! required: the contract explicitly allows additive fields without a version
//! bump. The large, additive status and descriptor payloads keep an `extra` map so
//! nothing is silently dropped.

use std::collections::BTreeMap;

use serde::Deserialize;
use serde_json::Value;

/// One page of a paginated reply plus the `page` object's metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Page<T> {
    /// The entries of this page.
    pub items: Vec<T>,
    /// The page size that was requested (the server's effective limit).
    pub limit: u64,
    /// How many entries are in this page.
    pub count: u64,
    /// Whether another page exists. `next_cursor` is `Some` exactly when this is true.
    pub has_more: bool,
    /// Opaque continuation token; pass it back verbatim. Do not parse it.
    pub next_cursor: Option<String>,
    /// The documented maximum page size.
    pub max_limit: u64,
}

/// One block header, as `/blocks` reports it (newest first).
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct Block {
    /// Block height.
    pub height: u64,
    /// Hex block hash.
    pub hash: String,
    /// The proof-of-work nonce.
    pub nonce: u64,
    /// How many transactions the block contains.
    pub transactions: u64,
    /// Unix timestamp seconds.
    pub timestamp: i64,
}

/// One pending transaction.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct MempoolEntry {
    /// The 16-character short id.
    pub id: String,
    /// The full 64-character transaction id.
    pub txid: String,
    /// Fee in atoms.
    pub fee: u64,
    /// Number of outputs.
    pub outputs: u64,
    /// Total output value in atoms.
    pub value: u64,
    /// Whether the payload is still anchored to the tip and can be replaced/cancelled.
    pub replaceable: bool,
}

/// One confirmed or pending transaction.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct HistoryEntry {
    /// `"confirmed"` or `"pending"`.
    pub status: String,
    /// Block height for a confirmed transaction; `None` while pending.
    pub height: Option<u64>,
    /// Block timestamp for a confirmed transaction; `None` while pending.
    pub timestamp: Option<i64>,
    /// Fee in atoms.
    pub fee: u64,
    /// Total output value in atoms.
    pub value: u64,
    /// Number of outputs.
    pub outputs: u64,
    /// The 16-character short id.
    pub id: String,
    /// The full transaction id.
    pub txid: String,
    /// Blocks on top of a confirmed transaction; 0 while pending.
    pub confirmations: u64,
    /// The operator's saved label, if any.
    pub label: Option<String>,
    /// Whether a pending transaction can still be replaced/cancelled.
    pub replaceable: bool,
}

impl HistoryEntry {
    /// Whether the transaction is in a block.
    pub fn confirmed(&self) -> bool {
        self.status == "confirmed"
    }
}

/// One wallet account. `address` is a `rtxm1...` meta-address; `short` is a
/// display id, **not** a payment address.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct Account {
    /// Account index in the wallet.
    pub index: u64,
    /// Display name ("Account 1", ...).
    pub name: String,
    /// 16-character display id; not a payment address.
    pub short: String,
    /// The published receive address (a meta-address, 5011 characters).
    pub address: String,
    /// Spendable balance in atoms.
    pub balance: u64,
    /// Number of unspent notes.
    pub notes: u64,
    /// Whether the account's historic notes are consumed on-chain.
    pub spent: bool,
}

/// One saved address-book entry.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct Contact {
    /// Contact name.
    pub name: String,
    /// Contact address (the node stores it verbatim, so verify before paying it).
    pub address: String,
}

/// The node's reply to `POST /rpc/v1/send`: the **short** id, amount and fee.
///
/// The node built and signed the spend with its wallet. Use `wait_for_confirmation`
/// (or poll `history`) to learn the full `txid` and the containing block.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct SentTransaction {
    /// The 16-character short id.
    pub id: String,
    /// Fee in atoms.
    pub fee: u64,
    /// Amount sent in atoms.
    pub amount: u64,
}

/// The node's reply to `POST /rpc/v1/tx`: the short id of a verified wire spend.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct SubmittedTransaction {
    /// The 16-character short id.
    pub id: String,
}

/// The node's reply to `POST /rpc/v1/mine`.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct MinedBlock {
    /// Height of the block that was mined.
    pub height: u64,
    /// Hex hash of the block.
    pub hash: String,
    /// How many transactions it settled.
    pub transactions: u64,
}

/// The node's reply to a successful `POST /rpc/v1/replace`.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct ReplacementResult {
    /// Short id of the replacement.
    pub id: String,
    /// Full id of the replacement.
    pub txid: String,
    /// Short id of the transaction that was superseded.
    pub replaced: String,
    /// Full id of the transaction that was superseded.
    pub replaced_txid: String,
    /// The new fee in atoms.
    pub fee: u64,
}

/// A signing route's deployment state.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct TransactionPolicy {
    /// Whether the route is available on this deployment.
    pub enabled: bool,
    /// Why not, when it is not.
    pub refusal: Option<String>,
    /// A short reason, when the node sends one.
    pub short: Option<String>,
    /// The route path.
    pub route: Option<String>,
}

/// The `faucet` block of the status payload.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct FaucetStatus {
    /// The faucet account's 16-character display id.
    pub address: String,
    /// Its full meta-address.
    pub full_address: String,
    /// Balance in atoms.
    pub balance: u64,
    /// Unspent notes.
    pub notes: u64,
    /// Number of wallet accounts.
    pub accounts: u64,
}

/// The versioned surface's own state, as reported inside `status`.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct ApiInfo {
    /// The path version ("v1").
    pub version: String,
    /// The integer contract version.
    pub contract: u64,
    /// `auth.configured` from the node.
    pub auth: AuthState,
    /// `tls.enabled` from the node.
    pub tls: TlsState,
}

/// `{"configured": bool}` inside the status/descriptor payloads.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct AuthState {
    /// Whether the node has a bearer token configured at all.
    pub configured: bool,
}

/// `{"enabled": bool}` inside the status/descriptor payloads.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct TlsState {
    /// Whether the node terminates TLS itself.
    pub enabled: bool,
}

/// The deployment state of the two signing routes.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct RpcInfo {
    /// The bound address.
    pub bind: String,
    /// The authenticated send route.
    pub send: TransactionPolicy,
    /// The authenticated replace route.
    pub replace: TransactionPolicy,
}

/// The chain, wallet, node and RPC status (`GET /rpc/v1/status`).
///
/// The convenience fields are typed; everything else (supply accounting,
/// finality, p2p identity, keystore state, fee policy) is kept in `extra` because
/// the payload is large and additive. Nothing is dropped.
#[derive(Debug, Clone, Deserialize)]
pub struct Status {
    /// Chain height.
    pub height: u64,
    /// Hex tip hash.
    pub tip: String,
    /// Pending transaction count.
    pub mempool: u64,
    /// UTXO count.
    pub outputs: u64,
    /// Ring pool size.
    pub pool: u64,
    /// The prover backend in use (`python` or `rust`).
    pub backend: String,
    /// The wallet's primary account.
    pub faucet: FaucetStatus,
    /// The versioned surface's state.
    pub api: ApiInfo,
    /// The signing-route state.
    pub rpc: RpcInfo,
    /// Lattice parameters.
    pub parameters: Value,
    /// The fee policy (a flat minimum; no market).
    pub fees: Value,
    /// The machine-readable privacy claim.
    pub privacy: Value,
    /// Every other field of the node's status payload.
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// One route in the contract descriptor.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct RouteSpec {
    /// The path, for example `/rpc/v1/status`.
    pub path: String,
    /// The methods the route answers.
    pub methods: Vec<String>,
    /// Whether a bearer token is required.
    pub auth: bool,
    /// Whether the route paginates.
    pub paginated: bool,
    /// What the route is for.
    pub purpose: String,
    /// Present only on routes that spend from the node's wallet.
    #[serde(default)]
    pub spends_from_wallet: bool,
}

/// The `contract` block of the descriptor.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct ContractInfo {
    /// Contract name (`radix-rpc`).
    pub name: String,
    /// Integer contract version.
    pub version: u64,
    /// Path version prefix (`/rpc/v1`).
    pub path: String,
    /// Status (`current`).
    pub status: String,
    /// The document the contract lives in.
    pub documented: String,
    /// The compatibility statement.
    pub compatibility: String,
}

/// The `auth` block of the descriptor.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct AuthInfo {
    /// The scheme ("bearer").
    pub scheme: String,
    /// The header name (`Authorization`).
    pub header: String,
    /// Whether this node has a token configured.
    pub configured: bool,
    /// Routes that require the token.
    pub required: Vec<String>,
    /// Routes that do not.
    pub optional: Vec<String>,
    /// The honest limits of one shared token.
    pub limits: String,
}

/// The `limits.page` block of the descriptor.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct PageLimits {
    /// Default page size.
    pub default: u64,
    /// Maximum page size.
    pub max: u64,
    /// Maximum cursor length in bytes.
    pub cursor_max_bytes: u64,
}

/// The contract descriptor from `GET /rpc/v1` (the only route without a token).
#[derive(Debug, Clone, Deserialize)]
pub struct Descriptor {
    /// The testnet banner.
    pub banner: String,
    /// Contract name, version and path.
    pub contract: ContractInfo,
    /// The authentication model.
    pub auth: AuthInfo,
    /// Whether the node terminates TLS itself.
    pub tls: TlsState,
    /// The node's own description.
    pub node: Value,
    /// The route table.
    pub routes: Vec<RouteSpec>,
    /// Limits.
    pub limits: Value,
    /// Every other field (versions, deprecated, ...).
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

impl Descriptor {
    /// The descriptor's entry for `path`, if any.
    pub fn route(&self, path: &str) -> Option<&RouteSpec> {
        self.routes.iter().find(|route| route.path == path)
    }
}
