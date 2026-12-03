//! The `/rpc/v1` client: one request builder, one response parser, typed methods.
//!
//! What this client does **not** do: sign. A SMILE tagged ring signature needs the
//! node's wallet secret and the lattice parameters, and both live on the node by
//! design. `send` therefore *asks the node to build, sign and submit the spend*
//! and returns what the node submitted. A method named `send` here is an RPC, not
//! a local signature; see `README.md` section "What signs, and where".

use std::fs;
use std::io::Read;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use serde::de::DeserializeOwned;
use serde::Deserialize;
use serde_json::Value;
use url::Url;

use crate::address::verify_address;
use crate::error::{ErrorKind, RadixError};
use crate::models::{
    Account, Block, Contact, Descriptor, HistoryEntry, MempoolEntry, MinedBlock, Page,
    ReplacementResult, SentTransaction, Status, SubmittedTransaction,
};

/// Page sizes from the frozen contract (`docs/RPC.md` section 7).
pub const PAGE_DEFAULT: u64 = 50;
/// The documented maximum page size.
pub const PAGE_MAX: u64 = 200;
/// Maximum cursor length in bytes.
pub const CURSOR_MAX_BYTES: u64 = 512;
/// The testnet's atomic unit: amounts, fees and balances are integer atoms.
pub const ATOMS_PER_UNIT: u64 = 100;
/// Default request timeout. `send` with the Python prover takes 1-2 minutes, so a
/// short default would report a failure for a transaction that actually succeeds.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(120);
/// Retries that are safe by construction: a 429 was refused before it ran, and a
/// GET can be repeated. A POST is never retried after a transport error.
pub const MAX_RETRIES: u32 = 2;

const USER_AGENT: &str = "radix-sdk-rust/0.1.0";

/// A bearer token source. A function is called once per request, which is how a
/// rotated token file is picked up without rebuilding the client.
pub type TokenProvider = Arc<dyn Fn() -> Option<String> + Send + Sync>;

/// The node's reply about the budget a request consumed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RateLimitInfo {
    /// `token` once authenticated, `ip` before that.
    pub scope: String,
    /// Requests per window.
    pub limit: u64,
    /// Whole requests left.
    pub remaining: u64,
    /// Seconds until the bucket is full again.
    pub reset_seconds: u64,
    /// The `RateLimit-Policy` value.
    pub policy: String,
}

/// One raw reply: status, decoded JSON, headers and the budget it consumed.
#[derive(Debug, Clone)]
pub struct ApiResponse {
    /// The HTTP status.
    pub status: u16,
    /// The decoded body (`Value::Null` for an empty body).
    pub payload: Value,
    /// Response headers, in the order the node sent them.
    pub headers: Vec<(String, String)>,
    /// The `X-Request-Id` of the reply.
    pub request_id: Option<String>,
    /// The rate-limit budget the reply reported, if any.
    pub rate_limit: Option<RateLimitInfo>,
}

impl ApiResponse {
    /// One response header, case-insensitively.
    pub fn header(&self, name: &str) -> Option<&str> {
        let wanted = name.to_ascii_lowercase();
        self.headers
            .iter()
            .find(|(key, _)| key.to_ascii_lowercase() == wanted)
            .map(|(_, value)| value.as_str())
    }

    /// Decode the whole reply body into `T`.
    pub fn json<T: DeserializeOwned>(&self) -> Result<T, RadixError> {
        serde_json::from_value(self.payload.clone()).map_err(RadixError::from)
    }
}

/// A client for the authenticated, versioned `/rpc/v1` contract.
///
/// Construct with [`RadixClient::new`], then set the token with
/// [`with_token`](Self::with_token) / [`from_token_file`](Self::from_token_file) /
/// [`from_env`](Self::from_env). The client holds no socket and no mutable state,
/// so it can be shared across threads (`ureq::Agent` is `Send + Sync`).
pub struct RadixClient {
    base_url: String,
    origin: Url,
    token: Option<TokenProvider>,
    timeout: Duration,
    max_retries: u32,
    allow_insecure_cleartext: bool,
    agent: ureq::Agent,
}

impl std::fmt::Debug for RadixClient {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never print the token.
        formatter
            .debug_struct("RadixClient")
            .field("base_url", &self.base_url)
            .field("timeout", &self.timeout)
            .field("max_retries", &self.max_retries)
            .field("allow_insecure_cleartext", &self.allow_insecure_cleartext)
            .finish_non_exhaustive()
    }
}

fn agent_for(timeout: Duration) -> ureq::Agent {
    ureq::AgentBuilder::new()
        .timeout(timeout)
        .user_agent(USER_AGENT)
        .build()
}

fn is_loopback(hostname: &str) -> bool {
    let host = hostname
        .strip_prefix('[')
        .and_then(|inner| inner.strip_suffix(']'))
        .unwrap_or(hostname)
        .to_ascii_lowercase();
    host == "127.0.0.1" || host == "::1" || host == "localhost" || host.starts_with("127.")
}

impl RadixClient {
    /// Build a client for `base_url`, which must be an origin (`http://127.0.0.1:8642`).
    pub fn new(base_url: &str) -> Result<Self, RadixError> {
        let origin = Url::parse(base_url).map_err(|error| {
            RadixError::local(
                ErrorKind::InvalidArgument,
                format!("base_url must be an http:// or https:// URL: {error}"),
            )
        })?;
        if origin.scheme() != "http" && origin.scheme() != "https" {
            return Err(RadixError::local(
                ErrorKind::InvalidArgument,
                format!("base_url must be http:// or https://, got {base_url:?}"),
            ));
        }
        if origin.path() != "/" || origin.query().is_some() || origin.fragment().is_some() {
            return Err(RadixError::local(
                ErrorKind::InvalidArgument,
                format!("base_url must be an origin such as https://rpc.example.org, not a path: {base_url:?}"),
            ));
        }
        let base = format!("{}://{}", origin.scheme(), origin_host_port(&origin));
        Ok(Self {
            base_url: base,
            origin,
            token: None,
            timeout: DEFAULT_TIMEOUT,
            max_retries: MAX_RETRIES,
            allow_insecure_cleartext: false,
            agent: agent_for(DEFAULT_TIMEOUT),
        })
    }

    /// Set the bearer token.
    pub fn with_token(mut self, token: impl Into<String>) -> Self {
        let token = token.into();
        self.token = Some(Arc::new(move || Some(token.clone())));
        self
    }

    /// Set a token *provider*, called once per request (rotation without a restart).
    pub fn with_token_provider(mut self, provider: TokenProvider) -> Self {
        self.token = Some(provider);
        self
    }

    /// Read the first non-blank line of an operator's token file, as the CLI does.
    pub fn from_token_file(
        token_file: &std::path::Path,
        base_url: &str,
    ) -> Result<Self, RadixError> {
        let text = fs::read_to_string(token_file).map_err(|error| {
            RadixError::local(
                ErrorKind::InvalidArgument,
                format!(
                    "could not read the token file {}: {error}",
                    token_file.display()
                ),
            )
        })?;
        let token = text
            .lines()
            .map(str::trim)
            .find(|line| !line.is_empty())
            .ok_or_else(|| {
                RadixError::local(
                    ErrorKind::InvalidArgument,
                    format!("the token file {} contains no token", token_file.display()),
                )
            })?;
        Ok(Self::new(base_url)?.with_token(token))
    }

    /// Build a client from `RADIX_RPC_TOKEN` (the node's own environment variable name).
    pub fn from_env(base_url: &str) -> Result<Self, RadixError> {
        let token = std::env::var("RADIX_RPC_TOKEN").map_err(|_| {
            RadixError::local(
                ErrorKind::InvalidArgument,
                "RADIX_RPC_TOKEN is not set (or is empty)",
            )
        })?;
        if token.is_empty() {
            return Err(RadixError::local(
                ErrorKind::InvalidArgument,
                "RADIX_RPC_TOKEN is empty",
            ));
        }
        Ok(Self::new(base_url)?.with_token(token))
    }

    /// Change the request timeout.
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self.agent = agent_for(timeout);
        self
    }

    /// Change how many times a 429 (and a GET transport error) is retried.
    pub fn with_max_retries(mut self, retries: u32) -> Self {
        self.max_retries = retries;
        self
    }

    /// Allow the bearer token over cleartext HTTP to a non-loopback host.
    ///
    /// Off by default: the token can spend the node's wallet. Loopback `http://`
    /// is always allowed.
    pub fn with_insecure_cleartext(mut self, allow: bool) -> Self {
        self.allow_insecure_cleartext = allow;
        self
    }

    /// The origin this client talks to.
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    fn check_transport(&self) -> Result<(), RadixError> {
        if self.origin.scheme() == "https" {
            return Ok(());
        }
        let host = self.origin.host_str().unwrap_or_default();
        if is_loopback(host) || self.allow_insecure_cleartext {
            return Ok(());
        }
        Err(RadixError::local(
            ErrorKind::InsecureTransport,
            format!(
                "refusing to send a bearer token over cleartext HTTP to {host:?}: use https://, a \
                 loopback address, or allow cleartext explicitly only on a network you control. \
                 The token can spend the node's wallet."
            ),
        ))
    }

    fn token_value(&self) -> Option<String> {
        self.token.as_ref().and_then(|provider| provider())
    }

    /// One raw request, for routes or fields this client does not model yet.
    ///
    /// Every refusal is still a typed `RadixError`; this is an escape hatch for
    /// *shapes*, not a way around error handling.
    pub fn request(
        &self,
        method: &str,
        path: &str,
        params: &[(&str, String)],
        json_body: Option<&Value>,
    ) -> Result<ApiResponse, RadixError> {
        self.check_transport()?;
        let method = method.to_ascii_uppercase();
        let mut url = Url::parse(&format!("{}{}", self.base_url, path)).map_err(|error| {
            RadixError::local(
                ErrorKind::InvalidArgument,
                format!("bad request path {path:?}: {error}"),
            )
        })?;
        if !params.is_empty() {
            let mut pairs = url.query_pairs_mut();
            for (key, value) in params {
                pairs.append_pair(key, value);
            }
        }
        let body = match json_body {
            Some(value) => Some(serde_json::to_vec(value)?),
            None => None,
        };
        let mut attempt: u32 = 0;
        loop {
            let mut request = self.agent.request(&method, url.as_str());
            request = request.set("Accept", "application/json");
            if let Some(token) = self.token_value() {
                request = request.set("Authorization", &format!("Bearer {token}"));
            }
            if body.is_some() {
                request = request.set("Content-Type", "application/json");
            }
            let result = match &body {
                Some(bytes) => request.send_bytes(bytes),
                None => request.call(),
            };

            let (status, headers, text): (u16, Vec<(String, String)>, String) = match result {
                Ok(response) => {
                    let status = response.status();
                    let headers = response
                        .headers_names()
                        .into_iter()
                        .filter_map(|name| {
                            response
                                .header(&name)
                                .map(|value| (name, value.to_string()))
                        })
                        .collect();
                    let mut text = String::new();
                    response
                        .into_reader()
                        .take(4 * 1024 * 1024)
                        .read_to_string(&mut text)
                        .map_err(|error| {
                            RadixError::transport(format!("could not read the reply: {error}"))
                        })?;
                    (status, headers, text)
                }
                Err(ureq::Error::Status(status, response)) => {
                    let headers = response
                        .headers_names()
                        .into_iter()
                        .filter_map(|name| {
                            response
                                .header(&name)
                                .map(|value| (name, value.to_string()))
                        })
                        .collect();
                    let mut text = String::new();
                    let _ = response
                        .into_reader()
                        .take(1024 * 1024)
                        .read_to_string(&mut text);
                    (status, headers, text)
                }
                Err(ureq::Error::Transport(transport)) => {
                    if attempt < self.max_retries && (method == "GET" || method == "HEAD") {
                        attempt += 1;
                        thread::sleep(Duration::from_millis((250u64 << (attempt - 1)).min(2000)));
                        continue;
                    }
                    return Err(RadixError::transport(format!(
                        "could not reach {}: {transport}",
                        self.base_url
                    )));
                }
            };

            let payload: Value = if text.trim().is_empty() {
                Value::Null
            } else {
                serde_json::from_str(&text).unwrap_or(Value::String(text.clone()))
            };
            let header = |name: &str| -> Option<String> {
                let wanted = name.to_ascii_lowercase();
                headers
                    .iter()
                    .find(|(key, _)| key.to_ascii_lowercase() == wanted)
                    .map(|(_, value)| value.clone())
            };
            let rate_limit = rate_limit_from(&headers);
            let request_id = header("x-request-id");

            if status == 429 {
                let wait = retry_after_from(&headers, &payload);
                if attempt < self.max_retries {
                    attempt += 1;
                    thread::sleep(Duration::from_secs(wait.unwrap_or(1).min(60)));
                    continue;
                }
                return Err(classify(status, &payload, &text, &headers));
            }
            if status >= 400 {
                return Err(classify(status, &payload, &text, &headers));
            }
            return Ok(ApiResponse {
                status,
                payload,
                headers,
                request_id,
                rate_limit,
            });
        }
    }

    fn get(&self, path: &str, params: &[(&str, String)]) -> Result<ApiResponse, RadixError> {
        self.request("GET", path, params, None)
    }

    fn post(&self, path: &str, body: &Value) -> Result<ApiResponse, RadixError> {
        self.request("POST", path, &[], Some(body))
    }

    // ------------------------------------------------------------ typed routes
    /// `GET /rpc/v1`: the contract descriptor. The only route without a token.
    pub fn descriptor(&self) -> Result<Descriptor, RadixError> {
        self.get("/rpc/v1", &[])?.json()
    }

    /// `GET /rpc/v1/status`: chain, wallet, node and RPC status.
    pub fn status(&self) -> Result<Status, RadixError> {
        self.get("/rpc/v1/status", &[])?.json()
    }

    /// `GET /rpc/v1/blocks`: newest first, anchored by height.
    pub fn blocks(
        &self,
        limit: Option<u64>,
        cursor: Option<&str>,
    ) -> Result<Page<Block>, RadixError> {
        let params = page_params(limit, cursor)?;
        page_from(self.get("/rpc/v1/blocks", &params)?.payload, "blocks")
    }

    /// `GET /rpc/v1/mempool`: the live pending queue.
    pub fn mempool(
        &self,
        limit: Option<u64>,
        cursor: Option<&str>,
    ) -> Result<Page<MempoolEntry>, RadixError> {
        let params = page_params(limit, cursor)?;
        page_from(self.get("/rpc/v1/mempool", &params)?.payload, "mempool")
    }

    /// `GET /rpc/v1/history`: confirmed newest-first, then pending.
    pub fn history(
        &self,
        limit: Option<u64>,
        cursor: Option<&str>,
    ) -> Result<Page<HistoryEntry>, RadixError> {
        let params = page_params(limit, cursor)?;
        page_from(self.get("/rpc/v1/history", &params)?.payload, "history")
    }

    /// `GET /rpc/v1/accounts`: wallet accounts, balances and meta-addresses.
    pub fn accounts(&self) -> Result<Vec<Account>, RadixError> {
        #[derive(Deserialize)]
        struct Envelope {
            accounts: Vec<Account>,
        }
        Ok(self
            .get("/rpc/v1/accounts", &[])?
            .json::<Envelope>()?
            .accounts)
    }

    /// `GET /rpc/v1/addressbook`: saved contacts.
    pub fn addressbook(&self) -> Result<Vec<Contact>, RadixError> {
        #[derive(Deserialize)]
        struct Envelope {
            addressbook: Vec<Contact>,
        }
        Ok(self
            .get("/rpc/v1/addressbook", &[])?
            .json::<Envelope>()?
            .addressbook)
    }

    /// `POST /rpc/v1/addressbook`: save (or replace by address) one contact.
    pub fn save_contact(&self, name: &str, address: &str) -> Result<Vec<Contact>, RadixError> {
        if name.is_empty() || address.is_empty() {
            return Err(RadixError::local(
                ErrorKind::InvalidArgument,
                "a contact needs a non-empty name and address",
            ));
        }
        #[derive(Deserialize)]
        struct Envelope {
            addressbook: Vec<Contact>,
        }
        let body = serde_json::json!({ "name": name, "address": address });
        Ok(self
            .post("/rpc/v1/addressbook", &body)?
            .json::<Envelope>()?
            .addressbook)
    }

    /// `GET /rpc/v1/settings`: the node's saved settings.
    pub fn settings(&self) -> Result<Value, RadixError> {
        #[derive(Deserialize)]
        struct Envelope {
            settings: Value,
        }
        Ok(self
            .get("/rpc/v1/settings", &[])?
            .json::<Envelope>()?
            .settings)
    }

    /// `POST /rpc/v1/settings`: merge a JSON object of keys to values.
    pub fn update_settings(&self, values: &Value) -> Result<Value, RadixError> {
        if !values.is_object() {
            return Err(RadixError::local(
                ErrorKind::InvalidArgument,
                "update_settings expects a JSON object of keys to values",
            ));
        }
        #[derive(Deserialize)]
        struct Envelope {
            settings: Value,
        }
        Ok(self
            .post("/rpc/v1/settings", values)?
            .json::<Envelope>()?
            .settings)
    }

    /// `POST /rpc/v1/send`: ask the node to **build, sign and submit** a spend.
    ///
    /// The recipient is verified locally first; the node does the real key
    /// validation and signs with its wallet. No secret leaves the node. Returns
    /// the node's `{id, fee, amount}`, where `id` is the 16-character short id.
    pub fn send(&self, to: &str, amount: u64, fee: u64) -> Result<SentTransaction, RadixError> {
        verify_address(to)?;
        if amount == 0 {
            return Err(RadixError::local(
                ErrorKind::InvalidArgument,
                "amount must be positive",
            ));
        }
        if fee == 0 {
            return Err(RadixError::local(
                ErrorKind::InvalidArgument,
                "fee must be at least 1 atom",
            ));
        }
        let body = serde_json::json!({ "to": to, "amount": amount, "fee": fee });
        self.post("/rpc/v1/send", &body)?.json()
    }

    /// `POST /rpc/v1/mine`: mine the mempool into a block. Refuses an empty mempool.
    pub fn mine(&self) -> Result<MinedBlock, RadixError> {
        self.post("/rpc/v1/mine", &serde_json::json!({}))?.json()
    }

    /// `POST /rpc/v1/tx`: submit an **already-built** wire transaction.
    ///
    /// This crate cannot build one (that needs the wallet secret and the proof
    /// system); the node verifies it against the chain and does not sign.
    pub fn submit_transaction(
        &self,
        transaction: &Value,
    ) -> Result<SubmittedTransaction, RadixError> {
        if !transaction.is_object() {
            return Err(RadixError::local(
                ErrorKind::InvalidArgument,
                "submit_transaction expects the wire transaction object",
            ));
        }
        self.post("/rpc/v1/tx", transaction)?.json()
    }

    /// `POST /rpc/v1/replace` with `tx`: replace a pending transaction with a built one.
    pub fn replace_with_tx(
        &self,
        transaction_id: &str,
        transaction: &Value,
    ) -> Result<ReplacementResult, RadixError> {
        require_reference(transaction_id)?;
        if !transaction.is_object() {
            return Err(RadixError::local(
                ErrorKind::InvalidArgument,
                "replace_with_tx expects the wire transaction object",
            ));
        }
        let body = serde_json::json!({ "id": transaction_id, "tx": transaction });
        self.post("/rpc/v1/replace", &body)?.json()
    }

    /// `POST /rpc/v1/replace` signed form: the node re-signs a corrected spend.
    ///
    /// `fee` must be strictly greater than the pending transaction's fee; this is
    /// not a fee bid (the chain has no fee market).
    pub fn replace_signed(
        &self,
        transaction_id: &str,
        to: &str,
        amount: u64,
        fee: u64,
    ) -> Result<ReplacementResult, RadixError> {
        require_reference(transaction_id)?;
        verify_address(to)?;
        let body = serde_json::json!({
            "id": transaction_id, "to": to, "amount": amount, "fee": fee
        });
        self.post("/rpc/v1/replace", &body)?.json()
    }

    /// `POST /rpc/v1/replace` cancel form: the node pays the note back to itself.
    pub fn cancel(&self, transaction_id: &str, fee: u64) -> Result<ReplacementResult, RadixError> {
        require_reference(transaction_id)?;
        let body = serde_json::json!({ "id": transaction_id, "cancel": true, "fee": fee });
        self.post("/rpc/v1/replace", &body)?.json()
    }

    // --------------------------------------------------------------- pagination
    /// Every block, newest first, following all pages.
    pub fn all_blocks(&self, page_size: u64) -> Result<Vec<Block>, RadixError> {
        collect_pages(|cursor| self.blocks(Some(page_size), cursor))
    }

    /// Every pending transaction, following all pages. A live list may go stale.
    pub fn all_mempool(&self, page_size: u64) -> Result<Vec<MempoolEntry>, RadixError> {
        collect_pages(|cursor| self.mempool(Some(page_size), cursor))
    }

    /// Every history entry, confirmed then pending, following all pages.
    pub fn all_history(&self, page_size: u64) -> Result<Vec<HistoryEntry>, RadixError> {
        collect_pages(|cursor| self.history(Some(page_size), cursor))
    }
}

fn origin_host_port(url: &Url) -> String {
    match url.port() {
        Some(port) => format!("{}:{port}", url.host_str().unwrap_or_default()),
        None => url.host_str().unwrap_or_default().to_string(),
    }
}

fn require_reference(value: &str) -> Result<(), RadixError> {
    if value.trim().is_empty() {
        return Err(RadixError::local(
            ErrorKind::InvalidArgument,
            "a transaction id must be the short id, full id, or a unique prefix",
        ));
    }
    Ok(())
}

fn page_params(
    limit: Option<u64>,
    cursor: Option<&str>,
) -> Result<Vec<(&'static str, String)>, RadixError> {
    let mut params: Vec<(&'static str, String)> = Vec::new();
    if let Some(limit) = limit {
        if !(1..=PAGE_MAX).contains(&limit) {
            return Err(RadixError::local(
                ErrorKind::InvalidArgument,
                format!("limit must be between 1 and {PAGE_MAX} (the contract maximum)"),
            ));
        }
        params.push(("limit", limit.to_string()));
    }
    if let Some(cursor) = cursor {
        if cursor.len() as u64 > CURSOR_MAX_BYTES {
            return Err(RadixError::local(
                ErrorKind::InvalidArgument,
                format!("cursor is longer than the {CURSOR_MAX_BYTES}-byte contract maximum"),
            ));
        }
        params.push(("cursor", cursor.to_string()));
    }
    Ok(params)
}

fn page_from<T: DeserializeOwned>(payload: Value, key: &str) -> Result<Page<T>, RadixError> {
    let entries = payload
        .get(key)
        .cloned()
        .unwrap_or(Value::Array(Vec::new()));
    let items: Vec<T> = serde_json::from_value(entries)?;
    let page = payload
        .get("page")
        .cloned()
        .unwrap_or(Value::Object(Default::default()));
    let number = |name: &str| page.get(name).and_then(Value::as_u64).unwrap_or(0);
    let has_more = page
        .get("has_more")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    Ok(Page {
        items,
        limit: number("limit"),
        count: number("count"),
        has_more,
        next_cursor: if has_more {
            page.get("next_cursor")
                .and_then(Value::as_str)
                .map(str::to_string)
        } else {
            None
        },
        max_limit: number("max_limit"),
    })
}

fn collect_pages<T, F>(mut fetch: F) -> Result<Vec<T>, RadixError>
where
    F: FnMut(Option<&str>) -> Result<Page<T>, RadixError>,
{
    let mut out = Vec::new();
    let mut cursor: Option<String> = None;
    loop {
        let page = fetch(cursor.as_deref())?;
        out.extend(page.items);
        if !page.has_more {
            return Ok(out);
        }
        cursor = page.next_cursor.clone();
        if cursor.is_none() {
            return Err(RadixError::local(
                ErrorKind::Decode,
                "the node reported has_more=true but sent no next_cursor; this is a contract \
                 violation, not something a client can recover from",
            ));
        }
    }
}

fn rate_limit_from(headers: &[(String, String)]) -> Option<RateLimitInfo> {
    let header = |name: &str| -> Option<String> {
        let wanted = name.to_ascii_lowercase();
        headers
            .iter()
            .find(|(key, _)| key.to_ascii_lowercase() == wanted)
            .map(|(_, value)| value.clone())
    };
    let scope = header("ratelimit-scope")?;
    let number = |name: &str| {
        header(name)
            .and_then(|value| value.parse::<u64>().ok())
            .unwrap_or(0)
    };
    Some(RateLimitInfo {
        scope,
        limit: number("ratelimit-limit"),
        remaining: number("ratelimit-remaining"),
        reset_seconds: number("ratelimit-reset"),
        policy: header("ratelimit-policy").unwrap_or_default(),
    })
}

fn retry_after_from(headers: &[(String, String)], payload: &Value) -> Option<u64> {
    let wanted = "retry-after";
    if let Some((_, value)) = headers
        .iter()
        .find(|(key, _)| key.to_ascii_lowercase() == wanted)
    {
        if let Ok(parsed) = value.trim().parse::<u64>() {
            return Some(parsed.max(1));
        }
    }
    payload
        .get("error")
        .and_then(|error| error.get("retry_after"))
        .and_then(Value::as_u64)
        .map(|value| value.max(1))
}

fn classify(status: u16, payload: &Value, raw: &str, headers: &[(String, String)]) -> RadixError {
    let code = payload
        .get("error")
        .and_then(|error| error.get("code"))
        .and_then(Value::as_str)
        .map(str::to_string);
    let message = payload
        .get("error")
        .and_then(|error| error.get("message"))
        .and_then(Value::as_str)
        .map(str::to_string)
        .unwrap_or_else(|| {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                format!("HTTP {status} with no error message")
            } else {
                trimmed.chars().take(400).collect()
            }
        });
    let request_id = headers
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case("x-request-id"))
        .map(|(_, value)| value.clone());
    let retry_after = retry_after_from(headers, payload);
    let kind = match (status, code.as_deref()) {
        (400, Some("invalid_cursor")) => ErrorKind::StaleCursor,
        (400, Some("rejected")) => ErrorKind::Rejected,
        (400, _) => ErrorKind::BadRequest,
        (401, _) => ErrorKind::Authentication,
        (403, _) => ErrorKind::Rejected,
        (404, _) => ErrorKind::NotFound,
        (405, _) => ErrorKind::MethodNotAllowed,
        (408, _) => ErrorKind::RequestTimeout,
        (413, _) => ErrorKind::RequestTooLarge,
        (415, _) => ErrorKind::UnsupportedMediaType,
        (429, _) => ErrorKind::RateLimited,
        (500..=599, _) => ErrorKind::Server,
        _ => ErrorKind::Http,
    };
    RadixError {
        kind,
        status: Some(status),
        code,
        message,
        request_id,
        retry_after,
    }
}
