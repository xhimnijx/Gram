//! Typed errors for the Radix `/rpc/v1` client.
//!
//! Every refusal from the node is one JSON envelope (`docs/API-REFERENCE.md`), so
//! one error type carries the same machine-readable facts everywhere: a kind, the
//! HTTP status, the contract `code`, the node's own message, the `X-Request-Id`
//! that identifies the node log line, and `Retry-After` when the node sent one.

use std::fmt;

/// What went wrong, at the granularity a caller branches on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorKind {
    /// No HTTP reply: DNS, connection, TLS or read timeout.
    Transport,
    /// A bearer token was about to travel over cleartext HTTP to a non-loopback host.
    InsecureTransport,
    /// 400 `bad_request` / `unknown_parameter`.
    BadRequest,
    /// 400 `invalid_cursor`: restart from the first page.
    StaleCursor,
    /// 400 `rejected`: the node understood the request and refused the operation.
    Rejected,
    /// 401: no token, or a token this node does not know.
    Authentication,
    /// 404: not a `/rpc/v1` route.
    NotFound,
    /// 405: the route exists but does not answer this method.
    MethodNotAllowed,
    /// 408: the body did not arrive within the node's read deadline.
    RequestTimeout,
    /// 413: the body exceeded the node's 1 MiB bound.
    RequestTooLarge,
    /// 415: a POST without `Content-Type: application/json`.
    UnsupportedMediaType,
    /// 429: a rate-limit budget is exhausted; see `retry_after`.
    RateLimited,
    /// 5xx, including 503 `auth_not_configured`.
    Server,
    /// Any other non-2xx reply that is not one of the documented shapes.
    Http,
    /// The node answered with JSON this crate could not decode.
    Decode,
    /// A locally-excluded argument: an address that does not verify, or a bad value.
    Address,
    /// An invalid local argument (a page size out of range, a missing id, ...).
    InvalidArgument,
    /// A transaction did not confirm within the caller's timeout.
    ConfirmationTimeout,
    /// A watched account balance did not grow within the caller's timeout.
    DepositTimeout,
}

/// One failure, from the node or from the client side of the contract.
#[derive(Debug, Clone)]
pub struct RadixError {
    /// What kind of failure this is.
    pub kind: ErrorKind,
    /// The HTTP status, when there was an HTTP reply.
    pub status: Option<u16>,
    /// The contract error code (`rejected`, `rate_limited`, ...), when the node sent one.
    pub code: Option<String>,
    /// The node's own reason, verbatim. The SDK does not rewrite it.
    pub message: String,
    /// The node's `X-Request-Id`, for correlating with `node.log`.
    pub request_id: Option<String>,
    /// Whole seconds from `Retry-After`, when the node sent one.
    pub retry_after: Option<u64>,
}

impl RadixError {
    /// A client-side failure with no HTTP reply.
    pub fn local(kind: ErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            status: None,
            code: None,
            message: message.into(),
            request_id: None,
            retry_after: None,
        }
    }

    /// A transport failure (no reply).
    pub fn transport(message: impl Into<String>) -> Self {
        Self::local(ErrorKind::Transport, message)
    }

    /// Whether the node answered but refused, rather than the request failing.
    pub fn is_refusal(&self) -> bool {
        self.status.is_some()
    }
}

impl fmt::Display for RadixError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}", self.message)?;
        if let Some(status) = self.status {
            write!(formatter, " (HTTP {status}")?;
            if let Some(code) = &self.code {
                write!(formatter, ", code {code}")?;
            }
            write!(formatter, ")")?;
        }
        Ok(())
    }
}

impl std::error::Error for RadixError {}

impl From<serde_json::Error> for RadixError {
    fn from(error: serde_json::Error) -> Self {
        RadixError::local(
            ErrorKind::Decode,
            format!("the node's reply was not the documented JSON: {error}"),
        )
    }
}
