"""The ``/rpc/v1`` client: one HTTP request builder, one response parser, typed methods.

What this client does **not** do: sign. A SMILE tagged ring signature needs the
node's wallet secret and the lattice parameters, and both live on the node by
design (the SDK has no way to hold the secret, and must not ask for it). So
``send`` does not build or sign a spend; it *asks the node to build and sign one*
and returns what the node submitted. That is the honest division:

==============================  =========================================
happens in the SDK              happens on the node
==============================  =========================================
authenticate (bearer token)     hold the wallet and its secret
build the request (JSON)        select notes, build and sign the tagged proof
verify an address locally       validate the address against the lattice keys
poll status/history/blocks      own the chain and the mempool
handle 429/Retry-After          rate-limit per token and per IP
paginate with ``limit``/``cursor``  issue opaque cursors
==============================  =========================================

An SDK method named ``send`` that signed locally would be lying. Read
``sdk/python/README.md`` section "What signs, and where" before using this.
"""

from __future__ import annotations

import http.client
import ipaddress
import json
import socket
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Any, Callable, Iterator, Mapping

from .addresses import ValidatedAddress, verify_address
from .errors import (
    AuthenticationError,
    InsecureTransportError,
    RateLimitedError,
    RadixError,
    TransportError,
    error_from_response,
)
from .models import (
    Account,
    Block,
    Contact,
    Descriptor,
    HistoryEntry,
    MempoolEntry,
    MinedBlock,
    Page,
    ReplacementResult,
    SentTransaction,
    Status,
    SubmittedTransaction,
)

__all__ = [
    "ATOMS_PER_UNIT",
    "CURSOR_MAX_BYTES",
    "DEFAULT_TIMEOUT",
    "MAX_RETRIES",
    "PAGE_DEFAULT",
    "PAGE_MAX",
    "ApiResponse",
    "RadixClient",
    "RateLimitInfo",
]

#: Page sizes from the frozen contract (``docs/RPC.md`` section 7).
PAGE_DEFAULT = 50
PAGE_MAX = 200
CURSOR_MAX_BYTES = 512
#: The atomic unit of the testnet: amounts, fees and balances are integer atoms.
ATOMS_PER_UNIT = 100
#: The node answers within its own 15 s read deadline; a client should be more patient
#: than the node's slowest real operation, not less. ``send`` is the slow one.
DEFAULT_TIMEOUT = 120.0
#: Retries that are safe by construction: a 429 refusal was not executed, and a GET
#: can be repeated. A POST is never retried after a transport error, because the
#: request may have been executed even if the reply was lost.
MAX_RETRIES = 2

_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})
_USER_AGENT = "radix-sdk-python/0.1.0"


def _is_loopback(host: str | None) -> bool:
    """Whether ``host`` names only this machine, so a cleartext token stays local."""
    text = str(host or "").strip().lower()
    if text.startswith("[") and text.endswith("]"):
        text = text[1:-1]
    if text in _LOOPBACK_HOSTS:
        return True
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        return False
    mapped = getattr(address, "ipv4_mapped", None)
    return (mapped or address).is_loopback


def _header(headers: Mapping[str, str], name: str) -> str | None:
    """Case-insensitive header lookup over a plain dict."""
    wanted = name.lower()
    for key, value in headers.items():
        if key.lower() == wanted:
            return value
    return None


def _retry_after(headers: Mapping[str, str], payload: Any) -> int | None:
    """Whole seconds from ``Retry-After``, else the body's ``retry_after``, else None."""
    raw = _header(headers, "Retry-After")
    if raw:
        try:
            return max(1, int(raw.strip()))
        except ValueError:
            pass
    if isinstance(payload, dict) and isinstance(payload.get("error"), dict):
        candidate = payload["error"].get("retry_after")
        if isinstance(candidate, int) and not isinstance(candidate, bool):
            return max(1, candidate)
    return None


@dataclass(frozen=True, slots=True)
class RateLimitInfo:
    """The node's reply about the budget the request just consumed.

    ``scope`` is ``"token"`` once authenticated, ``"ip"`` before that. ``remaining``
    is whole requests left and ``reset_seconds`` is time until the bucket is full.
    """

    scope: str
    limit: int
    remaining: int
    reset_seconds: int
    policy: str

    @classmethod
    def from_headers(cls, headers: Mapping[str, str]) -> "RateLimitInfo | None":
        scope = _header(headers, "RateLimit-Scope")
        if scope is None:
            return None
        def number(name: str) -> int:
            value = _header(headers, name) or "0"
            try:
                return int(value)
            except ValueError:
                return 0
        return cls(
            scope=scope,
            limit=number("RateLimit-Limit"),
            remaining=number("RateLimit-Remaining"),
            reset_seconds=number("RateLimit-Reset"),
            policy=_header(headers, "RateLimit-Policy") or "",
        )


@dataclass(frozen=True, slots=True)
class ApiResponse:
    """One raw reply: status, decoded JSON (or None), headers and request id."""

    status: int
    payload: Any
    headers: Mapping[str, str]
    request_id: str | None
    rate_limit: RateLimitInfo | None

    def header(self, name: str) -> str | None:
        """One response header, case-insensitively."""
        return _header(self.headers, name)


class RadixClient:
    """A synchronous client for the authenticated, versioned ``/rpc/v1`` contract.

    Args:
        base_url: ``http://127.0.0.1:8642`` or an ``https://...`` deployment URL.
            The path is appended; a base URL with a path is refused rather than
            silently joining in a surprising way.
        token: the bearer token. Pass a callable to re-read it per request (token
            rotation without a restart); ``None`` is allowed for the descriptor
            only and every authenticated route will answer 401.
        timeout: socket timeout in seconds for one request.
        max_retries: retries for a 429 (safe: the request was refused before it
            ran) and for transport errors on GET/HEAD. Default 2.
        ssl_context: optional ``ssl.SSLContext`` for a private CA or a self-signed
            certificate. ``None`` verifies normally.
        allow_insecure_cleartext: send the bearer token over plain HTTP to a
            non-loopback host. Off by default, because a bearer token on the wire
            is the node's wallet. Loopback ``http://`` is always allowed.

    The client is not thread-safe: ``last_rate_limit`` is a plain attribute.
    """

    def __init__(
        self,
        base_url: str,
        token: str | Callable[[], str] | None = None,
        *,
        timeout: float = DEFAULT_TIMEOUT,
        max_retries: int = MAX_RETRIES,
        ssl_context: ssl.SSLContext | None = None,
        allow_insecure_cleartext: bool = False,
    ) -> None:
        parsed = urllib.parse.urlsplit(str(base_url or "").strip())
        if parsed.scheme not in ("http", "https"):
            raise ValueError(f"base_url must be an http:// or https:// URL, got {base_url!r}")
        if not parsed.hostname:
            raise ValueError(f"base_url has no host: {base_url!r}")
        if parsed.path not in ("", "/"):
            raise ValueError(
                "base_url must be an origin such as https://rpc.example.org, not a path; "
                f"got {base_url!r}"
            )
        if parsed.query or parsed.fragment:
            raise ValueError(f"base_url must not carry a query or fragment: {base_url!r}")
        self.base_url = f"{parsed.scheme}://{parsed.netloc}"
        if parsed.port is None and parsed.hostname and ":" in parsed.hostname:
            raise ValueError(f"base_url must bracket an IPv6 literal: {base_url!r}")
        self._scheme = parsed.scheme
        self._host = parsed.hostname
        self._token = token
        self.timeout = float(timeout)
        self.max_retries = max(0, int(max_retries))
        self.ssl_context = ssl_context
        self.allow_insecure_cleartext = bool(allow_insecure_cleartext)
        self._user_agent = _USER_AGENT
        #: The budget the last reply reported, or ``None`` for a reply that predates it.
        self.last_rate_limit: RateLimitInfo | None = None
        #: The last raw reply, for debugging and for fields this SDK does not model.
        self.last_response: ApiResponse | None = None

    # ------------------------------------------------------------- constructors
    @classmethod
    def from_token_file(
        cls, token_file: str, base_url: str, **kwargs: Any
    ) -> "RadixClient":
        """Build a client from an operator's token file (one token per line).

        The first non-blank line is used, exactly as the shipped CLI reads it. The
        file is read once; pass a callable token if the deployment rotates it.
        """
        with open(token_file, "r", encoding="utf-8") as handle:
            for line in handle:
                candidate = line.strip()
                if candidate:
                    return cls(base_url, candidate, **kwargs)
        raise ValueError(f"the token file {token_file!r} contains no token")

    @classmethod
    def from_env(
        cls,
        base_url: str,
        *,
        variable: str = "RADIX_RPC_TOKEN",
        **kwargs: Any,
    ) -> "RadixClient":
        """Build a client from ``RADIX_RPC_TOKEN`` (the node's own environment variable name)."""
        import os

        token = os.environ.get(variable)
        if not token:
            raise ValueError(f"{variable} is not set (or is empty)")
        return cls(base_url, token, **kwargs)

    def close(self) -> None:
        """Present for symmetry with other SDKs; this client holds no socket open."""

    def __enter__(self) -> "RadixClient":
        return self

    def __exit__(self, *_exc) -> None:
        self.close()

    # ------------------------------------------------------------------ plumbing
    @property
    def token(self) -> str | None:
        """The token that would be sent, or ``None`` (never logged by this client)."""
        if callable(self._token):
            return self._token()
        return self._token

    def _check_transport(self) -> None:
        if self._scheme == "http" and not _is_loopback(self._host):
            if not self.allow_insecure_cleartext:
                raise InsecureTransportError(
                    f"refusing to send a bearer token over cleartext HTTP to {self._host!r}: "
                    "use https://, or a loopback address, or pass "
                    "allow_insecure_cleartext=True only if this traffic never leaves a "
                    "network you control. The token can spend the node's wallet."
                )

    def _build_headers(self, body: bytes | None) -> dict[str, str]:
        headers = {
            "Accept": "application/json",
            "User-Agent": self._user_agent,
        }
        token = self.token
        if token:
            headers["Authorization"] = f"Bearer {token}"
        if body is not None:
            headers["Content-Type"] = "application/json"
        return headers

    def request(
        self,
        method: str,
        path: str,
        *,
        params: Mapping[str, Any] | None = None,
        json_body: Any = None,
    ) -> ApiResponse:
        """One raw request, for routes or fields this SDK does not model yet.

        Every refusal still raises the typed errors from ``radix_sdk.errors``; this
        is an escape hatch for *shapes*, not a way around error handling.
        """
        method = method.upper()
        url = self.base_url + path
        if params:
            cleaned = {key: value for key, value in params.items() if value is not None}
            if cleaned:
                url += "?" + urllib.parse.urlencode(cleaned)
        body = None if json_body is None else json.dumps(json_body).encode("utf-8")
        self._check_transport()
        headers = self._build_headers(body)

        attempt = 0
        while True:
            request = urllib.request.Request(
                url, data=body, headers=headers, method=method
            )
            try:
                with urllib.request.urlopen(
                    request, timeout=self.timeout, context=self.ssl_context
                ) as reply:
                    raw = reply.read()
                    status = reply.status
                    response_headers = {key: value for key, value in reply.headers.items()}
            except urllib.error.HTTPError as error:
                raw = error.read()
                status = error.code
                response_headers = {key: value for key, value in error.headers.items()}
            except (urllib.error.URLError, TimeoutError, socket.timeout, ConnectionError, OSError) as error:
                if attempt < self.max_retries and method in ("GET", "HEAD"):
                    attempt += 1
                    time.sleep(min(0.25 * (2 ** (attempt - 1)), 2.0))
                    continue
                reason = getattr(error, "reason", error)
                raise TransportError(
                    f"could not reach {self.base_url}: {reason}"
                ) from error

            payload = self._decode(raw)
            rate_limit = RateLimitInfo.from_headers(response_headers)
            self.last_rate_limit = rate_limit
            response = ApiResponse(
                status=status,
                payload=payload,
                headers=response_headers,
                request_id=_header(response_headers, "X-Request-Id"),
                rate_limit=rate_limit,
            )
            self.last_response = response

            if status == 429:
                wait = _retry_after(response_headers, payload)
                if attempt < self.max_retries:
                    attempt += 1
                    time.sleep(min(wait if wait is not None else 1, 60))
                    continue
                raise RateLimitedError(
                    str(payload.get("error", {}).get("message"))
                    if isinstance(payload, dict) and isinstance(payload.get("error"), dict)
                    else f"rate limited; retry after {wait} s",
                    status=status,
                    code="rate_limited",
                    request_id=response.request_id,
                    retry_after=wait,
                    headers=response_headers,
                    payload=payload,
                )
            if status >= 400:
                raise error_from_response(
                    status, payload, response_headers, raw.decode("utf-8", "replace")
                )
            return response

    @staticmethod
    def _decode(raw: bytes) -> Any:
        if not raw:
            return None
        try:
            return json.loads(raw)
        except (UnicodeDecodeError, ValueError):
            return raw.decode("utf-8", "replace")

    # -------------------------------------------------------------- typed routes
    def descriptor(self) -> Descriptor:
        """``GET /rpc/v1``: the contract descriptor. The only route without a token."""
        return Descriptor.from_json(self.request("GET", "/rpc/v1").payload or {})

    def status(self) -> Status:
        """``GET /rpc/v1/status``: chain, wallet, node and RPC status."""
        return Status.from_json(self.request("GET", "/rpc/v1/status").payload or {})

    def blocks(self, limit: int | None = None, cursor: str | None = None) -> Page[Block]:
        """``GET /rpc/v1/blocks``: newest first, anchored by height."""
        return Page.from_payload(
            self.request(
                "GET", "/rpc/v1/blocks", params=_page_params(limit, cursor)
            ).payload
            or {},
            "blocks",
            Block.from_json,
        )

    def mempool(self, limit: int | None = None, cursor: str | None = None) -> Page[MempoolEntry]:
        """``GET /rpc/v1/mempool``: the live pending queue."""
        return Page.from_payload(
            self.request(
                "GET", "/rpc/v1/mempool", params=_page_params(limit, cursor)
            ).payload
            or {},
            "mempool",
            MempoolEntry.from_json,
        )

    def history(self, limit: int | None = None, cursor: str | None = None) -> Page[HistoryEntry]:
        """``GET /rpc/v1/history``: confirmed newest-first, then pending."""
        return Page.from_payload(
            self.request(
                "GET", "/rpc/v1/history", params=_page_params(limit, cursor)
            ).payload
            or {},
            "history",
            HistoryEntry.from_json,
        )

    def accounts(self) -> tuple[Account, ...]:
        """``GET /rpc/v1/accounts``: the wallet accounts, balances and meta-addresses."""
        payload = self.request("GET", "/rpc/v1/accounts").payload or {}
        return tuple(Account.from_json(entry) for entry in payload.get("accounts") or ())

    def addressbook(self) -> tuple[Contact, ...]:
        """``GET /rpc/v1/addressbook``: saved contacts."""
        payload = self.request("GET", "/rpc/v1/addressbook").payload or {}
        return tuple(Contact.from_json(entry) for entry in payload.get("addressbook") or ())

    def save_contact(self, name: str, address: str) -> tuple[Contact, ...]:
        """``POST /rpc/v1/addressbook``: save (or replace by address) one contact."""
        if not isinstance(name, str) or not name:
            raise ValueError("a contact needs a non-empty name")
        if not isinstance(address, str) or not address:
            raise ValueError("a contact needs a non-empty address")
        payload = self.request(
            "POST", "/rpc/v1/addressbook", json_body={"name": name, "address": address}
        ).payload or {}
        return tuple(Contact.from_json(entry) for entry in payload.get("addressbook") or ())

    def settings(self) -> Mapping[str, Any]:
        """``GET /rpc/v1/settings``: the node's saved settings."""
        payload = self.request("GET", "/rpc/v1/settings").payload or {}
        return dict(payload.get("settings") or {})

    def update_settings(self, values: Mapping[str, Any]) -> Mapping[str, Any]:
        """``POST /rpc/v1/settings``: merge a JSON object of keys to values."""
        if not isinstance(values, Mapping):
            raise TypeError("update_settings expects a mapping of keys to values")
        payload = self.request(
            "POST", "/rpc/v1/settings", json_body=dict(values)
        ).payload or {}
        return dict(payload.get("settings") or {})

    # ------------------------------------------------------------- write routes
    def send(self, to: str, amount: int, fee: int = 1) -> SentTransaction:
        """``POST /rpc/v1/send``: ask the node to build, sign and submit a spend.

        The recipient is verified locally first (format, checksum, exact length) so
        a typo fails in microseconds instead of after the node's signing work. The
        node then performs the real validation -- including decoding the lattice
        keys -- and signs with its wallet. **No secret leaves the node.**

        Args:
            to: a ``gramm1...`` meta-address or an ``gram1...`` payment address of
                this network. The returned ``id`` is the 16-character short id;
                the full transaction id is on the ``history`` entry.
            amount: atoms (100 atoms = 1 unit).
            fee: atoms, at least the chain minimum of 1.
        """
        verify_address(to)
        _require_int("amount", amount)
        _require_int("fee", fee)
        if amount <= 0:
            raise ValueError("amount must be positive")
        if fee < 1:
            raise ValueError("fee must be at least 1 atom")
        payload = self.request(
            "POST", "/rpc/v1/send", json_body={"to": to, "amount": amount, "fee": fee}
        ).payload or {}
        return SentTransaction.from_json(payload)

    def mine(self) -> MinedBlock:
        """``POST /rpc/v1/mine``: mine the mempool into a block.

        Refused with ``OperationRejectedError`` when the mempool is empty (an
        empty block is not produced by this route). This is the node operator's
        action; the SDK can call it because the token authorises the whole node,
        and a local development node does not mine by itself.
        """
        return MinedBlock.from_json(self.request("POST", "/rpc/v1/mine", json_body={}).payload or {})

    def submit_transaction(self, transaction: Mapping[str, Any]) -> SubmittedTransaction:
        """``POST /rpc/v1/tx``: submit an **already-built** wire transaction.

        This SDK cannot build one: that needs the node's wallet secret and the
        proof system. This method exists for a transaction produced elsewhere
        (another node, a future offline signer); the node verifies it against the
        chain and does not sign.
        """
        if not isinstance(transaction, Mapping):
            raise TypeError("submit_transaction expects the wire transaction object")
        return SubmittedTransaction.from_json(
            self.request("POST", "/rpc/v1/tx", json_body=dict(transaction)).payload or {}
        )

    def replace_with_tx(
        self, transaction_id: str, transaction: Mapping[str, Any]
    ) -> ReplacementResult:
        """``POST /rpc/v1/replace`` with ``tx``: replace a pending transaction with a built one."""
        _require_text("transaction_id", transaction_id)
        if not isinstance(transaction, Mapping):
            raise TypeError("replace_with_tx expects the wire transaction object")
        return ReplacementResult.from_json(
            self.request(
                "POST",
                "/rpc/v1/replace",
                json_body={"id": transaction_id, "tx": dict(transaction)},
            ).payload
            or {}
        )

    def replace_signed(
        self, transaction_id: str, to: str, amount: int, fee: int
    ) -> ReplacementResult:
        """``POST /rpc/v1/replace`` signed form: the node re-signs a corrected spend.

        ``fee`` must be strictly greater than the pending transaction's fee; the
        replacement spends exactly the same tags, so only one of the two can ever
        be mined. This is not a fee bid: the chain has no fee market.
        """
        _require_text("transaction_id", transaction_id)
        verify_address(to)
        _require_int("amount", amount)
        _require_int("fee", fee)
        return ReplacementResult.from_json(
            self.request(
                "POST",
                "/rpc/v1/replace",
                json_body={"id": transaction_id, "to": to, "amount": amount, "fee": fee},
            ).payload
            or {}
        )

    def cancel(self, transaction_id: str, fee: int) -> ReplacementResult:
        """``POST /rpc/v1/replace`` cancel form: the node pays the note back to itself."""
        _require_text("transaction_id", transaction_id)
        _require_int("fee", fee)
        return ReplacementResult.from_json(
            self.request(
                "POST",
                "/rpc/v1/replace",
                json_body={"id": transaction_id, "cancel": True, "fee": fee},
            ).payload
            or {}
        )

    # ------------------------------------------------------------- pagination
    def iter_blocks(self, page_size: int = PAGE_MAX) -> Iterator[Block]:
        """Yield every block, newest first, following ``page.next_cursor``.

        A stale cursor raises ``StaleCursorError`` rather than restarting: a silent
        restart would duplicate entries the caller already saw. Catch it and start
        again (the caller knows what it has processed).
        """
        yield from self._iterate(
            lambda cursor: self.blocks(limit=_page_size(page_size), cursor=cursor),
        )

    def iter_mempool(self, page_size: int = PAGE_MAX) -> Iterator[MempoolEntry]:
        """Yield every pending transaction, following cursors. A live list may go stale."""
        yield from self._iterate(
            lambda cursor: self.mempool(limit=_page_size(page_size), cursor=cursor),
        )

    def iter_history(self, page_size: int = PAGE_MAX) -> Iterator[HistoryEntry]:
        """Yield every history entry, confirmed then pending, following cursors."""
        yield from self._iterate(
            lambda cursor: self.history(limit=_page_size(page_size), cursor=cursor),
        )

    @staticmethod
    def _iterate(fetch: Callable[[str | None], Page]) -> Iterator[Any]:
        cursor: str | None = None
        while True:
            page = fetch(cursor)
            yield from page.items
            if not page.has_more:
                return
            if page.next_cursor is None:  # pragma: no cover - the contract says never
                raise RadixError(
                    "the node reported has_more=true but sent no next_cursor; this is a "
                    "contract violation, not something a client can recover from"
                )
            cursor = page.next_cursor


# ------------------------------------------------------------------- validation
def _require_int(name: str, value: Any) -> None:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{name} must be an integer number of atoms, not {type(value).__name__}")


def _require_text(name: str, value: Any) -> None:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{name} must be a non-empty string")


def _page_params(limit: int | None, cursor: str | None) -> dict[str, Any]:
    if limit is not None:
        _page_size(limit)
    if cursor is not None and not isinstance(cursor, str):
        raise TypeError("cursor must be the opaque string from page.next_cursor")
    return {"limit": limit, "cursor": cursor}


def _page_size(limit: Any) -> int:
    _require_int("limit", limit)
    if not 1 <= limit <= PAGE_MAX:
        raise ValueError(
            f"limit must be between 1 and {PAGE_MAX} (the contract maximum), not {limit}"
        )
    return limit
