"""The exception hierarchy of the Radix RPC SDK.

Every refusal from ``/rpc/v1`` is one JSON envelope (``docs/API-REFERENCE.md``):

.. code-block:: json

    {"error": {"code": "invalid_token", "message": "...", "contract": 1}}

so every exception here carries the same four machine-readable facts: the HTTP
``status``, the contract ``code``, the node's ``message``, and the ``X-Request-Id``
that identifies the node log line for the request. An SDK that turned all of that
into a bare string would force every caller to parse prose, which is exactly the
thing a typed client exists to prevent.

``RadixError`` is the base class, so ``except RadixError`` catches every refusal
and every transport failure. ``AddressFormatError`` is separate: it is raised
before a request is made, for a recipient the node would have refused anyway.
"""

from __future__ import annotations

from typing import Any, Mapping

__all__ = [
    "AddressFormatError",
    "AuthenticationError",
    "BadRequestError",
    "ConfirmationTimeout",
    "DepositTimeout",
    "InsecureTransportError",
    "MethodNotAllowedError",
    "NotFoundError",
    "OperationRejectedError",
    "RadixError",
    "RateLimitedError",
    "RequestTimeoutError",
    "RequestTooLargeError",
    "ServerError",
    "StaleCursorError",
    "TransportError",
    "UnsupportedMediaTypeError",
    "error_from_response",
]


class RadixError(Exception):
    """Base class for every error the SDK raises.

    Attributes:
        status: the HTTP status, or ``None`` for a transport/format failure.
        code: the contract error code (``rejected``, ``rate_limited``, ...), or ``None``.
        message: the node's own reason, verbatim; the SDK does not rewrite it.
        request_id: the node's ``X-Request-Id``, useful when reading ``node.log``.
        retry_after: whole seconds from ``Retry-After``, when the node sent one.
        headers: the response headers, as a plain mapping.
        payload: the decoded error body, when it was JSON.
    """

    def __init__(
        self,
        message: str,
        *,
        status: int | None = None,
        code: str | None = None,
        request_id: str | None = None,
        retry_after: int | None = None,
        headers: Mapping[str, str] | None = None,
        payload: Any = None,
    ) -> None:
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message
        self.request_id = request_id
        self.retry_after = retry_after
        self.headers = dict(headers or {})
        self.payload = payload

    @property
    def detail(self) -> dict:
        """The error as a JSON-serialisable dict, for logs and CLI output."""
        return {
            "status": self.status,
            "code": self.code,
            "message": self.message,
            "request_id": self.request_id,
            "retry_after": self.retry_after,
        }

    def __str__(self) -> str:  # noqa: D105 - the message is the node's own reason
        return self.message


class TransportError(RadixError):
    """The request did not reach a node, or no reply came back.

    The connection failed, DNS failed, TLS verification failed, or the read timed out.
    These are not the node refusing anything; they mean there is no answer to interpret.
    """


class InsecureTransportError(RadixError):
    """A bearer token was about to travel over plain HTTP to a non-loopback host.

    The token is a bearer credential: anyone who sees the request can spend the
    node's wallet. The SDK refuses this by default, mirroring the shipped CLI,
    because a client library is where the mistake would be copied from. Pass
    ``allow_insecure_cleartext=True`` only on a private network you control.
    """


class BadRequestError(RadixError):
    """The node refused a malformed request: 400 ``bad_request`` or ``unknown_parameter``."""


class StaleCursorError(BadRequestError):
    """A ``cursor`` is not one this node issued for this list, or it has gone stale.

    Restart from the first page. A cursor names the last entry returned, not an
    offset, so this is the node refusing to return a shifted page rather than
    silently duplicating or skipping entries.
    """


class AuthenticationError(RadixError):
    """401: no bearer token, or a token this node does not know.

    Both are the same remedy: read the current token file on the node and try
    again. The ``code`` tells the two apart (``unauthenticated``/``invalid_token``).
    """


class NotFoundError(RadixError):
    """404: not a ``/rpc/v1`` route. The body lists the versions the node serves."""


class MethodNotAllowedError(RadixError):
    """405: the route exists but does not answer this method. ``Allow`` says which."""

    @property
    def allowed(self) -> tuple[str, ...]:
        allow = self.headers.get("Allow", "")
        return tuple(part.strip() for part in allow.split(",") if part.strip())


class RequestTimeoutError(RadixError):
    """408: the body did not arrive within the node's read deadline."""


class RequestTooLargeError(RadixError):
    """413: the body was above the node's 1 MiB request bound."""


class UnsupportedMediaTypeError(RadixError):
    """415: a POST without ``Content-Type: application/json``."""


class RateLimitedError(RadixError):
    """429: a rate-limit budget is exhausted. ``retry_after`` says when to come back.

    The SDK retries a 429 automatically when ``max_retries`` allows it and this is
    the error raised only when the retries are used up (or retries are disabled).
    """


class OperationRejectedError(RadixError):
    """400 ``rejected``: the node understood the request and refused the operation.

    Examples: an invalid recipient, an amount the wallet cannot cover, mining an
    empty mempool, a replacement fee that is not strictly higher, or a
    transaction that was already mined. ``message`` is the node's own reason and
    is worth showing to the user unchanged.
    """


class ServerError(RadixError):
    """5xx: a node-side failure, including ``503 auth_not_configured``.

    ``503 auth_not_configured`` is not a client credential problem: the node has
    no token configured at all, so every authenticated route is closed. The
    message says how to configure one.
    """


class ConfirmationTimeout(RadixError):
    """A transaction did not confirm within the caller's timeout.

    ``last_entry`` is the node's last view of the transaction (``None`` if it has
    not appeared yet), so a caller can report *what* it was waiting for.
    """

    def __init__(self, message: str, *, last_entry: Any = None) -> None:
        super().__init__(message)
        self.last_entry = last_entry


class DepositTimeout(RadixError):
    """A watched account balance did not reach the requested amount in time."""

    def __init__(self, message: str, *, account: Any = None) -> None:
        super().__init__(message)
        self.account = account


def error_from_response(
    status: int,
    payload: Any,
    headers: Mapping[str, str] | None = None,
    raw_text: str = "",
) -> RadixError:
    """Turn a refused HTTP reply into the most specific exception available.

    A reply that is not the documented error envelope (a proxy's HTML 502, say)
    still becomes a typed error: it is a node-side failure even if the body is
    not the node's JSON.
    """
    headers = dict(headers or {})
    code = None
    message = ""
    body = payload
    if isinstance(payload, dict) and isinstance(payload.get("error"), dict):
        error = payload["error"]
        code = error.get("code")
        message = str(error.get("message") or "")
    if not message:
        message = (raw_text or "").strip()[:400] or f"HTTP {status} with no error message"
    request_id = headers.get("X-Request-Id") or headers.get("x-request-id")
    retry_after: int | None = None
    raw_retry = headers.get("Retry-After") or headers.get("retry-after")
    if raw_retry:
        try:
            retry_after = max(0, int(raw_retry.strip()))
        except ValueError:
            retry_after = None
    if retry_after is None and isinstance(payload, dict):
        candidate = payload.get("error", {}).get("retry_after") if isinstance(payload.get("error"), dict) else None
        if isinstance(candidate, int) and not isinstance(candidate, bool):
            retry_after = candidate

    kwargs = {
        "status": status,
        "code": code,
        "request_id": request_id,
        "retry_after": retry_after,
        "headers": headers,
        "payload": body,
    }
    if status == 400 and code == "invalid_cursor":
        return StaleCursorError(message, **kwargs)
    if status == 400 and code == "rejected":
        return OperationRejectedError(message, **kwargs)
    if status == 400:
        return BadRequestError(message, **kwargs)
    if status == 401:
        return AuthenticationError(message, **kwargs)
    if status == 403:
        # Only the legacy alias can answer 403 to a v1-shaped request. It is not
        # part of the /rpc/v1 contract but a caller may hit it with base_url=/api.
        return OperationRejectedError(message, **kwargs)
    if status == 404:
        return NotFoundError(message, **kwargs)
    if status == 405:
        return MethodNotAllowedError(message, **kwargs)
    if status == 408:
        return RequestTimeoutError(message, **kwargs)
    if status == 413:
        return RequestTooLargeError(message, **kwargs)
    if status == 415:
        return UnsupportedMediaTypeError(message, **kwargs)
    if status == 429:
        return RateLimitedError(message, **kwargs)
    if status >= 500:
        return ServerError(message, **kwargs)
    return RadixError(message, **kwargs)
