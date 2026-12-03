"""``radix_sdk``: a typed Python client for the Gram testnet ``/rpc/v1`` contract.

    >>> from radix_sdk import RadixClient
    >>> client = RadixClient("http://127.0.0.1:8642", token="...")
    >>> client.status().height
    0

The SDK speaks the authenticated HTTP contract (``docs/API-REFERENCE.md``) and does
everything a client legitimately can: query state, verify a deposit address,
build a send *request*, submit it, page through history, and wait for a
confirmation. It does **not** sign transactions: the SMILE tagged ring signature
needs the lattice parameters and the wallet secret, which by design never leave
the node. See ``sdk/python/README.md`` section "What signs, and where".

Nothing here is a promise of value: this is a testnet with no value and no
security claim.
"""

from __future__ import annotations

from .addresses import (
    ADDRESS_VERSION,
    CHECKSUM_BYTES,
    CHECKSUM_CHARS,
    META_PAYLOAD_BYTES,
    META_PREFIXES,
    NETWORK_PREFIXES,
    PAYLOAD_BYTES,
    AddressFormatError,
    ValidatedAddress,
    address_kind,
    is_meta_address,
    verify_address,
)
from .client import (
    ATOMS_PER_UNIT,
    CURSOR_MAX_BYTES,
    DEFAULT_TIMEOUT,
    PAGE_DEFAULT,
    PAGE_MAX,
    ApiResponse,
    RadixClient,
    RateLimitInfo,
)
from .errors import (
    AuthenticationError,
    BadRequestError,
    ConfirmationTimeout,
    DepositTimeout,
    InsecureTransportError,
    MethodNotAllowedError,
    NotFoundError,
    OperationRejectedError,
    RadixError,
    RateLimitedError,
    RequestTimeoutError,
    RequestTooLargeError,
    ServerError,
    StaleCursorError,
    TransportError,
    UnsupportedMediaTypeError,
)
from .flows import (
    Deposit,
    Payment,
    find_history_entry,
    receive_address,
    send_and_confirm,
    verify_recipient,
    wait_for_confirmation,
    wait_for_deposit,
)
from .generated_client import GENERATED_METHODS, GeneratedRpcClient
from .models import (
    Account,
    Block,
    Contact,
    Descriptor,
    FaucetStatus,
    HistoryEntry,
    MempoolEntry,
    MinedBlock,
    Page,
    ReplacementResult,
    RouteSpec,
    Status,
    SubmittedTransaction,
    SentTransaction,
)

__version__ = "0.1.0"

__all__ = [
    "ADDRESS_VERSION",
    "ATOMS_PER_UNIT",
    "Account",
    "AddressFormatError",
    "ApiResponse",
    "AuthenticationError",
    "BadRequestError",
    "Block",
    "CHECKSUM_BYTES",
    "CHECKSUM_CHARS",
    "CURSOR_MAX_BYTES",
    "ConfirmationTimeout",
    "Contact",
    "DEFAULT_TIMEOUT",
    "Deposit",
    "DepositTimeout",
    "Descriptor",
    "FaucetStatus",
    "GENERATED_METHODS",
    "GeneratedRpcClient",
    "HistoryEntry",
    "InsecureTransportError",
    "META_PAYLOAD_BYTES",
    "META_PREFIXES",
    "MempoolEntry",
    "MethodNotAllowedError",
    "MinedBlock",
    "NETWORK_PREFIXES",
    "NotFoundError",
    "OperationRejectedError",
    "PAGE_DEFAULT",
    "PAGE_MAX",
    "PAYLOAD_BYTES",
    "Page",
    "Payment",
    "RadixClient",
    "RadixError",
    "RateLimitInfo",
    "RateLimitedError",
    "ReplacementResult",
    "RequestTimeoutError",
    "RequestTooLargeError",
    "RouteSpec",
    "ServerError",
    "SentTransaction",
    "StaleCursorError",
    "Status",
    "SubmittedTransaction",
    "TransportError",
    "UnsupportedMediaTypeError",
    "ValidatedAddress",
    "address_kind",
    "find_history_entry",
    "is_meta_address",
    "receive_address",
    "send_and_confirm",
    "verify_address",
    "verify_recipient",
    "wait_for_confirmation",
    "wait_for_deposit",
]
