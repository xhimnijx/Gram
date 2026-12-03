"""Typed views of the ``/rpc/v1`` payloads.

The node's JSON is the contract; these classes are a thin typed view over it, not a
second schema. Every class keeps the decoded mapping it came from where the field
list is not exhaustive (``Status.raw``, ``Descriptor.raw``), and every parser is
tolerant of *additive* fields -- the contract explicitly allows new fields without
a version bump, so a client that rejected an unexpected key would break on a
backwards-compatible node upgrade.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Generic, Iterator, Mapping, TypeVar

__all__ = [
    "Account",
    "ApiInfo",
    "Block",
    "Contact",
    "Descriptor",
    "FaucetStatus",
    "HistoryEntry",
    "MempoolEntry",
    "MinedBlock",
    "Page",
    "RateLimitBudget",
    "ReplacementResult",
    "RouteSpec",
    "RpcInfo",
    "SentTransaction",
    "Status",
    "SubmittedTransaction",
    "TransactionPolicy",
]

T = TypeVar("T")


def _as_int(value: Any, default: int = 0) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        try:
            return int(value)
        except (TypeError, ValueError):
            return default
    return value


def _as_str(value: Any, default: str = "") -> str:
    return value if isinstance(value, str) else default


@dataclass(frozen=True, slots=True)
class Page(Generic[T]):
    """One page of a paginated list plus the ``page`` object's metadata.

    ``next_cursor`` is opaque and must be passed back verbatim. It is ``None``
    exactly when ``has_more`` is false.
    """

    items: tuple[T, ...]
    limit: int
    count: int
    has_more: bool
    next_cursor: str | None
    max_limit: int

    def __iter__(self) -> Iterator[T]:  # noqa: D105 - a page is iterable over its items
        return iter(self.items)

    def __len__(self) -> int:  # noqa: D105 - a page is a sized container
        return len(self.items)

    def __getitem__(self, index):  # noqa: D105 - a page is indexable
        return self.items[index]

    @classmethod
    def from_payload(cls, payload: Mapping[str, Any], key: str, item_parser) -> "Page":
        entries = payload.get(key) or []
        page = payload.get("page") or {}
        return cls(
            items=tuple(item_parser(entry) for entry in entries),
            limit=_as_int(page.get("limit")),
            count=_as_int(page.get("count"), len(entries)),
            has_more=bool(page.get("has_more")),
            next_cursor=page.get("next_cursor") if page.get("has_more") else None,
            max_limit=_as_int(page.get("max_limit")),
        )


@dataclass(frozen=True, slots=True)
class Block:
    """One block header as the node reports it (newest first in ``/blocks``)."""

    height: int
    hash: str
    nonce: int
    transactions: int
    timestamp: int

    @classmethod
    def from_json(cls, entry: Mapping[str, Any]) -> "Block":
        return cls(
            height=_as_int(entry.get("height")),
            hash=_as_str(entry.get("hash")),
            nonce=_as_int(entry.get("nonce")),
            transactions=_as_int(entry.get("transactions")),
            timestamp=_as_int(entry.get("timestamp")),
        )


@dataclass(frozen=True, slots=True)
class MempoolEntry:
    """One pending transaction. ``replaceable`` is only true while it is anchored to the tip."""

    id: str
    txid: str
    fee: int
    outputs: int
    value: int
    replaceable: bool

    @classmethod
    def from_json(cls, entry: Mapping[str, Any]) -> "MempoolEntry":
        return cls(
            id=_as_str(entry.get("id")),
            txid=_as_str(entry.get("txid")),
            fee=_as_int(entry.get("fee")),
            outputs=_as_int(entry.get("outputs")),
            value=_as_int(entry.get("value")),
            replaceable=bool(entry.get("replaceable")),
        )


@dataclass(frozen=True, slots=True)
class HistoryEntry:
    """One confirmed or pending transaction.

    ``status`` is ``"confirmed"`` or ``"pending"``. For a confirmed entry
    ``height``/``timestamp`` are set and ``confirmations`` counts blocks on top;
    for a pending one they are ``None``, ``confirmations`` is 0, and
    ``replaceable`` says whether a replacement is still possible. ``label`` is the
    operator's saved name for the transaction, if any.
    """

    status: str
    height: int | None
    timestamp: int | None
    fee: int
    value: int
    outputs: int
    id: str
    txid: str
    confirmations: int
    label: str | None
    replaceable: bool

    @property
    def confirmed(self) -> bool:
        """Whether the transaction is in a block."""
        return self.status == "confirmed"

    @classmethod
    def from_json(cls, entry: Mapping[str, Any]) -> "HistoryEntry":
        height = entry.get("height")
        timestamp = entry.get("timestamp")
        label = entry.get("label")
        return cls(
            status=_as_str(entry.get("status")),
            height=None if height is None else _as_int(height),
            timestamp=None if timestamp is None else _as_int(timestamp),
            fee=_as_int(entry.get("fee")),
            value=_as_int(entry.get("value")),
            outputs=_as_int(entry.get("outputs")),
            id=_as_str(entry.get("id")),
            txid=_as_str(entry.get("txid")),
            confirmations=_as_int(entry.get("confirmations")),
            label=label if isinstance(label, str) else None,
            replaceable=bool(entry.get("replaceable")),
        )


@dataclass(frozen=True, slots=True)
class Account:
    """One wallet account.

    ``address`` is a **meta-address** (``gramm1...``, 5010 characters), the one to
    publish for deposits. ``short`` is a 16-hex-character display id, *not* a
    payment address. ``spent`` says the account's historic notes are already
    consumed on-chain.
    """

    index: int
    name: str
    short: str
    address: str
    balance: int
    notes: int
    spent: bool

    @classmethod
    def from_json(cls, entry: Mapping[str, Any]) -> "Account":
        return cls(
            index=_as_int(entry.get("index")),
            name=_as_str(entry.get("name")),
            short=_as_str(entry.get("short")),
            address=_as_str(entry.get("address")),
            balance=_as_int(entry.get("balance")),
            notes=_as_int(entry.get("notes")),
            spent=bool(entry.get("spent")),
        )


@dataclass(frozen=True, slots=True)
class Contact:
    """One saved address-book entry."""

    name: str
    address: str

    @classmethod
    def from_json(cls, entry: Mapping[str, Any]) -> "Contact":
        return cls(name=_as_str(entry.get("name")), address=_as_str(entry.get("address")))


@dataclass(frozen=True, slots=True)
class SentTransaction:
    """The node's reply to ``POST /rpc/v1/send``: the **short** id, amount and fee.

    The node built and signed this spend with its wallet; the SDK only asked for
    it. Use ``wait_for_confirmation`` (or poll ``history``) to learn the full
    ``txid`` and the block that contains it.
    """

    id: str
    fee: int
    amount: int

    @classmethod
    def from_json(cls, entry: Mapping[str, Any]) -> "SentTransaction":
        return cls(
            id=_as_str(entry.get("id")),
            fee=_as_int(entry.get("fee")),
            amount=_as_int(entry.get("amount")),
        )


@dataclass(frozen=True, slots=True)
class SubmittedTransaction:
    """The node's reply to ``POST /rpc/v1/tx``: the short id of a verified wire spend."""

    id: str

    @classmethod
    def from_json(cls, entry: Mapping[str, Any]) -> "SubmittedTransaction":
        return cls(id=_as_str(entry.get("id")))


@dataclass(frozen=True, slots=True)
class MinedBlock:
    """The node's reply to ``POST /rpc/v1/mine``."""

    height: int
    hash: str
    transactions: int

    @classmethod
    def from_json(cls, entry: Mapping[str, Any]) -> "MinedBlock":
        return cls(
            height=_as_int(entry.get("height")),
            hash=_as_str(entry.get("hash")),
            transactions=_as_int(entry.get("transactions")),
        )


@dataclass(frozen=True, slots=True)
class ReplacementResult:
    """The node's reply to ``POST /rpc/v1/replace``.

    ``id``/``replaced`` are the 16-character short forms; ``txid``/``replaced_txid``
    are the full ids. Only one of the pair can ever be mined.
    """

    id: str
    txid: str
    replaced: str
    replaced_txid: str
    fee: int

    @classmethod
    def from_json(cls, entry: Mapping[str, Any]) -> "ReplacementResult":
        return cls(
            id=_as_str(entry.get("id")),
            txid=_as_str(entry.get("txid")),
            replaced=_as_str(entry.get("replaced")),
            replaced_txid=_as_str(entry.get("replaced_txid")),
            fee=_as_int(entry.get("fee")),
        )


@dataclass(frozen=True, slots=True)
class RouteSpec:
    """One route from the contract descriptor (``GET /rpc/v1``)."""

    path: str
    methods: tuple[str, ...]
    auth: bool
    paginated: bool
    purpose: str
    spends_from_wallet: bool


@dataclass(frozen=True, slots=True)
class RateLimitBudget:
    """One token bucket of the node's two budgets: burst size and requests per minute."""

    burst: int
    per_minute: int


@dataclass(frozen=True, slots=True)
class Descriptor:
    """The machine-readable contract from ``GET /rpc/v1``.

    This route is the only one answered without a token. It carries no chain,
    wallet or peer data -- it is how a client discovers what it is talking to
    before it has credentials.
    """

    banner: str
    contract_name: str
    contract_version: int
    path: str
    contract_status: str
    documented: str
    node_version: str
    bind: str
    auth_scheme: str
    auth_configured: bool
    tls_enabled: bool
    routes: tuple[RouteSpec, ...]
    rate_ip: RateLimitBudget
    rate_token: RateLimitBudget
    page_default: int
    page_max: int
    cursor_max_bytes: int
    request_body_bytes: int
    max_connections: int
    versions: Mapping[str, Any]
    raw: Mapping[str, Any] = field(repr=False)

    @classmethod
    def from_json(cls, payload: Mapping[str, Any]) -> "Descriptor":
        contract = payload.get("contract") or {}
        limits = payload.get("limits") or {}
        rate = limits.get("rate") or {}
        page = limits.get("page") or {}
        auth = payload.get("auth") or {}
        node = payload.get("node") or {}
        routes = tuple(
            RouteSpec(
                path=_as_str(entry.get("path")),
                methods=tuple(entry.get("methods") or ()),
                auth=bool(entry.get("auth")),
                paginated=bool(entry.get("paginated")),
                purpose=_as_str(entry.get("purpose")),
                spends_from_wallet=bool(entry.get("spends_from_wallet")),
            )
            for entry in payload.get("routes") or ()
        )
        return cls(
            banner=_as_str(payload.get("banner")),
            contract_name=_as_str(contract.get("name")),
            contract_version=_as_int(contract.get("version")),
            path=_as_str(contract.get("path")),
            contract_status=_as_str(contract.get("status")),
            documented=_as_str(contract.get("documented")),
            node_version=_as_str(node.get("version")),
            bind=_as_str(node.get("bind")),
            auth_scheme=_as_str(auth.get("scheme")),
            auth_configured=bool(auth.get("configured")),
            tls_enabled=bool((payload.get("tls") or {}).get("enabled")),
            routes=routes,
            rate_ip=RateLimitBudget(
                burst=_as_int((rate.get("ip") or {}).get("burst")),
                per_minute=_as_int((rate.get("ip") or {}).get("per_minute")),
            ),
            rate_token=RateLimitBudget(
                burst=_as_int((rate.get("token") or {}).get("burst")),
                per_minute=_as_int((rate.get("token") or {}).get("per_minute")),
            ),
            page_default=_as_int(page.get("default")),
            page_max=_as_int(page.get("max")),
            cursor_max_bytes=_as_int(page.get("cursor_max_bytes")),
            request_body_bytes=_as_int(limits.get("request_body_bytes")),
            max_connections=_as_int(limits.get("connections")),
            versions=dict(payload.get("versions") or {}),
            raw=payload,
        )

    def route(self, path: str) -> RouteSpec | None:
        """The descriptor's entry for ``path``, or ``None``."""
        for route in self.routes:
            if route.path == path:
                return route
        return None


@dataclass(frozen=True, slots=True)
class FaucetStatus:
    """The wallet the node reports as its primary (faucet) account."""

    address: str
    full_address: str
    balance: int
    notes: int
    accounts: int


@dataclass(frozen=True, slots=True)
class TransactionPolicy:
    """Whether a signing route is enabled, and why not if it is disabled."""

    enabled: bool
    refusal: str | None
    short: str | None
    route: str | None


@dataclass(frozen=True, slots=True)
class ApiInfo:
    """The versioned surface's own state, as reported inside ``status``."""

    version: str
    contract: int
    auth_configured: bool
    tls_enabled: bool


@dataclass(frozen=True, slots=True)
class RpcInfo:
    """The deployment state of the two signing routes on this node."""

    bind: str
    send: TransactionPolicy
    replace: TransactionPolicy


@dataclass(frozen=True, slots=True)
class Status:
    """``GET /rpc/v1/status``: the chain, wallet, node and RPC status.

    A few convenience fields are typed; the rest of the node's status payload is
    kept in ``raw`` because it is large and additive (supply accounting, finality,
    p2p identity, wallet keystore state, fee policy). Nothing is dropped.
    """

    height: int
    tip: str
    mempool: int
    outputs: int
    pool: int
    backend: str
    faucet: FaucetStatus
    api: ApiInfo
    rpc: RpcInfo
    parameters: Mapping[str, Any]
    fees: Mapping[str, Any]
    privacy: Mapping[str, Any]
    raw: Mapping[str, Any] = field(repr=False)

    @classmethod
    def from_json(cls, payload: Mapping[str, Any]) -> "Status":
        faucet = payload.get("faucet") or {}
        api = payload.get("api") or {}
        rpc = payload.get("rpc") or {}

        def policy(name: str) -> TransactionPolicy:
            entry = rpc.get(name) or {}
            return TransactionPolicy(
                enabled=bool(entry.get("enabled")),
                refusal=entry.get("refusal") if isinstance(entry.get("refusal"), str) else None,
                short=entry.get("short") if isinstance(entry.get("short"), str) else None,
                route=entry.get("route") if isinstance(entry.get("route"), str) else None,
            )

        return cls(
            height=_as_int(payload.get("height")),
            tip=_as_str(payload.get("tip")),
            mempool=_as_int(payload.get("mempool")),
            outputs=_as_int(payload.get("outputs")),
            pool=_as_int(payload.get("pool")),
            backend=_as_str(payload.get("backend")),
            faucet=FaucetStatus(
                address=_as_str(faucet.get("address")),
                full_address=_as_str(faucet.get("full_address")),
                balance=_as_int(faucet.get("balance")),
                notes=_as_int(faucet.get("notes")),
                accounts=_as_int(faucet.get("accounts")),
            ),
            api=ApiInfo(
                version=_as_str(api.get("version")),
                contract=_as_int(api.get("contract")),
                auth_configured=bool((api.get("auth") or {}).get("configured")),
                tls_enabled=bool((api.get("tls") or {}).get("enabled")),
            ),
            rpc=RpcInfo(
                bind=_as_str(rpc.get("bind")),
                send=policy("send"),
                replace=policy("replace"),
            ),
            parameters=dict(payload.get("parameters") or {}),
            fees=dict(payload.get("fees") or {}),
            privacy=dict(payload.get("privacy") or {}),
            raw=payload,
        )
