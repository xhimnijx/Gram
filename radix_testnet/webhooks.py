"""The merchant indexer and webhooks (PLAN A-7).

**Why this exists.** `docs/EXCHANGE-INTEGRATION.md` tells an exchange to detect deposits by
polling the node's own wallet accounts, because the chain has no per-address scan and a
transaction history with no direction. That works, but it puts the whole burden on the client:
poll the balance, notice a reorg by watching the tip hash, journal a credit, reverse it by hand
if the block is replaced. This module is the push version of the same contract -- an indexer
that is driven by **blocks**, and a webhook that fires when a watched address is paid, when that
payment becomes final, and **again when a confirmed payment is reorged out before finality**.

**The reorg rule, which is the whole point.** This chain's finality is weak subjectivity:
`FINALITY_DEPTH = 100` blocks (~3.3 hours), not proof-of-work finality (`docs/FINALITY.md`).
A payment one block deep can vanish; a payment a hundred blocks deep is one this node will not
reorg past. So a single "deposit" signal would be a lie in one direction or the other, and the
event schema carries the distinction explicitly:

* ``payment.confirmed`` -- the payment is in a block. It has ``confirmations`` and
  ``finalized: false``, and it MAY still be reversed. Credit with a hold, or not yet.
* ``payment.finalized`` -- ``confirmations >= FINALITY_DEPTH``. The node's finality policy will
  refuse a chain that removes this block, so the payment will not be reversed *by this node*.
  ``finalized: true``.
* ``payment.reorged`` -- **compensating event.** The block that carried the confirmed payment is
  no longer on this node's chain, before finality. The credit must be reversed. It names the
  exact ``compensation_for`` event it undoes and the tip that replaced it.

A consumer that only needs "did coins arrive" can subscribe to all three and treat confirmed as
provisional and finalized as final. A consumer that credits on ``payment.confirmed`` MUST handle
``payment.reorged``: that is the same risk the polling integration guide describes in its
section 6, delivered as an event instead of discovered by a balance poll.

**Block-driven, not polling.** `Webhooks.observe_block` is called by the node from each of its
block-apply paths (mining, a verified peer block, a chain adoption). It scans only the outputs in
that block -- never the whole chain -- and it stores the payment's identity, height and block hash
so the reorg check is a hash comparison rather than a rescan. `Webhooks.reconcile` is the reorg
path: it compares its tracked payments against a chain that replaced ours and emits compensating
events for any whose block is gone.

**Delivery is at-least-once with a stable event id.** Each event is enqueued into a persisted
outbox (``webhooks-state.json``, not a chain or wire format) and delivered by a worker thread.
A failed delivery is retried with exponential backoff forever while the event is in the outbox;
a delivery that the receiver handled but whose acknowledgement was lost is re-sent with the SAME
``event_id``, so a consumer de-duplicates by id. That is the guarantee, and it is deliberately
not stronger: the same event may arrive twice, events are not ordered across retries, and the
outbox is bounded -- a consumer that is unreachable for longer than the outbox can hold loses the
oldest undelivered events (counted in ``webhooks.dropped`` and logged). The chain is the durable
record, so the recovery path for a consumer that lost events is to reconcile by polling.

**Delivery never blocks block processing.** The block path only scans a block's outputs and
appends to an in-memory queue; the HTTP POST happens on a separate worker with a bounded timeout.
A receiver that accepts a connection and never answers costs one timeout of the worker's time and
nothing on the block path. This is the same rule PLAN N-8 applied to peer relay: a slow or dead
consumer must not stall the node.

**How a consumer verifies a webhook came from the node.** Every request is signed with
HMAC-SHA256 over the exact request body, keyed by a secret the operator configures in
``webhooks.json``. The signature is in ``X-Radix-Signature: sha256=<hex>`` and the body is
canonical JSON. A receiver that knows the secret (and only that receiver and the node do) can
verify the body was produced by the node and not modified in transit. That is message
authentication, not proof of honesty: the node can be wrong about the chain, and a leaked secret
lets anyone forge. HTTPS to the receiver is the transport's job; plain HTTP to a non-loopback
host is refused unless the operator explicitly opts in.

**What this does not do, stated rather than implied.** It does not see amounts as anything but
public (D9: every value is public on this chain), it does not watch arbitrary plain addresses (a
watch needs a viewing capability, i.e. a ``gramw1...`` watch key from W-5, or the node's own
wallet), it does not deliver exactly once, it does not retry past the outbox bound, and it does
not make a confirmed deposit safe -- only ``payment.finalized`` is final, and even that is weak
subjectivity. It reports **transaction outputs**, not block rewards: a coinbase output paying a
watched key (the node mines to its own wallet by default) is not a payment and is deliberately
not an event, and a reward is immature for `COINBASE_MATURITY` blocks in any case. `docs/WEBHOOKS.md`
is the contract; this module implements it.
"""

from __future__ import annotations

import hashlib
import hmac
import http.client
import ipaddress
import json
import os
import ssl
import stat
import threading
import time
import urllib.parse
from dataclasses import dataclass, field
from pathlib import Path

from radix_core.candidate_b.lattice import spend as SP

from . import TESTNET_BANNER
from . import chain as C
from . import stealth as ST
from . import store

__all__ = [
    "EVENT_CONFIRMED",
    "EVENT_FINALIZED",
    "EVENT_REORGED",
    "EVENT_VERSION",
    "MAX_WATCH_KEYS",
    "OUTBOX_MAX",
    "STATE_VERSION",
    "WEBHOOK_CONFIG_FILE",
    "WEBHOOK_STATE_FILE",
    "WebhookConfig",
    "WebhookError",
    "Webhooks",
    "for_node",
    "signature_for",
]

#: The opt-in config file in the node's data directory. Absent or ``"enabled": false`` means
#: "no webhooks" -- the default. Deliberately a separate file, like ``faucet.json``: no chain,
#: wire or persisted ledger format changes for A-7.
WEBHOOK_CONFIG_FILE = "webhooks.json"

#: Delivery bookkeeping: the outbox, the tracked payments and the delivery counters. Runtime
#: state, not configuration, and separate from the chain for the same reason
#: ``faucet-state.json`` is: a restart must not forget what it still owes a consumer.
WEBHOOK_STATE_FILE = "webhooks-state.json"

#: The event schema version. A consumer should branch on it; bumping it is a contract change.
EVENT_VERSION = 1

#: The persistent state version. An unknown version refuses to start rather than being
#: reinterpreted -- a mis-read outbox could drop a compensating event or deliver an old one twice.
STATE_VERSION = 1

EVENT_CONFIRMED = "payment.confirmed"
EVENT_FINALIZED = "payment.finalized"
EVENT_REORGED = "payment.reorged"

#: The event kinds this build emits. A receiver should refuse anything else rather than guess.
EVENT_KINDS = frozenset({EVENT_CONFIRMED, EVENT_FINALIZED, EVENT_REORGED})

#: Bounds. These are policy, not consensus, and they exist so a missing or dead consumer cannot
#: turn the node into a memory leak. The outbox is the delivery guarantee's real limit; see
#: `docs/WEBHOOKS.md` section 3.
OUTBOX_MAX = 4096
ACTIVE_MAX = 4096
RECENT_FINAL_MAX = 2048
MAX_WATCH_KEYS = 32
MAX_RESPONSE_BYTES = 16 * 1024
MAX_SECRET_FILE_BYTES = 4096
MIN_SECRET_CHARS = 32
MAX_LABEL_CHARS = 64

#: How many recent block hashes the indexer remembers to find the fork point of a reorg. The
#: node's own finality policy refuses a chain that conflicts below `FINALITY_DEPTH`, so a legal
#: reorg forks in the last 100 blocks; this window is four times that, with the remainder covering
#: the "was offline while the tip moved" case. A block hash is ~64 hex characters, so the state
#: cost is bounded (~45 KiB) regardless of chain length.
REORG_WINDOW = max(200, C.FINALITY_DEPTH * 4)

#: Scan bookkeeping. The ownership check (`stealth.claim`) is one matrix-vector product, so a
#: hostile payer can make a hinted output open under our viewing key but not be ours. Caching the
#: verdict by output id means one payment is paid for once, not once per re-scan.
CLAIM_CACHE_MAX = 4096

#: Delivery policy defaults; every one is an operator setting in `webhooks.json`.
DEFAULT_TIMEOUT_SECONDS = 5.0
DEFAULT_INITIAL_BACKOFF_SECONDS = 1.0
DEFAULT_MAX_BACKOFF_SECONDS = 60.0
#: How many due events one worker wake-up attempts. Bounds the time the worker spends before it
#: re-checks its stop flag and flushes state; not a delivery bound.
DELIVERY_BATCH = 8

#: The signed-message network magic names a network; the same mapping the faucet uses, restated
#: here so this module does not depend on the faucet. A webhook event says which network it
#: describes, so a receiver can refuse an event from the wrong one.
NETWORK_NAMES = {
    b"radix-testnet-v1": "testnet",
    b"radix-devnet-v1": "devnet",
    b"radix-stagenet-v1": "stagenet",
    b"radix-mainnet-v1": "mainnet",
}


class WebhookError(ValueError):
    """The webhook configuration or its persisted state is unusable (a startup refusal).

    ``ValueError`` for the same reason `faucet.FaucetError` is one: ``Node.__init__`` turns it
    into a `StateError` like every other config file. A webhook indexer that starts with half a
    policy -- no signature, a truncated outbox, an unknown network -- is worse than a node that
    says which file is wrong.
    """


def current_network() -> str:
    """The network this build signs for, from `spend.NETWORK_MAGIC`."""
    magic = SP.NETWORK_MAGIC
    if isinstance(magic, str):  # pragma: no cover - the constant is bytes in this build
        magic = magic.encode("utf-8", "replace")
    try:
        return NETWORK_NAMES.get(bytes(magic), "unknown")
    except (TypeError, ValueError):  # pragma: no cover - a malformed monkeypatched constant
        return "unknown"


# ---------------------------------------------------------------------------- the signature
def signature_for(secret, body: bytes) -> str:
    """The HMAC-SHA256 signature of one request body, hex, as the node sends it.

    Public because a consumer (and `docs/WEBHOOKS.md`) must implement exactly this: key = the
    configured secret bytes, message = the raw request body, output = lowercase hex in
    ``X-Radix-Signature: sha256=<hex>``. HMAC rather than a plain hash so a receiver can tell a
    body the node produced from one an attacker produced, without the secret ever being sent.
    """
    if isinstance(secret, str):
        secret = secret.encode("utf-8")
    if not isinstance(secret, (bytes, bytearray)) or not secret:
        raise WebhookError("a webhook signature needs a non-empty secret")
    if not isinstance(body, (bytes, bytearray)):
        raise WebhookError("a webhook signature needs the request body as bytes")
    return hmac.new(bytes(secret), bytes(body), hashlib.sha256).hexdigest()


# ------------------------------------------------------------------------------- the config
#: Every key `webhooks.json` may contain. Unknown keys refuse to start, the same rule
#: `rpc.json`/`faucet.json` use: a typo in a security setting must not be silently ignored.
_CONFIG_KEYS = frozenset(
    {
        "enabled",
        "url",
        "secret",
        "secret_file",
        "wallet_accounts",
        "watch_keys",
        "timeout_seconds",
        "initial_backoff_seconds",
        "max_backoff_seconds",
        "allow_insecure_http",
    }
)

#: A URL is a destination, not a secret (though its path/query can be one); the status route
#: reports only scheme/host/port, so a token in the URL never appears in `/api/status`.
_URL_SCHEMES = frozenset({"http", "https"})


def _bool_field(payload: dict, name: str, default: bool) -> bool:
    value = payload.get(name, default)
    if type(value) is not bool:
        raise WebhookError(
            f"{WEBHOOK_CONFIG_FILE}: {name} must be true or false, not {type(value).__name__}"
        )
    return value


def _number_field(payload: dict, name: str, default: float, minimum: float, maximum: float) -> float:
    value = payload.get(name, default)
    # `True` is an int in Python; an explicit type test keeps a boolean from becoming a timeout.
    if type(value) not in (int, float):
        raise WebhookError(
            f"{WEBHOOK_CONFIG_FILE}: {name} must be a number, not {type(value).__name__}"
        )
    if not minimum <= float(value) <= maximum:
        raise WebhookError(
            f"{WEBHOOK_CONFIG_FILE}: {name} is {value}, outside [{minimum}, {maximum}]"
        )
    return float(value)


def _is_loopback_url_host(host: str) -> bool:
    """Whether a URL host names only this machine (a literal loopback address or localhost).

    A hostname is not resolved: resolution is a network operation whose answer can change, and
    a plain-HTTP URL to a public address is exactly what `allow_insecure_http` exists to make
    explicit. ``localhost`` is accepted because it is the conventional spelling of the same
    thing and a hosts-file hijack of it is already a local compromise.
    """
    text = str(host or "").strip().lower()
    if text in {"localhost", "127.0.0.1", "::1"}:
        return True
    try:
        return ipaddress.ip_address(text).is_loopback
    except ValueError:
        return False


def _validate_url(raw) -> str:
    """Validate the consumer URL and return it, or raise `WebhookError` naming the problem."""
    if not isinstance(raw, str) or not raw.strip():
        raise WebhookError(f"{WEBHOOK_CONFIG_FILE}: url must be a non-empty string")
    url = raw.strip()
    try:
        pieces = urllib.parse.urlsplit(url)
    except ValueError as error:
        raise WebhookError(f"{WEBHOOK_CONFIG_FILE}: url is not a valid URL ({error})") from None
    if pieces.scheme not in _URL_SCHEMES:
        raise WebhookError(
            f"{WEBHOOK_CONFIG_FILE}: url scheme is {pieces.scheme!r}; only http and https are "
            "supported (a webhook is an HTTP POST)"
        )
    if not pieces.hostname:
        raise WebhookError(f"{WEBHOOK_CONFIG_FILE}: url has no host")
    if pieces.username is not None or pieces.password is not None:
        raise WebhookError(
            f"{WEBHOOK_CONFIG_FILE}: url must not carry credentials; the HMAC signature is what "
            "authenticates the node, and credentials in a URL end up in logs and status output"
        )
    if pieces.fragment:
        raise WebhookError(f"{WEBHOOK_CONFIG_FILE}: url must not have a fragment")
    try:
        pieces.port
    except ValueError:
        raise WebhookError(f"{WEBHOOK_CONFIG_FILE}: url has a malformed port") from None
    return url


def _validate_watch_keys(raw) -> tuple[tuple[str, str | None], ...]:
    """Normalise `watch_keys` to ``(watch key text, label or None)`` pairs.

    Accepts either a bare watch-key string or ``{"key": "...", "label": "..."}`` so a merchant
    can attach its own customer id without the node having to know what it means. The label is
    echoed in events; it is not trusted for anything.
    """
    if raw is None:
        return ()
    if not isinstance(raw, list):
        raise WebhookError(f"{WEBHOOK_CONFIG_FILE}: watch_keys must be a list")
    if len(raw) > MAX_WATCH_KEYS:
        raise WebhookError(
            f"{WEBHOOK_CONFIG_FILE}: {len(raw)} watch_keys, over the limit of {MAX_WATCH_KEYS}. "
            "Every watched address costs a hint check per output on every block, so the limit is "
            "a bound on block-processing cost, not an arbitrary cap."
        )
    entries = []
    for position, entry in enumerate(raw):
        if isinstance(entry, str):
            entries.append((entry, None))
            continue
        if not isinstance(entry, dict):
            raise WebhookError(
                f"{WEBHOOK_CONFIG_FILE}: watch_keys[{position}] must be a string or an object "
                'with "key" and an optional "label"'
            )
        unknown = sorted(set(entry) - {"key", "label"})
        if unknown:
            raise WebhookError(
                f"{WEBHOOK_CONFIG_FILE}: watch_keys[{position}] has unknown key(s) {unknown}"
            )
        text = entry.get("key")
        if not isinstance(text, str) or not text.strip():
            raise WebhookError(
                f"{WEBHOOK_CONFIG_FILE}: watch_keys[{position}].key must be a non-empty string"
            )
        label = entry.get("label")
        if label is not None:
            if not isinstance(label, str) or not label.strip():
                raise WebhookError(
                    f"{WEBHOOK_CONFIG_FILE}: watch_keys[{position}].label must be a non-empty "
                    "string when present"
                )
            if len(label) > MAX_LABEL_CHARS:
                raise WebhookError(
                    f"{WEBHOOK_CONFIG_FILE}: watch_keys[{position}].label is longer than "
                    f"{MAX_LABEL_CHARS} characters"
                )
            label = label.strip()
        entries.append((text.strip(), label))
    return tuple(entries)


def _read_secret_file(data_dir: Path, raw) -> bytes:
    """Read the HMAC secret from a file: bounded, mode-checked on POSIX, never logged."""
    if not isinstance(raw, str) or not raw.strip():
        raise WebhookError(f"{WEBHOOK_CONFIG_FILE}: secret_file must be a non-empty path string")
    candidate = Path(raw.strip())
    path = candidate if candidate.is_absolute() else Path(data_dir) / candidate
    try:
        with path.open("rb") as stream:
            blob = stream.read(MAX_SECRET_FILE_BYTES + 1)
    except OSError as error:
        raise WebhookError(
            f"the webhook secret file {path} could not be read ({error}); the node fails closed "
            "instead of delivering unsigned webhooks"
        ) from None
    if len(blob) > MAX_SECRET_FILE_BYTES:
        raise WebhookError(
            f"the webhook secret file {path} is larger than {MAX_SECRET_FILE_BYTES} bytes"
        )
    if os.name != "nt":
        try:
            mode = stat.S_IMODE(path.stat().st_mode)
        except OSError:  # pragma: no cover - raced deletion, reported by the read above
            mode = 0
        if mode & 0o077:
            raise WebhookError(
                f"{path} is readable by group or other users (mode {mode:o}). It holds the "
                "webhook signing secret; run `chmod 600` and start the node again."
            )
    secret = blob.rstrip(b"\r\n")
    if len(secret) < MIN_SECRET_CHARS:
        raise WebhookError(
            f"the webhook secret file {path} holds fewer than {MIN_SECRET_CHARS} bytes; a short "
            "HMAC key is guessable and would let anyone forge events to the consumer"
        )
    return secret


@dataclass(frozen=True)
class WebhookConfig:
    """The operator's webhook policy, read from `<data_dir>/webhooks.json`.

    ``enabled`` is explicit and mandatory, like the faucet: a node delivers events only when a
    file says so. An enabled webhook requires exactly one secret source (``secret`` inline or
    ``secret_file``, recommended) and a URL; there is no unsigned mode.
    """

    enabled: bool
    url: str | None = None
    secret: bytes = field(default=b"", repr=False)
    secret_kind: str = "inline"
    #: ``None`` means "every account of the node's wallet"; a list names indices.
    wallet_accounts: tuple[int, ...] | None = None
    watch_keys: tuple[tuple[str, str | None], ...] = ()
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS
    initial_backoff_seconds: float = DEFAULT_INITIAL_BACKOFF_SECONDS
    max_backoff_seconds: float = DEFAULT_MAX_BACKOFF_SECONDS
    allow_insecure_http: bool = False

    @classmethod
    def load(cls, data_dir: Path) -> "WebhookConfig | None":
        """Read and validate `webhooks.json`; None when there is no file.

        Every failure is a `WebhookError` and the caller refuses to start: an indexer that runs
        with half its policy -- no signature, a watch list that silently became empty -- is worse
        than a node that says which key is wrong.
        """
        path = Path(data_dir) / WEBHOOK_CONFIG_FILE
        if not path.exists():
            return None
        try:
            payload = store.read_json(path)
        except (OSError, ValueError) as error:
            raise WebhookError(f"{path} could not be read as JSON ({error})") from None
        if not isinstance(payload, dict):
            raise WebhookError(f"{path} must hold a JSON object")
        unknown = sorted(set(payload) - _CONFIG_KEYS)
        if unknown:
            raise WebhookError(
                f"{path} has unknown key(s) {unknown}; a typo in a delivery setting must refuse "
                f"to start, not be silently ignored. Known keys: {sorted(_CONFIG_KEYS)}"
            )
        if "enabled" not in payload:
            raise WebhookError(
                f'{path} must say "enabled": true or "enabled": false explicitly; webhooks are '
                "opt-in"
            )
        enabled = _bool_field(payload, "enabled", False)

        url = payload.get("url")
        inline = payload.get("secret")
        secret_file = payload.get("secret_file")
        secret = b""
        secret_kind = "inline"
        if inline is not None and secret_file is not None:
            raise WebhookError(
                f"{path}: set exactly one of secret and secret_file; both would make the signing "
                "key ambiguous"
            )
        if inline is not None:
            if not isinstance(inline, str):
                raise WebhookError(f"{path}: secret must be a string")
            secret = inline.encode("utf-8")
            if len(secret) < MIN_SECRET_CHARS:
                raise WebhookError(
                    f"{path}: secret must be at least {MIN_SECRET_CHARS} characters; a short "
                    "HMAC key is guessable and would let anyone forge events to the consumer"
                )
            secret_kind = "inline"
        elif secret_file is not None:
            secret = _read_secret_file(Path(data_dir), secret_file)
            secret_kind = "file"

        if enabled:
            if url is None:
                raise WebhookError(
                    f"{path}: an enabled webhook needs a url to POST events to"
                )
            if not secret:
                raise WebhookError(
                    f'{path}: an enabled webhook needs a signing secret. Set secret_file '
                    "(recommended: a 0600 file) or secret -- there is deliberately no unsigned "
                    "mode, because a consumer could not then tell the node from an impostor."
                )
        if url is not None:
            url = _validate_url(url)

        raw_accounts = payload.get("wallet_accounts")
        wallet_accounts: tuple[int, ...] | None
        if raw_accounts is None:
            wallet_accounts = None
        else:
            if not isinstance(raw_accounts, list):
                raise WebhookError(f"{path}: wallet_accounts must be a list of integers")
            indices = []
            for value in raw_accounts:
                if type(value) is not int or value < 0:
                    raise WebhookError(
                        f"{path}: wallet_accounts entries must be non-negative integers, got "
                        f"{value!r}"
                    )
                if value in indices:
                    raise WebhookError(f"{path}: wallet_accounts lists {value} twice")
                indices.append(value)
            wallet_accounts = tuple(indices)
        watch_keys = _validate_watch_keys(payload.get("watch_keys"))

        timeout = _number_field(
            payload, "timeout_seconds", DEFAULT_TIMEOUT_SECONDS, 0.1, 30.0
        )
        initial = _number_field(
            payload, "initial_backoff_seconds", DEFAULT_INITIAL_BACKOFF_SECONDS, 0.1, 3600.0
        )
        maximum = _number_field(
            payload, "max_backoff_seconds", DEFAULT_MAX_BACKOFF_SECONDS, initial, 86400.0
        )
        allow_insecure = _bool_field(payload, "allow_insecure_http", False)
        config = cls(
            enabled=enabled,
            url=url,
            secret=secret,
            secret_kind=secret_kind,
            wallet_accounts=wallet_accounts,
            watch_keys=watch_keys,
            timeout_seconds=timeout,
            initial_backoff_seconds=initial,
            max_backoff_seconds=maximum,
            allow_insecure_http=allow_insecure,
        )
        if enabled and config.url is not None:
            pieces = urllib.parse.urlsplit(config.url)
            if pieces.scheme == "http" and not _is_loopback_url_host(pieces.hostname):
                if not allow_insecure:
                    raise WebhookError(
                        f"{path}: url is plain HTTP to {pieces.hostname!r}, which is not this "
                        'machine. The request is signed but is readable in transit; set '
                        '"allow_insecure_http": true only if the link is otherwise protected '
                        "(a VPN or a SSH tunnel), or use https."
                    )
        if enabled:
            no_wallet_accounts = wallet_accounts is not None and len(wallet_accounts) == 0
            if no_wallet_accounts and not watch_keys:
                raise WebhookError(
                    f"{path}: no addresses watched. Leave wallet_accounts unset to watch the "
                    "node's whole wallet, name at least one account, or add a watch_keys entry."
                )
        return config

    def describe(self) -> dict:
        """The policy as data for `/api/status`, never a secret and never a full URL.

        The URL can contain a capability (a path token, a query key), so only the scheme, host
        and port are reported. The secret is not reported at all; whether one is configured is.
        """
        pieces = urllib.parse.urlsplit(self.url) if self.url else None
        return {
            "enabled": bool(self.enabled),
            "consumer": (
                f"{pieces.scheme}://{pieces.hostname}"
                + (f":{pieces.port}" if pieces.port else "")
                if pieces is not None
                else None
            ),
            "url_redacted": True,
            "signed": bool(self.secret),
            "secret_source": self.secret_kind if self.secret else None,
            "wallet_accounts": (
                "all" if self.wallet_accounts is None else list(self.wallet_accounts)
            ),
            "watch_keys": len(self.watch_keys),
            "timeout_seconds": self.timeout_seconds,
            "initial_backoff_seconds": self.initial_backoff_seconds,
            "max_backoff_seconds": self.max_backoff_seconds,
            "allow_insecure_http": self.allow_insecure_http,
            "finality_depth": C.FINALITY_DEPTH,
            "event_kinds": sorted(EVENT_KINDS),
            "event_version": EVENT_VERSION,
            "banner": TESTNET_BANNER,
        }


# ------------------------------------------------------------------------------- the indexer
@dataclass(frozen=True, eq=False)
class WatchedAddress:
    """One address whose payments are emitted as events.

    ``source`` is ``"wallet"`` (an account of the node's own wallet) or ``"watch_key"`` (an
    imported W-5 viewing capability). ``account`` is the wallet account index for the first and
    the position in ``watch_keys`` for the second. ``label`` is the operator's own string and is
    echoed in events so a merchant can map a payment to a customer without a second lookup.

    The viewing key is the scanning capability: detection is opening the hint sealed into an
    output. Without it (a bare public address) a payment cannot be recognised on chain, which is
    why "watch arbitrary addresses" needs a watch key -- see `docs/W-5-VIEW-KEYS.md`.
    """

    source: str
    account: int
    address: str
    public: tuple
    view_key: object = field(repr=False)
    label: str | None = None

    @property
    def address_id(self) -> str:
        """A short, stable identifier for the address, safe to put in an event and a log."""
        return hashlib.sha256(
            b"radix/webhook/address/v1\0" + self.address.encode("ascii")
        ).hexdigest()[:32]


@dataclass
class _Payment:
    """One confirmed payment the indexer is tracking until it finalizes or is reorged out."""

    payment_id: str
    confirmation_event_id: str
    source: str
    account: int
    label: str | None
    address_id: str
    amount_atoms: int
    txid: str
    vout: int
    output_id: str
    height: int
    block_hash: str
    block_time: int
    confirmations: int
    tip_height: int
    finalized_height: int

    def to_state(self) -> dict:
        return {
            "payment_id": self.payment_id,
            "confirmation_event_id": self.confirmation_event_id,
            "source": self.source,
            "account": self.account,
            "label": self.label,
            "address_id": self.address_id,
            "amount_atoms": self.amount_atoms,
            "txid": self.txid,
            "vout": self.vout,
            "output_id": self.output_id,
            "height": self.height,
            "block_hash": self.block_hash,
            "block_time": self.block_time,
            "confirmations": self.confirmations,
            "tip_height": self.tip_height,
            "finalized_height": self.finalized_height,
        }

    @classmethod
    def from_state(cls, payload: dict) -> "_Payment":
        fields = {
            "payment_id": str,
            "confirmation_event_id": str,
            "source": str,
            "account": int,
            "address_id": str,
            "amount_atoms": int,
            "txid": str,
            "vout": int,
            "output_id": str,
            "height": int,
            "block_hash": str,
            "block_time": int,
            "confirmations": int,
            "tip_height": int,
            "finalized_height": int,
        }
        values = {}
        for name, kind in fields.items():
            value = payload.get(name)
            if kind is int:
                if type(value) is not int:
                    raise WebhookError(f"a tracked payment in {WEBHOOK_STATE_FILE} has a "
                                       f"non-integer {name}")
            elif not isinstance(value, kind):
                raise WebhookError(f"a tracked payment in {WEBHOOK_STATE_FILE} has a bad {name}")
            values[name] = value
        label = payload.get("label")
        if label is not None and not isinstance(label, str):
            raise WebhookError(f"a tracked payment in {WEBHOOK_STATE_FILE} has a bad label")
        values["label"] = label
        return cls(**values)


@dataclass
class _Delivery:
    """One event waiting for, or in, delivery. ``event`` is the exact JSON body's payload."""

    event: dict
    attempts: int = 0
    next_attempt: float = 0.0

    @property
    def event_id(self) -> str:
        return self.event["event_id"]

    def to_state(self) -> dict:
        return {
            "event": self.event,
            "attempts": self.attempts,
            "next_attempt": self.next_attempt,
        }

    @classmethod
    def from_state(cls, payload: dict) -> "_Delivery":
        if not isinstance(payload, dict):
            raise WebhookError(f"{WEBHOOK_STATE_FILE}: an outbox entry is not an object")
        event = payload.get("event")
        if not isinstance(event, dict) or not isinstance(event.get("event_id"), str):
            raise WebhookError(f"{WEBHOOK_STATE_FILE}: an outbox entry has no event id")
        if event.get("event") not in EVENT_KINDS:
            raise WebhookError(
                f"{WEBHOOK_STATE_FILE}: an outbox entry has event kind {event.get('event')!r}"
            )
        attempts = payload.get("attempts", 0)
        if type(attempts) is not int or attempts < 0:
            raise WebhookError(f"{WEBHOOK_STATE_FILE}: an outbox entry has a bad attempt count")
        next_attempt = payload.get("next_attempt", 0.0)
        if type(next_attempt) not in (int, float) or next_attempt < 0:
            raise WebhookError(f"{WEBHOOK_STATE_FILE}: an outbox entry has a bad retry time")
        return cls(event=event, attempts=attempts, next_attempt=float(next_attempt))


def _event_id(*parts: bytes) -> str:
    """A stable event id over the facts that identify the event.

    Built from content, not from a counter or a clock: the same confirmed payment in the same
    block always yields the same id, so a retry -- in this process or after a restart -- re-sends
    the same id and a consumer can de-duplicate. The event KIND is part of the derivation, so a
    compensation for a confirmation can never share its id.
    """
    digest = hashlib.sha256()
    digest.update(b"radix/webhook/event/v1")
    for part in parts:
        digest.update(b"\x00")
        digest.update(part)
    return digest.hexdigest()


def _payment_id(txid_hex: str, vout: int) -> str:
    """The identity of one output payment: its transaction id and its output position.

    Position rather than the chain's ``output_id`` because two byte-identical outputs are possible
    in one transaction (the note-identity collision P0-7 records); ``vout`` is still one output.
    A consumer can match a confirmed event to its finalization/compensation by this id.
    """
    digest = hashlib.sha256()
    digest.update(b"radix/webhook/payment/v1\x00")
    digest.update(bytes.fromhex(txid_hex))
    digest.update(b"\x00")
    digest.update(int(vout).to_bytes(4, "big"))
    return digest.hexdigest()


class Webhooks:
    """A block-driven payment indexer with a durable, retrying webhook outbox.

    One instance per node, built by `for_node` when `webhooks.json` enables it. The node calls
    `observe_block` from every block-apply path and `reconcile` after a chain adoption; the worker
    thread owns all network I/O.

    Locking: one condition variable guards the tracked payments, the outbox and the counters, and
    is held only for in-memory work. The HTTP POST and the state-file write happen outside it, so
    a stalled consumer delays one retry -- never `observe_block`, which is on the block path.
    """

    def __init__(
        self,
        node,
        config: WebhookConfig,
        watched: list[WatchedAddress],
        *,
        state_path: Path | None = None,
        clock=time.time,
        post=None,
    ) -> None:
        if not config.enabled:
            raise WebhookError("a Webhooks indexer needs an enabled WebhookConfig")
        if not watched:
            raise WebhookError(
                f"{WEBHOOK_CONFIG_FILE}: no addresses watched. Set wallet_accounts (or leave it "
                "unset to watch the node's whole wallet) or add a watch_keys entry."
            )
        self.node = node
        self.config = config
        self.parameters = node.parameters
        self.watched = tuple(watched)
        self.network = current_network()
        self._clock = clock
        self._post = post if post is not None else self._http_post
        self._state_path = Path(state_path) if state_path is not None else None
        self._condition = threading.Condition(threading.RLock())
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        #: height -> hash of the chain the indexer believes it has processed. Only the current
        #: tip is needed: a block is processed exactly when the chain extends it, and every other
        #: transition is `reconcile`, which does not trust this value as a prefix.
        self._tip_height: int | None = None
        self._tip_hash: str | None = None
        self._finalized_through = 0
        #: height -> block hash for the last REORG_WINDOW blocks. This is how `reconcile` finds
        #: the fork point of a chain replacement and therefore which new blocks to index: a
        #: payment mined on the winning branch below the new tip's finality line is still a new
        #: payment to a consumer whose node was behind.
        self._recent: dict[int, str] = {}
        #: payment_id -> _Payment, confirmed but not final.
        self._active: dict[str, _Payment] = {}
        #: payment_id -> (height, block_hash) of payments emitted as final, for the
        #: finality-breach check. Bounded by RECENT_FINAL_MAX.
        self._finalized_recent: dict[str, tuple[int, str]] = {}
        #: event_id -> _Delivery. Insertion order is the delivery order hint, not a guarantee.
        self._outbox: dict[str, _Delivery] = {}
        #: Output-id verdicts from the ownership check: None = not ours, integer = watcher index.
        self._claims: dict[bytes, object] = {}
        #: Bounded recent event ids, so a re-indexed block cannot enqueue an event twice.
        self._seen_events: dict[str, None] = {}
        self._dirty = False
        self._state_lock = threading.Lock()
        self._last_error: str | None = None
        self._tls_context: ssl.SSLContext | None = None
        self.delivered = 0
        self.dropped = 0
        self.failed_attempts = 0
        self.index_errors = 0
        self.finality_breach = False
        self._load_or_prime()

    # ------------------------------------------------------------- persistence
    def _load_or_prime(self) -> None:
        """Resume from the state file, or start observing the chain from its tip.

        A missing state file is not an error: enabling webhooks on an existing chain starts the
        observation at the current tip (historical payments are the consumer's to reconcile from
        the chain, exactly as the polling integration does). An UNREADABLE or unknown-version
        state file IS a startup refusal, because the alternative is silently dropping a durable
        outbox -- including a compensating event, which is the one event a consumer must not miss.
        """
        if self._state_path is None or not self._state_path.exists():
            self._prime(self.node.chain)
            return
        try:
            payload = store.read_json(self._state_path)
        except (OSError, ValueError) as error:
            raise WebhookError(
                f"{self._state_path} could not be read ({error}); the node refuses to start "
                "rather than reset the delivery outbox silently. Move the file aside to re-prime "
                "the indexer at the current chain tip (undelivered events are then lost)."
            ) from None
        if not isinstance(payload, dict):
            raise WebhookError(f"{self._state_path} must hold a JSON object")
        version = payload.get("version")
        if version != STATE_VERSION:
            raise WebhookError(
                f"{self._state_path} has state version {version!r}; this build writes version "
                f"{STATE_VERSION}. Move it aside to re-prime the indexer at the current tip."
            )
        network = payload.get("network")
        if network != self.network:
            raise WebhookError(
                f"{self._state_path} was written for the {network!r} network, but this build "
                f"signs for {self.network!r}. A webhook state file belongs to one chain; refusing "
                "is the only safe answer -- the alternative is emitting events about another "
                "chain's payments. Move it aside to re-prime."
            )
        tip_height = payload.get("tip_height")
        tip_hash = payload.get("tip_hash")
        if type(tip_height) is not int or tip_height < 0 or not isinstance(tip_hash, str):
            raise WebhookError(f"{self._state_path} has no usable indexed tip")
        self._tip_height = tip_height
        self._tip_hash = tip_hash
        finalized_through = payload.get("finalized_through", 0)
        if type(finalized_through) is not int or finalized_through < 0:
            raise WebhookError(f"{self._state_path}: finalized_through must be a non-negative int")
        self._finalized_through = finalized_through
        recent = payload.get("recent", [])
        if not isinstance(recent, list):
            raise WebhookError(f"{self._state_path}: recent must be a list")
        for entry in recent:
            if (
                not isinstance(entry, list)
                or len(entry) != 2
                or type(entry[0]) is not int
                or not isinstance(entry[1], str)
            ):
                raise WebhookError(
                    f"{self._state_path}: a recent entry must be [height, block_hash]"
                )
            self._recent[entry[0]] = entry[1]

        active = payload.get("active", [])
        if not isinstance(active, list):
            raise WebhookError(f"{self._state_path}: active must be a list")
        for entry in active:
            payment = _Payment.from_state(entry)
            self._active[payment.payment_id] = payment
        finalized_recent = payload.get("finalized_recent", [])
        if not isinstance(finalized_recent, list):
            raise WebhookError(f"{self._state_path}: finalized_recent must be a list")
        for entry in finalized_recent:
            if not isinstance(entry, list) or len(entry) != 3:
                raise WebhookError(
                    f"{self._state_path}: a finalized_recent entry must be "
                    "[payment_id, height, block_hash]"
                )
            pid, height, block_hash = entry
            if not isinstance(pid, str) or type(height) is not int or not isinstance(
                block_hash, str
            ):
                raise WebhookError(f"{self._state_path}: a finalized_recent entry is malformed")
            self._finalized_recent[pid] = (height, block_hash)
        outbox = payload.get("outbox", [])
        if not isinstance(outbox, list):
            raise WebhookError(f"{self._state_path}: outbox must be a list")
        for entry in outbox:
            delivery = _Delivery.from_state(entry)
            if delivery.event_id in self._outbox:
                raise WebhookError(
                    f"{self._state_path}: two outbox entries share event id "
                    f"{delivery.event_id}; that cannot come from this build and must be "
                    "investigated, not de-duplicated"
                )
            # A clock that stepped backwards must not postpone a retry by a day.
            horizon = float(self._clock()) + self.config.max_backoff_seconds
            delivery.next_attempt = min(float(delivery.next_attempt), horizon)
            self._outbox[delivery.event_id] = delivery
        counters = payload.get("counters", {})
        if not isinstance(counters, dict):
            raise WebhookError(f"{self._state_path}: counters must be an object")
        for name in ("delivered", "dropped", "failed_attempts"):
            value = counters.get(name, 0)
            if type(value) is not int or value < 0:
                raise WebhookError(f"{self._state_path}: counters.{name} is not a count")
            setattr(self, name, value)
        # The chain may have advanced while this process was not running (a crash between the
        # chain write and the state write), and it may have been replaced. `reconcile` handles
        # both: a matching tip is a no-op, an extension is indexed, a replacement emits
        # compensating events for anything it removed.
        self.reconcile(self.node.chain)

    def _prime(self, chain) -> None:
        """Start observing from the chain's current tip, emitting no events for its history.

        A payment that happened before webhooks were enabled is not a delivery this feature can
        honestly claim to have seen; it is the consumer's reconciliation, exactly as the polling
        integration guide describes. Recording the tip (and the recent hashes, so a reorg after a
        restart still has a fork point) is what makes the NEXT block an event.
        """
        with self._condition:
            self._tip_height = chain.height
            self._tip_hash = chain.tip.block_hash().hex() if chain.blocks else None
            self._finalized_through = chain.finalized_height()
            self._reload_recent(chain)
            self._dirty = True
        self._flush_state()

    def _reload_recent(self, chain) -> None:
        """Remember the last `REORG_WINDOW` block hashes of `chain` (hashes only, no bodies)."""
        self._recent = {}
        low = max(0, chain.height - REORG_WINDOW)
        for height in range(low, chain.height + 1):
            block = chain.blocks[height] if height < len(chain.blocks) else None
            if block is not None:
                self._recent[height] = block.block_hash().hex()

    def _remember_recent(self, chain, height: int) -> None:
        """Record one new block hash and forget anything older than the retention window."""
        if height < len(chain.blocks) and chain.blocks[height] is not None:
            self._recent[height] = chain.blocks[height].block_hash().hex()
        horizon = height - REORG_WINDOW
        for known in [entry for entry in self._recent if entry < horizon]:
            del self._recent[known]

    def _snapshot_state(self) -> dict:
        """A JSON-serialisable copy of everything a restart must remember."""
        return {
            "version": STATE_VERSION,
            "network": self.network,
            "tip_height": self._tip_height,
            "tip_hash": self._tip_hash,
            "finalized_through": self._finalized_through,
            "recent": [[height, block_hash] for height, block_hash in self._recent.items()],
            "active": [payment.to_state() for payment in self._active.values()],
            "finalized_recent": [
                [payment_id, height, block_hash]
                for payment_id, (height, block_hash) in self._finalized_recent.items()
            ],
            "outbox": [delivery.to_state() for delivery in self._outbox.values()],
            "counters": {
                "delivered": self.delivered,
                "dropped": self.dropped,
                "failed_attempts": self.failed_attempts,
            },
        }

    def _flush_state(self) -> None:
        """Write the state file if it is dirty. Never called on the block path.

        Failure to write is logged and the dirty flag stays set, so the next loop retries: a
        transient disk error must not turn into a silent loss of the outbox. It does not raise --
        a webhook state write must not kill the delivery worker either.
        """
        if self._state_path is None:
            return
        with self._condition:
            if not self._dirty:
                return
            snapshot = self._snapshot_state()
            self._dirty = False
        with self._state_lock:
            try:
                store.write_json(self._state_path, snapshot)
            except OSError as error:
                self._note_error(f"could not write {self._state_path}: {error}")
                self._last_error = f"state write failed: {error}"
                with self._condition:
                    self._dirty = True

    def _note_error(self, message: str) -> None:
        self._last_error = message
        try:
            self.node.log.event("webhooks.delivery_error", level="warn", reason=message)
        except Exception:  # noqa: BLE001 - logging must never break delivery
            pass

    # ------------------------------------------------------------------- events
    def _base_event(
        self,
        kind: str,
        payment: _Payment,
        *,
        event_id: str,
        confirmations: int,
        final: bool,
        tip_height: int,
        finalized_height: int,
        reason: str | None = None,
    ) -> dict:
        event = {
            "version": EVENT_VERSION,
            "event": kind,
            "event_id": event_id,
            "payment_id": payment.payment_id,
            "network": self.network,
            "source": payment.source,
            "account": payment.account,
            "label": payment.label,
            "address_id": payment.address_id,
            "amount_atoms": payment.amount_atoms,
            "txid": payment.txid,
            "vout": payment.vout,
            "output_id": payment.output_id,
            "height": payment.height,
            "block_hash": payment.block_hash,
            "block_time": payment.block_time,
            "confirmations": confirmations,
            "final": final,
            "finality_depth": C.FINALITY_DEPTH,
            "finalized_height": finalized_height,
            "tip_height": tip_height,
            "emitted_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(self._clock())),
        }
        if kind != EVENT_CONFIRMED:
            # Both later events name the confirmation they follow, so a consumer can match them
            # by id without re-deriving the payment.
            event["confirmation_event_id"] = payment.confirmation_event_id
        if kind == EVENT_REORGED:
            event["compensation_for"] = payment.confirmation_event_id
        if reason is not None:
            event["reason"] = reason
        return event

    def _enqueue(self, event: dict) -> None:
        """Put one event in the outbox; a duplicate id is dropped rather than delivered twice."""
        with self._condition:
            event_id = event["event_id"]
            if event_id in self._seen_events or event_id in self._outbox:
                return
            self._seen_events[event_id] = None
            while len(self._seen_events) > OUTBOX_MAX + ACTIVE_MAX:
                del self._seen_events[next(iter(self._seen_events))]
            self._outbox[event_id] = _Delivery(event=event, attempts=0, next_attempt=0.0)
            # The bound is the delivery guarantee's stated limit: a consumer unreachable for
            # longer than this loses the oldest undelivered events, and the node says so.
            while len(self._outbox) > OUTBOX_MAX:
                dropped = self._outbox.pop(next(iter(self._outbox)))
                self.dropped += 1
                # Forgetting the id too means a later re-derivation (after a reconcile or a
                # restart) can enqueue the event again, rather than being suppressed forever by
                # the dedup set.
                self._seen_events.pop(dropped.event_id, None)
                try:
                    self.node.log.event(
                        "webhooks.dropped",
                        level="warn",
                        event_id=dropped.event_id,
                        kind=dropped.event.get("event"),
                        reason=(
                            f"the delivery outbox is full ({OUTBOX_MAX}); the oldest undelivered "
                            "event was dropped. The consumer has been unreachable for too long: "
                            "reconcile by polling or the compensating event may be missed."
                        ),
                    )
                except Exception:  # noqa: BLE001 - logging must not break indexing
                    pass
            self._dirty = True
            self._condition.notify_all()

    def _emit_confirmed(self, payment: _Payment) -> None:
        event = self._base_event(
            EVENT_CONFIRMED,
            payment,
            event_id=payment.confirmation_event_id,
            confirmations=payment.confirmations,
            final=False,
            tip_height=payment.tip_height,
            finalized_height=payment.finalized_height,
        )
        self._enqueue(event)
        try:
            self.node.log.event(
                "webhooks.event",
                kind=EVENT_CONFIRMED,
                event_id=payment.confirmation_event_id,
                payment_id=payment.payment_id,
                height=payment.height,
                amount_atoms=payment.amount_atoms,
                account=payment.account,
                source=payment.source,
            )
        except Exception:  # noqa: BLE001
            pass

    def _emit_finalized(self, payment: _Payment, *, tip_height: int) -> None:
        event_id = _event_id(
            EVENT_FINALIZED.encode("ascii"),
            payment.payment_id.encode("ascii"),
            payment.confirmation_event_id.encode("ascii"),
        )
        confirmations = max(payment.confirmations, tip_height - payment.height + 1)
        event = self._base_event(
            EVENT_FINALIZED,
            payment,
            event_id=event_id,
            confirmations=confirmations,
            final=True,
            tip_height=tip_height,
            finalized_height=max(0, tip_height - C.FINALITY_DEPTH),
        )
        self._enqueue(event)
        try:
            self.node.log.event(
                "webhooks.event",
                kind=EVENT_FINALIZED,
                event_id=event_id,
                payment_id=payment.payment_id,
                height=payment.height,
                amount_atoms=payment.amount_atoms,
            )
        except Exception:  # noqa: BLE001
            pass

    def _emit_reorged(self, payment: _Payment, *, tip_height: int, new_tip_hash: str) -> None:
        event_id = _event_id(
            EVENT_REORGED.encode("ascii"),
            payment.payment_id.encode("ascii"),
            payment.confirmation_event_id.encode("ascii"),
        )
        event = self._base_event(
            EVENT_REORGED,
            payment,
            event_id=event_id,
            confirmations=0,
            final=False,
            tip_height=tip_height,
            finalized_height=max(0, tip_height - C.FINALITY_DEPTH),
            reason=(
                "the block that carried this payment is no longer on this node's chain, before "
                f"finality. The replacement tip is {new_tip_hash}. Treat the confirmed credit as "
                "reversed: this payment was not made."
            ),
        )
        self._enqueue(event)
        try:
            self.node.log.event(
                "webhooks.event",
                kind=EVENT_REORGED,
                event_id=event_id,
                payment_id=payment.payment_id,
                height=payment.height,
                amount_atoms=payment.amount_atoms,
                new_tip=tip_height,
            )
        except Exception:  # noqa: BLE001
            pass

    # ---------------------------------------------------------------- indexing
    def observe_block(self, block) -> bool:
        """Index one newly applied block. Returns True when it was indexed.

        Called from the node's block-apply paths, so it does exactly two things: scan the outputs
        of THIS block for watched addresses, and append events to an in-memory queue. It never
        touches the network and never waits for a consumer. Indexing failures are counted and
        logged, never raised into block processing: a webhook bug must not be able to stop a
        block from applying, which would make a peripheral service consensus-critical.

        A block that does not extend the indexed tip is not applied out of order. The node calls
        this under its block lock, so a gap means something changed the chain without calling
        `reconcile`; the indexer marks itself desynchronised and the node's status says so rather
        than guessing which branch the block belonged to.
        """
        try:
            with self._condition:
                if self._tip_height is None:
                    self._desynced("observe_block before the tip is known")
                    return False
                if block.height == self._tip_height:
                    # A replay of the block we already have: idempotent, not an error.
                    if block.block_hash().hex() == self._tip_hash:
                        return False
                    self._desynced("a different block at the indexed tip")
                    return False
                if block.height != self._tip_height + 1:
                    self._desynced(
                        f"block {block.height} does not extend the indexed tip "
                        f"{self._tip_height}"
                    )
                    return False
                self._index_block(block, tip_height=block.height)
                self._tip_height = block.height
                self._tip_hash = block.block_hash().hex()
                self._recent[block.height] = self._tip_hash
                horizon = block.height - REORG_WINDOW
                for known in [entry for entry in self._recent if entry < horizon]:
                    del self._recent[known]
                self._finalize_pass(tip_height=block.height)
                self._dirty = True
                self._condition.notify_all()
            return True
        except Exception as error:  # noqa: BLE001 - never break the block path
            self.index_errors += 1
            try:
                self.node.log.event(
                    "webhooks.index_failed",
                    level="error",
                    reason=str(error),
                    height=getattr(block, "height", None),
                )
            except Exception:  # noqa: BLE001
                pass
            return False

    def reconcile(self, chain) -> None:
        """Re-derive the index against a chain, emitting compensations and new confirmations.

        This is the reorg path. It is called after `Node.sync_from` replaces the chain with a
        rebuilt one, and once at startup. It compares every tracked payment's recorded block hash
        with the chain that is now ours:

        * a payment whose block is gone (or whose height no longer exists) is **reorged out**: it
          leaves the active set and a ``payment.reorged`` event is queued;
        * the new chain is re-scanned from the **fork point** found among the remembered block
          hashes (`REORG_WINDOW`), not merely from the new finalized height: a payment mined on
          the winning branch below that line is still a new payment to this consumer, and a node
          that was behind must not silently skip it. If no block inside the retained window
          matches, the replacement is deeper than the indexer can locate; it scans the retained
          window of the new chain, records a desynchronisation, and reports a finality breach if
          a payment it called final is among the casualties;
        * payments that reach `FINALITY_DEPTH` in the new chain are finalized.

        A chain that removes a block we already reported as FINAL is a finality breach: the node's
        own policy refuses such an adoption, so this can only mean the chain file was replaced
        out of band. It is reported loudly (`finality_breach`, logged at error) and **no
        ``payment.reorged`` event is emitted for a final payment**, because "final" is a promise a
        consumer has already acted on; silently reversing it in the same channel that promised it
        would be worse than escalating to an operator. That asymmetry is the point of the finality
        distinction and it is tested (`tests/test_testnet_webhooks.py`).
        """
        try:
            with self._condition:
                if self._tip_height is not None and self._tip_hash is not None:
                    prefix_intact = (
                        self._tip_height <= chain.height
                        and chain.blocks[self._tip_height] is not None
                        and chain.blocks[self._tip_height].block_hash().hex() == self._tip_hash
                    )
                else:
                    prefix_intact = False
                if not prefix_intact:
                    self._check_finality_breach(chain)
                    self._reverse_active(chain)
                    # Find the fork point from the remembered hashes and re-index from there:
                    # blocks of the winning branch that are new to this indexer are payments,
                    # even when the new tip's finality line is already above them.
                    start = self._fork_start(chain)
                else:
                    start = self._tip_height + 1
                for height in range(max(0, start), chain.height + 1):
                    block = chain.blocks[height] if height < len(chain.blocks) else None
                    if block is None:
                        # A checkpoint-restored or pruned chain has no body here. Do not advance
                        # the indexed tip: a later reconcile must retry this block rather than
                        # silently skipping its payments.
                        raise WebhookError(
                            f"the chain has no body at height {height}, so its payment outputs "
                            "cannot be indexed"
                        )
                    self._index_block(block, tip_height=chain.height)
                self._tip_height = chain.height
                self._tip_hash = chain.tip.block_hash().hex() if chain.blocks else None
                self._reload_recent(chain)
                self._finalize_pass(tip_height=chain.height)
                self._dirty = True
                self._condition.notify_all()
        except Exception as error:  # noqa: BLE001 - reconcile runs on a sync path too
            self.index_errors += 1
            try:
                self.node.log.event(
                    "webhooks.reconcile_failed", level="error", reason=str(error)
                )
            except Exception:  # noqa: BLE001
                pass
        self._flush_state()

    def _desynced(self, reason: str) -> None:
        """Record that the index no longer follows a contiguous chain; never guess."""
        self._last_error = f"desynchronised: {reason}"
        try:
            self.node.log.event("webhooks.desynced", level="warn", reason=reason)
        except Exception:  # noqa: BLE001
            pass

    def _check_finality_breach(self, chain) -> None:
        """Report a chain that removes a payment this indexer already called final.

        The node refuses such an adoption (`docs/FINALITY.md`), so reaching this means the chain
        was replaced outside the protocol (a restore, a hand-edited state directory). There is no
        honest compensating event: the consumer was told the payment would not be reversed, and
        the node's policy still says it will not -- a human has to arbitrate.
        """
        for payment_id, (height, block_hash) in self._finalized_recent.items():
            if height >= len(chain.blocks):
                on_chain = False
            else:
                block = chain.blocks[height] if height <= chain.height else None
                if block is None:
                    # Cannot see the body: "absent" is not "changed". Refuse to call a finality
                    # breach on a chain this node restored from a state-only checkpoint.
                    self._desynced(
                        f"cannot verify the final block at height {height}: no body is present"
                    )
                    continue
                on_chain = block.block_hash().hex() == block_hash
            if on_chain:
                continue
            self.finality_breach = True
            try:
                self.node.log.event(
                    "webhooks.finality_breach",
                    level="error",
                    payment_id=payment_id,
                    height=height,
                    block_hash=block_hash,
                    reason=(
                        "a payment this indexer reported FINAL is not on the chain this node now "
                        "holds. The node's own finality policy refuses such an adoption, so the "
                        "chain was replaced out of band (a restore or an edited data directory). "
                        "No compensating event was emitted for a final payment: this needs an "
                        "operator, not a webhook."
                    ),
                )
            except Exception:  # noqa: BLE001
                pass

    def _reverse_active(self, chain) -> None:
        """Reorg out every tracked payment whose block is not on `chain`."""
        new_tip_hash = chain.tip.block_hash().hex() if chain.blocks else ""
        for payment_id, payment in list(self._active.items()):
            if payment.height >= len(chain.blocks) or payment.height > chain.height:
                on_chain = False
            else:
                block = chain.blocks[payment.height]
                if block is None:
                    # No body at that height: report the desynchronisation instead of inventing a
                    # reversal the node cannot justify.
                    self._desynced(
                        f"cannot verify the payment block at height {payment.height}: no body "
                        "is present"
                    )
                    continue
                on_chain = block.block_hash().hex() == payment.block_hash
            if on_chain:
                continue
            # Emit before forgetting: if the event cannot be built, the payment stays tracked and
            # the next reconcile retries, rather than a compensation disappearing with a log line.
            self._emit_reorged(payment, tip_height=chain.height, new_tip_hash=new_tip_hash)
            del self._active[payment_id]

    def _fork_start(self, chain) -> int:
        """The first height of `chain` this indexer must scan after a chain replacement.

        Walks the remembered block hashes down from the shared tip: the first height whose hash
        matches the new chain is the fork point, and the next height is where new-to-us blocks
        begin. If nothing in the retained window matches, the replacement is deeper than this
        indexer can locate (the node's own finality policy should have refused it); the fallback
        scans the retained window of the NEW chain, which keeps the work bounded and leaves a
        note in the log. `reconcile` documents the finality-breach handling for that case.
        """
        upper = min(self._tip_height, chain.height)
        lower = max(0, upper - REORG_WINDOW)
        for height in range(upper, lower - 1, -1):
            known = self._recent.get(height)
            if known is None or height >= len(chain.blocks):
                continue
            block = chain.blocks[height]
            if block is not None and block.block_hash().hex() == known:
                return height + 1
        self._desynced(
            "no shared block inside the retained reorg window; the replacement is deeper than "
            f"{REORG_WINDOW} blocks, so its exact fork point cannot be found"
        )
        return max(0, chain.height - REORG_WINDOW)

    def _finalize_pass(self, *, tip_height: int) -> None:
        """Finalize every tracked payment at or below the node's finalized height."""
        finalized = max(0, tip_height - C.FINALITY_DEPTH)
        self._finalized_through = finalized
        for payment_id, payment in list(self._active.items()):
            if payment.height > finalized:
                continue
            self._emit_finalized(payment, tip_height=tip_height)
            del self._active[payment_id]
            self._finalized_recent[payment_id] = (payment.height, payment.block_hash)
            while len(self._finalized_recent) > RECENT_FINAL_MAX:
                del self._finalized_recent[next(iter(self._finalized_recent))]
        while self._active and len(self._active) > ACTIVE_MAX:
            payment_id = next(iter(self._active))
            del self._active[payment_id]
            try:
                self.node.log.event(
                    "webhooks.active_overflow",
                    level="warn",
                    payment_id=payment_id,
                    reason=(
                        f"more than {ACTIVE_MAX} payments are awaiting finality in the last "
                        f"{C.FINALITY_DEPTH} blocks; the oldest is no longer tracked for a "
                        "finalization or reorg event. It was already confirmed."
                    ),
                )
            except Exception:  # noqa: BLE001
                pass

    def _index_block(self, block, *, tip_height: int) -> None:
        """Scan one block's outputs for watched addresses and queue confirmation events."""
        finalized_height = max(0, tip_height - C.FINALITY_DEPTH)
        for payload in block.transactions:
            try:
                txid = C.transaction_id(payload).hex()
            except (KeyError, TypeError, ValueError) as error:
                self.index_errors += 1
                try:
                    self.node.log.event(
                        "webhooks.index_error",
                        level="warn",
                        height=block.height,
                        reason=f"a transaction has no canonical id: {error}",
                    )
                except Exception:  # noqa: BLE001
                    pass
                continue
            outputs = payload.get("outputs")
            if not isinstance(outputs, list):
                continue
            for vout, note_payload in enumerate(outputs):
                try:
                    note = C._output_from_wire(note_payload)
                except (C.ChainError, KeyError, TypeError, ValueError) as error:
                    # A block on this node's chain has validated outputs; this is defensive so a
                    # future decoder change can never make webhooks break block application.
                    self.index_errors += 1
                    try:
                        self.node.log.event(
                            "webhooks.index_error",
                            level="warn",
                            height=block.height,
                            vout=vout,
                            reason=f"an output could not be decoded: {error}",
                        )
                    except Exception:  # noqa: BLE001
                        pass
                    continue
                watcher = self._match(note)
                if watcher is None:
                    continue
                payment_id = _payment_id(txid, vout)
                if payment_id in self._active:
                    continue
                block_hash = block.block_hash().hex()
                event_id = _event_id(
                    EVENT_CONFIRMED.encode("ascii"),
                    payment_id.encode("ascii"),
                    block_hash.encode("ascii"),
                )
                payment = _Payment(
                    payment_id=payment_id,
                    confirmation_event_id=event_id,
                    source=watcher.source,
                    account=watcher.account,
                    label=watcher.label,
                    address_id=watcher.address_id,
                    amount_atoms=note.value,
                    txid=txid,
                    vout=vout,
                    output_id=C.output_id(note).hex(),
                    height=block.height,
                    block_hash=block_hash,
                    block_time=block.timestamp,
                    confirmations=max(1, tip_height - block.height + 1),
                    tip_height=tip_height,
                    finalized_height=finalized_height,
                )
                # Enqueue the confirmation BEFORE tracking the payment. If building the event
                # fails, the payment is not in `_active`, so a later reconcile re-indexes the
                # block instead of skipping it as already known; the reverse order could lose a
                # confirmation while the payment looked tracked.
                self._emit_confirmed(payment)
                self._active[payment_id] = payment

    def _match(self, note):
        """The `WatchedAddress` this output pays, or None.

        A plain output matches by key equality (the pre-C-8 path, linkable by design). A hinted
        output matches when the sealed hint opens under the watcher's viewing key AND the note key
        is the one-time key that hint derives for its published spend key (`stealth.claim`) -- the
        second check is why a payer who knows only the public viewing key cannot make a phantom
        deposit by sealing a bogus hint. The verdict is cached by output id because the ownership
        check is one matrix-vector product (~135 ms in CPython); a scan of a block the indexer has
        seen before (a reconcile re-scan) does not pay for it twice.
        """
        for position, watcher in enumerate(self.watched):
            if note.key == watcher.public:
                return watcher
        if not note.hint:
            return None
        output_identifier = C.output_id(note)
        cached = self._claims.get(output_identifier, _MISSING)
        if cached is not _MISSING:
            return None if cached is None else self.watched[cached]
        try:
            for position, watcher in enumerate(self.watched):
                shared = ST.open_hint_with_key(watcher.view_key, note.hint)
                if shared is None:
                    continue
                if not ST.claim(watcher.public, note.key, shared, self.parameters):
                    continue
                self._remember_claim(output_identifier, position)
                return watcher
        except (ST.StealthError, TypeError, ValueError):
            # Hostile note data is "not ours", never an indexer failure.
            self._remember_claim(output_identifier, None)
            return None
        self._remember_claim(output_identifier, None)
        return None

    def _remember_claim(self, output_identifier: bytes, verdict) -> None:
        while len(self._claims) >= CLAIM_CACHE_MAX:
            del self._claims[next(iter(self._claims))]
        self._claims[output_identifier] = verdict

    # ---------------------------------------------------------------- delivery
    def start(self) -> "Webhooks":
        """Start the delivery worker (idempotent)."""
        with self._condition:
            if self._thread is not None:
                return self
            self._thread = threading.Thread(
                target=self._run, name="radix-webhooks", daemon=True
            )
            self._thread.start()
            return self

    def stop(self, timeout: float = 5.0) -> None:
        """Stop the worker, flushing the outbox to the state file. Safe to call twice."""
        self._stop.set()
        with self._condition:
            self._condition.notify_all()
        thread = self._thread
        if thread is not None and thread.is_alive():
            thread.join(timeout)
        self._flush_state()

    def _run(self) -> None:
        """The delivery worker: flush, attempt due deliveries, sleep until the next retry."""
        while not self._stop.is_set():
            self._flush_state()
            try:
                due = self._due_deliveries()
                for delivery in due:
                    if self._stop.is_set():
                        break
                    self._attempt(delivery)
            except Exception as error:  # noqa: BLE001 - a worker must not die
                self._note_error(f"delivery loop error: {error}")
            with self._condition:
                if self._stop.is_set():
                    break
                timeout = self._next_wakeup()
                self._condition.wait(timeout)

    def _due_deliveries(self) -> list[_Delivery]:
        now = float(self._clock())
        with self._condition:
            due = [
                delivery
                for delivery in self._outbox.values()
                if delivery.next_attempt <= now
            ]
            return due[:DELIVERY_BATCH]

    def _next_wakeup(self) -> float:
        """How long the worker may sleep: until the earliest retry, or a second for state."""
        with self._condition:
            if not self._outbox:
                return 1.0
            earliest = min(delivery.next_attempt for delivery in self._outbox.values())
        return max(0.05, min(1.0, earliest - float(self._clock())))

    def wait_until_delivered(self, timeout: float = 5.0) -> bool:
        """Block until the outbox is empty (delivered or dropped), for tests and operators."""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            with self._condition:
                if not self._outbox:
                    return True
            time.sleep(0.005)
        with self._condition:
            return not self._outbox

    def flush(self, timeout: float = 5.0) -> bool:
        """Flush the state file and wait for the outbox to drain (operator/test helper)."""
        self._flush_state()
        return self.wait_until_delivered(timeout)

    def _attempt(self, delivery: _Delivery) -> None:
        """Deliver one event once, then record success or schedule a backoff retry."""
        body, headers = self._request_for(delivery)
        outcome = self._post(body, headers)
        success = outcome is True
        error = None if success else str(outcome)
        with self._condition:
            current = self._outbox.get(delivery.event_id)
            if current is None:
                return
            if success:
                del self._outbox[delivery.event_id]
                self.delivered += 1
                self._dirty = True
                try:
                    self.node.log.event(
                        "webhooks.delivered",
                        event_id=delivery.event_id,
                        kind=delivery.event.get("event"),
                        attempts=current.attempts + 1,
                    )
                except Exception:  # noqa: BLE001
                    pass
                return
            current.attempts += 1
            self.failed_attempts += 1
            self._last_error = error
            delay = min(
                self.config.max_backoff_seconds,
                self.config.initial_backoff_seconds * (2 ** min(current.attempts - 1, 20)),
            )
            current.next_attempt = float(self._clock()) + delay
            self._dirty = True
            try:
                self.node.log.event(
                    "webhooks.retry_scheduled",
                    level="warn",
                    event_id=delivery.event_id,
                    attempts=current.attempts,
                    retry_in_seconds=round(delay, 3),
                    reason=error,
                )
            except Exception:  # noqa: BLE001
                pass
            self._condition.notify_all()

    def _request_for(self, delivery: _Delivery) -> tuple[bytes, dict]:
        """The exact body and headers for one delivery attempt.

        The body is canonical JSON, so the same event has the same bytes on every retry and the
        signature is stable. Headers repeat what a receiver needs before parsing the body; the
        signature covers the BODY, not the headers, and `docs/WEBHOOKS.md` says so explicitly.
        """
        body = json.dumps(
            delivery.event, sort_keys=True, separators=(",", ":"), ensure_ascii=True
        ).encode("utf-8")
        signature = signature_for(self.config.secret, body)
        headers = {
            "Content-Type": "application/json",
            "User-Agent": "radix-testnet-webhooks/1",
            "X-Radix-Event": str(delivery.event.get("event")),
            "X-Radix-Event-Id": delivery.event_id,
            "X-Radix-Payment-Id": str(delivery.event.get("payment_id")),
            "X-Radix-Delivery-Attempt": str(delivery.attempts + 1),
            "X-Radix-Signature": f"sha256={signature}",
        }
        return body, headers

    def _http_post(self, body: bytes, headers: dict):
        """POST one event to the configured consumer. Never raises; returns True or an error str.

        The timeout, not the consumer, bounds this: a receiver that accepts the connection and
        never answers costs the worker `timeout_seconds` and nothing else. Redirects are not
        followed (a webhook endpoint that redirects is a misconfiguration, and following one
        would let the receiver choose another destination). TLS uses the platform trust store.
        """
        pieces = urllib.parse.urlsplit(self.config.url or "")
        host = pieces.hostname or ""
        port = pieces.port
        path = pieces.path or "/"
        if pieces.query:
            path = f"{path}?{pieces.query}"
        timeout = self.config.timeout_seconds
        connection = None
        try:
            if pieces.scheme == "https":
                if self._tls_context is None:
                    self._tls_context = ssl.create_default_context()
                connection = http.client.HTTPSConnection(
                    host, port, timeout=timeout, context=self._tls_context
                )
            else:
                connection = http.client.HTTPConnection(host, port, timeout=timeout)
            connection.request("POST", path, body=body, headers=headers)
            response = connection.getresponse()
            # Read only a bounded amount of the reply: the consumer's body is not our data, and
            # an endless response must not hold the worker.
            response.read(MAX_RESPONSE_BYTES)
            status = int(response.status)
            if 200 <= status < 300:
                return True
            return f"the consumer answered HTTP {status}"
        except Exception as error:  # noqa: BLE001 - every failure is a retry, not a crash
            return f"{type(error).__name__}: {error}"
        finally:
            if connection is not None:
                try:
                    connection.close()
                except Exception:  # noqa: BLE001
                    pass

    # ------------------------------------------------------------------ status
    def pending_count(self) -> int:
        with self._condition:
            return len(self._outbox)

    def pending_events(self) -> list[dict]:
        """A copy of the queued events, for tests and for an operator reading the state file."""
        with self._condition:
            return [json.loads(json.dumps(delivery.event)) for delivery in self._outbox.values()]

    def tracked_payments(self) -> list[dict]:
        """A copy of the tracked (confirmed, not final) payments."""
        with self._condition:
            return [json.loads(json.dumps(payment.to_state())) for payment in self._active.values()]

    def status(self) -> dict:
        """The indexer's state for `/api/status`: policy, counters, and no secrets.

        The consumer URL is reported as scheme/host/port only, because a URL path or query can be
        a capability; the secret is reported only as configured-or-not. `last_error` is the most
        recent delivery or indexing failure, which is what an operator needs first.
        """
        with self._condition:
            outbox = len(self._outbox)
            active = len(self._active)
            tip_height = self._tip_height
            tip_hash = self._tip_hash
            finalized_through = self._finalized_through
            last_error = self._last_error
            next_attempt = min(
                (delivery.next_attempt for delivery in self._outbox.values()), default=None
            )
        return {
            "enabled": True,
            "network": self.network,
            "event": {
                "version": EVENT_VERSION,
                "kinds": sorted(EVENT_KINDS),
                "delivery": "at-least-once, de-duplicate by event_id",
            },
            "policy": self.config.describe(),
            "watched": [
                {
                    "source": watcher.source,
                    "account": watcher.account,
                    "label": watcher.label,
                    "address_id": watcher.address_id,
                }
                for watcher in self.watched
            ],
            "index": {
                "tip_height": tip_height,
                "tip_hash": tip_hash,
                "finalized_through": finalized_through,
                "finality_depth": C.FINALITY_DEPTH,
                "reorg_window": REORG_WINDOW,
                "tracked_payments": active,
                "finality_breach": self.finality_breach,
                "index_errors": self.index_errors,
            },
            "delivery": {
                "pending": outbox,
                "outbox_max": OUTBOX_MAX,
                "delivered": self.delivered,
                "dropped": self.dropped,
                "failed_attempts": self.failed_attempts,
                "next_attempt_at_unix": next_attempt,
                "last_error": last_error,
            },
            "what_this_is_not": [
                "not exactly-once: the same event may be delivered more than once, with the "
                "same event_id; de-duplicate by it",
                "not ordered across retries: retries are independent, so a finalization event "
                "can arrive before a confirmation event that is still being retried",
                "not a finality guarantee: 'final' means this node's weak-subjectivity policy "
                "will not reverse it, not proof-of-work finality",
                "not private: every amount and transaction id on this chain is public (D9)",
                "not a record of mining rewards: only transaction outputs are events; a "
                f"coinbase output paying a watched key is not reported (and is immature for "
                f"{C.COINBASE_MATURITY} blocks anyway)",
                "not durable past the outbox bound: a consumer unreachable for more than "
                f"{OUTBOX_MAX} undelivered events loses the oldest, and the node counts it",
            ],
        }


_MISSING = object()


# ----------------------------------------------------------------------- construction
def _watched_for(node, config: WebhookConfig) -> list[WatchedAddress]:
    """Resolve the configured watch list against the node's wallet and keys.

    Wallet accounts need no configuration beyond an index -- the node already holds their viewing
    keys. Any other address needs a W-5 watch key, because detection is opening the hint sealed to
    a viewing key and a bare public address has none. A malformed watch key, a duplicate, or an
    account index the wallet does not have is a startup refusal, not a silently skipped watch.
    """
    accounts = list(getattr(node.faucet, "accounts", ()))
    indices = (
        list(range(len(accounts)))
        if config.wallet_accounts is None
        else list(config.wallet_accounts)
    )
    watched: list[WatchedAddress] = []
    seen: set[str] = set()
    for index in indices:
        if index >= len(accounts):
            raise WebhookError(
                f"{WEBHOOK_CONFIG_FILE}: wallet_accounts names account {index}, but this node's "
                f"wallet has {len(accounts)} account(s) (this build derives a fixed set). "
                "Use a watch key for an address the wallet does not hold."
            )
        account = accounts[index]
        address = account.receiving_address()
        if address in seen:
            raise WebhookError(
                f"{WEBHOOK_CONFIG_FILE}: wallet account {index} is already watched; "
                "account addresses must be unique"
            )
        seen.add(address)
        watched.append(
            WatchedAddress(
                source="wallet",
                account=index,
                address=address,
                public=account.public,
                view_key=account.view_key(),
                label=None,
            )
        )
    for position, (text, label) in enumerate(config.watch_keys):
        try:
            watch_key = ST.WatchKey.parse(text, node.parameters)
        except ST.StealthError as error:
            raise WebhookError(
                f"{WEBHOOK_CONFIG_FILE}: watch_keys[{position}] is not a usable watch key: "
                f"{error}. A watch key (gramw1...) is the viewing capability for one address; a "
                "plain address or a meta-address (gramm1...) cannot be watched by the node because "
                "the payer's one-time key cannot be recognised without the viewing secret."
            ) from None
        if watch_key.network != current_network():
            raise WebhookError(
                f"{WEBHOOK_CONFIG_FILE}: watch_keys[{position}] is a {watch_key.network} watch "
                f"key, but this build signs for {current_network()}"
            )
        address = watch_key.meta.encode(node.parameters)
        if address in seen:
            raise WebhookError(
                f"{WEBHOOK_CONFIG_FILE}: watch_keys[{position}] is a duplicate of an address "
                "already watched"
            )
        seen.add(address)
        watched.append(
            WatchedAddress(
                source="watch_key",
                account=position,
                address=address,
                public=watch_key.meta.spend_public,
                view_key=ST.decapsulation_key(watch_key.view_secret),
                label=label,
            )
        )
    return watched


def for_node(node, *, config: WebhookConfig | None = None, clock=time.time, post=None):
    """Build the indexer and start its delivery worker for `node`, or None when disabled.

    Called from `Node.__init__`, after the chain and the wallet exist (a watch key needs the
    node's lattice parameters, and a wallet account needs its viewing key). A refusal here is a
    startup refusal: a webhook indexer with half a policy is invisible from the outside, and an
    operator would discover it only from missing deposits.
    """
    config = config if config is not None else WebhookConfig.load(node.data_dir)
    if config is None or not config.enabled:
        return None
    watched = _watched_for(node, config)
    state_path = Path(node.data_dir) / WEBHOOK_STATE_FILE if getattr(node, "persist", False) else None
    indexer = Webhooks(
        node, config, watched, state_path=state_path, clock=clock, post=post
    )
    indexer.start()
    return indexer
