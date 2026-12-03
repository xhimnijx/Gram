"""The testnet faucet: an opt-in, testnet-only way to obtain a first coin (PLAN A-6).

**Why this exists.** The shipped genesis is burned (`docs/GENESIS.md`): its allocation pays
hash-to-key outputs no secret opens, so a fresh node has zero spendable coins, and `Node.mine`
refuses an empty mempool. Before this module the only way to fund a wallet was a harness that
re-wrote genesis in the test tree. That is not something a developer can ship against.

**What it is.** A small, deliberately narrow service that pays ONE fixed amount, to ONE address,
from ONE pre-funded wallet, behind explicit limits. It lives in the node process because it needs
exactly what the node already owns -- the chain, a wallet with a secret, and the send/sign/mine
path -- and because a second process would mean a second copy of the wallet and a second port to
secure. It is reached at `POST /api/faucet` on the node's existing listener, and by
`python -m radix_testnet.cli faucet --to <address>`. That is a deliberate exception to the
A-2 rule that signing routes are loopback-only: a faucet whose whole purpose is to be reached
from another machine cannot be loopback-only, so the narrow payout rule replaces the bind rule.
See `docs/FAUCET.md` for the deployment and the honest limits.

**Where the coins come from -- and why this option.** Three funding models were considered:

(a) a pre-funded wallet whose phrase the operator supplies;
(b) mining in the background to accumulate;
(c) a genesis allocation for the faucet on a devnet.

This module implements **(a)**, and none of the others changes the shipped genesis. That is the
point: (c) would add a shipped path that turns a genesis allocation into spendable coins, which
is precisely the hole `docs/GENESIS.md` closes ("the burn must be unconditional in anything
shipped"), and this build has no devnet network identity to gate it on -- the address prefixes
and the signed-message network magic are compile-time testnet. (b) is rejected on the evidence:
coinbase maturity is `COINBASE_MATURITY = 100` blocks, a key is spendable only once (its tag is
per key, so ten rewards to one key are one claimable note), and an empty-mempool miner that mines
fast drives the LWMA target to `MIN_TARGET` within about twenty blocks -- so "just mine until
there are coins" yields one small note after hundreds of blocks, not a faucet. A faucet operator
funds the source wallet the way any wallet is funded: with a payment to its meta-address from a
wallet that already holds testnet coins.

**Not a secret.** The faucet source is a spending key. It holds only valueless testnet coins and
the phrase file must still be treated as a key (`chmod 600`, not in backups of anything that
matters). A node does not have to use its own wallet for this; `--faucet-source` style deployments
use a dedicated wallet so the faucet can be drained without touching anything else.
"""

from __future__ import annotations

import math
import os
import stat
import threading
import time
from collections import deque
from dataclasses import dataclass
from pathlib import Path

from radix_core.candidate_b.lattice import spend as SP

from . import TESTNET_BANNER
from . import chain as C
from . import mnemonic as M
from . import store
from .wallet import Wallet, WalletError

__all__ = [
    "FAUCET_CONFIG_FILE",
    "FAUCET_ROUTE",
    "FAUCET_STATE_FILE",
    "Faucet",
    "FaucetConfig",
    "FaucetError",
    "FaucetRefused",
    "current_network",
    "faucet_network_refusal",
    "for_node",
    "load_source_wallet",
]

#: The node's data directory file that turns the faucet on. Absent or `enabled: false` means
#: "no faucet" -- the default, and the only state a mainnet build should ever be in.
FAUCET_CONFIG_FILE = "faucet.json"

#: Where the per-window spend counter is persisted. Separate from the chain because a faucet
#: restart must not silently refill the budget; separate from `faucet.json` because it is
#: runtime state, not configuration.
FAUCET_STATE_FILE = "faucet-state.json"

#: The route. One path, two methods: `GET` reports the policy and the budget, `POST` pays.
FAUCET_ROUTE = "/api/faucet"

#: Raised when the faucet configuration or its persisted state is unusable (a startup refusal).
#: `ValueError` so `Node.__init__` can turn it into a `StateError` like every other config file.
class FaucetError(ValueError):
    """The faucet cannot be configured or started; nothing was paid."""


class FaucetRefused(RuntimeError):
    """A faucet request was refused. `status`/`retry_after` are what the HTTP layer answers.

    `code` is machine-readable and stable (documented in `docs/FAUCET.md`), because a client
    needs to tell "wrong address" from "come back later" without parsing prose. The message is
    the human explanation and is deliberately specific: a faucet that only says "no" wastes the
    requester's time and hides whether it is broken or merely empty.
    """

    def __init__(self, code: str, message: str, *, status: int = 400, retry_after: int | None = None):
        super().__init__(message)
        self.code = code
        self.status = status
        self.retry_after = retry_after


#: The signed-message network magic names a network. This is the only network identity the
#: build actually has: address prefixes and `params` are compile-time testnet, and
#: `spend.NETWORK_MAGIC` is what stops a transaction from one network being replayed on another
#: (`docs/CONSENSUS-SPEC.md`). A faucet is a chain-funding primitive, so it refuses to run on any
#: network that is not one of these -- and it re-checks per request, not only at startup.
NETWORK_NAMES = {
    b"radix-testnet-v1": "testnet",
    b"radix-devnet-v1": "devnet",
    b"radix-stagenet-v1": "stagenet",
    b"radix-mainnet-v1": "mainnet",
}

#: The networks a faucet may run on. Everything else -- stagenet, mainnet, and any future magic
#: this build does not know -- is refused by name instead of being assumed harmless.
FAUCET_NETWORKS = frozenset({"testnet", "devnet"})

#: Payout and limit defaults. These are policy, not consensus: an operator may change every one
#: of them in `faucet.json`, and the state file only remembers what was spent.
DEFAULT_PAYOUT_ATOMS = 1000  # 10 units: enough for fees and a few payments
DEFAULT_FEE_ATOMS = 1
DEFAULT_BUDGET_ATOMS = 100_000
DEFAULT_BUDGET_WINDOW_SECONDS = 24 * 3600
DEFAULT_PER_IP_REQUESTS = 3
DEFAULT_PER_IP_WINDOW_SECONDS = 3600
DEFAULT_ADDRESS_COOLDOWN_SECONDS = 24 * 3600

#: Bounds on the in-memory limit tables. A dict keyed by an attacker-chosen string is a memory
#: leak with a rate-limit sticker on it, so the key spaces are capped and old entries expire.
MAX_TRACKED_CLIENTS = 1024
MAX_TRACKED_ADDRESSES = 4096

#: The persistent state version. Bumping it is a state-file format change: an old file is refused
#: by name rather than silently reinterpreted (a mis-read spend counter is a drained budget).
STATE_VERSION = 1

#: Keys allowed in `faucet.json`. Unknown keys refuse to start, the same rule `rpc.json` uses: a
#: typo in a security setting that is silently ignored is how a faucet runs with no limit.
_CONFIG_KEYS = frozenset(
    {
        "enabled",
        "source_phrase_file",
        "use_node_wallet",
        "payout_atoms",
        "fee_atoms",
        "budget_atoms",
        "budget_window_seconds",
        "per_ip_requests",
        "per_ip_window_seconds",
        "per_address_cooldown_seconds",
        "auto_mine",
    }
)

#: The largest source phrase file this module will read. A wallet phrase is a few hundred bytes;
#: the bound stops a misconfigured path (a chain file, a log) from being read into memory.
_MAX_PHRASE_FILE_BYTES = 64 * 1024


# ---------------------------------------------------------------- the network gate
def current_network() -> str:
    """The network this build signs for, from `spend.NETWORK_MAGIC`.

    Read from the module attribute (not captured at import) so a test -- and, in principle, a
    different build -- can see the refusal happen for the network it actually names.
    """
    magic = SP.NETWORK_MAGIC
    if isinstance(magic, str):  # pragma: no cover - the constant is bytes in this build
        magic = magic.encode("utf-8", "replace")
    try:
        return NETWORK_NAMES.get(bytes(magic), "unknown")
    except (TypeError, ValueError):  # pragma: no cover - a malformed monkeypatched constant
        return "unknown"


def faucet_network_refusal() -> str | None:
    """Why the faucet must not run here, or None on a testnet/devnet build.

    Returned rather than raised so the startup path and the per-request re-check can word the
    same verdict in the place that fits (a startup StateError, an HTTP 403).
    """
    network = current_network()
    if network in FAUCET_NETWORKS:
        return None
    return (
        f"the faucet refuses to run on {network} (this build signs for {SP.NETWORK_MAGIC!r}); "
        "a faucet is a chain-funding primitive, and it is enabled only on testnet or devnet. "
        f"Delete {FAUCET_CONFIG_FILE} or run a build whose spend.NETWORK_MAGIC is testnet/devnet."
    )


# ------------------------------------------------------------------- configuration
def _int_field(payload: dict, name: str, default: int, minimum: int, maximum: int) -> int:
    """One integer setting: a bool is not an integer here, and out-of-range is refused.

    `True` is an `int` in Python, so `"payout_atoms": true` would quietly become 1 atom; the
    explicit `type(...) is int` test closes that. Refusing the range rather than clamping keeps
    the operator's file and the running policy the same thing.
    """
    value = payload.get(name, default)
    if type(value) is not int:
        raise FaucetError(
            f"{FAUCET_CONFIG_FILE}: {name} must be an integer, not {type(value).__name__}"
        )
    if not minimum <= value <= maximum:
        raise FaucetError(
            f"{FAUCET_CONFIG_FILE}: {name} is {value}, outside [{minimum}, {maximum}]"
        )
    return value


def _bool_field(payload: dict, name: str, default: bool) -> bool:
    value = payload.get(name, default)
    if type(value) is not bool:
        raise FaucetError(
            f"{FAUCET_CONFIG_FILE}: {name} must be true or false, not {type(value).__name__}"
        )
    return value


@dataclass(frozen=True)
class FaucetConfig:
    """The operator's faucet policy, read from `<data_dir>/faucet.json`.

    `enabled` is explicit and mandatory: a faucet is opted into by writing `"enabled": true`,
    never by dropping a file in and hoping. Exactly one funding source is required too:
    `source_phrase_file` (a dedicated wallet, recommended) or `use_node_wallet: true` (the
    node's own wallet becomes the faucet, which is only right for a dedicated faucet node).
    """

    enabled: bool
    source_phrase_file: str | None = None
    use_node_wallet: bool = False
    payout_atoms: int = DEFAULT_PAYOUT_ATOMS
    fee_atoms: int = DEFAULT_FEE_ATOMS
    budget_atoms: int = DEFAULT_BUDGET_ATOMS
    budget_window_seconds: int = DEFAULT_BUDGET_WINDOW_SECONDS
    per_ip_requests: int = DEFAULT_PER_IP_REQUESTS
    per_ip_window_seconds: int = DEFAULT_PER_IP_WINDOW_SECONDS
    per_address_cooldown_seconds: int = DEFAULT_ADDRESS_COOLDOWN_SECONDS
    auto_mine: bool = True

    @classmethod
    def load(cls, data_dir: Path) -> "FaucetConfig | None":
        """Read and validate `faucet.json`; None when there is no file.

        Every failure is a `FaucetError` and every caller refuses to start: a faucet that runs
        with half its policy is worse than a node that refuses and says which key is wrong.
        """
        path = Path(data_dir) / FAUCET_CONFIG_FILE
        if not path.exists():
            return None
        try:
            payload = store.read_json(path)
        except (OSError, ValueError) as error:
            raise FaucetError(f"{path} could not be read as JSON ({error})") from None
        if not isinstance(payload, dict):
            raise FaucetError(f"{path} must hold a JSON object")
        unknown = sorted(set(payload) - _CONFIG_KEYS)
        if unknown:
            raise FaucetError(
                f"{path} has unknown key(s) {unknown}; a typo in a limit must refuse to start, "
                f"not be silently ignored. Known keys: {sorted(_CONFIG_KEYS)}"
            )
        if "enabled" not in payload:
            raise FaucetError(
                f'{path} must say "enabled": true or "enabled": false explicitly; a faucet is '
                "opt-in"
            )
        enabled = _bool_field(payload, "enabled", False)
        source_file = payload.get("source_phrase_file")
        if source_file is not None and (not isinstance(source_file, str) or not source_file.strip()):
            raise FaucetError(
                f"{path}: source_phrase_file must be a non-empty path string when present"
            )
        use_node_wallet = _bool_field(payload, "use_node_wallet", False)
        if source_file is not None and use_node_wallet:
            raise FaucetError(
                f"{path}: set exactly one of source_phrase_file and use_node_wallet "
                "(both would leave the source ambiguous)"
            )
        if enabled and source_file is None and not use_node_wallet:
            raise FaucetError(
                f"{path}: an enabled faucet needs a funded source. Set source_phrase_file to a "
                "mnemonic phrase file (recommended: a dedicated faucet wallet) or "
                '"use_node_wallet": true for a dedicated node.'
            )
        config = cls(
            enabled=enabled,
            source_phrase_file=source_file.strip() if isinstance(source_file, str) else None,
            use_node_wallet=use_node_wallet,
            payout_atoms=_int_field(payload, "payout_atoms", DEFAULT_PAYOUT_ATOMS, 1, C.MAX_ATOM - 1),
            fee_atoms=_int_field(payload, "fee_atoms", DEFAULT_FEE_ATOMS, 0, C.MAX_ATOM - 1),
            budget_atoms=_int_field(
                payload, "budget_atoms", DEFAULT_BUDGET_ATOMS, 1, C.MAX_ATOM * 1000
            ),
            budget_window_seconds=_int_field(
                payload, "budget_window_seconds", DEFAULT_BUDGET_WINDOW_SECONDS, 1, 365 * 24 * 3600
            ),
            per_ip_requests=_int_field(
                payload, "per_ip_requests", DEFAULT_PER_IP_REQUESTS, 1, 1000
            ),
            per_ip_window_seconds=_int_field(
                payload, "per_ip_window_seconds", DEFAULT_PER_IP_WINDOW_SECONDS, 1, 24 * 3600
            ),
            per_address_cooldown_seconds=_int_field(
                payload,
                "per_address_cooldown_seconds",
                DEFAULT_ADDRESS_COOLDOWN_SECONDS,
                0,
                30 * 24 * 3600,
            ),
            auto_mine=_bool_field(payload, "auto_mine", True),
        )
        if config.budget_atoms < config.payout_atoms:
            raise FaucetError(
                f"{path}: budget_atoms ({config.budget_atoms}) is smaller than payout_atoms "
                f"({config.payout_atoms}); the faucet could never pay once"
            )
        return config

    def describe(self) -> dict:
        """The policy as data, safe to publish (no secret can appear here)."""
        return {
            "payout_atoms": self.payout_atoms,
            "fee_atoms": self.fee_atoms,
            "budget_atoms": self.budget_atoms,
            "budget_window_seconds": self.budget_window_seconds,
            "per_ip_requests": self.per_ip_requests,
            "per_ip_window_seconds": self.per_ip_window_seconds,
            "per_address_cooldown_seconds": self.per_address_cooldown_seconds,
            "auto_mine": self.auto_mine,
            "source": "node_wallet" if self.use_node_wallet else "phrase_file",
        }


# --------------------------------------------------------------------- the source
def _resolve(data_dir: Path, value: str) -> Path:
    candidate = Path(value)
    return candidate if candidate.is_absolute() else Path(data_dir) / candidate


def _check_phrase_file_mode(path: Path) -> None:
    """Refuse a source phrase file other local users can read (POSIX only; Windows uses ACLs).

    Same rule as the RPC token file, and for a stronger reason: the token can spend the node's
    wallet, the phrase *is* a wallet. On Windows the node cannot portably inspect the ACL, so the
    operator owns that part -- stated in `docs/FAUCET.md` rather than silently skipped.
    """
    if os.name == "nt":
        return
    try:
        mode = stat.S_IMODE(path.stat().st_mode)
    except OSError:  # pragma: no cover - raced deletion, reported by the read below
        return
    if mode & 0o077:
        raise FaucetError(
            f"{path} is readable by group or other users (mode {mode:o}). It holds the faucet "
            "wallet's recovery phrase; run `chmod 600` and start the node again."
        )


def load_source_wallet(node, config: FaucetConfig) -> tuple[Wallet, str]:
    """The funded wallet the faucet spends from, and a label saying which source it was.

    `source_phrase_file` is read as a plain mnemonic phrase file (the same words a wallet
    restore takes), possibly in the wallet-file form that records a derivation version. It is a
    secret: bounded in size, permission-checked on POSIX, and never printed or logged.
    """
    if config.use_node_wallet:
        return node.faucet, "node_wallet"
    if not config.source_phrase_file:  # pragma: no cover - guarded by FaucetConfig.load
        raise FaucetError(f"{FAUCET_CONFIG_FILE} names no faucet source")
    path = _resolve(node.data_dir, config.source_phrase_file)
    try:
        with path.open("rb") as stream:
            raw = stream.read(_MAX_PHRASE_FILE_BYTES + 1)
    except OSError as error:
        raise FaucetError(
            f"the faucet source phrase file {path} could not be read ({error}); the faucet "
            "fails closed instead of starting with no source"
        ) from None
    if len(raw) > _MAX_PHRASE_FILE_BYTES:
        raise FaucetError(
            f"the faucet source phrase file {path} is larger than {_MAX_PHRASE_FILE_BYTES} "
            "bytes; a phrase file holds a mnemonic, not a keystore or a chain"
        )
    _check_phrase_file_mode(path)
    try:
        text = raw.decode("utf-8-sig").strip()
    except UnicodeDecodeError as error:
        raise FaucetError(f"the faucet source phrase file {path} is not UTF-8 ({error})") from None
    if not text:
        raise FaucetError(f"the faucet source phrase file {path} is empty")
    try:
        phrase, version = M.split_wallet_file(text)
        wallet = Wallet.from_mnemonic(phrase, node.parameters, version or M.DERIVATION_VERSION)
    except Exception as error:  # noqa: BLE001 - every failure is a startup refusal here
        raise FaucetError(
            f"the faucet source phrase file {path} is not a usable mnemonic ({error}); the file "
            "was not modified and no faucet was started"
        ) from None
    return wallet, "phrase_file"


# --------------------------------------------------------------------- the service
def _retry_after(seconds: float) -> int:
    return max(1, int(math.ceil(seconds)))


class Faucet:
    """A funded wallet, a fixed payout, and the limits that decide who gets one.

    Thread-safety comes from one lock: two requests that both build a spend from the same note
    would race the chain's pending-tag check, and a faucet that fails on its second concurrent
    request is not a faucet. The lock serialises limit bookkeeping *and* signing, which is
    acceptable because a payout costs one proof and (by default) one block.
    """

    def __init__(
        self,
        node,
        config: FaucetConfig,
        source: Wallet,
        *,
        source_kind: str = "phrase_file",
        clock=time.time,
    ) -> None:
        if not config.enabled:
            raise FaucetError("a Faucet needs an enabled FaucetConfig")
        self.node = node
        self.config = config
        self.source = source
        self.source_kind = source_kind
        self._clock = clock
        self._lock = threading.Lock()
        #: client IP -> request timestamps inside the per-IP window.
        self._ip_events: dict[str, deque[float]] = {}
        #: deposit address -> the last time it was paid (a speed bump, not an identity).
        self._address_last: dict[str, float] = {}
        self._state_path = (
            Path(node.data_dir) / FAUCET_STATE_FILE if getattr(node, "persist", False) else None
        )
        self._budget_window_start = 0.0
        self._budget_window_spent = 0
        self._total_spent = 0
        self._load_state()

    # ------------------------------------------------------------ persisted budget
    def _load_state(self) -> None:
        """Read the spend counters, or refuse: a mis-read budget is a drained budget."""
        if self._state_path is None or not self._state_path.exists():
            return
        try:
            payload = store.read_json(self._state_path)
        except (OSError, ValueError) as error:
            raise FaucetError(
                f"{self._state_path} could not be read ({error}); move it aside to reset the "
                "faucet budget deliberately"
            ) from None
        if not isinstance(payload, dict) or payload.get("version") != STATE_VERSION:
            version = payload.get("version") if isinstance(payload, dict) else None
            raise FaucetError(
                f"{self._state_path} has state version {version!r}; this build writes version "
                f"{STATE_VERSION}. Move it aside to reset the faucet budget deliberately."
            )

        def counter(name: str) -> int:
            value = payload.get(name, 0)
            if type(value) is not int or value < 0:
                raise FaucetError(
                    f"{self._state_path}: {name} must be a non-negative integer, not {value!r}"
                )
            return value

        start = payload.get("budget_window_start", 0)
        if type(start) not in (int, float) or start < 0:
            raise FaucetError(
                f"{self._state_path}: budget_window_start must be a non-negative number"
            )
        self._budget_window_start = float(start)
        self._budget_window_spent = counter("budget_window_spent")
        self._total_spent = counter("total_spent_atoms")

    def _save_state(self) -> None:
        if self._state_path is None:
            return
        store.write_json(
            self._state_path,
            {
                "version": STATE_VERSION,
                "budget_window_start": self._budget_window_start,
                "budget_window_spent": self._budget_window_spent,
                "total_spent_atoms": self._total_spent,
            },
        )

    # ------------------------------------------------------------------ the gate
    def _require_network(self) -> str:
        """Re-check the network per request. A faucet must not become reachable by accident."""
        refusal = faucet_network_refusal()
        if refusal is not None:
            raise FaucetRefused("not_testnet", refusal, status=403)
        return current_network()

    def _require_enabled(self) -> None:
        if not self.config.enabled:  # pragma: no cover - constructed only when enabled
            raise FaucetRefused("disabled", "this node has no enabled testnet faucet", status=404)
        self._require_network()

    # ------------------------------------------------------------------- limits
    def _ip_remaining(self, client_ip, now: float) -> int:
        """Consume one per-IP request slot and return how many remain, or refuse with 429.

        Every request counts, including one that then fails address validation: a caller who
        can make the faucet do work must spend from the same budget as one who succeeds.
        """
        key = str(client_ip or "unknown")[:64]
        events = self._ip_events.get(key)
        if events is None:
            events = deque()
            self._ip_events[key] = events
            while len(self._ip_events) > MAX_TRACKED_CLIENTS:
                self._ip_events.pop(next(iter(self._ip_events)))
        window = self.config.per_ip_window_seconds
        if events and now < events[-1]:
            # A clock that stepped backwards must not extend the window by a day.
            events.clear()
        while events and now - events[0] >= window:
            events.popleft()
        limit = self.config.per_ip_requests
        if len(events) >= limit:
            retry = _retry_after(events[0] + window - now)
            raise FaucetRefused(
                "rate_limited",
                f"the per-IP faucet limit ({limit} request(s) per {window} s) is exhausted; "
                f"retry after {retry} s. The limit is per IP, not per person, and it is not a "
                "claim that a different address is a different person.",
                status=429,
                retry_after=retry,
            )
        events.append(now)
        return limit - len(events)

    def _check_address_cooldown(self, address: str, now: float) -> None:
        cooldown = self.config.per_address_cooldown_seconds
        if cooldown <= 0:
            return
        last = self._address_last.get(address)
        if last is not None and now >= last and now - last < cooldown:
            retry = _retry_after(last + cooldown - now)
            raise FaucetRefused(
                "address_cooldown",
                f"this address was paid {int(now - last)} s ago; the per-address cooldown is "
                f"{cooldown} s. It is a speed bump against double-clicks, NOT an identity "
                "check: a freshly generated address has no cooldown, so this does not limit a "
                "determined caller.",
                status=429,
                retry_after=retry,
            )

    def _roll_budget(self, now: float) -> int:
        """Advance the budget window if it has elapsed and return the atoms still allowed."""
        window = self.config.budget_window_seconds
        elapsed = now - self._budget_window_start
        if self._budget_window_start <= 0 or elapsed < 0 or elapsed >= window:
            self._budget_window_start = now
            self._budget_window_spent = 0
        remaining = self.config.budget_atoms - self._budget_window_spent
        if remaining < self.config.payout_atoms:
            retry = _retry_after(self._budget_window_start + window - now)
            raise FaucetRefused(
                "budget_exhausted",
                f"the faucet's budget of {self.config.budget_atoms} atoms per "
                f"{window} s is spent; retry after {retry} s. This is the real limit: it caps "
                "what the whole faucet can lose in one window, not what one caller can take.",
                status=503,
                retry_after=retry,
            )
        return remaining

    def _window_spent_at(self, now: float) -> int:
        """The spend counter as of `now`, without changing the stored window."""
        window = self.config.budget_window_seconds
        elapsed = now - self._budget_window_start
        if self._budget_window_start <= 0 or elapsed < 0 or elapsed >= window:
            return 0
        return self._budget_window_spent

    # ---------------------------------------------------------------- the payout
    def _send(self, address: str, amount: int, fee: int) -> dict:
        """Sign and submit one real spend from the source wallet. Overridden by unit tests."""
        return self.node.send_from(self.source, address, amount, fee)

    def _confirmation(self, txid: str) -> tuple[int | None, bool, int]:
        """Find `txid` in the tip after auto-mining; `(height, confirmed, confirmations)`."""
        chain = self.node.chain
        for block in reversed(chain.blocks):
            if not block.transactions:
                continue
            if any(C.transaction_id(payload).hex() == txid for payload in block.transactions):
                confirmations = chain.height - block.height + 1
                return block.height, True, confirmations
        return None, False, 0

    def request(self, address, client_ip) -> dict:
        """Pay the fixed amount to `address`, subject to every limit. Returns one receipt.

        Order matters and is documented: network gate, per-IP slot, address validation,
        per-address cooldown, global budget, then the slow part (one proof and usually one
        block). Nothing signs before the cheap refusals.
        """
        self._require_enabled()
        if not isinstance(address, str) or not address.strip():
            raise FaucetRefused(
                "invalid_address",
                'the request must name an address: {"address": "gramm1..."} -- use the full '
                "meta-address from `accounts`, not the short display id",
                status=400,
            )
        address = address.strip()
        now = float(self._clock())
        with self._lock:
            self._require_network()
            remaining_ip = self._ip_remaining(client_ip, now)
            try:
                self.source.parse_recipient(address)
            except WalletError as error:
                raise FaucetRefused(
                    "invalid_address",
                    f"the address was refused before any signing: {error}",
                    status=400,
                ) from None
            self._check_address_cooldown(address, now)
            budget_remaining = self._roll_budget(now)
            try:
                self.source.scan(self.node.chain)
                result = self._send(address, self.config.payout_atoms, self.config.fee_atoms)
            except WalletError as error:
                raise FaucetRefused(
                    "empty",
                    f"the faucet cannot pay right now: {error}. The source wallet is empty or "
                    "has no matured spendable note; the operator must fund it (docs/FAUCET.md).",
                    status=503,
                ) from None
            except C.ChainError as error:
                raise FaucetRefused(
                    "pending",
                    f"the faucet could not add another payment yet: {error}. Its previous "
                    "payment may still be pending; wait for it to be mined (auto_mine does this "
                    "for you) and retry.",
                    status=503,
                    retry_after=2,
                ) from None
            txid = str(result.get("txid") or result.get("id") or "")
            height: int | None = None
            confirmed = False
            confirmations = 0
            if self.config.auto_mine:
                try:
                    mined = self.node.mine()
                    height, confirmed, confirmations = self._confirmation(txid)
                    if not confirmed:
                        height = None
                    self.node.log.event(
                        "faucet.mined",
                        height=mined.get("height"),
                        txid=txid,
                        confirmed=confirmed,
                    )
                except Exception as error:  # noqa: BLE001 - the payment is already submitted
                    # The transaction is in the mempool and will be mined later; a mining
                    # failure is reported in the receipt instead of turning a submitted payout
                    # into a 500 that makes the caller think nothing happened.
                    self.node.log.event(
                        "faucet.mine_failed", level="warn", txid=txid, reason=str(error)
                    )
                    height, confirmed, confirmations = None, False, 0
            self._budget_window_spent += self.config.payout_atoms
            self._total_spent += self.config.payout_atoms
            self._address_last[address] = now
            while len(self._address_last) > MAX_TRACKED_ADDRESSES:
                self._address_last.pop(next(iter(self._address_last)))
            self._save_state()
            self.source.scan(self.node.chain)
            self.node.log.event(
                "faucet.paid",
                amount=self.config.payout_atoms,
                fee=self.config.fee_atoms,
                txid=txid,
                confirmed=confirmed,
                client=str(client_ip or "unknown")[:64],
            )
            budget_after = self._window_spent_at(now)
            return {
                "address": address,
                "amount": self.config.payout_atoms,
                "fee": self.config.fee_atoms,
                "id": txid[:16],
                "txid": txid,
                "height": height,
                "confirmed": confirmed,
                "confirmations": confirmations,
                "testnet_only": True,
                "warning": (
                    "TESTNET FAUCET - NO VALUE. The payment is public on chain; mine a block "
                    "(`mine`) if it is not confirmed yet."
                ),
                "limits": {
                    "per_ip_remaining": remaining_ip,
                    "budget_remaining_atoms": max(
                        0, self.config.budget_atoms - budget_after
                    ),
                },
            }

    # ------------------------------------------------------------------- status
    def status(self) -> dict:
        """The policy, the source and the budget. Read-only; no chain scan, no signing.

        The source balance is the balance from the last scan (startup or the last payout), not
        a fresh one: `GET /api/faucet` is polled, and rescanning the whole output set per poll
        is exactly the cost this node avoids elsewhere.
        """
        self._require_enabled()
        now = float(self._clock())
        window_spent = self._window_spent_at(now)
        primary = self.source.accounts[0]
        return {
            "enabled": True,
            "testnet_only": True,
            "route": FAUCET_ROUTE,
            "request": (
                f'POST {FAUCET_ROUTE} with {{"address": "<gramm1... meta-address>"}}; '
                "the shipped CLI does it with: cli faucet --to <address>"
            ),
            "banner": TESTNET_BANNER,
            "network": current_network(),
            "network_policy": (
                "this service refuses to run unless the build signs for testnet or devnet; "
                "it re-checks on every request, not only at startup"
            ),
            "policy": self.config.describe(),
            "source": {
                "kind": self.source_kind,
                "short": primary.short,
                "full_address": primary.address,
                "balance_atoms": self.source.balance,
                "notes": sum(len(account.notes) for account in self.source.accounts),
                "balance_note": "as of the last scan (startup or the last payout)",
            },
            "budget": {
                "window_seconds": self.config.budget_window_seconds,
                "spent_in_window_atoms": window_spent,
                "remaining_in_window_atoms": max(
                    0, self.config.budget_atoms - window_spent
                ),
                "total_spent_atoms": self._total_spent,
            },
            "what_limits_this": [
                "a per-IP request window (in memory; a restart forgets it)",
                "a per-address cooldown (a speed bump only - a fresh address is free)",
                "a budget per window, persisted in faucet-state.json (the real cap on a drain)",
                "the source wallet's balance (the hard stop: when it is empty, payouts stop)",
            ],
            "what_this_does_not_stop": [
                "a caller with many IP addresses and many generated addresses can spend the "
                "whole window budget; there is no identity, captcha or proof-of-work here",
                "a restart forgets the per-IP and per-address history (the window budget and "
                "the total are persisted, those tables are not)",
                "amounts and recipients are public on chain (DECISIONS.md D9)",
                "an operator who refills the source will have it drained again if it is exposed",
                "this is valueless testnet software; do not run it on a network that matters",
            ],
        }


def for_node(node, *, config: FaucetConfig | None = None, source=None, clock=time.time):
    """Build the faucet for `node`, or None when `faucet.json` does not enable one.

    Called from `Node.__init__`. A refusal here (wrong network, unusable source, corrupt state)
    raises and the node refuses to start: running a faucet with a broken policy is worse than
    not starting, because the broken policy is invisible from the outside.
    """
    config = config if config is not None else FaucetConfig.load(node.data_dir)
    if config is None or not config.enabled:
        return None
    refusal = faucet_network_refusal()
    if refusal is not None:
        raise FaucetRefused("not_testnet", refusal, status=403)
    if source is None:
        source, source_kind = load_source_wallet(node, config)
    else:
        source_kind = "supplied"
    faucet = Faucet(node, config, source, source_kind=source_kind, clock=clock)
    source.scan(node.chain)
    return faucet
