"""The node: an HTTP service over one in-memory chain, plus the browser GUI.

Single process, localhost only, no peer discovery and no fork choice. What it does
is run the real verifier on every submitted transaction and refuse a reused tag.
"""

from __future__ import annotations

import hashlib
import io
import ipaddress
import json
import os
import socket
import threading
import time
import traceback
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from . import __version__
from . import chain as C
from . import params as P
from . import prover, store
from .log import Log
from .chain import Chain, ChainError
from .tagged import SpendError
from .wallet import Wallet, WalletError, address_of

STATIC = Path(__file__).with_name("static")

#: The mnemonic phrase, stored beside the chain. It is a secret: anyone who reads
#: this file owns the wallet, which is why it is written 0600 and excluded from git.
WALLET_FILE = "wallet.mnemonic"

#: This node's long-term p2p identity (PLAN N-2), stored beside the chain. The public half
#: is the name an allowlist uses; the private half is a secret, written 0600 where the
#: platform has POSIX modes. Copying a data directory copies the identity -- two nodes that
#: share this file are the same peer to the transport.
NODE_KEY_FILE = "node.key"

#: How often a node snapshots its own state for checkpointed replay. Every hundred
#: blocks keeps the snapshot fresh without paying for it on each block.
CHECKPOINT_INTERVAL = 100

#: The largest HTTP request body the RPC will read. The biggest legal payload is a relayed
#: spend (a tagged proof blob is ~22 KiB), so 1 MiB leaves an order of magnitude of headroom
#: while making the cost of a request a function of a bound rather than of the attacker's
#: Content-Length (AUDIT-3 H-4: a 20 MiB body to an unknown route was fully read).
MAX_REQUEST_BODY = 1024 * 1024

#: A request must arrive within this many seconds. It is the per-socket read timeout and the
#: deadline for a whole body, so a client that promises a body and never sends it -- the
#: audit's slowloris reproduction, 40 held threads -- releases its worker instead of holding
#: it forever (AUDIT-3 H-4).
REQUEST_TIMEOUT = 15.0

#: Concurrent HTTP connections. Beyond this the server closes a connection before serving it,
#: rather than growing one thread per socket without limit (AUDIT-3 H-4).
MAX_HTTP_CONNECTIONS = 64

#: Concurrent peer connections, for the shipped listener. Same reasoning at the p2p port: one
#: thread per accepted socket with no cap let 60 silent peers create 62 threads in the node
#: process while it kept accepting more (AUDIT-3 H-2).
MAX_PEER_CONNECTIONS = 64

#: Host header values that can only mean this loopback listener. A browser driven by
#: DNS rebinding reaches the loopback API through the attacker's hostname, so refusing any
#: other Host stops a page from both calling and READING the API (AUDIT-3 H-4).
LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})

#: `Sec-Fetch-Site` values that do not indicate a cross-site caller. `none` is a typed URL,
#: a bookmark or a non-browser client; `same-origin` is the GUI itself.
SAFE_FETCH_SITES = frozenset({"same-origin", "none"})

#: The route that builds and signs a spend from this node's wallet. It is deliberately
#: unauthenticated: the API is a loopback GUI protocol and the operating system is the access
#: control. That is only true on a loopback listener, so the handler makes the route unreachable
#: on any other bind (PLAN A-2; see `send_route_refusal`).
SEND_ROUTE = "/api/send"

#: Every HTTP route this node serves, the method(s) it answers and the CLI command that covers
#: it (PLAN A-5). `do_GET`/`do_POST` still dispatch with if/elif because each handler returns a
#: different shape; this table is the inventory a test compares against that dispatch, so the
#: two cannot drift apart. `cli=None` marks a route that is deliberately GUI-only, and `why`
#: says why there is no command rather than inventing one for symmetry. `loopback_only` is the
#: A-2 rule, evaluated against the server's actual bound address.
RPC_ENDPOINTS = {
    "/": {
        "methods": ("GET",),
        "cli": "gui",
        "purpose": "the single-page browser GUI",
    },
    "/index.html": {
        "methods": ("GET",),
        "cli": "gui",
        "purpose": "the single-page browser GUI, under its file name",
    },
    "/api/status": {
        "methods": ("GET",),
        "cli": "status",
        "purpose": "chain, wallet and node status",
    },
    "/api/blocks": {
        "methods": ("GET",),
        "cli": "blocks",
        "purpose": "blocks from the tip down",
    },
    "/api/mempool": {
        "methods": ("GET",),
        "cli": "mempool",
        "purpose": "transactions waiting for a block",
    },
    "/api/accounts": {
        "methods": ("GET",),
        "cli": "accounts",
        "purpose": "wallet accounts, balances and addresses",
    },
    "/api/history": {
        "methods": ("GET",),
        "cli": "history",
        "purpose": "confirmed and pending transactions",
    },
    "/api/addressbook": {
        "methods": ("GET", "POST"),
        "cli": "addressbook",
        "purpose": "saved contacts: list, or save one",
    },
    "/api/settings": {
        "methods": ("GET", "POST"),
        "cli": "settings",
        "purpose": "saved settings: show, or change",
    },
    "/api/qr.png": {
        "methods": ("GET",),
        "cli": None,
        "purpose": "QR code as a PNG, for the Android app",
        "why": (
            "it exists so a phone can render an address as an image; a terminal cannot show "
            "the PNG and the `address` command already prints the exact text it encodes"
        ),
    },
    "/api/qr": {
        "methods": ("GET",),
        "cli": None,
        "purpose": "QR code as SVG, for the GUI's Receive page",
        "why": (
            "the GUI draws it in the page; a terminal cannot draw it, and `address` prints the "
            "address the code encodes"
        ),
    },
    SEND_ROUTE: {
        "methods": ("POST",),
        "cli": "send",
        "loopback_only": True,
        "purpose": "build and sign a spend from the node's wallet",
    },
    "/api/mine": {
        "methods": ("POST",),
        "cli": "mine",
        "purpose": "mine the mempool into a block",
    },
    "/api/tx": {
        "methods": ("POST",),
        "cli": "tx",
        "purpose": "submit an already-built wire transaction",
    },
}

#: The routes that change state. Derived from the table above so a POST route cannot be added
#: without the anti-CSRF checks: a state-changing request whose path is not in this set is
#: refused.
STATE_CHANGING_ROUTES = frozenset(
    path for path, endpoint in RPC_ENDPOINTS.items() if "POST" in endpoint["methods"]
)


def is_loopback_bind(host: str) -> bool:
    """Whether a listen address names only this machine.

    The HTTP API has no authentication, so the bind address is the access control (PLAN A-2).
    A hostname is refused rather than resolved: resolution is a network operation whose answer
    can change between startup and use, and only a literal loopback address is certain.
    """
    text = str(host or "").strip()
    # IPv6 literals arrive as "[::1]" from a URL and "::1" from a socket address.
    if text.startswith("[") and text.endswith("]"):
        text = text[1:-1]
    text = text.lower()
    if not text:
        # An empty host means "every interface" to bind(), which is not loopback.
        return False
    if text in LOOPBACK_HOSTS:
        return True
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        return False
    mapped = getattr(address, "ipv4_mapped", None)
    if mapped is not None:
        # "::ffff:127.0.0.1" is a loopback IPv4 address wearing an IPv6 spelling.
        address = mapped
    return address.is_loopback


def send_route_refusal(server_address) -> str | None:
    """Why `/api/send` is unreachable on this listener, or None when it is reachable.

    The rule (PLAN A-2): the route builds and signs a spend from the node's wallet with no
    authentication, so it is served only by a listener bound to a loopback address. A wildcard
    bind, a LAN address or a public address refuses the route. This is a policy, not an opt-in
    flag: the risk is theft, the API has nothing to authenticate, and a flag that re-enables the
    route is a flag an operator will copy from a blog post without reading this comment.

    The address is read from the server's ACTUAL bound socket address, never from a constructor
    argument, so a caller cannot accidentally declare a public listener local. Failure to read
    the address is a refusal, not a pass.
    """
    try:
        bound = server_address[0]
    except (AttributeError, IndexError, TypeError):
        return (
            f"{SEND_ROUTE} is disabled: this listener's bind address is unknown, so it cannot "
            "be shown to be loopback"
        )
    if is_loopback_bind(bound):
        return None
    return (
        f"{SEND_ROUTE} is disabled because this node is bound to {bound!r}, which is not a "
        "loopback address. The route is unauthenticated and signs spends from this node's "
        "wallet, so serving it on a network address would let anyone who can reach the port "
        "spend the wallet. Run the node on 127.0.0.1 and use the local GUI or CLI, or reach it "
        "through an SSH or VPN tunnel."
    )


#: How many peer-relayed transactions may trigger a REAL proof verification, and over what
#: window. Verification costs ~100-200 ms of CPU and runs under `node.lock`, so an unauthenticated
#: or merely open-enrollment peer that sends crafted spends one after another can starve the
#: wallet (AUDIT-3 H-2 measured 1.26 s of CPU for six messages). The rate is bounded BEFORE the
#: expensive work; a throttled relay is cheap and the sender can retry.
PEER_VERIFY_BURST = 2
PEER_VERIFY_INTERVAL = 10.0


class _TokenBucket:
    """A monotonic token bucket: at most `burst` events, refilled over `interval` seconds.

    Used to bound peer-triggered proof verification. Local work (the operator's own wallet, the
    HTTP API) is deliberately not routed through it: the policy is about a REMOTE peer's ability
    to make this node spend CPU, not about rate-limiting the owner.
    """

    def __init__(self, burst: int, interval: float) -> None:
        self.burst = max(1, int(burst))
        self.interval = max(0.001, float(interval))
        self._tokens = float(self.burst)
        self._updated = time.monotonic()
        self._lock = threading.Lock()

    def take(self) -> bool:
        """Consume one token if one is available. Never blocks."""
        with self._lock:
            now = time.monotonic()
            self._tokens = min(
                float(self.burst),
                self._tokens + (now - self._updated) * self.burst / self.interval,
            )
            self._updated = now
            if self._tokens < 1.0:
                return False
            self._tokens -= 1.0
            return True


class StateError(RuntimeError):
    """Persisted state exists but cannot be read."""


class Node:
    """A chain, a faucet wallet, and the operations the HTTP layer exposes."""

    def __init__(
        self,
        chain: Chain | None = None,
        faucet: Wallet | None = None,
        data_dir: Path | None = None,
        persist: bool = True,
        config: dict | None = None,
        peers: list[str] | None = None,
        node_key=None,
        allowed_node_keys=None,
    ) -> None:
        self.parameters = P.parameters()
        self.data_dir = Path(data_dir) if data_dir is not None else store.default_data_dir()
        self.persist = persist
        self.config = dict(config) if config is not None else store.load_config(self.data_dir)
        self.log = Log(
            self.data_dir / "node.log" if persist else None,
            level=self.config.get("log_level", "info"),
        )
        self.log.event("node.start", data_dir=str(self.data_dir), persist=persist)
        loaded = None
        if chain is None and self.persist:
            state = self.data_dir / store.STATE_FILE
            if state.exists():
                # Deliberately not caught: silently starting a fresh chain over a
                # corrupt file would look like the data was never there.
                try:
                    loaded = store.load_chain(
                        self.data_dir, self.parameters, prover.verify_tagged
                    )
                except (OSError, ValueError) as error:
                    raise StateError(
                        f"{state} could not be read ({error}). Move it aside to start "
                        "a new chain; the old file is left untouched."
                    ) from None
        self.chain = chain or loaded or Chain(parameters=self.parameters, depth=P.DEPTH)

        # After the chain, not before: a corrupt chain file should report itself
        # rather than being masked by the wallet check.
        self.peers: list[str] = list(peers or [])
        #: This node's own p2p address, so discovery never adds itself.
        self.address: str = ""
        # PLAN N-2: a peer is an identity, not a password.
        #
        # The node key is this node's long-term Ed25519 identity. The transport handshake
        # proves possession of it and derives a per-connection session key, so every
        # message is attributable to the key that sent it. `p2p_trust` is the allowlist of
        # node keys this node will talk to. **An empty allowlist is open enrollment** --
        # every peer is authenticated and identified, none is authorised -- and that policy
        # is named in the startup log and in /api/status rather than left implicit. Set
        # RADIX_P2P_ALLOWED_KEYS (or the allowed_node_keys= argument) on every node for a
        # real boundary; see radix_testnet/p2p.py::TrustPolicy.
        from . import p2p

        self.p2p_key = node_key if node_key is not None else self._load_or_create_node_key()
        self.p2p_trust = (
            p2p.TrustPolicy(allowed_node_keys)
            if allowed_node_keys is not None
            else p2p.trust_from_environment()
        )
        if os.environ.get(p2p.LEGACY_SECRET_ENV):
            # Read only so the operator is told, loudly, that the variable no longer does
            # anything: silently ignoring a security setting is how a real one gets missed.
            self.log.event(
                "p2p.legacy_secret_ignored",
                level="warn",
                variable=p2p.LEGACY_SECRET_ENV,
                reason=(
                    "shared-secret p2p authentication was retired (PLAN N-2); set "
                    f"{p2p.ALLOWED_KEYS_ENV} to the peers' node keys instead"
                ),
            )
        self.log.event(
            "p2p.identity",
            identity=self.p2p_key.public_hex,
            policy=self.p2p_trust.describe(),
            allowed_keys=len(self.p2p_trust.allowed),
        )
        #: Transaction keys already seen, so relay does not loop. Keyed by a hash of
        #: the wire payload rather than by the id `chain.submit` returns, because the
        #: loop has to be broken BEFORE submitting: a second submission of the same
        #: transaction is an error, and an error reply per relay hop is noise.
        self.seen_txs: set[str] = set()
        #: A budget over REAL proof verifications triggered by a PEER (AUDIT-3 H-2). A peer
        #: could otherwise send crafted spends back to back and make this node burn ~100-200 ms
        #: of CPU per message while holding `node.lock`. This node's own sends and the local
        #: HTTP API are not limited -- the policy is about remote work.
        self.peer_verify_budget = _TokenBucket(PEER_VERIFY_BURST, PEER_VERIFY_INTERVAL)
        #: A snapshot of our own state, refreshed every CHECKPOINT_INTERVAL blocks, so
        #: a sync that shares our prefix can replay from here instead of from genesis.
        self._checkpoint: dict | None = None
        self.wallet_created = False
        if faucet is not None:
            self.faucet = faucet
        else:
            self.faucet, self.wallet_created = self._load_or_create_wallet()
        if not self.chain.blocks:
            # The allocation is a protocol constant, not a property of this node's
            # wallet, so two independently started nodes agree on block zero. One note
            # holding the whole balance: identical outputs would collapse into a single
            # UTXO and silently shrink the supply.
            self.chain.genesis(P.genesis_allocations(self.parameters))
        self.faucet.scan(self.chain)
        self.lock = threading.Lock()
        self.addressbook = store.load_address_book(self.data_dir)
        self.settings = store.load_settings(self.data_dir)
        if self.persist:
            store.save_config(self.data_dir, self.config)
        self._persist()
        self.log.event(
            "chain.ready",
            height=self.chain.height,
            outputs=len(self.chain.outputs),
            pool=len(self.chain.pool),
        )

    def _load_or_create_wallet(self) -> tuple[Wallet, bool]:
        """The node's wallet, from `wallet.mnemonic` or freshly generated.

        A wallet that does not match the chain is worse than no wallet: every output
        on the chain would belong to keys nobody holds. So a missing phrase beside an
        existing chain is an error, not a reason to mint a new wallet.
        """
        params = self.parameters
        if not self.persist:
            # Default to the protocol's genesis wallet, not a random one: a random
            # wallet gives every node a different allocation, therefore a different
            # genesis, therefore a different chain.
            return P.genesis_wallet(params), True

        path = self.data_dir / WALLET_FILE
        if path.exists():
            phrase = path.read_text(encoding="utf-8").strip()
            if not phrase:
                raise StateError(f"{path} is empty")
            try:
                return Wallet.from_mnemonic(phrase, params), False
            except Exception as error:
                raise StateError(
                    f"{path} could not be read as a wallet phrase ({error}). "
                    "Move it aside only if you accept losing this wallet."
                ) from None

        if (self.data_dir / store.STATE_FILE).exists():
            raise StateError(
                f"{path} is missing but a chain exists. The chain's outputs belong to "
                "keys derived from that phrase; starting a new wallet would orphan them. "
                "Restore the phrase or remove the chain deliberately."
            )

        # The protocol's genesis wallet, not a random one: a random wallet gives
        # every node a different allocation and therefore a different chain, which
        # is exactly what the genesis constant exists to prevent.
        wallet = P.genesis_wallet(params)
        self.data_dir.mkdir(parents=True, exist_ok=True)
        # Atomic, and 0600 on POSIX: `tempfile.mkstemp` creates 0600 and the rename keeps it.
        # The old `write_bytes` truncated the only backup of the phrase on a crash, and the
        # mode depended on a chmod that Windows silently ignores (AUDIT-3 M-2).
        store.atomic_write(path, wallet.phrase + "\n")
        return wallet, True

    def _load_or_create_node_key(self):
        """This node's p2p identity, from `node.key` or freshly generated (PLAN N-2).

        The key is long-term: its public half is the name peers put in their allowlists,
        and its private half proves this node's identity in every handshake. Losing it is
        not losing funds -- there is no on-disk state tied to it -- but every peer that
        allowlisted the old key will refuse this node until the new public key is added
        there, which is why a corrupt key file is an error rather than a silent re-key.

        A node that is not persisted gets a fresh in-memory key: it is a testnet instance
        with no identity to keep. A persisted node writes `node.key` atomically, 0600 where
        the platform has POSIX modes (on Windows the data directory's ACL applies instead).
        """
        from . import p2p

        if not self.persist:
            return p2p.NodeKey.generate()

        path = self.data_dir / NODE_KEY_FILE
        if path.exists():
            try:
                return p2p.NodeKey.load(path)
            except (OSError, ValueError) as error:
                raise StateError(
                    f"{path} could not be read as a node key ({error}). Move it aside only "
                    "if you accept a new peer identity: peers' allowlists name the old key, "
                    "so they will refuse this node until the new one is added."
                ) from None

        key = p2p.NodeKey.generate()
        key.save(path)
        self.log.event("p2p.identity_created", path=str(path), identity=key.public_hex)
        return key

    # ------------------------------------------------------------ peer to peer
    def _peer(self, peer_text: str, timeout: float = 30.0):
        """A client for one configured peer, authenticated with this node's key.

        One helper for every outbound message, so relay, broadcast, discovery and sync can
        never again disagree about whether they are authenticated (the S-05 defect was
        exactly one call site omitting the credential).
        """
        from . import p2p

        return p2p.Peer.parse(
            peer_text, timeout=timeout, key=self.p2p_key, trust=self.p2p_trust
        )

    def handle_p2p(self, message: dict, peer: bytes | None = None) -> dict:
        """Answer one peer message. The protocol lives in `p2p.py`; the decisions here.

        A peer is trusted to propose a chain. It is not trusted to have a valid one:
        every block goes through `Chain.append`, which checks the height, the link to
        our tip and the proof of work before anything is applied.

        `peer` is the authenticated node key of the sender, when the message arrived over
        the transport (`p2p.Server` supplies it; a direct call leaves it None). It exists
        so the audit log can say *which* key proposed a block or relayed a transaction --
        the old transport could only say "peer".
        """
        from . import chain as C
        from . import p2p

        peer_label = peer.hex() if isinstance(peer, (bytes, bytearray)) else "unknown"
        kind = message.get("type")


        if kind == "hello":
            return {
                "type": "hello",
                "height": self.chain.height,
                "work": self.chain.cumulative_work(),
                "tip": self.chain.tip.block_hash().hex(),
                "genesis": self.chain.blocks[0].block_hash().hex(),
            }

        if kind == "getchain":
            # Under the lock: serialising the chain walks the block list, and a miner appending
            # a block mid-walk would produce a torn view. The lock is held only for the copy.
            with self.lock:
                blocks = [block.to_wire() for block in self.chain.blocks]
            return {"type": "chain", "blocks": blocks}

        if kind == "getpeers":
            # A node serves the peers it already knows. There is no gossip protocol and
            # no address book beyond this: discovery is one hop, and a node that is not
            # introduced by a peer has to be configured by hand. Stated plainly because
            # one-hop discovery is a real limitation, not a placeholder name for
            # something more.
            return {"type": "peers", "peers": list(self.peers)}

        if kind == "tx":
            payload = message.get("payload")
            if not isinstance(payload, dict):
                return {"type": "error", "reason": "tx has no payload"}
            key = self.transaction_key(payload)
            if key in self.seen_txs:
                return {"type": "ok", "known": True}
            # Bound the work BEFORE verification, not after it: `submit_raw` runs the real
            # 1024-member proof check under `node.lock` (~100-200 ms each), so an unbounded peer
            # could turn a stream of crafted spends into a CPU burn and stall the wallet
            # (AUDIT-3 H-2). A throttled message is refused cheaply, and because the key is not
            # added to `seen_txs` the sender's later retry is still accepted.
            if not self.peer_verify_budget.take():
                self.log.event("tx.throttled", level="warn", route="relay", peer=peer_label)
                return {
                    "type": "error",
                    "reason": (
                        "this node is already verifying as many relayed transactions as it "
                        "will; retry shortly"
                    ),
                }
            self.seen_txs.add(key)
            try:
                result = self.submit_raw(payload)
            except Exception as error:  # noqa: BLE001 - a peer must not kill the server
                self.log.event("tx.rejected", reason=str(error), route="relay",
                               peer=peer_label)
                return {"type": "error", "reason": str(error)}
            return {"type": "ok", "id": result["id"]}

        if kind == "block":
            try:
                block = C.Block.from_wire(message["block"])
                # This block came from a peer, so every transaction in it is verified. The
                # default is False because locally mined blocks were already checked; taking
                # that default here let a miner push arbitrary unsigned spends to every peer.
                # Under the lock: a peer thread may not mutate the chain while the miner
                # is producing a block or the state is being serialised.
                with self.lock:
                    self.chain.append(block, verify_transactions=True)
            except (C.ChainError, KeyError, TypeError, ValueError) as error:
                self.log.event("block.rejected", reason=str(error), peer=peer_label)
                return {"type": "error", "reason": str(error)}
            self._persist()
            # The authenticated node key, not the string "peer": a bad block is now
            # attributable to an identity rather than to a password holder.
            self.log.event("block.accepted", height=self.chain.height,
                     peer=peer_label, hash=block.block_hash().hex()[:16])
            return {"type": "ok", "height": self.chain.height}

        raise p2p.PeerError(f"unknown message type {kind!r}")

    def discover(self, peer_text: str) -> list[str]:
        """Ask a peer for its peers and remember the ones we did not already know.

        Returns the addresses added. This is the whole discovery mechanism: one hop, no
        gossip, no self-announcement. It turns "configure every peer by hand" into
        "configure one", which is the difference between a private testnet and something
        another operator can join.
        """
        from . import p2p

        reply = self._peer(peer_text).call({"type": "getpeers"})
        heard = [str(entry) for entry in reply.get("peers", []) if entry]
        added = []
        for candidate in heard:
            if candidate == peer_text or candidate in self.peers:
                continue
            self.peers.append(candidate)
            added.append(candidate)
        if added:
            self.log.event("peers.discovered", from_peer=peer_text, added=len(added))
        return added

    def discover_all(self, depth: int = 2) -> list[str]:
        """Walk the peer graph out to `depth` hops, adding anyone new.

        One hop turns "configure every peer" into "configure one". Two hops makes a node
        joinable from a network it has never spoken to directly, which is what a
        published seed node needs. Beyond two the graph becomes expensive for little
        gain at these sizes, so the depth is bounded and defaults to 2.

        A node is never added twice and a node never adds itself, so a cycle among peers
        terminates: each hop only expands nodes that were not already known.
        """
        from . import p2p

        frontier = list(self.peers)
        added: list[str] = []
        for _hop in range(max(1, depth)):
            next_frontier: list[str] = []
            for peer_text in frontier:
                if peer_text == self.address:
                    continue
                try:
                    found = self.discover(peer_text)
                except (p2p.PeerError, OSError) as error:
                    self.log.event("peers.unreachable", peer=peer_text, reason=str(error))
                    continue
                added.extend(found)
                next_frontier.extend(found)
            frontier = next_frontier
            if not frontier:
                break
        return added

    def check_finality(self, blocks, p2p_module=None) -> None:
        """Refuse a chain that disagrees with our own history below the finality depth (L-7).

        Most-work fork choice has no finality of its own, so without this a sufficiently long
        branch always wins -- including one that rewrites history this node already treated as
        settled. Extracted from `sync_from` so it can be tested without valid proof of work:
        fabricating a hundred valid blocks costs minutes, and this rule is about height.

        The comparison is over the whole common prefix, not one height. The old version returned
        without comparing anything when the peer's chain was shorter than our finalized height, so
        a short chain that shares only the genesis bypassed the rule entirely -- it conflicts below
        finality by definition, because it is not a prefix of our chain (AUDIT-2 M-1). A shorter
        chain that *is* a prefix conflicts nowhere and is allowed through to the ordinary
        work-based fork choice.
        """
        from . import p2p as p2p_module_default

        p2p = p2p_module or p2p_module_default
        settled = self.chain.finalized_height()
        if not settled:
            # Genesis is the only final block and `hello` has already compared it.
            return
        for height in range(min(len(blocks), settled + 1)):
            ours = self.chain.blocks[height]
            if ours is None:
                raise p2p.PeerError(
                    "cannot check finality: this node has no block history below its tip (it was "
                    "restored from a state-only checkpoint), so it cannot tell a competing chain "
                    "from a prefix of its own"
                )
            if blocks[height].block_hash() != ours.block_hash():
                raise p2p.PeerError(
                    f"that chain conflicts with ours at height {height}, which is below the "
                    f"finality depth of {C.FINALITY_DEPTH} blocks; refusing to reorg past it"
                )

    def sync_from(self, peer_text: str) -> dict:
        """Adopt a peer's chain if it has strictly more work than ours."""
        from . import chain as C
        from . import p2p

        peer = self._peer(peer_text)
        hello = peer.call({"type": "hello"})
        # A peer on a different genesis is on a different network, whatever its work.
        # The allocation is part of the chain, so adopting without this check would
        # silently migrate this node to somebody else's chain.
        if hello.get("genesis") != self.chain.blocks[0].block_hash().hex():
            raise p2p.PeerError(
                "that peer is on a different chain: its genesis does not match ours"
            )
        # The peer's ADVERTISED work is only a hint used to skip an obviously short chain. The
        # decision below uses the work of the chain it actually delivers -- this value used to BE
        # the decision, so a peer that claimed 10^100 work made a 120-block node adopt a 2-block
        # fork and rewrite history the node had already treated as settled.
        advertised_work = int(hello.get("work", 0))
        remote_work = advertised_work
        local_work = self.chain.cumulative_work()
        if remote_work < local_work:
            return {"adopted": False, "local_work": local_work, "remote_work": remote_work}
        if remote_work == local_work:
            # Equal work is a tie, and a tie must break deterministically or two nodes
            # will each keep their own chain and never converge. The lower tip hash wins,
            # which is arbitrary but identical on both sides of the comparison.
            remote_tip = str(hello.get("tip", ""))
            local_tip = self.chain.tip.block_hash().hex()
            if not remote_tip or remote_tip >= local_tip:
                return {
                    "adopted": False,
                    "local_work": local_work,
                    "remote_work": remote_work,
                    "reason": "equal work, tie broken by tip hash",
                }

        payload = peer.call({"type": "getchain"})
        blocks = [C.Block.from_wire(item) for item in payload["blocks"]]

        # Recompute the work from the DELIVERED blocks. A peer's advertised figure is a claim; this
        # is the measurement, and only this may decide an adoption.
        delivered_work = sum(C.block_work(block.target) for block in blocks)
        if delivered_work < local_work:
            return {
                "adopted": False,
                "local_work": local_work,
                "remote_work": delivered_work,
                "advertised_work": advertised_work,
                "reason": "the delivered chain does not carry more work than ours",
            }

        # Derived, not received. A peer no longer supplies the allocation, so it cannot
        # hand us a chain whose block zero pays a different set of keys.
        allocations = P.genesis_allocations(self.parameters)

        # Finality is about OUR history, so it must be decided before ANY adoption path. It used
        # to run only after the checkpoint path, so a checkpoint-holding node skipped it entirely
        # (AUDIT-2 H-2; the same ordering weakness as M-1).
        self.check_finality(blocks, p2p)

        # If we have a checkpoint and the peer's chain agrees with it at that height, replay only
        # the blocks after it -- validated, and on top of our own history. The agreement check is
        # what makes this safe: a snapshot is a statement about a particular chain, and applying it
        # to a different one would adopt a state that never existed.
        rebuilt = self._replay_from_checkpoint(blocks)
        if rebuilt is not None:
            self.chain = rebuilt
            self._persist()
            self.log.event("chain.adopted", height=self.chain.height, source=peer_text,
                           from_checkpoint=True)
            return {"adopted": True, "height": self.chain.height,
                    "remote_work": remote_work, "from_checkpoint": True}

        try:
            # verify_transactions=True: this chain came from a stranger, so every
            # proof in it is checked rather than trusted.
            rebuilt = C.Chain.rebuild(
                self.parameters, self.chain.depth, allocations, blocks,
                verify=self.chain.verify, verify_transactions=True,
            )
        except (C.ChainError, KeyError, TypeError, ValueError) as error:
            raise p2p.PeerError(f"the peer's chain does not validate: {error}") from None

        self.chain = rebuilt
        self._persist()
        self.log.event("chain.adopted", height=self.chain.height, source=peer_text)
        return {"adopted": True, "height": self.chain.height, "remote_work": remote_work}

    def _replay_from_checkpoint(self, blocks: list):
        """Replay from a checkpoint when the peer's chain agrees with it, else None.

        The checkpoint is this node's own snapshot, so it must agree with this node's own history
        at that height as well as with the peer's chain: a snapshot from another chain (or an
        edited one) must never be applied to this one.

        The suffix is validated block by block through `Chain.append` inside `replay_from`, with
        this node's blocks supplied as the history its difficulty and timestamp rules need. A
        fabricated suffix -- or a chain this node cannot validate -- returns None, and the caller
        falls back to a full replay from genesis, which validates everything.
        """
        state = self._checkpoint
        if not state:
            return None
        from . import checkpoint as CP

        height = int(state["height"])
        if height >= len(blocks):
            return None
        if height > self.chain.height:
            return None
        ours = self.chain.blocks[height]
        if ours is None or ours.block_hash().hex() != state["block_hash"]:
            return None
        if blocks[height].block_hash().hex() != state["block_hash"]:
            return None
        try:
            return CP.replay_from(
                state,
                blocks[height + 1 :],
                history=list(self.chain.blocks[: height + 1]),
                parameters=self.parameters,
                depth=self.chain.depth,
                verify=self.chain.verify,
                verify_transactions=True,
            )
        except Exception as error:  # noqa: BLE001 - fall back to a full replay
            self.log.event("checkpoint.rejected", reason=str(error))
            return None

    def refresh_checkpoint(self) -> bool:
        """Snapshot the current state, so a later sync can start from here."""
        from . import checkpoint as CP

        if self.chain.height < CHECKPOINT_INTERVAL:
            return False
        self._checkpoint = CP.snapshot(self.chain)
        return True

    def broadcast_block(self, block) -> dict:
        """Best-effort push of a newly mined block to every configured peer."""
        from . import p2p

        results = {}
        for peer_text in self.peers:
            try:
                results[peer_text] = self._peer(peer_text).call(
                    {"type": "block", "block": block.to_wire()}
                ).get("type")
            except (p2p.PeerError, OSError) as error:
                results[peer_text] = f"unreachable: {error}"
        return results

    def _persist(self) -> None:
        if not self.persist:
            return
        store.save_chain(self.chain, self.data_dir)

    # ---------------------------------------------------------------- wallet
    def accounts(self) -> list[dict]:
        spent = self.chain.spent_tags
        from .wallet import tag_of

        out = []
        for account in self.faucet.accounts:
            burned = tag_of(account.secret, self.parameters) in spent
            out.append(
                {
                    "index": account.index,
                    "name": f"Account {account.index + 1}",
                    "short": account.short,
                    "address": account.address,
                    "balance": account.balance,
                    "notes": len(account.notes),
                    "spent": burned,
                }
            )
        return out

    def history(self, limit: int = 50) -> list[dict]:
        entries = []
        for block in reversed(self.chain.blocks):
            for payload in reversed(block.transactions):
                entries.append(
                    {
                        "status": "confirmed",
                        "height": block.height,
                        "timestamp": block.timestamp,
                        "fee": payload.get("fee", 0),
                        "value": sum(int(note["value"]) for note in payload.get("outputs", [])),
                        "outputs": len(payload.get("outputs", [])),
                        "id": C.transaction_id(payload).hex()[:16],
                    }
                )
        for identifier, payload in reversed(list(self.chain.mempool.items())):
            entries.append(
                {
                    "status": "pending",
                    "height": None,
                    "timestamp": None,
                    "fee": payload.get("fee", 0),
                    "value": sum(int(note["value"]) for note in payload.get("outputs", [])),
                    "outputs": len(payload.get("outputs", [])),
                    "id": identifier.hex()[:16],
                }
            )
        return entries[:limit]

    def qr_png(self, text: str, scale: int = 8) -> bytes:
        """PNG for the Android app, which cannot render SVG natively."""
        try:
            import segno
        except ImportError:  # pragma: no cover - dependency is declared
            raise RuntimeError("segno is required for QR codes") from None
        if len(text) > 2953:
            raise ValueError("that value is too large for a QR code")
        buffer = io.BytesIO()
        try:
            segno.make(text, error="l").save(
                buffer, kind="png", scale=scale, border=2, dark="#000000", light="#FFFFFF"
            )
        except Exception as error:  # noqa: BLE001 - segno raises its own type
            raise ValueError(f"cannot encode that value as a QR code: {error}") from None
        return buffer.getvalue()

    def qr_svg(self, text: str) -> bytes:
        try:
            import segno
        except ImportError:  # pragma: no cover - dependency is declared
            raise RuntimeError("segno is required for QR codes") from None
        if len(text) > 2953:
            raise ValueError("that value is too large for a QR code")
        buffer = io.BytesIO()
        try:
            segno.make(text, error="l").save(
                buffer, kind="svg", scale=6, border=2, dark="#e6edf3", light=None
            )
        except Exception as error:  # noqa: BLE001 - segno raises its own type
            raise ValueError(f"cannot encode that value as a QR code: {error}") from None
        return buffer.getvalue()

    # ---------------------------------------------------------------- reads
    def status(self) -> dict:
        return {
            "banner": "TESTNET - NO VALUE - NO SECURITY CLAIM",
            "version": __version__,
            # D2 of PLAN.md: the normative privacy claim, machine-readable so a client branches
            # on this rather than on a document version. Amounts are public until C-1 closes.
            "privacy": {
                "mode": "public-amounts",
                "confidential": False,
                "ring": 1024,   # 32 slots to the depth-2 power: the ring the chain builds
                "claim": (
                    "sender anonymity within a 1024-key ring; transaction amounts are public "
                    "until the value-binding construction is complete"
                ),
            },
            "height": self.chain.height,
            "tip": self.chain.tip.block_hash().hex(),
            "anchor": self.chain.anchor.hex(),
            "blocks": len(self.chain.blocks),
            "mempool": len(self.chain.mempool),
            "outputs": len(self.chain.outputs),
            # P0-7: exact ledger accounting, and whether it balances.
            "supply": self.chain.total_supply(),
            # L-7: weak subjectivity, stated as a policy rather than implied.
            "finality": {
                "depth": C.FINALITY_DEPTH,
                "finalized_height": self.chain.finalized_height(),
                "finalized_hash": self.chain.blocks[
                    self.chain.finalized_height()
                ].block_hash().hex(),
                "policy": (
                    "weak subjectivity: a chain conflicting at or below the finalized height is "
                    "refused. There is no proof-of-work finality; this is a node policy"
                ),
            },
            "pool": len(self.chain.pool),
            # PLAN N-2: the node's own identity, and whether it authorises by allowlist.
            # The public key is public; it is what peers put in their allowlists, so an
            # operator needs to be able to read it without opening a key file.
            "p2p": {
                "protocol": 2,
                "identity": self.p2p_key.public_hex,
                "policy": self.p2p_trust.describe(),
                "allowed_keys": len(self.p2p_trust.allowed),
                "identity_file": NODE_KEY_FILE,
            },
            "wallet": {
                "fingerprint": self.faucet.fingerprint,
                "fresh": self.wallet_created,
                "phrase_file": WALLET_FILE,
            },
            "faucet": {
                "address": self.faucet.accounts[0].short,
                "full_address": self.faucet.accounts[0].address,
                "balance": self.faucet.balance,
                "notes": sum(len(account.notes) for account in self.faucet.accounts),
                "accounts": len(self.faucet.accounts),
            },
            "backend": prover.BACKEND.value,
            "parameters": {
                "q": 4294966337,
                "depth": P.DEPTH,
                "tag_rows": P.TAG_ROWS,
                "ring": 32 ** P.DEPTH,
            },
        }

    def blocks(self) -> list[dict]:
        return [
            {
                "height": block.height,
                "hash": block.block_hash().hex(),
                "nonce": block.nonce,
                "transactions": len(block.transactions),
                "timestamp": block.timestamp,
            }
            for block in reversed(self.chain.blocks)
        ]

    def mempool(self) -> list[dict]:
        out = []
        for identifier, payload in self.chain.mempool.items():
            out.append(
                {
                    "id": identifier.hex()[:16],
                    "fee": payload["fee"],
                    "outputs": len(payload["outputs"]),
                    "value": sum(int(note["value"]) for note in payload["outputs"]),
                }
            )
        return out

    # ---------------------------------------------------------------- writes
    def send(self, recipient: str, amount: int, fee: int) -> dict:
        """Build a real tagged spend and submit it. Slow: ~1-2 minutes."""
        with self.lock:
            self.faucet.scan(self.chain)
            spend, indices = self.faucet.build_spend(self.chain, recipient, amount, fee)
            identifier = self.chain.submit(spend, indices)
            self._persist()
            self.log.event("tx.accepted", id=identifier.hex()[:16], fee=fee, amount=amount)
            payload = C.spend_to_wire(spend, indices)
            result = {"id": identifier.hex()[:16], "fee": fee, "amount": amount}
        # Outside the lock, and after the spend is safely in our own mempool: a peer
        # that is slow or dead must not turn a successful send into a failure.
        self.seen_txs.add(self.transaction_key(payload))
        if self.peers:
            self.relay_tx(payload)
        return result

    def mine(self) -> dict:
        with self.lock:
            # A node that mines without a miner key produces blocks that pay nobody, which is
            # legal but almost never intended: the reward is simply not created. Default it to
            # the node's own faucet account, which is what the wallet already owns.
            if self.chain.miner_key is None:
                self.chain.miner_key = self.faucet.accounts[0].public
            block = self.chain.mine()
            self.faucet.scan(self.chain)
            self._persist()
            self.log.event(
                "block.mined",
                height=block.height,
                hash=block.block_hash().hex()[:16],
                transactions=len(block.transactions),
            )
        # After the lock is released: a peer that is slow must not stall the node.
        self.broadcast_block(block)
        return {
            "height": block.height,
                "hash": block.block_hash().hex(),
                "transactions": len(block.transactions),
            }

    def transaction_key(self, payload: dict) -> str:
        """The canonical transaction id, used to suppress relay loops.

        This used to be its own SHA-256 over canonical JSON while `submit` hashed `str(payload)`,
        so one transaction had two identities. It now defers to `chain.transaction_id`, which is
        the single encoder (P0-8).
        """
        from . import chain as C

        return C.transaction_id(payload).hex()

    def relay_tx(self, payload: dict) -> dict:
        """Best-effort flood of a transaction to every configured peer."""
        from . import p2p

        results = {}
        for peer_text in self.peers:
            try:
                # Every outbound message goes through `_peer`, which carries this node's
                # key. Before N-2 this call site omitted the shared secret entirely, so
                # relay silently failed whenever a secret was configured (S-05); one
                # authenticated helper is what makes that class of omission impossible.
                reply = self._peer(peer_text).call(
                    {"type": "tx", "payload": payload}
                )
                results[peer_text] = reply.get("type")
            except (p2p.PeerError, OSError) as error:
                results[peer_text] = f"unreachable: {error}"
        return results

    def submit_raw(self, payload: dict) -> dict:
        with self.lock:
            spend, indices = C.spend_from_wire(payload, self.chain.pool, self.chain.depth, self.chain.rows)
            identifier = self.chain.submit(spend, indices)
            self._persist()
            self.log.event("tx.accepted", id=identifier.hex()[:16], route="raw")
            result = {"id": identifier.hex()[:16]}
        # Outside the lock: a slow peer must not block the node's own submission.
        self.seen_txs.add(self.transaction_key(payload))
        if self.peers:
            self.relay_tx(payload)
        return result


class Handler(BaseHTTPRequestHandler):
    node: Node

    #: Bounds every socket read in a request. `socketserver` applies it in `setup()`, so a
    #: client that opens a connection and sends nothing releases the worker after this long
    #: instead of pinning a thread forever (AUDIT-3 H-4 slowloris).
    timeout = REQUEST_TIMEOUT

    def log_message(self, format: str, *args) -> None:  # noqa: A002 - stdlib signature
        pass  # the GUI polls; the console stays readable

    # ---------------------------------------------------------------- defences
    def _host_allowed(self) -> bool:
        """Whether the Host header names this listener (or a loopback name for it).

        A page driven by DNS rebinding reaches the loopback API through the attacker's own
        hostname, so the browser sends that hostname in Host. Refusing anything that is not
        this bound address or a loopback name stops both calling and reading the API.
        """
        header = self.headers.get("Host", "")
        if not header:
            return False
        try:
            host = (urllib.parse.urlsplit("//" + header).hostname or "").lower()
        except ValueError:
            return False
        if host in LOOPBACK_HOSTS:
            return True
        try:
            bound = str(self.server.server_address[0]).lower()
        except (AttributeError, IndexError, TypeError):  # pragma: no cover - exotic servers
            bound = ""
        if host == bound:
            return True
        if bound in ("0.0.0.0", "::"):
            # Wildcard bind: a literal address (including a LAN one) is a deliberate operator
            # choice, but a DNS name is exactly the shape a rebinding attack uses.
            try:
                ipaddress.ip_address(host)
            except ValueError:
                return False
            return True
        return False

    def _send_refusal(self) -> str | None:
        """The A-2 deployment rule for `/api/send`, evaluated per request.

        Reading `self.server.server_address` here rather than trusting a flag set at
        construction means the answer can only ever come from the socket the kernel actually
        bound, and a server that has no readable address fails closed.
        """
        return send_route_refusal(getattr(self.server, "server_address", None))

    def _bound_address(self) -> str:
        """The address this listener is actually bound to, for reporting and the A-2 rule."""
        try:
            return str(self.server.server_address[0])
        except (AttributeError, IndexError, TypeError):  # pragma: no cover - exotic servers
            return "unknown"

    def _state_change_refusal(self) -> str | None:
        """Refuse a state-changing request that came from somewhere other than the GUI.

        Two independent browser-level checks, neither of which a non-browser client trips
        (curl, the CLI and the tests send no Origin and no Sec-Fetch-Site, and must keep
        working). `Content-Type` is enforced separately by `do_POST`.

        * `Sec-Fetch-Site`, when present, must be `same-origin` or a user-typed navigation.
        * `Origin`, when present, must be this listener's own origin. A foreign `Origin` is
          exactly what a cross-origin `fetch` sends; browsers always send it on a POST.
        """
        site = self.headers.get("Sec-Fetch-Site")
        if not self._host_allowed():
            return (
                "unexpected Host header: this API answers only its own local host name, so a "
                "DNS-rebinding page cannot call it"
            )
        if site is not None and site.strip().lower() not in SAFE_FETCH_SITES:
            return "cross-site request refused"
        origin = self.headers.get("Origin")
        if origin is not None:
            parts = urllib.parse.urlsplit(origin)
            if parts.scheme not in ("http", "https") or not parts.netloc:
                return "cross-origin request refused: an opaque Origin is not this GUI"
            if parts.netloc.lower() != (self.headers.get("Host") or "").lower():
                return "cross-origin request refused"
        return None

    def _body_size(self) -> tuple[int, int, str]:
        """Validate Content-Length before any of the body is read.

        Returns `(length, error_code, error_message)`; `error_code` is 0 for a valid request.
        The size is checked from the header, so an oversized body is refused without reading
        a byte of it (AUDIT-3 H-4: the old code read whatever Content-Length claimed, and
        `rfile.read(-1)` read to EOF for a negative one).
        """
        if self.headers.get("Transfer-Encoding"):
            return 0, 400, "chunked request bodies are not supported"
        raw = self.headers.get("Content-Length")
        if raw is None:
            return 0, 411, "a request with a body needs a Content-Length header"
        try:
            length = int(raw.strip())
        except (TypeError, ValueError):
            return 0, 400, "Content-Length is not a number"
        if length < 0:
            return 0, 400, "Content-Length must not be negative"
        if length > MAX_REQUEST_BODY:
            return 0, 413, f"request body is larger than the {MAX_REQUEST_BODY}-byte limit"
        return length, 0, ""

    def _read_body(self, length: int) -> bytes:
        """Read exactly `length` bytes, bounded by one deadline for the whole body.

        A per-read socket timeout is not enough against a trickle: shrinking the timeout to
        the time left before a fixed deadline makes the whole body arrive within the deadline
        or the request fails (AUDIT-3 H-4). The deadline is `Handler.timeout` (the same
        per-request bound socketserver applies), so a test can shorten both together.
        """
        deadline = time.monotonic() + (self.timeout or REQUEST_TIMEOUT)
        chunks: list[bytes] = []
        remaining = length
        while remaining:
            left = deadline - time.monotonic()
            if left <= 0:
                raise socket.timeout("request body deadline exceeded")
            self.connection.settimeout(left)
            chunk = self.rfile.read1(min(remaining, 64 * 1024))
            if not chunk:
                raise ConnectionError("the client closed before sending the whole body")
            chunks.append(chunk)
            remaining -= len(chunk)
        self.connection.settimeout(self.timeout or REQUEST_TIMEOUT)
        return b"".join(chunks)

    # ---------------------------------------------------------------- plumbing
    def _send(self, code: int, body: bytes, content_type: str) -> None:
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        try:
            self.wfile.write(body)
        except OSError:
            # The client hung up before reading the reply (a timed-out or refused request).
            # Nothing is left to send; do not turn it into a server-side traceback.
            pass

    def _json(self, code: int, payload: dict) -> None:
        self._send(code, json.dumps(payload).encode(), "application/json")

    def _error(self, code: int, message: str) -> None:
        self._json(code, {"error": message})

    def do_GET(self) -> None:  # noqa: N802 - stdlib naming
        path = self.path.split("?")[0]
        if not self._host_allowed():
            self._error(
                403,
                "unexpected Host header: this API answers only its own local host name, so a "
                "DNS-rebinding page cannot read it",
            )
            return
        try:
            if path in ("/", "/index.html"):
                page = STATIC / "index.html"
                self._send(200, page.read_bytes(), "text/html; charset=utf-8")
            elif path == "/api/status":
                status = self.node.status()
                # PLAN A-2: a client can see that this deployment cannot sign before it tries,
                # rather than discovering it from a refusal. `enabled` is the same decision the
                # POST handler enforces, from the same bound address.
                send_refusal = self._send_refusal()
                status["rpc"] = {
                    "bind": self._bound_address(),
                    "send": {"enabled": send_refusal is None, "refusal": send_refusal},
                }
                self._json(200, status)
            elif path == "/api/blocks":
                self._json(200, {"blocks": self.node.blocks()})
            elif path == "/api/mempool":
                self._json(200, {"mempool": self.node.mempool()})
            elif path == "/api/accounts":
                self._json(200, {"accounts": self.node.accounts()})
            elif path == "/api/history":
                self._json(200, {"history": self.node.history()})
            elif path == "/api/addressbook":
                self._json(200, {"addressbook": self.node.addressbook})
            elif path == "/api/settings":
                self._json(200, {"settings": self.node.settings})
            elif path == "/api/qr.png":
                query = self.path.split("?", 1)[1] if "?" in self.path else ""
                text = urllib.parse.parse_qs(query).get("text", [""])[0]
                if not text:
                    self._error(400, "text is required")
                else:
                    self._send(200, self.node.qr_png(text), "image/png")
            elif path == "/api/qr":
                query = self.path.split("?", 1)[1] if "?" in self.path else ""
                text = urllib.parse.parse_qs(query).get("text", [""])[0]
                if not text:
                    self._error(400, "text is required")
                else:
                    self._send(200, self.node.qr_svg(text), "image/svg+xml")
            else:
                self._error(404, "no such route")
        except Exception as error:  # noqa: BLE001 - a demo server must not die
            traceback.print_exc()
            self._error(500, str(error))

    def do_POST(self) -> None:  # noqa: N802 - stdlib naming
        path = self.path.split("?")[0]
        # PLAN A-2, checked before anything else: the spend route exists only on a loopback
        # listener. Refusing here means a caller on a network address never reaches the code
        # that reads the body or signs, and the rule applies to a local caller too -- it is a
        # property of the deployment, not of who is connecting.
        if path == SEND_ROUTE:
            deployment_refusal = self._send_refusal()
            if deployment_refusal is not None:
                self.node.log.event(
                    "request.refused", level="warn", route=path, reason=deployment_refusal
                )
                self._error(403, deployment_refusal)
                return
        # Anti-CSRF/DNS-rebinding checks first: they must not be reached only after the body
        # has been read and parsed.
        refusal = self._state_change_refusal()
        if refusal is not None:
            self.node.log.event("request.refused", level="warn", route=path, reason=refusal)
            self._error(403, refusal)
            return
        # A cross-origin page can send `Content-Type: text/plain` without a CORS preflight; the
        # old server ignored the type and parsed the JSON anyway. Requiring JSON forces a
        # preflight (which this server does not answer) and rejects the simple-request bypass.
        content_type = (self.headers.get("Content-Type") or "").split(";", 1)[0].strip().lower()
        if content_type != "application/json":
            self._error(415, "state-changing requests require Content-Type: application/json")
            return
        length, code, message = self._body_size()
        if code:
            self._error(code, message)
            return
        try:
            raw = self._read_body(length)
        except (socket.timeout, TimeoutError):
            self._error(408, "the request body did not arrive in time")
            return
        except (ConnectionError, OSError):
            self._error(400, "the request body ended before its Content-Length")
            return
        if path not in STATE_CHANGING_ROUTES:
            # Refused after the bounded read above, so an unknown route can no longer make the
            # server read an unbounded body before answering 404.
            self._error(404, "no such route")
            return
        try:
            payload = json.loads(raw or b"{}")
        except json.JSONDecodeError:
            self._error(400, "the body is not JSON")
            return
        if not isinstance(payload, dict):
            self._error(400, "the body must be a JSON object")
            return
        try:
            if path == "/api/send":
                self._json(
                    200,
                    self.node.send(payload["to"], int(payload["amount"]), int(payload["fee"])),
                )
            elif path == "/api/mine":
                self._json(200, self.node.mine())
            elif path == "/api/tx":
                self._json(200, self.node.submit_raw(payload))
            elif path == "/api/addressbook":
                entry = {"name": str(payload["name"])[:40], "address": str(payload["address"])}
                if not entry["name"] or not entry["address"]:
                    raise ValueError("name and address are required")
                self.node.addressbook = [
                    existing
                    for existing in self.node.addressbook
                    if existing["address"] != entry["address"]
                ] + [entry]
                store.save_address_book(self.node.data_dir, self.node.addressbook)
                self._json(200, {"addressbook": self.node.addressbook})
            elif path == "/api/settings":
                self.node.settings.update(payload)
                store.save_settings(self.node.data_dir, self.node.settings)
                self._json(200, {"settings": self.node.settings})
            else:
                self._error(404, "no such route")
        except (ChainError, SpendError, WalletError, KeyError, ValueError) as error:
            self.node.log.event("request.rejected", level="warn", route=path, reason=str(error))
            self._error(400, str(error))
        except Exception as error:  # noqa: BLE001
            traceback.print_exc()
            self._error(500, str(error))


def make_server(
    host: str = "127.0.0.1", port: int = 8642, node: Node | None = None,
    max_connections: int | None = None,
) -> tuple["BoundedThreadingHTTPServer", "Node"]:
    """Build the server without starting it, for the launcher and the tests.

    The `/api/send` policy is decided from the socket's actual bound address here and enforced
    per request in `Handler.do_POST`; this function only makes the decision visible at startup,
    so an operator who binds to a network address is told before they press Send (PLAN A-2)
    rather than left guessing from a later 403.
    """
    node = node or Node()
    handler = type("BoundHandler", (Handler,), {"node": node})
    server = BoundedThreadingHTTPServer(
        (host, port), handler, max_connections=max_connections
    )
    refusal = send_route_refusal(server.server_address)
    if refusal is not None:
        node.log.event(
            "rpc.send_disabled",
            level="warn",
            route=SEND_ROUTE,
            bind=str(server.server_address[0]),
            reason=refusal,
        )
    return server, node


class BoundedThreadingHTTPServer(ThreadingHTTPServer):
    """A `ThreadingHTTPServer` with a hard cap on concurrent connections.

    `ThreadingHTTPServer` grows one thread per accepted socket without a limit, so a local or
    LAN attacker could hold an arbitrary number of threads with half-open requests (AUDIT-3
    H-4 measured 42 threads from 40 held connections, and still accepting). A connection
    beyond the cap is closed before it is served and never becomes a thread.
    """

    #: 0 or None means "no cap" (kept explicit so a test can exercise the unbounded behaviour).
    max_connections: int = MAX_HTTP_CONNECTIONS

    def __init__(self, *args, max_connections: int | None = None, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        if max_connections is None:
            max_connections = MAX_HTTP_CONNECTIONS
        self.max_connections = max(0, int(max_connections))
        if self.max_connections:
            self._connection_slots: threading.BoundedSemaphore | None = (
                threading.BoundedSemaphore(self.max_connections)
            )
        else:  # pragma: no cover - diagnostics only
            self._connection_slots = None

    def process_request(self, request, client_address) -> None:  # noqa: D102 - stdlib hook
        slots = self._connection_slots
        if slots is not None and not slots.acquire(blocking=False):
            # Over the cap: close immediately, without reading a frame or starting a thread.
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            if slots is not None:
                slots.release()
            raise

    def process_request_thread(self, request, client_address) -> None:  # noqa: D102
        try:
            super().process_request_thread(request, client_address)
        finally:
            if self._connection_slots is not None:
                self._connection_slots.release()


def serve(
    host: str = "127.0.0.1",
    port: int = 8642,
    node: Node | None = None,
    p2p_host: str | None = None,
    p2p_port: int = 8643,
) -> ThreadingHTTPServer:
    """Serve HTTP, and the peer listener with it.

    The peer listener used to be started only by tests. `p2p.py` could relay, sync, discover
    and authenticate, and nothing in the shipped product ever opened the port -- so a node
    could not be dialled by the peers it knew about. Found by an independent review.
    """
    from . import p2p

    server, node = make_server(host, port, node)
    # PLAN A-2: say it at startup, not only in a JSON log line and a later 403.
    send_refusal = send_route_refusal(server.server_address)
    if send_refusal is not None:
        print(f"WARNING: /api/send is DISABLED on this listener ({send_refusal})")
    peer_server = None
    if p2p_port:
        peer_server = p2p.Server(
            node, host=p2p_host or host, port=p2p_port,
            max_connections=MAX_PEER_CONNECTIONS,
        )
        bound = peer_server.start()
        node.address = f"{p2p_host or host}:{bound}"
        print(f"peer listener on {node.address}")
    print(f"radix testnet node on http://{host}:{port}  (Ctrl+C to stop)")
    print("TESTNET - NO VALUE - NO SECURITY CLAIM")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nstopped")
    finally:
        server.server_close()
        if peer_server is not None:
            peer_server.stop()
    return server

