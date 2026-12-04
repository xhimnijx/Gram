"""The node: an HTTP service over one in-memory chain, plus the browser GUI.

Single process, localhost only, no peer discovery and no fork choice. What it does
is run the real verifier on every submitted transaction and refuse a reused tag.
"""

from __future__ import annotations

import collections
import errno
import getpass
import hashlib
import io
import ipaddress
import json
import os
import socket
import stat
import sys
import threading
import time
import traceback
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from . import __version__
from . import chain as C
from . import explorer
from . import faucet as F
from . import metrics as MON
from . import mnemonic as M
from . import params as P
from . import prover, store
from . import units as U
from . import webhooks as WH
from .log import Log
from .permissions import ensure_private_directory
from .chain import Chain, ChainError
from .tagged import SpendError
from .wallet import (
    KEYSTORE_FILE as WALLET_KEYSTORE_FILE,
    KEYSTORE_NONCE_FILE,
    LEGACY_PHRASE_FILE,
    MAX_WALLET_PASSPHRASE_BYTES,
    KeystoreError,
    Wallet,
    WalletError,
    address_of,
    migrate_plaintext_wallet,
    read_plaintext_wallet,
    read_wallet_keystore,
    remove_plaintext_wallet,
    write_wallet_keystore,
)

STATIC = Path(__file__).with_name("static")

#: The pre-W-3 plaintext phrase file. It is kept only as a **migration source**: a node that
#: finds one encrypts it into `wallet.keystore`, verifies the new file, and removes this one.
#: Nothing in this build writes it. A plaintext phrase file that remains after a migration is a
#: failure, not a fallback.
WALLET_FILE = LEGACY_PHRASE_FILE

#: Unattended wallet unlock, for automated testnets only (PLAN W-3). Both are deliberately
#: environment-variable/passphrase-file paths: an interactive prompt is the safe default, and
#: an automated node that cannot type must be able to unlock without pretending to be secure.
#: The node prints a warning and logs `wallet.unattended_passphrase` whenever either is used.
WALLET_PASSPHRASE_ENV = "RADIX_WALLET_PASSPHRASE"
WALLET_PASSPHRASE_FILE_ENV = "RADIX_WALLET_PASSPHRASE_FILE"

#: The second key for the unattended path: `RADIX_WALLET_PASSPHRASE` and
#: `RADIX_WALLET_PASSPHRASE_FILE` are ignored unless this is ``1``. One stray environment
#: variable inherited from a shell, a unit file or a backup script must not silently downgrade a
#: wallet to an unlock secret that was never typed. Setting both is an explicit act, and the
#: setting is reported in `/api/status` (`wallet.unattended: true`) and warned about on stderr.
UNATTENDED_WALLET_ENV = "RADIX_TESTNET_UNATTENDED"

#: Passphrase sources that come from the environment or a file rather than a person.
UNATTENDED_PASSPHRASE_SOURCES = frozenset(
    {"passphrase_env", "passphrase_file_env"}
)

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

#: The route that replaces (or cancels) one pending transaction with a new one this node's wallet
#: signs (PLAN W-8). It signs from the wallet exactly like `SEND_ROUTE`, and the legacy `/api`
#: surface has no authentication, so it is subject to the SAME A-2 loopback-only rule: a network
#: bind must not gain an unauthenticated signing route beside the one A-2 closed. The
#: authenticated `/rpc/v1/replace` is the remote path.
REPLACE_ROUTE = "/api/replace"

#: Every unauthenticated route that makes this node sign with its wallet. The A-2 rule is a
#: property of signing, not of one path, so it is stated over the set: a second signing route
#: added later is covered by adding it here rather than by remembering to duplicate a check.
#:
#: The testnet faucet (PLAN A-6, `FAUCET_ROUTE`) signs too, and is deliberately NOT in this set.
#: A-2 exists because an unauthenticated route that signs from the node's wallet hands a network
#: caller the wallet; a public faucet whose entire purpose is to be reached from another machine
#: cannot be loopback-only, so it is built to be safe instead: it signs from a SEPARATE funded
#: wallet (or an explicitly chosen node wallet), pays one fixed amount to a caller-named address,
#: and is bounded by a persisted budget and per-IP limits. That substitution -- narrow payout
#: rule for bind rule -- is documented in `docs/FAUCET.md`; it is not a loophole in A-2.
SIGNING_ROUTES = frozenset({SEND_ROUTE, REPLACE_ROUTE})

#: Why the block explorer's routes (PLAN A-3) have no CLI command, for the `why` rule above.
#: The two QR routes had the same treatment before A-3; the explorer is a browser page, and its
#: JSON routes exist to feed that page from this node. The CLI already reads the same chain
#: through `status`, `blocks` and `history`, and the routes are metadata-only by policy
#: (`docs/EXPLORER.md`), so an explorer command would be a second query API with no new data.
_EXPLORER_GUI_ONLY = (
    "it feeds the single-page block explorer, which a terminal cannot render, and the CLI "
    "already reads the same chain through `status`, `blocks` and `history`. The route is "
    "metadata-only by policy (`docs/EXPLORER.md`), so an explorer command would be a second "
    "query API with no new data"
)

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
    # PLAN O-4: monitoring. Both paths are answered through the versioned RPC's auth path
    # (see `do_GET`): an unauthenticated monitoring endpoint would leak peer and mempool
    # activity, so these are NOT ordinary unauthenticated `/api` routes. `/metrics` is the
    # conventional Prometheus scrape path; `/api/metrics` is its `/api` mirror, kept because
    # every versioned route names the `/api` route it mirrors.
    "/metrics": {
        "methods": ("GET",),
        "cli": None,
        "purpose": (
            "Prometheus text exposition: tip lag, peer counts, mempool depth, disk pressure "
            "and node health (O-4)"
        ),
        "why": (
            "Prometheus scrapes it; a terminal has no consumer for the exposition format, and "
            "the operator-facing interface is the alert rules and dashboard in deploy/ "
            "(docs/O-4-MONITORING.md)"
        ),
    },
    "/api/metrics": {
        "methods": ("GET",),
        "cli": None,
        "purpose": (
            "the /api mirror of the versioned metrics route; it still requires the RPC bearer "
            "token (monitoring data is not anonymous on the loopback surface)"
        ),
        "why": (
            "it exists so the versioned `/rpc/v1/metrics` has the `/api` route it mirrors, and "
            "so a scraper configured for the `/api` prefix has a path; Prometheus should use "
            "`/rpc/v1/metrics` or `/metrics` (docs/O-4-MONITORING.md)"
        ),
    },
    # PLAN A-3: the block explorer. Read-only and GUI-only. These routes are the metadata-only
    # data source for the page served at `/explorer`; `docs/EXPLORER.md` is the policy they
    # implement, and the privacy claims in it are enforced by `tests/test_testnet_explorer*`.
    "/explorer": {
        "methods": ("GET",),
        "cli": None,
        "purpose": "the single-page block explorer (metadata only; see docs/EXPLORER.md)",
        "why": (
            "a browser page. A terminal cannot render it, and `gui` opens the wallet page; the "
            "explorer is a separate read-only surface for the same node"
        ),
    },
    "/api/explorer/blocks": {
        "methods": ("GET",),
        "cli": None,
        "purpose": "block list for the explorer, newest first, paged by before=/limit=",
        "why": _EXPLORER_GUI_ONLY,
    },
    "/api/explorer/block": {
        "methods": ("GET",),
        "cli": None,
        "purpose": "one block and its transaction envelope summaries, by height= or hash=",
        "why": _EXPLORER_GUI_ONLY,
    },
    "/api/explorer/tx": {
        "methods": ("GET",),
        "cli": None,
        "purpose": "one confirmed transaction by full id= (envelope metadata only)",
        "why": _EXPLORER_GUI_ONLY,
    },
    "/api/explorer/search": {
        "methods": ("GET",),
        "cli": None,
        "purpose": "resolve a block height, a block hash or a transaction id",
        "why": _EXPLORER_GUI_ONLY,
    },
    "/api/explorer/address": {
        "methods": ("GET",),
        "cli": None,
        "purpose": (
            "validate an address, state that the chain cannot compute its balance, and show "
            "the local wallet's view on a loopback listener only"
        ),
        "why": _EXPLORER_GUI_ONLY,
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
    REPLACE_ROUTE: {
        "methods": ("POST",),
        "cli": "replace",
        "loopback_only": True,
        "purpose": (
            "replace a pending transaction with a higher-fee one that spends the same tags, or "
            "cancel it by paying it back to this wallet (the old one is evicted)"
        ),
    },
    "/api/mine": {
        "methods": ("POST",),
        "cli": "mine",
        "query": ("allow_empty",),
        # The purpose string is part of the documented /api contract (docs/SDK API
        # reference and tests/test_sdk_api_reference.py compare it), so the
        # `allow_empty` bootstrap flag is documented in the route's behaviour notes
        # (docs/RPC.md) rather than by editing this sentence.
        "purpose": "mine the mempool into a block",
    },
    "/api/tx": {
        "methods": ("POST",),
        "cli": "tx",
        "purpose": "submit an already-built wire transaction",
    },
    # PLAN A-6: the testnet faucet. Served only when `faucet.json` enables it (GET answers 404
    # otherwise). Deliberately NOT in `SIGNING_ROUTES`: see the note above that set. The route is
    # documented in `docs/FAUCET.md` and the exchange-facing `docs/EXCHANGE-INTEGRATION.md`.
    F.FAUCET_ROUTE: {
        "methods": ("GET", "POST"),
        "cli": "faucet",
        "faucet": True,
        "purpose": (
            "testnet-only faucet: report its policy and budget, or request one fixed payout "
            "to an address (enabled by faucet.json; no value, no security claim)"
        ),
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


def send_route_refusal(server_address, route: str = SEND_ROUTE) -> str | None:
    """Why a wallet-signing route is unreachable on this listener, or None when it is reachable.

    The rule (PLAN A-2): a route that builds and signs a spend from the node's wallet with no
    authentication is served only by a listener bound to a loopback address. A wildcard bind, a
    LAN address or a public address refuses the route. This is a policy, not an opt-in flag: the
    risk is theft, the API has nothing to authenticate, and a flag that re-enables the route is a
    flag an operator will copy from a blog post without reading this comment.

    `route` names the route being decided, so one rule covers every signing route (W-8's
    `/api/replace` included) and the refusal names the route the caller actually tried.

    The address is read from the server's ACTUAL bound socket address, never from a constructor
    argument, so a caller cannot accidentally declare a public listener local. Failure to read
    the address is a refusal, not a pass.
    """
    try:
        bound = server_address[0]
    except (AttributeError, IndexError, TypeError):
        return (
            f"{route} is disabled: this listener's bind address is unknown, so it cannot "
            "be shown to be loopback"
        )
    if is_loopback_bind(bound):
        return None
    return (
        f"{route} is disabled because this node is bound to {bound!r}, which is not a "
        "loopback address. The route is unauthenticated and signs spends from this node's "
        "wallet, so serving it on a network address would let anyone who can reach the port "
        "spend the wallet. Run the node on 127.0.0.1 and use the local GUI or CLI, or reach it "
        "through an SSH or VPN tunnel."
    )


#: How many peer-relayed transactions may trigger a REAL proof verification, and over what
#: window (PLAN N-8; AUDIT-3 H-2 was the first version of this bound). Verification costs
#: ~0.69 s of append work per one-input spend (F-4 measured it; 0.239 s of that is the proof
#: subprocess and the rest is Python glue), so an unauthenticated or merely open-enrollment
#: peer that sends crafted spends one after another can starve the wallet. The rate is bounded
#: BEFORE the expensive work; a throttled relay is cheap and the sender can retry.
#:
#: The bound is **in work units**: one verified transaction costs 1 unit and a block costs one
#: unit per transaction, because F-4 measured the append cost as linear in the number of
#: proofs. The old 2-per-10s count was a per-message count unrelated to the chain's own block
#: capacity, and it throttled an honest 8-transaction block to 0.2 tx/s (F-4 T-2 missed by
#: 2.6x for exactly this reason). A burst of 8 is one maximum-size block and a refill of 8 per
#: 10 s is 0.8 units/s = 0.55 core of verification at the measured 0.69 s/unit -- affordable
#: (one full block is 4.6 % of a 120 s interval) with headroom for the operator's own work.
PEER_VERIFY_BURST = 8
PEER_VERIFY_INTERVAL = 10.0

#: The per-peer share of the verification budget: one peer may burst a whole block but sustains
#: at most half the node-wide rate (8 units per 20 s = 0.4 units/s), so a single peer cannot
#: consume all verification capacity and a second peer always has budget left. Fairness is a
#: separate bound from CPU: the node-wide bucket caps total work, this bucket caps one peer's
#: share of it.
PEER_VERIFY_PER_PEER_BURST = 8
PEER_VERIFY_PER_PEER_INTERVAL = 20.0

#: How many inbound messages one peer may make this node process, node-wide and per peer, over
#: what window (PLAN N-8). The protocol caps in `p2p.py` bound each message's size; this bounds
#: the COUNT, because a flood of small legal messages (`hello`, `inv`, malformed bodies) is
#: otherwise nearly free for the sender and not for the receiver. The per-peer limit is
#: generous enough for a retrying mempool sync (F-4's syncer made ~4 messages/s) and far above
#: what an honest relay sends (one `inv`, one `getdata`, one body per item).
PEER_MESSAGE_BURST = 128
PEER_MESSAGE_INTERVAL = 10.0
NODE_MESSAGE_BURST = 512
NODE_MESSAGE_INTERVAL = 10.0

#: How many recently seen transaction ids and block hashes this node remembers, for relay
#: deduplication (PLAN N-5). These are the bounds that make the gossip memory *bounded*: an
#: unbounded "seen" set is a memory leak an attacker drives by sending distinct ids, and a
#: block hash is 64 hex characters of JSON on the wire but ~100 bytes as a Python string in a
#: set. 4,096 entries each is a recent window -- hundreds of blocks at a 120-second block
#: time, and a mempool's worth of transactions many times over -- while capping the cost at a
#: few hundred KiB. Eviction is oldest-first (see `_BoundedSet`), so what is forgotten is the
#: oldest item, never the tip a relay loop is currently circulating.
#:
#: What a forgotten entry costs: a peer that re-announces an item older than the window makes
#: this node fetch it once more, and the block/transaction is then refused by the ledger
#: (already applied) or admitted idempotently (already pending). It cannot be applied twice,
#: and the re-fetch is itself bounded by the inventory caps in `radix_testnet/p2p.py`. See
#: docs/GOSSIP.md for the trade-off.
SEEN_TXS_MAX = 4096
SEEN_BLOCKS_MAX = 4096

#: How many of this chain's own most recent block hashes are seeded into the dedup window at
#: startup and after a chain adoption. Without this a restarted node would ask a peer for the
#: block it just persisted the moment the peer advertised it; the seed makes "already have it"
#: true for the tip region, which is all a relay announces.
SEEN_BLOCKS_SEED = 64

#: How many inventory BYTES one peer may make this node serialise, node-wide and per peer, and
#: over what window (PLAN N-8 extends N-5's reply-count bound). Serving a `getdata` re-reads
#: the mempool and serialises transaction bodies (each dominated by its ~22-32 KiB proof and
#: 1,024 ring references), so without a budget a peer could ask for the same bodies forever on
#: one connection. The old bound was 4 REPLY COUNTS per 10 s, which throttled a legitimate
#: mempool sync of 8 transactions to 29 s and a full 64-transaction resync to ~310 s (F-4 T-2
#: missed by 2.6x). A byte bound is what the work is actually proportional to:
#:
#: * node-wide burst 8 MiB = one full mempool at the measured ~123 KB/transaction (64 x 123 KB
#:   = 7.9 MiB), so one resync can be served in one burst;
#: * node-wide refill 2 MiB/s = a full mempool again in ~4 s, well inside the 120 s interval;
#: * per peer half of that, so one peer can serve half the node's inventory bandwidth and a
#:   second peer still has capacity.
PEER_DATA_BURST_BYTES = 8 * 1024 * 1024
PEER_DATA_RATE_BYTES = 2 * 1024 * 1024
PEER_DATA_PER_PEER_BURST_BYTES = 4 * 1024 * 1024
PEER_DATA_PER_PEER_RATE_BYTES = 1024 * 1024

#: Bounded queues and relay concurrency (PLAN N-8).
#:
#: The verification queue is the node's single writer for peer-supplied state. 64 items is one
#: per inbound connection (MAX_PEER_CONNECTIONS), so a conforming peer's item is never refused
#: for lack of a slot while a flood cannot grow the queue past a fixed size. The byte cap is
#: 16 blocks' worth: a 1 MB block is the largest single item, so the queue holds at most ~16 MiB
#: of peer-chosen bytes. `VERIFY_MAX_PER_PEER = 4` is the fairness bound that makes a flood
#: from one peer stop at four in-flight items instead of filling all 64.
VERIFY_QUEUE_MAX = 64
VERIFY_QUEUE_MAX_BYTES = 16 * 1024 * 1024
VERIFY_MAX_PER_PEER = 4

#: Bytes charged per queued transaction against the verification queue's byte bound. This is a
#: conservative upper estimate of a valid two-input transaction's canonical size (~246 KB,
#: measured by W-1) chosen so accounting does not need a second serialisation of the payload on
#: the receiving thread -- the transaction id already required one. The queue's item count and
#: the per-peer in-flight cap are the precise bounds for transactions; the byte bound exists so
#: one peer's giant blocks cannot crowd the queue with megabytes.
TX_QUEUE_ACCOUNTED_BYTES = 512 * 1024

#: Relay queues are best-effort and lossy on overflow (the item simply is not announced; the
#: node does not stall). Blocks and transactions are separate queues with separate workers so
#: a transaction flood cannot delay the next block -- consensus-critical propagation must not
#: queue behind mempool chatter. Block announcements are rare (one per 120 s block) and are
#: never coalesced; transaction announcements are the floodable set.
BLOCK_RELAY_QUEUE_MAX = 32
BLOCK_RELAY_WORKERS = 3
TX_RELAY_QUEUE_MAX = 128
TX_RELAY_WORKERS = 4

#: PLAN N-5: announce a peer block to our peers **before** its transactions are verified.
#:
#: F-4 measured why: relay-after-verify makes a 50-node line take ~13.7 s for a one-transaction block against a 6 s
#: target, because each hop serialises a ~270 ms append. Header/target/PoW/parent checks are cheap and stay in front
#: of the announcement; the expensive part (proof verification) runs in parallel. The safety property this trades
#: away is stated in docs/GOSSIP.md: a block with invalid transactions can cross the network before every node
#: rejects it, bounded by the block-size and per-peer rate limits, and the sender is penalised when verification
#: fails. Invalid headers or work are still never relayed.
OPTIMISTIC_BLOCK_RELAY = True

#: How many block hashes to remember as "already announced before verification". Bounded like every other relay
#: dedup set: the window only has to cover blocks still in flight.
OPTIMISTIC_RELAY_MAX = 1024

#: How long `broadcast_block(..., wait=True)` / `relay_tx(..., wait=True)` will wait for the
#: whole downstream flood before reporting a timeout. The shipped paths do NOT wait (that is
#: the point of N-8); this bound exists for tests and tooling that explicitly ask to.
RELAY_WAIT_TIMEOUT = 120.0

#: Block-relay retry schedule (PLAN N-8). A block push can be refused by the RECEIVER's own
#: backpressure ("retry shortly": verification queue full, or its peer/node verification budget
#: is still refilling). Losing a relay hop at that point is not a dropped announcement: every
#: later block builds on this one, so the receiver would sit permanently behind and reject each
#: successor as "does not follow our tip" until somebody runs a sync. Measured in the F-4
#: harness: a full 8-spend block drains the receiver's per-peer budget, the next empty block
#: arrives 0.3 s later, is refused, and the line's tail stalls -- so a transient refusal must be
#: retried with backoff. Delays are in seconds; attempts = 1 initial + len(delays). The refill
#: rate is 0.4 units/s per peer and 0.8 units/s node-wide, so 1+3+8 s covers a one-block deficit
#: and most of an 8-unit one; a receiver that is genuinely out of capacity for longer than that
#: costs the sender a bounded number of attempts and the receiver a sync, not a silent stall.
BLOCK_RELAY_RETRY_DELAYS = (1.0, 3.0, 8.0)

#: Transaction announcements get ONE retry, for the same reason as blocks but with a shorter
#: budget and no amplification concern: a transaction refused by the receiver's transient
#: backpressure is otherwise lost until a mempool sync, and F-4's T-3 target is "in every
#: node's mempool". One bounded retry (2 attempts total) recovers a throttled hop; it cannot
#: amplify a *flood*, because only items this node admitted are relayed at all.
TX_RELAY_RETRY_DELAYS = (3.0,)

#: How long a peer's block/transaction request may wait for its own verification decision
#: before the reply says "still queued". The bound has to cover the slowest supported
#: verification path: a maximum block on the pure-Python reference backend is 8 x ~12 s ~ 95 s,
#: so 300 s is generous, and the wait is not a correctness limit (the work still completes).
VERIFY_WAIT_TIMEOUT = 300.0

#: How many consecutive refusals (queue full, budget exhausted) from one authenticated peer
#: before the node treats it as a flood and tells the transport to close the session. A
#: transient burst is answered with error replies; a flood is not worth talking to.
PEER_REFUSAL_LIMIT = 16

#: Bounded per-peer accounting table. An attacker cannot grow it: identities are evicted
#: oldest-first, and an evicted peer simply starts with a fresh budget.
PEER_BUDGETS_MAX = 256

# ------------------------------------------------------- chain sync (PLAN N-10)
#
# The protocol caps live in `p2p.py`. These are the node-policy pieces: where a checkpoint
# lives, how a checkpoint signer set is configured, and the retry/backoff the sync uses when a
# peer's serving budget is temporarily exhausted.

#: The checkpoint file in the data directory. It holds the state snapshot (no block history),
#: not the chain: a node restores its chain from `chain.json` and uses this to avoid replaying
#: the prefix when it syncs from a peer. Written on the same schedule as the in-memory snapshot.
CHECKPOINT_FILE = "checkpoint.json"

#: The configured checkpoint signer set (public Ed25519 node keys, hex, comma/space separated)
#: and the signature threshold. S-7 defined the policy; N-10 wires it into the node so a peer's
#: snapshot can be verified. **Unset means no peer snapshot is ever adopted** -- an unsigned
#: snapshot is a claim this node cannot check (`checkpoint.replay_from` refuses it), and N-10
#: does not silently trust one.
CHECKPOINT_SIGNERS_ENV = "RADIX_CHECKPOINT_SIGNERS"
CHECKPOINT_THRESHOLD_ENV = "RADIX_CHECKPOINT_THRESHOLD"

#: PLAN X-2: the genesis block hash this node must find at block zero. When set, a node whose chain is
#: anchored to a different genesis refuses to start: running on another network is worse than not
#: starting, because the node would mine and gossip a chain nobody expects. The published testnet value
#: is in `docs/GENESIS-HASH.md`.
EXPECTED_GENESIS_ENV = "RADIX_EXPECTED_GENESIS_HASH"

#: How many times the sync retries a request the peer refused as "serving budget exhausted"
#: before giving up, and the base backoff. A large catch-up legitimately exceeds the N-8
#: per-peer serving burst; the sync paces itself rather than treating a throttle as an error.
SYNC_THROTTLE_RETRIES = 60
SYNC_THROTTLE_BACKOFF = 0.25

# ------------------------------------ the checkpoint's memory bound (PLAN N-11)
#
# A checkpoint is the only object this node builds that is the WHOLE ledger: `CP.snapshot`
# returns every output, spent tag and pool key as JSON-able rows (measured at ~17.7 KB per
# one-transaction block), and the old refresh then serialised it three more times (signing
# digest, store write, and a second `json.dumps` just to log its length). That is a
# self-inflicted O(ledger) allocation, but PLAN N-11 bounds it instead of only measuring it:
#
# * a snapshot is only taken when an UPPER-BOUND estimate of its encoded size fits
#   `p2p.CHECKPOINT_MAX_BYTES` -- the same 8 MiB cap that decides whether a peer can be served
#   the snapshot at all. A chain past that size keeps its last snapshot (it still accelerates
#   a replay up to that height) and logs why it stopped;
# * the file is written by a STREAMING encoder, so the save path never holds the document;
# * a checkpoint file larger than the cap is not loaded (it could never be served, and holding
#   a whole-ledger snapshot that no peer can receive is exactly the memory cost being removed).
#
# The result is a hard bound on the checkpoint slot: at most 8 MiB of encoded state resident,
# and about 3x that transiently while a snapshot is refreshed. It is a policy trade, stated
# rather than hidden: a big-chain node syncs from its last transferable checkpoint, not from
# the tip, so N-10's replay saving shrinks as the chain grows. A chunked snapshot format is
# what would remove the trade, and that needs S-1's incremental state -- see
# `docs/N-11-MEMORY.md`.

#: Per-entry upper bounds on the compact-JSON bytes a ledger row adds to a checkpoint snapshot.
#: A row is `[id-hex, encoded-key-hex, value(, hint-hex)]`: 64 + 4,096 + <=19 + <=64 characters
#: plus separators. The values are deliberately above the measured sizes (`_encode_key` is
#: 4,096 hex characters for a 2,048-byte key) so the estimate can only be too HIGH.
CHECKPOINT_OUTPUT_ROW_BYTES = 4_400
CHECKPOINT_TAG_ROW_BYTES = 72
CHECKPOINT_POOL_ROW_BYTES = 4_100
CHECKPOINT_SMALL_ROW_BYTES = 96
#: The tip block, the genesis allocation list and the signature/counter fields, with room.
CHECKPOINT_FIXED_BYTES = 256 * 1024

# ------------------------------------------ storage-degraded mode (PLAN S-8)
#
# PLAN S-8's outstanding clause: a full disk must not crash the node, corrupt the ledger or be
# lost silently -- it must put the node into a *degraded mode* that refuses new state, keeps
# serving reads, and recovers without a restart when space comes back. The store layer already
# proves the clean half (`store.save_chain` raises `OSError(ENOSPC)` and leaves the last
# committed state byte-for-byte intact -- docs/S-8-CAPACITY.md); this section is the node half.
#
# The safety property, and why it is "refuse to mine": a block that cannot be persisted must
# not be accepted into memory and then vanish on a restart, because peers build on a block once
# it is announced and a node that forgets its own block manufactures a fork. Mining is therefore
# refused while degraded -- deliberately, not as an outage -- and the write that could not be
# persisted is retried by the next write attempt (the chain's ledger journal keeps the delta
# owed until a commit succeeds, PLAN S-1), which is also how the flag clears.

#: The log event written at `error` level when the node enters degraded mode. The name is a
#: stable contract (it is what an operator's alert filters on and what the tests assert), so it
#: is a constant rather than a literal repeated at the call site.
STORAGE_DISK_FULL_EVENT = "storage.disk_full"
#: The log event written when a later save succeeds and the node leaves degraded mode.
STORAGE_RECOVERED_EVENT = "storage.recovered"

#: How many applied-but-unpersisted blocks the node holds for announcement after the next
#: successful save. Only the "block is already applied in memory when its save fails" paths can
#: add one (`mine`, a peer block), and those paths are refused while degraded, so in practice
#: this is a single block. The cap exists so a bug cannot turn the recovery list into a leak.
UNANNOUNCED_BLOCKS_MAX = 8


class _BoundedSet:
    """An insertion-ordered set with a hard size cap: dedup whose memory cannot grow.

    PLAN N-5's memory question is this class. Relay needs to remember what it has seen so an
    item is not fetched or announced twice, and a plain set turns every distinct id a peer
    chooses to send into a permanent allocation. The cap is the policy; eviction is
    oldest-first, which keeps exactly the recent window a relay loop needs (loops close
    quickly, a re-announcement of something older is harmless: see `SEEN_TXS_MAX`).

    Thread-safe because peer messages are handled on several server threads at once. `add`
    returns whether the item was new, so a caller can count admissions without a second
    lookup and without a race between the two.
    """

    def __init__(self, maximum: int) -> None:
        self.maximum = max(1, int(maximum))
        self._items: dict = {}
        self._lock = threading.Lock()

    def add(self, item) -> bool:
        """Remember one item; True if it was not already present."""
        with self._lock:
            if item in self._items:
                return False
            self._items[item] = None
            while len(self._items) > self.maximum:
                del self._items[next(iter(self._items))]
            return True

    def discard(self, item) -> None:
        with self._lock:
            self._items.pop(item, None)

    def clear(self) -> None:
        with self._lock:
            self._items.clear()

    def __contains__(self, item) -> bool:
        with self._lock:
            return item in self._items

    def __len__(self) -> int:
        with self._lock:
            return len(self._items)

    def __iter__(self):
        with self._lock:
            return iter(tuple(self._items))

    def __repr__(self) -> str:  # pragma: no cover - diagnostics only
        return f"_BoundedSet(maximum={self.maximum}, size={len(self)})"


class _TokenBucket:
    """A monotonic token bucket: at most `burst` units, refilled over `interval` seconds.

    Used to bound peer-triggered proof verification and inventory serving. Local work (the
    operator's own wallet, the HTTP API) is deliberately not routed through it: the policy is
    about a REMOTE peer's ability to make this node spend CPU, not about rate-limiting the
    owner.

    PLAN N-8 made the unit a float so the SAME class can bound two different quantities
    coherently: **verification work units** (a transaction = 1 unit, a block = one unit per
    transaction, because F-4 measured append cost as linear in proofs) and **inventory bytes**
    (burst = bytes, interval chosen so `burst/interval` is the byte rate). One mechanism, two
    costs, no second budgeting scheme.
    """

    def __init__(self, burst: float, interval: float) -> None:
        self.burst = max(1.0, float(burst))
        self.interval = max(0.001, float(interval))
        self._tokens = float(self.burst)
        self._updated = time.monotonic()
        self._lock = threading.Lock()

    @property
    def rate(self) -> float:
        """Sustained units per second this bucket allows (burst over interval)."""
        return self.burst / self.interval

    def take(self, cost: float = 1.0) -> bool:
        """Consume `cost` units if available. Never blocks; all-or-nothing."""
        cost = max(0.0, float(cost))
        with self._lock:
            now = time.monotonic()
            self._tokens = min(
                self.burst,
                self._tokens + (now - self._updated) * self.burst / self.interval,
            )
            self._updated = now
            if self._tokens < cost:
                return False
            self._tokens -= cost
            return True

    def available(self) -> float:
        """Current units (after refill), for status reporting and tests."""
        with self._lock:
            now = time.monotonic()
            self._tokens = min(
                self.burst,
                self._tokens + (now - self._updated) * self.burst / self.interval,
            )
            self._updated = now
            return self._tokens


class _PeerLedger:
    """The per-peer work budgets: verification units, inventory bytes, message count.

    Deliberately a *bounded* table (`PEER_BUDGETS_MAX`, oldest-first eviction) with one entry
    per authenticated node key, resetting on eviction. Identity-keyed rather than
    connection-keyed so reconnecting does not refill a budget for free, and bounded so an
    attacker cannot turn the accounting into a memory leak.

    `refusals` is the consecutive hard-refusal streak (queue full or budget exhausted with no
    work admitted in between). It is what distinguishes a burst of backpressure from a flood:
    at `PEER_REFUSAL_LIMIT` the node raises `p2p.PeerAbuse` and the transport closes.
    """

    __slots__ = (
        "verify",
        "data",
        "messages",
        "processed",
        "verified_units",
        "refusals",
    )

    def __init__(self) -> None:
        self.verify = _TokenBucket(PEER_VERIFY_PER_PEER_BURST, PEER_VERIFY_PER_PEER_INTERVAL)
        self.data = _TokenBucket(
            PEER_DATA_PER_PEER_BURST_BYTES, PEER_DATA_PER_PEER_RATE_BYTES
        )
        self.messages = _TokenBucket(PEER_MESSAGE_BURST, PEER_MESSAGE_INTERVAL)
        self.processed = 0
        self.verified_units = 0.0
        self.refusals = 0


class _PeerBudgets:
    """A bounded, thread-safe map from peer identity to `_PeerLedger` (PLAN N-8)."""

    def __init__(self, maximum: int = PEER_BUDGETS_MAX) -> None:
        self.maximum = max(1, int(maximum))
        self._ledgers: collections.OrderedDict = collections.OrderedDict()
        self._lock = threading.Lock()

    def get(self, peer) -> _PeerLedger:
        key = _peer_key(peer)
        with self._lock:
            ledger = self._ledgers.get(key)
            if ledger is None:
                ledger = _PeerLedger()
                self._ledgers[key] = ledger
                while len(self._ledgers) > self.maximum:
                    self._ledgers.popitem(last=False)
            else:
                self._ledgers.move_to_end(key)
            return ledger

    def note_admitted(self, peer, units: float) -> None:
        ledger = self.get(peer)
        with self._lock:
            ledger.refusals = 0
            ledger.processed += 1
            ledger.verified_units += units

    def note_refusal(self, peer) -> int:
        """Count one refusal; return the peer's consecutive streak."""
        ledger = self.get(peer)
        with self._lock:
            ledger.refusals += 1
            return ledger.refusals

    def report(self, limit: int = 8) -> list[dict]:
        with self._lock:
            rows = sorted(
                self._ledgers.items(), key=lambda item: -item[1].verified_units
            )[:limit]
            return [
                {
                    "peer": key,
                    "processed": ledger.processed,
                    "units": round(ledger.verified_units, 1),
                    "refusals": ledger.refusals,
                    "verify_tokens": round(ledger.verify.available(), 2),
                    "data_tokens": int(ledger.data.available()),
                    "message_tokens": round(ledger.messages.available(), 1),
                }
                for key, ledger in rows
            ]

    def __len__(self) -> int:
        with self._lock:
            return len(self._ledgers)


def _peer_key(peer) -> str:
    """The identity string a peer is accounted under (bytes node key -> hex)."""
    if isinstance(peer, (bytes, bytearray)):
        return bytes(peer).hex()
    if peer is None:
        return "unknown"
    return str(peer)


# --------------------------------------------------------- chain sync (PLAN N-10)


class _SyncHeader:
    """One block header fetched during a headers-first sync, already hashed once.

    It is deliberately not a `chain.Block`: a block's hash commits to a transaction root that
    is derived from its transaction list, and a header-only message carries that root
    explicitly (`p2p.encode_header`). What a header needs to do is exactly what the header
    rules ask of a block -- hash, proof of work, version, target, timestamp -- plus the fields
    `Chain.next_target`/`median_time_past` read from the blocks below a new one (`timestamp`,
    `target`). It exposes those, and the methods `block_hash()`/`meets_power()` that
    `check_finality` and the header verification call. Bodies are real `chain.Block`s and are
    the only thing ever appended to a chain.
    """

    __slots__ = (
        "version",
        "height",
        "previous",
        "anchor",
        "nonce",
        "timestamp",
        "target",
        "coinbase",
        "transaction_root",
        "state_root",
        "digest",
    )

    def __init__(self, fields: dict) -> None:
        from . import p2p

        for name in p2p.HEADER_FIELDS:
            setattr(self, name, fields[name])
        self.digest = p2p.header_hash(fields)

    def block_hash(self) -> bytes:
        return self.digest

    def meets_power(self) -> bool:
        """The same rule as `Block.meets_power`: the first 8 bytes below the target."""
        return int.from_bytes(self.digest[:8], "big") < self.target

    def __repr__(self) -> str:  # pragma: no cover - diagnostics only
        return f"_SyncHeader(height={self.height}, hash={self.digest.hex()[:16]})"


class _SyncChannel:
    """One peer conversation for a chain sync: a real session, or one-shot calls for a stub.

    `Node.sync_from` speaks several messages, which a real `p2p.Peer` serves on ONE handshake
    (`Peer.session`). Test doubles implement only `call` (one request per connection-less
    call), so this wrapper uses whichever the peer provides. It is not a security seam: both
    paths go through the same encrypted/authenticated transport for a real peer, and the
    stubs are in-process fakes.
    """

    def __init__(self, peer) -> None:
        self._peer = peer
        self._connection = None
        self._session = None
        session = getattr(peer, "session", None)
        if callable(session):
            self._connection, self._session = session()

    def request(self, message: dict) -> dict:
        if self._session is not None:
            return self._session.request(message)
        return self._peer.call(message)

    def close(self) -> None:
        if self._connection is not None:
            try:
                self._connection.close()
            except OSError:
                pass
            self._connection = None


class StateError(RuntimeError):
    """Persisted state exists but cannot be read."""


class StorageDegradedError(StateError):
    """A state change was refused because a save failed with ENOSPC (PLAN S-8).

    Raised by every write path that would otherwise apply state the node cannot persist (mine,
    send/submit/replace, a peer block, a peer chain adoption). It is a refusal, not a crash: the
    node keeps serving reads, the `disk` field of `/api/status` reports the state, and the first
    write attempt after space returns retries the owed save and clears the flag.

    The `report` attribute is the same machine-readable dict `storage_report()` publishes, so an
    HTTP layer can return it to a client without reading the node again.
    """

    def __init__(self, report: dict, action: str, detail: str | None = None) -> None:
        self.report = report
        self.action = action
        reason = report.get("reason") or "the state could not be written"
        message = (
            f"{action} is refused: this node is in storage-degraded mode ({reason}). A block or "
            "transaction that cannot be persisted must not be accepted into memory and then "
            "lost on a restart, so writes stop until a save succeeds. Reads are still served, "
            "and no restart is needed: the next write attempt after the disk has space retries "
            "the owed save first. See the `disk` field of GET /api/status."
        )
        if detail:
            message = f"{detail} {message}"
        super().__init__(message)


#: PLAN Z-8 follow-up: the network this node is asked to run. `testnet` is the default and the only one that
#: works today; `mainnet` is accepted ONLY when the launch gate is open.
NETWORK_ENV = "RADIX_NETWORK"
_MAINNET_NAMES = frozenset({"mainnet", "main"})
_KNOWN_NETWORKS = frozenset({"testnet", "devnet", "stagenet", "mainnet", "main"})


def requested_network() -> str:
    """The network this node was asked to run, from `RADIX_NETWORK`, defaulting to testnet."""
    value = (os.environ.get(NETWORK_ENV) or "testnet").strip().lower()
    if value not in _KNOWN_NETWORKS:
        raise StateError(
            f"{NETWORK_ENV}={value!r} is not a known network; expected one of "
            f"{sorted(_KNOWN_NETWORKS)}"
        )
    return value


def check_launch_gate(network: str) -> None:
    """Refuse to run MAINNET unless the launch gate is open, naming every reason it is not.

    The import is DELIBERATELY lazy. `radix_core.launch` is a review record, and a testnet node has no
    business loading it -- so this imports only on the mainnet path. That keeps the property Z-8 tested
    ("the node does not import the gate") true for every network that ships today, while making the gate
    operational for the one network it is about.

    A gate that nothing consults cannot stop a half-reviewed launch; this is the line that makes it a
    control rather than a document.
    """
    if network not in _MAINNET_NAMES:
        return
    from radix_core import launch as L

    gate = L.DEFAULT_GATE
    reasons = gate.describe_refusals()
    if reasons:
        raise StateError(
            f"{NETWORK_ENV}={network} was requested, but the launch gate is CLOSED and this node will not "
            "run a mainnet network in that state. Open reasons:\n  - " + "\n  - ".join(reasons)
            + "\nSee `python -m examples.launch_gate_check` for the full record and the parameter hash a "
            "review must cover."
        )


def _warn_unattended_passphrase(source: str, log: Log | None = None) -> None:
    """Say, on stderr and in the log, that a less-safe unlock path is in use (PLAN W-3).

    The warning is deliberately loud and repeated per process start: the environment-variable
    and passphrase-file paths exist so an automated testnet can run unattended, and an operator
    must never discover months later that the wallet was unlocked by a value that was also in a
    backup, a process listing or a shell profile.
    """
    # A FIXED string, not an interpolated one. CodeQL flags this print as clear-text logging of
    # sensitive data because `source` is derived from the passphrase path; the value is only ever a
    # label or a file path, but the analysis is right that a future edit could interpolate the
    # secret here. Making the text constant removes the possibility rather than the warning.
    reason = (
        "the wallet passphrase was read from an unattended source named above. That is the "
        "unattended path for automated testnets and is LESS SAFE than typing it at the console: an "
        "environment variable or passphrase file can be read by other processes and users, and can "
        "be copied into backups, process listings and shell history. Use it only for a disposable "
        "test wallet; see docs/RUNBOOKS.md (W-3)."
    )
    # A CONSTANT, selected by comparison. Interpolating `source` at all -- even on its own line -- keeps
    # a dataflow path from the passphrase handling into the output, and the analysis is right to follow
    # it. These three literals are the only things that can be printed.
    if source == WALLET_PASSPHRASE_ENV or source.endswith(WALLET_PASSPHRASE_ENV):
        label = "the RADIX_WALLET_PASSPHRASE environment variable"
    elif source.endswith(WALLET_PASSPHRASE_FILE_ENV) or "file" in source:
        label = "a passphrase file"
    else:
        label = "an unattended source"
    print(f"WARNING: {reason}", file=sys.stderr)
    print(f"         source: {label}", file=sys.stderr)
    if log is not None:
        log.event(
            "wallet.unattended_passphrase", level="warn", source=source, reason=reason
        )


def _read_wallet_passphrase_file(
    path: str | os.PathLike[str], *, log: Log | None = None
) -> bytes:
    """Read a passphrase from a file: broad mode refused, newline stripped, bound checked.

    The file is the documented unattended path; it is itself a plaintext secret, which is why
    it is reported as less safe. On POSIX a group/world-readable file is **refused before it is
    read**, exactly as the RPC token file, the faucet phrase, the webhook secret and the signer
    descriptor are: a wallet passphrase another local user can read is the wallet, and a log
    warning is not a control (PLAN O-3 F4). The refusal names the path and the mode -- filesystem
    metadata, never the file's contents -- and how to fix it.
    """
    target = Path(path)
    if os.name != "nt":
        try:
            metadata = target.stat()
        except OSError:  # missing/unreadable: `read_bytes` below raises the precise error
            metadata = None
        if metadata is not None and stat.S_ISREG(metadata.st_mode):
            mode = stat.S_IMODE(metadata.st_mode)
            if mode & 0o077:
                raise StateError(
                    f"the wallet passphrase file {target} is readable by group or other users "
                    f"(mode {mode:o}). It holds the wallet passphrase, which opens this node's "
                    f"wallet. Run `chmod 600 {target}` and start the node again; the node "
                    "refuses to start rather than unlock a wallet from a passphrase file every "
                    "local user can read."
                )
    try:
        raw = target.read_bytes()
    except OSError as error:
        raise StateError(f"wallet passphrase file {target} could not be read ({error})") from None
    if len(raw) > MAX_WALLET_PASSPHRASE_BYTES + 2:
        raise StateError(
            f"wallet passphrase file {target} is larger than the "
            f"{MAX_WALLET_PASSPHRASE_BYTES}-byte passphrase limit"
        )
    # One trailing newline is how text files end; interior or trailing whitespace is part of
    # the passphrase, because silently trimming it would open a different wallet as a "typo".
    value = raw.rstrip(b"\r\n")
    if not value:
        raise StateError(f"wallet passphrase file {target} is empty")
    if len(value) > MAX_WALLET_PASSPHRASE_BYTES:
        raise StateError(
            f"wallet passphrase file {target} is larger than the "
            f"{MAX_WALLET_PASSPHRASE_BYTES}-byte passphrase limit"
        )
    _warn_unattended_passphrase(f"the passphrase file {target}", log)
    return value


def _unattended_opt_in() -> bool:
    """Whether the operator explicitly accepted the less-safe unattended unlock path."""
    return os.environ.get(UNATTENDED_WALLET_ENV) == "1"


def _refuse_unattended_source(variable: str) -> None:
    raise StateError(
        f"{variable} is set, but {UNATTENDED_WALLET_ENV}=1 is not. The environment/"
        "passphrase-file unlock path is for automated testnets only and is LESS SAFE than a "
        "typed passphrase, so a single stray variable does not silently downgrade this wallet. "
        f"Set {UNATTENDED_WALLET_ENV}=1 as well if this really is a disposable test wallet "
        "(see docs/RUNBOOKS.md, W-3), or run the node on a terminal and type the passphrase."
    )


def _interactive_terminal_available() -> bool:
    """Whether an interactive prompt can actually reach a person.

    ``sys.stdin.isatty()`` is not sufficient on Windows: ``NUL`` is a character device, so
    ``isatty()`` reports True for a service whose stdin is ``NUL`` and the passphrase prompt would
    read from nowhere and hang instead of refusing. Requiring a real console (``GetConsoleMode``
    succeeds) makes "no terminal" mean "no terminal" on every platform, which is what the
    failure mode below is for.
    """
    stdin = getattr(sys, "stdin", None)
    if stdin is None or not getattr(stdin, "isatty", lambda: False)():
        return False
    if os.name != "nt":
        return True
    try:
        import ctypes

        kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
        handle = kernel32.GetStdHandle(-10)  # STD_INPUT_HANDLE
        mode = ctypes.c_ulong()
        return bool(kernel32.GetConsoleMode(handle, ctypes.byref(mode)))
    except Exception:  # noqa: BLE001 - any failure means "cannot prove a console"
        return False


def resolve_wallet_passphrase(
    *,
    provided: bytes | None = None,
    passphrase_file: str | os.PathLike[str] | None = None,
    confirm: bool,
    action: str,
    log: Log | None = None,
) -> tuple[bytes, str]:
    """Obtain the wallet passphrase and say where it came from.

    Order: an explicit programmatic value, then ``--wallet-passphrase-file``, then
    ``RADIX_WALLET_PASSPHRASE_FILE``, then ``RADIX_WALLET_PASSPHRASE``, then an interactive
    prompt. The unattended sources are warned about; the prompt asks twice when a **new**
    wallet file is being created or replaced (``confirm=True``) so a typo cannot encrypt the
    only copy of a phrase under a passphrase nobody knows.

    Raises `StateError` when a passphrase is needed and cannot be obtained. It never falls back
    to "no passphrase" or to a default: an unprotected wallet is the defect W-3 exists to close.
    """
    if provided is not None:
        if type(provided) is not bytes:
            raise StateError("an explicit wallet passphrase must be bytes")
        if not provided:
            raise StateError("the wallet passphrase must not be empty")
        if len(provided) > MAX_WALLET_PASSPHRASE_BYTES:
            raise StateError(
                f"the wallet passphrase must not exceed "
                f"{MAX_WALLET_PASSPHRASE_BYTES} bytes"
            )
        return provided, "provided"

    file_from_flag = passphrase_file is not None
    file_setting = passphrase_file if file_from_flag else os.environ.get(
        WALLET_PASSPHRASE_FILE_ENV
    )
    if file_setting:
        source = "passphrase_file" if file_from_flag else "passphrase_file_env"
        if not file_from_flag and not _unattended_opt_in():
            _refuse_unattended_source(WALLET_PASSPHRASE_FILE_ENV)
        if log is not None and not file_from_flag:
            log.event("wallet.passphrase_source", level="warn", source=WALLET_PASSPHRASE_FILE_ENV)
        return _read_wallet_passphrase_file(file_setting, log=log), source

    if WALLET_PASSPHRASE_ENV in os.environ and not _unattended_opt_in():
        _refuse_unattended_source(WALLET_PASSPHRASE_ENV)
    from_environment = os.environ.get(WALLET_PASSPHRASE_ENV)
    if from_environment is not None:
        encoded = from_environment.encode("utf-8")
        if not encoded:
            raise StateError(f"{WALLET_PASSPHRASE_ENV} is set but empty")
        if len(encoded) > MAX_WALLET_PASSPHRASE_BYTES:
            raise StateError(
                f"{WALLET_PASSPHRASE_ENV} is longer than the "
                f"{MAX_WALLET_PASSPHRASE_BYTES}-byte passphrase limit"
            )
        _warn_unattended_passphrase(f"the environment variable {WALLET_PASSPHRASE_ENV}", log)
        return encoded, "passphrase_env"

    stdin = getattr(sys, "stdin", None)
    if stdin is None or not _interactive_terminal_available():
        raise StateError(
            f"a wallet passphrase is required to {action}, but there is no terminal to ask on "
            f"and no unattended source is configured. Run this on a terminal, or for an "
            f"automated testnet set {WALLET_PASSPHRASE_FILE_ENV}=<a 0600 file holding the "
            f"passphrase> (or {WALLET_PASSPHRASE_ENV}). Both are LESS SAFE than a prompt; see "
            "docs/RUNBOOKS.md (W-3)."
        )

    try:
        first = getpass.getpass(f"wallet passphrase ({action}): ")
        if confirm:
            again = getpass.getpass("wallet passphrase (again): ")
            if first != again:
                raise StateError("the two wallet passphrases did not match")
    except (EOFError, KeyboardInterrupt):
        raise StateError(f"the wallet passphrase prompt for {action} was cancelled") from None
    encoded = first.encode("utf-8")
    if not encoded:
        raise StateError("the wallet passphrase must not be empty")
    if len(encoded) > MAX_WALLET_PASSPHRASE_BYTES:
        raise StateError(
            f"the wallet passphrase must not exceed {MAX_WALLET_PASSPHRASE_BYTES} bytes"
        )
    return encoded, "prompt"


def chain_anchor_hex(chain) -> str | None:
    """The tip hash as hex, or None when the tip is not a chain block this node produced.

    Guarded because history is also listed over state a test double or a hand-edited file can
    produce: a tip without `block_hash` means "cannot say", never a crash in a read route.
    """
    tip = chain.blocks[-1] if chain.blocks else None
    block_hash = getattr(tip, "block_hash", None)
    return block_hash().hex() if block_hash is not None else None


class Node:
    """A chain, a wallet, and the operations the HTTP layer exposes.

    The wallet attribute is called `faucet` for historical reasons (before the genesis was
    burned it was the wallet the disbursement grew out of); it is not a faucet service. The
    optional testnet faucet, if `faucet.json` enables one, is `testnet_faucet`
    (`radix_testnet/faucet.py`, PLAN A-6) and pays from its own funded source.
    """

    def __init__(
        self,
        chain: Chain | None = None,
        faucet: Wallet | None = None,
        data_dir: Path | None = None,
        persist: bool = True,
        config: dict | None = None,
        peers: list[str] | None = None,
        seeds: list[str] | None = None,
        dns_seeds: list[str] | None = None,
        node_key=None,
        allowed_node_keys=None,
        wallet_passphrase: bytes | None = None,
        wallet_passphrase_file: str | os.PathLike[str] | None = None,
        checkpoint_signers=None,
        checkpoint_threshold: int | None = None,
    ) -> None:
        # PLAN Z-8 follow-up: the launch gate is operational only for mainnet (see check_launch_gate).
        check_launch_gate(requested_network())
        self.parameters = P.parameters()
        self.data_dir = Path(data_dir) if data_dir is not None else store.default_data_dir()
        self.persist = persist
        # PLAN S-8: the storage-degraded state. `_storage_degraded` holds the report dict while
        # a save has failed with ENOSPC (None when healthy); `_storage_lock` serialises the
        # transitions between the node's several writer threads (mine, send, peer block, sync);
        # `_persisted_height` is the tip the file on disk actually holds; `_unannounced_blocks`
        # are blocks applied in memory whose save failed, held so they are announced only once a
        # later save has made them durable. Initialised before anything can call `_persist`.
        self._storage_lock = threading.Lock()
        self._storage_degraded: dict | None = None
        self._storage_recoveries = 0
        self._persisted_height: int | None = None
        self._unannounced_blocks: list = []
        # PLAN O-3 F1: a persisted node's data directory holds `node.key` and
        # `wallet.keystore`. It is created 0700 here, before the first writer (the log below),
        # rather than inheriting 0o777 & ~umask; every standalone writer calls the same helper.
        if self.persist:
            ensure_private_directory(self.data_dir)
        self.config = dict(config) if config is not None else store.load_config(self.data_dir)
        # PLAN A-1: the versioned RPC's deployment settings (bearer token, TLS). A malformed
        # `rpc.json` refuses to start here, before any chain or wallet work, for the same reason
        # a corrupt chain file does: silently running without the security setting is worse.
        self.rpc = RpcConfig.load(self.data_dir)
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

        # The loaded ledger must be the one the tip COMMITTED to. `load_chain` parses and rebuilds; it
        # cannot know whether the state it produced matches the commitment in the last block's header.
        # A file that is syntactically valid but describes a different ledger -- via a partial restore, a
        # copy from another data directory, or rolling the file back on its own -- would otherwise load
        # silently and then be written back by `_persist`, making the corruption permanent.
        #
        # This is the same check `scripts/chain_tool.py check` performs, deliberately: an operator should
        # not need a separate tool to be told their node is holding a ledger no peer will accept.
        if self.chain.blocks and self.chain.tip.state_root:
            computed = self.chain.state_root()
            if computed != self.chain.tip.state_root:
                raise StateError(
                    f"{state} loaded, but its ledger does not match the state root its own last block "
                    f"committed to (committed {self.chain.tip.state_root.hex()[:16]}..., computed "
                    f"{computed.hex()[:16]}...). That file is from another chain, was partially "
                    "restored, or was altered. Move it aside to start a new chain, or restore a backup; "
                    "the file is left untouched."
                )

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
        #: Transaction ids already seen, so relay does not loop. Keyed by a hash of
        #: the wire payload rather than by the id `chain.submit` returns, because the
        #: loop has to be broken BEFORE submitting: a second submission of the same
        #: transaction is an error, and an error reply per relay hop is noise.
        #:
        #: Bounded (PLAN N-5): the old plain set grew with every distinct id a peer sent.
        #: The window holds recent history; an evicted id is re-read once and then refused by
        #: the ledger as a double spend or admitted idempotently, never applied twice.
        self.seen_txs: _BoundedSet = _BoundedSet(SEEN_TXS_MAX)
        #: Block hashes already accepted/announced, so a block is fetched once and relayed
        #: once (PLAN N-5). Seeded below from this chain's own tip region, so a restarted or
        #: chain-synced node does not re-fetch blocks it already has.
        self.seen_blocks: _BoundedSet = _BoundedSet(SEEN_BLOCKS_MAX)
        #: Block hashes already announced before verification (PLAN N-5, `OPTIMISTIC_BLOCK_RELAY`), so the
        #: verification worker does not announce the same block a second time and a failed verification can
        #: find out whether it had already been relayed.
        self.optimistically_relayed: _BoundedSet = _BoundedSet(OPTIMISTIC_RELAY_MAX)
        #: PLAN N-11: `hello` reports the chain's cumulative work, and `Chain.cumulative_work`
        #: walks (and slices) every block. That was O(chain) CPU **and an O(chain) list
        #: allocation per peer message** -- a peer could ask `hello` at the message-rate limit
        #: and make a long-chain node sum its whole chain dozens of times a second. The answer
        #: only changes when the tip changes, so it is cached under ``(height, tip hash)``:
        #: no chain reference is held, no invalidation hook is needed, and a reorg to a
        #: different tip for the same height misses the cache.
        self._cumulative_work_cache: tuple[int, bytes, int] | None = None
        #: Node-wide budget over serving inventory (`getdata`), in BYTES over a window whose
        #: burst/interval ratio is the byte rate (PLAN N-8): 8 MiB burst, 2 MiB/s refill.
        self.peer_data_budget = _TokenBucket(
            PEER_DATA_BURST_BYTES, PEER_DATA_BURST_BYTES / PEER_DATA_RATE_BYTES
        )
        #: A budget over REAL proof verifications triggered by a PEER (AUDIT-3 H-2, extended by
        #: N-8): the node-wide cap on verification work, in transactions-equivalent units. This
        #: node's own sends and the local HTTP API are not limited -- the policy is about remote
        #: work.
        self.peer_verify_budget = _TokenBucket(PEER_VERIFY_BURST, PEER_VERIFY_INTERVAL)
        #: A budget over inbound message COUNT, node-wide (PLAN N-8). The protocol caps in
        #: `p2p.py` bound each message's size; this bounds how many one flood can make the node
        #: process, before any parsing or hashing.
        self.node_message_budget = _TokenBucket(NODE_MESSAGE_BURST, NODE_MESSAGE_INTERVAL)
        #: Per-peer budgets and accounting (verification units, inventory bytes, message count,
        #: CPU ms, refusal streak). Bounded: one entry per peer key, oldest-first eviction.
        self.peer_budgets = _PeerBudgets()
        #: PLAN N-7: identity-based consequences, the half N-8 deliberately did not have.
        #:
        #: `peer_scoring` accumulates misbehaviour points against an authenticated node key and
        #: bans at `p2p.PEER_SCORE_BAN_THRESHOLD`; `ban_store` is the persisted list of bans
        #: (bounded, versioned, atomically written, fixed duration) so a restart does not lift
        #: one; `inbound_budget` is the node-wide in-flight inbound byte reservation that closes
        #: N-11's stated "64 connections x 64 MiB aggregate" gap. The scoring rules and who
        #: controls the evidence for each are in `p2p` next to the weights and in
        #: `docs/N-7-PEER-SCORING.md`.
        self.ban_store = p2p.BanStore.load(
            self.data_dir, persist=self.persist, log=self.log
        )
        self.peer_scoring = p2p.PeerScoring(self.ban_store, log=self.log)
        self.inbound_budget = p2p.InboundByteBudget(log=self.log)
        #: The listener, when `serve()`/`app.py` starts one. `status()` reports its live limits
        #: and counters when it exists; `None` simply means this process is not listening.
        self.p2p_server = None
        #: The pending maps close the race between "not seen yet" and "queued": two peers
        #: offering the same block/transaction at the same time share ONE queued job instead of
        #: queueing it twice, and the duplicate is answered from the job's result.
        self._pending_lock = threading.Lock()
        self._pending_blocks: dict[str, object] = {}
        self._pending_txs: dict[str, object] = {}
        #: The verification queue: the ONLY thread that applies a peer block or admits a peer
        #: transaction, in arrival order. Bounded by count, bytes and per-peer in-flight items.
        self.verify_queue = p2p.WorkQueue(
            self._run_verification,
            name="verify",
            capacity=VERIFY_QUEUE_MAX,
            byte_capacity=VERIFY_QUEUE_MAX_BYTES,
            max_per_peer=VERIFY_MAX_PER_PEER,
            workers=1,
            log=self.log,
        )
        #: Relay queues: bounded, best-effort, non-blocking for the caller. Blocks and
        #: transactions are separate so mempool chatter cannot delay consensus-critical
        #: propagation.
        self.block_relay_queue = p2p.WorkQueue(
            self._run_relay_job,
            name="block-relay",
            capacity=BLOCK_RELAY_QUEUE_MAX,
            workers=BLOCK_RELAY_WORKERS,
            log=self.log,
        )
        self.tx_relay_queue = p2p.WorkQueue(
            self._run_relay_job,
            name="tx-relay",
            capacity=TX_RELAY_QUEUE_MAX,
            workers=TX_RELAY_WORKERS,
            log=self.log,
        )
        #: A snapshot of our own state, refreshed every CHECKPOINT_INTERVAL blocks, so
        #: a sync that shares our prefix can replay from here instead of from genesis.
        #:
        #: PLAN N-10: the snapshot is signed with this node's p2p key when the key is in the
        #: configured checkpoint signer set, and persisted beside the chain, so a peer can be
        #: served a verifiable checkpoint and a restarted node does not lose its accelerator.
        #:
        #: PLAN N-11: this is the one whole-ledger object the node keeps in memory, so it is
        #: bounded by `p2p.CHECKPOINT_MAX_BYTES` -- the same bound that decides whether a peer
        #: can be served it at all. A snapshot above that bound is not taken (the previous one
        #: stays), and a larger file on disk is not loaded. `_checkpoint_bytes` is the encoded
        #: size, learned while streaming the file to disk, so neither the serving path nor the
        #: log path has to materialise the document to measure it.
        self._checkpoint: dict | None = None
        self._checkpoint_bytes: int | None = None
        #: Why the last refresh was skipped, when it was: reported in `status()` so an operator
        #: can see that a big ledger keeps an older checkpoint on purpose (N-11).
        self._checkpoint_skip_reason: str | None = None
        #: PLAN N-10 / S-7: the policy that makes a snapshotted state adoptable. A configured
        #: signer set means "a snapshot must be signed by these keys"; unset means "a peer's
        #: snapshot is never adopted" (an unsigned snapshot is a claim this node cannot check).
        self.checkpoint_signers = frozenset()
        self.checkpoint_threshold: int | None = None
        self._configure_checkpoint_policy(checkpoint_signers, checkpoint_threshold)
        self._checkpoint = self._load_checkpoint()
        # PLAN W-3: the wallet passphrase is held in memory only for the unlock/create/migration
        # that needs it and is never written anywhere. `wallet_passphrase_source` is reported in
        # /api/status (and warned about on stderr) so an operator can see when the unattended,
        # less-safe source is in use.
        self._wallet_passphrase = wallet_passphrase
        self._wallet_passphrase_file = wallet_passphrase_file
        self.wallet_passphrase_source: str | None = (
            "provided" if wallet_passphrase is not None else None
        )
        self.wallet_created = False
        if faucet is not None:
            self.faucet = faucet
            self.wallet_passphrase_source = "external"
        else:
            self.faucet, self.wallet_created = self._load_or_create_wallet()
        if not self.chain.blocks:
            # The allocation is a protocol constant, not a property of this node's
            # wallet, so two independently started nodes agree on block zero. One note
            # holding the whole balance: identical outputs would collapse into a single
            # UTXO and silently shrink the supply.
            self.chain.genesis(P.genesis_allocations(self.parameters))

        # PLAN S-8: the height the on-disk state describes. A brand-new data directory has no
        # state file yet, so `None` is the honest value until the startup `_persist()` below
        # writes one; a loaded chain already has one. `_note_save_succeeded` keeps it current.
        self._persisted_height = (
            self.chain.height
            if self.persist and (self.data_dir / store.STATE_FILE).exists()
            else None
        )

        # PLAN X-2 (LOCAL genesis identity). `sync_from` refuses a PEER whose genesis differs; this is
        # the same rule for the chain this node loaded or just derived, with no peer involved. A node
        # on the wrong network otherwise has no way to notice until it meets a peer -- by which time it
        # may have mined and told its operator it is healthy. The check runs AFTER a loaded chain or a
        # fresh genesis exists and BEFORE `_persist()` can write anything, so refusing leaves the data
        # directory untouched.
        configured = os.environ.get(EXPECTED_GENESIS_ENV)
        expected = (configured or "").strip().lower()
        found = self.chain.blocks[0].block_hash().hex()
        if configured is not None and not expected:
            raise StateError(
                f"{EXPECTED_GENESIS_ENV} is set but empty; it must be the 64-character hex genesis "
                "hash this node expects, or be unset. An empty value is a configuration error, not "
                "'no check'."
            )
        if expected:
            if len(expected) != 64 or any(c not in "0123456789abcdef" for c in expected):
                raise StateError(
                    f"{EXPECTED_GENESIS_ENV} must be a 64-character hex genesis hash; got {expected!r}"
                )
            if expected != found:
                raise StateError(
                    f"genesis hash {found} does not match {EXPECTED_GENESIS_ENV}={expected}: this "
                    "chain is anchored to a different genesis (a different seed, genesis version, "
                    "protocol version or allocation), so this node would run on a different network. "
                    "Refusing to start. Compare against docs/GENESIS-HASH.md; unset the variable only "
                    "if you intend to run that other chain."
                )
        self.log.event("genesis.identity", genesis=found, expected=expected or None)
        self.faucet.scan(self.chain)
        # PLAN N-5: seed the dedup window from the chain this node already has (a fresh chain is
        # just genesis). After this point the tip region counts as "seen", so the first peer
        # announcement does not make a restarted node re-fetch and re-index blocks it persisted.
        self._note_chain_tail()
        self.lock = threading.Lock()
        self.addressbook = store.load_address_book(self.data_dir)
        self.settings = store.load_settings(self.data_dir)
        # PLAN N-6: the persisted peer store and the operator seed configuration.
        #
        # The store is a bounded cache of ADDRESSES with liveness, not a second `peers`
        # list: `peers` stays the set of addresses this node will dial, and the store is
        # what lets that set survive a restart and stay bucket-diverse. Loaded here so a
        # restart dials the peers it already knows instead of asking DNS again -- the
        # centralisation pressure the plan names.
        self.peer_store = p2p.PeerStore.load(
            self.data_dir, persist=self.persist, log=self.log
        )
        try:
            self.seed_config = p2p.SeedConfig.load(
                self.data_dir, static=seeds, dns=dns_seeds
            )
        except p2p.PeerError as error:
            raise StateError(
                f"the peer discovery configuration is unusable: {error}. Fix the seed "
                f"list ({p2p.SEEDS_FILE}, {p2p.SEED_STATIC_ENV} / "
                f"{p2p.SEED_DNS_ENV}) and start again."
            ) from None
        # Operator-supplied peers are the trust anchor of discovery: they are recorded as
        # such before anything learned is considered, and persisted peers that answered
        # before are restored into the dial set.
        self._adopt_configured_peers()
        self._restore_persisted_peers()
        self._save_peer_store()
        self.log.event(
            "peers.ready",
            configured=list(self.peers),
            addresses=len(self.peer_store),
            persisted=self.persist,
            seeds=self.seed_config.describe(),
        )
        # PLAN O-4: the monitoring inputs. `peer_heights` is the bounded table of heights
        # peers advertised in `hello` (the node did not keep them before O-4, so tip lag had
        # no input); `metrics_sampler` caches the two quantities that are not free to read --
        # the data-directory walk and the mempool's canonical byte size -- with the staleness
        # bounds documented in `radix_testnet/metrics.py`.
        self.peer_heights = MON.PeerHeightTable()
        self.metrics_sampler = MON.MetricsSampler()
        if self.persist:
            store.save_config(self.data_dir, self.config)
        self._persist()
        self.log.event(
            "chain.ready",
            height=self.chain.height,
            outputs=len(self.chain.outputs),
            pool=len(self.chain.pool),
        )
        # PLAN A-6: the testnet faucet, if and only if `faucet.json` turns it on. It is built
        # AFTER the chain and the wallet because it reads both, and a refusal here (a mainnet
        # build, a missing source phrase, a corrupt budget file) is a startup refusal: a faucet
        # running with half a policy is worse than a node that says why it will not start.
        self.testnet_faucet: F.Faucet | None = None
        try:
            self.testnet_faucet = F.for_node(self)
        except (F.FaucetError, F.FaucetRefused) as error:
            raise StateError(f"the testnet faucet is misconfigured: {error}") from None
        if self.testnet_faucet is not None:
            self.log.event(
                "faucet.enabled",
                level="warn",
                route=F.FAUCET_ROUTE,
                network=F.current_network(),
                policy=self.testnet_faucet.config.describe(),
                warning="TESTNET ONLY - a faucet is a chain-funding primitive",
            )
        # PLAN A-7: the merchant indexer and webhooks, if and only if `webhooks.json` turns them
        # on. Built after the chain and wallet because a watched wallet account needs its viewing
        # key, and a refused configuration (no signature, a broken watch key, a corrupt outbox) is
        # a startup refusal for the same reason the faucet's is: an indexer with half its policy
        # is invisible from the outside until a deposit is missed.
        self.webhooks: WH.Webhooks | None = None
        try:
            self.webhooks = WH.for_node(self)
        except WH.WebhookError as error:
            raise StateError(f"the webhook indexer is misconfigured: {error}") from None
        if self.webhooks is not None:
            self.log.event(
                "webhooks.enabled",
                consumer=self.webhooks.config.describe()["consumer"],
                watched=len(self.webhooks.watched),
                finality_depth=C.FINALITY_DEPTH,
                warning=(
                    "TESTNET ONLY. Events are signed with the configured secret; 'final' is "
                    "weak subjectivity after FINALITY_DEPTH blocks, not proof-of-work finality, "
                    "and amounts are public on chain (docs/WEBHOOKS.md)."
                ),
            )

    def _wallet_password(self, *, confirm: bool, action: str) -> bytes:
        """Resolve the wallet passphrase for one create/unlock/migrate operation (PLAN W-3).

        C-10 M5: whatever came from the constructor is **consumed**, not retained. The node needs the
        passphrase once, at unlock; holding it for the process lifetime puts it in every crash dump and
        debugger attach for no benefit. The file path is kept (it is not secret), the value is not.
        """
        passphrase, source = resolve_wallet_passphrase(
            provided=self._wallet_passphrase,
            passphrase_file=self._wallet_passphrase_file,
            confirm=confirm,
            action=action,
            log=self.log,
        )
        self.wallet_passphrase_source = source
        self._wallet_passphrase = None
        return passphrase

    def _load_or_create_wallet(self) -> tuple[Wallet, bool]:
        """The node's wallet: an encrypted keystore, a plaintext migration, or a new wallet.

        PLAN W-3. In priority order:

        1. `wallet.keystore` exists: unlock it and use it. A wrong passphrase or damage is an
           error -- the file is not modified and **no new wallet is created**, because a fresh
           wallet beside an existing chain silently orphans every coin on it.
        2. `wallet.keystore` is missing but `wallet.mnemonic` exists: migrate it (encrypt,
           verify the new file, then remove the plaintext one). If both exist they must hold the
           same phrase (an interrupted migration); otherwise the node refuses to choose.
        3. Neither exists but a chain does: refuse. The chain's outputs belong to keys derived
           from the missing phrase.
        4. Nothing exists: create the protocol's genesis wallet, encrypted under a passphrase.

        A wallet that does not match the chain is worse than no wallet: every output on the chain
        would belong to keys nobody holds. So every ambiguous or unreadable state is a refusal.
        """
        params = self.parameters
        if not self.persist:
            # Default to the protocol's genesis wallet, not a random one: a random
            # wallet gives every node a different allocation, therefore a different
            # genesis, therefore a different chain.
            self.wallet_passphrase_source = "not-needed"
            return P.genesis_wallet(params), True

        keystore = self.data_dir / WALLET_KEYSTORE_FILE
        legacy = self.data_dir / WALLET_FILE
        state_exists = (self.data_dir / store.STATE_FILE).exists()

        if keystore.exists():
            phrase = self._unlock_keystore(keystore)
            if legacy.exists():
                phrase = self._reconcile_keystore_and_plaintext(keystore, legacy, phrase)
            return self._wallet_from_text(phrase), False

        if legacy.exists():
            phrase = self._migrate_plaintext_wallet(keystore, legacy)
            return self._wallet_from_text(phrase), False

        if state_exists:
            raise StateError(
                f"{keystore} and {legacy} are both missing but a chain exists. The chain's "
                "outputs belong to keys derived from the wallet phrase; starting a new wallet "
                "would orphan them. Restore the encrypted keystore (or the plaintext phrase) "
                "or remove the chain deliberately."
            )

        # The protocol's genesis wallet, not a random one: a random wallet gives
        # every node a different allocation and therefore a different chain, which
        # is exactly what the genesis constant exists to prevent.
        wallet = P.genesis_wallet(params)
        self._create_keystore(wallet, keystore)
        return wallet, True

    def _wallet_from_text(self, text: str) -> Wallet:
        """Parse canonical wallet text (phrase + derivation marker) and derive the wallet.

        The keystore and the migration source both hold the wallet *file* text, so the derivation
        version recorded beside the phrase is honoured instead of assuming this build's version.
        The phrase alone cannot say which derivation produced the seed, and a wrong assumption
        opens a different, empty wallet rather than refusing.
        """
        try:
            phrase, version = M.split_wallet_file(text)
            return Wallet.from_mnemonic(
                phrase, self.parameters, version or M.DERIVATION_VERSION
            )
        except Exception as error:  # noqa: BLE001 - every failure is a refusal here
            raise StateError(
                f"the wallet file could not be loaded as a wallet ({error}). The wallet file "
                "was left untouched; restore the correct phrase or the keystore."
            ) from None

    def _unlock_keystore(self, path: Path) -> str:
        """Unlock the encrypted wallet or refuse; the file is never modified on failure."""
        password = self._wallet_password(confirm=False, action="unlock the encrypted wallet")
        try:
            phrase = read_wallet_keystore(self.data_dir, password)
        except (KeystoreError, OSError) as error:
            raise StateError(
                f"{path} could not be unlocked ({error}). The file was NOT modified and NO new "
                "wallet was created: a fresh wallet beside an existing chain would orphan its "
                "outputs. Check the passphrase; if it is lost, the wallet is lost -- restore its "
                "recovery phrase with `wallet --restore` if you have it."
            ) from None
        self.log.event("wallet.keystore_unlocked", path=str(path))
        return phrase

    def _reconcile_keystore_and_plaintext(
        self, keystore: Path, legacy: Path, phrase: str
    ) -> str:
        """Both files exist: finish an interrupted migration, or refuse if they disagree."""
        try:
            plaintext = read_plaintext_wallet(self.data_dir)
        except KeystoreError as error:
            raise StateError(
                f"both {keystore} and {legacy} exist and the plaintext file could not be read "
                f"({error}). Refusing to choose a wallet automatically; both files are left "
                "untouched."
            ) from None
        if plaintext != phrase:
            raise StateError(
                f"{keystore} and {legacy} both exist but hold different wallet phrases. "
                "Refusing to choose one automatically: that choice could orphan the coins on "
                "this chain. Verify the keystore (start the node with only the keystore, or "
                "restore from the phrase you trust), then move the file you do not trust aside."
            )
        # The keystore is verified and holds the same phrase: the migration was interrupted
        # between "keystore verified" and "plaintext removed", so finish it.
        try:
            remove_plaintext_wallet(self.data_dir)
        except KeystoreError as error:
            raise StateError(
                f"{keystore} is verified and holds the same phrase as {legacy}, which could not "
                f"be removed ({error}). Remove the plaintext file yourself: leaving it behind "
                "defeats the encryption."
            ) from None
        self.log.event(
            "wallet.migration_completed", keystore=str(keystore), plaintext_removed=True
        )
        return phrase

    def _migrate_plaintext_wallet(self, keystore: Path, legacy: Path) -> str:
        """Encrypt a legacy `wallet.mnemonic`; the plaintext is removed only after verification."""
        # Validate the plaintext phrase before asking for a passphrase: a corrupt file is a
        # refusal, and making the operator type a new passphrase first would suggest the
        # migration had started.
        try:
            read_plaintext_wallet(self.data_dir)
        except KeystoreError as error:
            raise StateError(
                f"{legacy} could not be read as a wallet phrase ({error}). The plaintext file "
                "is left untouched and the node will not start; move it aside only if you "
                "accept losing this wallet, or restore the phrase with `wallet --restore`."
            ) from None
        password = self._wallet_password(
            confirm=True, action="encrypt the existing plaintext wallet"
        )
        try:
            phrase = migrate_plaintext_wallet(self.data_dir, password)
        except (KeystoreError, OSError) as error:
            raise StateError(
                f"the plaintext wallet at {legacy} could not be migrated to {keystore} "
                f"({error}). The plaintext file is left in place and the node will not start: "
                "a wallet that looks protected while a plaintext copy remains would be worse "
                "than no migration."
            ) from None
        self.log.event(
            "wallet.migrated",
            keystore=str(keystore),
            plaintext_removed=True,
        )
        return phrase

    def _create_keystore(self, wallet: Wallet, keystore: Path) -> None:
        """Create the encrypted wallet file for a fresh wallet; never fall back to plaintext."""
        password = self._wallet_password(confirm=True, action="create a new wallet")
        if not wallet.phrase:  # pragma: no cover - the genesis wallet always has a phrase
            raise StateError(
                "refusing to create a wallet with no recovery phrase: the encrypted keystore "
                "would hold nothing that can restore it"
            )
        wallet_text = M.format_wallet_file(wallet.phrase, wallet.version)
        try:
            write_wallet_keystore(self.data_dir, wallet_text, password)
        except (KeystoreError, OSError) as error:
            raise StateError(
                f"the encrypted wallet could not be created at {keystore} ({error}); refusing "
                "to start with an unprotected wallet."
            ) from None
        self.log.event(
            "wallet.keystore_created", path=str(keystore), fingerprint=wallet.fingerprint
        )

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

    # ------------------------------------------------- gossip inventory (PLAN N-5)
    def _remember_block(self, block) -> None:
        """Record an accepted/announced block and its transaction ids in the bounded dedup window.

        A block arriving twice must not be fetched twice or applied twice, and its transactions
        must not be pulled back out of a peer once they are confirmed. Both facts are kept as
        hex strings (the wire form), in the two `_BoundedSet`s whose caps are the memory bound.
        """
        from . import chain as C

        self.seen_blocks.add(block.block_hash().hex())
        for payload in block.transactions:
            self.seen_txs.add(C.transaction_id(payload).hex())

    def _note_chain_tail(self) -> None:
        """Seed the dedup window from our own chain's recent tip region.

        Called at startup and after a chain adoption. The bound is `SEEN_BLOCKS_SEED` blocks
        plus their transactions, so this never becomes a second copy of the chain: blocks below
        the window are simply not deduplicated by hash any more, and a peer re-announcing one
        costs a bounded re-fetch that `Chain.append` refuses as a height mismatch.
        """
        for block in self.chain.blocks[-SEEN_BLOCKS_SEED:]:
            if block is None:  # a state-only checkpoint has no block history to seed from
                continue
            self._remember_block(block)

    def _knows_block(self, block_hash_hex: str) -> bool:
        """Whether this node has already accepted/announced the block (bounded window)."""
        return block_hash_hex in self.seen_blocks

    def _cumulative_work(self) -> int:
        """The chain's cumulative work, cached by ``(height, tip hash)`` (PLAN N-11).

        `hello` is a **peer-triggerable, tiny message**, and `Chain.cumulative_work()` sums
        every block and slices the whole block list to do it: at one year of chain that is an
        O(chain) allocation and hundreds of thousands of big-integer divisions per message.
        The answer is a pure function of the chain's tip, so caching it removes the leverage a
        peer had without changing the value. The cache holds no chain reference and needs no
        invalidation: both key components move on any append, and a same-height reorg moves
        the tip hash. `sync_from` still measures the delivered work itself.
        """
        chain = self.chain
        tip = chain.tip.block_hash()
        key = (chain.height, tip)
        cached = self._cumulative_work_cache
        if cached is not None and cached[0] == key[0] and cached[1] == key[1]:
            return cached[2]
        work = chain.cumulative_work()
        self._cumulative_work_cache = (chain.height, tip, work)
        return work

    def _knows_tx(self, txid: bytes) -> bool:
        """Whether this node already has this transaction pending or has seen it recently."""
        return txid in self.chain.mempool or txid.hex() in self.seen_txs

    def _remember_block_if_ours(self, block) -> None:
        """Record a block only when it is this node's tip, so a stray block is not claimed."""
        if self.chain.blocks and self.chain.tip.block_hash() == block.block_hash():
            self._remember_block(block)

    def _wanted_inventory(self, block_hashes: list[bytes], txids: list[bytes]) -> tuple[list[str], list[str]]:
        """The part of an announcement this node lacks, capped for one `getdata` request.

        Pure lookups plus two bounded lists: an announcement of the maximum size (64 hashes and
        256 ids) costs a fixed number of set/dict probes and at most `GETDATA_MAX_BLOCKS` +
        `GETDATA_MAX_TXS` names in the reply. No state is kept between the announcement and the
        body a peer may or may not send, which is why an announcement without a body cannot hang
        this node.
        """
        from . import p2p

        wanted_blocks: list[str] = []
        asked: set[str] = set()
        for raw in block_hashes:
            name = raw.hex()
            if name in asked or self._knows_block(name):
                continue
            asked.add(name)
            wanted_blocks.append(name)
            if len(wanted_blocks) >= p2p.GETDATA_MAX_BLOCKS:
                break
        wanted_txs: list[str] = []
        asked = set()
        for raw in txids:
            name = raw.hex()
            if name in asked or self._knows_tx(raw):
                continue
            asked.add(name)
            wanted_txs.append(name)
            if len(wanted_txs) >= p2p.GETDATA_MAX_TXS:
                break
        return wanted_blocks, wanted_txs

    def _serve_transactions(self, txids: list[bytes], peer_label: str = "unknown") -> dict:
        """Answer a `getdata`: the pending transaction bodies we have, bounded by bytes.

        Only the mempool is served, deliberately: a confirmed transaction is already carried by
        the chain a peer can pull with `getchain`, and scanning every block for arbitrary ids
        would be unbounded work for a peer-chosen list. Entries we cannot serve are named in
        `missing` instead of being silently dropped, so the requester can tell "the peer lied"
        from "the peer lost it".

        PLAN N-8: the bound is BYTES, node-wide and per peer, because bytes are what the work
        is proportional to. The old count-of-replies bound (4 per 10 s) made a legitimate
        8-transaction mempool sync take 29 s and a 64-transaction resync ~310 s (F-4 T-2
        missed by 2.6x). The budget is checked against the whole reply BEFORE serialising any
        body: a request too large for the remaining budget is answered as a throttle, not
        served piecemeal, so one peer cannot use a big request to jump the queue.
        """
        from . import chain as C
        from . import p2p

        bodies: list[dict] = []
        missing: list[str] = []
        total = 0
        with self.lock:
            for raw in txids:
                payload = self.chain.mempool.get(raw)
                if payload is None:
                    missing.append(raw.hex())
                    continue
                size = len(C.canonical_payload(payload))
                if total + size > p2p.GETDATA_MAX_BYTES:
                    missing.append(raw.hex())
                    continue
                bodies.append(payload)
                total += size
        ledger = self.peer_budgets.get(peer_label)
        if not self.peer_data_budget.take(total) or not ledger.data.take(total):
            self.log.event(
                "p2p.getdata_throttled", level="warn", peer=peer_label,
                bytes=total, missing=len(missing),
                reason=(
                    f"inventory byte budget exhausted (node-wide "
                    f"{PEER_DATA_RATE_BYTES / (1024 * 1024):g} MiB/s, per-peer "
                    f"{PEER_DATA_PER_PEER_RATE_BYTES / (1024 * 1024):g} MiB/s); retry shortly"
                ),
            )
            return {
                "type": "error",
                "reason": (
                    "this node is already serving as much inventory as it will right now; "
                    "retry shortly"
                ),
            }
        return {"type": "data", "txs": bodies, "missing": missing}

    def _serve_blocks(self, heights: list[int], peer_label: str = "unknown") -> dict:
        """Answer a `getdata` block-body pull: the blocks we have at those heights.

        PLAN N-10's sync pull. Bounded three ways before anything is serialised far past the
        cap: the caller already capped the entry count (`p2p.decode_block_pull`), this method
        refuses a request that is too large for the remaining N-8 serving byte budget (node-wide
        and per peer), and the reply is capped at `p2p.GETDATA_MAX_BYTES` of body bytes --
        heights it cannot fit are named `missing` so the requester asks for them in the next
        round rather than being silently dropped. (`GETDATA_MAX_BYTES` is measured on the
        decoded size; the JSON wire can be up to ~2x that for an empty block because the 2,048-
        byte coinbase key is hex, so a reply is at most ~8 MiB -- half of PLAN N-11's 16 MiB
        per-session-frame bound, which is where every outbound message is capped, and bounded
        regardless of chain length.) Heights beyond this chain are `missing` too: a peer cannot
        tell "this node is behind" from "the chain ended" except by the height.

        Being a pull this node did not initiate, it is still charged to the SAME serving budget
        as any other inventory (that is what stops a peer using a pull to skip the queue), and
        it is not counted as verification work: the requester does the proof work.
        """
        from . import chain as C
        from . import p2p

        bodies: list[dict] = []
        missing: list[int] = []
        total = 0
        selected: list = []
        with self.lock:
            height = self.chain.height
            for wanted in heights:
                if wanted > height:
                    missing.append(wanted)
                    continue
                block = self.chain.blocks[wanted]
                if block is None:  # state-only history has no bodies below its tip
                    missing.append(wanted)
                    continue
                # Size it BEFORE serialising the wire form: `block_byte_size` is the decoded
                # size, a close proxy for the JSON reply, and the loop stops paying for bodies
                # once the reply cap is reached instead of serialising all of a peer-sized list.
                size = C.block_byte_size(block)
                if total + size > p2p.GETDATA_MAX_BYTES:
                    missing.append(wanted)
                    continue
                selected.append(block)
                total += size
        if total:
            bodies = [block.to_wire() for block in selected]
        if total == 0:
            # Nothing to charge and nothing to serve: return the shape rather than an error so
            # the requester sees `missing` (a peer that is behind gets `missing`, not a refusal).
            return {"type": "data", "blocks": [], "missing": missing}
        ledger = self.peer_budgets.get(peer_label)
        if not self.peer_data_budget.take(total) or not ledger.data.take(total):
            self.log.event(
                "p2p.getdata_throttled", level="warn", peer=peer_label,
                bytes=total, missing=len(missing),
                reason=(
                    f"inventory byte budget exhausted (node-wide "
                    f"{PEER_DATA_RATE_BYTES / (1024 * 1024):g} MiB/s, per-peer "
                    f"{PEER_DATA_PER_PEER_RATE_BYTES / (1024 * 1024):g} MiB/s); retry shortly"
                ),
            )
            raise p2p.PeerError(
                "this node is already serving as much inventory as it will right now; "
                "retry shortly"
            )
        return {"type": "data", "blocks": bodies, "missing": missing}

    # ---------------------------------- verification queue and work budgets (PLAN N-8)
    def _peer_refusal(self, peer_label: str, reason: str) -> None:
        """Count a hard refusal against a peer; escalate to `PeerAbuse` on a flood.

        Called only when work was refused BEFORE a real verification started. A single refusal
        is backpressure and is answered with an error frame; `PEER_REFUSAL_LIMIT` in a row is
        a flood, and the transport is told to close the session (the exception carries the
        reason, which the sender sees as one last encrypted refusal).
        """
        from . import p2p

        streak = self.peer_budgets.note_refusal(peer_label)
        if streak >= PEER_REFUSAL_LIMIT:
            self.log.event(
                "p2p.peer_abuse", level="warn", peer=peer_label, refusals=streak, reason=reason,
            )
            raise p2p.PeerAbuse(
                f"refusing the connection: {streak} consecutive messages from this peer were "
                f"refused for lack of verification capacity ({reason}). This is a flood, not a "
                "burst; retry later or lower your send rate"
            )

    def _charge_verification(
        self, peer_label: str, units: float, *, per_peer: bool = True
    ) -> tuple[dict | None, bool]:
        """Charge the node-wide and (optionally) per-peer budgets before queueing work.

        Returns ``(None, per_peer)`` when the work may proceed, or ``(error_reply, per_peer)``
        when it may not. The unit is one transaction-equivalent proof; a block costs one unit
        per transaction because F-4 measured append cost as linear in proofs. The node-wide
        bucket is the CPU cap; the per-peer bucket is fairness, so one peer cannot consume all
        of it. `per_peer=False` is for work this node asked for itself (`sync_mempool`), where
        the one-peer share would throttle a legitimate resync without protecting anything.

        PLAN N-7: the boolean says whether the refusal is attributable to the peer's OWN
        per-peer share. Only that case may be scored toward a ban (`_note_budget_refusal`);
        a node-wide refusal can be caused by other peers' load and is never ban evidence.
        """
        ledger = self.peer_budgets.get(peer_label)
        # Charge per peer first: a refusal must not burn the node-wide budget that an honest
        # peer behind the flood could still use.
        if per_peer and not ledger.verify.take(units):
            self.log.event(
                "p2p.verify_throttled", level="warn", peer=peer_label, units=units,
                reason=f"per-peer verification budget of {PEER_VERIFY_PER_PEER_BURST} units "
                       f"per {PEER_VERIFY_PER_PEER_INTERVAL:g}s is exhausted",
            )
            return {
                "type": "error",
                "reason": (
                    "this peer is already having as much verified as one peer is allowed; "
                    "retry shortly"
                ),
            }, bool(per_peer)
        # Node-wide: consume in single-unit `take()` calls so a monkeypatched bucket (tests and
        # F-3's counterfactual) that replaces `take` keeps working, and so a block's charge is
        # all-or-nothing only up to what remains (conservative on refusal).
        charged = 0
        while charged < units:
            if not self.peer_verify_budget.take():
                # A token bucket cannot be refunded, so this refuses conservatively: the peer
                # lost its per-peer tokens for work the node cannot start. It refills.
                self.log.event(
                    "tx.throttled", level="warn", route="relay", peer=peer_label,
                    reason=f"node-wide verification budget of {PEER_VERIFY_BURST} units per "
                           f"{PEER_VERIFY_INTERVAL:g}s is exhausted",
                )
                return {
                    "type": "error",
                    "reason": (
                        "this node is already verifying as many relayed transactions as it "
                        "will; retry shortly"
                    ),
                }, False
            charged += 1
        return None, bool(per_peer)

    def _run_verification(self, job) -> dict:
        """The verification queue's worker: the only thread that applies peer state.

        Ordering and safety live here. A peer block is appended with
        ``verify_transactions=True`` and a peer transaction is admitted through the same
        `_admit_transaction_locked` the operator's path uses; **the relay is enqueued only
        after that succeeds**, inside this function, so the node can never forward an item it
        refused. Nothing that arrives from a peer is relayed by the thread that received it.
        """
        if job.kind == "block":
            return self._verify_block_work(job)
        if job.kind == "tx":
            return self._verify_tx_work(job)
        raise ValueError(f"unknown verification job kind {job.kind!r}")

    def _verify_block_work(self, job) -> dict:
        """Verify, append, persist and only then relay one peer block (PLAN N-8, S-8).

        PLAN S-8 changes two things here. A block that arrives while the node is already degraded
        is **refused before it is appended** (the retry inside the guard means a fixed disk recovers
        through ordinary peer traffic). If instead THIS block's save fails with ENOSPC, the block
        has already been appended -- the append happens before the save -- so it is kept in memory
        with its delta owed, the answer is a clear "not durable, retry later", and it is NOT
        relayed. It is announced by the first later save that succeeds. Neither case can create a
        fork: this node never builds a block on an unpersisted peer block, because mining is
        refused while degraded.
        """
        from . import chain as C

        block = job.data["block"]
        block_hash_hex = job.data["hash"]
        peer_label = _peer_key(job.peer)
        try:
            # PLAN S-8: refuse peer consensus state while degraded (retries the owed save first,
            # so a fixed disk recovers through ordinary peer traffic).
            self._refuse_write_if_degraded("accepting a peer block")
        except StorageDegradedError as error:
            self.log.event("block.rejected", reason=str(error), peer=peer_label)
            return {"type": "error", "reason": str(error)}
        try:
            with self.lock:
                # Re-check inside the lock: a block may have arrived and been applied by a
                # previous job between this job's cheap check and this point.
                if self._knows_block(block_hash_hex):
                    return {"type": "ok", "height": self.chain.height, "known": True}
                self.chain.append(block, verify_transactions=True)
                self._remember_block(block)
                # PLAN A-7: a peer block this node ACCEPTED is a block the indexer must see, in
                # apply order. Inside the lock, after the append: the scan is cheap local work,
                # and the webhook POST is on another thread.
                self._index_block_for_webhooks(block)
            self._persist()
        except OSError as error:
            if error.errno != errno.ENOSPC:
                # Not a full disk: propagate to the queue worker (which fails the item) rather
                # than hiding a corrupt/unreadable store behind "retry later".
                raise
            self._remember_unannounced_block(block)
            reason = (
                "this node could not persist the block: it is in storage-degraded mode "
                f"({error}). The block is applied in memory, is NOT relayed, and will be "
                "announced if a later save succeeds -- retry later."
            )
            self.log.event(
                "block.storage_degraded",
                level="error",
                height=block.height,
                peer=peer_label,
                reason=str(error),
            )
            return {"type": "error", "reason": reason}
        except (C.ChainError, KeyError, TypeError, ValueError) as error:
            self.log.event("block.rejected", reason=str(error), peer=peer_label)
            # PLAN N-5: if the cheap checks let this block out before verification, this node relayed a block it
            # then refused. That is the accepted cost of relaying before verification, so it is measured and the
            # peer that sent it is scored rather than the event being silent.
            if block_hash_hex in self.optimistically_relayed:
                self.optimistically_relayed.discard(block_hash_hex)
                self.log.event(
                    "block.relayed_before_verification_failed",
                    level="warn",
                    height=getattr(block, "height", None),
                    peer=peer_label,
                    reason=str(error),
                )
                # No ban score here: `note_peer_violation` takes an authenticated 32-byte node key, and this
                # path only has the peer label. A failed proof is not a malformed message either, so scoring
                # it would be either a no-op or the wrong bucket. The event above is the honest record.
            return {"type": "error", "reason": str(error)}
        self.log.event(
            "block.accepted", height=self.chain.height, peer=peer_label,
            hash=block_hash_hex[:16],
        )
        self.peer_budgets.note_admitted(job.peer, max(1, len(block.transactions)))
        # PLAN N-10: keep the sync accelerator current. A peer that joins this node later can
        # start from a signed checkpoint at every CHECKPOINT_INTERVAL boundary instead of
        # replaying the prefix. Best effort and outside the lock (a snapshot is a read).
        self._maybe_refresh_checkpoint()
        # PLAN N-8: reached only after `Chain.append` accepted the block. PLAN N-5 announces a block
        # whose cheap header/work checks passed BEFORE this point, so the one rule left here is "do not
        # announce the same block twice": if the early announcement happened, this node has already said
        # everything about it to its peers.
        if block_hash_hex not in self.optimistically_relayed:
            self.broadcast_block(block)
        return {"type": "ok", "height": self.chain.height}

    def _verify_tx_work(self, job) -> dict:
        """Verify and admit one peer transaction, and only then relay it (PLAN N-8)."""
        peer_label = _peer_key(job.peer)
        try:
            with self.lock:
                short_id = self._admit_transaction_locked(job.data["payload"], route="relay")
        except Exception as error:  # noqa: BLE001 - a peer must not kill the worker
            self.log.event(
                "tx.rejected", reason=str(error), route="relay", peer=peer_label
            )
            return {"type": "error", "reason": str(error)}
        self.peer_budgets.note_admitted(job.peer, 1.0)
        # PLAN N-8 SAFETY: only a transaction this node admitted reaches the relay queue.
        if self.peers:
            self.relay_tx(job.data["payload"])
        return {"type": "ok", "id": short_id}

    def _run_relay_job(self, job):
        """A relay worker: run one `_announce` to one peer and report its outcome."""
        return job.run()

    def _queue_relay(self, queue, peer, run, *, kind: str, label: str = ""):
        """Enqueue one best-effort relay job; None when the bounded queue is full.

        Non-blocking by construction: this is what makes `broadcast_block`/`relay_tx` return
        immediately. Overflow is a DROP, counted and logged, because relaying is best effort
        and blocking the thread that just accepted a block would let one slow peer stall the
        node -- the shipped synchronous depth-first relay's defect (F-4 section 5).
        """
        from . import p2p

        job = p2p.Job(kind=kind, label=label, peer=peer, run=run)
        try:
            queue.submit(job)
        except p2p.QueueFull as error:
            self.log.event(
                "p2p.relay_dropped", level="warn", queue=queue.name, peer=_peer_key(peer),
                label=label, reason=str(error),
            )
            return None
        return job

    def wait_for_relay(self, timeout: float = 60.0) -> bool:
        """Wait until the bounded relay queues are empty (tests and orderly shutdown)."""
        deadline = time.monotonic() + max(0.0, timeout)
        for queue in (self.block_relay_queue, self.tx_relay_queue):
            remaining = deadline - time.monotonic()
            if not queue.wait_idle(max(0.0, remaining)):
                return False
        return True

    def wait_for_verification(self, timeout: float = 60.0) -> bool:
        """Wait until the verification queue is empty (tests and orderly shutdown)."""
        return self.verify_queue.wait_idle(max(0.0, timeout))

    # ---------------------------------------- peer scoring and bans (PLAN N-7)
    def note_peer_violation(self, identity, kind: str, *, detail: str = "") -> dict | None:
        """Record one misbehaviour event against an authenticated peer.

        Returns the ban record when this event crossed the ban threshold (the peer is now
        banned and the ban is persisted), else None. `p2p.Server` calls this for a sealed-frame
        violation it observed; `handle_p2p` calls it for malformed message FIELDS and for a
        peer exhausting its own budget share. Only an authenticated 32-byte node key is ever
        scored -- `p2p.PeerScoring.record` ignores anything else, so an unauthenticated caller
        or a direct in-process `handle_p2p(message)` cannot ban an identity.

        What is deliberately NOT routed here is as important as what is: consensus and
        mempool refusals (a block that does not follow our tip, a proof that fails, a
        double spend) are never scored, because an honest peer on a fork produces exactly
        those. See `docs/N-7-PEER-SCORING.md`.
        """
        return self.peer_scoring.record(identity, kind, detail=detail)

    def peer_identity_allowed(self, identity) -> str | None:
        """The handshake refusal for a banned node key; None when it may connect.

        Called by `p2p.Server` from `handshake_server` after the hello's identity is parsed
        and BEFORE this node signs anything, so a banned key costs one 8 KiB frame read.
        """
        return self.peer_scoring.refusal_reason(identity)

    def clear_peer_ban(self, identity) -> bool:
        """Operator override (PLAN N-7): lift a ban and persist the ban list. True if lifted."""
        return self.peer_scoring.lift(identity)

    def _ban_abuse(self, record) -> "p2p.PeerAbuse":
        """Build the transport-closing exception for a ban that just crossed the threshold."""
        from . import p2p

        remaining = max(0, int(record.get("until", 0) - time.time()))
        return p2p.PeerAbuse(
            f"this node has banned node key {record.get('identity')} for {remaining}s more "
            f"({record.get('reason')}); closing the connection"
        )

    def _note_shape_violation(self, peer_label: str, detail: str) -> None:
        """Score a malformed-message-field violation; raise `PeerAbuse` when it bans.

        The evidence is the message's own fields inside a frame the peer sealed, so a third
        party cannot plant it. Called only for protocol-shape problems, never for consensus
        or policy refusals.
        """
        record = self.peer_scoring.record(peer_label, "message", detail=detail)
        if record is not None:
            raise self._ban_abuse(record)

    def _note_budget_refusal(self, peer_label: str, detail: str) -> None:
        """Score a peer exhausting its OWN per-peer budget share; raise `PeerAbuse` on a ban.

        Deliberately narrower than N-8's refusal streak: node-wide budget exhaustion and a
        globally full queue are caused by other peers too, so those refusals are NOT evidence
        against this peer and are never scored. Only the per-peer share is charged here.
        """
        record = self.peer_scoring.record(peer_label, "budget", detail=detail)
        if record is not None:
            raise self._ban_abuse(record)

    def _shape_error(self, peer_label: str, reason: str) -> dict:
        """Score a malformed-message refusal and return the ordinary error reply."""
        self._note_shape_violation(peer_label, reason)
        return {"type": "error", "reason": reason}

    def allow_peer_message(self, peer) -> str | None:
        """The transport's per-peer MESSAGE-COUNT check (PLAN N-8): None means allowed.

        Called by `p2p.Server` before the message reaches `handle_p2p`, so even a flood of
        cheap messages is bounded before parsing. The peer limit is deliberately generous
        (128 burst, 12.8/s) because an honest retrying mempool sync is chatty; the node-wide
        limit is the backstop for many peers at once. Reaching EITHER limit closes the
        connection: a message-rate violation has no useful partial answer, and keeping the
        socket open would just invite more of the same.

        PLAN N-7 adds the ban check first: a session that was established before the ban
        crossed (or that reconnected while the ban was in force on another connection) is
        closed at the next frame rather than served.
        """
        banned = self.peer_scoring.refusal_reason(peer)
        if banned:
            return banned + "; closing the connection"
        ledger = self.peer_budgets.get(peer)
        if not ledger.messages.take():
            return (
                "message rate exceeded for this peer ("
                f"{PEER_MESSAGE_BURST} per {PEER_MESSAGE_INTERVAL:g}s); closing the connection"
            )
        if not self.node_message_budget.take():
            return (
                "node-wide inbound message rate exceeded; closing the connection. Retry later"
            )
        return None

    @staticmethod
    def _drop_pending(table: dict, key, job, lock) -> None:
        """Remove a completed job from its pending-dedup table (worker-thread callback).

        Holds the same lock the submitter holds while publishing the entry, so the two orders
        (complete-then-publish, publish-then-complete) both leave no stale entry behind.
        """
        with lock:
            if table.get(key) is job:
                table.pop(key, None)

    def _block_is_worth_relaying_before_verification(self, block, block_hash_hex: str) -> bool:
        """PLAN N-5: the cheap half of block validation, used to decide whether to announce early.

        This is deliberately the part that does **not** need the transaction bodies: the hash agrees with the
        announcement, the header links to our current tip, the target is the one the chain requires, the work meets
        it, and the version is one this node knows. Everything expensive (proofs, tags, value classes) happens on the
        verification worker afterwards.
        """
        if not OPTIMISTIC_BLOCK_RELAY:
            return False
        if not self.peers:
            return False
        try:
            from . import chain as C

            C.check_version(block)
            if block.height != self.chain.height + 1:
                return False
            if block.previous != self.chain.anchor:
                return False
            if block.target != self.chain.next_target():
                return False
            if not block.meets_power():
                return False
        except (C.ChainError, AttributeError, TypeError, ValueError):
            # A malformed header is not worth an announcement; the verification path will refuse it by name.
            return False
        return True

    def _accept_peer_block(self, block, block_hash_hex: str, peer_label: str) -> dict:
        """Queue one peer block for verification and wait for the decision (PLAN N-8).

        The cheap checks (shape, hash agreement, already-known) have already run in
        `handle_p2p`. What remains is the expensive decision -- `Chain.append` with every
        transaction verified -- and it runs on the single verification worker so that:

        * chain state is mutated by exactly one thread, in arrival order (the fork rule and the
          height rule are per-chain, so an out-of-order apply would manufacture a refusal for a
          block that is valid);
        * the relay is enqueued by that worker only after the append succeeds, which is the
          safety property N-8 is built around (`_verify_block_work`).

        The caller still WAITS for the outcome, deliberately: the protocol's ``ok`` has always
        meant "applied" and a rejection has always named its reason, and the full suite (and
        the byzantine-peer tests especially) depends on that. N-8's non-blocking property is
        about the RELAY (the downstream flood), not about lying in an acknowledgement. If the
        queue cannot take the item the answer is an immediate, cheap refusal; if two peers
        offer the same block at once they share one job and the second is answered ``known``.
        """
        from . import p2p

        created = False
        with self._pending_lock:
            if self._knows_block(block_hash_hex):
                return {"type": "ok", "height": self.chain.height, "known": True}
            job = self._pending_blocks.get(block_hash_hex)
            if job is None:
                units = max(1, len(block.transactions))
                refusal, per_peer_refusal = self._charge_verification(peer_label, units)
                if refusal is not None:
                    self._peer_refusal(peer_label, "block verification budget exhausted")
                    if per_peer_refusal:
                        self._note_budget_refusal(
                            peer_label, "block verification budget exhausted"
                        )
                    return refusal
                job = p2p.Job(
                    "block",
                    label=block_hash_hex[:16],
                    peer=peer_label,
                    units=units,
                    size=C.block_byte_size(block),
                    data={"block": block, "hash": block_hash_hex},
                    on_complete=lambda done: self._drop_pending(
                        self._pending_blocks, block_hash_hex, done, self._pending_lock
                    ),
                )
                # Publish the pending entry BEFORE the job can run: a worker is free to pop and
                # complete the item the moment `submit` returns, and the completion callback
                # would find nothing to remove. The callback takes the same lock, so the two
                # orders cannot leave a stale entry either.
                self._pending_blocks[block_hash_hex] = job
                try:
                    self.verify_queue.submit(job)
                except p2p.QueueFull as error:
                    self._pending_blocks.pop(block_hash_hex, None)
                    self.log.event(
                        "block.throttled", level="warn", peer=peer_label, reason=str(error),
                    )
                    self._peer_refusal(peer_label, "verification queue full")
                    return {
                        "type": "error",
                        "reason": (
                            f"this node's verification queue is full ({error}); retry shortly"
                        ),
                    }
                created = True
        # PLAN N-5: announce before the answer is known. The cheap checks above are what the announcement is
        # conditioned on; verification decides whether this node keeps the block, not whether its peers hear of it.
        if (
            created
            and self._block_is_worth_relaying_before_verification(block, block_hash_hex)
            and self.optimistically_relayed.add(block_hash_hex)
        ):
            self.log.event(
                "block.relayed_before_verification",
                height=getattr(block, "height", None),
                peer=peer_label,
            )
            self.broadcast_block(block)
        try:
            outcome = job.wait(VERIFY_WAIT_TIMEOUT)
        except p2p.QueueTimeout as error:
            return {"type": "error", "reason": f"the block is still queued: {error}"}
        if isinstance(outcome, dict) and outcome.get("type") == "ok" and not created:
            # A concurrent offer of the same block won the queue slot; this one is a duplicate,
            # answered exactly as the sequential duplicate path answers it.
            return {
                "type": "ok",
                "height": outcome.get("height", self.chain.height),
                "known": True,
            }
        return outcome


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
            # PLAN O-4: remember the sender's advertised height for the tip-lag gauge. The
            # table is bounded and the claim is only ever a monitoring signal -- sync decides
            # on delivered work (N-10), never on an advertised height. A direct caller that
            # supplies no authenticated identity is not a peer and is not recorded.
            if peer is not None:
                self.peer_heights.note("id:" + peer_label, message.get("height"))
            # PLAN N-6: a peer may announce its own listening address here. It is stored as
            # an inbound/hello CANDIDATE, never as an outbound slot: the string is chosen by
            # the peer, and our eclipse defence says only a successful outbound dial may
            # occupy a slot. A malformed value is ignored (the hello still succeeds) because
            # this field is optional gossip, not authentication.
            self._learn_from_hello(message)
            return {
                "type": "hello",
                "height": self.chain.height,
                # PLAN N-11: cached -- this is a tiny peer-triggerable message and
                # `cumulative_work()` walks the whole chain (`_cumulative_work`).
                "work": self._cumulative_work(),
                "tip": self.chain.tip.block_hash().hex(),
                "genesis": self.chain.blocks[0].block_hash().hex(),
                # PLAN N-6: so the caller can learn US without guessing the port. Empty
                # when the operator has not started a listener (the node can still dial).
                "listen": self.address,
            }

        if kind == "getchain":
            # PLAN N-10: **bounded**. This used to serialise the whole chain into one message,
            # capped only by `p2p.MAX_MESSAGE` -- the measured showstopper (1,201 blocks, 1.67
            # days of chain). It survives as a one-round-trip convenience for a SMALL chain and
            # refuses by name beyond the bound, naming `getheaders`; whole-chain catch-up no
            # longer exists. Blocks and wire bytes are both bounded before serialising far past
            # the cap, so a request costs a fixed amount of work.
            #
            # PLAN N-11: the copy is bounded too. `list(self.chain.blocks)` copied the WHOLE
            # chain (8 bytes of pointer per block, before any check) on every request, so a
            # peer could make a long-chain node allocate O(chain) per `getchain` -- and the
            # copy was thrown away by the height refusal below. Only the blocks a bounded
            # reply could possibly carry are copied now, and each block is sized before its
            # wire form is built (the old order built the whole wire dict and then refused
            # it against the byte cap).
            with self.lock:
                height = self.chain.height
                snapshot = list(self.chain.blocks[: p2p.GETCHAIN_MAX_BLOCKS + 1])
            if height > p2p.GETCHAIN_MAX_BLOCKS:
                raise p2p.PeerError(
                    f"this node's chain is {height} blocks, over the getchain bound "
                    f"of {p2p.GETCHAIN_MAX_BLOCKS}; use getheaders for a bounded catch-up"
                )
            if any(block is None for block in snapshot):
                raise p2p.PeerError(
                    "this node has no block history below its tip (it was restored from a "
                    "state-only checkpoint), so it cannot serve getchain"
                )
            wire: list[dict] = []
            total = 0
            for block in snapshot:
                # The decoded size is what `GETCHAIN_MAX_BYTES` is expressed in and what
                # `block_byte_size` measures; computing it before `to_wire()` means an
                # oversized chain is refused without building the reply it will not send.
                size = C.block_byte_size(block)
                total += size
                if total > p2p.GETCHAIN_MAX_BYTES:
                    raise p2p.PeerError(
                        f"this node's chain is larger than the getchain byte bound of "
                        f"{p2p.GETCHAIN_MAX_BYTES}; use getheaders for a bounded catch-up"
                    )
                wire.append(block.to_wire())
            return {"type": "chain", "blocks": wire, "height": height}

        if kind == "getheaders":
            # PLAN N-10 headers-first sync: a bounded slice of headers, no bodies. Serialising
            # the slice happens outside the lock; the slice itself is copied under it so a
            # miner appending mid-walk cannot produce a torn view.
            try:
                start, count = p2p.decode_getheaders(message)
            except p2p.PeerError as error:
                # PLAN N-7: an over-limit or malformed request is a message-FIELD violation,
                # whose evidence is the peer's own sealed message.
                self._note_shape_violation(peer_label, f"getheaders: {error}")
                raise
            start = max(1, start)
            with self.lock:
                height = self.chain.height
                window = list(self.chain.blocks[start : start + count])
            if any(block is None for block in window):
                raise p2p.PeerError(
                    "this node has no block history below its tip (it was restored from a "
                    "state-only checkpoint), so it cannot serve headers"
                )
            more = bool(window) and (start + len(window) - 1) < height
            reply = p2p.encode_header_batch(window, height=height, more=more)
            # Headers are bytes of work like any other inventory: charge the reply to the same
            # N-8 serving budget. Without it a peer could ask for a 1.2 MB header batch at the
            # message rate (12.8/s) and make this node serialise ~15 MB/s forever.
            size = len(json.dumps(reply, separators=(",", ":")).encode("utf-8"))
            ledger = self.peer_budgets.get(peer_label)
            if not self.peer_data_budget.take(size) or not ledger.data.take(size):
                raise p2p.PeerError(
                    "this node is already serving as much inventory as it will right now; "
                    "retry shortly"
                )
            return reply

        if kind == "getcheckpoint":
            # PLAN N-10 / S-7: this node's latest checkpoint, if it has one and it fits one
            # message. Content is charged to the peer's serving byte budget like any other
            # inventory: the reply is bounded by `CHECKPOINT_MAX_BYTES` and by the budget, and
            # a state too large to serve is refused by name (the requester then syncs without
            # it). A peer that cannot verify it simply does not use it.
            #
            # PLAN N-11: the size is cached, not measured by `json.dumps`. The old code
            # serialised the WHOLE ledger snapshot -- two full copies, string and bytes --
            # only to compare the length against the bound, so a peer's `getcheckpoint` cost
            # the node an O(ledger) allocation even when the answer was going to be "no".
            # `refresh_checkpoint` learns the size while streaming the snapshot to disk; a
            # checkpoint set outside that path (a test, a future caller) is measured with the
            # streaming encoder here, which is also bounded by the cap it is checking.
            state = self._checkpoint
            if not state:
                return {
                    "type": "checkpoint", "checkpoint": None,
                    "height": self.chain.height,
                    "reason": "this node has no checkpoint yet",
                }
            size = self._encoded_checkpoint_size(state)
            if size is None:
                return {
                    "type": "checkpoint", "checkpoint": None,
                    "height": self.chain.height,
                    "reason": (
                        f"this node's checkpoint is over the per-message bound of "
                        f"{p2p.CHECKPOINT_MAX_BYTES} bytes; sync without a checkpoint"
                    ),
                }
            ledger = self.peer_budgets.get(peer_label)
            if not self.peer_data_budget.take(size) or not ledger.data.take(size):
                raise p2p.PeerError(
                    "this node is already serving as much inventory as it will right now; "
                    "retry shortly"
                )
            return {
                "type": "checkpoint", "checkpoint": state,
                "height": int(state.get("height", self.chain.height)),
                "size_bytes": size,
            }

        if kind == "getpeers":
            # PLAN N-6: address gossip. The reply keeps the pre-N-6 `peers` list (so a v5
            # peer that predates this item still learns the operator's configured peers)
            # and adds bounded `addrs` records of addresses this node has actually reached,
            # bucket-diverse and capped. A node does not hand out an address it never
            # verified, so it cannot be used to launder an attacker's list.
            reply = {
                "type": "peers",
                "peers": list(self.peers),
                "addrs": self._served_addresses(),
            }
            size = len(json.dumps(reply, separators=(",", ":")).encode("utf-8"))
            ledger = self.peer_budgets.get(peer_label)
            if not self.peer_data_budget.take(size) or not ledger.data.take(size):
                raise p2p.PeerError(
                    "this node is already serving as much inventory as it will right now; "
                    "retry shortly"
                )
            return reply

        if kind == "inv":
            # The receiver's half of the inventory exchange: look up every announced name
            # against the bounded seen-sets and answer with a getdata naming only what this
            # node lacks. Nothing is remembered about the announcement: if the announcer never
            # sends a body there is nothing to wait for and nothing to leak.
            try:
                block_hashes = p2p.decode_inventory(message, "blocks", p2p.INV_MAX_BLOCKS)
                txids = p2p.decode_inventory(message, "txs", p2p.INV_MAX_TXS)
            except p2p.PeerError as error:
                # PLAN N-7: over-limit or non-hex entries are malformed message fields; the
                # evidence is the peer's own frame, so it is scored (never a consensus refusal).
                self._note_shape_violation(peer_label, f"inv: {error}")
                raise
            wanted_blocks, wanted_txs = self._wanted_inventory(block_hashes, txids)
            if wanted_blocks or wanted_txs:
                self.log.event(
                    "p2p.inv_wanted", level="debug", peer=peer_label,
                    blocks=len(wanted_blocks), txs=len(wanted_txs),
                )
            return {"type": "getdata", "blocks": wanted_blocks, "txs": wanted_txs}

        if kind == "getmempool":
            # PLAN N-5 mempool sync: a joining node asks what is pending instead of waiting
            # for the next announcement. This is cheap (ids only); the bodies are fetched with
            # getdata, so a peer cannot make this reply carry transaction proofs.
            with self.lock:
                pending = [identifier.hex() for identifier in self.chain.mempool]
                height = self.chain.height
            return {
                "type": "mempool",
                "height": height,
                "txs": pending[: p2p.MEMPOOL_SYNC_MAX],
                "truncated": len(pending) > p2p.MEMPOOL_SYNC_MAX,
            }

        if kind == "getdata":
            # PLAN N-10: this is now the block-body PULL as well as the mempool pull. A sync
            # receiver holds verified headers and asks for the bodies they name, by height;
            # serving by height is O(1) here (a hash lookup would mean hashing the chain or an
            # unbounded index) and the requester checks each body's hash against its header.
            # The relay's `inv` reply still names hashes -- those bodies are PUSHED by the
            # announcer after the reply, so the two shapes never mix on one message.
            try:
                block_heights = p2p.decode_block_pull(message)
                txids = p2p.decode_inventory(message, "txs", p2p.GETDATA_MAX_TXS)
            except p2p.PeerError as error:
                self._note_shape_violation(peer_label, f"getdata: {error}")
                raise
            if block_heights and txids:
                self._note_shape_violation(
                    peer_label, "getdata asked for block and transaction bodies together"
                )
                raise p2p.PeerError(
                    "one getdata asks for block bodies or transaction bodies, not both; send "
                    "two requests"
                )
            if block_heights:
                return self._serve_blocks(block_heights, peer_label)
            return self._serve_transactions(txids, peer_label)

        if kind == "tx":
            payload = message.get("payload")
            if not isinstance(payload, dict):
                return self._shape_error(peer_label, "tx has no payload")
            return self._accept_relayed_transaction(payload, peer_label)

        if kind == "block":
            # PLAN N-5: a block body carries its hash so a duplicate is recognised without
            # parsing or hashing it. The hash is optional so an older v4 peer's plain push is
            # still accepted; when it is present it is checked against the block that arrived,
            # so a peer cannot use it to get a different block acknowledged as known.
            claimed = message.get("hash")
            if claimed is not None:
                try:
                    claimed_hash = bytes.fromhex(claimed).hex()
                except (TypeError, ValueError):
                    return self._shape_error(peer_label, "block hash is not hex")
                if len(claimed_hash) != 2 * p2p.INVENTORY_HASH_BYTES:
                    return self._shape_error(
                        peer_label, "block hash is not a 32-byte hash"
                    )
                if self._knows_block(claimed_hash):
                    return {"type": "ok", "height": self.chain.height, "known": True}
            wire_block = message.get("block")
            if not isinstance(wire_block, dict):
                return self._shape_error(peer_label, "block has no block body")
            # Cheap shape bound BEFORE hashing: `block_hash()` serialises every transaction
            # payload (the merkle root), so a peer-chosen transaction count must be refused
            # before it can be paid for. `Chain.append` repeats this check; doing it here can
            # only make a bad message cheaper to refuse.
            incoming = wire_block.get("transactions")
            if isinstance(incoming, (list, tuple)) and len(incoming) > C.MAX_TRANSACTIONS:
                return self._shape_error(
                    peer_label,
                    f"block carries {len(incoming)} transactions, over the limit of "
                    f"{C.MAX_TRANSACTIONS}",
                )
            try:
                block = C.Block.from_wire(wire_block)
                block_hash_hex = block.block_hash().hex()
            except (C.ChainError, KeyError, TypeError, ValueError) as error:
                # A block that does not even decode violates the wire SHAPE, not a consensus
                # rule: scoreble as a message-field violation (PLAN N-7).
                self._note_shape_violation(
                    peer_label, f"block does not decode: {error}"
                )
                self.log.event("block.rejected", reason=str(error), peer=peer_label)
                return {"type": "error", "reason": str(error)}
            if claimed is not None and block_hash_hex != claimed_hash:
                return self._shape_error(
                    peer_label,
                    "the block hash the peer announced does not match the block it sent",
                )
            if self._knows_block(block_hash_hex):
                return {"type": "ok", "height": self.chain.height, "known": True}
            # PLAN N-8: the expensive decision runs on the node's verification worker, in
            # arrival order, and the relay is enqueued only from there after `Chain.append`
            # accepted the block. This branch therefore does NOT touch the chain directly; the
            # block is verified, appended and only then announced to this node's peers.
            return self._accept_peer_block(block, block_hash_hex, peer_label)

        # PLAN N-7: an unknown type is a malformed message, not a consensus refusal; score it
        # and raise the named refusal. The peer controls the type string, so it is truncated
        # into the message: an unbounded type would otherwise be copied into the refusal.
        kind_text = str(kind)[:80]
        self._note_shape_violation(peer_label, f"unknown message type {kind_text!r}")
        raise p2p.PeerError(f"unknown message type {kind_text!r}")

    # --------------------------------------------------- address discovery (PLAN N-6)
    def _adopt_configured_peers(self) -> int:
        """Record the operator's configured peers as anchors in the peer store.

        Called at construction and before every discovery operation, so an operator (or a
        test) that assigns `node.peers` after construction is still treated as the trust
        anchor. An entry that is not a valid `host:port` is logged and left in `self.peers`
        untouched -- it will fail to dial with a clear error, which is more useful to an
        operator than a silently dropped line.
        """
        from . import p2p

        adopted = 0
        for peer_text in list(self.peers):
            try:
                address = p2p.parse_peer_address(peer_text)
            except p2p.PeerError as error:
                self.log.event(
                    "peers.invalid_configured", level="warn", peer=str(peer_text),
                    reason=str(error),
                )
                continue
            if self.peer_store.add(address, source="operator", anchor=True):
                adopted += 1
        return adopted

    def _restore_persisted_peers(self) -> int:
        """Put the peers that answered before this restart back into the dial set.

        This is the point of persisting the store: a node that restarts does not pay for
        bootstrap again and does not ask DNS again, and a DNS seed compromised later
        cannot remove peers that were already known. Only tried (successfully dialled)
        entries are restored -- an unverified candidate is not worth dialling before the
        ordinary relay path, and a dead one is left for bootstrap to retry.
        """
        restored = []
        for address in self.peer_store.select_outbound():
            if address == self.address or address in self.peers:
                continue
            restored.append(address)
            self.peers.append(address)
        if restored:
            self.log.event("peers.restored", restored=len(restored))
        return len(restored)

    def _save_peer_store(self) -> None:
        """Persist the store. A failure is reported, never fatal: it is a cache."""
        try:
            self.peer_store.save()
        except OSError as error:
            self.log.event(
                "peers.store_write_failed", level="warn", reason=str(error)
            )

    def _record_peer_success(self, address: str, *, latency_ms: float | None = None) -> None:
        from . import p2p

        try:
            normalised = p2p.parse_peer_address(address)
        except p2p.PeerError:
            return
        if self.peer_store.note_success(normalised, latency_ms=latency_ms):
            self.log.event(
                "peers.dial_ok", peer=normalised,
                latency_ms=round(latency_ms, 1) if latency_ms is not None else None,
            )

    def _record_peer_failure(self, address: str, *, reason: str = "") -> None:
        from . import p2p

        try:
            normalised = p2p.parse_peer_address(address)
        except p2p.PeerError:
            return
        if self.peer_store.note_failure(normalised, reason=reason):
            self.log.event("peers.dial_failed", level="debug", peer=normalised, reason=reason)

    def _learn_candidate(self, address, *, source: str, direction: str = "outbound"):
        """Record an untrusted address as a candidate. Returns the normal form or None.

        A candidate is not a peer: it does not enter `self.peers` and it forces no
        handshake. That separation is what makes address gossip safe to accept -- the
        number of dials a reply can cause is bounded by `DISCOVERY_DIALS_PER_CALL`, and
        only a successful dial (below) can occupy an outbound slot.
        """
        from . import p2p

        try:
            normalised = p2p.parse_peer_address(address)
        except p2p.PeerError:
            return None
        if normalised == self.address:
            return None
        if self.peer_store.add(normalised, source=source, direction=direction):
            return normalised
        return None

    def _learn_from_reply(self, reply, *, from_peer: str) -> list[str]:
        """Learn the address records in a `peers` reply as candidates (no dialling)."""
        from . import p2p

        learned = []
        for record in p2p.decode_peer_reply(reply):
            candidate = record["address"]
            if candidate in (from_peer, self.address):
                continue
            if self._learn_candidate(candidate, source="gossip"):
                learned.append(candidate)
        return learned

    def _learn_from_hello(self, reply) -> None:
        """Learn the listening address a peer advertises in its `hello` reply.

        Recorded as an inbound/hello candidate, never as an outbound slot: a peer chooses
        this string, so it is exactly as trustworthy as any other gossip. The value for
        eclipse resistance is that it becomes an address this node can dial *later* and
        thereby verify.
        """
        from . import p2p

        listen = reply.get("listen") if isinstance(reply, dict) else None
        if not isinstance(listen, str) or not listen:
            return
        try:
            address = p2p.parse_peer_address(listen)
        except p2p.PeerError:
            return
        if address in (self.address,):
            return
        self.peer_store.add(address, source="hello", direction="inbound")

    def _probe_peer(self, address: str, *, timeout: float | None = None) -> dict | None:
        """Dial one candidate, check its genesis, learn one hop of addresses.

        Success means: an authenticated transport handshake completed, the peer answered
        `hello`, and its genesis hash equals ours. Only then is the address recorded as
        tried (and therefore eligible for an outbound slot). Any failure -- unreachable,
        handshake refused, wrong genesis, malformed reply -- is recorded as a failure and
        returns None. That is the trust boundary of bootstrap: a seed can offer a peer,
        but not a chain.
        """
        from . import p2p

        started = time.monotonic()
        try:
            normalised = p2p.parse_peer_address(address)
        except p2p.PeerError as error:
            self._record_peer_failure(str(address), reason=str(error))
            return None
        peer = self._peer(normalised, timeout=timeout or p2p.GOSSIP_TIMEOUT)
        try:
            connection, session = peer.session()
            with connection:
                request: dict = {"type": "hello"}
                if self.address:
                    # Our own listening address, so the peer can learn US. Optional.
                    request["listen"] = self.address
                reply = session.request(request)
                if not isinstance(reply, dict) or reply.get("type") != "hello":
                    got = reply.get("type") if isinstance(reply, dict) else type(reply).__name__
                    raise p2p.PeerError(f"expected a hello reply, got {got!r}")
                ours = self.chain.blocks[0].block_hash().hex()
                if reply.get("genesis") != ours:
                    raise p2p.PeerError(
                        "that peer is on a different chain: its genesis does not match ours"
                    )
                self._learn_from_hello(reply)
                # PLAN O-4: this hello is bound to an authenticated peer (the handshake
                # completed and the genesis matched above), so its advertised height is a
                # usable tip-lag input. Keyed by address: the client side has no second
                # place that maps an address to an identity without another message.
                self.peer_heights.note("addr:" + normalised, reply.get("height"))
                try:
                    addresses = session.request({"type": "getpeers"})
                    self._learn_from_reply(addresses, from_peer=normalised)
                except (p2p.PeerError, OSError) as error:
                    # A peer that will not gossip addresses is still a usable peer; a
                    # malformed reply is bounded and refused, not fatal.
                    self.log.event(
                        "peers.gossip_failed", level="debug", peer=normalised,
                        reason=str(error),
                    )
        except (p2p.PeerError, OSError) as error:
            self._record_peer_failure(normalised, reason=str(error))
            return None
        self._record_peer_success(
            normalised, latency_ms=(time.monotonic() - started) * 1000.0
        )
        return reply

    def _refresh_peers(self) -> None:
        """Recompute the outbound dial set from anchors plus the bounded selection.

        `self.peers` stays the single list the rest of the node relays to, but after
        discovery it is derived rather than appended to: anchors (operator entries) are
        always kept, and learned peers are whatever `PeerStore.select_outbound` allows
        under the slot and bucket caps. An entry that cannot be parsed is kept so its dial
        still fails loudly rather than vanishing.
        """
        from . import p2p

        self._adopt_configured_peers()
        kept = []
        for peer_text in list(self.peers):
            try:
                address = p2p.parse_peer_address(peer_text)
            except p2p.PeerError:
                kept.append(peer_text)
                continue
            if self.peer_store.is_anchor(address):
                kept.append(address)
        selected = self.peer_store.select_outbound()
        self.peers = list(dict.fromkeys(kept + selected))

    def discover(self, peer_text: str) -> list[str]:
        """Ask one peer for its address view, verify candidates by dialling, admit them.

        Address gossip is untrusted input, so this is not "append what it sent":

        1. the reply is decoded under the wire bound (`p2p.decode_peer_reply`);
        2. candidates are ordered bucket-diversely and at most `DISCOVERY_DIALS_PER_CALL`
           are dialled, so one reply cannot make this node perform unbounded handshakes;
        3. only a candidate whose authenticated `hello` carried OUR genesis becomes tried,
           and only the bounded bucket-diverse selection puts it in `self.peers`.

        Returns the addresses newly admitted to the outbound set. A peer that was
        reachable but lost the bucket race is a candidate for later, not an error.
        """
        from . import p2p

        self._adopt_configured_peers()
        address = p2p.parse_peer_address(peer_text)
        reply = self._peer(address, timeout=p2p.GOSSIP_TIMEOUT).call({"type": "getpeers"})
        records = p2p.decode_peer_reply(reply)
        before = set(self.peers)
        candidates = p2p.diverse_addresses(
            [record["address"] for record in records],
            limit=p2p.DISCOVERY_DIALS_PER_CALL,
        )
        dialled = 0
        for candidate in candidates:
            if dialled >= p2p.DISCOVERY_DIALS_PER_CALL:
                break
            if candidate in (address, self.address) or candidate in self.peers:
                continue
            known = self.peer_store.get(candidate)
            if known is not None and known["consecutive_failures"] >= p2p.DISCOVERY_DEAD_AFTER:
                continue
            if self._learn_candidate(candidate, source="gossip") is None and known is None:
                continue
            dialled += 1
            # A gossip candidate is untrusted, so a dial gets the shorter bootstrap timeout:
            # eight blackholed addresses must not hold a discovery call for 80 s.
            self._probe_peer(candidate, timeout=p2p.DISCOVERY_BOOTSTRAP_TIMEOUT)
        self._refresh_peers()
        added = [peer for peer in self.peers if peer not in before]
        if added:
            self.log.event(
                "peers.discovered", from_peer=address, added=len(added), dialled=dialled
            )
        self._save_peer_store()
        return added

    def discover_all(self, depth: int = 2) -> list[str]:
        """Walk the peer graph out to `depth` hops, dialling and learning any new peers.

        One hop turns "configure every peer" into "configure one". Two hops makes a node
        joinable from a network it has never spoken to directly, which is what a published
        seed node needs; two is also where N-6 stops, because each hop costs verified
        handshakes and beyond two the graph is large for little gain at testnet sizes.
        Each address is expanded at most once, and a node never adds itself, so a cycle
        terminates. Every candidate is still verified by `discover` -- the graph is walked
        with authenticated handshakes, not by trusting a list.
        """
        from . import p2p

        self._adopt_configured_peers()
        frontier = list(dict.fromkeys(self.peers))
        visited: set[str] = set()
        added: list[str] = []
        for _hop in range(max(1, int(depth))):
            next_frontier: list[str] = []
            for peer_text in frontier:
                try:
                    address = p2p.parse_peer_address(peer_text)
                except p2p.PeerError:
                    continue
                if address == self.address or address in visited:
                    continue
                visited.add(address)
                try:
                    found = self.discover(address)
                except (p2p.PeerError, OSError) as error:
                    self.log.event(
                        "peers.unreachable", peer=address, reason=str(error)
                    )
                    continue
                added.extend(found)
                next_frontier.extend(found)
            frontier = next_frontier
            if not frontier:
                break
        return added

    def bootstrap(
        self,
        *,
        seeds=None,
        dns_seeds=None,
        resolver=None,
        sync: bool = True,
        refresh_dns: bool = False,
    ) -> dict:
        """Join a network from seeds with an empty (or stale) peer store (PLAN N-6).

        Order, and why:

        1. **Operator static seeds first.** They are the trust override; if an operator
           named a peer, it is dialled before any DNS answer is even resolved. Configuring
           a static seed disables DNS seeding unless `refresh_dns=True`, which is the
           documented way to say "I know DNS is a centralisation point; ask it anyway".
        2. **Persisted, previously successful peers next.** This is what makes a restart
           cheap and removes the centralisation pressure: a node that has been on the
           network asks DNS only when it has no live peer and no static seed.
        3. **DNS seeds last**, bounded in names, per-seed results and wall-clock time.
        4. **Gossip candidates**, bucket-diverse, so a first contact can seed further
           contacts without an attacker's list winning by arriving first.

        Each candidate is dialled with `_probe_peer`, so "reachable" means authenticated
        and on our genesis. The call is bounded by `DISCOVERY_BOOTSTRAP_ATTEMPTS` dials
        (each with its own timeout) and stops early once `DISCOVERY_BOOTSTRAP_TARGET`
        peers answer. If `sync` is set and a reachable peer advertises more work than this
        node, the best one is passed to `sync_from`, which re-verifies the chain itself.

        Returns a report for the operator and the tests. It is deliberately a plain dict
        with the seed sources, every attempt and every refusal, because "did bootstrap
        work and why not" has to be answerable after the fact.
        """
        from . import p2p

        started = time.monotonic()
        self._adopt_configured_peers()
        static, dns, sources = self.seed_config.resolved(static=seeds, dns=dns_seeds)
        report: dict = {
            "static_seeds": list(static),
            "dns_seeds": list(dns),
            "seed_sources": sources,
            "dns_queries": 0,
            "dns_resolved": [],
            "dns_errors": {},
            "attempted": [],
            "reachable": [],
            "failed": [],
            "used_persisted": 0,
            "skipped_dns": None,
            "adopted": False,
            "synced_from": None,
            "local_height": self.chain.height,
            "height": self.chain.height,
            "peers": [],
            "duration_ms": 0.0,
        }
        # 1. operator static seeds (reserved trust)
        candidates: list[tuple[str, str]] = []
        for text in static:
            try:
                candidates.append((p2p.parse_peer_address(text), "static"))
            except p2p.PeerError as error:
                report["failed"].append({"address": str(text), "reason": str(error)})
        # 2. peers this node already verified before (persisted across restart)
        live_persisted = 0
        for address in self.peer_store.select_outbound():
            if address in (self.address,):
                continue
            candidates.append((address, "persisted"))
            if self.peer_store.get(address) and self.peer_store.get(address)["successes"] > 0:
                live_persisted += 1
        report["used_persisted"] = live_persisted
        # 3. DNS, only when the operator has not overridden it and the store cannot help
        if dns and (refresh_dns or (not static and live_persisted == 0)):
            resolution = p2p.resolve_dns_seeds(dns, resolver=resolver)
            report["dns_queries"] = resolution["queries"]
            report["dns_resolved"] = list(resolution["addresses"])
            report["dns_errors"] = dict(resolution["errors"])
            for address in resolution["addresses"]:
                self._learn_candidate(address, source="dns")
                candidates.append((address, "dns"))
        elif dns:
            report["skipped_dns"] = (
                "static seeds are configured"
                if static
                else "a previously verified peer is persisted"
            )
        # 4. candidates learned through gossip, bucket-diverse
        for address in self.peer_store.candidates(limit=p2p.DISCOVERY_BOOTSTRAP_ATTEMPTS):
            candidates.append((address, "gossip"))
        ordered = list(dict.fromkeys(address for address, _source in candidates))
        source_of = {address: source for address, source in candidates}
        attempted = 0
        works: dict[str, int] = {}
        for address in ordered:
            if attempted >= p2p.DISCOVERY_BOOTSTRAP_ATTEMPTS:
                break
            if address == self.address:
                continue
            tried = self.peer_store.get(address)
            if tried is not None and tried["consecutive_failures"] >= p2p.DISCOVERY_DEAD_AFTER:
                continue
            attempted += 1
            report["attempted"].append(address)
            reply = self._probe_peer(
                address, timeout=p2p.DISCOVERY_BOOTSTRAP_TIMEOUT
            )
            if reply is None:
                report["failed"].append(
                    {
                        "address": address,
                        "source": source_of.get(address, "unknown"),
                        "reason": (self.peer_store.get(address) or {}).get("last_error")
                        or "unreachable",
                    }
                )
                continue
            report["reachable"].append(address)
            try:
                works[address] = int(reply.get("work") or 0)
            except (TypeError, ValueError):
                works[address] = 0
            if source_of.get(address) == "static":
                # An operator seed that answered is an anchor: never evicted, always
                # selected ahead of learned addresses.
                self.peer_store.mark_anchor(address)
            if len(report["reachable"]) >= p2p.DISCOVERY_BOOTSTRAP_TARGET:
                break
        self._refresh_peers()
        report["peers"] = list(self.peers)
        report["height"] = self.chain.height
        if sync and report["reachable"]:
            best = max(report["reachable"], key=lambda item: works.get(item, 0))
            remote_work = works.get(best, 0)
            if remote_work > self.chain.cumulative_work():
                try:
                    outcome = self.sync_from(best)
                    report["adopted"] = bool(outcome.get("adopted"))
                    report["synced_from"] = best
                    report["sync"] = {
                        key: outcome.get(key)
                        for key in ("adopted", "local_work", "remote_work", "height", "path")
                        if key in outcome
                    }
                except (p2p.PeerError, OSError) as error:
                    report["sync_error"] = str(error)
                    self.log.event(
                        "peers.bootstrap_sync_failed", level="warn", peer=best,
                        reason=str(error),
                    )
        report["height"] = self.chain.height
        report["duration_ms"] = round((time.monotonic() - started) * 1000.0, 1)
        self._save_peer_store()
        self.log.event(
            "peers.bootstrap",
            reachable=len(report["reachable"]),
            attempted=len(report["attempted"]),
            dns_queries=report["dns_queries"],
            adopted=report["adopted"],
            height=report["height"],
        )
        return report

    def _served_addresses(self) -> list[dict]:
        """The address records this node hands out in a `peers` reply.

        Anchors and peers this node has actually reached, capped and bucket-diverse. A
        node does not gossip an address it never verified, so it cannot be used to launder
        an attacker's address list; the diversity cap means it cannot hand out an
        eclipse-shaped list either.
        """
        from . import p2p

        self._adopt_configured_peers()
        return self.peer_store.gossip_entries(
            exclude=(self.address,) if self.address else (),
            limit=p2p.DISCOVERY_MAX_ADDRESSES,
        )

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
        """Adopt a peer's chain if it has strictly more work than ours (PLAN N-10).

        The transport no longer sends a whole chain in one message (that path capped a new
        node at ~1,201 blocks -- `docs/HARDWARE.md` section 5). A catch-up now:

        1. asks `hello` and refuses a different genesis, and a chain larger than this node's
           per-call header bound, BEFORE fetching anything;
        2. asks for the peer's **headers** first, in bounded batches, and checks the header
           chain -- parent links, version, required target, proof of work, median timestamp,
           future drift -- so a lying peer is detected before any body is fetched and a body
           is only fetched for a block whose header this node verified;
        3. fetches the **bodies** in bounded batches (`getdata` by height) and checks each
           one's hash against the header it was fetched for;
        4. decides on the work it measured (never the advertised figure), checks finality
           against this node's own history, and only then rebuilds the ledger -- from a
           checkpoint if one applies, otherwise by replaying every block with its proof.

        A peer whose advertised chain fits the bounded `getchain` convenience (a small chain,
        `p2p.GETCHAIN_MAX_BLOCKS`/`GETCHAIN_MAX_BYTES`) still gets one round trip; a refusal
        there falls back to the batched path. Peers that do not advertise a height (test
        doubles) are probed with that bounded message first, which is also why the audit
        regression tests for work comparison and finality keep their meaning.

        Every message is bounded by a protocol constant in `radix_testnet/p2p.py`, the total
        by `SYNC_MAX_HEADERS`/`SYNC_MAX_HEADER_BATCHES`/`SYNC_MAX_BODY_ROUNDS`, and a peer that
        lies (wrong height, unlinked headers, missing bodies) is refused rather than retried
        forever. The returned dict keeps the historical keys and adds a `sync` report.
        """
        from . import chain as C
        from . import p2p

        # PLAN S-8: adopting a peer's chain is a persisted consensus-state change. While the
        # node is degraded it is refused (after retrying the owed save) rather than adopted
        # into memory and lost on restart. The sync path's refusal type is `PeerError`, which
        # the transport answers with an error reply -- so translate the refusal.
        try:
            self._refuse_write_if_degraded("adopting a peer chain")
        except StorageDegradedError as error:
            raise p2p.PeerError(str(error)) from None

        started = time.monotonic()
        stats = {
            "path": None,
            "requests": 0,
            "headers": 0,
            "blocks": 0,
            "checkpoint": None,
        }
        channel = _SyncChannel(self._peer(peer_text, timeout=p2p.SYNC_TIMEOUT))
        try:
            hello = self._sync_request(channel, {"type": "hello"}, stats)
            # A peer on a different genesis is on a different network, whatever its work.
            # The allocation is part of the chain, so adopting without this check would
            # silently migrate this node to somebody else's chain.
            if hello.get("genesis") != self.chain.blocks[0].block_hash().hex():
                raise p2p.PeerError(
                    "that peer is on a different chain: its genesis does not match ours"
                )
            # PLAN O-4: the peer passed the genesis check, so its advertised height is
            # recorded for the tip-lag gauge even if the sync below decides its chain is
            # not better. (A peer on the wrong genesis is deliberately NOT recorded: it is
            # not a peer of this network.)
            try:
                self.peer_heights.note(
                    "addr:" + p2p.parse_peer_address(peer_text), hello.get("height")
                )
            except p2p.PeerError:  # pragma: no cover - `_peer` already parsed it
                pass
            # The peer's ADVERTISED work is only a hint used to skip an obviously short chain.
            # The decision below uses the work of the chain it actually delivers -- this value
            # used to BE the decision, so a peer that claimed 10^100 work made a 120-block node
            # adopt a 2-block fork and rewrite history the node had already treated as settled.
            raw_work = hello.get("work", 0)
            try:
                advertised_work = int(raw_work)
            except (TypeError, ValueError):
                raise p2p.PeerError(
                    f"the peer sent its work as {raw_work!r}, not an integer"
                ) from None
            local_work = self.chain.cumulative_work()
            if advertised_work < local_work:
                return {"adopted": False, "local_work": local_work,
                        "remote_work": advertised_work}
            if advertised_work == local_work:
                # Equal work is a tie, and a tie must break deterministically or two nodes
                # will each keep their own chain and never converge. The lower tip hash wins,
                # which is arbitrary but identical on both sides of the comparison.
                remote_tip = str(hello.get("tip", ""))
                local_tip = self.chain.tip.block_hash().hex()
                if not remote_tip or remote_tip >= local_tip:
                    return {
                        "adopted": False,
                        "local_work": local_work,
                        "remote_work": advertised_work,
                        "reason": "equal work, tie broken by tip hash",
                    }

            # A peer's signed checkpoint is only *fetched*; it is verified and used after the
            # header chain pins its block hash. An unsigned one is refused here (S-7 / N-10).
            checkpoint_state = self._fetch_peer_checkpoint(channel, stats)
            blocks, path = self._fetch_peer_chain(channel, hello, stats)
        finally:
            channel.close()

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
        if delivered_work == local_work:
            # The peer overstated its work at hello. Re-break the tie on the MEASURED tip, for
            # the same determinism reason as above: two nodes must not disagree about a tie
            # just because one of them lied about its weight.
            remote_tip = blocks[-1].block_hash().hex() if blocks else ""
            local_tip = self.chain.tip.block_hash().hex()
            if not remote_tip or remote_tip >= local_tip:
                return {
                    "adopted": False,
                    "local_work": local_work,
                    "remote_work": delivered_work,
                    "advertised_work": advertised_work,
                    "reason": "equal work, tie broken by tip hash",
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
        from_checkpoint = rebuilt is not None
        if rebuilt is None and checkpoint_state is not None:
            rebuilt = self._replay_from_peer_checkpoint(checkpoint_state, blocks, path, stats)
            from_checkpoint = rebuilt is not None
        if rebuilt is not None:
            self.chain = rebuilt
            # PLAN A-7: a reorg is an ADOPTION, not an append. The indexer compares its tracked
            # payments against this chain and emits compensating events for the ones whose block
            # is gone -- the done-when of the item.
            self._reconcile_webhooks()
            # PLAN N-5: the adopted tip region counts as seen, so a peer announcement of a
            # block this node just pulled is answered "known" instead of re-fetched.
            self._note_chain_tail()
            self._persist()
            self._maybe_refresh_checkpoint()
            stats["elapsed_ms"] = round((time.monotonic() - started) * 1000.0, 1)
            self.log.event("chain.adopted", height=self.chain.height, source=peer_text,
                           from_checkpoint=from_checkpoint, sync=stats)
            return {"adopted": True, "height": self.chain.height,
                    "remote_work": delivered_work, "from_checkpoint": from_checkpoint,
                    "path": path, "sync": stats}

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
        # PLAN A-7: the same reorg handling as the checkpoint path above; this is the full-replay
        # adoption, and both paths replace the chain, so both must tell the indexer.
        self._reconcile_webhooks()
        # PLAN N-5: seed the dedup window from the chain we just adopted (see the
        # checkpoint path above for why).
        self._note_chain_tail()
        self._persist()
        self._maybe_refresh_checkpoint()
        stats["elapsed_ms"] = round((time.monotonic() - started) * 1000.0, 1)
        self.log.event("chain.adopted", height=self.chain.height, source=peer_text, sync=stats)
        return {"adopted": True, "height": self.chain.height, "remote_work": delivered_work,
                "path": path, "from_checkpoint": False, "sync": stats}

    # ------------------------------------------------- chain sync internals (PLAN N-10)

    def _sync_request(self, channel, message: dict, stats: dict | None = None) -> dict:
        """One sync request, with the peer's backpressure treated as pacing, not as an error.

        A real sync runs several messages over one authenticated session. A peer that has
        exhausted its N-8 serving byte budget answers `error ... retry shortly`; a large
        catch-up legitimately does that, so this backs off a bounded number of times. Every
        OTHER error reply (a refusal, a malformed answer) is raised -- the sync never treats
        "the peer said no" as "try forever".
        """
        from . import p2p

        attempts = 0
        while True:
            reply = channel.request(message)
            if stats is not None:
                stats["requests"] += 1
            if isinstance(reply, dict) and reply.get("type") == "error":
                reason = str(reply.get("reason", "no reason given"))
                attempts += 1
                if "retry shortly" in reason and attempts <= SYNC_THROTTLE_RETRIES:
                    time.sleep(min(2.0, SYNC_THROTTLE_BACKOFF * attempts))
                    continue
                raise p2p.PeerError(f"the peer refused a sync request: {reason}")
            if not isinstance(reply, dict):
                raise p2p.PeerError("the peer sent a non-object reply to a sync request")
            return reply

    def _fetch_peer_checkpoint(self, channel, stats: dict) -> dict | None:
        """Ask one peer for its checkpoint; return it only if this node can VERIFY it.

        An unsigned snapshot is refused here, before anything reads its height or state: the
        tip's state root commits to the notes and spent tags but not to the treasury, the
        immature rewards, the ring-pool tail or the supply counters (AUDIT-2 I-1), so an
        unsigned snapshot is a claim rather than a proof. A signed one is verified against the
        configured signer set immediately; a bad one costs nothing and the sync continues with
        the full validated replay. Nothing from a checkpoint is USED until the header chain has
        pinned its block hash (`_replay_from_peer_checkpoint`).
        """
        from . import checkpoint as CP
        from . import p2p

        if not self.checkpoint_signers:
            return None
        try:
            reply = self._sync_request(channel, {"type": "getcheckpoint"}, stats)
        except p2p.PeerError as error:
            self.log.event("checkpoint.unavailable", level="debug", reason=str(error))
            return None
        state = reply.get("checkpoint")
        if state is None:
            self.log.event(
                "checkpoint.unavailable", level="debug",
                reason=str(reply.get("reason", "the peer has no checkpoint")),
            )
            return None
        if not isinstance(state, dict):
            raise p2p.PeerError(
                f"the peer sent a checkpoint as {type(state).__name__}, not an object"
            )
        if "signatures" not in state:
            self.log.event(
                "checkpoint.rejected", level="warn", source="peer",
                reason=(
                    "the peer's checkpoint is unsigned; a snapshot this node cannot verify is "
                    "never adopted -- its state root does not commit to the treasury, immature "
                    "rewards, pool tail or supply counters"
                ),
            )
            return None
        try:
            # PLAN N-11: measure a peer-chosen document with the STREAMING encoder, not
            # `json.dumps`. The old form materialised the whole peer checkpoint as a string
            # only to compare its length against the cap; the peer controls that length up to
            # the session frame bound, so the cap was a bound on the peer's data and not on
            # this node's memory. `json_encoded_size_within` stops at the cap.
            size = p2p.json_encoded_size_within(state, p2p.CHECKPOINT_MAX_BYTES)
            if size is None:
                raise CP.CheckpointError(
                    f"the peer's checkpoint is over the per-message limit of "
                    f"{p2p.CHECKPOINT_MAX_BYTES} bytes; sync without it"
                )
            CP.verify_signatures(state, self.checkpoint_signers, self.checkpoint_threshold)
        except (CP.CheckpointError, TypeError, ValueError) as error:
            self.log.event("checkpoint.rejected", level="warn", source="peer", reason=str(error))
            return None
        stats["checkpoint"] = {
            "height": state.get("height"),
            "signatures": len(state["signatures"]),
            "bytes": size,
        }
        return state

    def _fetch_peer_chain(self, channel, hello: dict, stats: dict) -> tuple[list, str]:
        """Fetch the peer's full block list, headers first; return ``(blocks, path)``.

        Two paths, both bounded:

        * **bounded fast path** (`path == "getchain"`) when the peer advertises a chain that
          fits `GETCHAIN_MAX_BLOCKS` / `GETCHAIN_MAX_BYTES`, or does not advertise a height at
          all (a test double). This is the historical one-round-trip shape, now bounded; a
          refusal falls through to the batched path.
        * **headers-first** (`path == "headers"`): fetch headers in `SYNC_HEADER_MAX` batches,
          verify them, and only then fetch the bodies they name. A peer that does not extend
          our tip (shorter, or on another branch) is measured by fetching its headers from
          genesis, so the work decision is still made on delivered work rather than a claim.
        """
        from . import p2p

        advertised_height = hello.get("height")
        if advertised_height is not None:
            try:
                advertised_height = int(advertised_height)
            except (TypeError, ValueError):
                raise p2p.PeerError(
                    f"the peer sent its height as {advertised_height!r}, not an integer"
                ) from None
            if advertised_height < 0:
                raise p2p.PeerError(
                    f"the peer sent a negative height {advertised_height}"
                )
            if advertised_height > p2p.SYNC_MAX_HEADERS:
                raise p2p.PeerError(
                    f"that peer advertises height {advertised_height}, over this node's "
                    f"per-call sync limit of {p2p.SYNC_MAX_HEADERS} headers"
                )
        if advertised_height is None or advertised_height <= p2p.GETCHAIN_MAX_BLOCKS:
            blocks = self._fetch_chain_small(channel, stats)
            if blocks is not None:
                stats["path"] = "getchain"
                stats["blocks"] = len(blocks)
                return blocks, "getchain"

        headers = self._fetch_headers_from(channel, self.chain.height + 1, stats)
        from_genesis = False
        if not headers:
            if self.chain.height == 0:
                raise p2p.PeerError(
                    "that peer served no headers, so it has no chain to sync from"
                )
            self.log.event(
                "chain.sync_diverged", level="info",
                reason="the peer's chain does not extend this node's tip; measuring it from "
                       "genesis instead of trusting the peer's advertised height",
            )
            headers = self._fetch_headers_from(channel, 1, stats)
            from_genesis = True
            if not headers:
                raise p2p.PeerError("that peer served no headers at all")
        elif self.chain.height and headers[0].previous != self.chain.tip.block_hash():
            self.log.event(
                "chain.sync_diverged", level="info",
                reason="the peer's first header does not build on this node's tip",
            )
            headers = self._fetch_headers_from(channel, 1, stats)
            from_genesis = True
        blocks = self._verify_and_fetch_bodies(channel, headers, from_genesis, stats)
        stats["path"] = "headers"
        stats["headers"] = len(headers)
        stats["blocks"] = len(blocks)
        return blocks, "headers"

    def _fetch_chain_small(self, channel, stats: dict) -> list | None:
        """The bounded `getchain` convenience; None when the peer refuses or cannot serve it."""
        from . import chain as C
        from . import p2p

        try:
            reply = self._sync_request(channel, {"type": "getchain"}, stats)
        except p2p.PeerError as error:
            self.log.event("chain.getchain_refused", level="debug", reason=str(error))
            return None
        if reply.get("type") not in (None, "chain"):
            self.log.event(
                "chain.getchain_refused", level="debug",
                reason=f"the peer answered getchain with {reply.get('type')!r}",
            )
            return None
        # A real session frame always carries a type (`Session.receive` requires one); a
        # missing type here can only be an in-process test double, which historically returned
        # just the block list. Accept that shape, but still require the block list.
        if "blocks" not in reply:
            self.log.event(
                "chain.getchain_refused", level="debug",
                reason="the peer answered getchain with no block list",
            )
            return None
        wire_blocks = reply.get("blocks")
        if not isinstance(wire_blocks, list):
            raise p2p.PeerError("the peer's getchain reply carries no block list")
        if len(wire_blocks) > p2p.GETCHAIN_MAX_BLOCKS + 1:
            raise p2p.PeerError(
                f"the peer served {len(wire_blocks)} blocks over getchain, over the bound of "
                f"{p2p.GETCHAIN_MAX_BLOCKS}; it must use getheaders"
            )
        if not wire_blocks:
            raise p2p.PeerError("the peer served an empty chain")
        try:
            blocks = [C.Block.from_wire(item) for item in wire_blocks]
        except (C.ChainError, KeyError, TypeError, ValueError) as error:
            raise p2p.PeerError(f"the peer's getchain reply does not decode: {error}") from None
        return blocks

    def _fetch_headers_from(self, channel, start: int, stats: dict) -> list:
        """Fetch headers in bounded batches from `start` (a 0-based height) onwards.

        The FIRST header's parent link is the caller's to check (it depends on which chain is
        being extended); every later link is checked here. Nothing is verified against the
        consensus rules yet -- a raw header fetch can hand back a batch that is about to be
        discarded (the divergence path), so the expensive rule checks happen once, over the
        chain the node has decided to measure.
        """
        from . import p2p

        headers: list[_SyncHeader] = []
        next_height = max(1, int(start))
        batches = 0
        while True:
            batches += 1
            if batches > p2p.SYNC_MAX_HEADER_BATCHES:
                raise p2p.PeerError(
                    f"that peer sent more than {p2p.SYNC_MAX_HEADER_BATCHES} header batches; "
                    f"this node will not fetch more than {p2p.SYNC_MAX_HEADERS} headers in "
                    "one call"
                )
            reply = self._sync_request(
                channel,
                {"type": "getheaders", "start": next_height, "count": p2p.SYNC_HEADER_MAX},
                stats,
            )
            if reply.get("type") != "headers":
                raise p2p.PeerError(
                    f"the peer answered a header request with {reply.get('type')!r}, not headers"
                )
            batch, peer_height, more = p2p.decode_header_batch(reply)
            if peer_height > p2p.SYNC_MAX_HEADERS:
                raise p2p.PeerError(
                    f"the peer claims height {peer_height}, over this node's per-call sync "
                    f"limit of {p2p.SYNC_MAX_HEADERS} headers"
                )
            if not batch:
                return headers
            for fields in batch:
                header = _SyncHeader(fields)
                if header.height != next_height:
                    raise p2p.PeerError(
                        f"the peer sent a header for height {header.height} where "
                        f"{next_height} was expected"
                    )
                if headers and header.previous != headers[-1].block_hash():
                    raise p2p.PeerError(
                        f"the peer's headers do not link: height {header.height} claims parent "
                        f"{header.previous.hex()[:16]} but height {headers[-1].height} hashes to "
                        f"{headers[-1].block_hash().hex()[:16]}"
                    )
                headers.append(header)
                next_height += 1
                if len(headers) > p2p.SYNC_MAX_HEADERS:
                    raise p2p.PeerError(
                        f"that peer sent more than {p2p.SYNC_MAX_HEADERS} headers, over this "
                        "node's per-call sync limit"
                    )
            if len(batch) < p2p.SYNC_HEADER_MAX or not more or next_height > peer_height:
                return headers

    def _verify_and_fetch_bodies(self, channel, headers: list, from_genesis: bool,
                                 stats: dict) -> list:
        """Verify the fetched header chain, then fetch exactly the bodies it names.

        Verification order is the chain's own order (`Chain.append`'s rules minus the body
        checks, which run again when the body is appended): version, height/link, required
        target, proof of work, median-time-past floor, future drift. Finality is checked
        against this node's own history BEFORE the expensive rule checks, exactly as
        `sync_from` always did -- finality is about OUR history and a conflicting chain must
        be refused whether or not it has valid proof of work.

        Only after that does a body cross the wire. A body must hash to the header it was
        fetched for; a peer that substitutes a block (or cannot serve one) is refused by name
        rather than allowed to substitute state.
        """
        from . import chain as C
        from . import p2p

        if from_genesis:
            base = [self.chain.blocks[0]]
            if headers[0].height != 1 or headers[0].previous != base[0].block_hash():
                raise p2p.PeerError(
                    "the peer's headers do not build on this node's genesis block"
                )
        else:
            base = list(self.chain.blocks)
            if any(block is None for block in base):
                raise p2p.PeerError(
                    "this node has no block history below its tip (it was restored from a "
                    "state-only checkpoint), so it cannot validate a peer's headers"
                )
            if headers[0].height != len(base) or headers[0].previous != base[-1].block_hash():
                raise p2p.PeerError(
                    "the peer's headers do not extend this node's tip"
                )

        combined = base + headers
        # Finality BEFORE any consensus work: it is a rule about our own history, and the
        # fabricated-suffix regression test relies on it firing even for a chain whose proof
        # of work is invalid.
        self.check_finality(combined, p2p)

        context = C.Chain(
            parameters=self.parameters, depth=self.chain.depth, verify=self.chain.verify
        )
        context.blocks = list(base)
        expected_coinbase = C.SMILE.matrix_rows * C.SMILE.ring_degree * 4
        for header in headers:
            try:
                C.check_version(header)
            except C.ChainError as error:
                raise p2p.PeerError(
                    f"the peer's header chain does not validate at height {header.height}: "
                    f"{error}"
                ) from None
            if len(header.coinbase) not in (0, expected_coinbase):
                raise p2p.PeerError(
                    f"the peer's header at height {header.height} carries a "
                    f"{len(header.coinbase)}-byte coinbase; the rule is empty or exactly "
                    f"{expected_coinbase} bytes"
                )
            try:
                expected_target = context.next_target()
                floor = context.median_time_past()
            except C.ChainError as error:
                raise p2p.PeerError(
                    f"this node cannot validate the peer's headers: {error}"
                ) from None
            if header.target != expected_target:
                raise p2p.PeerError(
                    f"the peer's header at height {header.height} claims target "
                    f"{header.target} but the chain requires {expected_target}"
                )
            if not header.meets_power():
                raise p2p.PeerError(
                    f"the peer's header at height {header.height} does not meet the "
                    "proof-of-work target"
                )
            if header.timestamp <= floor:
                raise p2p.PeerError(
                    f"the peer's header at height {header.height} has timestamp "
                    f"{header.timestamp}, not after the median {floor}"
                )
            if header.timestamp > int(time.time()) + C.FUTURE_DRIFT:
                raise p2p.PeerError(
                    f"the peer's header at height {header.height} is too far in the future"
                )
            context.blocks.append(header)

        # Bodies, bounded batch by batch. The header already fixes which block each body must
        # be, so an answer is checked against it before it is kept.
        header_by_height = {header.height: header for header in headers}
        needed = [header.height for header in headers]
        fetched: dict[int, object] = {}
        pending = list(needed)
        rounds = 0
        strikes = 0
        batch_size = p2p.GETDATA_MAX_BLOCKS
        while pending:
            rounds += 1
            if rounds > p2p.SYNC_MAX_BODY_ROUNDS:
                raise p2p.PeerError(
                    f"that peer needed more than {p2p.SYNC_MAX_BODY_ROUNDS} body rounds; "
                    "this node will not fetch a chain it cannot finish in one call"
                )
            chunk = pending[:batch_size]
            chunk_set = set(chunk)
            reply = self._sync_request(
                channel, {"type": "getdata", "blocks": chunk}, stats
            )
            if reply.get("type") != "data":
                raise p2p.PeerError(
                    f"the peer answered a body request with {reply.get('type')!r}, not data"
                )
            wire_blocks = reply.get("blocks")
            if wire_blocks is None:
                wire_blocks = []
            if not isinstance(wire_blocks, list):
                raise p2p.PeerError(
                    f"the peer sent its block bodies as {type(wire_blocks).__name__}, not a list"
                )
            if len(wire_blocks) > len(chunk):
                raise p2p.PeerError(
                    f"the peer sent {len(wire_blocks)} block bodies for a request of "
                    f"{len(chunk)}"
                )
            missing = reply.get("missing")
            if missing is None:
                missing = []
            if not isinstance(missing, list) or any(
                isinstance(item, bool) or not isinstance(item, int) for item in missing
            ):
                raise p2p.PeerError(
                    "the peer sent a malformed 'missing' list in a body reply"
                )
            progress = 0
            for item in wire_blocks:
                if not isinstance(item, dict):
                    raise p2p.PeerError(
                        f"the peer sent a block body as {type(item).__name__}, not an object"
                    )
                incoming = item.get("transactions")
                if isinstance(incoming, (list, tuple)) and len(incoming) > C.MAX_TRANSACTIONS:
                    raise p2p.PeerError(
                        f"the peer's block carries {len(incoming)} transactions, over the "
                        f"limit of {C.MAX_TRANSACTIONS}"
                    )
                try:
                    block = C.Block.from_wire(item)
                except (C.ChainError, KeyError, TypeError, ValueError) as error:
                    raise p2p.PeerError(
                        f"the peer's block body does not decode: {error}"
                    ) from None
                height = block.height
                if height not in chunk_set:
                    raise p2p.PeerError(
                        f"the peer served a block for height {height}, which was not asked for"
                    )
                header = header_by_height[height]
                block_hash = block.block_hash()
                if block_hash != header.block_hash():
                    raise p2p.PeerError(
                        f"the peer served a block at height {height} that does not match the "
                        "header it advertised for that height"
                    )
                if height in fetched:
                    raise p2p.PeerError(
                        f"the peer served the block for height {height} twice"
                    )
                fetched[height] = block
                progress += 1
            pending = [height for height in pending if height not in fetched]
            if progress:
                strikes = 0
            else:
                strikes += 1
                if strikes >= 3:
                    raise p2p.PeerError(
                        "the peer did not serve the block bodies it advertised "
                        f"({len(pending)} missing, e.g. height {pending[0]})"
                    )
        blocks = base + [fetched[height] for height in needed]
        stats["body_rounds"] = rounds
        return blocks

    def _replay_from_peer_checkpoint(self, state: dict, blocks: list, path: str,
                                     stats: dict):
        """Restore a PEER's checkpoint and replay only the suffix; None to fall back.

        This is the only place a peer-supplied state blob is used, and it is only reached with
        a checkpoint whose signatures verified against the configured signer set. Three things
        are checked before `checkpoint.replay_from` runs, and they are the reason a snapshot is
        not "trust me":

        1. the checkpoint's recorded block hash must be the hash of OUR verified header at that
           height (so the state root the snapshot must match is pinned to a proof-of-work chain
           from this node's genesis) -- only possible when the prefix came through the
           headers-first path, which is why `path == "headers"` is required here;
        2. the height must be a gain over this node's own chain (otherwise the sync replays
           normally);
        3. every prefetched body below the checkpoint was hash-checked against that header
           chain, so the history handed to `replay_from` is the real history.

        `replay_from` then does the rest: it verifies the signature again, recomputes the
        state root from the restored ledger and compares it to the tip, checks the supply
        accounting, and routes EVERY suffix block through `Chain.append` -- proof of work,
        target, state root, timestamps and proofs, exactly as a pushed block. A failure returns
        None, and the caller falls back to the full validated replay, so a corrupt or lying
        snapshot can only cost time, never state.
        """
        from . import checkpoint as CP

        if path != "headers":
            self.log.event(
                "checkpoint.rejected", level="warn", source="peer",
                reason=(
                    "a peer snapshot is only usable when the prefix came through the "
                    "headers-first path; a getchain prefix is not header-verified"
                ),
            )
            return None
        if not self.checkpoint_signers:
            return None
        try:
            height = int(state["height"])
        except (KeyError, TypeError, ValueError):
            self.log.event("checkpoint.rejected", level="warn", source="peer",
                           reason="the peer's checkpoint has no usable height")
            return None
        if height < 0 or height >= len(blocks):
            self.log.event("checkpoint.rejected", level="warn", source="peer",
                           reason=f"the checkpoint height {height} is not inside the peer's chain")
            return None
        if height < self.chain.height:
            return None
        recorded = str(state.get("block_hash", ""))
        if blocks[height].block_hash().hex() != recorded:
            self.log.event(
                "checkpoint.rejected", level="warn", source="peer",
                reason=(
                    f"the checkpoint names block {recorded[:16]}... at height {height}, but "
                    "the verified headers have a different block there"
                ),
            )
            return None
        history = blocks[: height + 1]
        suffix = blocks[height + 1 :]
        try:
            rebuilt = CP.replay_from(
                state,
                suffix,
                history=history,
                parameters=self.parameters,
                depth=self.chain.depth,
                verify=self.chain.verify,
                verify_transactions=True,
                signers=self.checkpoint_signers,
                threshold=self.checkpoint_threshold,
            )
        except Exception as error:  # noqa: BLE001 - fall back to the full replay
            self.log.event("checkpoint.rejected", level="warn", source="peer",
                           reason=str(error))
            return None
        stats["checkpoint"]["used"] = True
        stats["suffix_blocks"] = len(suffix)
        self.log.event(
            "checkpoint.verified", level="info", source="peer", height=height,
            suffix_blocks=len(suffix),
            reason="signed checkpoint verified against the configured signer set, prefix state "
                   "restored, suffix replayed through Chain.append",
        )
        return rebuilt

    def _replay_from_checkpoint(self, blocks: list):
        """Replay from a checkpoint when the peer's chain agrees with it, else None.

        The checkpoint is this node's own snapshot, so it must agree with this node's own history
        at that height as well as with the peer's chain: a snapshot from another chain (or an
        edited one) must never be applied to this one.

        The suffix is validated block by block through `Chain.append` inside `replay_from`, with
        this node's blocks supplied as the history its difficulty and timestamp rules need. A
        fabricated suffix -- or a chain this node cannot validate -- returns None, and the caller
        falls back to a full replay from genesis, which validates everything.

        PLAN N-10: this is LOCAL state (a snapshot this node took of its own chain), so an
        unsigned snapshot needs no signature policy -- but one that carries signatures is
        verified against the configured signer set exactly as a peer's would be, and a signed
        snapshot with no configured set is refused by `replay_from` rather than trusted.
        """
        state = self._checkpoint
        if not state:
            return None
        from . import checkpoint as CP

        try:
            height = int(state["height"])
        except (KeyError, TypeError, ValueError):
            return None
        if height >= len(blocks):
            return None
        if height > self.chain.height:
            return None
        ours = self.chain.blocks[height]
        if ours is None or ours.block_hash().hex() != state["block_hash"]:
            return None
        if blocks[height].block_hash().hex() != state["block_hash"]:
            return None
        signers = self.checkpoint_signers if "signatures" in state else None
        try:
            return CP.replay_from(
                state,
                blocks[height + 1 :],
                history=list(self.chain.blocks[: height + 1]),
                parameters=self.parameters,
                depth=self.chain.depth,
                verify=self.chain.verify,
                verify_transactions=True,
                signers=signers,
                threshold=self.checkpoint_threshold if signers else None,
            )
        except Exception as error:  # noqa: BLE001 - fall back to a full replay
            self.log.event("checkpoint.rejected", reason=str(error))
            return None

    # ----------------------------------------------- checkpoint lifecycle (S-7 / N-10)

    def _configure_checkpoint_policy(self, signers, threshold) -> None:
        """Resolve the checkpoint signer policy from the arguments or the environment.

        S-7's rule, enforced at startup so an operator never discovers it at sync time: a
        configured signer set means snapshots must be signed by it; an unset one means a
        PEER's snapshot is never adopted. A threshold without a signer set, or one that can
        never be met, is a configuration error -- refused and never clamped.
        """
        from . import checkpoint as CP
        from . import p2p

        if signers is None:
            configured = os.environ.get(CHECKPOINT_SIGNERS_ENV, "")
            entries = configured.replace(",", " ").split()
        elif isinstance(signers, (p2p.NodeKey, bytes, bytearray, str)):
            entries = [signers]
        else:
            try:
                entries = list(signers)
            except TypeError:
                raise StateError(
                    "checkpoint_signers must be an iterable of Ed25519 public keys"
                ) from None
        try:
            public = frozenset(CP._public(entry) for entry in entries)
        except CP.CheckpointError as error:
            raise StateError(f"the checkpoint signer set is unusable: {error}") from None

        if threshold is None:
            raw = os.environ.get(CHECKPOINT_THRESHOLD_ENV, "")
            if raw:
                try:
                    threshold = int(raw)
                except ValueError:
                    raise StateError(
                        f"{CHECKPOINT_THRESHOLD_ENV} is {raw!r}, not an integer"
                    ) from None
        if threshold is not None:
            if isinstance(threshold, bool) or not isinstance(threshold, int):
                raise StateError(
                    f"the checkpoint signature threshold is {threshold!r}, not an integer"
                )
            if not public:
                raise StateError(
                    "a checkpoint signature threshold was configured without a signer set; "
                    f"set {CHECKPOINT_SIGNERS_ENV} or omit the threshold"
                )
            if threshold < 1:
                raise StateError(
                    f"the checkpoint signature threshold is {threshold}; a threshold below "
                    "one would accept a snapshot no signer signed"
                )
            if threshold > len(public):
                raise StateError(
                    f"the checkpoint signature threshold is {threshold} but the signer set "
                    f"has {len(public)} key(s); it can never be met"
                )
        self.checkpoint_signers = public
        self.checkpoint_threshold = threshold
        if public:
            self.log.event(
                "checkpoint.policy", signers=len(public),
                threshold=threshold if threshold is not None else len(public),
                signs_with_this_node=bool(self._checkpoint_signer_key()),
            )

    def _checkpoint_signer_key(self):
        """This node's own key if it is a configured checkpoint signer, else None."""
        if not self.checkpoint_signers:
            return None
        if self.p2p_key.public in self.checkpoint_signers:
            return self.p2p_key
        return None

    def _load_checkpoint(self) -> dict | None:
        """The persisted checkpoint, if it is still a statement about THIS chain.

        A local snapshot file is trusted state in the same sense `chain.json` is, so it is not
        re-verified block by block -- but it must still agree with the chain this node loaded:
        a checkpoint whose height is beyond the chain (the chain file was rolled back or
        replaced) is discarded, and a signed one that no longer verifies against the configured
        signer set is discarded rather than used.

        The file is read/written here rather than through `store`: it is a N-10 sync
        accelerator with its own (tiny) schema, not part of the chain the store owns, and a
        storage change should not be able to make a node unable to start over an accelerator.

        PLAN N-11: a file over `p2p.CHECKPOINT_MAX_BYTES` is not loaded at all. It could never
        be served to a peer (the transfer bound is the same number), and an accelerator that no
        peer can receive is not worth a whole-ledger object in memory on every start. The file
        is left on disk, so an operator can still inspect or move it.
        """
        if not self.persist:
            return None
        from . import checkpoint as CP
        from . import p2p

        path = self.data_dir / CHECKPOINT_FILE
        if not path.exists():
            return None
        try:
            file_bytes = path.stat().st_size
        except OSError as error:
            self.log.event("checkpoint.unreadable", level="warn", path=str(path),
                           reason=str(error))
            return None
        if file_bytes > p2p.CHECKPOINT_MAX_BYTES:
            self.log.event(
                "checkpoint.discarded", level="warn", path=str(path),
                reason=(
                    f"the stored checkpoint is {file_bytes} bytes, over the per-message bound "
                    f"of {p2p.CHECKPOINT_MAX_BYTES} bytes it could be served at; it is not "
                    "loaded (a whole-ledger object no peer can receive is not worth its "
                    "memory), so sync will use a full replay"
                ),
            )
            return None
        try:
            state = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as error:
            self.log.event("checkpoint.unreadable", level="warn", path=str(path),
                           reason=str(error))
            return None
        if not isinstance(state, dict):
            return None
        try:
            if state.get("version") != CP.VERSION:
                raise CP.CheckpointError(
                    f"checkpoint version {state.get('version')!r}, not {CP.VERSION}"
                )
            height = int(state["height"])
            recorded = str(state["block_hash"])
        except (CP.CheckpointError, KeyError, TypeError, ValueError) as error:
            self.log.event("checkpoint.unreadable", level="warn", path=str(path),
                           reason=str(error))
            return None
        if height < 0 or height > self.chain.height or height >= len(self.chain.blocks):
            self.log.event(
                "checkpoint.discarded", level="warn",
                reason=(
                    f"the stored checkpoint is at height {height} but this chain is at "
                    f"{self.chain.height}; it is not a statement about this chain"
                ),
            )
            return None
        block = self.chain.blocks[height]
        if block is None or block.block_hash().hex() != recorded:
            self.log.event(
                "checkpoint.discarded", level="warn",
                reason=f"the stored checkpoint's block {recorded[:16]}... is not our block "
                       f"at height {height}",
            )
            return None
        if "signatures" in state:
            if not self.checkpoint_signers:
                self.log.event(
                    "checkpoint.discarded", level="warn",
                    reason="the stored checkpoint is signed but no signer set is configured, "
                           "so it cannot be verified; sync will use a full replay",
                )
                return None
            try:
                CP.verify_signatures(state, self.checkpoint_signers, self.checkpoint_threshold)
            except CP.CheckpointError as error:
                self.log.event("checkpoint.discarded", level="warn", reason=str(error))
                return None
        # The file is the compact encoding this node writes (and `_encode_body`-style JSON with
        # no whitespace), so its byte size IS the encoded size the serving path must compare
        # against the protocol cap. Learned here, not re-serialised in `getcheckpoint`.
        self._checkpoint_bytes = file_bytes
        return state

    def _encoded_checkpoint_size(self, state: dict | None = None) -> int | None:
        """The compact-JSON size of a checkpoint, or None when it is over the protocol cap.

        PLAN N-11: normally O(1) -- the size is learned while the snapshot is STREAMED to disk
        (`refresh_checkpoint`) or from the file's own size (`_load_checkpoint`). The fallback
        (a checkpoint set outside those paths) streams the encoder with the cap as a stop, so
        neither path ever materialises the whole document just to measure it.
        """
        from . import p2p

        if state is None:
            state = self._checkpoint
        if state is None:
            return None
        cached = self._checkpoint_bytes
        if cached is not None and state is self._checkpoint:
            return cached if cached <= p2p.CHECKPOINT_MAX_BYTES else None
        return p2p.json_encoded_size_within(state, p2p.CHECKPOINT_MAX_BYTES)

    def _checkpoint_estimate_bytes(self) -> int:
        """An upper bound on the encoded size of the snapshot this chain would produce.

        PLAN N-11: `CP.snapshot` walks the whole ledger, so the decision to take a snapshot has
        to be made BEFORE it runs, from the ledger's shape. Every term is a deliberate
        over-estimate (the per-row constants are above the measured sizes), because the cost of
        being wrong high is one snapshot skipped early while being wrong low is a multi-GB
        allocation. A one-transaction block adds two rows (an output and a pool key), which is
        the measured ~17.7 KB per block.
        """
        from . import checkpoint as CP

        chain = self.chain
        tip_bytes = C.block_byte_size(chain.tip) if chain.blocks else 0
        return (
            CHECKPOINT_FIXED_BYTES
            + CHECKPOINT_OUTPUT_ROW_BYTES * len(chain.outputs)
            + CHECKPOINT_TAG_ROW_BYTES * len(chain.spent_tags)
            + CHECKPOINT_POOL_ROW_BYTES * max(0, len(chain.pool) - CP.DECOYS)
            + CHECKPOINT_SMALL_ROW_BYTES * (len(chain.treasury) + len(chain.immature))
            + 2 * tip_bytes
        )

    def _save_checkpoint(self, state: dict, *, limit: int | None = None) -> int:
        """Persist a snapshot atomically, STREAMED; return its encoded size in bytes (0 on failure).

        PLAN N-11: the old form was `temporary.write_text(json.dumps(state))`, which built the
        whole document as a string and then encoded it again -- two full copies of the ledger
        on the save path, on top of the dict `CP.snapshot` had already built. `iterencode`
        yields the same bytes one value at a time, so the peak here is one encoded string.

        ``limit`` (bytes) makes the write refuse a document that turned out larger than the
        checkpoint protocol bound: the temporary file is discarded and **the previous
        checkpoint file is left in place**, so a wrong estimate can never replace a servable
        snapshot with an unservable one. Best effort by design: the checkpoint is a sync
        accelerator, not state.
        """
        if not self.persist or not state:
            return 0
        path = self.data_dir / CHECKPOINT_FILE
        temporary = path.with_name(f".{path.name}.tmp-{os.getpid()}")
        encoder = json.JSONEncoder(separators=(",", ":"))
        size = 0
        try:
            # `newline=""` keeps the bytes identical to `json.dumps(...).encode()` on every
            # platform: the compact document contains no literal newlines, but a future value
            # must not be silently re-encoded by Windows text translation.
            with temporary.open("w", encoding="utf-8", newline="") as handle:
                for chunk in encoder.iterencode(state):
                    handle.write(chunk)
                    size += len(chunk)
            if limit is not None and size > limit:
                self.log.event(
                    "checkpoint.save_refused", level="warn", bytes=size, limit=limit,
                    reason=(
                        "the streamed snapshot came out over the checkpoint protocol bound; "
                        "the previous checkpoint file is kept"
                    ),
                )
                temporary.unlink()
                return 0
            os.replace(temporary, path)
        except OSError as error:
            self.log.event("checkpoint.save_failed", level="warn", reason=str(error))
            try:
                temporary.unlink()
            except OSError:
                pass
            return 0
        return size

    def refresh_checkpoint(self) -> bool:
        """Snapshot the current state, sign it when configured, and persist it.

        A snapshot is taken under the chain lock (it walks the ledger, and a torn snapshot
        would describe a state that never existed). It is signed with this node's p2p key when
        that key is in the configured signer set -- the same Ed25519 primitive S-7 defined --
        and written beside the chain so it survives a restart.

        PLAN N-11: the whole-state cost is bounded before it is paid. The encoded size is
        estimated from the ledger's shape and the snapshot is **skipped** when it would exceed
        the protocol bound a peer could be served (`p2p.CHECKPOINT_MAX_BYTES`); the previous
        snapshot stays in place and in memory, and the reason is logged and reported in
        `status()`. The save is streamed, and the size it learns is the one `getcheckpoint`
        compares against the cap, so nothing here re-serialises the document to measure it.
        """
        from . import checkpoint as CP
        from . import p2p

        if self.chain.height < CHECKPOINT_INTERVAL:
            return False
        estimate = self._checkpoint_estimate_bytes()
        if estimate > p2p.CHECKPOINT_MAX_BYTES:
            self._checkpoint_skip_reason = (
                f"the ledger would encode to roughly {estimate} bytes of snapshot, over the "
                f"{p2p.CHECKPOINT_MAX_BYTES}-byte bound a checkpoint can be served at; the "
                "previous snapshot is kept and no new one is taken (PLAN N-11)"
            )
            self.log.event(
                "checkpoint.skipped", level="debug", height=self.chain.height,
                estimate_bytes=estimate, bound=p2p.CHECKPOINT_MAX_BYTES,
                reason=self._checkpoint_skip_reason,
            )
            return False
        with self.lock:
            state = CP.snapshot(self.chain)
            height = self.chain.height
        signer = self._checkpoint_signer_key()
        if signer is not None:
            state = CP.sign(state, signer)
        size = self._save_checkpoint(state, limit=p2p.CHECKPOINT_MAX_BYTES) if self.persist else 0
        if not size:
            # Not persisted (an in-memory node, a test) or the write failed: measure with the
            # streaming encoder, bounded by the same cap the serving path checks.
            measured = p2p.json_encoded_size_within(state, p2p.CHECKPOINT_MAX_BYTES)
            if measured is None:
                self._checkpoint = None
                self._checkpoint_bytes = None
                self._checkpoint_skip_reason = (
                    "the snapshot exceeded the checkpoint protocol bound while being measured; "
                    "it is not kept in memory (PLAN N-11)"
                )
                self.log.event(
                    "checkpoint.skipped", level="warn", height=height,
                    bound=p2p.CHECKPOINT_MAX_BYTES, reason=self._checkpoint_skip_reason,
                )
                return False
            size = measured
        if size > p2p.CHECKPOINT_MAX_BYTES:
            # The estimate is an upper bound, so this is defensive: drop rather than keep state
            # over the bound in memory.
            self._checkpoint = None
            self._checkpoint_bytes = None
            self._checkpoint_skip_reason = (
                f"the encoded snapshot is {size} bytes, over the per-message bound of "
                f"{p2p.CHECKPOINT_MAX_BYTES}; it is not kept in memory (PLAN N-11)"
            )
            self.log.event(
                "checkpoint.skipped", level="warn", height=height, encoded_bytes=size,
                bound=p2p.CHECKPOINT_MAX_BYTES, reason=self._checkpoint_skip_reason,
            )
            return False
        self._checkpoint = state
        self._checkpoint_bytes = size
        self._checkpoint_skip_reason = None
        self.log.event(
            "checkpoint.refreshed", height=height, signed=signer is not None, bytes=size,
        )
        return True

    def _maybe_refresh_checkpoint(self) -> None:
        """Refresh the snapshot at CHECKPOINT_INTERVAL boundaries, never twice at one height."""
        if self.chain.height < CHECKPOINT_INTERVAL:
            return
        if self.chain.height % CHECKPOINT_INTERVAL:
            return
        if self._checkpoint is not None:
            try:
                if int(self._checkpoint.get("height", -1)) == self.chain.height:
                    return
            except (TypeError, ValueError):
                pass
        self.refresh_checkpoint()


    # ------------------------------------------------------------------ relay (PLAN N-8)
    @staticmethod
    def _relay_refusal_is_transient(outcome) -> bool:
        """Whether an announcement answer is the peer's backpressure rather than a verdict.

        The receiver refuses with ``error`` + a "retry shortly" reason when its verification
        queue / work budget is full (N-8); that is not a refusal of the ITEM, so a consensus
        block must be retried rather than lost (see `BLOCK_RELAY_RETRY_DELAYS`).
        """
        return (
            isinstance(outcome, str)
            and outcome.startswith("refused:")
            and "retry shortly" in outcome
        )

    def _retrying_relay_call(self, queue, peer_text, make_call, *, kind, label, attempt=0):
        """One relay job for one peer, resubmitting itself (later, on a timer) if throttled.

        The delay schedule is per item kind (`BLOCK_RELAY_RETRY_DELAYS`,
        `TX_RELAY_RETRY_DELAYS`) because losing a block stalls every later block at that peer,
        while losing a transaction announcement costs a mempool sync. Only the receiver's own
        "retry shortly" backpressure is retried; a refusal of the item (bad block, bad
        transaction) is final and is reported.
        """
        delays = BLOCK_RELAY_RETRY_DELAYS if kind == "block" else TX_RELAY_RETRY_DELAYS

        def call():
            outcome = make_call(peer_text)
            if (
                attempt < len(delays)
                and self._relay_refusal_is_transient(outcome)
            ):
                delay = delays[attempt]
                self.log.event(
                    "p2p.relay_retry", level="info", queue=queue.name,
                    peer=_peer_key(peer_text), label=label, attempt=attempt + 1,
                    delay_s=delay, reason=outcome,
                )
                timer = threading.Timer(
                    delay,
                    self._resubmit_relay,
                    args=(queue, peer_text, make_call, kind, label, attempt + 1),
                )
                timer.daemon = True
                timer.start()
            return outcome

        return call

    def _resubmit_relay(self, queue, peer_text, make_call, kind, label, attempt) -> None:
        """Timer callback: put a throttled block announcement back on the relay queue."""
        try:
            job = self._retrying_relay_call(
                queue, peer_text, make_call, kind=kind, label=label, attempt=attempt
            )
            self._queue_relay(queue, peer_text, job, kind=kind, label=label)
        except Exception as error:  # noqa: BLE001 - a timer thread must not die silently
            self.log.event(
                "p2p.relay_failed", level="warn", queue=getattr(queue, "name", "?"),
                peer=_peer_key(peer_text), label=label,
                reason=f"{type(error).__name__}: {error}",
            )

    def _relay_to_peers(self, queue, make_call, *, kind: str, label: str, wait: bool) -> dict:
        """Enqueue one relay job per peer and return the per-peer report (PLAN N-8).

        ``wait=False`` (the shipped default) returns as soon as the jobs are queued, with each
        peer marked ``"queued"``; the flood happens on the bounded relay workers and the caller
        -- the miner, a wallet send, a peer's accepted block -- never waits for it. That is the
        fix for F-4's measured 120 s `broadcast_block`: a slow or dead downstream peer can no
        longer hold the node that produced the item.

        ``wait=True`` is the explicit blocking form used by tests and tooling: it waits for
        THIS broadcast's jobs only (not for unrelated queued work), bounded by
        `RELAY_WAIT_TIMEOUT`, and reports the real per-peer outcome -- including
        ``"unreachable: ..."`` and ``"timed out waiting for relay"``.

        A full relay queue is a DROP for that peer, reported as ``"dropped: ..."``. Relaying is
        best effort by design (N-5's contract already said so); what N-8 adds is that dropping
        is counted, logged, bounded and never blocks the accepting path -- and that an item
        refused by the RECEIVER's transient backpressure is retried with backoff instead of
        being lost (`_retrying_relay_call`: blocks up to three times, transactions once).
        """
        from . import p2p

        results: dict[str, str] = {}
        jobs: dict[str, object] = {}
        for peer_text in list(self.peers):
            # Bind the peer into the closure: the job runs later, on a relay worker thread.
            call = self._retrying_relay_call(
                queue, peer_text, make_call, kind=kind, label=label
            )
            job = self._queue_relay(
                queue, peer_text, call, kind=kind, label=label
            )
            if job is None:
                results[peer_text] = "dropped: relay queue full"
            else:
                results[peer_text] = "queued"
                jobs[peer_text] = job
        if wait and jobs:
            deadline = time.monotonic() + RELAY_WAIT_TIMEOUT
            for peer_text, job in jobs.items():
                remaining = max(0.1, deadline - time.monotonic())
                try:
                    results[peer_text] = job.wait(remaining)
                except p2p.QueueTimeout:
                    results[peer_text] = "timed out waiting for relay"
                except (p2p.PeerError, OSError) as error:
                    results[peer_text] = f"unreachable: {error}"
        return results

    def broadcast_block(self, block, *, wait: bool = False) -> dict:
        """Announce a newly accepted block to every configured peer; serve the ones that lack it.

        PLAN N-5: one announcement per peer plus the bodies that peer asked for, not a blind
        push of the whole block. A peer that already has the block answers with an empty
        want-list, so a block is fetched once per node and relayed once per edge. The local
        dedup window is updated first, so a peer echoing the block back is answered as known.

        PLAN N-8: **non-blocking by default.** The shipped synchronous form walked the peer
        list and waited for each peer's whole downstream flood before returning, which is what
        F-4 measured as `49 edges x per-hop validation` (35 s for one spend) and what made
        `mine()` block for 120 s on a full block. Now each peer gets a job on the bounded block
        relay queue and the call returns; `wait=True` restores the blocking form for tests and
        tooling that need it. The relay jobs are only ever created for a block the caller has
        already accepted (the verification worker is the peer path's only caller), which is the
        safety property behind "never relay a block this node would reject".
        """
        from . import p2p

        # Only a block this node actually holds is announced: a stray block (a competing branch
        # a test hands us) must not be recorded as "seen" here or a later honest announcement of
        # it would be answered as known.
        self._remember_block_if_ours(block)
        block_hash = block.block_hash().hex()
        return self._relay_to_peers(
            self.block_relay_queue,
            lambda peer_text: self._announce(
                # Every outbound message goes through `_peer`, which carries this node's key
                # and its trust policy (the S-05 lesson: one helper, no hand-built clients).
                self._peer(peer_text, timeout=p2p.GOSSIP_TIMEOUT),
                blocks=[block],
            ),
            kind="block",
            label=block_hash[:16],
            wait=wait,
        )


    def _announce(self, peer, *, blocks=(), transactions=()) -> str:
        """Announce inventory to one authenticated peer and serve exactly what it lacks.

        One session carries the whole exchange: `inv` (what we have), the peer's `getdata` reply
        (what it lacks), then one `block`/`tx` body per requested item, over the same connection.
        That is what the multi-request-per-connection design exists for, and it means a relay
        step costs one handshake, not one per message.

        Returns ``"ok"`` when the exchange completed and at least one body was served,
        ``"known"`` when the peer wanted nothing (it already had the item), and
        ``"refused: ..."`` when a peer rejected a body it asked for. Transport failures are
        raised so the caller can report them as unreachable.

        The peer is not asked to trust us about what we will serve: a hash in its want-list that
        we did not announce is ignored. Its want-list is itself decoded with the protocol caps,
        so a hostile reply cannot make this node push unbounded data either.
        """
        from . import p2p

        blocks_by_hash = {}
        for block in blocks:
            blocks_by_hash[block.block_hash().hex()] = block
        payloads_by_id = {}
        for payload in transactions:
            payloads_by_id[self.transaction_key(payload)] = payload
        pushed = 0
        connection, session = peer.session()
        with connection:
            reply = session.request(
                {
                    "type": "inv",
                    "blocks": p2p.encode_inventory(blocks_by_hash),
                    "txs": p2p.encode_inventory(payloads_by_id),
                }
            )
            if reply.get("type") == "error":
                # A v4 peer from before N-5 does not know `inv` and answers with a transport-level
                # error. Fall back to the direct push this code sent before inventory relay, so a
                # mixed deployment still moves blocks and transactions (one hop, no dedup across
                # hops). The change is additive precisely so this case can exist.
                self.log.event(
                    "p2p.inv_unsupported", level="debug", peer=f"{peer.host}:{peer.port}",
                    reason=str(reply.get("reason", "")),
                )
                # A body reply arrives only after the peer validates the body (real proof
                # checks per transaction), so this socket wait is the long one.
                connection.settimeout(p2p.GOSSIP_VERIFY_TIMEOUT)
                for block in blocks_by_hash.values():
                    session.request(
                        {"type": "block", "block": block.to_wire(),
                         "hash": block.block_hash().hex()}
                    )
                    pushed += 1
                for payload in payloads_by_id.values():
                    session.request({"type": "tx", "payload": payload})
                    pushed += 1
                return "ok"
            if reply.get("type") != "getdata":
                raise p2p.PeerError(
                    f"the peer answered an inventory announcement with "
                    f"{reply.get('type')!r}, not a getdata request"
                )
            wanted_blocks = p2p.decode_inventory(reply, "blocks", p2p.GETDATA_MAX_BLOCKS)
            wanted_txs = p2p.decode_inventory(reply, "txs", p2p.GETDATA_MAX_TXS)
            # From here on every reply waits on the peer's validation, not on a cheap lookup.
            connection.settimeout(p2p.GOSSIP_VERIFY_TIMEOUT)
            for wanted in wanted_blocks:
                block = blocks_by_hash.get(wanted.hex())
                if block is None:
                    continue  # asked for something we did not announce: not ours to serve
                answer = session.request(
                    {"type": "block", "block": block.to_wire(), "hash": wanted.hex()}
                )
                pushed += 1
                if answer.get("type") == "error":
                    return f"refused: {answer.get('reason', 'no reason given')}"
            for wanted in wanted_txs:
                payload = payloads_by_id.get(wanted.hex())
                if payload is None:
                    continue
                answer = session.request({"type": "tx", "payload": payload})
                pushed += 1
                if answer.get("type") == "error":
                    return f"refused: {answer.get('reason', 'no reason given')}"
        if pushed:
            self.log.event(
                "p2p.inv_served", level="debug", peer=f"{peer.host}:{peer.port}", items=pushed,
            )
            return "ok"
        return "known"

    # ------------------------------------------------- storage-degraded mode (S-8)
    @property
    def degraded(self) -> bool:
        """True while a state save has failed with ENOSPC and mining is refused (PLAN S-8).

        The details behind the flag are `storage_report()`; the flag itself is what the write
        paths check, so there is exactly one answer to "may this node accept new state?".
        """
        return self._storage_degraded is not None

    def storage_report(self) -> dict:
        """The node's disk/degraded state as `/api/status` publishes it (PLAN S-8).

        Always present and never raises: an operator or a monitor must be able to ask "is this
        node refusing writes, and why?" without a second request that might itself fail.
        `last_persisted_height` is the tip the state file ACTUALLY holds, which is what lets a
        reader see that the node's memory may be ahead of its disk while the save is owed.
        """
        with self._storage_lock:
            degraded = None if self._storage_degraded is None else dict(self._storage_degraded)
            persisted_height = self._persisted_height
            recoveries = self._storage_recoveries
            held = len(self._unannounced_blocks)
        report = {
            "persisted": bool(self.persist),
            "full": degraded is not None,
            "degraded": degraded is not None,
            "errno": degraded["errno"] if degraded is not None else None,
            "mining": "refused" if degraded is not None else "allowed",
            "last_persisted_height": persisted_height,
            "recoveries": recoveries,
        }
        if degraded is not None:
            report.update(
                {
                    "since": degraded["since"],
                    "last_attempt": degraded["last_attempt"],
                    "failed_saves": degraded["failed_saves"],
                    "reason": degraded["reason"],
                    "memory_height": self.chain.height,
                    "unannounced_blocks": held,
                    "what_to_do": (
                        "free space on the filesystem holding this node's data directory. "
                        "Writes resume on the next successful save -- the next mining or "
                        "submitting attempt retries the owed one first -- and no restart is "
                        "needed; reads keep being served meanwhile."
                    ),
                }
            )
        return report

    def _mark_storage_degraded(self, error: OSError) -> None:
        """Enter (or remain in) degraded mode after an ENOSPC save failure (PLAN S-8).

        Logged **once per transition** at `error` level with the stable
        `STORAGE_DISK_FULL_EVENT` name. Repeated failures are counted in `failed_saves` rather
        than written again: a full disk makes every write fail, and ten thousand identical log
        lines would bury the one line an operator needs. The event carries the failed save's
        errno and reason, the height the disk still holds and the height memory holds, so the
        gap is visible from the log alone.
        """
        now = time.time()
        entered = False
        with self._storage_lock:
            if self._storage_degraded is None:
                self._storage_degraded = {
                    "errno": int(error.errno or errno.ENOSPC),
                    "reason": str(error),
                    "since": now,
                    "last_attempt": now,
                    "failed_saves": 1,
                    "last_persisted_height": self._persisted_height,
                }
                entered = True
            else:
                state = self._storage_degraded
                state["reason"] = str(error)
                state["last_attempt"] = now
                state["failed_saves"] += 1
            report = dict(self._storage_degraded)
        if entered:
            self.log.event(
                STORAGE_DISK_FULL_EVENT,
                level="error",
                errno=report["errno"],
                reason=report["reason"],
                last_persisted_height=report["last_persisted_height"],
                memory_height=self.chain.height,
                state_file=str(self.data_dir / store.STATE_FILE),
                mining="refused",
                what_to_do=(
                    "free space on the filesystem holding the data directory. Writes resume on "
                    "the next successful save (mining or submitting retries the owed save "
                    "first); reads and peer serving continue meanwhile."
                ),
            )

    def _note_save_succeeded(self) -> None:
        """Record a durable tip, leave degraded mode, and announce held blocks (PLAN S-8).

        This is the recovery half: a full disk can be fixed without restarting, because the
        first save that succeeds clears the flag and logs `STORAGE_RECOVERED_EVENT` with how
        long the node was degraded and how many saves failed. A block that was applied while
        degraded was deliberately never announced (`mine` raises before its broadcast; a peer
        block is answered as "not durable, retry"); it is durable now, so it is announced here
        instead of being lost to the relay.
        """
        recovered = None
        with self._storage_lock:
            self._persisted_height = self.chain.height
            if self._storage_degraded is not None:
                recovered = self._storage_degraded
                self._storage_degraded = None
                self._storage_recoveries += 1
                held = list(self._unannounced_blocks)
                self._unannounced_blocks.clear()
            else:
                held = []
        if recovered is None:
            return
        self.log.event(
            STORAGE_RECOVERED_EVENT,
            level="info",
            failed_saves=recovered["failed_saves"],
            degraded_seconds=round(time.time() - recovered["since"], 3),
            height=self.chain.height,
            unannounced_blocks=len(held),
        )
        for block in held:
            try:
                self.broadcast_block(block)
            except Exception as error:  # noqa: BLE001 - relaying is best effort, recovery is not
                self.log.event(
                    "storage.announce_failed",
                    level="warn",
                    height=getattr(block, "height", None),
                    reason=str(error),
                )

    def _remember_unannounced_block(self, block) -> None:
        """Hold one applied-but-unpersisted block for announcement after the next save (S-8).

        A block only reaches this method through a failed save, and every path that can apply a
        block is refused while degraded -- so this holds at most the one block whose save was the
        failure. It is NOT a queue of unpersisted chain state: the chain itself is retained (with
        its ledger journal) and persisted by the retry; this is only the announcement that was
        skipped, so a block this node made durable later is still propagated.
        """
        with self._storage_lock:
            if len(self._unannounced_blocks) < UNANNOUNCED_BLOCKS_MAX:
                self._unannounced_blocks.append(block)
                return
        self.log.event(
            "storage.unannounced_overflow",
            level="warn",
            height=getattr(block, "height", None),
            reason=(
                f"more than {UNANNOUNCED_BLOCKS_MAX} applied-but-unpersisted blocks are already "
                "waiting to be announced; this one will be learned by peers through a chain sync"
            ),
        )

    def _refuse_write_if_degraded(self, action: str) -> None:
        """Refuse a state change while degraded, after one attempt to clear the flag (S-8).

        The retry is what makes recovery possible without a restart: after the disk is fixed,
        the next write attempt (the operator's mine/send, the auto-miner, a peer message) saves
        the state that was owed, clears the flag and proceeds normally. If the retry still
        fails, the operation is refused rather than allowed to mutate memory that cannot be
        persisted -- that is the safety property, not an outage.
        """
        if not self.persist or self._storage_degraded is None:
            return
        try:
            self._persist()
        except OSError as error:
            if error.errno != errno.ENOSPC:
                # Still degraded from the earlier ENOSPC; keep the refusal, but record why the
                # recovery attempt failed too (never silently swallow any write error).
                self.log.event(
                    "storage.retry_failed",
                    level="warn",
                    action=action,
                    errno=error.errno,
                    reason=str(error),
                )
        if self._storage_degraded is not None:
            raise StorageDegradedError(self.storage_report(), action)

    def _persist(self) -> None:
        """Write the chain, entering/leaving the S-8 degraded mode on a full disk.

        The store has already proven (`docs/S-8-CAPACITY.md`) that an ENOSPC save leaves the last
        committed state intact and raises `OSError(ENOSPC)` (the document-era measurement showed
        byte-for-byte; the database rolls the transaction back). This method is the node's one
        save seam, and it does three things with that error:

        * **records it** -- `_mark_storage_degraded` sets the degraded flag and logs
          `storage.disk_full` once at error level, so a node that cannot write is a *state* the
          node reports, not a traceback;
        * **re-raises it, never swallows it** -- the caller must know the write did not happen.
          A non-ENOSPC `OSError` (EIO, EBUSY, EROFS) is re-raised untouched and does NOT set the
          flag: treating a corrupt or unreadable database as "disk full, retry later" would hide
          exactly the failures an operator must see;
        * **clears the flag on success** -- `_note_save_succeeded` updates the persisted height,
          leaves degraded mode and announces any block held from the failed save.

        Reads are never touched here. `save_chain` keeps the chain's ledger journal until the
        commit returns, so the next save retries exactly the rows that were owed.
        """
        if not self.persist:
            return
        try:
            store.save_chain(self.chain, self.data_dir)
        except OSError as error:
            if error.errno == errno.ENOSPC:
                self._mark_storage_degraded(error)
            raise
        self._note_save_succeeded()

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
        """Confirmed transactions from blocks, then pending ones from the mempool (W-8 shape).

        Every entry carries the full `txid` (the truncated `id` is kept for the existing clients),
        the number of `confirmations`, the saved `label` for it if any, and -- for a pending
        transaction -- whether it is still `replaceable`. The fields exist so the CLI and the GUI
        can show how deeply a transaction is buried and can offer a replacement or cancellation
        only while that is still possible.
        """
        labels = self.settings.get("tx_labels")
        labels = labels if isinstance(labels, dict) else {}
        anchor_hex = chain_anchor_hex(self.chain)
        entries = []
        for block in reversed(self.chain.blocks):
            confirmations = self.chain.height - block.height + 1
            for payload in reversed(block.transactions):
                txid = C.transaction_id(payload).hex()
                entries.append(
                    {
                        "status": "confirmed",
                        "height": block.height,
                        "timestamp": block.timestamp,
                        "fee": payload.get("fee", 0),
                        "value": sum(int(note["value"]) for note in payload.get("outputs", [])),
                        "outputs": len(payload.get("outputs", [])),
                        "id": txid[:16],
                        "txid": txid,
                        "confirmations": confirmations,
                        "label": labels.get(txid),
                        "replaceable": False,
                    }
                )
        for identifier, payload in reversed(list(self.chain.mempool.items())):
            txid = identifier.hex()
            entries.append(
                {
                    "status": "pending",
                    "height": None,
                    "timestamp": None,
                    "fee": payload.get("fee", 0),
                    "value": sum(int(note["value"]) for note in payload.get("outputs", [])),
                    "outputs": len(payload.get("outputs", [])),
                    "id": txid[:16],
                    "txid": txid,
                    "confirmations": 0,
                    "label": labels.get(txid),
                    "replaceable": bool(
                        anchor_hex is not None and payload.get("anchor") == anchor_hex
                    ),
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
    def _burned_report(self) -> dict:
        """The burned treasury: a live figure, never a balance anyone can spend.

        Reported with the words that make the distinction hard to miss, because the field name `treasury`
        invites exactly the wrong assumption. A client that wants "how much money is in the fund" must come
        away with "there is no fund; here is what has been burned".
        """
        supply = self.chain.total_supply()
        burned = supply.get("treasury", 0)
        return {
            # PLAN E-8: an amount is INTEGER ATOMS in every machine field; the unit rendering is the
            # canonical `format_atoms` string, never a binary float (a float would be a second,
            # lossy rendering of a value that has an exact one).
            "atoms": burned,
            "units": U.format_atoms(burned),
            "spendable": False,
            "policy": "burned",
            "what": (
                "10% of every block's emission is booked to a treasury entry that NO RULE CAN SPEND and no "
                "key holds. It is a burn, not a fund: the atoms are counted in `supply.minted` and in the "
                "conservation identity, and they never become a note. This figure is the running total, "
                "exposed so it can be watched and audited, not so it can be claimed."
            ),
            "by_height": len(self.chain.treasury) if hasattr(self.chain, "treasury") else 0,
        }

    def status(self) -> dict:
        from . import p2p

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

            # PLAN S-5: the storage decision, visible at runtime rather than only in a document. A
            # pruned node validates identically to an archival one; only historical body availability differs.
            "storage": self.chain.storage_profile(),
            "outputs": len(self.chain.outputs),
            # PLAN S-8: the disk/degraded state, machine-readable and always present. `full` is
            # the stable field to branch on; `errno` is 28 (ENOSPC) while degraded; `mining` says
            # whether the node accepts new blocks; `last_persisted_height` is what the state file
            # actually holds (which can lag `height` while a save is owed). Reads, including this
            # route, keep working while the node is degraded.
            "disk": self.storage_report(),
            # P0-7: exact ledger accounting, and whether it balances.
            "supply": self.chain.total_supply(),
        # The "treasury" is 10% of every block's EMISSION, booked at the height that credited it. No rule
        # can spend it and no key holds it: it is a BURN. The figure is exposed because it is a real,
        # auditable quantity and an operator should be able to watch it grow -- but it is deliberately not
        # called a fund, because a fund implies a spender. See docs/TREASURY.md and DECISIONS.md D10.
        "burned": self._burned_report(),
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
            # PLAN N-10: the catch-up policy, visible instead of hidden. `getchain` is a bounded
            # convenience for a small chain; the batched messages are the only way to catch up
            # with a real one. The checkpoint block reports whether a peer-served snapshot could
            # be verified here at all (unset signer set = never adopt one).
            "sync": {
                "headers_first": True,
                "max_headers_per_call": p2p.SYNC_MAX_HEADERS,
                "header_batch": p2p.SYNC_HEADER_MAX,
                "block_batch": p2p.GETDATA_MAX_BLOCKS,
                "getchain_max_blocks": p2p.GETCHAIN_MAX_BLOCKS,
                "getchain_max_bytes": p2p.GETCHAIN_MAX_BYTES,
                "checkpoint_max_bytes": p2p.CHECKPOINT_MAX_BYTES,
            },
            "checkpoint": {
                "configured": bool(self.checkpoint_signers),
                "signers": len(self.checkpoint_signers),
                "threshold": (
                    self.checkpoint_threshold
                    if self.checkpoint_threshold is not None
                    else len(self.checkpoint_signers) or None
                ),
                "signed": bool(
                    self._checkpoint and "signatures" in self._checkpoint
                ),
                "height": (
                    self._checkpoint.get("height") if self._checkpoint else None
                ),
                # PLAN N-11: the snapshot is a whole-ledger object, so its encoded size and the
                # reason a refresh was skipped (a ledger past the transferable bound keeps its
                # previous snapshot on purpose) are operator-visible rather than silent.
                "bytes": self._checkpoint_bytes,
                "max_bytes": p2p.CHECKPOINT_MAX_BYTES,
                "refresh_skipped": self._checkpoint_skip_reason,
                "file": CHECKPOINT_FILE,
                "interval_blocks": CHECKPOINT_INTERVAL,
            },
            # PLAN W-8: what this chain actually does about fees. It is a flat minimum, not a
            # market; reporting it explicitly is the honest alternative to a "recommended fee"
            # that would imply an auction the chain does not have.
            "fees": self.fee_policy(),
            # PLAN N-2: the node's own identity, and whether it authorises by allowlist.
            # The public key is public; it is what peers put in their allowlists, so an
            # operator needs to be able to read it without opening a key file.
            "p2p": {
                # The transport's version, read from the protocol module rather than restated:
                # this field said 2 while the transport was already at v4, which is exactly the
                # kind of stale copy of a protocol constant an operator would trust.
                "protocol": p2p.PROTOCOL_VERSION,
                "identity": self.p2p_key.public_hex,
                "policy": self.p2p_trust.describe(),
                "allowed_keys": len(self.p2p_trust.allowed),
                "identity_file": NODE_KEY_FILE,
                # PLAN N-5: the relay's bounded state, visible instead of hidden. `seen_*` are
                # the dedup windows (their caps are fixed at construction). The peer address
                # table and outbound selection are reported under `discovery` (PLAN N-6).
                "gossip": {
                    "seen_blocks": len(self.seen_blocks),
                    "seen_blocks_max": self.seen_blocks.maximum,
                    "seen_txs": len(self.seen_txs),
                    "seen_txs_max": self.seen_txs.maximum,
                    "inv_max_blocks": p2p.INV_MAX_BLOCKS,
                    "inv_max_txs": p2p.INV_MAX_TXS,
                    "getdata_max_blocks": p2p.GETDATA_MAX_BLOCKS,
                    "getdata_max_txs": p2p.GETDATA_MAX_TXS,
                    "getdata_max_bytes": p2p.GETDATA_MAX_BYTES,
                    "mempool_sync_max": p2p.MEMPOOL_SYNC_MAX,
                },
                # PLAN N-6: address discovery state. `store` is the persisted peer table
                # (counts, liveness, selected outbound slots, refusals); `seeds` is what the
                # operator configured and where it came from. The selection parameters are
                # reported so an operator can see WHY a peer was not admitted instead of
                # guessing at the bucket policy.
                "discovery": {
                    "store": self.peer_store.report(),
                    "seeds": self.seed_config.describe(),
                    "outbound": list(self.peers),
                    "outbound_slots": p2p.DISCOVERY_OUTBOUND_SLOTS,
                    "bucket_cap": p2p.DISCOVERY_BUCKET_CAP,
                    "addresses_per_reply": p2p.DISCOVERY_MAX_ADDRESSES,
                    "dials_per_reply": p2p.DISCOVERY_DIALS_PER_CALL,
                },
                # PLAN N-8: the queues and work budgets are the DoS-hardening state, reported
                # live instead of hidden. `depth`/`active` show the node's current backlog;
                # `refused` is the backpressure count (work declined cheaply); `cpu_ms_*` is
                # the measured cost of work each queue actually did, per peer too; `budgets`
                # shows what is left for the next item. An operator under attack can see which
                # peer is consuming the node rather than guessing.
                "queues": {
                    "verification": self.verify_queue.stats(),
                    "block_relay": self.block_relay_queue.stats(),
                    "tx_relay": self.tx_relay_queue.stats(),
                },
                "budgets": {
                    "verify_units_burst": PEER_VERIFY_BURST,
                    "verify_units_per_10s": round(
                        PEER_VERIFY_BURST * 10.0 / PEER_VERIFY_INTERVAL, 2
                    ),
                    "verify_per_peer_units_burst": PEER_VERIFY_PER_PEER_BURST,
                    "verify_per_peer_units_per_10s": round(
                        PEER_VERIFY_PER_PEER_BURST * 10.0 / PEER_VERIFY_PER_PEER_INTERVAL, 2
                    ),
                    "verify_node_tokens": round(self.peer_verify_budget.available(), 2),
                    "data_burst_bytes": PEER_DATA_BURST_BYTES,
                    "data_rate_bytes_per_s": PEER_DATA_RATE_BYTES,
                    "data_node_tokens": int(self.peer_data_budget.available()),
                    "message_burst": PEER_MESSAGE_BURST,
                    "message_node_burst": NODE_MESSAGE_BURST,
                    "message_node_tokens": round(self.node_message_budget.available(), 1),
                    "peers_accounted": len(self.peer_budgets),
                    "top_peers_by_cpu": self.peer_budgets.report(),
                },
                # PLAN N-7: identity-based consequences, the limits that bound a connection
                # flood, and the aggregate in-flight byte bound -- all visible live. `limits`
                # states what each number prevents (the doc has the full argument); `scoring`
                # is the accumulating evidence and the rule weights; `bans` is what has been
                # remembered, persisted and for how long; `inbound_bytes` is the node-wide
                # reservation that closes N-11's per-message aggregate gap.
                "limits": {
                    "max_inbound_connections": MAX_PEER_CONNECTIONS,
                    "max_inbound_per_identity": p2p.INBOUND_MAX_PER_IDENTITY,
                    "max_inbound_per_prefix": p2p.INBOUND_MAX_PER_PREFIX,
                    "inbound_inflight_bytes": p2p.NODE_INBOUND_INFLIGHT_BYTES,
                    "inbound_inflight_bytes_per_identity": p2p.PEER_INBOUND_INFLIGHT_BYTES,
                    "inbound_memory_bound": p2p.NODE_INBOUND_MEMORY_BOUND,
                },
                "inbound_bytes": self.inbound_budget.describe(),
                "listener": (
                    self.p2p_server.stats() if self.p2p_server is not None else None
                ),
                "scoring": self.peer_scoring.report(),
                "bans": self.ban_store.report(),
            },
            "wallet": {
                "fingerprint": self.faucet.fingerprint,
                "fresh": self.wallet_created,
                # PLAN W-3: the wallet is encrypted at rest. `fresh` still means "this run
                # created the wallet"; `encrypted` says the on-disk copy is a keystore, and
                # `legacy_phrase_file` is the plaintext file this build will migrate and
                # remove, never one it writes. `passphrase_source` shows when the unattended
                # (less safe) path is in use; it is not a secret.
                "keystore_file": WALLET_KEYSTORE_FILE,
                "encrypted": bool(self.persist),
                "legacy_phrase_file": WALLET_FILE,
                "passphrase_source": self.wallet_passphrase_source or "none",
                "unattended": self.wallet_passphrase_source
                in UNATTENDED_PASSPHRASE_SOURCES,
            },
            "faucet": {
                "address": self.faucet.accounts[0].short,
                "full_address": self.faucet.accounts[0].address,
                "balance": self.faucet.balance,
                "notes": sum(len(account.notes) for account in self.faucet.accounts),
                "accounts": len(self.faucet.accounts),
                # The name `faucet` predates the burn (docs/GENESIS.md): this is the NODE'S
                # WALLET, not a disbursement service. The testnet faucet, when one is enabled,
                # is reported separately under `testnet_faucet` (PLAN A-6).
                "role": "node wallet (historical name; not a disbursement service)",
            },
            "testnet_faucet": self._faucet_status(),
            # PLAN A-7: the merchant indexer's state, including the delivery limit it is honest
            # about (a bounded outbox) and the fact that "final" is weak subjectivity.
            "webhooks": self._webhooks_status(),
            "backend": prover.BACKEND.value,
            "parameters": {
                "q": 4294966337,
                "depth": P.DEPTH,
                "tag_rows": P.TAG_ROWS,
                "ring": 32 ** P.DEPTH,
            },
        }

    def _faucet_status(self) -> dict:
        """The faucet's status for `/api/status`, never an exception.

        `/api/status` is the node's health route; a faucet that has become unavailable (for
        example a build that now signs for another network) must be REPORTED there, not make
        the whole status request fail. The dedicated `GET /api/faucet` still answers with the
        refusal and its status code.
        """
        if self.testnet_faucet is None:
            return {
                "enabled": False,
                "route": F.FAUCET_ROUTE,
                "why": (
                    f'no {F.FAUCET_CONFIG_FILE} with "enabled": true in the data directory; '
                    "see docs/FAUCET.md"
                ),
            }
        try:
            return self.testnet_faucet.status()
        except F.FaucetRefused as error:
            return {"enabled": False, "route": F.FAUCET_ROUTE, "why": str(error), "code": error.code}

    # --------------------------------------------------- webhook indexer (PLAN A-7)
    def _index_block_for_webhooks(self, block) -> None:
        """Hand one applied block to the indexer. Must never raise into block processing.

        Called under `self.lock` from every path that applies a block -- mining, a verified peer
        block, and (via `_reconcile_webhooks`) a chain adoption -- so the indexer sees the same
        chain, in the same order, that the ledger does. The scan is bounded work on one block's
        outputs; the HTTP delivery is on the indexer's worker thread, so a slow consumer cannot
        stall this call (PLAN N-8's rule, applied to webhooks).
        """
        indexer = self.webhooks
        if indexer is None:
            return
        try:
            indexer.observe_block(block)
        except Exception as error:  # noqa: BLE001 - a webhook bug must not stop a block
            self.log.event(
                "webhooks.index_failed",
                level="error",
                reason=str(error),
                height=getattr(block, "height", None),
            )
            # The index may now lag the chain; re-derive it from the chain this node holds rather
            # than stall silently. `reconcile` is idempotent, so already-queued events are not
            # duplicated (their ids are remembered).
            try:
                indexer.reconcile(self.chain)
            except Exception as reconcile_error:  # noqa: BLE001
                self.log.event(
                    "webhooks.reconcile_failed",
                    level="error",
                    reason=str(reconcile_error),
                )

    def _reconcile_webhooks(self) -> None:
        """Re-derive the index after a chain adoption. Never raises into the sync path."""
        indexer = self.webhooks
        if indexer is None:
            return
        try:
            indexer.reconcile(self.chain)
        except Exception as error:  # noqa: BLE001 - a webhook bug must not fail a sync
            self.log.event("webhooks.reconcile_failed", level="error", reason=str(error))

    def _webhooks_status(self) -> dict:
        """The indexer's status for `/api/status`, never an exception.

        `/api/status` is the node's health route; a disabled or broken indexer is reported there,
        not raised. The indexer also reports the delivery guarantee's limits, so an operator sees
        the outbox bound and the "not exactly-once" rule without reading the document.
        """
        indexer = getattr(self, "webhooks", None)
        if indexer is None:
            return {
                "enabled": False,
                "why": (
                    f'no {WH.WEBHOOK_CONFIG_FILE} with "enabled": true in the data directory; '
                    "see docs/WEBHOOKS.md"
                ),
            }
        try:
            return indexer.status()
        except Exception as error:  # noqa: BLE001 - status must not fail
            return {"enabled": False, "why": f"the webhook indexer reported an error: {error}"}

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
        """The pending transactions, with the data a replacement needs (W-8).

        `id` stays truncated for the existing listings, but `txid` is the full id a replacement
        names (or a unique prefix of it). `replaceable` says whether the payload is still anchored
        to the tip: a replacement re-signs the same anchor, so an unanchored payload has to be
        re-created by the wallet instead of replaced.
        """
        out = []
        for identifier, payload in self.chain.mempool.items():
            out.append(
                {
                    "id": identifier.hex()[:16],
                    "txid": identifier.hex(),
                    "fee": payload["fee"],
                    "outputs": len(payload["outputs"]),
                    "value": sum(int(note["value"]) for note in payload["outputs"]),
                    "replaceable": self.chain.payload_replaceable(payload),
                }
            )
        return out

    # ------------------------------------------------------- fee policy (W-8)
    def fee_policy(self) -> dict:
        """What this chain actually does about fees, stated instead of guessed (PLAN W-8).

        There is no fee market to estimate: the miner includes every pending transaction and
        orders them by transaction id (L-2), so no fee makes inclusion sooner or later. The fee
        is a floor (`MIN_FEE_ATOMS`) and, only when the mempool is full, an admission ratio that
        evicts the worst rate. Reporting the minimum as the recommendation is truthful here --
        paying more buys nothing today -- and the text says that rather than implying a market.
        """
        return {
            "atoms_per_unit": C.ATOMS_PER_UNIT,
            # PLAN E-8: the number of decimals a client must use when it renders atoms for a human.
            # Reported rather than assumed, so a client cannot hard-code a stale scale.
            "decimals": U.DECIMALS,
            "minimum_fee_atoms": C.MIN_FEE_ATOMS,
            "recommended_fee_atoms": C.MIN_FEE_ATOMS,
            "market": False,
            "inclusion": (
                "every transaction in the mempool is included in the next block this node mines; "
                "a fee above the minimum does not buy priority, because there is no priority "
                "ordering by fee"
            ),
            "ordering": "transaction id, not fee (L-2); there is no fee auction",
            "mempool": {
                "size": len(self.chain.mempool),
                "maximum": C.MEMPOOL_MAX,
                "eviction": "only when full, the worst fee rate is evicted",
            },
            "replacement": {
                "requires": (
                    "a strictly higher fee, exactly the same tags, and the same declared input "
                    "values; the old payload is evicted and only one of the two can be mined"
                ),
                "why": (
                    "the fee does not determine inclusion here, so a replacement changes the "
                    "payload (fee, outputs, recipient, or a cancellation back to the owner); it "
                    "does not outbid another transaction"
                ),
                "cancel": (
                    "a cancellation is a replacement that pays the note back to the sender "
                    "through their own meta-address, less the higher fee. A pending transaction "
                    "cannot be retracted from the chain: only a block spends a tag, and until "
                    "then nothing has been spent"
                ),
            },
        }

    # ---------------------------------------------------------------- writes
    def send(self, recipient: str, amount: int, fee: int) -> dict:
        """Build a real tagged spend from THIS NODE'S WALLET and submit it. Slow: ~1-2 minutes."""
        return self.send_from(self.faucet, recipient, amount, fee)

    def send_from(self, wallet: Wallet, recipient: str, amount: int, fee: int) -> dict:
        """Build and submit a real tagged spend from `wallet` against this node's chain.

        One implementation for both signing routes: `/api/send` (and `/rpc/v1/send`) pass the
        node's wallet, and the testnet faucet (PLAN A-6) passes its own funded source wallet so a
        faucet payout cannot spend anything the node owns by accident. Everything that makes a
        send real -- the wallet's scan, the chain's verification, the mempool admission, the
        persist and the relay -- is deliberately not duplicated at the faucet call site.
        """
        with self.lock:
            # PLAN S-8: check before the expensive part (a real proof takes seconds to build)
            # and, when degraded, retry the owed save first so a fixed disk recovers here.
            self._refuse_write_if_degraded("sending a transaction")
            wallet.scan(self.chain)
            spend, indices = wallet.build_spend(self.chain, recipient, amount, fee)
            identifier = self.chain.submit(spend, indices)
            self._persist()
            self.log.event("tx.accepted", id=identifier.hex()[:16], fee=fee, amount=amount)
            payload = C.spend_to_wire(spend, indices)
            result = {
                "id": identifier.hex()[:16],
                "txid": identifier.hex(),
                "fee": fee,
                "amount": amount,
            }
        # Outside the lock, and after the spend is safely in our own mempool: a peer
        # that is slow or dead must not turn a successful send into a failure.
        self.seen_txs.add(self.transaction_key(payload))
        if self.peers:
            self.relay_tx(payload)
        return result

    def mine(self, allow_empty: bool = False) -> dict:
        """Mine one block from the mempool, persist it, then announce it.

        `allow_empty=True` mines a **coinbase-only** block when the mempool is empty. That is
        consensus-valid -- `Chain.mine(allow_empty=True)` exists for exactly this ("a miner with
        nothing to include still has to produce a block", `chain.py`) -- and it is how a fresh
        instance earns its first coins after the genesis allocation was burned. It stays opt-in
        end to end: the HTTP route only accepts the flag on testnet/devnet
        (`mine_allow_empty_requested`), and the product CLI (`gram miner`) says on stderr when
        it is using it.

        PLAN S-8: **mining is refused while the node is storage-degraded**, deliberately. A block
        that cannot be persisted must not be accepted into memory and then vanish on a restart:
        peers build on a block once they see it, so a node that forgets a block it announced
        manufactures a fork. Refusing to mine is the safe behaviour, not an outage -- reads and
        peer serving keep working, and the first write attempt after the disk has space retries
        the owed save and clears the flag, so recovery needs no restart.

        If the failure happens on THIS call (the block was built and applied, then the save
        failed), the block is retained in memory with its ledger delta owed and is deliberately
        **not announced**; the first later save that succeeds persists it and announces it then.
        An unannounced block that is lost to a restart is a lost private block, never a fork.
        """
        with self.lock:
            # PLAN S-8: refuse before touching the chain while degraded (this also retries the
            # owed save, so a fixed disk recovers here instead of requiring a restart).
            self._refuse_write_if_degraded("mining")
            # A node that mines without a miner key produces blocks that pay nobody, which is
            # legal but almost never intended: the reward is simply not created. Default it to
            # the node's own faucet account, which is what the wallet already owns.
            if self.chain.miner_key is None:
                self.chain.miner_key = self.faucet.accounts[0].public
            block = self.chain.mine(allow_empty=allow_empty)
            # PLAN A-7: index the block while the lock still guarantees it is the next one; the
            # webhook delivery itself happens on the indexer's worker, never here.
            self._index_block_for_webhooks(block)
            self.faucet.scan(self.chain)
            try:
                self._persist()
            except OSError as error:
                if error.errno != errno.ENOSPC:
                    # Not a full disk: the block stays applied and the error propagates (the
                    # store's contract for EIO/EBUSY/EROFS is "tell the caller"), exactly as it
                    # did before this mode existed. The degraded mode must not hide it.
                    raise
                # The block exists only in this node's memory now. Do NOT announce it: the
                # broadcast below is unreachable, on purpose. Hold it for the recovery save.
                self._remember_unannounced_block(block)
                raise StorageDegradedError(
                    self.storage_report(),
                    "mining",
                    detail=(
                        f"the block at height {block.height} was mined and applied to this "
                        "node's memory but could not be persisted, so it was NOT announced to "
                        "any peer."
                    ),
                ) from error
            self.log.event(
                "block.mined",
                height=block.height,
                hash=block.block_hash().hex()[:16],
                transactions=len(block.transactions),
            )
        # After the lock is released: PLAN N-8 makes this a queue submission, so a slow or dead
        # peer cannot stall the miner (the shipped form blocked for up to 120 s per F-4).
        self.broadcast_block(block)
        # PLAN N-10: refresh the sync accelerator at CHECKPOINT_INTERVAL boundaries.
        self._maybe_refresh_checkpoint()
        return {
            "height": block.height,
                "hash": block.block_hash().hex(),
                "transactions": len(block.transactions),
                "coinbase_only": len(block.transactions) == 0,
            }

    def save_state(self) -> None:
        """Persist the current ledger now (clean shutdown, and tests that inspect the file).

        Every write path already saves; this is the explicit flush a supervisor needs before it
        lets the process exit, so "stopped" and "the state is on disk" are the same moment. It
        takes the node lock, so a concurrent mine/send cannot interleave a half-written delta,
        and it propagates a write failure (a shutdown that silently loses the last block is
        worse than a shutdown that fails loudly).
        """
        with self.lock:
            self._persist()

    def transaction_key(self, payload: dict) -> str:
        """The canonical transaction id, used to suppress relay loops.

        This used to be its own SHA-256 over canonical JSON while `submit` hashed `str(payload)`,
        so one transaction had two identities. It now defers to `chain.transaction_id`, which is
        the single encoder (P0-8).
        """
        from . import chain as C

        return C.transaction_id(payload).hex()

    def relay_tx(self, payload: dict, *, wait: bool = False) -> dict:
        """Announce one transaction to every configured peer; serve the bodies they lack.

        The old version pushed the payload to every peer, which is one hop of fan-out and no
        deduplication across hops. PLAN N-5: the id is announced, a peer that already has it
        answers with an empty want-list, and only a peer that lacks it is sent the payload.
        The transaction is recorded as seen first, so the echo of our own announcement is
        answered as known rather than re-fetched.

        PLAN N-8: **non-blocking by default**, on the bounded transaction relay queue. F-4
        measured the synchronous form holding the user-facing `send` path open for the whole
        flood (54.6 s across a 50-node line); the operator's call now returns once the
        transaction is locally admitted. `wait=True` is the blocking form for tests.
        """
        from . import p2p

        key = self.transaction_key(payload)
        self.seen_txs.add(key)
        return self._relay_to_peers(
            self.tx_relay_queue,
            lambda peer_text: self._announce(
                self._peer(peer_text, timeout=p2p.GOSSIP_TIMEOUT),
                transactions=[payload],
            ),
            kind="tx",
            label=key[:16],
            wait=wait,
        )

    def sync_mempool(self, peer_text: str) -> dict:
        """Ask one peer for its pending transactions and fetch the ones this node lacks.

        PLAN N-5's mempool sync: a node that joins (or restarts) does not have to wait for the
        next announcement to learn what is pending -- it asks. The exchange is two messages on
        one session: `getmempool` returns ids (capped by the protocol), then `getdata` fetches
        the bodies, in request-sized chunks. Every fetched transaction goes through the same
        dedup and admission path a relayed one does, so one already pending here is admitted and
        relayed zero times, not once per peer.

        Returns ``{"fetched", "known", "more", "advertised", "peer_height"}``: `fetched` counts
        transactions newly admitted by this call, `known` how many advertised ids this node
        already had, and `more` says the peer advertises more unknown ids than one fetch capped
        at `GETDATA_MAX_TXS` -- call again to continue. A peer that lies (advertises ids it
        cannot serve) shows up as `missing`, never as a hang or an unbounded fetch.
        """
        from . import p2p

        peer = self._peer(peer_text, timeout=p2p.GOSSIP_TIMEOUT)
        connection, session = peer.session()
        fetched = 0
        known = 0
        advertised_count = 0
        peer_height = None
        with connection:
            reply = session.request({"type": "getmempool"})
            if reply.get("type") == "error":
                raise p2p.PeerError(
                    f"the peer refused the mempool request: "
                    f"{reply.get('reason', 'no reason given')}"
                )
            if reply.get("type") != "mempool":
                raise p2p.PeerError(
                    f"the peer answered a mempool request with {reply.get('type')!r}, not mempool"
                )
            advertised = p2p.decode_inventory(reply, "txs", p2p.MEMPOOL_SYNC_MAX)
            advertised_count = len(advertised)
            peer_height = reply.get("height")
            wanted: list[bytes] = []
            asked: set[bytes] = set()
            for txid in advertised:
                if txid in asked:
                    continue
                asked.add(txid)
                if self._knows_tx(txid):
                    known += 1
                    continue
                wanted.append(txid)
                if len(wanted) >= p2p.GETDATA_MAX_TXS:
                    break
            truncated = len(wanted) >= p2p.GETDATA_MAX_TXS and len(asked) < advertised_count
            if wanted:
                for offset in range(0, len(wanted), p2p.GETDATA_MAX_TXS):
                    chunk = wanted[offset : offset + p2p.GETDATA_MAX_TXS]
                    answer = session.request(
                        {"type": "getdata", "txs": p2p.encode_inventory(chunk)}
                    )
                    if answer.get("type") == "error":
                        raise p2p.PeerError(
                            f"the peer refused a body request: "
                            f"{answer.get('reason', 'no reason given')}"
                        )
                    if answer.get("type") != "data":
                        raise p2p.PeerError(
                            f"the peer answered a body request with "
                            f"{answer.get('type')!r}, not data"
                        )
                    bodies = answer.get("txs")
                    if not isinstance(bodies, list) or len(bodies) > p2p.GETDATA_MAX_TXS:
                        raise p2p.PeerError(
                            "the peer returned a malformed or over-limit transaction body list"
                        )
                    for payload in bodies:
                        if not isinstance(payload, dict):
                            raise p2p.PeerError(
                                "the peer returned a transaction body that is not an object"
                            )
                        outcome = self._accept_relayed_transaction(
                            payload, "mempool-sync", peer_budget=False
                        )
                        if outcome.get("type") == "ok" and not outcome.get("known"):
                            fetched += 1
        if fetched:
            self.log.event("mempool.synced", peer=peer_text, fetched=fetched, known=known)
        return {
            "fetched": fetched,
            "known": known,
            "advertised": advertised_count,
            "more": truncated,
            "peer_height": peer_height,
        }

    def _admit_transaction_locked(self, payload: dict, *, route: str) -> str:
        """Decode, verify, admit and persist one transaction; the caller holds `self.lock`.

        One body for the two write paths that used to duplicate it (`submit_raw` and the peer
        relay path) so the two cannot drift in which checks they run. Returns the short id.
        Raises whatever `Chain.submit` refuses with; the callers translate it.
        """
        # PLAN S-8: every mempool admission is persisted, so it is refused while degraded --
        # before the payload is decoded or the chain is mutated. The retry inside the guard is
        # the recovery trigger: a fixed disk saves the owed state and the admission proceeds.
        self._refuse_write_if_degraded(f"submitting a transaction (route {route})")
        spend, indices = C.spend_from_wire(
            payload, self.chain.pool, self.chain.depth, self.chain.rows
        )
        identifier = self.chain.submit(spend, indices)
        self._persist()
        self.seen_txs.add(self.transaction_key(payload))
        self.log.event("tx.accepted", id=identifier.hex()[:16], route=route)
        return identifier.hex()[:16]

    def _accept_relayed_transaction(
        self, payload: dict, peer_label: str, *, peer_budget: bool = True
    ) -> dict:
        """Admit one peer-sent transaction exactly once and relay a newly admitted one once.

        PLAN N-8 moves the expensive decision onto the verification queue's single worker, but
        keeps the exactly-once and synchronous-acknowledgement contracts:

        * the dedup check, the work budget and the queue submission are one critical section
          (``_pending_lock``), so concurrent offers of the same transaction share one job and
          the winner alone charges budget;
        * the id is recorded **before** verification (AUDIT-3 H-2's existing behaviour: an
          invalid transaction is verified once, not once per retry);
        * the caller waits for the decision, so ``ok`` still means admitted and a rejection
          still names its reason. The non-blocking part of N-8 is the RELAY: `_verify_tx_work`
          enqueues it on the relay queue only after `Chain.submit` accepted the transaction.

        ``peer_budget=False`` is used by `sync_mempool`: those bodies were requested by this
        node under `GETDATA_MAX_BYTES`, so they are charged to the node-wide budget but not to
        the one-peer share (otherwise a one-peer 64-transaction resync is capped at 0.4 tx/s);
        the sender still cannot make this node pull anything without answering a `getdata`.
        """
        from . import chain as C
        from . import p2p

        key = self.transaction_key(payload)
        created = False
        with self._pending_lock:
            if key in self.seen_txs:
                return {"type": "ok", "known": True}
            job = self._pending_txs.get(key)
            if job is None:
                refusal, per_peer_refusal = self._charge_verification(
                    peer_label, 1.0, per_peer=peer_budget
                )
                if refusal is not None:
                    self._peer_refusal(peer_label, "transaction verification budget exhausted")
                    if per_peer_refusal:
                        self._note_budget_refusal(
                            peer_label, "transaction verification budget exhausted"
                        )
                    return refusal
                # PLAN N-11: charge the queue by the size of what the job actually RETAINS, not
                # by a constant. The payload is a decoded Python graph, held by the job (and by
                # `_pending_txs`) until the single verification worker finishes it, and a peer
                # can fill that payload with fields this node will reject only after queueing.
                # A constant `TX_QUEUE_ACCOUNTED_BYTES` therefore let one such item occupy a
                # queue slot charged as 512 KiB while holding up to the transport's whole frame
                # budget, so the 16 MiB queue bound stopped bounding peer memory. The canonical
                # encoding is the same one `transaction_key` hashes; it is bounded by the frame
                # cap and is freed as soon as the job is built.
                job_bytes = max(
                    TX_QUEUE_ACCOUNTED_BYTES, len(C.canonical_payload(payload))
                )
                job = p2p.Job(
                    "tx",
                    label=key[:16],
                    peer=peer_label,
                    units=1.0,
                    size=job_bytes,
                    data={"payload": payload},
                    on_complete=lambda done: self._drop_pending(
                        self._pending_txs, key, done, self._pending_lock
                    ),
                )
                # Publish before submit; the completion callback takes the same lock (see
                # `_accept_peer_block` for the race this closes).
                self._pending_txs[key] = job
                try:
                    self.verify_queue.submit(job)
                except p2p.QueueFull as error:
                    self._pending_txs.pop(key, None)
                    self.log.event(
                        "tx.throttled", level="warn", route="relay", peer=peer_label,
                        reason=str(error),
                    )
                    self._peer_refusal(peer_label, "verification queue full")
                    return {
                        "type": "error",
                        "reason": (
                            f"this node's verification queue is full ({error}); retry shortly"
                        ),
                    }
                self.seen_txs.add(key)
                created = True
        try:
            outcome = job.wait(VERIFY_WAIT_TIMEOUT)
        except p2p.QueueTimeout as error:
            return {"type": "error", "reason": f"the transaction is still queued: {error}"}
        if isinstance(outcome, dict) and outcome.get("type") == "ok" and not created:
            return {"type": "ok", "known": True}
        return outcome

    def submit_raw(self, payload: dict) -> dict:
        with self.lock:
            short_id = self._admit_transaction_locked(payload, route="raw")
        # Outside the lock: a slow peer must not block the node's own submission.
        if self.peers:
            self.relay_tx(payload)
        return {"id": short_id}

    # ------------------------------------------------------- replacement (W-8)
    def _known_transaction_ids(self) -> list[bytes]:
        """Every transaction id this node can name: the pending ones, then the mined ones."""
        identifiers = list(self.chain.mempool)
        for block in self.chain.blocks:
            for payload in block.transactions:
                identifiers.append(C.transaction_id(payload))
        return identifiers

    def resolve_transaction_id(self, text) -> bytes:
        """Resolve a full transaction id, or a unique prefix of one, to its 32 bytes (W-8).

        `mempool` and `history` have always printed a 16-hex-character short id, so a client has
        to be able to name what it was shown; a prefix that matches more than one transaction is
        refused rather than guessed, because replacing the wrong transaction would evict it.
        """
        if not isinstance(text, str):
            raise ValueError(f"a transaction id must be text, not {type(text).__name__}")
        candidate = text.strip().lower()
        if len(candidate) < 16:
            raise ValueError(
                "a transaction id needs at least 16 hex characters (the short ids `mempool` and "
                "`history` print); a full id is 64"
            )
        if len(candidate) > 64:
            raise ValueError("a transaction id is at most 64 hex characters")
        try:
            raw = bytes.fromhex(candidate)
        except ValueError:
            raise ValueError("a transaction id may contain hex characters only") from None
        if len(candidate) == 64:
            return raw
        matches = sorted(
            {
                identifier
                for identifier in self._known_transaction_ids()
                if identifier.startswith(raw)
            }
        )
        if not matches:
            raise ChainError(
                f"no transaction id in this node's history or mempool starts with {candidate}; "
                "the short ids `mempool` and `history` print are 16 characters, and a full id is 64"
            )
        if len(matches) > 1:
            raise ChainError(
                f"{candidate} matches {len(matches)} transactions; pass more characters (or the "
                "full id) so the replacement names exactly one"
            )
        return matches[0]

    @staticmethod
    def _replacement_result(old: bytes, new: bytes, fee: int) -> dict:
        """The reply shape of a successful replacement: the short ids, the full ids and the fee."""
        return {
            "id": new.hex()[:16],
            "txid": new.hex(),
            "replaced": old.hex()[:16],
            "replaced_txid": old.hex(),
            "fee": fee,
        }

    def _carry_label(self, old: bytes, new: bytes) -> None:
        """Copy a saved label from the replaced transaction onto its replacement, if it has one."""
        labels = self.settings.get("tx_labels")
        if not isinstance(labels, dict):
            return
        label = labels.get(old.hex())
        if not label:
            return
        labels[new.hex()] = label
        self.settings["tx_labels"] = labels
        store.save_settings(self.data_dir, self.settings)

    def _relay_replacement(self, wire: dict) -> None:
        """Relay a replacement after it is safely in our own mempool. Called outside the lock.

        This is best effort, and the limitation is real: a peer that still has the ORIGINAL
        pending refuses the replacement as a double spend (it has no way to know the two are the
        same spend being superseded). A node that has not seen the original accepts the
        replacement normally. N-5 relays the replacement like any other transaction -- by
        inventory announcement, to every configured peer -- but relay cannot change the other
        node's admission rule, so network-wide replacement is still not resolved.
        """
        self.seen_txs.add(self.transaction_key(wire))
        if self.peers:
            self.relay_tx(wire)

    def replace(self, identifier_text, *, recipient=None, amount=None, fee=None,
                cancel: bool = False) -> dict:
        """Build and sign a replacement for a pending transaction, then submit it (PLAN W-8).

        This is the wallet-signed form: the node re-spends the note that the pending transaction
        spends (same tag, same inputs), pays a strictly higher fee, and either pays `recipient`
        `amount` or -- with `cancel=True` -- pays the whole note back to this wallet.

        Raises `ChainError` when the transaction is already mined ("too late"), when it is not
        pending here, or when the chain refuses the replacement (fee not higher, different tags,
        a bad anchor/proof). Nothing is evicted on a refusal.
        """
        with self.lock:
            # PLAN S-8: a replacement is a persisted mempool mutation; refuse it while degraded
            # (and let the retry clear the flag when the disk is fixed).
            self._refuse_write_if_degraded("replacing a transaction")
            identifier = self.resolve_transaction_id(identifier_text)
            terms = self.chain.replacement_terms(identifier)
            if not terms.replaceable:
                raise ChainError(terms.detail)
            if fee is None:
                raise ValueError(
                    "a replacement needs a fee strictly above the pending transaction's"
                )
            new_fee = int(fee)
            original = self.chain.mempool[identifier]
            if cancel:
                spend, indices = self.faucet.cancel_spend(self.chain, original, new_fee)
            else:
                if recipient is None or amount is None:
                    raise ValueError(
                        "a signed replacement needs `to` and `amount`, or `cancel: true`"
                    )
                spend, indices = self.faucet.build_replacement(
                    self.chain, original, str(recipient), int(amount), new_fee
                )
            new_identifier = self.chain.replace(identifier, spend, indices)
            self._carry_label(identifier, new_identifier)
            self._persist()
            self.log.event(
                "tx.replaced",
                old=identifier.hex()[:16],
                new=new_identifier.hex()[:16],
                fee=new_fee,
                route="wallet",
            )
            wire = C.spend_to_wire(spend, indices)
            result = self._replacement_result(identifier, new_identifier, new_fee)
        self._relay_replacement(wire)
        return result

    def replace_raw(self, identifier_text, payload: dict) -> dict:
        """Submit an already-built replacement for a pending transaction (PLAN W-8).

        The externally built form: the caller signed the replacement elsewhere and names the
        pending transaction it supersedes. The node verifies the spend, enforces the same
        replacement rules (`Chain.replace`) and evicts exactly that one payload.
        """
        if not isinstance(payload, dict):
            raise ValueError("a replacement transaction must be a JSON object")
        with self.lock:
            # PLAN S-8: same rule as `replace` -- a persisted mempool mutation.
            self._refuse_write_if_degraded("replacing a transaction")
            identifier = self.resolve_transaction_id(identifier_text)
            # Status first, and before decoding the payload: "too late" is a fact about the
            # original, and a payload built against an older ring pool must not mask it with an
            # unrelated "key is not in the ring pool" error (a block may have frozen the key).
            terms = self.chain.replacement_terms(identifier)
            if not terms.replaceable:
                raise ChainError(terms.detail)
            spend, indices = C.spend_from_wire(
                payload, self.chain.pool, self.chain.depth, self.chain.rows
            )
            new_identifier = self.chain.replace(identifier, spend, indices)
            self._carry_label(identifier, new_identifier)
            self._persist()
            self.log.event(
                "tx.replaced",
                old=identifier.hex()[:16],
                new=new_identifier.hex()[:16],
                fee=int(spend.fee),
                route="raw",
            )
            result = self._replacement_result(identifier, new_identifier, int(spend.fee))
        self._relay_replacement(payload)
        return result


def replace_transaction(node: Node, payload: dict) -> dict:
    """One implementation of a replacement request, shared by `/api/replace` and `/rpc/v1/replace`.

    Two accepted forms, and the caller picks exactly one:

    * an already-built transaction: ``{"id": ..., "tx": {wire payload}}``;
    * a replacement this node signs from its wallet: ``{"id": ..., "to": ..., "amount": ...,
      "fee": ...}``, or ``{"id": ..., "cancel": true, "fee": ...}`` to spend the note back to
      this wallet.

    The `id` is the full transaction id or a unique prefix (the 16-character form the listings
    print). Keeping this one function means the legacy and versioned surfaces cannot drift in
    what they accept or in the reason they refuse.
    """
    identifier = payload.get("id")
    if not isinstance(identifier, str) or not identifier.strip():
        raise ValueError(
            "a replacement needs `id`: the pending transaction it supersedes (the full id, or "
            "the 16-character id `mempool`/`history` print)"
        )
    signed_fields = {"to", "amount", "cancel"}
    if "tx" in payload:
        extra = sorted(signed_fields & set(payload))
        if extra:
            raise ValueError(
                "pass either a built transaction (`tx`) or the fields to sign one, not both; "
                f"{', '.join(extra)} cannot be combined with `tx`"
            )
        transaction = payload["tx"]
        if not isinstance(transaction, dict):
            raise ValueError("`tx` must be the wire transaction object `spend_to_wire` produces")
        return node.replace_raw(identifier, transaction)
    fee = payload.get("fee")
    if not isinstance(fee, int) or isinstance(fee, bool):
        raise ValueError(
            "a signed replacement needs an integer `fee` strictly above the pending "
            "transaction's fee"
        )
    if payload.get("cancel") is True:
        if "to" in payload or "amount" in payload:
            raise ValueError(
                "a cancellation pays the note back to this wallet; do not pass `to` or `amount`"
            )
        return node.replace(identifier, fee=fee, cancel=True)
    if "to" not in payload or "amount" not in payload:
        raise ValueError(
            "a signed replacement needs `to` and `amount`, or `cancel: true`; an already-built "
            "replacement goes in `tx`"
        )
    amount = payload["amount"]
    if not isinstance(amount, int) or isinstance(amount, bool):
        raise ValueError("`amount` must be an integer number of atoms")
    return node.replace(identifier, recipient=str(payload["to"]), amount=amount, fee=fee)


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

    def _send_refusal(self, route: str = SEND_ROUTE) -> str | None:
        """The A-2 deployment rule for one wallet-signing route, evaluated per request.

        Reading `self.server.server_address` here rather than trusting a flag set at
        construction means the answer can only ever come from the socket the kernel actually
        bound, and a server that has no readable address fails closed.
        """
        return send_route_refusal(getattr(self.server, "server_address", None), route)

    def _bound_address(self) -> str:
        """The address this listener is actually bound to, for reporting and the A-2 rule."""
        try:
            return str(self.server.server_address[0])
        except (AttributeError, IndexError, TypeError):  # pragma: no cover - exotic servers
            return "unknown"

    def _listener_is_loopback(self) -> bool:
        """Whether the actual socket this request arrived on is bound to a loopback address.

        The same decision A-2 applies to `/api/send`, read the same way: from
        `server.server_address` at request time, never from a constructor flag, so a network
        bind cannot declare itself local. Used by the explorer address page to decide whether
        the *local wallet view* may be shown (PLAN A-3): chain metadata is public, the node's
        wallet is not, and an unreadable address fails closed.
        """
        try:
            bound = self.server.server_address[0]
        except (AttributeError, IndexError, TypeError):
            return False
        return is_loopback_bind(bound)

    def _query_params(self) -> dict:
        """The query string as `{name: last_value}`.

        Last value wins, so a repeated parameter cannot put a second value past validation.
        Kept separate from the `/api/qr` pattern (`parse_qs(...)[0]`) because the explorer
        routes validate every value themselves in `explorer.py`; `keep_blank_values` means
        `?height=` is a bad request rather than a silent default.
        """
        query = self.path.split("?", 1)[1] if "?" in self.path else ""
        return {
            key: values[-1]
            for key, values in urllib.parse.parse_qs(query, keep_blank_values=True).items()
        }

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
        # PLAN A-1: a `/rpc/v0/...` request is answered by the legacy dispatch below, and the
        # Deprecation/Link headers set by `rpc_serve_v0` have to reach that legacy reply.
        for name, value in (getattr(self, "_extra_headers", None) or {}).items():
            self.send_header(str(name), str(value))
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
        # PLAN A-1: the versioned surface is dispatched first, before the legacy Host check --
        # an external client reaches `/rpc/v1` by whatever name the deployment has, and the
        # bearer token, not the DNS-rebinding Host rule, is its access control. `/rpc/v0` is
        # the deprecated alias of the legacy surface: its call returns False after rewriting
        # `self.path`, so the ordinary legacy dispatch answers it (with Deprecation headers).
        self._extra_headers = {}
        path = self.path.split("?")[0]
        if path.startswith(RPC_ROOT):
            if rpc_serve(self, "GET"):
                return
            path = self.path.split("?")[0]
        # PLAN O-4: `/metrics` is the conventional Prometheus scrape path. It is an ALIAS,
        # not a second server and not a second auth path: the request is rewritten onto the
        # versioned route and answered by `rpc_serve`, so the bearer token, the per-IP and
        # per-token rate limits and the fail-closed 503 are exactly the ones every other
        # `/rpc/v1` data route has. The query string is preserved (empty for a scrape): a
        # credential in a URL must still be refused by the versioned query check, and a
        # dropped query would silently change the refusal. The comment at the top of
        # `do_GET` explains why the versioned surface is dispatched before the DNS-rebinding
        # Host check; that reasoning applies here for the same reason (the token is the
        # access control).
        if path == "/metrics":
            _bare, _separator, alias_query = self.path.partition("?")
            self.path = f"{RPC_ROOT}{RPC_CURRENT}/metrics" + (
                f"?{alias_query}" if alias_query else ""
            )
            rpc_serve(self, "GET")
            return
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
                # POST handler enforces, from the same bound address. W-8's replacement route
                # signs too, so it is reported the same way rather than left to a 403 surprise.
                send_refusal = self._send_refusal()
                replace_refusal = self._send_refusal(REPLACE_ROUTE)
                status["rpc"] = {
                    "bind": self._bound_address(),
                    "send": {"enabled": send_refusal is None, "refusal": send_refusal},
                    "replace": {
                        "enabled": replace_refusal is None,
                        "refusal": replace_refusal,
                        "route": REPLACE_ROUTE,
                    },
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
            # PLAN O-4: the `/api` mirror of the versioned metrics route. The rest of this
            # surface is unauthenticated-but-loopback; monitoring data is not, because the
            # question O-4 answers is "can an operator watch the node", not "can anything on
            # the loopback interface read peer and mempool activity". The path is rewritten
            # to the versioned route so there is exactly ONE auth implementation and ONE set
            # of limits, and a tokenless node fails closed with the same `503
            # auth_not_configured` every other data route answers.
            elif path == "/api/metrics":
                _bare, _separator, alias_query = self.path.partition("?")
                self.path = f"{RPC_ROOT}{RPC_CURRENT}/metrics" + (
                    f"?{alias_query}" if alias_query else ""
                )
                rpc_serve(self, "GET")
            # PLAN A-6: the testnet faucet's policy/budget. Answering 404 when none is
            # configured is deliberate: the route exists only on a node that opted in.
            elif path == "/api/faucet":
                service = self.node.testnet_faucet
                if service is None:
                    self._error(
                        404,
                        f"no testnet faucet on this node: {F.FAUCET_CONFIG_FILE} is absent or "
                        f'does not say "enabled": true (see docs/FAUCET.md)',
                    )
                else:
                    self._json(200, service.status())
            # PLAN A-3: the block explorer. All read-only; `explorer.py` owns the policy and
            # every refusal, and `docs/EXPLORER.md` is the document it implements.
            elif path == "/explorer":
                page = STATIC / "explorer.html"
                self._send(200, page.read_bytes(), "text/html; charset=utf-8")
            elif path == "/api/explorer/blocks":
                body = explorer.blocks_page(self.node.chain, self._query_params())
                # One source for the D2 privacy claim: the explorer page shows the same report
                # `/api/status` publishes rather than restating it.
                body["chain"]["privacy"] = self.node.status()["privacy"]
                self._json(200, body)
            elif path == "/api/explorer/block":
                self._json(200, explorer.block_report(self.node.chain, self._query_params()))
            elif path == "/api/explorer/tx":
                self._json(
                    200, explorer.transaction_report(self.node.chain, self._query_params())
                )
            elif path == "/api/explorer/search":
                self._json(200, explorer.search_report(self.node.chain, self._query_params()))
            elif path == "/api/explorer/address":
                # The wallet view is local state, so it is gated on the listener being loopback
                # for the same reason `/api/send` is (PLAN A-2). The chain answer is public and
                # is unaffected by the bind.
                self._json(
                    200,
                    explorer.address_report(
                        self.node,
                        self._query_params(),
                        allow_wallet_view=self._listener_is_loopback(),
                    ),
                )
            elif path == "/api/qr.png":
                query = self.path.split("?", 1)[1] if "?" in self.path else ""
                text = urllib.parse.parse_qs(query).get("text", [""])[0]
                if not text:
                    self._error(400, "text is required")
                else:
                    try:
                        self._send(200, self.node.qr_png(text), "image/png")
                    except ValueError as error:
                        # Text too large for any QR code is the caller's input, not a server fault:
                        # docs/RPC.md's "500 is a bug" rule makes this a 400. Before T-3's RPC
                        # fuzz this escaped do_GET's broad handler and was answered 500.
                        self._error(400, str(error))
            elif path == "/api/qr":
                query = self.path.split("?", 1)[1] if "?" in self.path else ""
                text = urllib.parse.parse_qs(query).get("text", [""])[0]
                if not text:
                    self._error(400, "text is required")
                else:
                    try:
                        self._send(200, self.node.qr_svg(text), "image/svg+xml")
                    except ValueError as error:
                        # See /api/qr.png above: unencodable caller text is a 400, not a 500.
                        self._error(400, str(error))
            else:
                self._error(404, "no such route")
        except explorer.ExplorerError as error:
            # A malformed or unanswerable explorer query: the status code and the reason are
            # part of the API (`docs/EXPLORER.md`), so a client can tell "no such block" from
            # "not a hash" without parsing prose. `extra` is search's candidate list.
            body = {"error": str(error)}
            body.update(error.extra)
            self._json(error.status, body)
        except F.FaucetRefused as error:
            # PLAN A-6: the faucet status route re-checks the network on every read too (a
            # testnet-only service must not keep reporting itself after the build changes).
            if error.retry_after is not None:
                self._extra_headers = {"Retry-After": str(error.retry_after)}
            self._json(
                error.status,
                {"error": {"code": error.code, "message": str(error)}},
            )
        except Exception as error:  # noqa: BLE001 - a demo server must not die
            traceback.print_exc()
            self._error(500, str(error))

    def do_POST(self) -> None:  # noqa: N802 - stdlib naming
        # PLAN A-1, dispatched before the legacy rules: `/rpc/v1` authenticates with its own
        # bearer token (so the A-2 loopback rule for the *unauthenticated* `/api/send` does not
        # apply to it -- a tokenless node answers 503 and serves no data), and `/rpc/v0` is the
        # deprecated alias, rewritten to the legacy path and answered by the legacy code below.
        self._extra_headers = {}
        path = self.path.split("?")[0]
        if path.startswith(RPC_ROOT):
            if rpc_serve(self, "POST"):
                return
            path = self.path.split("?")[0]
        # PLAN A-2, checked before anything else: every route that signs with this node's wallet
        # exists only on a loopback listener. Refusing here means a caller on a network address
        # never reaches the code that reads the body or signs, and the rule applies to a local
        # caller too -- it is a property of the deployment, not of who is connecting. W-8's
        # replacement route signs as well, so it is covered by the same set rather than by a
        # second copy of the rule.
        if path in SIGNING_ROUTES:
            deployment_refusal = self._send_refusal(path)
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
        except (UnicodeDecodeError, ValueError, RecursionError):
            # Three shapes that escape JSONDecodeError: bytes that are not UTF-8, an integer past
            # CPython's 4300-digit limit (a plain ValueError), and nesting deep enough to exhaust
            # the stack. Without this the socket was closed with NO status line, which a client
            # cannot tell apart from a network failure -- worse than a 500. Found by T-3.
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
                self._json(
                    200,
                    self.node.mine(
                        allow_empty=mine_allow_empty_requested(
                            payload, self._query_params()
                        )
                    ),
                )
            elif path == "/api/tx":
                self._json(200, self.node.submit_raw(payload))
            # PLAN A-6: the testnet faucet's one write. A fixed payout to a caller-named
            # address; the only body it accepts is {"address": "<gramm1...>"}. The refusals are
            # caught below with their own codes (429/503/400) so a client can tell "come back
            # later" from "that address is wrong" without parsing the sentence.
            elif path == "/api/faucet":
                service = self.node.testnet_faucet
                if service is None:
                    self._error(
                        404,
                        f"no testnet faucet on this node: {F.FAUCET_CONFIG_FILE} is absent or "
                        f'does not say "enabled": true (see docs/FAUCET.md)',
                    )
                else:
                    unknown = sorted(set(payload) - {"address"})
                    if unknown:
                        self._error(
                            400,
                            f"unknown faucet parameter(s) {unknown}: the faucet accepts only "
                            '"address" (the payout amount is the operator\'s policy, not the '
                            "caller's choice)",
                        )
                    else:
                        self._json(
                            200,
                            service.request(payload.get("address"), self.client_address[0]),
                        )
            elif path == "/api/replace":
                # W-8: one implementation, shared with the authenticated `/rpc/v1/replace`.
                self._json(200, replace_transaction(self.node, payload))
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
        # PLAN A-6: a faucet refusal carries its own status and error code (429 with
        # `Retry-After` for a limit, 503 for an empty source or an exhausted budget, 400 for a
        # bad address). It is checked before the generic `ValueError` clause because those
        # statuses are the contract a faucet client branches on.
        except F.FaucetRefused as error:
            self.node.log.event(
                "faucet.refused",
                level="warn",
                code=error.code,
                reason=str(error),
                client=str(self.client_address[0])[:64],
            )
            if error.retry_after is not None:
                self._extra_headers = {"Retry-After": str(error.retry_after)}
            self._json(
                error.status,
                {"error": {"code": error.code, "message": str(error)}},
            )
        # PLAN S-8: a full disk is a degraded node, not a bug. Answer 503 with the machine-
        # readable `disk` report so a client can tell it apart from a rejected request (400)
        # and an internal fault (500), and does not retry the same write forever.
        except StorageDegradedError as error:
            self.node.log.event(
                "request.refused", level="warn", route=path, reason=str(error)
            )
            self._json(503, {"error": str(error), "disk": error.report})
        except OSError as error:
            if error.errno != errno.ENOSPC:
                # Any other filesystem failure is still a server-side problem: do not pretend it
                # is the graceful degraded mode, and do not swallow it.
                traceback.print_exc()
                self._error(500, str(error))
            else:
                self.node.log.event(
                    "request.refused", level="warn", route=path, reason=str(error)
                )
                self._json(503, {"error": str(error), "disk": self.node.storage_report()})
        # TypeError belongs here: int(payload["amount"]) on a JSON array or object raises it, and a
        # client typing its own request wrongly is a 400, not a server fault. Without this clause the
        # broad handler below answered 500 -- which docs/RPC.md defines as a bug. Found by T-3.
        except (ChainError, SpendError, WalletError, KeyError, TypeError, ValueError) as error:
            self.node.log.event("request.rejected", level="warn", route=path, reason=str(error))
            self._error(400, str(error))
        except Exception as error:  # noqa: BLE001
            traceback.print_exc()
            self._error(500, str(error))


def make_server(
    host: str = "127.0.0.1", port: int = 8642, node: Node | None = None,
    max_connections: int | None = None,
) -> tuple["RpcThreadingHTTPServer", "Node"]:
    """Build the server without starting it, for the launcher and the tests.

    The `/api/send` policy is decided from the socket's actual bound address here and enforced
    per request in `Handler.do_POST`; this function only makes the decision visible at startup,
    so an operator who binds to a network address is told before they press Send (PLAN A-2)
    rather than left guessing from a later 403.

    PLAN A-1 adds three things, all from the node's `rpc` settings: a TLS context (or None for
    cleartext, normally in front of a TLS proxy), the per-token/per-IP budgets, and a startup
    log event that names the auth and TLS policy so an operator can see which one is active.
    """
    node = node or Node()
    handler = type("BoundHandler", (Handler,), {"node": node})
    server = RpcThreadingHTTPServer(
        (host, port),
        handler,
        max_connections=max_connections,
        tls_context=rpc_tls_context(node),
    )
    rpc_configure_server(node, server)
    refusal = send_route_refusal(server.server_address)
    if refusal is not None:
        node.log.event(
            "rpc.send_disabled",
            level="warn",
            route=SEND_ROUTE,
            bind=str(server.server_address[0]),
            reason=refusal,
        )
    replace_refusal = send_route_refusal(server.server_address, REPLACE_ROUTE)
    if replace_refusal is not None:
        node.log.event(
            "rpc.replace_disabled",
            level="warn",
            route=REPLACE_ROUTE,
            bind=str(server.server_address[0]),
            reason=replace_refusal,
        )
    # PLAN A-6: say out loud that this listener funds strangers. A loopback faucet serves the
    # local GUI only; any other bind is a public faucet and is reported as one at startup, not
    # discovered later from a drained source wallet.
    if node.testnet_faucet is not None:
        bound = str(server.server_address[0])
        node.log.event(
            "faucet.listening",
            level="warn",
            route=F.FAUCET_ROUTE,
            bind=bound,
            public=not is_loopback_bind(bound),
            network=F.current_network(),
            warning=(
                "TESTNET ONLY: anyone who can reach this listener can spend the faucet budget, "
                "up to its limits. See docs/FAUCET.md."
            ),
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
    bootstrap: bool | None = None,
) -> ThreadingHTTPServer:
    """Serve HTTP, and the peer listener with it.

    The peer listener used to be started only by tests. `p2p.py` could relay, sync, discover
    and authenticate, and nothing in the shipped product ever opened the port -- so a node
    could not be dialled by the peers it knew about. Found by an independent review.

    PLAN N-6: with the listener up, a node that has no peer and a configured seed joins the
    network before it starts answering HTTP. `bootstrap=None` (the default) means "bootstrap
    when there is something to bootstrap from": a static seed (`--peer`, `RADIX_P2P_SEEDS`,
    `seeds.json`), a DNS seed (`RADIX_P2P_DNS_SEEDS`) or a persisted peer store. A node with
    none of those starts exactly as before, so a private single-machine node never dials
    anything. `bootstrap=False` disables the attempt (an operator who wants to control
    when it runs), and `bootstrap=True` asks for it even if this node already has peers.
    The attempt is bounded and non-fatal: a node whose seeds are all down still serves.
    """
    # C-10 M7: this process is about to hold a wallet secret. Drop core dumps and, on Linux, the
    # dumpable flag before that happens rather than after the first unlock. Best effort by
    # construction -- `hardening.py` reports exactly what it could not do, and the report is logged.
    _hardening_report = None
    try:
        from . import hardening

        _hardening_report = hardening.harden_process()
    except Exception as error:  # noqa: BLE001 - hardening must never stop a node starting
        _hardening_report = {"applied": False, "limitations": [f"hardening failed: {error}"]}
    from . import p2p

    server, node = make_server(host, port, node)
    # PLAN A-2: say it at startup, not only in a JSON log line and a later 403.
    send_refusal = send_route_refusal(server.server_address)
    if send_refusal is not None:
        print(f"WARNING: /api/send is DISABLED on this listener ({send_refusal})")
    peer_server = None
    if p2p_port:
        peer_server = p2p.Server(
            node,
            host=p2p_host or host,
            port=p2p_port,
            # PLAN N-7: the total cap alone let one key (or one hosting prefix) take every
            # slot; the per-identity and per-prefix slices are what make the total a
            # fairness bound rather than a race. The inbound byte budget comes from the
            # node (it owns the number and reports it in status()).
            max_connections=MAX_PEER_CONNECTIONS,
            max_per_identity=p2p.INBOUND_MAX_PER_IDENTITY,
            max_per_prefix=p2p.INBOUND_MAX_PER_PREFIX,
        )
        bound = peer_server.start()
        node.address = f"{p2p_host or host}:{bound}"
        node.p2p_server = peer_server
        print(
            f"peer listener on {node.address} "
            f"(max {MAX_PEER_CONNECTIONS} connections, "
            f"{p2p.INBOUND_MAX_PER_IDENTITY} per node key, "
            f"{p2p.INBOUND_MAX_PER_PREFIX} per network prefix, "
            f"{p2p.NODE_INBOUND_INFLIGHT_BYTES // (1024 * 1024)} MiB inbound in flight)"
        )
    # PLAN N-6: join the network before answering HTTP. This is outside the listener block
    # on purpose: a node behind NAT or with `--p2p-port -1` still needs to dial out.
    seeds = node.seed_config
    wants = bootstrap is True or (
        bootstrap is None
        and (bool(seeds.static) or bool(seeds.dns) or len(node.peer_store) > 0)
    )
    if wants:
        try:
            report = node.bootstrap()
        except Exception as error:  # noqa: BLE001 - a server must still start
            node.log.event("peers.bootstrap_failed", level="warn", reason=str(error))
            print(f"peer bootstrap failed: {error}")
        else:
            print(
                f"peer bootstrap: {len(report['reachable'])} reachable of "
                f"{len(report['attempted'])} attempted, {report['dns_queries']} DNS "
                f"queries, height {report['height']}"
            )
            for failure in report["failed"][:3]:
                print(f"  unreachable {failure['address']}: {failure['reason']}")
    print(f"gram testnet node on {rpc_url_scheme(node)}://{host}:{port}  (Ctrl+C to stop)")
    print(f"block explorer on {rpc_url_scheme(node)}://{host}:{port}/explorer")
    # PLAN A-1: whether the versioned RPC can authenticate anyone, said out loud at startup.
    rpc_print_startup(node)
    if node.testnet_faucet is not None:
        # PLAN A-6: the faucet is the one unauthenticated route on this listener that signs a
        # transaction, so the startup output names it, its network and its payout. An operator
        # who did not mean to run a faucet sees this before anyone drains it.
        print(
            f"TESTNET FAUCET ENABLED at {F.FAUCET_ROUTE}: pays "
            f"{node.testnet_faucet.config.payout_atoms} atoms per request to a caller's address "
            f"({F.current_network()} only, budget "
            f"{node.testnet_faucet.config.budget_atoms} atoms per "
            f"{node.testnet_faucet.config.budget_window_seconds} s)"
        )
        print(f"  CLI: python -m radix_testnet.cli faucet --to <gramm1...>")
        print("  NO VALUE - anyone who can reach the port can spend the budget; see docs/FAUCET.md")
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


# ============================================================================
# A-1 (rpc-auth): the versioned, authenticated RPC surface. APPENDED CODE.
#
# Everything below is new, module-level code for PLAN A-1. It is appended rather
# than woven into the existing classes on purpose: the only edits the call-site
# merge has to make are
#
#   * `if path.startswith(RPC_ROOT): if rpc_serve(self, method): return` as the first lines
#     of `do_GET` / `do_POST`;
#   * `self.rpc = RpcConfig.load(self.data_dir)` in `Node.__init__`;
#   * `tls_context=` / `server.rpc_limits =` / `rpc_announce(...)` in `make_server`;
#   * a `_send` header merge and a scheme/auth line in `serve` and `app.py`;
#   * `--token-file` and the versioned URL in `cli.py`.
#
# Keeping the body of the surface here means the merge is reviewable by eye, and
# means the legacy `/api` code is not touched while W-3 is in flight.
# ============================================================================

# The imports the appended A-1 code needs. They belong in the module header; they are here
# so that landing A-1 while another agent is editing this file is one append with no
# edits above, and the call-site merge can move them up in the same reviewed change.
import base64
import binascii
import hmac
import math
import secrets
import ssl
from dataclasses import dataclass

#: The path prefix of the versioned surface. `/rpc/v1/...` is the contract (docs/RPC.md);
#: `/api/...` remains the unversioned, unauthenticated loopback GUI protocol (PLAN A-2).
RPC_ROOT = "/rpc/"
RPC_CURRENT = "v1"
#: The deprecated alias of the unversioned surface: `/rpc/v0/status` == `/api/status`.
RPC_DEPRECATED = "v0"
#: The contract integer. A breaking change to a `/rpc/v1` route, field or status code bumps
#: this and gets a new path version; additive changes do not.
RPC_VERSION = 1
RPC_CONTRACT = "radix-rpc"

#: Where the authenticated RPC is configured. Deliberately a SEPARATE file from
#: `config.json`: `store.DEFAULT_CONFIG` whitelists keys and `store.save_config` rewrites
#: that file, so a security setting living there would be silently dropped on first start.
RPC_CONFIG_FILE = "rpc.json"

#: The environment-variable alternative to `token_file`. The file is the recommended
#: source (0600, not in a process listing or a container's inspect output); the variable
#: exists for ephemeral deployments and tests, and configuring both is refused.
RPC_TOKEN_ENV = "RADIX_RPC_TOKEN"
RPC_TOKEN_MIN_LENGTH = 32
RPC_TOKEN_MAX_LENGTH = 256
#: The largest token file read. A token is a few hundred bytes; this bound stops a
#: misconfigured `token_file` (a log, a keystore) from being read into memory.
RPC_TOKEN_MAX_BYTES = 8192

#: Rate limits, stated in requests per minute with a burst. The per-token budget is the one
#: a client plans against; the per-IP budget bounds an unauthenticated flood, because a 401
#: costs a token there. See docs/RPC.md section 6.
RPC_IP_BURST = 40
RPC_IP_PER_MINUTE = 240
RPC_TOKEN_BURST = 20
RPC_TOKEN_PER_MINUTE = 120
#: How many buckets are tracked. A dict keyed by an attacker-chosen address is a memory
#: leak with a rate-limit sticker on it, so the key space is bounded and old entries go.
RPC_MAX_TRACKED_CLIENTS = 1024

#: Pagination. The maximum is part of the contract: asking for more is a 400, never a
#: silent clamp, because a clamp makes a client believe it has the data it asked for.
RPC_DEFAULT_LIMIT = 50
RPC_MAX_LIMIT = 200
RPC_MAX_CURSOR = 512

#: Every route on the versioned surface. `suffix` is the path under `/rpc/v1`; `""` is the
#: descriptor itself. This table is the single source of truth for dispatch, the descriptor,
#: the documentation test and the generated OpenAPI document
#: (`scripts/generate_rpc_spec.py` -> `docs/rpc/v1.openapi.json`), so no route can exist in
#: one place and not the others. Two optional keys carry the machine-readable facts the
#: schema needs and the code cannot infer: `list_key` is the response key of a paginated
#: route's list (the `page` envelope documented in docs/RPC.md section 7), and
#: `content_type` overrides the default `application/json` for a route whose 200 body is not
#: JSON (`/metrics` is Prometheus text, docs/RPC.md section 8). The descriptor does not emit
#: them: they describe the route table, not a client-visible wrapper.
RPC_V1_ROUTES = {
    "": {
        "methods": ("GET",),
        "auth": False,
        "paginated": False,
        "purpose": "the contract descriptor: versions, routes, limits, auth and TLS state",
    },
    "/status": {
        "methods": ("GET",),
        "auth": True,
        "paginated": False,
        "purpose": "chain, wallet, node and RPC status",
    },
    "/blocks": {
        "methods": ("GET",),
        "auth": True,
        "paginated": True,
        "list_key": "blocks",
        "purpose": "blocks from the tip down",
    },
    "/mempool": {
        "methods": ("GET",),
        "auth": True,
        "paginated": True,
        "list_key": "mempool",
        "purpose": "transactions waiting for a block",
    },
    "/history": {
        "methods": ("GET",),
        "auth": True,
        "paginated": True,
        "list_key": "history",
        "purpose": "confirmed transactions from blocks, then pending ones from the mempool",
    },
    "/accounts": {
        "methods": ("GET",),
        "auth": True,
        "paginated": False,
        "purpose": "wallet accounts, balances, addresses and spent state",
    },
    "/addressbook": {
        "methods": ("GET", "POST"),
        "auth": True,
        "paginated": False,
        "purpose": "saved contacts: list, or save (replace) one",
    },
    "/settings": {
        "methods": ("GET", "POST"),
        "auth": True,
        "paginated": False,
        "purpose": "saved settings: show, or merge values",
    },
    "/send": {
        "methods": ("POST",),
        "auth": True,
        "paginated": False,
        "spends_from_wallet": True,
        "purpose": "build and sign a spend from this node's wallet",
    },
    "/mine": {
        "methods": ("POST",),
        "auth": True,
        "paginated": False,
        "purpose": "mine the mempool into a block",
    },
    "/tx": {
        "methods": ("POST",),
        "auth": True,
        "paginated": False,
        "purpose": "submit an already-built wire transaction",
    },
    "/replace": {
        "methods": ("POST",),
        "auth": True,
        "paginated": False,
        "purpose": (
            "replace a pending transaction with a higher-fee one that spends the same tags, or "
            "cancel it by paying it back to this node's wallet (W-8)"
        ),
    },
    "/metrics": {
        "methods": ("GET",),
        "auth": True,
        "paginated": False,
        "content_type": MON.METRICS_CONTENT_TYPE,
        "purpose": (
            "Prometheus text exposition: tip lag, peer counts, mempool depth, disk pressure "
            "and node health (O-4)"
        ),
    },
}

#: Query-string names that would put a credential in a URL. Refused with `400
#: token_in_url`: URLs are logged, cached, shared, put in `Referer` and kept in shell
#: history, and the header is the only place a bearer token belongs.
_RPC_AUTH_QUERY_KEYS = frozenset(
    {"token", "access_token", "api_key", "apikey", "bearer", "password", "secret"}
)

#: Headers on the deprecated `/rpc/v0` alias. `Deprecation`/`Link` are RFC 8594/9745; the
#: route keeps answering, which is the point -- a deprecation that removes the route on the
#: day it is announced is an outage with a version number.
_RPC_DEPRECATION_HEADERS = {
    "Deprecation": "true",
    "Link": '</rpc/v1>; rel="successor-version"',
    "X-Radix-RPC-Version": "0",
}

#: Keys allowed in `rpc.json`, per section. Unknown keys refuse to start: a typo in a
#: security setting that is silently ignored is how an operator ends up with no auth.
_RPC_CONFIG_KEYS = frozenset({"token_file", "tls"})
_RPC_TLS_KEYS = frozenset({"cert_file", "key_file"})


class RpcAuthUnavailable(RuntimeError):
    """The configured bearer-token source cannot be used right now (fail closed, 503).

    `code` is the machine-readable error the client sees: `auth_not_configured` when no
    source is configured at all, `auth_unavailable` when a configured source is unreadable
    or unusable. Both are 503, not 401: the caller's credential is not the problem.
    """

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


class CursorError(ValueError):
    """A cursor this node did not issue for this list, or one that has gone stale."""


class RpcRequestError(RuntimeError):
    """A v1 request that is malformed before any node work is attempted."""

    def __init__(self, status: int, code: str, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.code = code


def rpc_token_id(token: str) -> str:
    """A log-safe identity for a token: a SHA-256 prefix, never the token itself."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()[:16]


def rpc_token_problem(token: str) -> str | None:
    """Why a string is not a usable bearer token, or None when it is one."""
    if len(token) < RPC_TOKEN_MIN_LENGTH:
        return (
            f"it is shorter than {RPC_TOKEN_MIN_LENGTH} characters (use at least 256 bits, "
            "e.g. `python -c \"import secrets; print(secrets.token_urlsafe(32))\"`)"
        )
    if len(token) > RPC_TOKEN_MAX_LENGTH:
        return f"it is longer than {RPC_TOKEN_MAX_LENGTH} characters"
    if any(not 33 <= ord(character) <= 126 for character in token):
        return "it contains whitespace or non-ASCII characters; a token is one visible ASCII word"
    return None


def rpc_read_token_file(path: Path) -> tuple[tuple[str, str], ...]:
    """Read a token file into `(token, token id)` pairs, or raise `RpcAuthUnavailable`.

    Re-read on every request by design: rotation and revocation are edits to this file and
    take effect on the next request, without a restart. The file is bounded in size and
    validated here, so a corrupted file fails closed instead of authenticating everybody.
    """
    try:
        with Path(path).open("rb") as stream:
            raw = stream.read(RPC_TOKEN_MAX_BYTES + 1)
    except OSError as error:
        raise RpcAuthUnavailable(
            "auth_unavailable",
            f"the RPC token file {path} could not be read ({error}); the versioned RPC fails "
            "closed rather than guessing",
        ) from None
    if len(raw) > RPC_TOKEN_MAX_BYTES:
        raise RpcAuthUnavailable(
            "auth_unavailable",
            f"the RPC token file {path} is larger than the {RPC_TOKEN_MAX_BYTES}-byte limit; "
            "a token file holds tokens, not a key store",
        )
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as error:
        raise RpcAuthUnavailable(
            "auth_unavailable", f"the RPC token file {path} is not UTF-8 ({error})"
        ) from None
    tokens: list[tuple[str, str]] = []
    for line in text.splitlines():
        candidate = line.strip()
        if not candidate:
            continue
        problem = rpc_token_problem(candidate)
        if problem is not None:
            raise RpcAuthUnavailable(
                "auth_unavailable",
                f"the RPC token file {path} contains an unusable token: {problem}",
            )
        tokens.append((candidate, rpc_token_id(candidate)))
    if not tokens:
        raise RpcAuthUnavailable(
            "auth_unavailable",
            f"the RPC token file {path} is empty; the versioned RPC fails closed rather than "
            "accepting every request",
        )
    return tuple(tokens)


def rpc_token_match(candidate: str, tokens: tuple[tuple[str, str], ...]) -> str | None:
    """The id of the token `candidate` matches, or None; constant-time per candidate.

    The loop deliberately does not stop at the match: stopping early would make the timing
    depend on which line of the file matched. `hmac.compare_digest` is constant-time for
    equal-length inputs, and the length of a presented token is not a secret.
    """
    matched = None
    presented = candidate.encode("utf-8", "replace")
    for token, identity in tokens:
        if hmac.compare_digest(presented, token.encode("utf-8")):
            matched = identity
    return matched


@dataclass(frozen=True)
class TlsConfig:
    """PEM paths and the loaded server context for node-terminated TLS."""

    cert_file: Path
    key_file: Path
    context: ssl.SSLContext


def _rpc_relative_path(data_dir: Path, value: str, label: str) -> Path:
    """Resolve a path from `rpc.json`: relative to the data directory unless absolute."""
    candidate = Path(value)
    if not candidate.is_absolute():
        candidate = Path(data_dir) / candidate
    return candidate


def _rpc_check_token_file_mode(path: Path) -> None:
    """Refuse a token file other local users can read (POSIX only; Windows uses ACLs)."""
    if os.name == "nt":
        return
    try:
        mode = stat.S_IMODE(path.stat().st_mode)
    except OSError:  # pragma: no cover - raced deletion
        return
    if mode & 0o077:
        raise StateError(
            f"{path} is readable by group or other users (mode {mode:o}). It holds the "
            "bearer token, which authorises spending from this node's wallet. Run "
            f"`chmod 600 {path}` and start the node again; the node refuses to start rather "
            "than leave a wallet credential readable by every local user."
        )


def _rpc_load_tls(data_dir: Path, payload) -> TlsConfig:
    """Validate and load the `tls` section; a broken certificate refuses to start."""
    if not isinstance(payload, dict):
        raise StateError(
            f"{data_dir / RPC_CONFIG_FILE}: `tls` must be a JSON object with `cert_file` and "
            "`key_file` (both PEM paths)"
        )
    unknown = sorted(set(payload) - _RPC_TLS_KEYS)
    if unknown:
        raise StateError(
            f"{data_dir / RPC_CONFIG_FILE}: unknown `tls` key(s) {unknown}; the keys are "
            f"{sorted(_RPC_TLS_KEYS)}"
        )
    for key in sorted(_RPC_TLS_KEYS):
        value = payload.get(key)
        if not isinstance(value, str) or not value.strip():
            raise StateError(
                f"{data_dir / RPC_CONFIG_FILE}: `tls.{key}` must be a non-empty path string"
            )
    cert_file = _rpc_relative_path(data_dir, payload["cert_file"], "tls.cert_file")
    key_file = _rpc_relative_path(data_dir, payload["key_file"], "tls.key_file")
    for label, path in (("tls.cert_file", cert_file), ("tls.key_file", key_file)):
        if not path.is_file():
            raise StateError(
                f"{data_dir / RPC_CONFIG_FILE}: {label} {path} does not exist. The node "
                "refuses to start with TLS configured but unusable, rather than quietly "
                "serving cleartext."
            )
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    # TLS 1.0/1.1 are broken and no client of a new API needs them; a floor is cheaper than
    # a cipher policy and does not pretend to be one.
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    try:
        context.load_cert_chain(certfile=str(cert_file), keyfile=str(key_file))
    except (ssl.SSLError, OSError, ValueError) as error:
        raise StateError(
            f"{data_dir / RPC_CONFIG_FILE}: the TLS certificate/key cannot be loaded "
            f"({error}). The node refuses to start with a broken certificate rather than "
            "quietly serving cleartext: fix the PEM pair, or remove the `tls` section."
        ) from None
    return TlsConfig(cert_file=cert_file, key_file=key_file, context=context)


@dataclass(frozen=True)
class RpcConfig:
    """The node's A-1 deployment settings, loaded once at startup from `rpc.json`.

    `Node.__init__` stores this as `node.rpc`; the request handlers read it from the node.
    A node with no `rpc.json` (and no `RADIX_RPC_TOKEN`) is a valid loopback GUI node: the
    descriptor reports `auth.configured: false` and every authenticated route answers 503.
    """

    data_dir: Path
    token_file: Path | None = None
    env_token: str | None = None
    tls: TlsConfig | None = None

    @property
    def auth_configured(self) -> bool:
        return self.token_file is not None or self.env_token is not None

    @property
    def tls_enabled(self) -> bool:
        return self.tls is not None

    def tokens(self) -> tuple[tuple[str, str], ...]:
        """The current `(token, token id)` pairs, re-read from the configured source."""
        if self.env_token is not None:
            return ((self.env_token, rpc_token_id(self.env_token)),)
        if self.token_file is None:
            raise RpcAuthUnavailable(
                "auth_not_configured",
                "this node has no bearer token configured, so the versioned RPC serves only "
                "its descriptor. Create "
                f"{self.data_dir / RPC_CONFIG_FILE} with "
                '{"token_file": "<a 0600 file holding one token per line>"}'
                f" (or set {RPC_TOKEN_ENV}) and restart the node.",
            )
        return rpc_read_token_file(self.token_file)

    @classmethod
    def load(cls, data_dir: Path) -> "RpcConfig":
        """Read and validate `rpc.json`; a malformed security setting refuses to start."""
        data_dir = Path(data_dir)
        config_path = data_dir / RPC_CONFIG_FILE
        try:
            payload = store.read_json(config_path, None)
        except (OSError, ValueError) as error:
            raise StateError(
                f"{config_path} could not be read ({error}). The authenticated RPC "
                "configuration must be valid or absent: silently ignoring a security setting "
                "is worse than refusing to start."
            ) from None

        env_token = os.environ.get(RPC_TOKEN_ENV) or None
        if env_token is not None:
            problem = rpc_token_problem(env_token)
            if problem is not None:
                raise StateError(f"{RPC_TOKEN_ENV} is not a usable bearer token: {problem}")

        if payload is None:
            return cls(data_dir=data_dir, env_token=env_token)
        if not isinstance(payload, dict):
            raise StateError(f"{config_path} must contain a JSON object")
        unknown = sorted(set(payload) - _RPC_CONFIG_KEYS)
        if unknown:
            raise StateError(
                f"{config_path} has unknown key(s) {unknown}; the only keys are "
                f"{sorted(_RPC_CONFIG_KEYS)} (`token_file`, `tls`)"
            )

        token_file = payload.get("token_file")
        if token_file is not None and env_token is not None:
            raise StateError(
                f"both {config_path} (`token_file`) and {RPC_TOKEN_ENV} configure a bearer "
                "token. Configure exactly one: an ambiguous credential source is worse than "
                "a missing one."
            )
        token_path = None
        if token_file is not None:
            if not isinstance(token_file, str) or not token_file.strip():
                raise StateError(
                    f"{config_path}: `token_file` must be a non-empty path string"
                )
            token_path = _rpc_relative_path(data_dir, token_file, "token_file")
            if not token_path.is_file():
                raise StateError(
                    f"{config_path}: `token_file` {token_path} does not exist. The node "
                    "refuses to start with authentication configured but unusable, rather "
                    "than accidentally running without it."
                )
            _rpc_check_token_file_mode(token_path)

        tls_section = payload.get("tls")
        tls = _rpc_load_tls(data_dir, tls_section) if tls_section is not None else None

        config = cls(
            data_dir=data_dir, token_file=token_path, env_token=env_token, tls=tls
        )
        if config.auth_configured:
            # Validate the token source now, not on the first remote request: a malformed
            # token file is an operator error the startup path must report.
            try:
                config.tokens()
            except RpcAuthUnavailable as error:
                raise StateError(
                    f"the RPC bearer token configuration is unusable: {error}"
                ) from None
        return config


# ---------------------------------------------------------------- rate limiting


@dataclass(frozen=True)
class RateDecision:
    """The outcome of one check against a bucket, as reported to the client."""

    allowed: bool
    #: Requests per minute for this scope (the `RateLimit-Limit` header value).
    limit: int
    #: Whole requests left in the bucket.
    remaining: int
    #: Seconds until the bucket is full again (`RateLimit-Reset`).
    reset_seconds: int
    #: Whole seconds until one token exists; 0 when the request was allowed.
    retry_after: int
    #: True for the first denial after an allowance, so the log has one line per burst.
    first_denial: bool


class _RateLimiter:
    """A continuous token bucket per key, with a bounded key space.

    Continuous rather than a fixed window: a fixed window lets a client send 2x the budget
    around the minute boundary, which is the opposite of what a stated budget means.

    A denied request is never silently dropped -- the caller turns the decision into a 429
    with `Retry-After` -- and the key space is capped, because an unbounded dict keyed by an
    attacker-chosen address is a memory leak dressed up as a rate limiter.
    """

    def __init__(
        self, burst: int, per_minute: int, max_keys: int = RPC_MAX_TRACKED_CLIENTS
    ) -> None:
        self.burst = max(1, int(burst))
        self.per_minute = max(1, int(per_minute))
        self.max_keys = max(1, int(max_keys))
        self._rate = self.per_minute / 60.0
        # key -> [tokens, updated_at, denial_logged]
        self._buckets: dict[str, list] = {}
        self._lock = threading.Lock()

    @property
    def tracked_keys(self) -> int:
        with self._lock:
            return len(self._buckets)

    def describe(self) -> dict:
        return {"burst": self.burst, "per_minute": self.per_minute}

    def check(self, key: str) -> RateDecision:
        now = time.monotonic()
        with self._lock:
            state = self._buckets.get(str(key))
            if state is None:
                self._make_room(now)
                state = [float(self.burst), now, False]
                self._buckets[str(key)] = state
            tokens = min(float(self.burst), state[0] + (now - state[1]) * self._rate)
            state[1] = now
            if tokens >= 1.0:
                tokens -= 1.0
                state[0] = tokens
                state[2] = False
                return RateDecision(
                    allowed=True,
                    limit=self.per_minute,
                    remaining=int(tokens),
                    reset_seconds=self._seconds_until(float(self.burst), tokens),
                    retry_after=0,
                    first_denial=False,
                )
            state[0] = tokens
            first = not state[2]
            state[2] = True
            retry = self._seconds_until(1.0, tokens)
            return RateDecision(
                allowed=False,
                limit=self.per_minute,
                remaining=0,
                reset_seconds=retry,
                retry_after=retry,
                first_denial=first,
            )

    def _seconds_until(self, target: float, tokens: float) -> int:
        """Whole seconds until the bucket holds `target` tokens, at least 1."""
        return max(1, math.ceil(max(0.0, target - tokens) / self._rate))

    def _make_room(self, now: float) -> None:
        if len(self._buckets) < self.max_keys:
            return
        # Buckets that have not been touched for ten minutes are indistinguishable from
        # absent ones for any budget here; drop them first, then the least recently used.
        for key in [k for k, state in self._buckets.items() if now - state[1] > 600.0]:
            del self._buckets[key]
        while len(self._buckets) >= self.max_keys:
            oldest = min(self._buckets, key=lambda k: self._buckets[k][1])
            del self._buckets[oldest]


class RpcRateLimits:
    """The two budgets of the versioned surface: one per client IP, one per token."""

    def __init__(
        self,
        ip_burst: int | None = None,
        ip_per_minute: int | None = None,
        token_burst: int | None = None,
        token_per_minute: int | None = None,
    ) -> None:
        self.ip = _RateLimiter(
            RPC_IP_BURST if ip_burst is None else ip_burst,
            RPC_IP_PER_MINUTE if ip_per_minute is None else ip_per_minute,
        )
        self.token = _RateLimiter(
            RPC_TOKEN_BURST if token_burst is None else token_burst,
            RPC_TOKEN_PER_MINUTE if token_per_minute is None else token_per_minute,
        )

    @classmethod
    def from_defaults(cls) -> "RpcRateLimits":
        """Build from the module constants, read at call time so a test can shrink them."""
        return cls(RPC_IP_BURST, RPC_IP_PER_MINUTE, RPC_TOKEN_BURST, RPC_TOKEN_PER_MINUTE)

    def describe(self) -> dict:
        return {"ip": self.ip.describe(), "token": self.token.describe()}


def rpc_rate_limit_headers(decision: RateDecision, scope: str) -> dict:
    """The rate-limit response headers, as documented in docs/RPC.md section 6."""
    return {
        "RateLimit-Limit": str(decision.limit),
        "RateLimit-Remaining": str(decision.remaining),
        "RateLimit-Reset": str(decision.reset_seconds),
        "RateLimit-Policy": f"{decision.limit};w=60",
        "RateLimit-Scope": scope,
    }


def rpc_limits(handler) -> RpcRateLimits:
    """The rate limits attached to this server, created once on first use.

    `make_server` attaches them (so `RpcRateLimits.from_defaults` reads the constants at
    server construction); a hand-built server -- a test fixture using the bare
    `BoundedThreadingHTTPServer`, for instance -- gets an equivalent set lazily.
    """
    limits = getattr(handler.server, "rpc_limits", None)
    if limits is None:
        limits = RpcRateLimits.from_defaults()
        try:
            handler.server.rpc_limits = limits
        except AttributeError:  # pragma: no cover - a stub server in a unit test
            pass
    return limits


def rpc_client_key(handler) -> str:
    """The per-IP bucket key: the peer address the kernel accepted, not a header."""
    try:
        return str(handler.client_address[0])
    except (AttributeError, IndexError, TypeError):  # pragma: no cover - exotic server
        return "unknown"


def rpc_client_label(handler) -> str:
    """A log-safe client identity. Node logs may travel; a raw address is not needed."""
    return "client:" + hashlib.sha256(rpc_client_key(handler).encode()).hexdigest()[:16]


def rpc_settings(handler) -> RpcConfig:
    """This node's A-1 deployment settings.

    After the call-site merge `Node.__init__` owns the load (`node.rpc`); the fallback lets
    the handler run against a Node built before that line existed, without changing the
    node at request time in normal operation.
    """
    node = handler.node
    config = getattr(node, "rpc", None)
    if config is None:  # pragma: no cover - only before the Node.__init__ merge line
        config = RpcConfig.load(Path(node.data_dir))
        try:
            node.rpc = config
        except AttributeError:  # pragma: no cover - a Node-like stub
            pass
    return config


# ------------------------------------------------------------------- pagination


def rpc_encode_cursor(kind: str, after) -> str:
    """An opaque, URL-safe cursor naming the last entry of a page."""
    payload = json.dumps(
        {"v": RPC_VERSION, "k": kind, "a": after},
        separators=(",", ":"),
        sort_keys=True,
    )
    return base64.urlsafe_b64encode(payload.encode("utf-8")).decode("ascii").rstrip("=")


def rpc_decode_cursor(text: str, kind: str):
    """The `after` value of a cursor this node issued for `kind`, or `CursorError`.

    Decoding is strict: the cursor must be base64url of a JSON object carrying this
    contract's version and the list it was issued for. A cursor is never allowed to become
    an arbitrary client-supplied integer.
    """
    if not isinstance(text, str) or not text:
        raise CursorError("cursor is empty")
    if len(text) > RPC_MAX_CURSOR:
        raise CursorError(
            f"cursor is longer than the {RPC_MAX_CURSOR}-character limit; a cursor this "
            "node issued never is"
        )
    padding = "=" * (-len(text) % 4)
    try:
        raw = base64.b64decode(text + padding, altchars=b"-_", validate=True)
    except (binascii.Error, ValueError):
        raise CursorError("cursor is not URL-safe base64") from None
    try:
        payload = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise CursorError("cursor does not decode to JSON") from None
    if (
        not isinstance(payload, dict)
        or payload.get("v") != RPC_VERSION
        or payload.get("k") != kind
    ):
        raise CursorError(
            f"cursor was not issued by {RPC_ROOT}{RPC_CURRENT} for the {kind} list; "
            "restart from the first page"
        )
    return payload.get("a")


def rpc_page_params(params: dict, route: dict) -> tuple[int, str | None]:
    """Validate `limit`/`cursor` for a paginated route; a bad value is a 400, not a clamp."""
    limit = RPC_DEFAULT_LIMIT
    if "limit" in params:
        text = params["limit"][0].strip()
        # `isdigit()` is true for a 5000-digit string, and `int()` then raises a plain ValueError
        # over CPython's 4300-digit conversion limit -- outside the typed error, so the GET was
        # dropped with no status at all. Bound the length BEFORE converting: a value that long can
        # never be a legal limit, so the answer is the documented 400, not a connection close.
        if not text.isdigit() or len(text) > 9:
            raise RpcRequestError(
                400,
                "bad_request",
                f"limit must be an integer between 1 and {RPC_MAX_LIMIT}, not {text!r}",
            )
        limit = int(text)
        if not 1 <= limit <= RPC_MAX_LIMIT:
            raise RpcRequestError(
                400,
                "bad_request",
                f"limit must be between 1 and {RPC_MAX_LIMIT}; {RPC_DEFAULT_LIMIT} is the "
                f"default and {RPC_MAX_LIMIT} is the documented maximum",
            )
    cursor = None
    if "cursor" in params:
        cursor = params["cursor"][0].strip()
        if not cursor:
            raise RpcRequestError(400, "invalid_cursor", "cursor is empty")
        if len(cursor) > RPC_MAX_CURSOR:
            raise RpcRequestError(
                400,
                "invalid_cursor",
                f"cursor is longer than the {RPC_MAX_CURSOR}-character limit; a cursor this "
                "node issued never is",
            )
    return limit, cursor


def rpc_page_slice(entries: list, start: int, limit: int, kind: str, key_of):
    """One page of `entries` from `start`, plus the documented `page` object."""
    page = entries[start : start + limit]
    has_more = start + len(page) < len(entries)
    info = {
        "limit": limit,
        "count": len(page),
        "has_more": has_more,
        "next_cursor": (
            rpc_encode_cursor(kind, key_of(page[-1])) if has_more and page else None
        ),
        "max_limit": RPC_MAX_LIMIT,
    }
    return page, info


def rpc_page_blocks(node, limit: int, cursor: str | None = None) -> dict:
    """`/rpc/v1/blocks`: newest first, anchored by height so the page does not shift."""
    entries = node.blocks()
    start = 0
    if cursor is not None:
        after = rpc_decode_cursor(cursor, "blocks")
        if not isinstance(after, int) or isinstance(after, bool):
            raise CursorError("the blocks cursor does not name a block height")
        heights = [entry["height"] for entry in entries]
        if after not in heights:
            raise CursorError(
                f"the blocks cursor names height {after}, which this chain does not have "
                "(a reorg, a restart from different state, or a cursor from another node); "
                "restart from the first page"
            )
        start = heights.index(after) + 1
    page, info = rpc_page_slice(
        entries, start, limit, "blocks", lambda entry: entry["height"]
    )
    return {"blocks": page, "page": info}


def _rpc_history_entry(
    status: str,
    height,
    timestamp,
    payload: dict,
    *,
    confirmations: int = 0,
    label: str | None = None,
    replaceable: bool = False,
) -> dict:
    """One history entry, with the W-8 fields the legacy `Node.history` also carries.

    `txid` is the full id (the `id` field stays the 16-character short form), `confirmations`
    counts blocks on top of the transaction, `label` is the operator's saved name if any, and
    `replaceable` is true only for a pending transaction that is still anchored to the tip.
    """
    txid = C.transaction_id(payload).hex()
    return {
        "status": status,
        "height": height,
        "timestamp": timestamp,
        "fee": payload.get("fee", 0),
        "value": sum(int(note["value"]) for note in payload.get("outputs", [])),
        "outputs": len(payload.get("outputs", [])),
        "id": txid[:16],
        "txid": txid,
        "confirmations": confirmations,
        "label": label,
        "replaceable": replaceable,
    }


def rpc_history_entries(node) -> list[tuple[tuple, dict]]:
    """History as `(stable key, entry)` pairs: confirmed newest-first, then pending.

    The key is what a cursor names, so it must survive the list growing at the front:
    `("c", height, tx index)` for a confirmed transaction and `("p", tx id)` for a pending
    one. The order matches `Node.history` exactly; this function exists because the cursor
    needs the key beside every entry.
    """
    labels = node.settings.get("tx_labels")
    labels = labels if isinstance(labels, dict) else {}
    anchor_hex = chain_anchor_hex(node.chain)
    keyed: list[tuple[tuple, dict]] = []
    for block in reversed(node.chain.blocks):
        transactions = block.transactions
        for index in range(len(transactions) - 1, -1, -1):
            payload = transactions[index]
            txid = C.transaction_id(payload).hex()
            keyed.append(
                (
                    ("c", block.height, index),
                    _rpc_history_entry(
                        "confirmed",
                        block.height,
                        block.timestamp,
                        payload,
                        confirmations=node.chain.height - block.height + 1,
                        label=labels.get(txid),
                    ),
                )
            )
    for identifier, payload in reversed(list(node.chain.mempool.items())):
        txid = identifier.hex()
        keyed.append(
            (
                ("p", txid),
                _rpc_history_entry(
                    "pending",
                    None,
                    None,
                    payload,
                    label=labels.get(txid),
                    replaceable=bool(
                        anchor_hex is not None and payload.get("anchor") == anchor_hex
                    ),
                ),
            )
        )
    return keyed


def _rpc_history_cursor_key(cursor: str) -> tuple:
    after = rpc_decode_cursor(cursor, "history")
    if isinstance(after, list) and len(after) == 3 and after[0] == "c":
        try:
            height, index = int(after[1]), int(after[2])
        except (TypeError, ValueError):
            raise CursorError("the history cursor does not name a valid transaction") from None
        if height < 0 or index < 0:
            raise CursorError("the history cursor does not name a valid transaction")
        return ("c", height, index)
    if (
        isinstance(after, list)
        and len(after) == 2
        and after[0] == "p"
        and isinstance(after[1], str)
    ):
        return ("p", after[1])
    raise CursorError("the history cursor is not one this node issued")


def rpc_page_history(node, limit: int, cursor: str | None = None) -> dict:
    """`/rpc/v1/history`: confirmed newest-first, then pending; a stale cursor is a 400."""
    keyed = rpc_history_entries(node)
    start = 0
    if cursor is not None:
        after = _rpc_history_cursor_key(cursor)
        keys = [key for key, _entry in keyed]
        try:
            start = keys.index(after) + 1
        except ValueError:
            raise CursorError(
                "the history cursor is no longer in this node's history (a transaction was "
                "mined or evicted, or the chain changed); restart from the first page"
            ) from None
    page, info = rpc_page_slice(keyed, start, limit, "history", lambda item: list(item[0]))
    return {"history": [entry for _key, entry in page], "page": info}


def rpc_page_mempool(node, limit: int, cursor: str | None = None) -> dict:
    """`/rpc/v1/mempool`: the live queue, anchored by transaction id."""
    entries = node.mempool()
    identifiers = [identifier.hex() for identifier in node.chain.mempool]
    pairs = list(zip(identifiers, entries))
    start = 0
    if cursor is not None:
        after = rpc_decode_cursor(cursor, "mempool")
        if not isinstance(after, str):
            raise CursorError("the mempool cursor does not name a transaction id")
        known = [identifier for identifier, _entry in pairs]
        if after not in known:
            raise CursorError(
                "the mempool cursor names a transaction that is no longer pending (it was "
                "mined or evicted); restart from the first page"
            )
        start = known.index(after) + 1
    page, info = rpc_page_slice(
        pairs, start, limit, "mempool", lambda pair: pair[0]
    )
    return {"mempool": [entry for _identifier, entry in page], "page": info}


#: Public names for the cursor codec: tests and any embedder use these, and keeping the
#: rpc_ prefix on the implementation makes it obvious they belong to the A-1 surface.
encode_cursor = rpc_encode_cursor
decode_cursor = rpc_decode_cursor


# ------------------------------------------------------------ the version surface


def rpc_versions() -> dict:
    """The versions this node serves, for the descriptor and for a wrong-version reply."""
    return {
        RPC_CURRENT: {
            "status": "current",
            "contract": RPC_VERSION,
            "path": f"{RPC_ROOT}{RPC_CURRENT}",
        },
        RPC_DEPRECATED: {
            "status": "deprecated",
            "alias_of": "/api",
            "successor": f"{RPC_ROOT}{RPC_CURRENT}",
            "note": (
                "the unversioned surface under a version name; it keeps answering, exactly "
                "like /api, with Deprecation and Link headers"
            ),
        },
    }


def rpc_error_payload(code: str, message: str, **extra) -> dict:
    error = {"code": code, "message": message, "contract": RPC_VERSION}
    error.update(extra)
    return {"error": error}


def rpc_send(handler, status: int, body: bytes, content_type: str, headers: dict | None = None) -> None:
    """Write a response. v1 does not go through `Handler._send` so its headers cannot be
    lost if the legacy response path is ever changed for another reason."""
    handler.send_response(status)
    handler.send_header("Content-Type", content_type)
    handler.send_header("Content-Length", str(len(body)))
    handler.send_header("Cache-Control", "no-store")
    handler.send_header("X-Content-Type-Options", "nosniff")
    for name, value in (headers or {}).items():
        handler.send_header(str(name), str(value))
    handler.end_headers()
    try:
        handler.wfile.write(body)
    except OSError:
        # The client hung up before reading the reply; nothing is left to send.
        pass


def rpc_send_json(handler, status: int, payload: dict, headers: dict | None = None) -> None:
    rpc_send(handler, status, json.dumps(payload).encode(), "application/json", headers)


def rpc_reject(
    handler, status: int, code: str, message: str, headers: dict | None = None, **extra
) -> None:
    rpc_send_json(handler, status, rpc_error_payload(code, message, **extra), headers)


def rpc_log(handler, event: str, level: str = "warn", **fields) -> None:
    """A v1 audit event. Never carries a token or a header; `client` is a short hash."""
    fields.setdefault("client", rpc_client_label(handler))
    try:
        handler.node.log.event(event, level=level, **fields)
    except Exception:  # pragma: no cover - logging must never break a request
        pass


def rpc_bearer(handler) -> str | None:
    """The token from a well-formed `Authorization: Bearer ...`, or None."""
    header = (handler.headers.get("Authorization") or "").strip()
    if not header:
        return None
    scheme, _, value = header.partition(" ")
    if scheme.lower() != "bearer":
        return None
    token = value.strip()
    return token or None


def rpc_query_params(query: str, route: dict) -> dict:
    """Validate the query string for one route; a bad parameter is never silently ignored."""
    params = urllib.parse.parse_qs(query, keep_blank_values=True)
    lowered = {key.lower() for key in params}
    credentials = sorted(lowered & _RPC_AUTH_QUERY_KEYS)
    if credentials:
        raise RpcRequestError(
            400,
            "token_in_url",
            f"refusing to accept {credentials} in a URL: the bearer token belongs in the "
            "Authorization header. URLs are logged, cached, shared, put in Referer headers "
            "and kept in shell history, so a token in one is a leaked token.",
        )
    allowed = {"limit", "cursor"} if route["paginated"] else set(route.get("query", ()))
    unknown = sorted(set(params) - allowed)
    if unknown:
        raise RpcRequestError(
            400,
            "unknown_parameter",
            f"unknown query parameter(s) {unknown}; this route takes "
            + (", ".join(sorted(allowed)) if allowed else "no query parameters"),
        )
    for key, values in params.items():
        if len(values) != 1:
            raise RpcRequestError(
                400, "bad_request", f"the {key} parameter was given more than once"
            )
    return params


def rpc_write_addressbook(node, payload: dict) -> dict:
    """The `/api/addressbook` write, by value, for the versioned surface.

    Deliberately a separate function rather than a call into the legacy dispatch: the
    legacy handler stays untouched while A-1 lands, and a test asserts the two surfaces
    behave the same (the `/rpc/v0` alias exercises the legacy path).
    """
    entry = {"name": str(payload["name"])[:40], "address": str(payload["address"])}
    if not entry["name"] or not entry["address"]:
        raise ValueError("name and address are required")
    node.addressbook = [
        existing for existing in node.addressbook if existing["address"] != entry["address"]
    ] + [entry]
    store.save_address_book(node.data_dir, node.addressbook)
    return {"addressbook": node.addressbook}


def rpc_write_settings(node, payload: dict) -> dict:
    node.settings.update(payload)
    store.save_settings(node.data_dir, node.settings)
    return {"settings": node.settings}


def rpc_descriptor(handler) -> dict:
    """`GET /rpc/v1`: the machine-readable contract. No chain, wallet or peer data."""
    config = rpc_settings(handler)
    limits = rpc_limits(handler)
    routes = []
    for suffix, route in RPC_V1_ROUTES.items():
        entry = {
            "path": f"{RPC_ROOT}{RPC_CURRENT}{suffix}",
            "methods": list(route["methods"]),
            "auth": bool(route["auth"]),
            "paginated": bool(route["paginated"]),
            "purpose": route["purpose"],
        }
        if route.get("spends_from_wallet"):
            entry["spends_from_wallet"] = True
        routes.append(entry)
    return {
        "banner": "TESTNET - NO VALUE - NO SECURITY CLAIM",
        "contract": {
            "name": RPC_CONTRACT,
            "version": RPC_VERSION,
            "path": f"{RPC_ROOT}{RPC_CURRENT}",
            "status": "current",
            "documented": "docs/RPC.md",
            "compatibility": (
                "the path version changes only for a breaking change; additive fields and "
                "routes do not change either version number"
            ),
        },
        "versions": rpc_versions(),
        "auth": {
            "scheme": "bearer",
            "header": "Authorization",
            "configured": config.auth_configured,
            "required": [entry["path"] for entry in routes if entry["auth"]],
            "optional": [entry["path"] for entry in routes if not entry["auth"]],
            "limits": (
                "one shared token authorises every route, including spending from this "
                "node's wallet; there is no per-user identity and no read-only token"
            ),
        },
        "tls": {"enabled": config.tls_enabled},
        "node": {"version": __version__, "bind": handler._bound_address()},
        "limits": {
            "rate": limits.describe(),
            "page": {
                "default": RPC_DEFAULT_LIMIT,
                "max": RPC_MAX_LIMIT,
                "cursor_max_bytes": RPC_MAX_CURSOR,
            },
            "request_body_bytes": MAX_REQUEST_BODY,
            "connections": MAX_HTTP_CONNECTIONS,
        },
        "deprecated": rpc_versions()[RPC_DEPRECATED],
        "routes": routes,
    }


def rpc_status_payload(handler) -> dict:
    """`GET /rpc/v1/status`: the legacy status plus the versioned surface's own state."""
    node = handler.node
    config = rpc_settings(handler)
    payload = node.status()
    send_refusal = handler._send_refusal()
    payload["legacy"] = {
        "api": "/api",
        "send": {"enabled": send_refusal is None, "refusal": send_refusal},
        # W-8: the legacy replacement route signs with the wallet too, so it is reported with the
        # same loopback rule (PLAN A-2), not with the versioned surface's token rule below.
        "replace": {
            "enabled": handler._send_refusal(REPLACE_ROUTE) is None,
            "refusal": handler._send_refusal(REPLACE_ROUTE),
            "route": REPLACE_ROUTE,
        },
    }
    payload["api"] = {
        "version": RPC_CURRENT,
        "contract": RPC_VERSION,
        "auth": {"scheme": "bearer", "configured": config.auth_configured},
        "tls": {"enabled": config.tls_enabled},
    }
    payload["rpc"] = {
        "bind": handler._bound_address(),
        "send": {
            "enabled": config.auth_configured,
            "refusal": (
                None
                if config.auth_configured
                else "no bearer token is configured on this node"
            ),
            "short": None if config.auth_configured else "no bearer token configured",
            "route": f"{RPC_ROOT}{RPC_CURRENT}/send",
        },
        # W-8: an authenticated replacement route exists on every bind, because the bearer token
        # is what the unauthenticated legacy route lacked (same reason as /rpc/v1/send).
        "replace": {
            "enabled": config.auth_configured,
            "refusal": (
                None
                if config.auth_configured
                else "no bearer token is configured on this node"
            ),
            "short": None if config.auth_configured else "no bearer token configured",
            "route": f"{RPC_ROOT}{RPC_CURRENT}/replace",
        },
    }
    return payload


def rpc_read_json_body(handler):
    """Read a bounded JSON-object body for a v1 POST.

    Returns `(payload, None)` or `(None, (status, code, message))`. The body is bounded and
    the read is deadlined by the same `Handler` helpers the legacy route uses; nothing here
    is reachable before authentication, so an unauthenticated caller never gets a read.
    """
    content_type = (
        (handler.headers.get("Content-Type") or "").split(";", 1)[0].strip().lower()
    )
    if content_type != "application/json":
        return None, (
            415,
            "unsupported_media_type",
            "state-changing /rpc/v1 requests require Content-Type: application/json",
        )
    length, code, message = handler._body_size()
    if code:
        return None, (code, "request_too_large" if code == 413 else "bad_request", message)
    try:
        raw = handler._read_body(length)
    except (socket.timeout, TimeoutError):
        return None, (408, "timeout", "the request body did not arrive in time")
    except (ConnectionError, OSError):
        return None, (400, "bad_request", "the request body ended before its Content-Length")
    try:
        payload = json.loads(raw or b"{}")
    except json.JSONDecodeError:
        return None, (400, "bad_request", "the body is not JSON")
    except (UnicodeDecodeError, ValueError, RecursionError):
        # See the note in the v1 body reader: these escape JSONDecodeError and used to drop the
        # connection with no status at all. Found by T-3.
        return None, (400, "bad_request", "the body is not JSON")
    if not isinstance(payload, dict):
        return None, (400, "bad_request", "the body must be a JSON object")
    return payload, None


def rpc_serve_v1_get(handler, suffix: str, limit: int, cursor: str | None, headers: dict) -> None:
    node = handler.node
    try:
        if suffix == "":
            rpc_send_json(handler, 200, rpc_descriptor(handler), headers)
        elif suffix == "/status":
            rpc_send_json(handler, 200, rpc_status_payload(handler), headers)
        elif suffix == "/metrics":
            # PLAN O-4: Prometheus text, not JSON. `rpc_send` still adds the v1 headers
            # (`X-Radix-RPC-Version`, `X-Request-Id`) and `Cache-Control: no-store`, so a
            # scrape is indistinguishable from every other v1 request in the audit log.
            rpc_send(handler, 200, MON.render_metrics(node), MON.METRICS_CONTENT_TYPE, headers)
        elif suffix == "/blocks":
            rpc_send_json(handler, 200, rpc_page_blocks(node, limit, cursor), headers)
        elif suffix == "/mempool":
            rpc_send_json(handler, 200, rpc_page_mempool(node, limit, cursor), headers)
        elif suffix == "/history":
            rpc_send_json(handler, 200, rpc_page_history(node, limit, cursor), headers)
        elif suffix == "/accounts":
            rpc_send_json(handler, 200, {"accounts": node.accounts()}, headers)
        elif suffix == "/addressbook":
            rpc_send_json(handler, 200, {"addressbook": node.addressbook}, headers)
        elif suffix == "/settings":
            rpc_send_json(handler, 200, {"settings": node.settings}, headers)
        else:  # pragma: no cover - the route table and this dispatch are tested to agree
            rpc_reject(
                handler,
                500,
                "internal",
                f"the route table lists {RPC_ROOT}{RPC_CURRENT}{suffix} as a GET route but "
                "there is no handler for it",
                headers,
            )
        return
    except CursorError as error:
        rpc_reject(handler, 400, "invalid_cursor", str(error), headers)
        return
    except Exception as error:  # noqa: BLE001 - a demo server must not die
        traceback.print_exc()
        rpc_reject(
            handler,
            500,
            "internal",
            "the node failed to answer; the traceback is in node.log",
            headers,
        )


def mine_allow_empty_requested(payload: dict, params: dict | None = None) -> bool:
    """Parse the optional `allow_empty` flag for POST `/api/mine` (`/api` and `/rpc/v1`).

    A coinbase-only block is consensus-valid (`Chain.mine(allow_empty=True)`), but it is the
    bootstrap path for a fresh instance, not a normal mining mode, so the HTTP route accepts it
    **only on testnet/devnet**: a stagenet/mainnet node refuses the flag rather than letting an
    unauthenticated loopback caller mint empty blocks on a network where they are not part of the
    product flow. The flag may come from the JSON body or the query string; if both are present
    the body wins.
    """
    value = payload.get("allow_empty")
    if value is None and params is not None:
        value = params.get("allow_empty")
        if isinstance(value, list):
            value = value[-1] if value else None
    if value is None:
        return False
    if isinstance(value, bool):
        flag = value
    elif isinstance(value, str):
        normalized = value.strip().lower()
        if normalized in {"1", "true", "yes"}:
            flag = True
        elif normalized in {"0", "false", "no"}:
            flag = False
        else:
            raise ValueError(
                f"allow_empty must be a boolean, not {value!r}; use true/false"
            )
    else:
        raise ValueError(f"allow_empty must be a boolean, not {type(value).__name__}")
    if flag and requested_network() not in {"testnet", "devnet"}:
        raise ValueError(
            f"allow_empty is only available on testnet/devnet; this node runs network "
            f"{requested_network()!r}. Mine the mempool, or run the demo network for a "
            "coinbase-only bootstrap block."
        )
    return flag


def rpc_serve_v1_post(handler, suffix: str, headers: dict, params: dict | None = None) -> None:
    node = handler.node
    payload, failure = rpc_read_json_body(handler)
    if failure is not None:
        status, code, message = failure
        rpc_reject(handler, status, code, message, headers)
        return
    try:
        if suffix == "/send":
            result = node.send(payload["to"], int(payload["amount"]), int(payload["fee"]))
        elif suffix == "/mine":
            result = node.mine(allow_empty=mine_allow_empty_requested(payload, params))
        elif suffix == "/tx":
            result = node.submit_raw(payload)
        elif suffix == "/replace":
            result = replace_transaction(node, payload)
        elif suffix == "/addressbook":
            result = rpc_write_addressbook(node, payload)
        elif suffix == "/settings":
            result = rpc_write_settings(node, payload)
        else:  # pragma: no cover - the route table and this dispatch are tested to agree
            rpc_reject(
                handler,
                500,
                "internal",
                f"the route table lists {RPC_ROOT}{RPC_CURRENT}{suffix} as a POST route but "
                "there is no handler for it",
                headers,
            )
            return
    # PLAN S-8: a full disk is a state the node reports, not a bug. 503 with a dedicated code
    # so a versioned client can tell "the node cannot write right now, retry after fixing the
    # disk" from `rejected` (400, the request was refused) and `internal` (500, a fault).
    except StorageDegradedError as error:
        node.log.event(
            "request.refused",
            level="warn",
            route=f"{RPC_ROOT}{RPC_CURRENT}{suffix}",
            reason=str(error),
        )
        rpc_reject(handler, 503, "storage_degraded", str(error), headers)
        return
    except OSError as error:
        if error.errno != errno.ENOSPC:
            traceback.print_exc()
            rpc_reject(
                handler,
                500,
                "internal",
                "the node failed to answer; the traceback is in node.log",
                headers,
            )
        else:
            node.log.event(
                "request.refused",
                level="warn",
                route=f"{RPC_ROOT}{RPC_CURRENT}{suffix}",
                reason=str(error),
            )
            rpc_reject(handler, 503, "storage_degraded", str(error), headers)
        return
    except (ChainError, SpendError, WalletError, KeyError, TypeError, ValueError) as error:
        node.log.event(
            "request.rejected",
            level="warn",
            route=f"{RPC_ROOT}{RPC_CURRENT}{suffix}",
            reason=str(error),
        )
        rpc_reject(handler, 400, "rejected", str(error), headers)
        return
    except Exception as error:  # noqa: BLE001
        traceback.print_exc()
        rpc_reject(
            handler,
            500,
            "internal",
            "the node failed to answer; the traceback is in node.log",
            headers,
        )
        return
    rpc_send_json(handler, 200, result, headers)


def rpc_serve_v1(handler, method: str, suffix: str, query: str) -> None:
    """Serve one `/rpc/v1/...` request: rate limits, auth, then dispatch.

    The order is the contract: the per-IP budget first (so unauthenticated work is bounded),
    the route and method (so a wrong request path is cheap and says what is served), the
    query string (a token in a URL is refused here), authentication, then the per-token
    budget, and only then any body read or node work.
    """
    stripped = suffix.strip("/")
    suffix = f"/{stripped}" if stripped else ""
    headers = {
        "X-Radix-RPC-Version": str(RPC_VERSION),
        "X-Request-Id": secrets.token_hex(8),
    }
    # A request that arrived through the deprecated `/rpc/v0` alias carries that alias's
    # Deprecation/Link headers; most v0 paths are answered by the legacy handler (which
    # merges them), but `/api/metrics` is forwarded into this function, so merge here too.
    # The alias's `X-Radix-RPC-Version: 0` wins, which is what "this came in on v0" means.
    extra_headers = getattr(handler, "_extra_headers", None)
    if extra_headers:
        headers.update(extra_headers)
    request_id = headers["X-Request-Id"]
    route_label = f"{RPC_ROOT}{RPC_CURRENT}{suffix}"
    config = rpc_settings(handler)
    limits = rpc_limits(handler)

    ip_decision = limits.ip.check(rpc_client_key(handler))
    headers.update(rpc_rate_limit_headers(ip_decision, "ip"))
    if not ip_decision.allowed:
        if ip_decision.first_denial:
            rpc_log(
                handler,
                "rpc.rate_limited",
                scope="ip",
                route=route_label,
                request_id=request_id,
                retry_after=ip_decision.retry_after,
                first_denial=True,
            )
        limited = dict(headers)
        limited["Retry-After"] = str(ip_decision.retry_after)
        rpc_reject(
            handler,
            429,
            "rate_limited",
            f"the per-IP rate limit is exhausted; retry after {ip_decision.retry_after} s",
            limited,
            retry_after=ip_decision.retry_after,
        )
        return

    route = RPC_V1_ROUTES.get(suffix)
    if route is None:
        rpc_reject(
            handler,
            404,
            "not_found",
            f"{route_label} is not a {RPC_ROOT}{RPC_CURRENT} route; "
            f"GET {RPC_ROOT}{RPC_CURRENT} lists every route and its methods",
            headers,
            versions=rpc_versions(),
        )
        return
    if method not in route["methods"]:
        allowed = dict(headers)
        allowed["Allow"] = ", ".join(route["methods"])
        rpc_reject(
            handler,
            405,
            "method_not_allowed",
            f"{route_label} answers {', '.join(route['methods'])}, not {method}",
            allowed,
        )
        return

    try:
        params = rpc_query_params(query, route)
        limit, cursor = rpc_page_params(params, route) if route["paginated"] else (0, None)
    except RpcRequestError as error:
        rpc_reject(handler, error.status, error.code, str(error), headers)
        return

    if route["auth"]:
        try:
            tokens = config.tokens()
        except RpcAuthUnavailable as error:
            rpc_log(
                handler,
                "rpc.unauthorized",
                reason=error.code,
                route=route_label,
                request_id=request_id,
            )
            retry = dict(headers)
            retry["Retry-After"] = "60"
            rpc_reject(handler, 503, error.code, str(error), retry)
            return
        candidate = rpc_bearer(handler)
        if candidate is None:
            rpc_log(
                handler,
                "rpc.unauthorized",
                reason="no_credentials",
                route=route_label,
                request_id=request_id,
            )
            auth = dict(headers)
            auth["WWW-Authenticate"] = 'Bearer realm="radix-rpc"'
            rpc_reject(
                handler,
                401,
                "unauthenticated",
                "this route requires a bearer token: send `Authorization: Bearer <token>` "
                f"(the token lives in a file configured by {RPC_CONFIG_FILE} on the node)",
                auth,
            )
            return
        token_id = rpc_token_match(candidate, tokens)
        if token_id is None:
            rpc_log(
                handler,
                "rpc.unauthorized",
                reason="invalid_token",
                route=route_label,
                request_id=request_id,
            )
            auth = dict(headers)
            auth["WWW-Authenticate"] = 'Bearer realm="radix-rpc"'
            rpc_reject(
                handler,
                401,
                "invalid_token",
                "the bearer token in the Authorization header is not one of this node's "
                "tokens; obtain the current token from the node operator (rotation is a "
                "change to the node's token file)",
                auth,
            )
            return
        token_decision = limits.token.check(token_id)
        headers.update(rpc_rate_limit_headers(token_decision, "token"))
        if not token_decision.allowed:
            if token_decision.first_denial:
                rpc_log(
                    handler,
                    "rpc.rate_limited",
                    scope="token",
                    token_id=token_id,
                    route=route_label,
                    request_id=request_id,
                    retry_after=token_decision.retry_after,
                    first_denial=True,
                )
            limited = dict(headers)
            limited["Retry-After"] = str(token_decision.retry_after)
            rpc_reject(
                handler,
                429,
                "rate_limited",
                "the per-token rate limit is exhausted; retry after "
                f"{token_decision.retry_after} s",
                limited,
                retry_after=token_decision.retry_after,
            )
            return

    if method == "GET":
        rpc_serve_v1_get(handler, suffix, limit, cursor, headers)
    else:
        rpc_serve_v1_post(handler, suffix, headers, params)


def rpc_serve_v0(handler, remainder: str, query: str) -> bool:
    """`/rpc/v0/...`: the deprecated alias of the unversioned `/api` surface.

    Returns False after rewriting `handler.path`, so the ordinary legacy dispatch answers
    the request -- the alias is exactly the legacy behaviour, including the A-2 loopback
    rule for `/api/send`. The deprecation headers are queued on the handler for
    `Handler._send` to merge into whatever the legacy route replies.
    """
    legacy = ("/api/" + remainder).rstrip("/")
    if legacy not in RPC_ENDPOINTS:
        rpc_reject(
            handler,
            404,
            "not_found",
            f"{RPC_ROOT}{RPC_DEPRECATED} mirrors the unversioned /api surface, and "
            f"/api/{remainder} is not one of its routes; use {RPC_ROOT}{RPC_CURRENT}",
            dict(_RPC_DEPRECATION_HEADERS),
            versions=rpc_versions(),
        )
        return True
    try:
        handler._extra_headers = dict(_RPC_DEPRECATION_HEADERS)
    except AttributeError:  # pragma: no cover - a handler stub
        pass
    handler.path = legacy + (("?" + query) if query else "")
    return False


def rpc_serve(handler, method: str) -> bool:
    """Serve a `/rpc/...` request. True = handled; False = the v0 alias rewrote the path.

    This is the single call site a handler needs (one line at the top of `do_GET` and
    `do_POST`), so the A-1 merge cannot scatter auth decisions across route branches.
    """
    bare, _, query = handler.path.partition("?")
    tail = bare[len(RPC_ROOT):]
    version, _, remainder = tail.partition("/")
    version = version.strip("/").lower()
    if version == RPC_CURRENT:
        rpc_serve_v1(handler, method, remainder, query)
        return True
    if version == RPC_DEPRECATED:
        return rpc_serve_v0(handler, remainder, query)
    rpc_reject(
        handler,
        404,
        "unknown_version",
        f"this node does not serve {RPC_ROOT}{version or '<empty>'}; it serves "
        f"{RPC_ROOT}{RPC_CURRENT} (contract {RPC_VERSION}) and the deprecated "
        f"{RPC_ROOT}{RPC_DEPRECATED} alias of /api",
        {"X-Radix-RPC-Version": str(RPC_VERSION)},
        versions=rpc_versions(),
    )
    return True


# ------------------------------------------------------------ TLS and startup glue


class RpcThreadingHTTPServer(BoundedThreadingHTTPServer):
    """`BoundedThreadingHTTPServer` plus optional node-terminated TLS.

    The handshake runs in the per-connection worker thread under the same request deadline
    as everything else: wrapping in the accept loop would let a client that connects and
    sends no ClientHello stall every other connection.
    """

    def __init__(self, *args, tls_context=None, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self.tls_context = tls_context

    def process_request(self, request, client_address) -> None:  # noqa: D102 - stdlib hook
        if self.tls_context is not None:
            request.settimeout(REQUEST_TIMEOUT)
            try:
                request = self.tls_context.wrap_socket(
                    request, server_side=True, do_handshake_on_connect=False
                )
            except (ssl.SSLError, OSError):
                # A client that cannot start a TLS handshake gets nothing, and the accept
                # loop does not see its error.
                try:
                    self.shutdown_request(request)
                except OSError:  # pragma: no cover - already closed
                    pass
                return
        super().process_request(request, client_address)

    def handle_error(self, request, client_address) -> None:  # noqa: D102 - stdlib hook
        error = sys.exc_info()[1]
        if isinstance(error, (ssl.SSLError, socket.timeout, TimeoutError, ConnectionError, OSError)):
            # A failed TLS handshake, a client that hung up mid-request or a reset socket is
            # not a server fault; the operator's log should not fill with tracebacks for it.
            return
        super().handle_error(request, client_address)


def rpc_tls_context(node):
    """The TLS context `make_server` should pass to `RpcThreadingHTTPServer`, or None."""
    config = getattr(node, "rpc", None)
    if config is None or not config.tls_enabled:
        return None
    return config.tls.context


def rpc_url_scheme(node) -> str:
    config = getattr(node, "rpc", None)
    return "https" if config is not None and config.tls_enabled else "http"


def rpc_announce(node, server) -> None:
    """Log the A-1 deployment decision at startup, loudly and in the JSON log."""
    config = getattr(node, "rpc", None)
    if config is None:  # pragma: no cover - only before the Node.__init__ merge line
        return
    bind = str(server.server_address[0])
    node.log.event(
        "rpc.ready",
        path=f"{RPC_ROOT}{RPC_CURRENT}",
        contract=RPC_VERSION,
        scheme=rpc_url_scheme(node),
        auth="bearer" if config.auth_configured else "none",
        tls=config.tls_enabled,
        token_file=str(config.token_file) if config.token_file is not None else None,
        # PLAN O-4: the monitoring endpoint is discoverable from the startup log as well as
        # from the descriptor. It is on the authenticated surface, so it needs the same token.
        metrics=f"{RPC_ROOT}{RPC_CURRENT}/metrics",
        metrics_auth="bearer" if config.auth_configured else "none",
    )
    if not config.auth_configured:
        node.log.event(
            "rpc.auth_not_configured",
            level="warn",
            path=f"{RPC_ROOT}{RPC_CURRENT}",
            reason=(
                "no bearer token is configured, so the versioned RPC serves only its "
                f"descriptor; create {config.data_dir / RPC_CONFIG_FILE} with a token_file "
                f"or set {RPC_TOKEN_ENV}"
            ),
        )
    if (
        config.auth_configured
        and not config.tls_enabled
        and not is_loopback_bind(bind)
    ):
        node.log.event(
            "rpc.token_over_cleartext",
            level="warn",
            bind=bind,
            reason=(
                "a bearer token is configured on a network-bound cleartext listener. The "
                "token travels in the clear: put a TLS proxy in front, or terminate TLS in "
                "the node with an rpc.json tls section (docs/RPC.md section 5)."
            ),
        )


def rpc_configure_server(node, server) -> None:
    """Attach the A-1 rate limits to a freshly built server and log the policy."""
    server.rpc_limits = RpcRateLimits.from_defaults()
    rpc_announce(node, server)


def rpc_print_startup(node, stream=None) -> None:
    """The one human-readable line `serve()` and `app.py` print about the versioned RPC."""
    import sys as _sys

    out = stream if stream is not None else _sys.stdout
    config = getattr(node, "rpc", None)
    if config is None:  # pragma: no cover - only before the Node.__init__ merge line
        return
    scheme = rpc_url_scheme(node)
    if config.auth_configured:
        transport = "TLS" if config.tls_enabled else "cleartext or behind a TLS proxy"
        print(
            f"rpc       {scheme}://{RPC_ROOT}{RPC_CURRENT} with a bearer token ({transport})",
            file=out,
        )
    else:
        print(
            f"rpc       {RPC_ROOT}{RPC_CURRENT} authentication NOT configured: remote access "
            f"is unavailable (create {config.data_dir / RPC_CONFIG_FILE})",
            file=out,
        )


