"""Read-only views for the block explorer (PLAN A-3). **The policy is the feature.**

An ordinary explorer lists every output, every amount and every address. This chain is built so
that it cannot: a note is paid to a one-time key, the recipient's meta-address never reaches the
chain, and the amount path is meant to be hidden (C-1). An explorer that served those things --
or indexed them -- would be the weakest link in the product, so `docs/EXPLORER.md` fixes the
policy first and this module implements exactly that policy.

WHAT IS SERVED
--------------
Block metadata (height, hash, links, timestamp, target, nonce, version, sizes, proof bytes,
fees, header commitments), transaction *envelope* metadata (id, fee, counts, envelope version,
proof size, ring size, hint presence, inclusion), the aggregate supply accounting
(`/api/status` already publishes it) and search over block height / block hash / transaction id.

WHAT IS NEVER SERVED
--------------------
* amounts and input values -- the chain currently writes them in the clear (C-1 is open), so
  this is a commitment about what the explorer will look like when they are hidden, **not** a
  privacy guarantee for today. See the module constant `NEVER_SERVED`;
* output one-time keys and hint bytes;
* ring indices, tags (public tag images) and signatures;
* any mapping between a meta-address and a note, and any per-address total. A chain-side
  "balance of this address" is not computable without the view key, so this API returns
  `answer: "not_computable_from_chain"` rather than a number that would be wrong.

The local wallet view on the address endpoint is *local state*, not chain data, is labelled as
such, and is served only on a loopback listener (the A-2 deployment rule). On a network bind it
is withheld; the chain answer is unaffected.

WHAT THE CHAIN ITSELF LEAKS
---------------------------
The full list is in `docs/EXPLORER.md`. The two that matter for this module: amounts are in the
clear today, and the ring is public while only the real member is hidden by the proof. The
explorer omitting a fact does not make it secret -- it declines to amplify and index it.

`docs/EXPLORER.md` is the document; `tests/test_testnet_explorer*` is the executable form.
"""

from __future__ import annotations

import re
from itertools import islice

from . import address as A
from . import chain as C
from . import stealth as ST

__all__ = [
    "ADDRESS_ANSWER",
    "ExplorerAmbiguous",
    "ExplorerError",
    "ExplorerNotFound",
    "NEVER_SERVED",
    "PAGE_LIMIT_DEFAULT",
    "PAGE_LIMIT_MAX",
    "SEARCH_PREFIX_MIN",
    "address_report",
    "block_report",
    "blocks_page",
    "chain_summary",
    "search_report",
    "transaction_report",
]

#: Default and maximum page size for the block list. These are explorer limits, not the A-1
#: `/rpc/v1` pagination contract: the legacy `/api` surface is unpaginated on purpose and this
#: page is the one place that needs a bound.
PAGE_LIMIT_DEFAULT = 20
PAGE_LIMIT_MAX = 100

#: The shortest hex prefix search will resolve. `/api/history` and `/api/mempool` publish
#: transaction ids truncated to 16 hex characters (64 bits), so accepting a 16-character prefix
#: is what makes the ids the rest of the API gives out usable in the explorer. A shorter prefix
#: is refused rather than guessed at.
SEARCH_PREFIX_MIN = 16

#: The machine-readable answer the address endpoint gives about a chain-side balance. A string
#: constant rather than a boolean so a client can branch on "why not", and so a test can assert
#: the exact value rather than the absence of a NaN.
ADDRESS_ANSWER = "not_computable_from_chain"

#: The field names this API must never return, enforced by `tests/test_testnet_explorer_privacy.py`.
#:
#: Kept here (next to the views) rather than in the test so a future field cannot be added to a
#: response without the policy list being edited first. `value`/`amount` cover a raw note value,
#: `balance` covers an address total, the rest cover the transaction contents whose presence would
#: create the public output/ring index this explorer exists not to build. Counts use names such as
#: `input_count`, `output_count`, `fees` and `proof_bytes`, which are metadata, not contents.
NEVER_SERVED = frozenset(
    {
        "value",
        "values",
        "amount",
        "amounts",
        "balance",
        "balances",
        "input_values",
        "ring_indices",       # retired envelope field name; kept so an old payload cannot leak
        "ring_key_hashes",    # the ring member references (PLAN S-4)
        "tags",
        "signatures",
        "signature",
        "key",
        "keys",
        "hint",
        "hints",
        "outputs",  # the transaction's output list; `output_count` is the served stand-in
        "inputs",   # likewise `input_count`
    }
)

_HEX = re.compile(r"[0-9a-fA-F]+")
_DIGITS = re.compile(r"[0-9]+")


class ExplorerError(ValueError):
    """A bad explorer request. `status` is the HTTP status the handler must send.

    Extra keyword arguments become extra top-level fields of the error body (search uses this
    for `candidates` when a prefix is ambiguous). They never carry chain contents.
    """

    status = 400

    def __init__(self, message: str, **extra) -> None:
        super().__init__(message)
        self.extra = extra


class ExplorerNotFound(ExplorerError):
    """The query was well formed but resolves to nothing in this node's chain."""

    status = 404


class ExplorerAmbiguous(ExplorerError):
    """A prefix matches more than one block or transaction; returning one would be a guess."""

    status = 409


# --------------------------------------------------------------------------- helpers
def _text(params: dict, name: str, *, required: bool = True) -> str | None:
    """One query parameter as trimmed text. `params` is already `{name: str}`.

    The handler passes the *last* value of a repeated parameter, so a caller cannot smuggle a
    second value past validation.
    """
    value = params.get(name)
    if value is None:
        if required:
            raise ExplorerError(f"{name} is required")
        return None
    text = str(value).strip()
    if not text:
        # Present but blank (`?limit=`) is a bad request rather than a silent default: a default
        # would answer a question the caller did not ask, the same class of mistake as a clamp.
        raise ExplorerError(f"{name} must not be empty")
    return text


def _integer(text: str, name: str) -> int:
    """A non-negative decimal integer. No sign, no whitespace, no `0x`, no float."""
    if not _DIGITS.fullmatch(text):
        raise ExplorerError(f"{name} must be a non-negative decimal integer")
    # A digits-only regex matches a 5000-digit string, and int() then raises a plain ValueError over
    # CPython's 4300-digit conversion limit -- which escaped ExplorerError and became a 500. Bound
    # the length first: nothing this chain accepts as a height or a limit needs ten digits.
    if len(text) > 18:
        raise ExplorerError(f"{name} is too large")
    return int(text)


def _hex64(text: str, name: str) -> str:
    if not (_HEX.fullmatch(text) and len(text) == 64):
        raise ExplorerError(f"{name} must be a 64-character hexadecimal hash")
    return text.lower()


def _transaction_id(payload: dict) -> str:
    """The canonical transaction id, as the rest of the node computes it."""
    return C.transaction_id(payload).hex()


def _total_fees(block: C.Block) -> int:
    return sum(int(payload.get("fee", 0)) for payload in block.transactions)


def _total_proof_bytes(block: C.Block) -> int:
    return sum(C.transaction_proof_bytes(payload) for payload in block.transactions)


# --------------------------------------------------------------------------- chain
def chain_summary(chain: C.Chain) -> dict:
    """The aggregate figures `/api/status` already publishes, in explorer shape.

    Deliberately the *same* numbers, not a re-derivation: the explorer and the status endpoint
    disagreeing about the supply would be a defect. The handler adds the D2 `privacy` report
    from `Node.status()` so the claim a client branches on has one source.
    """
    supply = chain.total_supply()
    return {
        "height": chain.height,
        "tip": chain.tip.block_hash().hex(),
        "blocks": len(chain.blocks),
        "mempool": len(chain.mempool),
        # The accounting identity, not a proof of value: a spend that lies about its input value
        # keeps `consistent` true because the same lie is on both sides (P0-1). The page says so.
        "supply": supply,
        "finality": {
            "depth": C.FINALITY_DEPTH,
            "finalized_height": chain.finalized_height(),
            "finalized_hash": chain.blocks[chain.finalized_height()].block_hash().hex(),
            "policy": (
                "weak subjectivity: this node's view. A competing chain with more work can "
                "replace blocks above the finalized height; nothing here is proof-of-work final"
            ),
        },
    }


def _block_summary(chain: C.Chain, block: C.Block) -> dict:
    """Block metadata: everything in the header that is safe to publish as metadata.

    Not published: the coinbase key (`has_coinbase` only -- the chain pays rewards to a reused
    literal key while W-2 is open, and a reward table would turn that gap into a public mining
    ledger) and anything inside a transaction beyond its envelope (`block_detail` adds those
    summaries).
    """
    return {
        "height": block.height,
        "hash": block.block_hash().hex(),
        "previous": block.previous.hex(),
        "anchor": block.anchor.hex(),
        "timestamp": block.timestamp,
        "version": block.version,
        "nonce": block.nonce,
        "target": block.target,
        "target_hex": f"0x{block.target:016x}",
        "transaction_count": len(block.transactions),
        "fees": _total_fees(block),
        "proof_bytes": _total_proof_bytes(block),
        "size_bytes": C.block_byte_size(block),
        "has_coinbase": bool(block.coinbase),
        "genesis": block.height == 0,
        "final": block.height <= chain.finalized_height(),
        "transaction_root": block.transaction_root().hex(),
        "state_root": block.state_root.hex(),
    }


def _transaction_summary(payload: dict) -> dict:
    """A transaction's *envelope*: what it costs and how big it is, never what it says.

    The wire payload carries `input_values`, per-output `value`s, `ring_key_hashes` (the stable
    references to ring members, PLAN S-4), `tags`, `signatures` and per-output `key`/`hint`. All of
    those are on the chain -- and today amounts are even in the clear -- but publishing them
    through an indexable API is exactly what this module refuses. Only counts and sizes survive,
    plus the public fee.
    """
    outputs = payload.get("outputs") or ()
    # `ring_size` is the only thing the explorer needs from the ring reference list, and it is a
    # count, not a member reference; the list itself is in NEVER_SERVED.
    rings = payload.get("ring_key_hashes") or ()
    hinted = sum(
        1
        for note in outputs
        if isinstance(note, dict) and note.get("hint")
    )
    return {
        "id": _transaction_id(payload),
        # The fee is public by design in this construction (the miner is paid it); hiding it
        # would break the economics while protecting nothing the chain does not already show.
        "fee": int(payload.get("fee", 0)),
        "input_count": len(payload.get("input_values") or ()),
        "output_count": len(outputs),
        "signature_count": len(payload.get("signatures") or ()),
        "ring_size": len(rings[0]) if rings else 0,
        "envelope": int(payload.get("v", 0)),
        "hinted_outputs": hinted,
        "proof_bytes": C.transaction_proof_bytes(payload),
        "size_bytes": len(C.canonical_payload(payload)),
    }


def block_detail(chain: C.Chain, block: C.Block) -> dict:
    """A block and the envelope summaries of its transactions (newest-first is the list view)."""
    data = _block_summary(chain, block)
    data["transactions"] = [
        dict(summary, position=position)
        for position, summary in enumerate(_transaction_summary(p) for p in block.transactions)
    ]
    return data


def _transaction_detail(chain: C.Chain, block: C.Block, position: int, payload: dict) -> dict:
    data = _transaction_summary(payload)
    data["status"] = "confirmed"
    data["block"] = {
        "height": block.height,
        "hash": block.block_hash().hex(),
        "timestamp": block.timestamp,
        "position": position,
    }
    # A confirmation count is a chain fact, not a claim of finality: `final` lives on the block
    # and the chain is weak-subjectivity only.
    data["confirmations"] = chain.height - block.height
    return data


def _transactions(chain: C.Chain):
    """Yield `(block, position, payload)` for every confirmed transaction, in chain order."""
    for block in chain.blocks:
        for position, payload in enumerate(block.transactions):
            yield block, position, payload


# --------------------------------------------------------------------------- routes
def blocks_page(chain: C.Chain, params: dict) -> dict:
    """One page of blocks, newest first, with an exclusive `before` height for continuation."""
    limit = PAGE_LIMIT_DEFAULT
    raw_limit = _text(params, "limit", required=False)
    if raw_limit is not None:
        limit = _integer(raw_limit, "limit")
        if not 1 <= limit <= PAGE_LIMIT_MAX:
            raise ExplorerError(f"limit must be between 1 and {PAGE_LIMIT_MAX}")

    before = chain.height + 1
    raw_before = _text(params, "before", required=False)
    if raw_before is not None:
        before = _integer(raw_before, "before")
        # Asking beyond the tip is clamped to the tip, which is what a "load more" page needs
        # after a restart; asking for a negative height is a malformed query, not an empty page.
        before = min(before, chain.height + 1)

    top = before - 1
    heights = list(islice(range(top, -1, -1), limit))
    blocks = [_block_summary(chain, chain.blocks[height]) for height in heights]
    next_before = heights[-1] if len(heights) == limit and heights[-1] > 0 else None
    return {
        "chain": chain_summary(chain),
        "blocks": blocks,
        "page": {
            "limit": limit,
            "before": before,
            "returned": len(blocks),
            "next_before": next_before,
            "total_blocks": chain.height + 1,
        },
    }


def _find_block(chain: C.Chain, *, height: int | None = None, hash_text: str | None = None) -> C.Block:
    if height is not None:
        if height > chain.height:
            raise ExplorerNotFound(
                f"no block at height {height}; this node's height is {chain.height}"
            )
        return chain.blocks[height]
    wanted = _hex64(hash_text or "", "hash")
    for block in chain.blocks:
        if block.block_hash().hex() == wanted:
            return block
    raise ExplorerNotFound("no block with that hash in this node's chain")


def block_report(chain: C.Chain, params: dict) -> dict:
    """One block by height or hash. Exactly one selector is required."""
    height_text = _text(params, "height", required=False)
    hash_text = _text(params, "hash", required=False)
    if height_text is None and hash_text is None:
        raise ExplorerError("give exactly one of height= or hash=")
    if height_text is not None and hash_text is not None:
        raise ExplorerError("give exactly one of height= or hash=, not both")
    height = _integer(height_text, "height") if height_text is not None else None
    block = _find_block(chain, height=height, hash_text=hash_text)
    return {"block": block_detail(chain, block)}


def transaction_report(chain: C.Chain, params: dict) -> dict:
    """One confirmed transaction by full id.

    A pending transaction is not served: the mempool is local state that differs per node and
    publishing it would create a per-node public set of unconfirmed spends. The explorer browses
    the confirmed chain; a transaction becomes visible with the block that carries it.
    """
    identifier = _hex64(_text(params, "id") or "", "id")
    for block, position, payload in _transactions(chain):
        if _transaction_id(payload) == identifier:
            return {"transaction": _transaction_detail(chain, block, position, payload)}
    raise ExplorerNotFound(
        "no confirmed transaction with that id in this node's chain "
        "(pending transactions are not browsed; use txid search to resolve an id prefix)"
    )


def search_report(chain: C.Chain, params: dict) -> dict:
    """Resolve a block height, a block hash or a transaction id (exact or unique prefix).

    Precedence is deliberate. A short decimal is a height, because that is what a person types
    next to a block. Everything hex-looking is matched against both block hashes and transaction
    ids, and more than one match is a refusal rather than a guess -- a 64-bit prefix collision is
    improbable but a silent mis-resolution would be a wrong answer on a privacy explorer, which
    is worse than an error.
    """
    query = _text(params, "q") or ""
    if _DIGITS.fullmatch(query) and len(query) <= 10:
        height = int(query)
        if height > chain.height:
            raise ExplorerNotFound(
                f"no block at height {height}; this node's height is {chain.height}"
            )
        return {
            "query": query,
            "kind": "block",
            "match": "height",
            "block": block_detail(chain, chain.blocks[height]),
        }

    if not (_HEX.fullmatch(query) and SEARCH_PREFIX_MIN <= len(query) <= 64):
        raise ExplorerError(
            "search takes a block height, a block hash or a transaction id "
            f"(at least {SEARCH_PREFIX_MIN} hex characters for a hash or id)"
        )
    prefix = query.lower()

    block_hits = [block for block in chain.blocks if block.block_hash().hex().startswith(prefix)]
    transaction_hits = [
        (block, position, payload)
        for block, position, payload in _transactions(chain)
        if _transaction_id(payload).startswith(prefix)
    ]
    total = len(block_hits) + len(transaction_hits)
    if total == 0:
        raise ExplorerNotFound(f"nothing in this node's chain matches {query!r}")
    if total > 1:
        candidates = [
            {"kind": "block", "height": block.height, "hash": block.block_hash().hex()}
            for block in block_hits[:10]
        ] + [
            {"kind": "transaction", "id": _transaction_id(payload), "height": block.height}
            for block, _position, payload in transaction_hits[:10]
        ]
        raise ExplorerAmbiguous(
            f"{query!r} matches {total} items; give more characters, or search a block height",
            candidates=candidates,
        )
    if block_hits:
        return {
            "query": query,
            "kind": "block",
            "match": "hash",
            "block": block_detail(chain, block_hits[0]),
        }
    block, position, payload = transaction_hits[0]
    return {
        "query": query,
        "kind": "transaction",
        "match": "id",
        "transaction": _transaction_detail(chain, block, position, payload),
    }


# --------------------------------------------------------------------------- addresses
_META_REASON = (
    "The chain does not store meta-addresses and has no map from one to its notes. An output "
    "carries a one-time public key and a sealed ML-KEM hint; only the viewing key can test a "
    "hint and derive the shift from it. A balance computed here would therefore be a guess "
    "presented as a fact, which on a privacy chain is the worst kind of wrong answer. The "
    "wallet holding this address's view key is the only place the total exists."
)
_PLAIN_REASON = (
    "A plain (pre-C-8) address is the note key itself, so the chain does show outputs paid to "
    "it. That total is what was ever received, not a balance: a spend publishes a tag derived "
    "from the spent note, not a link to the note, so the chain cannot subtract what was spent. "
    "This explorer does not compute or index a per-address total -- it would be a received-sum "
    "mislabelled as a balance, and it would build exactly the address to notes index that "
    "one-time addressing exists to prevent. The wallet holding the key knows the real one."
)
_NOT_LOOPBACK = (
    "the local wallet view is served only on a loopback listener (the same deployment rule "
    "that disables /api/send, PLAN A-2). This listener is bound to a network address, so this "
    "machine's wallet state is not published here. The chain answer above is unaffected."
)


def _wallet_view(node, text: str, kind: str, *, allow: bool) -> dict:
    """What this node's *own* wallet reports, never presented as a chain fact.

    This is the one place an explorer response can contain a balance, and it is local state
    behind a loopback-only check -- the same rule A-2 applies to the spend route. On a network
    bind it is withheld rather than published.
    """
    if not allow:
        return {"available": False, "reason": _NOT_LOOPBACK}
    for account in node.faucet.accounts:
        is_meta = kind == "meta-address" and text == account.address
        is_plain = kind == "plain-address" and text == account.public_address
        if not (is_meta or is_plain):
            continue
        return {
            "available": True,
            "source": "this node's wallet (local state, NOT the chain)",
            "matched": "meta-address" if is_meta else "plain-address",
            "account": {
                "index": account.index,
                "name": f"Account {account.index + 1}",
                "balance": account.balance,
                "notes": len(account.notes),
                "spent": account.tag() in node.chain.spent_tags,
            },
        }
    return {
        "available": False,
        "reason": (
            "this address is not one of this node's wallet accounts, so no wallet here holds "
            "its viewing key. A wallet that does is the only place to ask; no chain-side total "
            "exists to show."
        ),
    }


def address_report(node, params: dict, *, allow_wallet_view: bool) -> dict:
    """The dangerous page, answered carefully.

    * format validation is local and definitive (a checksum tells you the text is intact);
    * the chain answer is always `not_computable_from_chain` -- for a meta-address because the
      link needs the viewing key, for a plain address because a received-sum is not a balance;
    * the wallet answer is local state, labelled as such, and loopback-only.
    """
    text = _text(params, "address") or ""
    kind = "meta-address" if ST.is_meta_address(text) else "plain-address"
    try:
        if kind == "meta-address":
            parsed = ST.MetaAddress.parse(text, node.parameters)
            network = parsed.network
            version = parsed.version
        else:
            A.parse_address(text)
            network = A.DEFAULT_NETWORK
            version = A.VERSION
    except (ST.StealthError, A.AddressError) as error:
        raise ExplorerError(str(error)) from None

    return {
        "address": text,
        "format": {
            "kind": kind,
            "network": network,
            "version": version,
            "length": len(text),
            "checksum": "valid",
        },
        "chain": {
            "answer": ADDRESS_ANSWER,
            "computable": False,
            "reason": _META_REASON if kind == "meta-address" else _PLAIN_REASON,
            "linkable_only_with": "the viewing key" if kind == "meta-address" else "the note key",
        },
        "wallet": _wallet_view(node, text, kind, allow=allow_wallet_view),
    }
