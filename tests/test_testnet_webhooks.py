"""PLAN A-7: the merchant indexer and webhooks, including the reorg case.

The done-when is "a payment is confirmed by webhook with reorg handling", so the tests are
arranged around the three facts that make that true:

1. a payment to a watched address produces a **confirmation** event carrying enough identity
   (payment id, txid, output position, height, block hash, amount) for a merchant to credit it;
2. a chain that replaces that block **before finality** produces a **compensating** event that
   names the confirmation it undoes -- the done-when itself, driven through a real `sync_from`
   chain adoption in the slow end-to-end test;
3. a payment at or below `FINALITY_DEPTH` never produces a reversal: the node refuses a chain
   that conflicts below that height, and if the chain is replaced out of band the indexer reports
   a finality breach instead of silently reversing a promise a consumer already acted on.

The fast tests fabricate blocks and append them to a real `Chain` object directly: the indexer
reads block.transactions, and mining 100+ real blocks or paying for a real SMILE proof per case
would make the suite slow without exercising any more indexer logic. The slow test is the
end-to-end one: a real tag sigature payment, a real mined block, a real peer sync that reorgs it,
and a real HTTP consumer receiving both the confirmation and the compensation.

Everything here drives the real HTTP delivery path: a real socket consumer records the exact
request bytes, so the signature, the stable event id and the retry behaviour are exercised as
they ship.
"""

from __future__ import annotations

import os
import json
import pathlib
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from radix_core.candidate_b.lattice.spend import Output
from radix_testnet import chain as C
from radix_testnet import params as P
from radix_testnet import prover, rust_backend
from radix_testnet import stealth as ST
from radix_testnet import webhooks as W
from radix_testnet.chain import Block, Chain
from radix_testnet.node import Node, StateError
from radix_testnet.wallet import Wallet

#: Built once: lattice parameters are immutable and expensive to build.
PARAMETERS = P.parameters()

#: A block reward key that belongs to no wallet here, so a mined coinbase cannot be mistaken for
#: a deposit being tested.
FOREIGN_MINER_KEY = tuple(tuple([7] * 128) for _ in range(4))

SECRET = "webhook-test-signing-secret-0123456789abcdef"


# ----------------------------------------------------------------------------- consumer
class Consumer:
    """A real HTTP consumer: records every POST and answers a scripted status.

    A scripted status list lets a test make the first delivery attempts fail and then succeed --
    and check that every attempt carried the SAME event id. A `delay` makes the consumer slow (or
    hung, if longer than the indexer's timeout), which is how the non-blocking property is
    measured rather than asserted.
    """

    def __init__(self, *, statuses=None, delay: float = 0.0, path: str = "/hook"):
        self.statuses = list(statuses or [])
        self.delay = delay
        self.path = path
        self.records: list[dict] = []
        self._lock = threading.Lock()
        consumer = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):  # noqa: N802 - stdlib naming
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(length)
                if consumer.delay:
                    time.sleep(consumer.delay)
                with consumer._lock:
                    consumer.records.append(
                        {
                            "headers": {key: value for key, value in self.headers.items()},
                            "raw": raw,
                            "path": self.path,
                        }
                    )
                    status = (
                        consumer.statuses.pop(0)
                        if consumer.statuses
                        else 200
                    )
                try:
                    self.send_response(status)
                    self.send_header("Content-Type", "text/plain")
                    self.end_headers()
                    self.wfile.write(b"ok")
                except OSError:
                    pass

            def log_message(self, *args):  # silence the access log in test output
                pass

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._server.daemon_threads = True
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self._server.server_address[1]}{self.path}"

    def events(self) -> list[dict]:
        with self._lock:
            return [json.loads(record["raw"]) for record in self.records]

    def stop(self) -> None:
        self._server.shutdown()
        self._server.server_close()


@pytest.fixture
def consumer():
    instance = Consumer()
    try:
        yield instance
    finally:
        instance.stop()


# ------------------------------------------------------------------------------- helpers
def write_config(data_dir: pathlib.Path, **overrides) -> dict:
    payload = {
        "enabled": True,
        "url": "http://127.0.0.1:9/hook",  # replaced by `consumer_url` callers
        "secret": SECRET,
        "wallet_accounts": [0],
    }
    payload.update(overrides)
    (data_dir / "webhooks.json").write_text(json.dumps(payload), encoding="utf-8")
    return payload


def webhook_node(data_dir, consumer, *, persist=False, **overrides) -> Node:
    write_config(
        data_dir,
        url=consumer.url if consumer is not None else "http://127.0.0.1:9/hook",
        **overrides,
    )
    return Node(data_dir=data_dir, persist=persist, peers=[])


def fresh_chain(source=None, value: int = 1_000_000) -> Chain:
    """A real chain with a real genesis (burned unless `source` funds it for a test)."""
    chain = Chain(parameters=PARAMETERS, depth=P.DEPTH, verify=prover.verify_tagged)
    allocations = (
        P.genesis_allocations(PARAMETERS)
        if source is None
        else P.spendable_allocations(source, value)
    )
    chain.genesis(allocations)
    return chain


def next_block(chain: Chain, payloads=(), *, nonce: int = 0, timestamp: int | None = None) -> Block:
    """Fabricate the next block and append it to the chain's list (no proof work).

    `Chain`'s height, tip and finality are list-derived; validation is not involved because these
    blocks are never passed through `append`. That is the point: the indexer consumes what the
    node already accepted, and this test is about the indexer.
    """
    block = Block(
        height=chain.height + 1,
        previous=chain.tip.block_hash(),
        anchor=chain.anchor,
        transactions=tuple(payloads),
        nonce=nonce,
        timestamp=(chain.tip.timestamp + C.TARGET_INTERVAL if timestamp is None else timestamp),
        target=chain.next_target(),
        coinbase=b"",
    )
    chain.blocks.append(block)
    return block


def payment_payload(account, *, value: int = 5_000, stealth: bool = True, marker: int = 0) -> dict:
    """A transaction payload whose output pays `account` (stealth or the legacy plain path).

    The payload is transaction-shaped but is not built through a prover: the indexer reads the
    output, and a fabricated block was never accepted by `Chain.append`, so no proof exists to
    verify. The end-to-end test below uses a real proof instead.
    """
    if stealth:
        payment = ST.make_payment(account.meta(), PARAMETERS)
        note = Output(key=payment.public, value=value, hint=payment.hint)
    else:
        note = Output(key=account.public, value=value)
    return {
        "v": 4,
        "fee": 1,
        "anchor": "00" * 32,
        "marker": marker,
        "outputs": [C._output_to_wire(note)],
    }


def mine_empty(chain: Chain, count: int, *, salt: int = 0) -> None:
    for index in range(count):
        next_block(chain, nonce=salt + index + 1)


def adoption_chain(source: Chain, base_blocks: int, branch_blocks: int, *, salt: int) -> Chain:
    """A chain that shares `source`'s genesis and its first `base_blocks` blocks.

    Used to build two branches of one chain for a reorg: identical prefix, then different blocks.
    """
    branch = fresh_chain()  # burned genesis; `source` must be a chain with the same genesis
    assert branch.blocks[0].block_hash() == source.blocks[0].block_hash()
    for index in range(base_blocks):
        # Reuse the exact same block objects: the prefix must be byte-identical, not equivalent.
        branch.blocks.append(source.blocks[index + 1])
    mine_empty(branch, branch_blocks, salt=salt)
    return branch


def require_rust() -> None:
    if not rust_backend.available():
        pytest.skip(
            "the Rust prover is not built, so a real payment would take 1-2 minutes; build it "
            "with: cd proof_rust && cargo build --release --bin prove_request --bin verify_request"
        )


def by_kind(consumer: Consumer, kind: str) -> list[dict]:
    return [event for event in consumer.events() if event.get("event") == kind]


# -------------------------------------------------------------------------- the config
def test_webhooks_are_opt_in_and_refuse_an_incomplete_or_unsafe_policy(tmp_path):
    """A webhook policy is a security setting, so a typo must refuse to start.

    Every case below is a way to run a `webhooks.json` that looks configured but is not: an
    unspecified opt-in, a delivery with no destination, an unsigned delivery (a consumer could not
    tell the node from an impostor), an ambiguous secret, an unknown key, a cleartext URL to
    another host, and a watch list that watches nothing.
    """
    (tmp_path / "webhooks.json").write_text("{}", encoding="utf-8")
    with pytest.raises(W.WebhookError, match="enabled"):
        W.WebhookConfig.load(tmp_path)

    write_config(tmp_path, enabled=False)
    assert W.WebhookConfig.load(tmp_path).enabled is False

    write_config(tmp_path, url=None)
    with pytest.raises(W.WebhookError, match="url"):
        W.WebhookConfig.load(tmp_path)

    write_config(tmp_path, secret=None)
    with pytest.raises(W.WebhookError, match="signing secret"):
        W.WebhookConfig.load(tmp_path)

    write_config(tmp_path, secret="short")
    with pytest.raises(W.WebhookError, match="at least"):
        W.WebhookConfig.load(tmp_path)

    write_config(tmp_path, secret_file="secret.txt")
    with pytest.raises(W.WebhookError, match="exactly one"):
        W.WebhookConfig.load(tmp_path)

    write_config(tmp_path, typo=1)
    with pytest.raises(W.WebhookError, match="unknown key"):
        W.WebhookConfig.load(tmp_path)

    write_config(tmp_path, url="http://example.com/hook")
    with pytest.raises(W.WebhookError, match="plain HTTP"):
        W.WebhookConfig.load(tmp_path)
    write_config(tmp_path, url="http://example.com/hook", allow_insecure_http=True)
    assert W.WebhookConfig.load(tmp_path).allow_insecure_http is True

    write_config(tmp_path, url="ftp://127.0.0.1/hook")
    with pytest.raises(W.WebhookError, match="scheme"):
        W.WebhookConfig.load(tmp_path)

    write_config(tmp_path, wallet_accounts=[], watch_keys=[])
    with pytest.raises(W.WebhookError, match="no addresses watched"):
        W.WebhookConfig.load(tmp_path)

    write_config(tmp_path, timeout_seconds=True)
    with pytest.raises(W.WebhookError, match="timeout_seconds"):
        W.WebhookConfig.load(tmp_path)

    # The secret file is a secret. A correctly-permissioned one loads...
    good = tmp_path / "good-secret.txt"
    good.write_text(SECRET + "\n", encoding="utf-8")
    if os.name != "nt":
        # POSIX modes are a fiction on Windows, so the property only exists here.
        os.chmod(good, 0o600)
    write_config(tmp_path, secret=None, secret_file="good-secret.txt")
    loaded = W.WebhookConfig.load(tmp_path)
    assert loaded.secret == SECRET.encode()
    assert loaded.secret_kind == "file"

    # ...and a readable-by-others one is REFUSED, which is what this file's comment always claimed.
    if os.name != "nt":
        broad = tmp_path / "broad-secret.txt"
        broad.write_text(SECRET + "\n", encoding="utf-8")
        os.chmod(broad, 0o644)
        write_config(tmp_path, secret=None, secret_file="broad-secret.txt")
        with pytest.raises(W.WebhookError, match="readable by group or other"):
            W.WebhookConfig.load(tmp_path)


def test_a_node_with_a_broken_webhook_policy_refuses_to_start(tmp_path):
    """The node reports the file by name rather than starting an indexer with half a policy."""
    (tmp_path / "webhooks.json").write_text(
        json.dumps({"enabled": True, "url": "http://127.0.0.1:9/x"}), encoding="utf-8"
    )
    with pytest.raises(StateError, match="webhook indexer is misconfigured"):
        Node(data_dir=tmp_path, persist=False, peers=[])


def test_a_wallet_account_that_does_not_exist_is_a_startup_refusal(tmp_path, consumer):
    """`wallet_accounts` names real accounts; an index the wallet does not have is not ignored."""
    write_config(tmp_path, url=consumer.url, wallet_accounts=[99])
    with pytest.raises(StateError, match="account 99"):
        Node(data_dir=tmp_path, persist=False, peers=[])


def test_a_plain_address_cannot_be_watched_only_a_watch_key(tmp_path):
    """Detection needs a viewing capability, and a meta-address is not one."""
    wallet = Wallet.generate(PARAMETERS)
    write_config(
        tmp_path,
        wallet_accounts=[],
        watch_keys=[{"key": wallet.accounts[0].receiving_address()}],
    )
    with pytest.raises(StateError, match="not a usable watch key"):
        Node(data_dir=tmp_path, persist=False, peers=[])


# ---------------------------------------------------------------- the confirmation event
def test_a_payment_to_a_watched_wallet_account_is_confirmed_by_webhook(tmp_path, consumer):
    """The basic promise: a watched address is paid, a signed webhook says so and how deep."""
    node = webhook_node(tmp_path, consumer, wallet_accounts=[0])
    try:
        node.chain = fresh_chain()
        node.webhooks.reconcile(node.chain)
        account = node.faucet.accounts[0]
        payload = payment_payload(account, value=4_242)
        block = next_block(node.chain, (payload,), nonce=3)
        assert node.webhooks.observe_block(block) is True
        assert node.webhooks.wait_until_delivered(5.0)

        events = consumer.events()
        assert len(events) == 1, f"expected one event, got {[e['event'] for e in events]}"
        event = events[0]
        expected_keys = {
            "version",
            "event",
            "event_id",
            "payment_id",
            "network",
            "source",
            "account",
            "label",
            "address_id",
            "amount_atoms",
            "txid",
            "vout",
            "output_id",
            "height",
            "block_hash",
            "block_time",
            "confirmations",
            "final",
            "finality_depth",
            "finalized_height",
            "tip_height",
            "emitted_at",
        }
        assert expected_keys <= set(event), f"missing event fields: {expected_keys - set(event)}"
        assert event["event"] == W.EVENT_CONFIRMED
        assert event["version"] == W.EVENT_VERSION
        assert event["final"] is False
        assert event["confirmations"] == 1
        assert event["finality_depth"] == C.FINALITY_DEPTH
        assert event["amount_atoms"] == 4_242
        assert event["source"] == "wallet" and event["account"] == 0
        assert event["height"] == block.height == 1
        assert event["block_hash"] == block.block_hash().hex()
        assert event["txid"] == C.transaction_id(payload).hex()
        assert event["vout"] == 0
        assert event["output_id"] == C.output_id(
            C._output_from_wire(payload["outputs"][0])
        ).hex()
        assert event["network"] == W.current_network()
        # The header repeats the identities, and the signature is HMAC-SHA256 over the exact body.
        record = consumer.records[0]
        assert record["headers"]["X-Radix-Event"] == W.EVENT_CONFIRMED
        assert record["headers"]["X-Radix-Event-Id"] == event["event_id"]
        assert record["headers"]["X-Radix-Payment-Id"] == event["payment_id"]
        assert record["headers"]["X-Radix-Delivery-Attempt"] == "1"
        assert record["headers"]["X-Radix-Signature"] == (
            "sha256=" + W.signature_for(SECRET, record["raw"])
        )
        # The body is canonical JSON: no whitespace, sorted keys -- stable across retries.
        assert record["raw"] == json.dumps(
            event, sort_keys=True, separators=(",", ":"), ensure_ascii=True
        ).encode()
    finally:
        if node.webhooks is not None:
            node.webhooks.stop()


def test_a_bad_signature_is_detectable_and_a_changed_body_breaks_it(tmp_path, consumer):
    """The receiver's check: the same HMAC the node sent, and it fails on a modified body."""
    node = webhook_node(tmp_path, consumer)
    try:
        node.chain = fresh_chain()
        node.webhooks.reconcile(node.chain)
        payload = payment_payload(node.faucet.accounts[0], value=100)
        node.webhooks.observe_block(next_block(node.chain, (payload,)))
        assert node.webhooks.wait_until_delivered(5.0)
        record = consumer.records[0]
        signature = record["headers"]["X-Radix-Signature"].removeprefix("sha256=")
        assert signature == W.signature_for(SECRET, record["raw"])
        assert signature != W.signature_for(SECRET, record["raw"] + b" ")
        assert signature != W.signature_for("another-secret-" * 3, record["raw"])
    finally:
        node.webhooks.stop()


def test_observing_the_same_block_twice_does_not_deliver_twice(tmp_path, consumer):
    """Idempotence on the block path: a replay is not a second deposit."""
    node = webhook_node(tmp_path, consumer)
    try:
        node.chain = fresh_chain()
        node.webhooks.reconcile(node.chain)
        payload = payment_payload(node.faucet.accounts[0])
        block = next_block(node.chain, (payload,))
        assert node.webhooks.observe_block(block) is True
        assert node.webhooks.observe_block(block) is False  # same tip: replay, not an event
        assert node.webhooks.wait_until_delivered(5.0)
        assert len(consumer.events()) == 1
    finally:
        node.webhooks.stop()


def test_an_out_of_order_block_is_refused_and_never_guessed(tmp_path, consumer):
    """A gap means the index is not following a contiguous chain; say so, do not reorder events."""
    node = webhook_node(tmp_path, consumer)
    try:
        node.chain = fresh_chain()
        node.webhooks.reconcile(node.chain)
        payload = payment_payload(node.faucet.accounts[0])
        future = Block(
            height=2,
            previous=b"\x11" * 32,
            anchor=node.chain.anchor,
            transactions=(payload,),
            nonce=0,
            timestamp=node.chain.tip.timestamp + 240,
            target=node.chain.next_target(),
            coinbase=b"",
        )
        assert node.webhooks.observe_block(future) is False
        assert node.webhooks.pending_count() == 0
        assert "desynchronised" in (node.webhooks.status()["delivery"]["last_error"] or "")
        # Recovering is explicit: reconcile against the real chain, which indexes from its tip.
        node.webhooks.reconcile(node.chain)  # chain still has height 0: nothing invented
        assert node.webhooks.pending_count() == 0
        assert consumer.events() == []
    finally:
        node.webhooks.stop()


# ------------------------------------------------------------------- reorg handling (A-7)
def test_reorg_below_finality_emits_the_compensating_event(tmp_path, consumer):
    """THE DONE-WHEN: confirmation first, then a chain that drops the block compensates it."""
    node = webhook_node(tmp_path, consumer)
    try:
        chain = fresh_chain()
        node.chain = chain
        node.webhooks.reconcile(chain)
        payload = payment_payload(node.faucet.accounts[0], value=7_777)
        confirmation_block = next_block(chain, (payload,), nonce=11)
        assert node.webhooks.observe_block(confirmation_block) is True
        assert node.webhooks.wait_until_delivered(5.0)

        confirmed = by_kind(consumer, W.EVENT_CONFIRMED)
        assert len(confirmed) == 1
        confirmed_event = confirmed[0]
        assert confirmed_event["final"] is False

        # A competing branch from the same genesis, two blocks long and without the payment --
        # exactly what `sync_from` adopts when the fork choice prefers the other branch.
        rival = fresh_chain()
        mine_empty(rival, 2, salt=99)
        node.chain = rival
        node.webhooks.reconcile(rival)
        assert node.webhooks.wait_until_delivered(5.0)

        compensations = by_kind(consumer, W.EVENT_REORGED)
        assert len(compensations) == 1, (
            "a reorged payment did not produce a compensating webhook: "
            f"{[event['event'] for event in consumer.events()]}"
        )
        compensation = compensations[0]
        assert compensation["payment_id"] == confirmed_event["payment_id"]
        assert compensation["compensation_for"] == confirmed_event["event_id"]
        assert compensation["final"] is False
        assert compensation["confirmations"] == 0
        assert compensation["amount_atoms"] == 7_777
        assert compensation["txid"] == confirmed_event["txid"]
        assert compensation["event_id"] != confirmed_event["event_id"]
        assert compensation["event_id"] not in {
            event["event_id"] for event in consumer.events()
        } - {compensation["event_id"]}
        assert "reversed" in compensation["reason"]
        assert "before finality" in compensation["reason"]
        assert node.webhooks.tracked_payments() == []
    finally:
        node.webhooks.stop()


def test_a_payment_re_mined_on_the_new_chain_is_confirmed_again(tmp_path, consumer):
    """If the same transaction lands in a different block, that is a NEW confirmation event."""
    node = webhook_node(tmp_path, consumer)
    try:
        chain = fresh_chain()
        node.chain = chain
        node.webhooks.reconcile(chain)
        payload = payment_payload(node.faucet.accounts[0], value=2_000)
        first = next_block(chain, (payload,), nonce=1)
        node.webhooks.observe_block(first)
        assert node.webhooks.wait_until_delivered(5.0)

        # The winning branch carries the same transaction in a DIFFERENT block at height 1.
        rival = fresh_chain()
        second = next_block(rival, (payload,), nonce=2, timestamp=first.timestamp + 1)
        mine_empty(rival, 1, salt=5)
        assert second.block_hash() != first.block_hash()
        node.chain = rival
        node.webhooks.reconcile(rival)
        assert node.webhooks.wait_until_delivered(5.0)

        kinds = [event["event"] for event in consumer.events()]
        assert kinds.count(W.EVENT_REORGED) == 1
        confirmations = by_kind(consumer, W.EVENT_CONFIRMED)
        assert len(confirmations) == 2
        old, new = confirmations
        assert old["payment_id"] == new["payment_id"], "it is one payment, re-confirmed"
        assert old["event_id"] != new["event_id"], "a new block is a new event"
        assert new["block_hash"] == second.block_hash().hex()
        assert new["final"] is False
    finally:
        node.webhooks.stop()


def test_a_catch_up_reorg_indexes_payments_below_the_new_finality_line(tmp_path, consumer):
    """Re-scans from the fork point, not just from "what could still be reorged".

    A node that was behind adopts a heavier chain: payments mined on the winning branch below the
    new tip's finality line happened while this indexer was following the old branch, so they are
    new events here even though the rest of the network already considers them final. They must
    arrive as confirmed AND immediately finalized, not be skipped.
    """
    node = webhook_node(tmp_path, consumer)
    try:
        base = fresh_chain()
        mine_empty(base, 30, salt=1)

        old_branch = fresh_chain()
        old_branch.blocks.extend(base.blocks[1:31])  # heights 1..30, identical objects
        mine_empty(old_branch, 90, salt=2)  # tip 120
        node.chain = old_branch
        node.webhooks.reconcile(old_branch)  # primes the remembered hashes for 0..120

        winning = fresh_chain()
        winning.blocks.extend(base.blocks[1:31])
        mine_empty(winning, 19, salt=3)  # heights 31..49
        payload = payment_payload(node.faucet.accounts[0], value=8_000)
        next_block(winning, (payload,), nonce=4)  # height 50, before the fork's finality line
        mine_empty(winning, 150, salt=5)  # tip 200
        assert winning.finalized_height() == 100

        node.chain = winning
        node.webhooks.reconcile(winning)
        assert node.webhooks.wait_until_delivered(5.0)

        confirmed = by_kind(consumer, W.EVENT_CONFIRMED)
        assert len(confirmed) == 1
        assert confirmed[0]["height"] == 50
        assert confirmed[0]["confirmations"] == 151
        finalized = by_kind(consumer, W.EVENT_FINALIZED)
        assert len(finalized) == 1, (
            "a payment below the adopted tip's finality line was indexed but never finalized"
        )
        assert finalized[0]["payment_id"] == confirmed[0]["payment_id"]
        assert finalized[0]["final"] is True
        assert by_kind(consumer, W.EVENT_REORGED) == []
    finally:
        node.webhooks.stop()


def test_a_payment_at_finality_gets_a_final_event_and_no_later_confirmation(tmp_path, consumer):
    """The other half of the distinction: `final: true` at FINALITY_DEPTH, with confirmations."""
    node = webhook_node(tmp_path, consumer)
    try:
        chain = fresh_chain()
        node.chain = chain
        node.webhooks.reconcile(chain)
        payload = payment_payload(node.faucet.accounts[0], value=3_000)
        node.webhooks.observe_block(next_block(chain, (payload,)))
        # Bury the payment until the node's finalized height reaches its block.
        mine_empty(chain, C.FINALITY_DEPTH, salt=1)
        node.webhooks.reconcile(chain)
        assert node.webhooks.wait_until_delivered(5.0)

        finalized = by_kind(consumer, W.EVENT_FINALIZED)
        assert len(finalized) == 1
        event = finalized[0]
        confirmed = by_kind(consumer, W.EVENT_CONFIRMED)[0]
        assert event["final"] is True
        assert event["payment_id"] == confirmed["payment_id"]
        assert event["confirmation_event_id"] == confirmed["event_id"]
        assert event["confirmations"] >= C.FINALITY_DEPTH
        assert event["finality_depth"] == C.FINALITY_DEPTH
        assert event["height"] == 1
        assert node.webhooks.tracked_payments() == []
    finally:
        node.webhooks.stop()


def test_a_payment_above_finality_is_never_reversed_by_a_shallow_reorg(tmp_path, consumer):
    """A reorg above the finality boundary must compensate only the affected, unfinal payments.

    Builds one chain with a payment that is already final (height 1, buried past FINALITY_DEPTH)
    and a second payment above the finality line, then adopts a heavier branch that shares the
    final block and replaces everything above it. Exactly one compensating event: for the second
    payment. The final one is never reversed -- that asymmetry is the finality distinction.
    """
    node = webhook_node(tmp_path, consumer)
    try:
        base = fresh_chain()
        node.chain = base
        node.webhooks.reconcile(base)
        final_payload = payment_payload(node.faucet.accounts[0], value=9_100)
        node.webhooks.observe_block(next_block(base, (final_payload,), nonce=1))
        # Bury the first payment past finality: 110 blocks total means finalized height 10.
        mine_empty(base, 9 + C.FINALITY_DEPTH, salt=2)
        node.webhooks.reconcile(base)
        assert node.webhooks.wait_until_delivered(5.0)
        finalized = by_kind(consumer, W.EVENT_FINALIZED)
        assert len(finalized) == 1
        final_payment_id = finalized[0]["payment_id"]

        # A second, still-reversible payment at height 111, confirmed and not final.
        active_payload = payment_payload(node.faucet.accounts[0], value=2_200)
        node.webhooks.observe_block(next_block(base, (active_payload,), nonce=3))
        assert node.webhooks.wait_until_delivered(5.0)
        active_confirmations = [
            event for event in by_kind(consumer, W.EVENT_CONFIRMED)
            if event["amount_atoms"] == 2_200
        ]
        assert len(active_confirmations) == 1
        active_payment_id = active_confirmations[0]["payment_id"]

        # A heavier branch sharing blocks 0..10 and diverging ABOVE finality at height 11.
        heavier = adoption_chain(base, 10, 130, salt=40)
        assert heavier.height > base.height
        node.chain = heavier
        node.webhooks.reconcile(heavier)
        assert node.webhooks.wait_until_delivered(5.0)

        consequences = by_kind(consumer, W.EVENT_REORGED)
        assert [event["payment_id"] for event in consequences] == [active_payment_id], (
            "the shallow reorg must compensate the unfinal payment and nothing else: "
            f"{consequences}"
        )
        assert all(event["payment_id"] != final_payment_id for event in consequences)
        assert node.webhooks.finality_breach is False
        assert by_kind(consumer, W.EVENT_FINALIZED)[0]["final"] is True
        remaining = node.webhooks.tracked_payments()
        assert remaining == []
    finally:
        node.webhooks.stop()


def test_the_node_refuses_a_chain_below_finality_so_no_compensation_can_fire(tmp_path, consumer):
    """The finality policy is what makes "final" true; the refusal is the mechanism."""
    from radix_testnet import p2p

    node = webhook_node(tmp_path, consumer)
    try:
        chain = fresh_chain()
        payload = payment_payload(node.faucet.accounts[0], value=5_000)
        node.webhooks.observe_block(next_block(chain, (payload,)))
        node.chain = chain
        node.webhooks.reconcile(chain)
        mine_empty(chain, C.FINALITY_DEPTH + 20, salt=7)
        node.webhooks.reconcile(chain)
        assert node.webhooks.wait_until_delivered(5.0)
        assert len(by_kind(consumer, W.EVENT_FINALIZED)) == 1
        before = len(consumer.events())

        # A rival chain sharing only the genesis and overtaking us -- it conflicts below finality.
        rival = fresh_chain()
        mine_empty(rival, C.FINALITY_DEPTH + 40, salt=77)
        with pytest.raises(p2p.PeerError, match="below the finality depth"):
            node.check_finality(rival.blocks)
        assert len(consumer.events()) == before, (
            "the webhook indexer emitted something for a chain the node itself refuses"
        )
        assert node.webhooks.finality_breach is False
    finally:
        node.webhooks.stop()


def test_a_chain_that_loses_a_final_payment_is_a_breach_not_a_reversal(tmp_path, consumer):
    """An out-of-band replacement below finality is escalated, NOT compensated.

    The node's own `sync_from` refuses this chain (the test above), so reaching it means the chain
    file was replaced outside the protocol. A consumer was already told the payment is final;
    emitting `payment.reorged` there would revoke a promise through the same channel that made
    it. The indexer marks a finality breach for an operator instead, and the test pins that no
    reversal event is produced.
    """
    node = webhook_node(tmp_path, consumer)
    try:
        chain = fresh_chain()
        payload = payment_payload(node.faucet.accounts[0], value=6_000)
        node.webhooks.observe_block(next_block(chain, (payload,)))
        node.chain = chain
        node.webhooks.reconcile(chain)
        mine_empty(chain, C.FINALITY_DEPTH, salt=5)
        node.webhooks.reconcile(chain)
        assert node.webhooks.wait_until_delivered(5.0)
        assert len(by_kind(consumer, W.EVENT_FINALIZED)) == 1
        before = len(consumer.events())

        # Simulate the out-of-band replacement directly (bypassing the node's refusal on purpose).
        empty = fresh_chain()
        mine_empty(empty, C.FINALITY_DEPTH + 30, salt=55)
        node.chain = empty
        node.webhooks.reconcile(empty)
        assert node.webhooks.wait_until_delivered(5.0)

        assert node.webhooks.finality_breach is True
        assert by_kind(consumer, W.EVENT_REORGED) == [], (
            "a payment the node already called final was silently reversed in the webhook feed"
        )
        assert len(consumer.events()) == before
    finally:
        node.webhooks.stop()


# ----------------------------------------------------------------------- watch keys (W-5)
def test_a_watch_key_lets_the_node_watch_an_address_it_does_not_own(tmp_path, consumer):
    """The "set of watched addresses" half of A-7, through a W-5 viewing capability."""
    customer = Wallet.generate(PARAMETERS)
    watch_key = customer.export_watch_key(0)
    write_config(
        tmp_path,
        url=consumer.url,
        wallet_accounts=[],
        watch_keys=[{"key": watch_key.encode(PARAMETERS), "label": "customer-42"}],
    )
    node = Node(data_dir=tmp_path, persist=False, peers=[])
    try:
        node.chain = fresh_chain()
        node.webhooks.reconcile(node.chain)
        payload = payment_payload(customer.accounts[0], value=1_234)
        node.webhooks.observe_block(next_block(node.chain, (payload,)))
        assert node.webhooks.wait_until_delivered(5.0)

        event = consumer.events()[0]
        assert event["source"] == "watch_key"
        assert event["account"] == 0
        assert event["label"] == "customer-42"
        assert event["amount_atoms"] == 1_234
        assert event["address_id"] == node.webhooks.watched[0].address_id
    finally:
        node.webhooks.stop()


# ------------------------------------------------------------------- delivery guarantees
def test_retries_back_off_and_reuse_the_same_event_id(tmp_path):
    """At-least-once with a stable id: three attempts, one identity, one de-duplicable event."""
    consumer = Consumer(statuses=[500, 503, 200])
    try:
        write_config(
            tmp_path,
            url=consumer.url,
            initial_backoff_seconds=0.1,
            max_backoff_seconds=0.2,
        )
        node = Node(data_dir=tmp_path, persist=False, peers=[])
        try:
            node.chain = fresh_chain()
            node.webhooks.reconcile(node.chain)
            payload = payment_payload(node.faucet.accounts[0], value=1_000)
            node.webhooks.observe_block(next_block(node.chain, (payload,)))
            assert node.webhooks.wait_until_delivered(10.0)
            records = consumer.records
            assert len(records) == 3, f"expected retries, got {len(records)} attempt(s)"
            bodies = [json.loads(record["raw"]) for record in records]
            assert {body["event_id"] for body in bodies} == {bodies[0]["event_id"]}
            assert [record["headers"]["X-Radix-Delivery-Attempt"] for record in records] == [
                "1",
                "2",
                "3",
            ]
            assert records[0]["raw"] == records[1]["raw"] == records[2]["raw"], (
                "a retry re-serialised the event differently, so the signature would differ"
            )
            status = node.webhooks.status()["delivery"]
            assert status["delivered"] == 1
            assert status["failed_attempts"] == 2
            assert status["pending"] == 0
        finally:
            node.webhooks.stop()
    finally:
        consumer.stop()


def test_a_slow_consumer_never_blocks_the_block_path(tmp_path):
    """A consumer that accepts and then hangs costs the worker a timeout, not the block path.

    This is the N-8 property applied to webhooks: the block path scans outputs and queues an
    event, and the HTTP POST lives on the worker. The consumer here accepts the connection and
    sleeps for far longer than the indexer's timeout, so while a delivery is stuck the test keeps
    handing it blocks and measures each call. Then the consumer recovers and every event is
    delivered -- the backlog was not lost, only delayed.
    """
    consumer = Consumer(delay=5.0)
    try:
        write_config(tmp_path, url=consumer.url, timeout_seconds=0.2, initial_backoff_seconds=0.1)
        node = Node(data_dir=tmp_path, persist=False, peers=[])
        try:
            chain = fresh_chain()
            node.chain = chain
            node.webhooks.reconcile(chain)
            # One delivery is now stuck in its timeout on the worker thread.
            node.webhooks.observe_block(next_block(chain, (payment_payload(
                node.faucet.accounts[0], value=1, stealth=False
            ),)))
            time.sleep(0.05)

            slowest = 0.0
            started = time.monotonic()
            for index in range(20):
                block = next_block(chain, (payment_payload(
                    node.faucet.accounts[0], value=10 + index, stealth=False, marker=index
                ),))
                begin = time.monotonic()
                assert node.webhooks.observe_block(block) is True
                slowest = max(slowest, time.monotonic() - begin)
            elapsed = time.monotonic() - started
            assert slowest < 0.2, f"observe_block blocked for {slowest:.3f}s on a hung consumer"
            assert elapsed < 2.0, f"20 block observations took {elapsed:.2f}s with a hung consumer"
            # Node-level hook, the call the mining and peer paths make, measured the same way.
            begin = time.monotonic()
            node._index_block_for_webhooks(next_block(chain, ()))
            node_level = time.monotonic() - begin
            assert node_level < 0.2, f"the node's block hook blocked for {node_level:.3f}s"
            assert node.webhooks.pending_count() > 0, "the backlog was not queued"
            # The worker must have hit the hung consumer's timeout and scheduled a retry; poll
            # briefly because the timeout is 0.2 s and the observations above are much faster.
            deadline = time.monotonic() + 5.0
            while (
                time.monotonic() < deadline
                and node.webhooks.status()["delivery"]["failed_attempts"] < 1
            ):
                time.sleep(0.02)
            assert node.webhooks.status()["delivery"]["failed_attempts"] >= 1

            consumer.delay = 0.0  # the consumer recovers
            assert node.webhooks.wait_until_delivered(20.0), "the backlog never drained"
            assert len(consumer.events()) >= 21
        finally:
            node.webhooks.stop()
    finally:
        consumer.stop()


def test_the_outbox_is_bounded_and_overflow_is_counted_not_hidden(tmp_path):
    """A dead consumer cannot grow the node without bound; the drop is counted and logged."""
    consumer = Consumer(statuses=[503] * 10_000)
    try:
        write_config(tmp_path, url=consumer.url, timeout_seconds=0.2, initial_backoff_seconds=0.1)
        node = Node(data_dir=tmp_path, persist=False, peers=[])
        try:
            chain = fresh_chain()
            node.chain = chain
            node.webhooks.reconcile(chain)
            # Fill well past the bound. The outbox is capped, so the exact count is OUTBOX_MAX.
            for index in range(W.OUTBOX_MAX + 25):
                node.webhooks.observe_block(next_block(chain, (payment_payload(
                    node.faucet.accounts[0], value=1 + (index % 50), stealth=False, marker=index
                ),)))
            status = node.webhooks.status()["delivery"]
            assert status["pending"] <= W.OUTBOX_MAX
            assert node.webhooks.dropped >= 25
            assert status["dropped"] == node.webhooks.dropped
            assert node.webhooks.dropped > 0
        finally:
            node.webhooks.stop()
    finally:
        consumer.stop()


def test_a_restart_resumes_the_persisted_outbox(tmp_path):
    """At-least-once across a process restart: a queued event survives and is delivered."""
    from radix_testnet import store

    failing = Consumer(statuses=[503] * 1000)
    try:
        write_config(tmp_path, url=failing.url, initial_backoff_seconds=5.0)
        node = Node(data_dir=tmp_path, persist=True, peers=[])
        chain = node.chain
        payload = payment_payload(node.faucet.accounts[0], value=3_210)
        node.webhooks.observe_block(next_block(chain, (payload,)))
        store.save_chain(node.chain, tmp_path)  # what the miner's persist does
        node._persist()
        time.sleep(0.2)  # let the worker make (and fail) its first attempt
        event_id = node.webhooks.pending_events()[0]["event_id"]
        node.webhooks.stop()
        assert (tmp_path / W.WEBHOOK_STATE_FILE).exists()
        node = None

        good = Consumer()
        try:
            # Same data directory, same chain, same webhooks.json except a live consumer.
            write_config(tmp_path, url=good.url, initial_backoff_seconds=0.1)
            restarted = Node(data_dir=tmp_path, persist=True, peers=[])
            try:
                assert restarted.webhooks is not None
                assert restarted.webhooks.wait_until_delivered(10.0)
                events = good.events()
                assert len(events) == 1, [record["raw"] for record in good.records]
                assert events[0]["event_id"] == event_id, (
                    "the restarted indexer invented a new id for a queued event"
                )
                assert events[0]["event"] == W.EVENT_CONFIRMED
                assert events[0]["amount_atoms"] == 3_210
                assert restarted.webhooks.delivered == 1
            finally:
                restarted.webhooks.stop()
        finally:
            good.stop()
    finally:
        failing.stop()
        if "node" in locals() and node is not None and node.webhooks is not None:
            node.webhooks.stop()


# ----------------------------------------------------------------------------- wiring
def test_the_node_calls_the_indexer_from_every_block_apply_path():
    """A source assertion for the wiring: observe on append, reconcile on a chain adoption.

    A runtime test for `sync_from` needs a real p2p peer and a real reorg (the slow end-to-end
    test has both), but the wiring of the fourth call site is cheap to pin here. The source is
    parsed with `ast` rather than `inspect.getsource`, so this checks the method that is actually
    defined in `node.py` rather than whatever `linecache` happens to return.
    """
    import ast

    repo = pathlib.Path(__file__).resolve().parent.parent
    tree = ast.parse(
        (repo / "radix_testnet" / "node.py").read_text(encoding="utf-8"),
        filename="radix_testnet/node.py",
    )
    node_class = next(
        statement
        for statement in tree.body
        if isinstance(statement, ast.ClassDef) and statement.name == "Node"
    )
    methods = {
        statement.name: ast.unparse(statement)
        for statement in node_class.body
        if isinstance(statement, ast.FunctionDef)
    }
    assert "_index_block_for_webhooks" in methods["mine"], (
        "mining does not hand the new block to the webhook indexer"
    )
    assert "_index_block_for_webhooks" in methods["_verify_block_work"], (
        "a verified peer block does not reach the webhook indexer"
    )
    assert methods["sync_from"].count("_reconcile_webhooks") == 2, (
        "both chain-adoption paths (checkpoint replay and full replay) must reconcile the "
        "indexer; a reorg through the path that was forgotten would never compensate"
    )
    assert "webhooks" in methods["status"]
    # The node's own hook must catch every exception class: a webhook defect cannot be allowed
    # to break block application.
    assert "except Exception" in methods["_index_block_for_webhooks"]
    assert "except Exception" in methods["_reconcile_webhooks"]


def test_status_reports_the_guarantees_and_no_secret(tmp_path):
    """An operator must see the delivery limits, and the status route must not leak the secret."""
    consumer = Consumer()
    try:
        node = webhook_node(tmp_path, consumer)
        try:
            status = node.status()["webhooks"]
            assert status["enabled"] is True
            assert status["event"]["delivery"].startswith("at-least-once")
            assert status["delivery"]["outbox_max"] == W.OUTBOX_MAX
            assert status["index"]["finality_depth"] == C.FINALITY_DEPTH
            assert status["policy"]["signed"] is True
            assert "secret" not in json.dumps(status).replace("secret_source", "")
            assert "hook" not in status["policy"]["consumer"], (
                "the consumer path may hold a capability; only scheme/host/port is reported"
            )
            assert any("not exactly-once" in item for item in status["what_this_is_not"])
            assert any("weak-subjectivity" in item for item in status["what_this_is_not"])
            assert any("not private" in item for item in status["what_this_is_not"])
        finally:
            node.webhooks.stop()
    finally:
        consumer.stop()


def test_a_disabled_node_reports_webhooks_off(tmp_path):
    node = Node(data_dir=tmp_path, persist=False, peers=[])
    assert node.webhooks is None
    status = node.status()["webhooks"]
    assert status["enabled"] is False
    assert W.WEBHOOK_CONFIG_FILE in status["why"]


# ------------------------------------------------------------------ real end-to-end (slow)
def test_a_real_payment_is_confirmed_then_reorged_out_by_a_ledger_rebuild(tmp_path):
    """The real-crypto half of the done-when: a real SMILE payment, then a real compensation.

    A payer wallet is funded by a test genesis, pays the node's watched account with a real
    tagged-ring-signature proof, and the node mines the block -- so the confirmation event comes
    out of genuine block data (a one-time-addressed stealth output), not a fabricated one. The
    reorg is then driven the way `Node.sync_from` drives it: a heavier branch is rebuilt from its
    blocks into a fresh ledger and the replaced chain is handed to the indexer. (The transport,
    the work decision and the finality check of `sync_from` are other items' tests; the adoption
    step here is the exact `_reconcile_webhooks` call both of its adoption paths make, pinned by
    the wiring test above. The next test drives a live `sync_from` end to end on the protocol
    genesis.)
    """
    require_rust()
    previous_backend = prover.BACKEND
    prover.BACKEND = prover.ProverBackend.RUST
    consumer = Consumer()
    try:
        payer = Wallet.generate(PARAMETERS)
        chain = fresh_chain(payer, value=50_000)
        write_config(tmp_path, url=consumer.url, wallet_accounts=[0])
        node = Node(chain=chain, data_dir=tmp_path, persist=True, peers=[])
        node.chain.miner_key = FOREIGN_MINER_KEY
        try:
            deposit_address = node.faucet.accounts[0].address
            node.send_from(payer, deposit_address, 12_345, 1)
            node.mine()
            assert node.webhooks.wait_until_delivered(10.0)
            confirmed = by_kind(consumer, W.EVENT_CONFIRMED)
            assert len(confirmed) == 1, (
                "the real mined payment produced no confirmation webhook: "
                f"{[event.get('event') for event in consumer.events()]}"
            )
            payment = confirmed[0]
            assert payment["amount_atoms"] == 12_345
            assert payment["source"] == "wallet" and payment["account"] == 0
            assert payment["block_hash"] == node.chain.tip.block_hash().hex()
            assert payment["final"] is False

            # A heavier branch from the same (funded) genesis, rebuilt into a ledger exactly as
            # `sync_from` rebuilds an adopted chain, then handed to the indexer.
            rival = fresh_chain(payer, value=50_000)
            rival.miner_key = FOREIGN_MINER_KEY
            rival.mine(timestamp=chain.blocks[0].timestamp + C.TARGET_INTERVAL, allow_empty=True)
            rival.mine(timestamp=rival.tip.timestamp + C.TARGET_INTERVAL, allow_empty=True)
            rebuilt = C.Chain.rebuild(
                PARAMETERS,
                P.DEPTH,
                P.spendable_allocations(payer, 50_000),
                rival.blocks,
                verify=prover.verify_tagged,
                verify_transactions=True,
            )
            assert rebuilt.tip.block_hash() == rival.tip.block_hash()
            node.chain = rebuilt
            node._reconcile_webhooks()
            assert node.webhooks.wait_until_delivered(10.0)

            compensations = by_kind(consumer, W.EVENT_REORGED)
            assert len(compensations) == 1, (
                "a genuine ledger rebuild replaced the payment's block and the webhook did not "
                "compensate it"
            )
            compensation = compensations[0]
            assert compensation["payment_id"] == payment["payment_id"]
            assert compensation["compensation_for"] == payment["event_id"]
            assert compensation["amount_atoms"] == 12_345
            assert compensation["final"] is False
            assert node.webhooks.tracked_payments() == []
        finally:
            if node.webhooks is not None:
                node.webhooks.stop()
    finally:
        prover.BACKEND = previous_backend
        consumer.stop()


def test_a_live_sync_from_reorg_compensates_the_payment(tmp_path):
    """The done-when through a real `Node.sync_from` chain adoption (real p2p, real PoW).

    The payment block is fabricated -- a real SMILE payment needs test-only funded genesis, which
    `sync_from` deliberately refuses to rebuild because it hardcodes the protocol's burned
    allocation -- but everything after it is the shipped path: a second node serves a genuinely
    mined, heavier branch over the real peer listener, `sync_from` measures its delivered work,
    passes the finality check, rebuilds the ledger from the protocol genesis, replaces the chain,
    and calls `_reconcile_webhooks`. The compensating webhook is what this test pins.
    """
    from radix_testnet import p2p

    consumer = Consumer()
    try:
        write_config(tmp_path, url=consumer.url, wallet_accounts=[0])
        node = Node(data_dir=tmp_path, persist=False, peers=[])
        try:
            # A payment-shaped output in the node's chain (the real-crypto counterpart is the
            # test above; the adoption machinery is the point here).
            payment = payment_payload(node.faucet.accounts[0], value=4_500)
            node.webhooks.observe_block(next_block(node.chain, (payment,), nonce=3))
            assert node.webhooks.wait_until_delivered(5.0)
            confirmed = by_kind(consumer, W.EVENT_CONFIRMED)
            assert len(confirmed) == 1

            rival = fresh_chain()  # the same shipped, burned genesis
            rival.miner_key = FOREIGN_MINER_KEY
            for index in range(3):
                rival.mine(
                    timestamp=C.GENESIS_TIME + 120 * (index + 1), allow_empty=True
                )
            assert rival.cumulative_work() > node.chain.cumulative_work()
            rival_node = Node(data_dir=tmp_path / "rival", persist=False, peers=[])
            rival_node.chain = rival
            server = p2p.Server(rival_node, host="127.0.0.1", port=0)
            port = server.start()
            try:
                adopted = node.sync_from(f"127.0.0.1:{port}")
            finally:
                server.stop()
            assert adopted["adopted"] is True
            assert node.chain.tip.block_hash() == rival.tip.block_hash()
            assert node.webhooks.wait_until_delivered(5.0)

            compensations = by_kind(consumer, W.EVENT_REORGED)
            assert len(compensations) == 1, (
                "sync_from replaced the payment's block and no compensating webhook fired: "
                f"{[event.get('event') for event in consumer.events()]}"
            )
            assert compensations[0]["payment_id"] == confirmed[0]["payment_id"]
            assert compensations[0]["compensation_for"] == confirmed[0]["event_id"]
        finally:
            if node.webhooks is not None:
                node.webhooks.stop()
    finally:
        consumer.stop()
