"""PLAN N-6: bootstrap from seeds, a persisted peer store, and a failing eclipse attempt.

What these tests can and cannot prove
-------------------------------------
There is **no launched network**, so there is no real DNS seed domain and no second machine.
Everything here runs in one process against loopback listeners, exactly like N-5's 50-node
relay test and N-10's sync test, and DNS is exercised by injecting a resolver (the mechanism
is the same one a real domain would drive). A seed is a name this test configures; nothing
in this file claims a real bootstrap worked. Cross-machine and cross-process bootstrap is
still open, and is stated as such in `docs/N-6-DISCOVERY.md`.

The eclipse test is a *simulation plus a real handshake*: adversary identities are synthetic
addresses that are marked reached through the public `PeerStore.note_success` API (which is
what a real successful dial does), and the honest peer is a real listener that the node
really connects to and syncs from. That is the honest split: the adversary is modelled, the
honest path is executed.

What is asserted
----------------
* a node with an EMPTY peer store joins via a DNS seed, and via a static seed;
* the peer store survives a restart with its liveness counters, and a restart does not ask
  DNS again;
* an operator static seed takes precedence over DNS and is marked an anchor;
* a seed on another genesis is refused (it can choose whom we see, never what we accept);
* bucket caps refuse to fill the outbound slots from few network prefixes;
* an eclipse attempt that saturates the store from a few prefixes still leaves the node able
  to reach and sync from an honest peer;
* inbound connections and address gossip cannot occupy outbound slots;
* the same table WITHOUT the bucket cap is measurably eclipsed (the control: the defence is
  what changes the outcome, not the test's setup);
* the committed measurement in `experiments/n6-results/eclipse.json` is reproducible with
  `python experiments/n6_eclipse.py --check`.
"""

import dataclasses
import json
import pathlib
import subprocess
import sys
import time

import pytest

from radix_testnet import mnemonic as M
from radix_testnet import node as N
from radix_testnet import params as P
from radix_testnet import p2p
from radix_testnet.chain import Block
from radix_testnet.wallet import Wallet

ROOT = pathlib.Path(__file__).resolve().parents[1]


# ---------------------------------------------------------------- shared fixtures


@pytest.fixture(scope="module")
def wallet_phrase():
    """One recovery phrase for the whole module; each test derives its own Wallet."""
    return M.new_phrase(128)


def make_wallet(phrase) -> Wallet:
    return Wallet.from_mnemonic(phrase, P.parameters())


def make_node(tmp_path, wallet, *, name="node", peers=None, seeds=None, dns_seeds=None,
              persist=True) -> N.Node:
    return N.Node(
        data_dir=tmp_path / name,
        persist=persist,
        peers=peers,
        seeds=seeds,
        dns_seeds=dns_seeds,
        faucet=wallet,
    )


def mine_empty(node: N.Node, timestamp=None):
    """Mine one empty block exactly as `tests/test_testnet_p2p.py` does."""
    chain = node.chain
    when = max(int(time.time()), chain.tip.timestamp + 1) if timestamp is None else timestamp
    block = Block(
        height=chain.height + 1,
        previous=chain.anchor,
        anchor=chain.anchor,
        transactions=(),
        nonce=0,
        timestamp=when,
        target=chain.next_target(),
        state_root=chain.state_root(),
    )
    while not block.meets_power():
        block = dataclasses.replace(block, nonce=block.nonce + 1)
    chain.append(block)
    return block


class Listener:
    """A real loopback peer listener on a node, closed deterministically."""

    def __init__(self, node):
        self.node = node
        self.server = p2p.Server(node, host="127.0.0.1", port=0)
        self.port = self.server.start()
        self.address = f"127.0.0.1:{self.port}"

    def start(self) -> "Listener":
        return self

    def stop(self) -> None:
        self.server.stop()

    def __enter__(self) -> "Listener":
        return self

    def __exit__(self, *exc) -> None:
        self.stop()


def mark_reachable(store: p2p.PeerStore, addresses, *, now=1_000.0) -> None:
    """Simulate N successful outbound dials to `addresses` through the public store API."""
    for index, address in enumerate(addresses):
        assert store.add(address, source="gossip"), address
        assert store.note_success(address, now=now + index), address


def adversary_addresses(prefixes=3, per_prefix=30):
    """Adversary identities from `prefixes` distinct IPv4 /16s."""
    return [
        f"10.{prefix}.{index // 250}.{index % 250 + 1}:1"
        for prefix in range(prefixes)
        for index in range(per_prefix)
    ]


# ---------------------------------------------------------------- address parsing


def test_peer_addresses_are_parsed_and_normalised_by_one_parser():
    assert p2p.parse_peer_address("Example.COM:8643") == "example.com:8643"
    assert p2p.parse_peer_address(" 127.0.0.1:08643 ") == "127.0.0.1:8643"
    assert p2p.parse_peer_address("[0:0:0:0:0:0:0:1]:8643") == "[::1]:8643"
    assert p2p.parse_peer_address("host.example:1") == "host.example:1"
    # One bad character or one bad field refuses the whole string by name.
    for bad in (
        "",
        "   ",
        "no-port",
        "host:",
        "host:notaport",
        "host:0",
        "host:65536",
        "bad host:1",
        "host:1 2",
        "host_with_underscore:1",
        "[not-an-ip]:1",
        "a" * 300 + ":1",
    ):
        with pytest.raises(p2p.PeerError):
            p2p.parse_peer_address(bad)


def test_peer_address_buckets_are_the_declared_network_prefixes():
    assert p2p.address_bucket("10.1.2.3:1") == "10.1.0.0/16"
    assert p2p.address_bucket("10.1.99.4:1") == p2p.address_bucket("10.1.2.3:1")
    assert p2p.address_bucket("10.2.0.1:1") != p2p.address_bucket("10.1.2.3:1")
    assert p2p.address_bucket("[2001:db8:1::1]:1") == "2001:db8::/32"
    assert p2p.address_bucket("seed.example.com:1") == "name:example.com"


# ------------------------------------------------------------ DNS seed resolution


def test_dns_resolution_is_bounded_and_reports_refusals():
    def resolver(name, port):
        return [f"192.0.2.{i}" for i in range(1, 100)]

    result = p2p.resolve_dns_seeds(["seed.example"], resolver=resolver)
    assert result["queries"] == 1
    assert len(result["addresses"]) == p2p.DISCOVERY_MAX_ADDRESSES_PER_SEED
    assert result["addresses"][0] == "192.0.2.1:8643"

    with pytest.raises(p2p.PeerError, match="over the bound"):
        p2p.resolve_dns_seeds(["seed.example"] * (p2p.DISCOVERY_MAX_DNS_SEEDS + 1))

    def bad_entries(name, port):
        return ["not an address!!", "192.0.2.5:9000"]

    result = p2p.resolve_dns_seeds(["seed.example"], resolver=bad_entries)
    assert result["refused"] == 1
    assert result["addresses"] == ["192.0.2.5:9000"]


def test_dns_resolution_is_bounded_in_wall_clock_time():
    def hanging(name, port):
        time.sleep(5.0)
        return ["192.0.2.1"]

    started = time.monotonic()
    result = p2p.resolve_dns_seeds(["seed.example"], resolver=hanging, timeout=0.2)
    elapsed = time.monotonic() - started
    assert elapsed < 2.0, elapsed
    assert result["addresses"] == [] and result["errors"]


def test_a_seed_that_answers_by_hanging_or_erroring_does_not_raise():
    def broken(name, port):
        raise OSError("dns server down")

    result = p2p.resolve_dns_seeds(["seed.example"], resolver=broken)
    assert result["addresses"] == []
    assert "dns server down" in result["errors"]["seed.example"]


def test_the_real_resolver_filter_keeps_only_public_addresses():
    """A seed cannot point a node at loopback/private space: the real filter drops it."""
    assert p2p._default_dns_resolver("localhost", 8643) == []


# --------------------------------------------------- operator seed configuration


def test_seed_configuration_precedence_and_validation(tmp_path, monkeypatch):
    data_dir = tmp_path / "n"
    data_dir.mkdir()
    (data_dir / p2p.SEEDS_FILE).write_text(
        json.dumps({"static": ["127.0.0.1:7001"], "dns": ["file.seed"]}),
        encoding="utf-8",
    )
    # The file is read when neither the argument nor the environment names a source.
    from_file = p2p.SeedConfig.load(data_dir)
    assert from_file.static == ["127.0.0.1:7001"]
    assert from_file.dns == ["file.seed:8643"]
    assert from_file.sources == {"static": "file", "dns": "file"}

    # The environment replaces a file source.
    monkeypatch.setenv(p2p.SEED_STATIC_ENV, "127.0.0.1:7002")
    from_environment = p2p.SeedConfig.load(data_dir)
    assert from_environment.static == ["127.0.0.1:7002"]
    assert from_environment.sources["static"] == "environment"

    # An explicit argument replaces the environment.
    from_argument = p2p.SeedConfig.load(data_dir, static=["127.0.0.1:7003"])
    assert from_argument.static == ["127.0.0.1:7003"]
    assert from_argument.sources["static"] == "argument"

    # An invalid operator value is refused by name, not silently dropped.
    monkeypatch.setenv(p2p.SEED_STATIC_ENV, "not-a-peer")
    with pytest.raises(p2p.PeerError):
        p2p.SeedConfig.load(data_dir)
    with pytest.raises(p2p.PeerError):
        p2p.parse_seed_name("bad seed name")


def test_a_malformed_seed_file_is_a_startup_refusal_not_a_silent_default(tmp_path):
    data_dir = tmp_path / "n"
    data_dir.mkdir()
    (data_dir / p2p.SEEDS_FILE).write_text("{not json", encoding="utf-8")
    wallet = make_wallet(M.new_phrase(128))
    with pytest.raises(N.StateError, match="discovery configuration"):
        make_node(tmp_path, wallet, name="n")


# ---------------------------------------------------------------- peer store table


def test_the_peer_store_tracks_liveness_and_revives_after_a_success():
    store = p2p.PeerStore(None)
    assert store.add("198.51.100.7:8643", source="gossip")
    assert store.note_success("198.51.100.7:8643", now=100.0)
    entry = store.get("198.51.100.7:8643")
    assert entry["successes"] == 1
    assert entry["last_success"] == 100.0
    assert store.tried(live_only=True, now=101.0) == ["198.51.100.7:8643"]

    for _ in range(p2p.DISCOVERY_DEAD_AFTER):
        assert store.note_failure("198.51.100.7:8643", reason="unreachable", now=200.0)
    assert store.tried(live_only=True, now=201.0) == []
    assert store.select_outbound(now=201.0) == []
    entry = store.get("198.51.100.7:8643")
    assert entry["consecutive_failures"] == p2p.DISCOVERY_DEAD_AFTER
    assert entry["last_error"] == "unreachable"

    # One success revives it; failure is deprioritisation, not deletion.
    assert store.note_success("198.51.100.7:8643", now=300.0)
    assert store.select_outbound(now=301.0) == ["198.51.100.7:8643"]


def test_the_peer_store_is_bounded_and_never_evicts_an_operator_anchor():
    store = p2p.PeerStore(None, capacity=8)
    assert store.add("203.0.113.5:8643", source="operator", anchor=True)
    mark_reachable(store, ["198.51.100.10:8643"])
    for index in range(20):
        assert store.add(f"10.99.{index // 250}.{index % 250 + 1}:1", source="gossip")
    assert len(store) <= 8
    assert store.is_anchor("203.0.113.5:8643")
    # The tried peer is worth more than an untried candidate.
    assert "198.51.100.10:8643" in store
    report = store.report()
    assert report["addresses"] <= 8
    assert report["refused"]["invalid"] == 0


def test_a_corrupt_peer_store_is_ignored_rather_than_fatal(tmp_path):
    data_dir = tmp_path / "node"
    data_dir.mkdir()
    (data_dir / p2p.PEER_STORE_FILE).write_text("this is not JSON", encoding="utf-8")
    wallet = make_wallet(M.new_phrase(128))
    node = make_node(tmp_path, wallet, name="node")
    assert len(node.peer_store) == 0
    assert node.peers == []
    # The node is usable and the corrupt cache is replaced by a valid one on the next save.
    assert node.status()["height"] == 0
    node._save_peer_store()
    payload = json.loads((data_dir / p2p.PEER_STORE_FILE).read_text(encoding="utf-8"))
    assert payload["version"] == p2p.PEER_STORE_VERSION


def test_peer_store_round_trips_through_disk_with_its_counters(tmp_path):
    store = p2p.PeerStore.load(tmp_path / "data", persist=True)
    store.add("198.51.100.7:8643", source="gossip")
    store.note_success("198.51.100.7:8643", now=123.0)
    store.add("203.0.113.9:8643", source="operator", anchor=True)
    store.note_failure("203.0.113.9:8643", reason="timeout", now=124.0)
    store.save()

    reloaded = p2p.PeerStore.load(tmp_path / "data", persist=True)
    assert len(reloaded) == 2
    assert reloaded.get("198.51.100.7:8643")["successes"] == 1
    assert reloaded.get("198.51.100.7:8643")["last_success"] == 123
    assert reloaded.is_anchor("203.0.113.9:8643")
    assert reloaded.get("203.0.113.9:8643")["failures"] == 1
    assert reloaded.report()["persisted"] is True


# ------------------------------------------------------- wire record bounds


def test_peer_reply_records_are_bounded_and_legacy_junk_is_skipped():
    reply = {
        "type": "peers",
        "peers": ["127.0.0.1:1", "not an address", 42],
        "addrs": [
            {"address": "10.1.2.3:4", "last_seen": 10, "last_success": 9},
            {"address": "10.1.2.3:4", "last_seen": 11},
        ],
    }
    records = p2p.decode_peer_reply(reply)
    assert [record["address"] for record in records] == ["10.1.2.3:4", "127.0.0.1:1"]
    assert records[0]["last_seen"] == 10
    assert records[1]["last_seen"] is None

    with pytest.raises(p2p.PeerError, match="over the bound"):
        p2p.decode_peer_reply(
            {"type": "peers", "addrs": [{"address": f"10.0.0.{i}:1"} for i in range(65)]}
        )
    with pytest.raises(p2p.PeerError):
        p2p.decode_peer_reply({"type": "peers", "addrs": [{"last_seen": 1}]})
    with pytest.raises(p2p.PeerError):
        p2p.decode_peer_reply({"type": "not-peers", "addrs": []})


# ---------------------------------------------------------------- bootstrap paths


def test_a_node_with_an_empty_peer_store_bootstraps_from_a_dns_seed(tmp_path, wallet_phrase):
    wallet = make_wallet(wallet_phrase)
    honest = make_node(tmp_path, wallet, name="honest")
    for index in range(3):
        mine_empty(honest, timestamp=int(time.time()) + index)
    with Listener(honest) as listener:
        joiner = make_node(tmp_path, wallet, name="joiner")
        assert joiner.peers == []
        assert len(joiner.peer_store) == 0
        report = joiner.bootstrap(
            dns_seeds=["seed.testnet.invalid"],
            resolver=lambda name, port: [listener.address],
            sync=True,
        )

    assert report["dns_queries"] == 1
    assert report["dns_resolved"] == [listener.address]
    assert report["reachable"] == [listener.address]
    assert report["adopted"] is True
    assert report["height"] == honest.chain.height == 3
    assert joiner.chain.tip.block_hash() == honest.chain.tip.block_hash()
    assert listener.address in joiner.peers
    # The peer that answered is persisted so a restart does not pay for bootstrap again.
    saved = json.loads(
        (tmp_path / "joiner" / p2p.PEER_STORE_FILE).read_text(encoding="utf-8")
    )
    assert [record["address"] for record in saved["peers"]] == [listener.address]
    assert saved["peers"][0]["successes"] == 1


def test_a_restart_uses_the_persisted_peer_and_does_not_ask_dns_again(tmp_path, wallet_phrase):
    wallet = make_wallet(wallet_phrase)
    honest = make_node(tmp_path, wallet, name="honest")
    mine_empty(honest)
    with Listener(honest) as listener:
        first = make_node(tmp_path, wallet, name="joiner")
        first.bootstrap(
            dns_seeds=["seed.testnet.invalid"],
            resolver=lambda name, port: [listener.address],
        )
        assert listener.address in first.peers
        # A restart: same data directory, empty constructor peer list.
        restarted = make_node(tmp_path, wallet, name="joiner")
        assert restarted.peers == [listener.address]
        entry = restarted.peer_store.get(listener.address)
        assert entry["successes"] >= 1
        assert entry["last_success"] is not None

        def must_not_be_called(name, port):
            raise AssertionError(
                "DNS was asked again even though a verified peer is persisted"
            )

        report = restarted.bootstrap(
            dns_seeds=["seed.testnet.invalid"], resolver=must_not_be_called
        )
    assert report["dns_queries"] == 0
    assert report["used_persisted"] >= 1
    assert report["reachable"] == [listener.address]
    assert "persisted" in report["skipped_dns"]


def test_operator_static_seeds_take_precedence_over_dns_and_become_anchors(
    tmp_path, wallet_phrase
):
    wallet = make_wallet(wallet_phrase)
    honest = make_node(tmp_path, wallet, name="honest")
    mine_empty(honest)
    with Listener(honest) as listener:
        joiner = make_node(tmp_path, wallet, name="joiner")
        report = joiner.bootstrap(
            seeds=[listener.address],
            dns_seeds=["seed.testnet.invalid"],
            resolver=lambda name, port: (_ for _ in ()).throw(
                AssertionError("DNS must not be asked when a static seed is configured")
            ),
        )
    assert report["dns_queries"] == 0
    assert "static seeds" in report["skipped_dns"]
    assert report["reachable"] == [listener.address]
    assert report["adopted"] is True
    assert joiner.peer_store.is_anchor(listener.address)
    assert joiner.peer_store.report()["anchors"] == 1


def test_a_seed_on_another_genesis_is_refused_by_bootstrap(tmp_path, wallet_phrase):
    wallet = make_wallet(wallet_phrase)
    other_wallet = make_wallet(M.new_phrase(128))
    other_chain_node = make_node(tmp_path, other_wallet, name="other")
    # The genesis allocation is a protocol constant, so a different WALLET is not a different
    # chain. Put a genuinely different genesis on the other node, exactly as the p2p test's
    # different-chain test does, so the check under test is the genesis comparison.
    from radix_testnet.chain import Chain

    other_chain = Chain(parameters=other_chain_node.parameters, depth=2)
    other_key = tuple(tuple([index % 5] * 128) for index in range(4))
    other_chain.genesis([(other_key, 999)])
    other_chain_node.chain = other_chain
    with Listener(other_chain_node) as listener:
        joiner = make_node(tmp_path, wallet, name="joiner")
        report = joiner.bootstrap(
            seeds=[listener.address],
            dns_seeds=["seed.testnet.invalid"],
            resolver=lambda name, port: [listener.address],
            sync=False,
        )
    assert report["reachable"] == []
    assert report["failed"], "a wrong-genesis seed must be reported as a failure"
    assert "different chain" in report["failed"][0]["reason"]
    assert joiner.peers == []
    assert joiner.chain.height == 0
    entry = joiner.peer_store.get(listener.address)
    assert entry["failures"] >= 1


def test_bootstrap_attempts_are_bounded_when_every_seed_is_down(tmp_path, wallet_phrase):
    wallet = make_wallet(wallet_phrase)
    dead_seeds = [f"127.0.0.1:{port}" for port in range(1, 1 + p2p.DISCOVERY_MAX_STATIC_SEEDS)]
    joiner = make_node(tmp_path, wallet, name="joiner")
    started = time.monotonic()
    report = joiner.bootstrap(seeds=dead_seeds)
    elapsed = time.monotonic() - started
    assert elapsed < 30.0, elapsed
    assert len(report["attempted"]) <= p2p.DISCOVERY_BOOTSTRAP_ATTEMPTS
    assert report["reachable"] == []
    assert report["adopted"] is False
    assert joiner.peers == []
    assert report["failed"], "each refusal has to be reported, not just counted"
    # A failed bootstrap leaves a usable node with the failures recorded for later.
    assert joiner.status()["height"] == 0
    assert joiner.peer_store.report()["tried"] == 0


# ------------------------------------------------------------ eclipse resistance


def test_the_bucket_cap_refuses_to_fill_the_outbound_slots_from_one_prefix():
    store = p2p.PeerStore(None)
    mark_reachable(store, adversary_addresses(prefixes=1, per_prefix=50))
    selected = store.select_outbound()
    assert len(selected) == p2p.DISCOVERY_BUCKET_CAP
    assert {p2p.address_bucket(address) for address in selected} == {"10.0.0.0/16"}
    # The control: the SAME table with the pre-N-6 policy (slots, no bucket cap) is full of
    # one prefix. This is the measured difference the defence makes, not an assertion.
    undefended = store.select_outbound(bucket_cap=None)
    assert len(undefended) == p2p.DISCOVERY_OUTBOUND_SLOTS
    assert len({p2p.address_bucket(address) for address in undefended}) == 1


def test_an_eclipse_simulation_fails_with_the_defence_and_succeeds_without_it():
    from experiments import n6_eclipse

    results = n6_eclipse.simulate(trials=50, seed=20261202)
    variants = results["variants"]
    # Pre-N-6 policy: no slot bound, no bucket cap. The DNS seed is adversary-controlled.
    assert variants["legacy_fifo"]["eclipsed_rate"] == 1.0
    # Slots but no buckets: the first eight adversary addresses fill every slot.
    assert variants["slots_only"]["eclipsed_rate"] == 1.0
    # Slots + buckets, but no operator anchor and a DNS seed that owns many prefixes:
    # bucketing alone is NOT enough. This is the honest limit of the defence.
    assert variants["bucket_only_many_prefixes"]["eclipsed_rate"] == 1.0
    # The shipped policy: bounded slots + bucket cap + operator anchor. The adversary
    # cannot take the anchor slot, so the node always keeps a route to the honest chain.
    assert variants["defended"]["eclipsed_rate"] == 0.0
    assert variants["defended_many_prefixes"]["eclipsed_rate"] == 0.0
    assert variants["defended"]["mean_honest_slots"] >= 1.0
    assert variants["defended"]["mean_adversary_slots"] <= (
        p2p.DISCOVERY_OUTBOUND_SLOTS - 1
    )


def test_the_committed_eclipse_measurement_is_reproducible():
    completed = subprocess.run(
        [sys.executable, str(ROOT / "experiments" / "n6_eclipse.py"), "--check"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert completed.returncode == 0, completed.stderr + completed.stdout


def test_an_eclipse_attempt_saturating_the_store_still_reaches_an_honest_peer(
    tmp_path, wallet_phrase
):
    """The done-when, with the adversary modelled and the honest path executed.

    The adversary fills the peer store with identities from three /16s (each a successful
    dial in the simulation, recorded the same way a real success is). The node refuses to
    give it the whole outbound set. It then bootstraps from two real honest listeners,
    reaches both, and syncs the honest chain -- so the attack did not isolate it.
    """
    wallet = make_wallet(wallet_phrase)
    honest = make_node(tmp_path, wallet, name="honest")
    for index in range(2):
        mine_empty(honest, timestamp=int(time.time()) + index)
    with Listener(honest) as first, Listener(honest) as second:
        joiner = make_node(tmp_path, wallet, name="joiner")
        adversary = adversary_addresses(prefixes=3, per_prefix=40)
        mark_reachable(joiner.peer_store, adversary, now=2_000.0)
        joiner._refresh_peers()

        # The node did not fill its slots from the adversary's prefixes.
        adversary_slots = [peer for peer in joiner.peers if peer in set(adversary)]
        assert len(adversary_slots) <= 3 * p2p.DISCOVERY_BUCKET_CAP
        buckets = {}
        for peer in adversary_slots:
            bucket = p2p.address_bucket(peer)
            buckets[bucket] = buckets.get(bucket, 0) + 1
        assert set(buckets.values()) <= {1, 2}, buckets
        assert len(joiner.peers) < p2p.DISCOVERY_OUTBOUND_SLOTS or set(buckets.values()) <= {
            p2p.DISCOVERY_BUCKET_CAP
        }

        report = joiner.bootstrap(
            seeds=[first.address, second.address],
            sync=True,
        )

    assert set(report["reachable"]) == {first.address, second.address}
    assert report["adopted"] is True
    assert joiner.chain.height == honest.chain.height == 2
    assert joiner.chain.tip.block_hash() == honest.chain.tip.block_hash()
    # The honest peers are in the outbound set AS ANCHORS, not competing with the adversary.
    assert first.address in joiner.peers and second.address in joiner.peers
    assert joiner.peer_store.is_anchor(first.address)


def test_gossip_cannot_occupy_an_outbound_slot_without_a_successful_dial(
    tmp_path, wallet_phrase
):
    """Address gossip is a candidate, never a slot: a lying peer fills nothing."""
    wallet = make_wallet(wallet_phrase)
    liar = make_node(tmp_path, wallet, name="liar")
    # Configured peers are gossipable... and all of them are closed ports on loopback.
    liar.peers = [f"127.0.0.1:{port}" for port in range(1, 21)]
    joiner = make_node(tmp_path, wallet, name="joiner")
    with Listener(liar) as liar_listener:
        before = set(joiner.peers)
        added = joiner.discover(liar_listener.address)
    assert added == []
    assert joiner.peers == list(before)
    # Candidates were learned and dialled within the bound, and failed; none is tried.
    assert len(joiner.peer_store) >= 1
    assert joiner.peer_store.report()["tried"] == 0
    assert joiner.peer_store.report()["refused"]["invalid"] == 0


def test_inbound_connections_never_displace_or_occupy_outbound_peers(
    tmp_path, wallet_phrase
):
    wallet = make_wallet(wallet_phrase)
    honest = make_node(tmp_path, wallet, name="honest")
    mine_empty(honest)
    joiner = make_node(tmp_path, wallet, name="joiner", peers=[])
    with Listener(honest) as honest_listener, Listener(joiner) as joiner_listener:
        joiner.bootstrap(seeds=[honest_listener.address], sync=True)
        outbound_before = list(joiner.peers)
        assert honest_listener.address in outbound_before
        # An adversary opens authenticated inbound connections and advertises many
        # listening addresses, all from one prefix.
        for index in range(30):
            peer = p2p.Peer(
                "127.0.0.1", joiner_listener.port, timeout=10.0,
                key=p2p.NodeKey.generate(),
            )
            peer.call({"type": "hello", "listen": f"10.44.0.{index + 1}:9000"})
        assert joiner.peers == outbound_before, "inbound connections changed the dial set"
        inbound = [
            address
            for address in (f"10.44.0.{index + 1}:9000" for index in range(30))
            if joiner.peer_store.get(address) is not None
        ]
        assert inbound, "the advertised addresses were not even recorded as candidates"
        assert all(
            joiner.peer_store.get(address)["direction"] == "inbound" for address in inbound
        )
        assert joiner.peer_store.report()["inbound"] >= 1
        # Inbound candidates are not served as gossip either.
        served = {record["address"] for record in joiner._served_addresses()}
        assert not served.intersection(inbound)
        # And the outbound path still works while those inbound sessions are open: mine on
        # the joiner and relay it to the honest anchor it had before the flood.
        joiner_block = mine_empty(joiner)
        results = joiner.broadcast_block(joiner_block, wait=True)
        assert list(results.values()) == ["ok"], results
        assert honest.chain.height == joiner.chain.height
        assert honest.chain.tip.block_hash() == joiner_block.block_hash()


def test_address_gossip_is_bucket_diverse_and_never_serves_unverified_peers():
    store = p2p.PeerStore(None)
    mark_reachable(store, adversary_addresses(prefixes=1, per_prefix=20), now=1_000.0)
    mark_reachable(store, ["198.51.100.1:8643", "203.0.113.1:8643"], now=1_100.0)
    store.add("192.0.2.99:8643", source="inbound", direction="inbound")
    entries = store.gossip_entries()
    addresses = [entry["address"] for entry in entries]
    assert "192.0.2.99:8643" not in addresses, "an inbound candidate was gossiped"
    per_bucket = {}
    for address in addresses:
        bucket = p2p.address_bucket(address)
        per_bucket[bucket] = per_bucket.get(bucket, 0) + 1
    assert set(per_bucket.values()) <= {1, p2p.DISCOVERY_BUCKET_CAP}
    assert len(addresses) <= p2p.DISCOVERY_MAX_ADDRESSES
    assert all(entry["last_success"] for entry in entries)


def test_the_dial_set_is_bounded_after_many_gossip_rounds(tmp_path, wallet_phrase):
    wallet = make_wallet(wallet_phrase)
    joiner = make_node(tmp_path, wallet, name="joiner")
    mark_reachable(joiner.peer_store, adversary_addresses(prefixes=4, per_prefix=50))
    joiner._refresh_peers()
    assert len(joiner.peers) <= p2p.DISCOVERY_OUTBOUND_SLOTS
    buckets = {}
    for peer in joiner.peers:
        bucket = p2p.address_bucket(peer)
        buckets[bucket] = buckets.get(bucket, 0) + 1
    assert max(buckets.values()) <= p2p.DISCOVERY_BUCKET_CAP
    assert len(buckets) == 4


# ------------------------------------------------------------- listener / status


def test_a_hello_reports_the_listening_address(tmp_path, wallet_phrase):
    wallet = make_wallet(wallet_phrase)
    node = make_node(tmp_path, wallet, name="node")
    with Listener(node) as listener:
        node.address = listener.address
        reply = p2p.Peer.parse(listener.address).call({"type": "hello"})
        assert reply["listen"] == listener.address


def test_status_reports_the_discovery_state_without_claiming_a_seed(tmp_path, wallet_phrase):
    wallet = make_wallet(wallet_phrase)
    node = make_node(tmp_path, wallet, name="node")
    discovery = node.status()["p2p"]["discovery"]
    assert discovery["outbound_slots"] == p2p.DISCOVERY_OUTBOUND_SLOTS
    assert discovery["bucket_cap"] == p2p.DISCOVERY_BUCKET_CAP
    assert discovery["store"]["file"] == p2p.PEER_STORE_FILE
    assert discovery["seeds"]["sources"] == {"static": "default", "dns": "default"}
    # No launched network: the shipped defaults are empty, and status says so.
    assert discovery["seeds"]["static"] == []
    assert discovery["seeds"]["dns"] == []


def test_serve_bootstraps_from_a_static_seed_before_answering_http(
    tmp_path, wallet_phrase, monkeypatch
):
    """The shipped entry point performs the bootstrap, not just the library method."""
    import threading

    wallet = make_wallet(wallet_phrase)
    honest = make_node(tmp_path, wallet, name="honest")
    mine_empty(honest)
    data_dir = tmp_path / "joiner"
    data_dir.mkdir()
    with Listener(honest) as listener:
        (data_dir / p2p.SEEDS_FILE).write_text(
            json.dumps({"static": [listener.address]}), encoding="utf-8"
        )
        joiner = make_node(tmp_path, wallet, name="joiner")
        assert joiner.peers == []
        holder = {}
        stop = threading.Event()
        original = N.ThreadingHTTPServer.serve_forever

        def record_and_wait(self, poll_interval=0.5, original=original):
            # serve() bootstraps BEFORE it blocks in serve_forever; record the server and
            # block here so the test can observe the outcome and then shut down cleanly.
            holder["server"] = self
            stop.wait(30.0)

        monkeypatch.setattr(N.ThreadingHTTPServer, "serve_forever", record_and_wait)
        thread = threading.Thread(
            target=lambda: N.serve(host="127.0.0.1", port=0, node=joiner, p2p_port=0),
            daemon=True,
        )
        thread.start()
        try:
            deadline = time.monotonic() + 30.0
            while time.monotonic() < deadline and joiner.chain.height < honest.chain.height:
                time.sleep(0.05)
            assert joiner.chain.height == honest.chain.height, (
                f"serve() did not bootstrap: height {joiner.chain.height} of "
                f"{honest.chain.height}"
            )
            assert listener.address in joiner.peers
            assert joiner.peer_store.is_anchor(listener.address)
        finally:
            stop.set()
            thread.join(10.0)
        assert not thread.is_alive()
        monkeypatch.setattr(N.ThreadingHTTPServer, "serve_forever", original)
