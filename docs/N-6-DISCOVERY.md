# N-6 — address discovery, a persisted peer store, and eclipse resistance

**Status: implemented, tested, not independently audited. Not tested on a real network — there
is none.** This document states the trust model, the mechanism, the measured eclipse attempt
with and without the defence, and what is still open. Code: `radix_testnet/p2p.py` (address
parsing, seed configuration, `PeerStore`, wire records) and `radix_testnet/node.py`
(`Node.bootstrap`, `Node.discover`, the `hello`/`getpeers` handlers, `serve` wiring). Tests:
`tests/test_testnet_discovery.py` (29 tests). Measurement:
`experiments/n6_eclipse.py` → `experiments/n6-results/eclipse.json`.

**Honest scope, first.** This chain has no launched network. "DNS seeds" here means a tested
mechanism plus an operator override, not a registered domain: the shipped DNS seed list
(`p2p.DEFAULT_DNS_SEEDS`) is **empty on purpose**, and every bootstrap test injects a resolver
that points at a loopback listener. A real multi-machine/WAN bootstrap was not possible on one
machine. What was executed is what N-5 and N-10 also executed and stated: **real sockets,
authenticated handshakes and real chain sync between nodes in one process on loopback**. What
was simulated is stated where it is simulated (the adversary in the eclipse measurement). No
claim in this document depends on a real seed node existing.

---

## 0. The answer, up front

| question | answer |
|---|---|
| How does a node with an empty peer store join? | `Node.bootstrap()`: operator static seeds first, then persisted verified peers, then DNS seeds (bounded), then gossip candidates; every candidate is dialled and must answer `hello` on **our genesis** before it can occupy a slot. `serve()` runs it before answering HTTP when seeds or a persisted store exist. |
| What is a seed trusted for? | **Availability and view selection only.** Never consensus: a peer's chain is accepted only after genesis comparison, headers-first PoW/target/link verification and body hash checks (`Node.sync_from`). A hostile seed can delay or hide; it cannot mint a valid block. |
| How can an operator override DNS? | `--peer` / `Node(peers=...)`, `RADIX_P2P_SEEDS`, or `seeds.json`. Configuring any static seed **disables DNS seeding** unless `refresh_dns=True` is requested. A verified static seed becomes a reserved anchor slot. |
| What is the eclipse defence? | (1) a bounded outbound set, (2) a learned-peer cap of 2 per network bucket (/16 IPv4, /32 IPv6, registrable-looking name suffix), (3) operator anchors selected first and exempt from the cap, (4) inbound connections and advertised addresses are candidates only — a slot requires a successful outbound authenticated dial. |
| Does it work? | Measured: without a bound, or with slots but no buckets, the adversary takes **100%** of outbound slots. The shipped policy with an operator anchor keeps **at least 1 honest slot in 100% of trials**, including when the adversary owns 16 prefixes. **The honest limit:** a node whose only seed is DNS and that has no operator anchor can still be eclipsed; bucketing alone does not create an honest slot. |
| What was not done? | A real seed domain, a WAN/multi-machine bootstrap, a discovery/sync loop timer, per-peer connection limits (N-7), any proof an advertised address is reachable other than dialling it, and the hash-rate half of an eclipse attack (out of scope — this is connectivity, not fork choice). Full list in §7. |

---

## 1. The gap this closes

Before N-6 a node's addresses were only what an operator typed. `Node.peers` was an unbounded
list; `discover()` appended every address one peer returned, with no bound, no liveness and no
memory. The consequences, all of them plan-relevant:

* a node with an empty list could not join without being configured by hand;
* a restart forgot every peer, so it had to be re-seeded by hand or re-ask DNS forever — the
  "slow and a centralisation pressure" the plan names;
* an address list that any peer can append to has no eclipse defence at all: an adversary that
  can answer first fills the dial set.

PLAN N-5's `tests/test_testnet_p2p.py` already proved two-hop discovery works between
authenticated listeners. N-6 keeps that behaviour (`test_two_hop_discovery_reaches_a_node_you_have_never_spoken_to`
still passes unchanged) and puts a trust boundary and a bound around it.

## 2. What was built

### 2.1 Seeds (DNS and static)

`p2p.SeedConfig` resolves the operator's seeds once, with a documented precedence **per source**:

1. explicit `Node(seeds=..., dns_seeds=...)` argument,
2. environment: `RADIX_P2P_SEEDS` (static `host:port` list), `RADIX_P2P_DNS_SEEDS` (names),
3. `seeds.json` in the data directory:
   `{"static": ["host:port", ...], "dns": ["seed.example", ...]}`,
4. the shipped defaults, which are **empty** — no network is launched, so no name is published.

A level that is set is the whole answer for that source; the levels do not merge. The resolved
config is logged at startup (`peers.ready`) and reported in `/api/status` under
`p2p.discovery.seeds`, with what was configured and where it came from, so "which seeds is this
node using" is answerable from the running system.

DNS resolution (`p2p.resolve_dns_seeds`) is bounded in every dimension that a hostile resolver
controls:

| bound | value | why |
|---|---|---|
| seed names | `DISCOVERY_MAX_DNS_SEEDS = 8` | operator typo otherwise becomes an 8-host resolver storm |
| addresses per seed | `DISCOVERY_MAX_ADDRESSES_PER_SEED = 16` | one answer cannot flood the candidate table |
| wall clock per name | `DISCOVERY_DNS_TIMEOUT = 3.0 s` (daemon thread, abandoned) | a hanging resolver must not hang the node |
| address filter | real resolver keeps **global unicast** only | a hostile answer cannot steer the node at loopback/link-local/private services |
| port | `DISCOVERY_DEFAULT_PORT = 8643` for a bare name, explicit `name:port` respected | matches the shipped `--p2p-port` default |

The resolver is injectable (`resolver=`), which is how the tests exercise the mechanism without
caring about DNS. The real resolver was exercised only for the loopback filter
(`p2p._default_dns_resolver("localhost", 8643) == []`).

### 2.2 The persisted peer store

`p2p.PeerStore` (`<data-dir>/peers.json`, versioned, atomically written with fsync + replace) is
a bounded address table, not a second connection list:

| field | meaning |
|---|---|
| `address` | normalised `host:port` (one parser, `parse_peer_address`, constructs every address that ever enters the store) |
| `source` | `operator`, `static`, `dns`, `gossip`, `hello`, `inbound`, `dialed` — provenance, used for anchor policy and reporting |
| `direction` | `outbound` or `inbound`; only `outbound`-eligible entries are selected |
| `anchor` | operator seed/peer that survived a successful hello; never evicted, selected first |
| `first_seen`, `last_seen`, `last_attempt`, `last_success`, `last_failure` | liveness timestamps |
| `successes`, `failures`, `consecutive_failures` | counters; `DISCOVERY_DEAD_AFTER = 3` consecutive failures deprioritise |
| `last_error` | bounded diagnostic string (120 chars) |

* **Capacity `DISCOVERY_STORE_CAPACITY = 512`.** Over capacity, the worst **non-anchor** entry is
  evicted: untried before tried, inbound before other untried, more failures before fewer,
  oldest before newest. Anchors are never evicted. A refused add is counted in
  `report()["refused"]` rather than silently dropping.
* **Persistence breaks the bootstrap loop.** Successfully dialled peers are saved and, on
  restart, restored into `Node.peers` in selection order (anchors first, then live tried peers,
  under the same caps). A restarted node therefore dials known peers and does **not** ask DNS
  again; the test asserts `dns_queries == 0` and that the resolver is never called.
* **A corrupt store is not fatal.** It is a cache. An unreadable/invalid `peers.json` is logged
  (`peers.store_unreadable`), ignored, and replaced by a valid file on the next save; a node
  must not fail to start because its address book is damaged. This is deliberately *different*
  from the chain file, where corruption is a start-up refusal (`store.load_chain`).
* **Thread-safe.** The listener records inbound announcements while discovery mutates the store.
* The file contains addresses and liveness only — no consensus state, no identity secrets.

### 2.3 Address gossip

Address gossip is **additive on the existing protocol-5 `getpeers`/`peers` message pair**; no
frame, handshake, field encoding of existing fields, protocol version or domain separator
changed, and a v5 peer that predates N-6 still gets the `peers` list it understands. The two
additive wire-visible pieces are:

1. an optional `listen` field on the `hello` request and reply — the sender's own listening
   `host:port`, so a peer can learn an address without a new message type;
2. an `addrs` list on the `peers` reply: at most `DISCOVERY_MAX_ADDRESSES = 64` records of
   `{"address": "host:port", "last_seen": unix seconds|null, "last_success": unix seconds|null}`.

The reply is **bucket-diverse** (at most two per bucket) and contains only anchors and peers
this node has actually reached. A node does not gossip an address it never verified, so it
cannot be used to launder an attacker's address list; the diversity cap means it cannot hand out
an eclipse-shaped list either. `p2p.decode_peer_reply` bounds and validates the reply: an
over-limit or malformed `addrs` list refuses the whole reply by name, while junk in the legacy
`peers` list is skipped (old nodes remain usable). The reply is charged to the existing N-8
serving byte budget (`peer_data_budget` / per-peer `data`), so address gossip cannot be a free
serialisation loop.

`Node.discover(peer)` decodes the reply, orders candidates bucket-diversely, dials **at most
`DISCOVERY_DIALS_PER_CALL = 8`**, records failures, and admits only candidates whose
authenticated `hello` matched our genesis. A reachable peer that loses the bucket race remains a
candidate for later; it is not an error. `discover_all(depth=2)` walks the graph exactly as
before (each address expanded once, cycles terminate), but every hop now costs an authenticated
handshake and verifies genesis instead of trusting a string.

### 2.4 The bootstrap call

`Node.bootstrap(seeds=, dns_seeds=, resolver=, sync=True, refresh_dns=False)` returns a plain
report (every attempt, every refusal, seed sources, DNS query count, reachable set, adoption
outcome, duration). Order and why:

1. **operator static seeds first** — the trust override; dialled before DNS is even considered;
2. **persisted verified peers** — a restart is cheap and does not depend on a seed;
3. **DNS seeds** — only when the operator has not named a static seed and no verified peer is
   persisted. `refresh_dns=True` forces the query; the report says why DNS was skipped;
4. **gossip candidates** — bucket-diverse, bounded.

Each candidate goes through `_probe_peer`: authenticated transport handshake, `hello`, genesis
comparison, then one-hop `getpeers` so first contact can seed further contacts. Bounds:
`DISCOVERY_BOOTSTRAP_ATTEMPTS = 12` dials, `DISCOVERY_BOOTSTRAP_TIMEOUT = 3.0 s` each,
`DISCOVERY_BOOTSTRAP_TARGET = 2` reachable peers is "done". If `sync` is set and a reachable
peer advertises more work than this node, the best one is passed to `sync_from`, which
re-verifies the chain itself (genesis, headers-first PoW/target/links, bodies, checkpoint,
finality). A failed bootstrap leaves a serving node with the failures recorded; a malformed
operator seed configuration is a **start-up refusal** with a message naming the file and
variables, not a silent default.

`serve()` runs `bootstrap()` before it starts answering HTTP when a seed or a persisted peer
exists (`bootstrap=False` disables it, `bootstrap=True` forces it). It is bounded and non-fatal:
a node whose seeds are all down still starts, and prints how many were reachable. With
`--p2p-port -1` the node still dials out (bootstrap is outside the listener block).

## 3. The trust model, stated plainly

**Seeds are for availability; the chain is verified independently.** The only thing a seed
chooses is *which peers a node talks to*. Every peer still has to prove: the genesis hash
matches, the chain it delivers has valid proof of work, targets, header links and body hashes,
and (when configured) a checkpoint signed by the operator's signer set. None of that lives in
discovery, so a fully hostile seed pool cannot make a node accept an invalid chain.

**A DNS seed can eclipse a new node.** If the only addresses a brand-new node ever sees come
from one compromised DNS answer, it sees only that adversary's view. That is inherent to every
seed-based bootstrap. The mitigations, in the order they matter:

1. **Operator static seeds are tried first and become anchors.** An operator who names a peer
   has chosen the trust input; a DNS answer cannot evict that entry or take its slot.
2. **Setting a static seed disables DNS seeding.** The operator override is not just
   higher-priority; it removes the centralisation point for that node.
3. **Persistence.** Peers that answered are restored on restart, so a DNS compromise at time T
   cannot remove peers learned before T from a restarted node.
4. **Bucketing.** A single prefix cannot take every slot, so a compromised seed that controls
   only a few prefixes gets a bounded share even if DNS returns thousands of addresses.
5. **DNS is still a centralisation point when it is used.** This is stated, not hidden: a node
   with no operator seed and no persisted peer that is eclipsed by DNS stays eclipsed until an
   operator intervenes (or the adversary's nodes answer with a chain that fails verification,
   which a real adversary would not do). Publishing multiple operators' seeds and the
   operator-override path are the answer; PLAN O-7 owns seed-node operation.

The store also records the operator's own listening address only when `hello`/`serve` report it;
it is not an authority and is filtered out of gossip replies.

## 4. Eclipse defence: the chosen rules, and why

The attack: an adversary fills every outbound slot with its own nodes, so the victim sees only
its view of the chain. The plan offers four candidate mitigations; this implementation uses all
four because each closes a different way to fill a slot, and none is sufficient alone:

| rule | constant | what it prevents |
|---|---|---|
| bounded outbound set | `DISCOVERY_OUTBOUND_SLOTS = 8` | the pre-N-6 unbounded dial list, where "slots" did not exist to attack |
| network-prefix bucketing | `DISCOVERY_BUCKET_CAP = 2` per bucket; IPv4 /16, IPv6 /32, hostname last-two-labels | many identities from few prefixes taking every slot, independent of arrival order |
| operator anchors selected first, reserved | `DISCOVERY_ANCHOR_SLOTS = 2` (`select_outbound` includes every anchor before learned peers and exempts anchors from the cap) | a DNS answer or gossip list displacing the operator's own route |
| inbound ≠ outbound | only `note_success` on an outbound dial makes a peer tried; inbound `hello` addresses are candidates | an attacker filling the dial set merely by connecting to us, or by advertising addresses in `hello` |

**Why bucketing rather than only a "diversity score".** A score ("prefer peers from new
prefixes") is fuzzy, order-dependent and easy to game with one extra address; a per-bucket cap
is deterministic, testable, and gives a hard bound the measurement can state. **Why anchors on
top of bucketing.** Bucketing bounds each prefix but does not create an honest slot. Against a
compromised DNS seed the only guaranteed honest entry is one the operator supplied. The
measurement shows both halves: bucketing alone still loses, the anchor holds. **Why not block
inbound connections?** Inbound connections are useful and cheap to serve; the eclipse risk is
*outbound view selection*. So inbound is ranked as a candidate, never as a slot; only a dial
*we* initiated can prove an address is really there.

`PeerStore.select_outbound` is deterministic for a given table: anchors sorted by first-seen,
then tried peers by successes/last-success/address, skipping a bucket at its cap until the slot
count is reached. The full selection is reported in `/api/status` (`p2p.discovery.store.selected`)
together with the refusals and the bucket parameters, so an operator can see why a peer was not
admitted instead of guessing.

## 5. The measured eclipse attempt — with and without the defence

`experiments/n6_eclipse.py` simulates the plan's attack in its sharpest form: a node with an
empty store bootstraps from a **DNS seed under the adversary's control**; the adversary owns N
distinct IPv4 /16s and runs many nodes; honest peers exist but are not in the answer. The
simulation calls the **shipped** `p2p.PeerStore` selection code, so the policies measured are the
policies that ship. 200 trials, seed `20261202`; the committed JSON is
`experiments/n6-results/eclipse.json` and is reproducible with `--check`.

| variant | policy | eclipsed | mean adversary slots | mean honest slots |
|---|---|---|---|---|
| `legacy_fifo` | pre-N-6: unbounded list, no bucket cap, no anchor | **100%** | 448.88 (unbounded) | 0.00 |
| `slots_only` | 8 slots, no bucket cap, no anchor | **100%** | 8.00 | 0.00 |
| `bucket_only_few_prefixes` | 8 slots + cap 2, **no anchor**, 3 adversary prefixes | **100%** | 6.00 | 0.00 |
| `bucket_only_many_prefixes` | 8 slots + cap 2, **no anchor**, 16 prefixes | **100%** | 8.00 | 0.00 |
| `defended` | shipped policy: 8 slots + cap 2 + honest operator anchor, 3 prefixes | **0%** | 6.00 | 1.00 |
| `defended_many_prefixes` | shipped policy, adversary owns 16 prefixes | **0%** | 7.00 | 1.00 |

Reading it honestly:

* **Without a bound** (the pre-N-6 behaviour) the adversary's 448-address answer is the dial
  list: no defence, no measurement needed. That is why "bound the set" is the enabling fix.
* **Slots but no buckets** is also 100% eclipsed: eight arriving first is enough.
* **Buckets alone are not an eclipse defence.** With no operator anchor the node has no honest
  address to place in a slot: `bucket_only_*` is still 100% eclipsed. Bucketing limits how much
  one prefix can take; it does not create an honest route.
* **With the shipped policy the anchor is the load-bearing rule**, and it holds against an
  adversary with 16 prefixes because anchor slots are reserved. The node always has at least
  one honest peer to ask for a chain.
* **What the measurement does not show:** whether the adversary's chain would win. A node that
  can reach an honest peer will still prefer the most *work*; eclipse is a connectivity
  problem, and the hash-rate cost of out-mining the honest network is the D3/PoW security
  budget, not this item. Also, an adversary that controls DNS *and* owns many prefixes takes
  every **non-anchor** slot (`defended_many_prefixes`: 7 of 8); the anchor is what keeps the
  last one.

The same table without the bucket cap is also asserted inside the unit tests
(`test_the_bucket_cap_refuses_to_fill_the_outbound_slots_from_one_prefix`), and the end-to-end
attack test (`test_an_eclipse_attempt_saturating_the_store_still_reaches_an_honest_peer`) does
the honest/executed part: adversary identities are synthetic (marked reached through the same
`note_success` a real dial uses), while the honest peers are **real loopback listeners** the
node really connects to, verifies and syncs the chain from.

## 6. Test map and what is executed versus simulated

`tests/test_testnet_discovery.py` (29 tests; ~66 s serial on the development machine):

* **bootstrap:** empty store → DNS seed joins and syncs a real chain; restart uses the persisted
  peer and performs **zero** DNS queries; static seed beats DNS and becomes an anchor; a seed
  on another genesis is refused; 64 dead seeds are attempted within the dial bound and leave a
  serving node; `serve()` bootstraps before answering HTTP (the shipped entry point, not only
  the library method).
* **DNS:** per-seed cap, duplicate elimination, over-limit name list refused, hanging resolver
  bounded in wall clock, resolver error reported, real resolver drops loopback.
* **peer store:** liveness counters and revival; dead-after-3-failures deprioritisation;
  capacity and eviction (anchors never evicted, tried beats untried); disk round-trip with
  counters; corrupt store ignored rather than fatal; invalid addresses refused.
* **eclipse:** the bucket cap refuses to fill the slots from one prefix (with the
  no-bucket-cap control in the same test); the simulation's 100%/0% result; the `--check`
  reproducibility of the committed measurement; the end-to-end failing attack described above;
  gossip cannot occupy a slot without a successful dial; inbound connections cannot change the
  dial set or appear in gossip; gossip replies are bucket-diverse and never contain unverified
  or inbound candidates; the dial set stays bounded across many gossip rounds.
* **wire/status:** `hello` advertises `listen`; status reports the discovery state and the
  shipped (empty) seed defaults, so no claim of a real seed is made.

**Executed:** real loopback listeners, real authenticated handshakes, real chain sync, real
`peers.json` round-trips, real `serve()` bootstrap. **Simulated:** the adversary's identity
multiplicity (synthetic addresses marked reached), the DNS answer (injected resolver), and the
scale (200 trials of the selection policy, not 200 machines). The simulation is clearly labelled
as such in the experiment's own header and results file.

Other suites that must stay green and do: `tests/test_testnet_p2p.py` (16, including the
pre-existing two-hop and cycle tests, unchanged), `tests/test_testnet_listener.py`,
`tests/test_testnet_gossip.py` + `tests/test_testnet_dos_hardening.py` +
`tests/test_testnet_sync_redesign.py` (67), `tests/test_wire_protocol.py` +
`tests/test_wire.py` + `tests/test_testnet_relay.py` + `tests/test_testnet_two_nodes.py`.

## 7. What is not done (stated, not hidden)

* **No launched network and no real DNS seed domain.** `DEFAULT_DNS_SEEDS`/`DEFAULT_STATIC_SEEDS`
  are empty; a real bootstrap against a public seed has never been run. Everything above is
  one process on loopback, with the resolver injected. PLAN O-7/X-3 own the real infrastructure.
* **No multi-machine, NAT, firewall, packet-loss or WAN test.** A single-process loopback
  listener is not a network: latency, asymmetric reachability, DNS in a real resolver, and
  cross-process seeding are unmeasured.
* **DNS remains a centralisation point when used.** The override exists and is documented; a
  node configured only with DNS and no operator seed can still be eclipsed. Operators should
  publish static seeds and use several independent seed operators.
* **No periodic discovery or sync loop.** `bootstrap()`/`discover()` are called at start-up by
  `serve()` (or by tests/tooling); there is no timer that re-gossips addresses or re-bootstraps
  when the dial set dies. N-10 also has no auto-sync loop; both belong to a network-maintenance
  item. A node whose peers all die keeps serving but does not heal itself.
* **No reconnect/backoff policy and no per-peer connection accounting.** N-7 owns per-identity
  connection limits and peer scoring; N-6 records liveness but does not ban a peer.
* **No proof an address is reachable beyond dialling it once.** An adversary can advertise
  addresses it does not serve (they fail and are deprioritised), or one it serves briefly and
  then withdraws. Liveness is evidence, not a guarantee.
* **No AS / IPv6 / hosting-provider diversity beyond literal prefixes.** /16 IPv4 and /32 IPv6
  are coarse: an adversary with one machine can hold two slots as easily as two /16s can be
  rented from one provider. Hostname buckets are "last two labels" because there is no
  public-suffix list in this tree, so `co.uk` over-groups unrelated names.
* **Inbound-advertised addresses are never dialled automatically**, even after they are
  recorded; an operator or `bootstrap()`'s gossip path decides. This is deliberate (inbound
  strings are peer-chosen) and is a connectivity limitation.
* **The store is not protected in transit or at rest.** It contains public addresses and
  timestamps only; there is nothing to encrypt, but a local attacker can read/alter it. It is a
  cache, and corruption is tolerated rather than detected.
* **Bootstrap delays HTTP start** by up to ~36 s worst case (12 dials × 3 s) when every seed is
  dead. Bounded, reported, and the node still starts; an operator-facing flag to shorten or
  background it is CLI work outside this item's write scope.
* **Not independently audited.** Every claim above is a reading of this code and these
  measurements, not a review.

## 8. Reproducing

```powershell
# the discovery suite (fast; real loopback sockets, no real proofs)
python -m pytest tests/test_testnet_discovery.py -q

# the eclipse measurement, and the check that the committed numbers are current
python experiments/n6_eclipse.py
python experiments/n6_eclipse.py --check

# the neighbouring suites that must stay green
python -m pytest tests/test_testnet_p2p.py tests/test_testnet_listener.py -q
python -m pytest tests/test_testnet_gossip.py tests/test_testnet_dos_hardening.py tests/test_testnet_sync_redesign.py -q
python -m pytest tests/test_wire_protocol.py tests/test_wire.py -q
```
