# N-7 — peer scoring, banning, connection limits, and the aggregate inbound bound

**Status: implemented, measured, and deliberately incomplete in one direction.** The item's
done-when — *"a misbehaving peer is banned and a connection-flood is bounded"* — is demonstrated
by `tests/test_testnet_peer_scoring.py` (17 tests) and quantified by
`experiments/n7_adversarial.py` → `experiments/n7-results/peer-scoring.json`.

This document is the N-7 deliverable. `radix_testnet/p2p.py` and `radix_testnet/node.py` carry
the implementation; no wire format changed and `p2p.PROTOCOL_VERSION` stays **5** (§5).

The one thing to read even if you read nothing else is §3: **a scoring rule is only shipped if
the evidence for it is controlled by the peer it punishes.** Rules that fail that test are
listed in §6 and are not implemented, because they are censorship primitives against honest
peers.

---

## 0. The answer, up front

| question | answer |
|---|---|
| What bounds the aggregate inbound memory? | A node-wide **in-flight inbound byte reservation**: 64 MiB declared across all connections, 16 MiB per identity. A frame is charged by its DECLARED length before a payload byte is read and released only after its reply. N-11's stated "64 connections x 64 MiB" aggregate is closed. Measured under a 64-connection attack: **66.95 MiB** peak RSS (repeat runs 67.0–71.8 MiB) against a stated **192 MiB** bound (control with the budget disabled: **~303–311 MiB** and 1 GiB charged). |
| What connection limits ship? | Total **64** (pre-existing), **4 per node key**, **8 per network prefix**. A flood of 64 distinct identities from one prefix is cut to **8** connections; an attacker with one key holds at most 1/16 of the table. |
| How does a peer get banned? | Misbehaviour points accumulate against the **proved node key**: `frame` 20, `message` 10, `budget` 2; decay 0.1 points/s; **threshold 100**. One malformed frame (20 points) is gone in 200 s of good behaviour; 10 malformed messages inside the window ban. |
| What does a ban do? | The identity's next **handshake is refused before this node signs or encapsulates anything**, its open session is closed at the next frame, and the ban is written to `bans.json`, so a restart does not lift it. Duration **1 hour**, extended on re-offence, operator-liftable. |
| What does the evidence show? | A real peer sent 10 malformed messages → banned; its next handshake refused by name; an honest peer completed a handshake at the same time; a restarted `Node` on the same data directory still had the ban. |
| What was deliberately NOT shipped? | Anything that lets an attacker ban someone else: scoring consensus/fork refusals, node-wide or queue-full refusals, anything about a claimed-but-unproved identity, shared/gossiped ban lists, IP/prefix bans, and permanent bans. §6. |

**Per-peer rate limits** are the half N-8 already shipped (`peer_verify_budget`, per-peer
`verify`/`data`/`messages` token buckets, `PEER_REFUSAL_LIMIT`); N-7 does not duplicate them.
What N-7 adds on the rate side is the **consequence** (the peer's own budget exhaustion is
scored, its ban is remembered) and the **aggregate** bound (N-11's gap), plus the connection
limits that make a flood of connections bounded as well as a flood of messages.

---

## 1. The aggregate inbound in-flight byte budget (closes N-11 §7 item 1)

### 1.1 The gap being closed

`docs/N-11-MEMORY.md` §4 states a per-message bound of **64 MiB** and §7 item 1 states the
remaining gap plainly:

> **The aggregate across concurrent connections.** `MAX_MESSAGE_MEMORY_BOUND` is per message per
> connection. The listener's cap is `MAX_PEER_CONNECTIONS` (64), so the theoretical aggregate is
> **64 x 64 MiB** … A node-wide in-flight **inbound-byte budget** is the fix; it belongs with the
> connection and identity limits (PLAN N-7) …

That budget is this section. The numbers:

| constant | value | what it is |
|---|---:|---|
| `p2p.NODE_INBOUND_INFLIGHT_BYTES` | **64 MiB** | sum over every live connection of the DECLARED frame size it is holding |
| `p2p.PEER_INBOUND_INFLIGHT_BYTES` | **16 MiB** | one node key's share (one maximum session frame) |
| `p2p.NODE_INBOUND_MEMORY_BOUND` | **192 MiB** | the stated aggregate RSS bound the test asserts (3x the byte budget: N-11 measured an accepted 16 MiB message at 2.05x its frame, so 3x is above any measured peak with margin) |

### 1.2 Mechanism

`p2p.InboundByteBudget` is a reservation, not a rate:

* `Session.receive` reads the 4-byte length prefix, validates it against
  `MAX_SESSION_MESSAGE`, and **reserves** that declared length — BEFORE reading one payload
  byte. A reservation that does not fit (node-wide or per-identity) raises a **retryable**
  `PeerError`; the connection is refused and closed. It is deliberately not a
  `PeerViolation`, so it is never score evidence: the node-wide budget can be full because of
  *other* peers.
* The reservation is held through the read, the AEAD check, the decode **and the handler**,
  and released by `p2p.Server` only after the reply to that message has been sent
  (`Session.release_received`). It therefore covers the bytes, the decrypted copy and the
  decoded object graph — the three stages N-11 bounded per message.
* The declared length is the right quantity to charge: the peer chose it, the buffer this read
  will allocate is exactly it, and a peer that declares a lot then stalls is bounded by the
  same number.
* The per-identity share (16 MiB) means one key — one compromised key, one buggy node — cannot
  reserve the whole 64 MiB and starve every other peer. An honest peer can still send the
  largest legal message (a checkpoint is 8 MiB; a `data` reply is ≤ 4 MiB of bodies).

Not covered by this budget, because they are bounded elsewhere: the handshake phase
(≤ `HANDSHAKE_MAX` = 8 KiB per connection, and the connection caps bound the count), the
verification queue's retained items (N-11 charged those by real encoded size against a 16 MiB
queue bound), and outbound replies (bounded by protocol caps and the N-8 serving budget).

### 1.3 The evidence: a real attack, a real RSS reading

`experiments/n7_adversarial.py` starts a real node with a real listener in a **child process**
(so the measurement is the node's own memory, not the attacker's), opens **64 real hybrid
handshakes** with **64 distinct identities**, and has every connection send a length prefix
declaring a maximum-size frame (`MAX_SESSION_MESSAGE` = 16 MiB), then send 15 MiB of it and
stall. The node cannot decrypt anything, so the RSS is the buffered bytes: exactly the memory
N-11's per-message bound does not aggregate. The parent samples the child's RSS every 2 ms
(`RssSampler`, the N-11 measurement helper). The child's own live counters report the budget.

| | guarded (shipped) | control (budget disabled) |
|---|---:|---:|
| connections that completed the handshake | 64 | 64 |
| frames admitted (declared 16 MiB each) | **4** | 64 |
| frames refused at the budget | **60** | 0 |
| bytes the node had charged in flight (peak) | **64.0 MiB** = `NODE_INBOUND_INFLIGHT_BYTES` | **1,024 MiB** = 64 x 16 MiB |
| **measured peak RSS delta** | **66.95 MiB** (runs: 66.95–71.76) | **~303–311 MiB** (4 MiB partial per connection) |
| bytes still charged after the sockets close | **0** | 0 |
| honest `hello` served after the attack | **yes** | yes |

The control is the same attack without the guard: all 64 connections are admitted and their
buffers are held simultaneously. It is the difference between "the allocation is bounded" and
"the allocation happens to be small in this run". The guarded figure is **~2.8x below the
stated 192 MiB aggregate bound** (and the theoretical unguarded aggregate at full sends is
64 x 16 MiB = **1 GiB**, which is what the budget refuses to let a peer reach). The committed
result file for this run has the guarded peak at **66.95 MiB** (repeat runs 67.0–71.8 MiB) and
the control at **~303–311 MiB**.

`tests/test_testnet_peer_scoring.py::test_the_aggregate_inbound_memory_is_bounded_by_the_stated_number`
runs the guarded measurement and asserts the admitted count (`NODE_INBOUND_INFLIGHT_BYTES //
MAX_SESSION_MESSAGE` = 4), the charged peak, the RSS bound, release-to-zero and recovery. The
control lives in the experiment, not the test, exactly like N-11's "before" measurements.

**Residual cost, stated: not hidden.** A peer can hold its share of the inbound budget for up
to the listener's 120 s socket timeout by declaring a frame and stalling, which can refuse
*new* inbound frames while it does. That is a bounded, transient availability trade
(memory is still bounded; the charge cannot exceed 64 MiB), and the connection caps plus the
per-identity share mean it cannot be done by one key for the whole budget. Removing the stall
trade entirely needs a per-frame read deadline, which is a transport change and was not
shipped.

---

## 2. Connection limits, and what each prevents

All three are enforced by `p2p.Server`; the shipped listener (`Node.serve`, and `app.py` via
the same defaults) passes all three.

| limit | value | where enforced | what it prevents |
|---|---:|---|---|
| total inbound (`node.MAX_PEER_CONNECTIONS`) | **64** | at accept, before any byte is read | one thread + one socket per connection with no cap (AUDIT-3 H-2): 64 silent peers cannot grow the process unboundedly |
| per node key (`p2p.INBOUND_MAX_PER_IDENTITY`) | **4** | inside `handshake_server`, after the hello's identity is parsed and BEFORE this node encapsulates or signs | an attacker with **one key taking every slot**: it can hold at most 1/16 of the connection table, and an honest peer always has a slot beyond the attacker's four |
| per network prefix (`p2p.INBOUND_MAX_PER_PREFIX`) | **8** | at accept, before any byte is read, using the N-6 `address_bucket` (/16 IPv4, /32 IPv6) | an attacker with **many keys in one hosting prefix**: a 64-identity flood from one /16 is cut from 64 connections to 8, using the same prefix granularity the eclipse defence already trusts |

The identity cap is checked after the hello identity is parsed but before the KEM/signing work,
so the cost of refusing an over-cap identity is one 8 KiB frame read. It cannot be spoofed: a
claimed key that has not proved possession (see §3) does not consume an identity slot.

**Measured** (`experiments/n7_adversarial.py`, `connection_limits`): 64 concurrent connections
with 64 distinct identities, all from the loopback /16:

| | shipped caps | control (per-prefix cap disabled) |
|---|---:|---:|
| handshakes accepted | **8** (`refused_prefix` = 56) | **64** |
| connections refused/closed | **56** | 0 |
| honest `hello` while every slot is full | refused (same /16 — see the trade below) | refused (total cap full) |
| honest `hello` after the flood releases its slots | **served** | served |

The per-identity cap is measured by the test file (`max_per_identity=2`: third session from
the same key refused with `refused_identity == 1`; closing one releases the slot and the key
may reconnect). Both bounds are concurrency limits, not lockouts: a released slot is reusable,
and the listener returns to serving as soon as the flood's sockets close.

**The trade, stated.** The per-prefix rule can refuse an honest peer that shares a prefix with
an attacker while that prefix's eight slots are occupied (the loopback measurement shows
exactly this: the "honest hello while full" is refused because it is in the same /16). That is
a denial of service *within one prefix*; it cannot deny peers **outside** that prefix, which
is the property that matters — without the rule, one prefix takes all 64 slots and honest
peers everywhere are denied. On a real network the natural fix is operator allowlisting
(`RADIX_P2P_ALLOWED_KEYS`), which is checked before the caps.

---

## 3. Peer scoring: the rules, and who controls the evidence

The score is kept by `p2p.PeerScoring` (in memory, bounded to `PEER_SCORES_MAX` = 1,024
identities, oldest-updated evicted first), keyed by the **proved 32-byte Ed25519 node key** —
the identity the handshake proves, not an address, not a connection. Only an authenticated
identity can be scored: `p2p.Server` charges `frame` events after the handshake completed, and
`Node.handle_p2p` charges `message`/`budget` events for a peer-supplied `peer` argument that
`p2p.Server` fills from `session.peer_identity`. `p2p.PeerScoring.record` ignores anything that
is not a 32-byte key, so a direct in-process `handle_p2p(message)` (peer `None`) can never ban
"unknown".

| rule | points each | what triggers it | who controls the evidence | can an attacker use it against an honest peer? |
|---|---:|---|---|---|
| `frame` | **20** | an **authenticated** frame (AEAD tag verified) whose plaintext violates the protocol: unparseable JSON, invalid UTF-8, a decode-token flood, a message with no type, a handshake frame on an established session | the peer's own session key: the tag verified, so only the peer (or a holder of its session keys) could have produced the plaintext. A third party cannot inject it | **No.** The only way a victim's *authenticated* plaintext is bad is a bug in the victim or a genuine protocol violation — which is why it takes repeated events, with decay, not one |
| `message` | **10** | a well-sealed message whose own FIELDS violate the protocol: over-limit inventory/`getdata`/`getheaders` lists, non-hex or wrong-length ids, a block hash that does not match the body that arrived with it, a block body that does not decode, an unknown message type | the message's own contents, inside a frame only the peer could seal | **No.** Same argument as `frame` |
| `budget` | **2** | the peer exhausted its **own per-peer** verification budget share | only the peer's own messages consume its own per-peer bucket | **No.** A player cannot spend another identity's share |

**Refused but deliberately NOT scored: the pre-authentication violations.** An over-limit
length prefix, a replay/reordered sequence number, a bad AEAD tag and the v3-cleartext preface
are all detected *before* authentication. An on-path attacker (or a corrupted TCP stream) can
produce those bytes without the victim's session key, so scoring them would give an attacker a
way to get a victim banned. They are refused, the session is closed, and nothing is charged.
`tests/test_testnet_peer_scoring.py::test_a_bad_tag_is_refused_but_is_not_ban_evidence` pins
exactly that (six injected bad-tag frames: zero score, zero ban, the identity still welcome).

Decay and threshold: **100 points, decay 0.1 points/s**. Worked examples:

* one malformed frame (20 points) is entirely gone after 200 s of good behaviour — the
  "network glitch / broken peer, not hostile peer" requirement;
* 5 `frame` events inside ~100 s reach 100 → ban (each bad frame normally also ends that
  session, so this is a peer that keeps reconnecting with a broken implementation);
* 10 `message` events inside the window → ban; the measured end-to-end run banned after
  **10** malformed messages from one identity;
* 50 `budget` refusals in a 500 s window → ban (a peer that persistently ignores its own
  share); a single throttled burst never gets close.

The score of a banned peer is reset when the ban is recorded (it starts clean if it returns
after the ban expires), and the table is bounded so presenting many identities cannot turn the
scoreboard into a memory leak. Scores are **not** persisted (only bans are): a restart forgets
sub-threshold evidence. Stated trade: persisting per-event state would be a disk write per
event for a cache, and the consequence of forgetting is only that the peer must misbehave
again.

### 3.1 What is deliberately NOT scored — and why each would be an attack

| not scored | why it would be a censorship primitive |
|---|---|
| **consensus / policy refusals**: "does not follow our tip", "invalid proof", "double spend", "already in the mempool", "anchored to a different block", fork refusals | An honest peer on a competing fork, a partitioned view, or with a different mempool policy sends exactly these. An attacker who controls our view of the chain — or simply a network partition — would get honest majority peers banned. A partition would become self-amplifying. Tested: `test_a_consensus_refusal_is_not_ban_evidence` pushes a PoW-valid block that does not extend our tip and asserts zero score. |
| **node-wide budget refusals, full-queue refusals** | These are caused by *other* peers' load as much as by this peer's. Scoring them would let an attacker flood the node globally and have honest peers banned by the resulting refusals. N-8 still disconnects a peer on a 16-refusal streak (a liveness choice), but that streak is not ban evidence. Tested: `test_only_a_peers_own_budget_exhaustion_is_scored`. |
| **anything before identity possession is proved** | The handshake hello carries a *claimed* key; the `p2p.finish` signature proves possession. Scoring or banning on the claim would let anyone claim a victim's key, send garbage, and have the victim refused. `handshake_server` may refuse a claimed identity (that is the ban check, before signing) but NEVER scores it; all score is charged only after the handshake completed. Tested: `test_a_claimed_identity_is_not_scored_before_possession_is_proved`. |
| address / prefix reputation, "connected to an attacker", relay silence, connection churn | The evidence is not the peer's own authenticated behaviour: addresses can be NATed/shared/spoofed, silence may be a slow node, churn can be a restart loop. A prefix-level rule already exists for *slots* (§2); it must not become a ban. |

One known gap, stated rather than hidden: a malformed **transaction body** is not scored,
because the decode happens inside the verification worker and separating "the payload does not
decode" from "the chain's policy rejects it" would require a change in `radix_testnet/chain.py`,
which is outside N-7's write scope. The cost of that gap is bounded by N-8's verification
budget (a peer cannot make the node decode unbounded bodies) and the peer is disconnected on
the refusal streak; it is not a memory or CPU hole.

---

## 4. The ban mechanism and its duration

`p2p.BanStore` persists bans to `<data-dir>/bans.json`:

```
{"version": 1, "updated_at": <unix>, "bans": [
  {"identity": "<64 hex>", "banned_at": <unix>, "until": <unix>,
   "score": <points>, "reason": "<bounded text>"}, ...]}
```

| property | value |
|---|---|
| key | the proved Ed25519 node key (hex) — reconnecting from another port/address/ISP does not lift a ban |
| duration | **`p2p.PEER_BAN_SECONDS` = 3,600 s (1 hour)**; a second offence extends `until`, never shortens |
| persistence | **atomically written** (`os.replace`) on every ban/unban, **loaded on `Node` startup**, expired entries dropped on load and on report |
| capacity | **1,024 identities**; when full of live bans, the soonest-expiring is evicted (counted in `report()["evicted"]`) |
| corruption | a corrupt/unreadable `bans.json` is **logged and ignored** and replaced on the next save — a cache of decisions must not brick a node; only local disk access can corrupt it, no remote peer can |
| override | `Node.clear_peer_ban(identity)` lifts and persists; `status()["p2p"]["bans"]` shows active bans, remaining time, reason, and capacity |
| scope | **local policy only.** A ban is not gossiped and not signed into consensus; a banned peer can still connect to other nodes. A network-wide list would be a trust and censorship surface this item does not open. |

**Enforcement points** (each stated because a ban that is only checked in one place is not a
ban):

1. **Handshake, before signing.** `handshake_server(..., allow_identity=...)` calls
   `Node.peer_identity_allowed` right after the hello's identity is parsed (and after the
   allowlist), **before** ephemerals, ML-KEM encapsulation or any signature. A banned peer gets
   the existing unsigned cleartext `p2p.refused` frame with the ban reason and remaining time.
   Cost to the node: one 8 KiB frame read and a dictionary lookup.
2. **Established session.** `Node.allow_peer_message` checks the ban before each message, so a
   session that was established before the ban (or a concurrent connection) is closed at the
   next frame.
3. **The moment of the ban.** The event that crosses the threshold raises `p2p.PeerAbuse`, which
   the listener answers with one last encrypted refusal and closes; the next handshake is
   refused by (1).

---

## 5. Protocol: no version bump

N-7 changes **no framing, no handshake and no message type**. A banned or over-cap peer
receives the existing `p2p.refused` (pre-handshake) or encrypted `p2p.refused`/`error` frames;
the only wire-visible difference is the reason string. The policy hook `allow_identity` is a
server-side argument to `handshake_server`, not a wire field. Therefore `p2p.PROTOCOL_VERSION`
stays **5** and no peer is invalidated.

Note for anyone touching version numbers: `radix_testnet/chain.py`'s `PROTOCOL_VERSION` is a
**different constant** (the block header version) and is not involved here. N-7 does not touch
it.

---

## 6. Deliberately not shipped

Each of these was considered and rejected as a net negative, not omitted for time:

1. **Scoring consensus/policy refusals, or node-wide refusals** — §3.1; the fork/partition trap.
2. **Scoring or banning a claimed-but-unproved identity** — spoofing → censorship.
3. **Shared, gossiped or signed ban lists** — they turn every peer into a censor for every
   other peer, are trivially poisoned, and have no consensus rule that makes a ban checkable
   by a third party.
4. **IP-address or prefix bans** — spoofable/NATed/shared; the prefix is used only to bound
   *concurrent slots*, where a false positive costs a slot, not service permanently.
5. **Permanent bans** — a buggy peer or a bad deployment should recover; the fixed hour plus
   re-offence extension gives repeat offenders a long exclusion without an irreversible state
   an operator has to clean up.
6. **Proof-of-work / stake to make identity cheap-to-ban-proof** — banning is best-effort
   identity consequence, not Sybil resistance; a fresh key starts at zero. The connection
   caps are what bound a Sybil's resource use. This is stated as a limit rather than papered
   over with a ban rule that does not actually impose a cost.
7. **A per-frame read deadline to remove the inbound-budget stall trade** — a transport change;
   recorded as a residual in §1.3.

---

## 7. Residual risks and limits, stated

* **Bans are evadable with a new key.** They are consequences for an identity, not a
  Sybil-proof barrier. A new 32-byte Ed25519 key starts at score 0 and must misbehave again to
  be banned. The connection limits (total/identity/prefix) bound what any number of keys can
  hold at once; they do not bound how many identities exist.
* **A hostile identity can hold the inbound byte budget for one socket timeout** (120 s) and
  refuse new inbound frames meanwhile — bounded memory, transient availability cost (§1.3).
* **Prefix-cap collateral.** Honest peers sharing an attacker's /16 or /32 can be refused while
  that prefix's eight slots are full. They are not banned and are served as soon as a slot
  frees; operator allowlisting is the override (§2).
* **Score-table eviction is a (bounded) evasion path.** Cycling more than 1,024 identities
  evicts the oldest scores; each new identity must misbehave again, and every handshake is
  real work for the attacker too. Ban entries themselves are capacity-bounded and evict
  soonest-expiring, so a flood of bans cannot be a memory leak.
* **Score state is in memory; only bans persist.** A restart forgets sub-threshold evidence.
* **Ban reasons are peer-influenced text** (truncated to 200 characters, escaped by the JSON
  logger); they are never executed and never used as keys.
* **The operator override is a `Node` method, not an HTTP/RPC route.**
  `Node.clear_peer_ban(identity)` lifts a ban and persists the lift; exposing it over the
  unauthenticated loopback API would add a state-changing route that the A-2 review would have
  to weigh, and the authenticated RPC surface is a separate contract. That decision was left
  to the RPC item rather than taken here.
* **The RSS measurement is a point-in-time number**, as N-11's was: it reports a measured peak
  on the reference machine, and the stated bound (3x the byte budget) is deliberately above it
  so the test asserts a bound rather than a regression pin.

---

## 8. Test map and reproducing

`tests/test_testnet_peer_scoring.py` (17 tests, ~8 s under `-n auto`):

* **the done-when:** a real listener, a real peer banned after repeated malformed messages, its
  next handshake refused by name, `bans.json` written, and an honest peer served in the same
  run; a single malformed frame scores but does not ban, and the decay forgives it; a ban
  reached on one open session also refuses the peer's other open session (the ban is checked
  per message, not only per handshake);
* **the transport rule:** authenticated-but-unparseable frames are scored (`violations`
  counter) and repeated ones ban; pre-authentication violations (bad tag, replay, over-limit
  prefix) are refused but never scored, because an on-path attacker could manufacture them;
* **persistence and duration:** a ban survives a `Node` restart, expires after the stated
  seconds, is liftable, is capacity-bounded, and a corrupt file is ignored and replaced;
* **the trap:** a spoofed claimed identity is never scored and the victim still connects; a
  PoW-valid competing-fork block earns zero score; only a peer's OWN budget exhaustion is
  scored;
* **connection limits:** one identity gets `INBOUND_MAX_PER_IDENTITY` slots (and a released
  slot is reusable); one prefix gets `INBOUND_MAX_PER_PREFIX` slots from a 9-identity flood;
  the shipped numbers are the ones reported in `status()`;
* **the aggregate bound:** the child-process RSS measurement (§1.3) asserts admitted = 4,
  charged peak ≤ 64 MiB, measured RSS ≤ 192 MiB, charge returns to zero, and the node recovers;
* **visibility:** `status()["p2p"]` exposes the limits, the scoring rule table, the bans and
  the live inbound budget.

```bash
# the tests (~8 s under -n auto)
python -m pytest tests/test_testnet_peer_scoring.py -q

# the evidence (~10 s; writes experiments/n7-results/peer-scoring.json)
python experiments/n7_adversarial.py --json

# the aggregate bound alone, with the measured MiB printed
python -m pytest tests/test_testnet_peer_scoring.py -q -s -n 0 \
    -k test_the_aggregate_inbound_memory_is_bounded_by_the_stated_number
```

Related suites re-run for N-7 (unchanged behaviour except where stated):
`test_testnet_p2p.py`, `test_testnet_listener.py`, `test_testnet_peer_dos.py`,
`test_testnet_transport_encryption.py`, `test_testnet_peer_identity.py`,
`test_testnet_pq_transport.py`, `test_testnet_dos_hardening.py`,
`test_testnet_discovery.py`, `test_testnet_gossip.py`, `test_chaos.py`,
`test_n11_memory_bounds.py`, `test_testnet_relay.py`, `test_testnet_two_nodes.py`.

Files:

| file | contents |
|---|---|
| `radix_testnet/p2p.py` | `InboundByteBudget`, `BanStore`, `PeerScoring`, `PeerViolation`, `Session` reservation + release, `handshake_server(allow_identity=)`, `Server` connection caps and scoring hooks |
| `radix_testnet/node.py` | `ban_store` / `peer_scoring` / `inbound_budget`, `note_peer_violation`, `peer_identity_allowed`, `clear_peer_ban`, shape/budget scoring sites, `status()` fields, `serve()` wiring |
| `tests/test_testnet_peer_scoring.py` | the 15 tests above |
| `experiments/n7_adversarial.py` | the aggregate RSS attack (+ control), the connection-flood measurement, the ban lifecycle, the decay arithmetic |
| `experiments/n7-results/peer-scoring.json` | every raw figure, the machine report, module SHA-256s, and the bounds |
