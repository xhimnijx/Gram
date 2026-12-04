# Confidential V2 — fork plan

> **Status: design specification for a hard fork; nothing is implemented, activated, reviewed or claimed.**
> The 2026-12-04 independent review
> ([`docs/AUDITS/2026-12-04-confidential-v2-design-review.md`](AUDITS/2026-12-04-confidential-v2-design-review.md))
> left V2 **unproven** and recorded ten Scope-F findings (F1–F10). This is workstream E (fork, PLAN C-23/C-31) and
> corrects the fork bullet of
> [`docs/CONFIDENTIAL-V2-DESIGN.md`](CONFIDENTIAL-V2-DESIGN.md) §7 where the two disagree (review F9/F10). D15 sets the
> bar: **no V2 protocol change is activated and no confidentiality claim is made until the soundness argument is
> written and independently reviewed.** That bar is not met today, so nothing below is scheduled.
>
> **Round-2 review (2026-12-04, M1/M3).** The second independent review verified the round-1 fork-plan fixes and left two
> residuals, both applied here: the claim that "V1 already retains every note" is corrected (§4 item 1 — V1 stores
> `(key, value)`, and same-`(key, value)` outputs overwrite each other, W-2), and the same-block/coinbase key-collision
> cases get fixtures (§5, M1). A10/range-all-four is now a recorded mandate, not an option (§7 item 6).

## 0. What the fork is, and what it is not

V2 is a **hard fork**, not an upgrade: protocol version 4 (from 3), envelope version 7 (from 6), a new genesis
identity and a new state schema, with no migration and old notes unspendable on the new chain. That follows from
[`docs/FORK-POLICY.md`](FORK-POLICY.md) §1: the protocol version is the first header field, so every block hash
including genesis changes. Old nodes refuse version-4 blocks by the numeric range; V2 nodes MUST refuse version-3
blocks **by name** through `RETIRED_PROTOCOL_VERSIONS` and version-6 envelopes through `RETIRED_ENVELOPES`. There is
no on-chain signalling or height activation (FORK-POLICY §3), and no dual-accept window.

It is not a rollback: V1 and V2 are different chain identities, and a V2 build uses a separate data directory and
refuses a V1 genesis (the `RADIX_EXPECTED_GENESIS_HASH` startup check already refuses a mismatched block zero).

## 1. Activation gate and the activation record (review F10)

**What exists.** `radix_testnet/chain.py` has `ACTIVATIONS: dict[str, int] = {"stealth-output": 1}` and
`is_active(feature, height)` returning `height >= ACTIVATIONS[feature]`; unknown features are inactive. It is a
feature-to-height map: it cannot hold a citation, digest, signature or "review passed" flag, and no code path reads a
review. The design sentence that `ACTIVATIONS["confidential-v2"]` "refuses unless an activation record cites the D15
review" therefore **has no mechanism and is withdrawn**. What gates V2 is build identity: the protocol/envelope
constants with their retired-version refusals, the genesis identity check, and the per-network magic (§2) — none of
which can consult a review either.

**Proposed record.** Do not overload `ACTIVATIONS`. Add one release artefact,
`docs/vectors/activation-confidential-v2.json`, with a fixed schema:

```
record "confidential-v2-activation"  record_version 1  feature "confidential-v2"  kind "hard-fork"
protocol_version 4  min_protocol_version 4  envelope_version 7
networks [{network, network_magic, genesis_hash}, ...]
review {path, sha256, outcome, date}   decision {id: "D15", path, sha256}
status "blocked" | "runnable"          owner_signature null | "<signature or commit reference>"
```

A preflight (`scripts/fork_preflight.py`, or a V2-build startup check) recomputes the review and decision digests and
refuses to start unless status is `runnable`, outcome `passed` and the signature is non-empty. **A record can
encode:** versions, network identities, genesis hashes, review/decision digests, status and signature. **It cannot
encode:** a consensus rule (no block or transaction field would carry it), enforcement against a builder, or a review
that did not happen; it is a release gate and audit trail, not a chain rule, and the "apply-time enforcement" claim is
withdrawn. Cost: one file and one preflight; no consensus cost. Owner decision (§7 item 1).

## 2. Network identity: per-network magics (review F10)

The design names one magic, `radix-testnet-v2`; V1's convention is a family. `NETWORK_MAGIC` is a compile-time
constant and `scripts/genesis.py` maps `testnet`/`devnet`/`stagenet`/`mainnet` to `radix-<network>-v1`. The genesis
hash does not commit to the network name or magic
([`docs/GENESIS-HASH.md`](GENESIS-HASH.md) pairs the published hash with its magic), so the magic is the only network
identity inside a signed message.

V2 must keep the family: `radix-{network}-v2`, one compile-time value per build, testnet using
`b"radix-testnet-v2"`; seed domain `radix-{network}-genesis-v2`; every network publishes its own
`(genesis hash, magic)` pair. One shared V2 magic would let devnet and testnet builds sign identical messages and
derive identical reward openings, defeating the replay protection the magic exists for. Consensus cost: none; signed
messages, genesis and vectors differ per network.

## 3. Reward-note derivation must bind the branch (review F10)

MINT-2 as first drafted derived the reward opening from `(domain, magic, u64le(h), encode(K))` only, so on one network
two branches at the same `(h, K, R)` derive the **same reward coin**. That is not a double mint on a single chain, but
the coin is chain-agnostic: no branch identity enters it, a reorg leaves an identical coin, a wallet scanning two
branches sees one coin, and cross-branch tooling must not trust coin identity. With a shared magic the same holds
across networks.

**Exact addition.** Append the parent block hash:

```
parent_hash = SHA256(header of block h-1)      # the containing block's `previous` field
rho = Gaussian-to-ring-element(
    SHAKE256(b"radix/cb/v2" || NETWORK_MAGIC_v2 || u64le(h) || encode(K) || parent_hash) )
```

The parent hash is fixed before block `h` is built and is in the header; block `h`'s own hash is not an input, so
there is no circularity — which is why the containing block's hash cannot be the binding. A pre-block anchor would
also work; the parent hash is preferred because it needs no extra state and distinguishes branches with identical
ledgers (a different nonce is enough).

**Consensus cost.** One extra 32-byte SHAKE256 input: no wire field, no extra proof or state, and the parent hash is
already computed for chain linkage. It changes every reward coin `C`, hence every V2 state root and block hash — which
the fork changes anyway — and requires a two-branch fixture (same `(h, K, R)`, different parents ⇒ different `C`) and a
determinism fixture (same parent ⇒ same `C`). **Residual:** two competing children of the *same* parent with identical
`(K, R)` still derive the same coin; only one branch survives, and this is not a second value claim. The formula in
[`docs/CONFIDENTIAL-V2-MINT.md`](CONFIDENTIAL-V2-MINT.md) §1.2 carries the amendment.

## 4. State root and note-record completeness (review F9)

Committing `(P, C, hint)` and recomputing coins at apply time is right but incomplete. The V2 state root replaces
`Chain.state_root` (today V1's unspent `(key, value)` notes plus spent tags, under
[`docs/HEADER-COMMITMENTS.md`](HEADER-COMMITMENTS.md) §2) and must commit:

1. **All notes ever created** — `(id, P, C, hint)`, not only the unspent set: the unfiltered ring draws from the whole
   eligible history, "never had a note, ever" (review F5) is a predicate over history, and the same-block uniqueness
   rule needs the notes created earlier in the block (review M1; [MINT-3](CONFIDENTIAL-V2-MINT.md)). **V1 is not a
   precedent for this set, and this plan no longer says it is.** V1's `outputs` map does not prune spent entries, but
   it stores V1's public `(key, value)` — not a note record: no id, no `C`, no hint — and two outputs with the same
   `(key, value)` share an `output_id` and the later overwrites the earlier, the W-2 note-identity defect
   (`radix_testnet/chain.py:1440–1444`). V1 therefore does neither of the things V2 needs: it does not retain every
   note, and it does not store what a note is in V2. The **13,824 B is the V2 record size** (2,048 key + 9,728 coin +
   ≤2,048 hint), not V1's per-entry cost. V2 MUST write, retain and commit its own all-notes set; ledgers and
   checkpoints MUST NOT prune it (round-2 M3/S4).
2. **Spent tags**, for spend-once and replay, as today.
3. **Eligibility**, so decoy selection and maturity are checked against committed state, not a node's private view:
   the reward-maturity map (a reward's key is ring-ineligible until `COINBASE_MATURITY`), the never-used-key
   predicate (derived from set 1), and burned/unspendable flags (the genesis allocation's key has no secret).
   Eligibility is a deterministic predicate over the committed sets at a height; the ring anchor roots the eligible
   coin heads/messages a spend names.
4. **Public supply terms** — `genesis`, `minted`, `treasury`, `burned` — so the supply identity
   (`docs/CONFIDENTIAL-V2-MINT.md` §3.3) is committed and no header can sit over different counters. A green
   `total_supply` is still not a soundness check.

**Canonical 19-component encoding.** `C = (t_0, u)` is 18 + 1 = 19 ring elements × 512 B = 9,728 B. Encode in fixed
order — `t_0[0] … t_0[17]` in `B_c` row order, then `u` — each element in canonical ring encoding (4-byte little-endian
coefficients below `q`; wrong length or non-canonical input is refused). `P` is 4 × 512 = 2,048 B; `hint` is at most
2,048 B behind a `u16` length prefix. The note-id preimage in
[`docs/CONFIDENTIAL-V2-DESIGN.md`](CONFIDENTIAL-V2-DESIGN.md) §2 already pins
`u16(2048) || P || u16(9728) || C || u16(len) || hint`. All four go under one sorted-set Merkle root
([`docs/HEADER-COMMITMENTS.md`](HEADER-COMMITMENTS.md) §1–§2 construction), and `STATE_VERSION` must bump from 10. The
incremental root (PLAN S-1) must land before a real ledger; a rebuilt root is a format change, not a drop-in.

## 5. Vector and fixture plan

**Fixtures** are hand-written records with expected bytes, reviewed before code cites them: an empty-coinbase block; a
coinbase block with fees; the two-branch reward derivation of §3; the 19-component `C` encoding plus a non-canonical
refusal; the all-notes/eligibility/supply state-root leaves; a second-note-to-a-spent-key refusal; and, for the
same-block uniqueness rule (review M1), a second output to a key inside one transaction, a block where two
transactions pay one key, and a coinbase reward key equal to an output key of its own block. Each same-block fixture
carries the **parent-state control**: the key is fresh at the anchor, so a pre-block check passes and only the staged
apply-time check refuses it; each needs an executable negative and a mutation proof ([MINT](CONFIDENTIAL-V2-MINT.md)
§7 item 7). **Generated
vectors** are `docs/vectors/consensus-v2.json` from a generator in the style of `experiments/consensus_vectors.py`,
replayed by a test: V2 genesis per network, header layout v4, envelope v7 encode/decode with v6 refused by name,
signed messages under each magic, the state root, reward coins with parent binding, the minted/treasury/burned
identity including empty-coinbase and tail cases, the `CONFIDENTIAL-V2-MINT.md` §4.3 W1–W3 shape refusals, and
fork-choice/replay cases. The
generator is not the specification: a green vector run means code and record agree. The genesis
publication follows [`docs/GENESIS-HASH.md`](GENESIS-HASH.md) — new current entry, superseded V1 entry,
`scripts/genesis.py` v2 derivation, extended independent re-derivation in `scripts/verify_genesis.py` — with no
third-party reproduction claimed.

## 6. Rollback

Before activation: delete the unpublished genesis/activation record and revert the build; V1's chain and data
directory are untouched because the identities are disjoint. A published genesis hash is never edited to match a
node — it is superseded by a record entry, as D13 and P0-1b did. After activation on a value-bearing network there is
**no rollback** ([`docs/FORK-POLICY.md`](FORK-POLICY.md) §5.3); value reconciliation, compensation and a second
auditor do not exist, and a second re-genesis under the same V2 name is forbidden (it must identify one protocol
version + genesis + magic). The abort condition is the review gate: while the review says unproven, V2 does not
activate and V1 remains the shipped protocol.

## 7. What remains an owner decision

1. The activation record: adopt the §1 JSON plus preflight (recommended) or drop the recorded gate; schema and
   signature requirement are the owner's call.
2. Which networks get records (names, seeds, published hashes).
3. The parent-hash reward binding of §3 — a consensus change relative to MINT-2 as first drafted.
4. All-notes retention, the eligibility/supply roots and the state-root cost of §4; sequencing S-1 before launch.
5. Shape and caps: 2-in/2-out versus 3-in/2-out, `MAX_PROOF_BYTES` at least 262,144, `MAX_BLOCK_BYTES`,
   `MAX_TRANSACTIONS` (review G5); protocol/envelope/state numbering (4/7/11) before the vectors freeze.
6. A10: prove the range induction. Until it is proved the conservative range-all-four variant is **mandatory**, not an
   option, at +30,720 B (review F8; [DECISIONS](DECISIONS.md) D18).
7. Scheduling and announcement: nothing before the review closes; no announcement channel exists today (X-5). An
   audit of the fork machinery (preflight, vectors, rollback) — the 2026-12-04 review did not cover it.
8. The V2 route and claim level, **D17** (`docs/BLOCKED.md` §5): the owner must choose between route (ii), route (i) as
   an explicitly unclaimed research prototype, or pausing V2. It remains **unsigned/pending**; this plan neither
   decides it nor activates anything while it is open.

## 8. What would falsify this plan

A V2 block accepted under V1 rules or a V1 block under V2 rules (dual-accept window); a reward coin derived
identically on two branches with different parent hashes (binding absent); a valid spend of a note absent from the
all-notes set, or a second note accepted for a key that has ever had one — **including a key first paid earlier in the
same block, a key paid twice by one transaction, or a coinbase reward key colliding with an output (review M1)**; a
state-root mismatch between two implementations; `--check` drift in the V2 vectors; an activation record whose review
digest does not match the review it names, or a build that starts while the record says `blocked`.

**Status: nothing implemented, no code change, no activation scheduled. PLAN C-31's fork clause is specified here;
the review's closure conditions remain open.**
