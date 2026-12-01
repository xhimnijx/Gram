# Finality: weak subjectivity, stated as a policy

**Item:** L-7 of `PLAN.md`. **Date:** 2026-12-01.

## The problem

This chain's fork choice is **most cumulative work**. That rule has no finality of its own: a
sufficiently long competing branch always wins, however old the point it forks from. Two
consequences, both demonstrated by tests:

- A **long-range attack** succeeds. `tests/test_adversarial_consensus.py` builds a 6,000-block
  branch from a shared genesis against an honest 300-block chain and shows the rule accepting it,
  with a work ratio of 3.035 in the attacker's favour.
- A peer can rewrite history a node has already treated as settled.

## The policy

```
FINALITY_DEPTH = 100
finalized_height = max(0, height - FINALITY_DEPTH)
```

A block at or below `finalized_height` is **final for this node**. `Node.sync_from` refuses a
chain whose block at that height differs from our own:

> `that chain conflicts with ours at height N, which is below the finality depth of 100 blocks;
> refusing to reorg past it`

The refusal is an error, not a silent preference: a node that is handed a conflicting long chain
says so rather than quietly adopting or quietly ignoring it.

## What this is, and what it is not

**It is weak subjectivity.** The security rests on a node having obtained its chain from somewhere
trustworthy at some point within the last 100 blocks. After a long absence, a node that resynchronises
from an untrusted peer is trusting that peer's history — the depth window bounds the damage but does
not eliminate it.

**It is not proof-of-work finality**, which does not exist here and is not planned. No amount of
depth makes a block irreversible against an adversary with more work; it only makes the attack
visible and refusable by nodes that stayed in contact.

**It is not a signed checkpoint.** A checkpoint would move the trust from "my own recent history" to
"the key that signed it", which is a governance decision (who signs, how the key rotates, what
happens if it is lost) and is deliberately not taken here.

## The window

100 blocks at a 120-second target interval is about **3.3 hours**. The trade:

- **Shorter** reacts faster to a genuine reorg but leaves less time for an honest node to be
  offline before its history is open to dispute.
- **Longer** is safer for a node returning after a day, and makes an attacker's task no harder —
  it only postpones the point at which the node must trust its source.

3.3 hours is chosen because it exceeds any plausible propagation or partition event on a network
this size, and because it is short enough that an operator who restarts a node after a power cut is
almost never outside it.

## Visible in the RPC

`GET /api/status` reports it, so a client can act on the policy rather than read this document:

```json
"finality": {
  "depth": 100,
  "finalized_height": 42,
  "finalized_hash": "…",
  "policy": "weak subjectivity: a chain conflicting at or below the finalized height is refused. There is no proof-of-work finality; this is a node policy"
}
```

## Open

- The depth is a constant, not a consensus parameter. Making it configurable per network is E-1
  territory.
- A node that has been offline longer than the window and syncs from an untrusted peer inherits that
  peer's history. The mitigation is an operator-supplied checkpoint, which is the governance
  decision above.
