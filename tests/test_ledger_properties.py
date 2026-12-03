"""T-2: property-based ledger invariants -- conservation, no double spend, no inflation,
determinism.

PLAN T-2 asks for randomized property tests with a fixed budget per build. The generator here
is a **deterministic seeded generator** (stdlib ``random.Random``), not ``hypothesis``. That is
a deliberate choice, not a fallback:

* ``hypothesis`` does install from PyPI on this machine (``pip install --dry-run hypothesis``
  resolves ``hypothesis-6.170.27``), but this repository's O-1 gate pins the *whole* test
  closure: ``pyproject.toml``'s ``[test]`` extra must agree with
  ``packaging/requirements/test.lock``, and ``scripts/generate_sbom.py --check`` (run by CI)
  fails when a declared test dependency is missing from that lock. Adding ``hypothesis`` to the
  ``[test]`` extra without re-pinning ``test.lock`` and regenerating ``sbom/`` would leave the
  tree failing its own release gate, and those files are outside this task's write scope.
* A seeded generator also matches the plan's *"fixed budget per build"* wording exactly: the
  seed list and step count are constants, so the same operations run in every build and a
  counterexample is reproducible from the seed alone. There is no discovery-time shrinking
  across runs to explain in a bug report.

The suite exercises the real ledger rules -- ``Chain.submit``, ``Chain.mine``, ``Chain.append``,
``Chain.total_supply``, ``Chain.state_root`` -- with three deliberate harness substitutions,
each named again where it is made:

* the proof verifier is stubbed and the signature codec writes empty blobs, exactly as
  ``tests/test_testnet_chain.py`` and ``tests/test_adversarial_consensus.py`` do. A depth-2
  proof costs about 20 s to build and this suite runs dozens of spends, so real proofs would put
  T-2 alone past the fast gate. The properties asserted here are the ledger's accounting and
  refusal rules, not the prover; the unstubbed real-crypto path is
  ``tests/test_testnet_end_to_end.py`` and ``tests/test_testnet_inflation_regression.py``
  (``slow``). Because the proof is stubbed, keys and tags are cheap synthetic values; the tag is
  still a deterministic function of the note's secret serial, which is the property the real
  tagged protocol has (``ring_signature.tag_of`` depends on the secret alone -- asserted in
  ``test_a_note_has_one_tag_for_every_transaction_it_signs``);
* ``PropertyChain`` mines at ``MAX_TARGET`` so a block costs about one hash attempt instead of
  ~16,000. Difficulty and cumulative work are not what T-2 asserts; they have their own modules.
  The target is still produced by the chain and still verified by ``Chain.append``, so a block
  is not "mined" by bypassing the gate, only at the easiest target the protocol allows;
* the deterministic decoy pool is precomputed once instead of resampled per chain. It is the
  same pool -- ``Chain.__post_init__`` draws it from ``random.Random(1024)`` every time.

The run is bounded by ``BUDGET_SEEDS`` and ``BUDGET_STEPS`` below: the same scripts run on every
build, and a counterexample is reproducible from its seed alone.

The four properties, and where each is asserted:

1. **Conservation** -- ``test_conservation_holds_after_every_operation``. A random script mixes
   spends (one and two inputs), coinbase blocks, empty blocks, treasury accrual, fees paid to
   the miner, and blocks with transactions but *no* coinbase (fees burned). After every
   operation a model of the ledger -- built from the operation log, never read back from the
   chain -- is compared field by field with ``Chain.total_supply()``: ``notes_ever``,
   ``treasury``, ``spent``, ``burned``, ``minted``, ``genesis``, ``circulating`` and
   ``consistent``. The exact note set, spent-tag set, treasury map, per-block transaction
   counts, tip linkage and ``state_root`` commitment are checked too.
2. **No double spend** -- ``test_a_spent_tag_cannot_be_reused`` offers the same tag again in
   later blocks through ``Chain.submit`` after every random spend and asserts refusal with the
   ledger unchanged. ``test_two_spends_with_the_same_tag_cannot_share_a_mempool`` covers two
   conflicting spends waiting for the same block (``pending_tags``), and
   ``test_a_block_that_carries_one_tag_twice_is_refused`` /
   ``test_a_peer_block_reusing_a_spent_tag_is_refused`` cover the consensus path where a peer
   hands over a block that tries it.
3. **No inflation, bounded where it can be** -- P0-1 closed the inflation hole by binding each
   declared input value to a note of that value *inside the verifier* (the value-adjusted ring
   statement, ``radix_core.candidate_b.lattice.value_binding``). This suite runs with the
   verifier stubbed, so it cannot exercise that crypto; the real-crypto regression is
   ``tests/test_testnet_inflation_regression.py`` (``slow``, both backends). What this suite
   asserts instead is the boundary: ``test_a_balanced_spend_is_accepted_and_the_accounting_identity_holds``
   pins that a spend whose declared inputs equal its outputs plus fee is accepted and the
   identity holds, and ``test_the_accounting_identity_alone_cannot_catch_a_forged_input``
   shows that when the verifier is bypassed a balanced forgery still passes every accounting
   check -- which is why the fix had to live in the proof, not in the books. Two further tests
   assert the *chain's* side of the binding from here: it hands the verifier a value-adjusted
   statement, and the real prover refuses to sign a value the ledger does not attribute to the
   note.
4. **Determinism** -- ``test_the_same_script_produces_the_same_ledger`` runs one script twice on
   fresh ``Chain`` objects and compares the full block list, state root, supply report, treasury,
   spent/pending tags and per-block transaction counts; ``test_a_separate_process_produces_the_same_ledger``
   runs the same script in a child interpreter with a different ``PYTHONHASHSEED``;
   ``test_replaying_the_blocks_reproduces_the_ledger`` replays the mined blocks through
   ``Chain.rebuild``, which is the reorg-safe path: replay must land on the same state root and
   supply, or two nodes that saw the same blocks cannot agree.

**Honest limits of what this suite proves.** The verifier is stubbed, so it says nothing about
the proof system; it says a great deal about the accounting and the tag bookkeeping. The
no-inflation property is now enforced *inside the verifier* by P0-1 and is covered by the
real-crypto regression module, not here: this suite's forged-input test deliberately shows that
the accounting identity alone still cannot see a balanced forgery, so a green run here must not
be read as a soundness proof. It does not model concurrency (mempool races between two nodes),
disk persistence, or reorg selection (fork choice is ``tests/test_testnet_fork_choice.py``);
"determinism" here is that replay and a fresh process agree, not that every node implementation
agrees. The random scripts are bounded (see ``BUDGET_*``): a bug that needs more than 14
operations or more than five seeds will not be seen by this build. The model itself is written
from the same specification as the chain, so a misunderstanding shared by both would pass -- the
explicit forged-spend tests exist partly so that gap is visible rather than implied.
"""

from __future__ import annotations

import dataclasses
import json
import os
import pathlib
import random
import subprocess
import sys

import pytest

from radix_core.candidate_b.lattice import ring
from radix_core.candidate_b.lattice import ring_signature as RS
from radix_core.candidate_b.lattice.params import SMILE
from radix_core.candidate_b.lattice.spend import Output

from radix_testnet import chain as C
from radix_testnet import params as P
from radix_testnet.tagged import TaggedSpend

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
TESTS_DIR = pathlib.Path(__file__).resolve().parent

#: The fixed budget. Five scripts of fourteen operations each is the build's whole randomized
#: effort; every seed is run by the conservation and double-spend properties. Determinism needs
#: fewer scripts because each one is executed several times (twice in-process, once by a child
#: interpreter, plus a replay).
BUDGET_SEEDS = (1701, 2803, 3607, 4513, 5501)
BUDGET_STEPS = 14
DETERMINISM_SEEDS = BUDGET_SEEDS[:3]
REPLAY_SEEDS = BUDGET_SEEDS[:2]

MIN_FEE = 1
MAX_FEE = 40
GENESIS_VALUES = (5_000, 4_000, 3_000)

#: One parameter set for the whole module: the chain never mutates it, and a child process
#: deriving it again from the same seed is part of what the cross-process determinism test
#: checks. (Creating it per chain would add ~0.1 s to every test for no extra coverage.)
PARAMETERS = P.parameters()
TAG_ROWS = PARAMETERS.tag_rows

#: The key blocks are mined to. It is deliberately not a spending key: a coinbase reward freezes
#: its key out of the ring pool until maturity (AUDIT-2 M-3), and the scripts are far shorter
#: than ``COINBASE_MATURITY``, so a shared key would remove spendable notes from the pool.
MINER_KEY = tuple(ring.constant(90_001 + row) for row in range(SMILE.matrix_rows))


@pytest.fixture(autouse=True)
def stub_proofs(monkeypatch):
    """Stub the signature codec, as every fast ledger harness in this suite does.

    ``TaggedSpend`` instances are built with ``signatures=(None, ...)``; the stub encoder writes
    an empty blob and the stub decoder returns ``None``, so a transaction survives
    ``submit -> payload -> block -> _apply`` without a real proof. The verifier is stubbed per
    chain by ``fresh_chain``. This is the same seam ``tests/test_testnet_chain.py`` uses; the
    real-crypto path is covered by the ``slow`` tests.
    """
    monkeypatch.setattr(C, "SIGNATURE_ENCODER", lambda signature: b"")
    monkeypatch.setattr(C, "SIGNATURE_DECODER", lambda blob, depth, rows: None)


# --------------------------------------------------------------------------- cheap keys and tags
def synthetic_public(serial: int) -> tuple:
    """A structurally valid public key, distinct for every serial.

    The verifier is stubbed, so a real keypair (``RS.keygen``, ~130 ms each) buys nothing here:
    the chain only ever compares keys and encodes them. Distinct constants make distinct keys,
    which is what the ring-pool and output-id bookkeeping needs.
    """
    return tuple(
        ring.constant(serial * SMILE.matrix_rows + row + 1) for row in range(SMILE.matrix_rows)
    )


def synthetic_tag(serial: int) -> tuple:
    """The tag of the note owned by `serial`.

    The real tag is ``A' s``: a deterministic function of the secret alone, and therefore the
    same for every transaction that spends the note (``ring_signature.tag_of``). This synthetic
    tag keeps that property -- it is derived from the owner's serial and nothing else -- without
    paying for a keygen and a matrix-vector product per note.
    """
    return tuple(ring.constant(serial * TAG_ROWS + row + 1) for row in range(TAG_ROWS))


def encoded_tag(tag: tuple) -> bytes:
    """A tag as the chain's tag sets hold it (``Chain._tag_bytes`` uses the same encoding)."""
    return b"".join(ring.encode(poly) for poly in tag)


def _build_decoy_pool() -> list:
    """The deterministic decoys every ``Chain`` samples in ``__post_init__``.

    ``Chain.__post_init__`` draws them from ``random.Random(1024)``, so they are identical for
    every chain. Building a scratch chain once and sharing a copy of its pool keeps each ledger
    in this module cheap (~0.01 s instead of ~0.6 s) without changing what the pool contains.
    """
    scratch = C.Chain(parameters=PARAMETERS, depth=P.DEPTH, verify=lambda *args, **kwargs: True)
    return list(scratch.pool)


DECOY_POOL = _build_decoy_pool()


class PropertyChain(C.Chain):
    """A ``Chain`` whose only differences are test-harness costs, not ledger rules.

    * the proof verifier is a stub (installed by ``fresh_chain``);
    * the decoy pool is the identical deterministic pool, precomputed;
    * ``next_target`` returns the easiest target the chain ever allows, so a block is mined in
      about one hash attempt instead of ~16,000. This suite asserts the *ledger* invariants --
      accounting, tags, replay -- and difficulty is deliberately another module's job
      (``tests/test_testnet_difficulty.py``, ``tests/test_testnet_consensus_work.py``). Mining at
      a real target costs ~2 s per transaction-bearing block here, because the header commits to
      a 1,024-index ring and every nonce attempt re-serialises it; that would put T-2 past its
      fixed budget for coverage of a rule it does not claim.
    """

    def __init__(self, **kwargs) -> None:
        kwargs.setdefault("pool", list(DECOY_POOL))
        super().__init__(**kwargs)

    def next_target(self) -> int:
        return C.MAX_TARGET


def fresh_chain(allocations: list) -> PropertyChain:
    """A genesis-only chain whose proof verifier is stubbed to accept."""
    chain = PropertyChain(parameters=PARAMETERS, depth=P.DEPTH, verify=lambda *args, **kwargs: True)
    chain.genesis(allocations)
    return chain


@dataclasses.dataclass(frozen=True)
class Note:
    """The model's view of a spendable note: key, value, and the serial that derives its tag."""

    key: tuple
    value: int
    serial: int

    @property
    def tag(self) -> tuple:
        return synthetic_tag(self.serial)

    @property
    def tag_bytes(self) -> bytes:
        return encoded_tag(self.tag)


# --------------------------------------------------------------------------- the ledger model
class Ledger:
    """A chain plus an independent model of what the chain must contain.

    The model is built from the operation log only. It never reads a counter back from the chain
    before asserting it, so an accounting bug cannot hide by "agreeing with itself": the expected
    ``total_supply`` report is assembled from the genesis value, the outputs the script created,
    the declared inputs it spent, the emission schedule, the burned fees and the fees paid to the
    miner.
    """

    def __init__(self, seed: int) -> None:
        self.seed = seed
        self.context = f"seed={seed}, before any operation"
        self.rng = random.Random(f"t2-execute/{seed}")
        self.serial = 0

        genesis_notes = [self._new_note(value) for value in GENESIS_VALUES]
        self.chain = fresh_chain([(note.key, note.value) for note in genesis_notes])
        self.genesis_atoms = sum(note.value for note in genesis_notes)
        self.unspent = list(genesis_notes)
        self.spent_notes: list[Note] = []
        self.spent_tags: set[bytes] = set()
        self.expected_outputs = {
            C.output_id(Output(note.key, note.value)): (note.key, note.value)
            for note in genesis_notes
        }

        self.height = 0
        self.timestamp = self.chain.tip.timestamp
        self.created_atoms = self.genesis_atoms
        self.spent_atoms = 0
        self.burned_atoms = 0
        self.minted = 0
        self.treasury: dict[int, int] = {}
        self.coinbase_blocks = 0
        self.block_transaction_counts: list[int] = []

    # ------------------------------------------------------------------ helpers
    def _expect(self, condition: bool, message: str) -> None:
        assert condition, f"[{self.context}] {message}"

    def _new_note(self, value: int) -> Note:
        self.serial += 1
        return Note(key=synthetic_public(self.serial), value=value, serial=self.serial)

    def _next_timestamp(self) -> int:
        return self.timestamp + C.TARGET_INTERVAL

    def _candidates(self, fee: int) -> list[Note]:
        """Unspent notes that can pay `fee` with something left over."""
        return [note for note in self.unspent if note.value > fee]

    def _expected_supply(self) -> dict:
        treasury = sum(self.treasury.values())
        return {
            "notes_ever": self.created_atoms,
            "treasury": treasury,
            "spent": self.spent_atoms,
            "burned": self.burned_atoms,
            "minted": self.minted,
            "genesis": self.genesis_atoms,
            "circulating": self.created_atoms + treasury - self.spent_atoms,
            "consistent": True,
        }

    def fingerprint(self) -> tuple:
        """Everything a refused operation must leave untouched, leaked pending tags included."""
        chain = self.chain
        return (
            chain.height,
            chain.tip.block_hash(),
            chain.tip.state_root,
            chain.state_root(),
            json.dumps(chain.total_supply(), sort_keys=True),
            frozenset(chain.spent_tags),
            frozenset(chain.pending_tags),
            tuple(sorted(chain.mempool)),
        )

    def expect_refusal(self, action, pattern: str) -> None:
        """Assert `action` raises `ChainError` matching `pattern` and changes nothing."""
        before = self.fingerprint()
        with pytest.raises(C.ChainError, match=pattern):
            action()
        self._expect(
            self.fingerprint() == before,
            f"a refused operation left the ledger changed (pattern {pattern!r})",
        )

    # ------------------------------------------------------------------ invariants
    def check(self) -> None:
        """Assert every invariant, after every operation."""
        chain = self.chain
        self._expect(chain.height == self.height, f"height {chain.height} != model {self.height}")
        self._expect(
            chain.tip.timestamp == self.timestamp,
            f"tip time {chain.tip.timestamp} != model {self.timestamp}",
        )
        self._expect(chain.mempool == {}, "the mempool is not empty between operations")

        report = chain.total_supply()
        expected = self._expected_supply()
        self._expect(report == expected, f"supply report {report} != model {expected}")
        chain.assert_conservation()
        self._expect(report["consistent"] is True, "the conservation identity does not hold")
        lhs = (
            report["notes_ever"] + report["treasury"] + report["burned"] - report["spent"]
        )
        rhs = report["genesis"] + report["minted"]
        self._expect(lhs == rhs, f"created+treasury+burned-spent {lhs} != genesis+minted {rhs}")
        self._expect(
            report["circulating"] == report["genesis"] + report["minted"] - report["burned"],
            "circulating supply is not genesis + minted - burned",
        )

        self._expect(chain.treasury == self.treasury, f"treasury {chain.treasury} != {self.treasury}")
        self._expect(chain.spent_tags == self.spent_tags, "the spent-tag set does not match")
        actual_outputs = {
            identifier: (note.key, note.value) for identifier, note in chain.outputs.items()
        }
        self._expect(
            actual_outputs == self.expected_outputs,
            "the note set does not match the notes the operation log created",
        )
        counts = [len(block.transactions) for block in chain.blocks[1:]]
        self._expect(
            counts == self.block_transaction_counts,
            f"per-block transaction counts {counts} != {self.block_transaction_counts}",
        )
        self._expect(
            len(chain.immature) == self.coinbase_blocks,
            "an immature reward is missing, or a reward matured inside the budget",
        )
        self._expect(
            all(note.key in chain.pool for note in self.unspent),
            "an unspent note's key is not in the ring pool, so it could not be spent",
        )
        if self.height:
            self._expect(
                chain.state_root() == chain.tip.state_root,
                "the tip's state root does not commit to the ledger it produced",
            )
            self._expect(
                chain.tip.previous == chain.blocks[-2].block_hash(),
                "the tip does not link to its parent",
            )

    # ------------------------------------------------------------------ operations
    def _mine(self, spends: list, coinbase: bool) -> None:
        """Mine one block carrying `spends` -- `(spend, children, inputs)` triples."""
        height = self.chain.height + 1
        fees = sum(spend.fee for spend, _children, _inputs in spends)
        self.chain.miner_key = MINER_KEY if coinbase else None
        when = self._next_timestamp()
        block = self.chain.mine(timestamp=when, allow_empty=not spends)
        self._expect(block.height == height, f"mined block height {block.height} != {height}")
        self._expect(
            len(block.transactions) == len(spends),
            f"mined block carries {len(block.transactions)} transactions, script built {len(spends)}",
        )
        self.height = height
        self.timestamp = block.timestamp

        for spend, children, inputs in spends:
            self._expect(spend.balanced, "an accepted spend did not balance")
            self._expect(
                sum(spend.input_values) == sum(note.value for note in inputs),
                "a spend declared more or less than the notes it spends are worth",
            )
            self.spent_atoms += sum(spend.input_values)
            self.created_atoms += sum(child.value for child in children)
            for child in children:
                self.unspent.append(child)
                self.expected_outputs[C.output_id(Output(child.key, child.value))] = (
                    child.key,
                    child.value,
                )
            for note in inputs:
                self.unspent.remove(note)
                self.spent_notes.append(note)
                self.spent_tags.add(note.tag_bytes)

        if coinbase:
            emission = C.emission(height)
            miner_atoms, treasury_atoms = C.split_reward(height)
            total_miner = miner_atoms + fees
            self.minted += emission
            if treasury_atoms:
                self.treasury[height] = treasury_atoms
            self.created_atoms += total_miner
            reward = Output(key=MINER_KEY, value=total_miner)
            self.expected_outputs[C.coinbase_output_id(reward, height)] = (
                MINER_KEY,
                total_miner,
            )
            self.coinbase_blocks += 1
        else:
            # A block with transactions and no coinbase has nowhere to pay the fees. The chain
            # records them as burned; so does the model.
            self.burned_atoms += fees
        self.block_transaction_counts.append(len(spends))

    def build_spend(
        self,
        notes: list[Note],
        fee: int,
        *,
        two_outputs: bool = False,
        anchor: bytes | None = None,
        unbalanced: bool = False,
    ):
        """Build a tagged spend over `notes`; returns ``(spend, indices, children, inputs)``.

        Outputs pay freshly generated keys, so no two notes collide on ``output_id``. Every
        note in the script is its own "wallet" -- the model tracks the serial that derives the
        tag, which is all a spend needs when the prover is stubbed.
        """
        chain = self.chain
        total = sum(note.value for note in notes)
        self._expect(total > fee, f"notes worth {total} cannot pay a fee of {fee}")
        indices = tuple(chain.ring_for(note.key, self.rng) for note in notes)
        rings = tuple(
            tuple(chain.pool[position] for position in ring_indices) for ring_indices in indices
        )
        remaining = total - fee
        if two_outputs and remaining >= 2:
            first = self.rng.randint(1, remaining - 1)
            values = (first, remaining - first)
        else:
            values = (remaining,)
        children = [self._new_note(value) for value in values]
        spend = TaggedSpend(
            anchor=chain.anchor if anchor is None else anchor,
            input_values=tuple(note.value for note in notes),
            rings=rings,
            outputs=tuple(Output(key=child.key, value=child.value) for child in children),
            fee=fee,
            signatures=(None,) * len(notes),
            tags=tuple(note.tag for note in notes),
        )
        if unbalanced:
            # Balanced in shape, off by one atom in value: the only rule that can refuse it is
            # the balance check.
            spend = dataclasses.replace(spend, input_values=(total - 1,))
        return spend, indices, children, list(notes)

    # ------------------------------------------------------------------ scripted operations
    def mine_operation(self, coinbase: bool) -> None:
        self._mine([], coinbase)

    def spend_operation(self, op: dict) -> None:
        candidates = self._candidates(op["fee"])
        count = min(op["inputs"], len(candidates))
        if count == 0:
            return self.mine_operation(op["coinbase"])
        notes = self.rng.sample(candidates, count)
        spend, indices, children, inputs = self.build_spend(
            notes, op["fee"], two_outputs=op["split"]
        )
        self.chain.submit(spend, indices)
        self._mine([(spend, children, inputs)], op["coinbase"])

    def two_spends_operation(self, op: dict) -> None:
        candidates = self._candidates(op["fee"])
        if len(candidates) < 2:
            return self.spend_operation(op)
        built = []
        for note in self.rng.sample(candidates, 2):
            spend, indices, children, inputs = self.build_spend(
                [note], op["fee"], two_outputs=op["split"]
            )
            built.append((spend, indices, children, inputs))
        for spend, indices, _children, _inputs in built:
            self.chain.submit(spend, indices)
        self._mine(
            [(spend, children, inputs) for spend, _indices, children, inputs in built],
            op["coinbase"],
        )

    def double_submit_operation(self, op: dict) -> None:
        """Offer the same transaction twice while it is pending: the second must be refused."""
        candidates = self._candidates(op["fee"])
        if not candidates:
            return self.mine_operation(op["coinbase"])
        spend, indices, children, inputs = self.build_spend(
            [self.rng.choice(candidates)], op["fee"], two_outputs=op["split"]
        )
        self.chain.submit(spend, indices)
        self.expect_refusal(
            lambda: self.chain.submit(spend, indices),
            "double spend: this tag is already pending in the mempool",
        )
        self._mine([(spend, children, inputs)], op["coinbase"])

    def double_spend_operation(self, op: dict) -> None:
        """Offer a fresh transaction over an already-spent note, attached to the current tip."""
        candidates = [note for note in self.spent_notes if note.value > MIN_FEE]
        if not candidates:
            return self.mine_operation(op["coinbase"])
        spend, indices, _children, _inputs = self.build_spend(
            [self.rng.choice(candidates)], MIN_FEE, two_outputs=False
        )
        self.expect_refusal(
            lambda: self.chain.submit(spend, indices),
            "double spend: this tag has already been used",
        )

    def stale_operation(self, op: dict) -> None:
        """Offer a well-formed, unspent, balanced spend anchored to a block that is not the tip."""
        candidates = self._candidates(op["fee"])
        if self.height < 1 or not candidates:
            return self.mine_operation(op["coinbase"])
        # The parent of the tip: a real block hash, one step stale.
        stale_anchor = self.chain.blocks[-2].block_hash()
        spend, indices, _children, _inputs = self.build_spend(
            [self.rng.choice(candidates)],
            op["fee"],
            two_outputs=op["split"],
            anchor=stale_anchor,
        )
        self.expect_refusal(
            lambda: self.chain.submit(spend, indices),
            "anchored to a different block",
        )

    def unbalanced_operation(self, op: dict) -> None:
        """Offer a spend whose declared inputs do not match its outputs plus fee."""
        candidates = self._candidates(op["fee"])
        if not candidates:
            return self.mine_operation(op["coinbase"])
        spend, indices, _children, _inputs = self.build_spend(
            [self.rng.choice(candidates)], op["fee"], unbalanced=True
        )
        self._expect(not spend.balanced, "the unbalanced-spend operation built a balanced spend")
        self.expect_refusal(
            lambda: self.chain.submit(spend, indices),
            "does not balance",
        )

    def assert_reuse_refused(self, note: Note) -> None:
        """Offer `note` again through the public API; its tag must refuse it."""
        spend, indices, _children, _inputs = self.build_spend([note], MIN_FEE)
        self.expect_refusal(
            lambda: self.chain.submit(spend, indices),
            "double spend: this tag has already been used",
        )


#: Operations that actually mine a block. Used for deterministic coinbase/fee-burn coverage.
MINING_SPEND_KINDS = ("spend", "two_spends", "double_submit")
OPERATION_KINDS = (
    "mine",
    "mine",
    "spend",
    "spend",
    "spend",
    "two_spends",
    "double_submit",
    "double_spend",
    "stale",
    "unbalanced",
)


def build_script(seed: int, steps: int = BUDGET_STEPS) -> list[dict]:
    """The random operation script for `seed`. Pure and deterministic.

    The first two steps are pinned to a spend in a coinbase block and a spend in a no-coinbase
    block, so every script exercises both the fee-to-the-miner and the burned-fee paths. Every
    later spending block alternates those two reward paths for the same reason; everything else
    (operation kind, fee, input count, output split) is drawn from the seed.
    """
    rng = random.Random(f"t2-script/{seed}")
    script: list[dict] = []
    mined_spends = 0
    for index in range(steps):
        if index == 0:
            kind, coinbase = "spend", True
            inputs = 2  # guarantees multi-input coverage in every script
        elif index == 1:
            kind, coinbase = "spend", False
            inputs = 1
        else:
            kind = rng.choice(OPERATION_KINDS)
            if kind in MINING_SPEND_KINDS:
                coinbase = mined_spends % 2 == 0
            elif kind == "mine":
                coinbase = rng.random() < 0.6
            else:
                coinbase = rng.random() < 0.5
            inputs = 1 if rng.random() < 0.75 else 2
        if kind in MINING_SPEND_KINDS:
            mined_spends += 1
        script.append(
            {
                "kind": kind,
                "coinbase": coinbase,
                "fee": rng.randint(MIN_FEE, MAX_FEE),
                "inputs": inputs,
                "split": rng.random() < 0.5,
            }
        )
    return script


def run_operation(ledger: Ledger, op: dict) -> None:
    kind = op["kind"]
    if kind == "mine":
        ledger.mine_operation(op["coinbase"])
    elif kind == "spend":
        ledger.spend_operation(op)
    elif kind == "two_spends":
        ledger.two_spends_operation(op)
    elif kind == "double_submit":
        ledger.double_submit_operation(op)
    elif kind == "double_spend":
        ledger.double_spend_operation(op)
    elif kind == "stale":
        ledger.stale_operation(op)
    elif kind == "unbalanced":
        ledger.unbalanced_operation(op)
    else:  # pragma: no cover - a typo in OPERATION_KINDS
        raise AssertionError(f"unknown operation kind {kind!r}")


def execute_script(seed: int, steps: int = BUDGET_STEPS) -> Ledger:
    """Build a fresh ledger, run the script for `seed`, and check the invariants after each step."""
    ledger = Ledger(seed)
    ledger.check()
    for index, op in enumerate(build_script(seed, steps)):
        ledger.context = f"seed={seed}, step {index}/{steps}, op {op}"
        run_operation(ledger, op)
        ledger.check()
    return ledger


# --------------------------------------------------------------------------- 1. conservation
@pytest.mark.parametrize("seed", BUDGET_SEEDS)
def test_conservation_holds_after_every_operation(seed):
    """The accounting identity, the exact note set and the committed state root, after each step."""
    ledger = execute_script(seed)
    report = ledger.chain.total_supply()

    # The identity, spelled out, and the two facts that make it meaningful here: fees were both
    # paid to a miner and burned, and rewards were both minted and accrued to the treasury.
    assert (
        report["notes_ever"]
        + report["treasury"]
        + report["burned"]
        - report["spent"]
        == report["genesis"] + report["minted"]
    )
    assert report["burned"] > 0, "the script never exercised the burned-fee path"
    assert report["treasury"] > 0, "the script never exercised treasury accrual"
    assert report["minted"] > 0, "the script never exercised a coinbase reward"
    assert report["spent"] > 0, "the script never exercised a spend"


# --------------------------------------------------------------------------- 2. no double spend
@pytest.mark.parametrize("seed", BUDGET_SEEDS)
def test_a_spent_tag_cannot_be_reused(seed):
    """After every random spend, offer the spent note again in a later block: refused."""
    ledger = Ledger(seed)
    ledger.check()
    reuse_attempts = 0
    for index, op in enumerate(build_script(seed)):
        ledger.context = f"seed={seed}, step {index}, op {op}"
        run_operation(ledger, op)
        ledger.check()
        # A split output can be worth one atom, which cannot pay the one-atom minimum fee; the
        # reuse attempt is about the tag, not the amount, so only notes that can fund it qualify.
        candidates = [note for note in ledger.spent_notes if note.value > MIN_FEE]
        if candidates:
            note = ledger.rng.choice(candidates)
            ledger.context = f"seed={seed}, step {index}, reuse of note serial {note.serial}"
            ledger.assert_reuse_refused(note)
            reuse_attempts += 1
    assert reuse_attempts > 0, "the script spent nothing, so there was no tag to reuse"


def test_two_spends_with_the_same_tag_cannot_share_a_mempool():
    """The same-block case: two conflicting spends cannot wait for the same block."""
    ledger = Ledger(seed=REPLAY_SEEDS[0])
    ledger.context = "two spends, one tag, one mempool"
    note = ledger.unspent[0]

    first, first_indices, first_children, _inputs = ledger.build_spend([note], fee=MIN_FEE)
    second, second_indices, _second_children, _second_inputs = ledger.build_spend(
        [note], fee=MIN_FEE + 1
    )
    assert first.tag_bytes() == second.tag_bytes(), "the two spends must share the tag"
    ledger.chain.submit(first, first_indices)
    assert ledger.chain.pending_tags == {note.tag_bytes}

    ledger.expect_refusal(
        lambda: ledger.chain.submit(second, second_indices),
        "double spend: this tag is already pending in the mempool",
    )
    assert len(ledger.chain.mempool) == 1, "the refused spend entered the mempool"

    ledger._mine([(first, first_children, [note])], coinbase=True)
    ledger.check()
    assert ledger.chain.spent_tags == {note.tag_bytes}
    assert ledger.chain.pending_tags == set(), "a confirmed tag was left pending"
    assert [len(block.transactions) for block in ledger.chain.blocks] == [0, 1]

    # And the same tag is still refused in the *next* block, now as an on-chain double spend.
    ledger.assert_reuse_refused(note)


def _candidate_block(chain: C.Chain, transactions: tuple) -> C.Block:
    """A next-successor block with a mined nonce, for handing to ``Chain.append``.

    The state root is deliberately wrong (32 zero bytes): these blocks must be refused for the
    double-spend rule before the root is ever compared. If the rule stops firing, the test fails
    on the exception message rather than silently accepting the block.
    """
    tip = chain.tip
    block = C.Block(
        height=tip.height + 1,
        previous=chain.anchor,
        anchor=chain.anchor,
        transactions=tuple(transactions),
        nonce=0,
        timestamp=tip.timestamp + C.TARGET_INTERVAL,
        target=chain.next_target(),
        coinbase=b"",
        state_root=b"\x00" * 32,
    )
    while not block.meets_power():
        block = dataclasses.replace(block, nonce=block.nonce + 1)
    return block


def test_a_block_that_carries_one_tag_twice_is_refused():
    """The consensus path: one block cannot spend the same tag twice."""
    ledger = Ledger(seed=REPLAY_SEEDS[0])
    ledger.context = "one block, one tag twice"
    note = ledger.unspent[0]

    first, first_indices, _first_children, _first_inputs = ledger.build_spend([note], fee=MIN_FEE)
    second, second_indices, _second_children, _second_inputs = ledger.build_spend(
        [note], fee=MIN_FEE + 1
    )
    payload_a = C.spend_to_wire(first, first_indices)
    payload_b = C.spend_to_wire(second, second_indices)
    assert C.transaction_id(payload_a) != C.transaction_id(payload_b), (
        "the two payloads must be distinct transactions, sharing only their tag"
    )

    block = _candidate_block(ledger.chain, (payload_a, payload_b))
    before = ledger.fingerprint()
    with pytest.raises(C.ChainError, match="double spend: this tag has already been used"):
        ledger.chain.append(block)
    assert ledger.fingerprint() == before, "a refused block left the ledger changed"


def test_a_peer_block_reusing_a_spent_tag_is_refused():
    """A later block from a peer that re-spends an already-spent note must be refused."""
    ledger = Ledger(seed=REPLAY_SEEDS[1])
    ledger.context = "a peer block re-spends a spent note"
    note = ledger.unspent[0]
    spend, indices, children, _inputs = ledger.build_spend([note], fee=MIN_FEE)
    ledger.chain.submit(spend, indices)
    ledger._mine([(spend, children, [note])], coinbase=True)
    ledger.check()

    reuse, reuse_indices, _children, _inputs = ledger.build_spend([note], fee=MIN_FEE + 2)
    block = _candidate_block(ledger.chain, (C.spend_to_wire(reuse, reuse_indices),))
    before = ledger.fingerprint()
    with pytest.raises(C.ChainError, match="double spend: this tag has already been used"):
        ledger.chain.append(block)
    assert ledger.fingerprint() == before, "a refused block left the ledger changed"


# --------------------------------------------------------------------------- 3. no inflation
def test_a_balanced_spend_is_accepted_and_the_accounting_identity_holds():
    """The inflation property that IS true: declared inputs == outputs + fee is accepted."""
    ledger = Ledger(seed=BUDGET_SEEDS[0])
    ledger.context = "one balanced spend"
    note = ledger.unspent[0]
    fee = 7
    spend, indices, children, inputs = ledger.build_spend([note], fee=fee)

    assert spend.total_in == sum(note.value for note in inputs)
    assert spend.total_out == sum(child.value for child in children) + fee
    assert spend.balanced

    before = ledger.chain.total_supply()
    ledger.chain.submit(spend, indices)
    ledger._mine([(spend, children, inputs)], coinbase=True)
    ledger.check()
    after = ledger.chain.total_supply()

    assert after["consistent"] is True
    assert after["spent"] - before["spent"] == note.value
    assert after["genesis"] + after["minted"] - after["burned"] == after["circulating"]
    for child in children:
        assert Output(child.key, child.value) in ledger.chain.outputs.values()


def test_the_chain_verifies_a_spend_against_the_class_row_statement():
    """P0-1b, from the chain's side: the statement handed to the verifier carries the value class.

    The verifier is stubbed here, so this test captures the spend it is given. The ring itself is
    never rewritten; the filter is one class component per member, ``0`` where the anchor ledger
    records a note of the declared value and ``1`` everywhere else. For a fabricated value the
    spender's own member is stamped ``1`` too, which puts it outside the image of the proved
    matrix -- exactly why no proof can open it. The real-cryptography version is
    ``tests/test_known_broken_value_binding.py`` (and, once inverted, the fixed-behaviour suite).
    """
    ZERO, ONE = (0,) * 128, (1,) + (0,) * 127

    chain = fresh_chain([(synthetic_public(1), 4_000)])
    seen: list = []

    def capturing_verify(parameters, spend, *args, **kwargs):
        seen.append(spend)
        return True

    chain.verify = capturing_verify
    source_key = synthetic_public(1)
    generator = random.Random(99)
    indices = (chain.ring_for(source_key, generator),)
    ring_keys = tuple(chain.pool[position] for position in indices[0])
    recipient_key = synthetic_public(2)
    real_index = ring_keys.index(source_key)
    value_classes = chain.note_values()

    honest = TaggedSpend(
        anchor=chain.anchor,
        input_values=(4_000,),
        rings=(ring_keys,),
        outputs=(Output(key=recipient_key, value=3_990),),
        fee=10,
        signatures=(None,),
        tags=(synthetic_tag(1),),
    )
    chain.submit(honest, indices)
    statement = seen[-1]
    assert statement.rings[0][real_index] == source_key, (
        "P0-1b alters the statement, not the ring: the member must be the referenced key"
    )
    assert statement.class_bits[0][real_index][0] == ZERO, (
        "the spender holds the declared value, so its class component must be 0"
    )
    assert all(
        bits[0] == ONE for index, bits in enumerate(statement.class_bits[0]) if index != real_index
    ), "every member that does not hold the declared value must be stamped 1"

    # The honest spend still holds its tag in the mempool; the forged variants below re-use the
    # same note, so the queue is cleared to let them reach the balance and value checks.
    chain.mempool.clear()
    chain._sync_pending_tags()

    forged = dataclasses.replace(honest, input_values=(1_000_000_000,))
    with pytest.raises(C.ChainError, match="does not balance"):
        chain.submit(forged, indices)  # the output total no longer matches
    # Balance the forgery so only the value binding stands between it and acceptance.
    forged = dataclasses.replace(
        honest,
        input_values=(1_000_000_000,),
        outputs=(Output(key=recipient_key, value=1_000_000_000 - 10),),
    )
    chain.submit(forged, indices)
    forged_statement = seen[-1]
    assert forged_statement.class_bits[0][real_index][0] == ONE, (
        "the spender's member must be stamped 1 for a value its note does not hold: that is what "
        "puts it outside the image of the proved matrix"
    )
    assert all(bits[0] == ONE for bits in forged_statement.class_bits[0]), (
        "no member of the forged statement may be openable"
    )
    assert value_classes[source_key] == {4_000}


def test_the_accounting_identity_alone_cannot_catch_a_forged_input():
    """Why P0-1 had to be fixed in the verifier and not in the books.

    A balanced forgery moves both sides of the conservation identity by the same lie, so every
    accounting check passes. With the verifier stubbed, such a spend still travels the ledger --
    this is not a hole in the suite, it is the boundary the real-crypto regression exists for:
    ``tests/test_testnet_inflation_regression.py`` shows the real verifier refusing it in both
    backends. A green conservation run is therefore not a soundness claim, and this test keeps
    that visible.
    """
    chain = fresh_chain([(synthetic_public(1), 4_000)])
    source_key = synthetic_public(1)
    generator = random.Random(99)
    indices = (chain.ring_for(source_key, generator),)
    ring_keys = tuple(chain.pool[position] for position in indices[0])
    recipient_key = synthetic_public(2)
    forged_output = Output(key=recipient_key, value=1_000_000_000 - 10)
    forged = TaggedSpend(
        anchor=chain.anchor,
        input_values=(1_000_000_000,),
        rings=(ring_keys,),
        outputs=(forged_output,),
        fee=10,
        signatures=(None,),
        tags=(synthetic_tag(1),),
    )

    # Internally balanced, and the declared value is bound into the signed message -- the
    # pre-P0-1 construction signs the lie rather than bolting it on.
    assert forged.total_in == forged.total_out
    honest = dataclasses.replace(forged, input_values=(4_000,))
    assert forged.message() != honest.message(), (
        "input_values are not part of the signed message, so the forgery would be even easier"
    )

    chain.submit(forged, indices)  # the stub accepts: nothing here can see the lie
    chain.miner_key = MINER_KEY
    chain.mine(timestamp=chain.tip.timestamp + C.TARGET_INTERVAL, allow_empty=False)

    report = chain.total_supply()
    assert report["consistent"] is True, (
        "the conservation identity is an accounting check; a balanced forgery moves both sides"
    )
    assert report["spent"] > report["genesis"] + report["minted"], (
        "the ledger should be spending more than it ever created while the verifier is bypassed"
    )


def test_the_prover_refuses_to_sign_a_forged_input_value():
    """P0-1b: given the ledger's notes, the prover will not produce the lie at all.

    `build_tagged_spend` checks the declared value against the anchor ledger's classes before it
    builds anything, and refuses by name when the key being spent does not hold it. This is the
    cheap end of the same guarantee the real-cryptography regressions check through the verifier:
    a wallet that passes the ledger cannot build the 10^9-atom spend, so there is nothing to
    submit.
    """
    from radix_core.candidate_b.lattice import ring_signature as RS
    from radix_core.candidate_b.lattice import setmembership as S
    from radix_testnet import tagged as T

    # A real lattice keypair: the pre-flight check that refuses the forgery is exactly "does the
    # secret open the value-adjusted member", so synthetic keys would not exercise it.
    parameters = PARAMETERS
    secret, public = RS.keygen(parameters, random.Random(4711))
    chain = fresh_chain([(public, 4_000)])
    indices = (chain.ring_for(public, random.Random(1)),)
    ring_keys = tuple(chain.pool[position] for position in indices[0])

    with pytest.raises(T.SpendError, match="does not hold the value this spend declares"):
        T.build_tagged_spend(
            parameters,
            secrets=(secret,),
            publics=(public,),
            rings=(ring_keys,),
            input_values=(1_000_000_000,),
            outputs=(Output(key=synthetic_public(2), value=1_000_000_000 - 10),),
            fee=10,
            anchor=chain.anchor,
            rng=random.Random(4),
            note_values=chain.note_values(),
        )


def test_fees_are_burned_when_a_block_has_transactions_but_no_coinbase():
    """The burned-fee path, in isolation, so a conservation failure names it."""
    ledger = Ledger(seed=BUDGET_SEEDS[1])
    ledger.context = "burned fees"
    note = ledger.unspent[0]
    fee = 13
    spend, indices, children, inputs = ledger.build_spend([note], fee=fee)
    ledger.chain.submit(spend, indices)
    ledger._mine([(spend, children, inputs)], coinbase=False)
    ledger.check()

    assert ledger.chain.burned_atoms == fee
    assert ledger.chain.minted == 0, "a block with no coinbase must not mint"
    assert ledger.chain.treasury == {}
    report = ledger.chain.total_supply()
    assert report["burned"] == fee
    assert report["consistent"] is True


# --------------------------------------------------------------------------- 4. determinism
def digest_of_run(seed: int, steps: int = BUDGET_STEPS) -> dict:
    """Everything a replayed run must reproduce, as JSON-serialisable data."""
    ledger = execute_script(seed, steps)
    chain = ledger.chain
    return {
        "height": chain.height,
        "blocks": [block.to_wire() for block in chain.blocks],
        "allocations": chain.allocations_wire(),
        "state_root": chain.state_root().hex(),
        "supply": chain.total_supply(),
        "treasury": {str(height): value for height, value in sorted(chain.treasury.items())},
        "spent_tags": sorted(tag.hex() for tag in chain.spent_tags),
        "pending_tags": sorted(tag.hex() for tag in chain.pending_tags),
        "block_transactions": [len(block.transactions) for block in chain.blocks],
    }


@pytest.mark.parametrize("seed", DETERMINISM_SEEDS)
def test_the_same_script_produces_the_same_ledger(seed):
    """Same script, fresh objects: identical chain, state root and supply figures."""
    assert build_script(seed) == build_script(seed), "the script generator is not deterministic"
    first = digest_of_run(seed)
    second = digest_of_run(seed)
    assert first == second, f"seed {seed} produced two different ledgers"


@pytest.mark.parametrize("seed", REPLAY_SEEDS)
def test_replaying_the_blocks_reproduces_the_ledger(seed):
    """Replay is the reorg-safe path: the same blocks must rebuild the same state root."""
    ledger = execute_script(seed)
    chain = ledger.chain
    rebuilt = PropertyChain.rebuild(
        PARAMETERS,
        P.DEPTH,
        chain.genesis_allocations,
        chain.blocks,
        verify=lambda *args, **kwargs: True,
    )
    assert rebuilt.state_root() == chain.state_root()
    assert rebuilt.total_supply() == chain.total_supply()
    assert rebuilt.spent_tags == chain.spent_tags
    assert [block.block_hash() for block in rebuilt.blocks] == [
        block.block_hash() for block in chain.blocks
    ]


def test_a_separate_process_produces_the_same_ledger():
    """Across runs: a child interpreter with a different hash seed builds the same chain."""
    seed = REPLAY_SEEDS[0]
    local = json.loads(json.dumps(digest_of_run(seed), sort_keys=True))
    child_source = (
        "import json, sys\n"
        f"sys.path.insert(0, {str(TESTS_DIR)!r})\n"
        "import test_ledger_properties as properties\n"
        "from radix_testnet import chain as C\n"
        "C.SIGNATURE_ENCODER = lambda signature: b''\n"
        "C.SIGNATURE_DECODER = lambda blob, depth, rows: None\n"
        f"print(json.dumps(properties.digest_of_run({seed}), sort_keys=True))\n"
    )
    environment = dict(os.environ)
    environment["PYTHONHASHSEED"] = "1"
    inherited = environment.get("PYTHONPATH")
    environment["PYTHONPATH"] = str(REPO_ROOT) + (os.pathsep + inherited if inherited else "")
    completed = subprocess.run(
        [sys.executable, "-c", child_source],
        cwd=REPO_ROOT,
        env=environment,
        capture_output=True,
        text=True,
        timeout=300,
    )
    assert completed.returncode == 0, (
        f"the child interpreter failed:\n{completed.stderr}\n{completed.stdout}"
    )
    remote = json.loads(completed.stdout)
    assert remote == local, "a fresh process built a different ledger from the same script"


def test_a_note_has_one_tag_for_every_transaction_it_signs():
    """The real tag derivation depends on the secret alone -- the property the model assumes.

    ``RS.tag_of(parameters, secret)`` takes no anchor, outputs or message, so a note cannot
    change its tag by being spent differently; that is what makes "the same tag in a later block"
    a double spend rather than a new transaction. The suite's synthetic tags preserve the same
    shape; this test pins the real derivation because the stubs do not exercise it.
    """
    generator = random.Random(4711)
    secret, public = RS.keygen(PARAMETERS, generator)
    tag = RS.tag_of(PARAMETERS, secret)
    assert len(tag) == TAG_ROWS == P.TAG_ROWS
    assert RS.tag_of(PARAMETERS, secret) == tag, "the same secret produced two tags"
    other_secret = tuple(ring.constant(serial * 31 + 1) for serial in range(SMILE.matrix_cols))
    assert RS.tag_of(PARAMETERS, other_secret) != tag, "two secrets produced the same tag"
    assert tuple(public) != tuple(tag), "the tag is not the public key"
